package com.fastgithub.core;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * 报文引擎：消费 TUN 读到的 IPv4 报文，把响应写回 TUN。
 *
 *  - UDP:53 发往 DNS_ADDR 的查询 -> 命中域名按模式处理，其它转发给系统 DNS
 *      * MITM 模式：返回假 IP（198.18.0.0/15），后续 TCP 连接由本引擎终结并交给 MitmServer
 *      * DIRECT 模式：返回测速选出的真实 IP，不接管 TCP
 *  - TCP 发往假 IP 的连接 -> TcpSession（仅 MITM 模式）
 */
public final class VpnEngine {
    public static final String TUN_ADDR = "10.88.0.1";
    public static final String DNS_ADDR = "10.88.0.2";
    public static final String FAKE_NET = "198.18.0.0";
    public static final int FAKE_PREFIX = 15;

    public interface PacketSink { void write(byte[] packet) throws IOException; }

    static final int DNS_IP = Net.ip(DNS_ADDR);

    final ExecutorService pool = Net.newPool("engine");
    private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(new ThreadFactory() {
        @Override public Thread newThread(Runnable r) { Thread t = new Thread(r, "engine-timer"); t.setDaemon(true); return t; }
    });

    private final FastGithubConfig config;
    private final DnsUpstream dns;
    private final IpPool ipPool;
    private final FakeIpMap fake;          // MITM 模式
    private final UpstreamConnector up;    // MITM 模式
    private final int mitmPort;            // MITM 模式，<=0 表示 DIRECT 模式
    private final PacketSink sink;
    private final ConcurrentHashMap<TcpSession.Key, TcpSession> sessions = new ConcurrentHashMap<TcpSession.Key, TcpSession>();

    public VpnEngine(FastGithubConfig config, DnsUpstream dns, IpPool ipPool, FakeIpMap fake,
                     UpstreamConnector up, int mitmPort, PacketSink sink) {
        this.config = config; this.dns = dns; this.ipPool = ipPool; this.fake = fake;
        this.up = up; this.mitmPort = mitmPort; this.sink = sink;
        timer.scheduleWithFixedDelay(new Runnable() {
            @Override public void run() {
                long now = System.currentTimeMillis();
                for (TcpSession s : sessions.values()) {
                    try { s.tick(now); } catch (RuntimeException e) { Log.e("tick", e); }
                }
            }
        }, 250, 250, TimeUnit.MILLISECONDS);
    }

    public boolean isMitm() { return mitmPort > 0; }

    public void shutdown() {
        timer.shutdownNow();
        for (TcpSession s : sessions.values()) s.abort();
        sessions.clear();
        pool.shutdownNow();
    }

    void write(byte[] packet) {
        try { sink.write(packet); } catch (IOException e) { Log.w("写 TUN 失败: " + e.getMessage()); }
    }

    void remove(TcpSession s) { sessions.remove(s.key(), s); }

    // ================================================================ 入口

    /** 处理一个从 TUN 读到的报文。调用方之后会复用 p，故这里不得持有 p。 */
    public void onPacket(byte[] p, int len) {
        if (len < 20 || ((p[0] >> 4) & 0xf) != 4) return;
        int ihl = (p[0] & 0xf) * 4;
        int total = PacketBuilder.get16(p, 2);
        if (ihl < 20 || total > len || total < ihl) return;
        if ((PacketBuilder.get16(p, 6) & 0x3fff) != 0) return; // 分片：不处理
        int proto = p[9] & 0xff;
        int src = PacketBuilder.get32(p, 12), dst = PacketBuilder.get32(p, 16);
        if (proto == 17) onUdp(p, ihl, total, src, dst);
        else if (proto == 6 && isMitm()) onTcp(p, ihl, total, src, dst);
    }

    // ================================================================ DNS

    private void onUdp(byte[] p, int ihl, int total, final int src, int dst) {
        if (total < ihl + 8 || dst != DNS_IP) return;
        final int sport = PacketBuilder.get16(p, ihl), dport = PacketBuilder.get16(p, ihl + 2);
        int ulen = PacketBuilder.get16(p, ihl + 4);
        if (dport != 53 || ulen < 8 || ihl + ulen > total) return;
        final byte[] payload = java.util.Arrays.copyOfRange(p, ihl + 8, ihl + ulen);
        pool.execute(new Runnable() {
            @Override public void run() {
                try { handleDns(src, sport, payload); } catch (RuntimeException e) { Log.e("DNS", e); }
            }
        });
    }

    private void handleDns(int cIp, int cPort, byte[] req) {
        DnsPacket.Query q = DnsPacket.parseQuery(req, req.length);
        byte[] resp = null;
        if (q != null && q.qclass == 1) {
            String name = q.name.toLowerCase(java.util.Locale.ROOT);
            DomainConfig cfg = config.match(name);
            if (cfg != null && (isMitm() || !cfg.hasResponse)) {
                if (q.type == DnsPacket.TYPE_A) resp = answerA(req, q, name, cfg);
                else resp = DnsPacket.buildResponse(req, q, 0, null, 60); // AAAA/HTTPS 等：空答案，逼客户端走 IPv4 + TCP
            }
        }
        if (resp == null) resp = dns.forward(req, req.length);
        if (resp == null) return;
        write(PacketBuilder.udp(DNS_IP, cIp, 53, cPort, resp));
    }

    private byte[] answerA(byte[] req, DnsPacket.Query q, String name, DomainConfig cfg) {
        List<byte[]> addrs = new ArrayList<byte[]>();
        if (isMitm()) {
            int ip = fake.allocate(name);
            addrs.add(new byte[]{(byte) (ip >> 24), (byte) (ip >> 16), (byte) (ip >> 8), (byte) ip});
            ipPool.prefetch(name, 443, cfg);
            Log.i("DNS " + name + " -> 假IP " + ipStr(ip));
        } else {
            List<InetAddress> best = ipPool.get(name, 443, cfg);
            for (InetAddress a : best) {
                if (a instanceof Inet4Address && addrs.size() < 3) addrs.add(a.getAddress());
            }
            if (addrs.isEmpty()) return null; // 解析失败：交给系统 DNS
            Log.i("DNS " + name + " -> " + ((Inet4Address) best.get(0)).getHostAddress());
        }
        return DnsPacket.buildResponse(req, q, 0, addrs, 60);
    }

    // ================================================================ TCP（MITM 模式）

    private void onTcp(byte[] p, int ihl, int total, int src, int dst) {
        if (!FakeIpMap.inRange(dst) || total < ihl + 20) return;
        int sport = PacketBuilder.get16(p, ihl), dport = PacketBuilder.get16(p, ihl + 2);
        int seq = PacketBuilder.get32(p, ihl + 4), ack = PacketBuilder.get32(p, ihl + 8);
        int doff = ((p[ihl + 12] >> 4) & 0xf) * 4;
        int flags = p[ihl + 13] & 0x3f;
        int win = PacketBuilder.get16(p, ihl + 14);
        if (doff < 20 || ihl + doff > total) return;
        int dataOff = ihl + doff, dataLen = total - dataOff;

        TcpSession.Key key = new TcpSession.Key(src, sport, dst, dport);
        TcpSession s = sessions.get(key);
        if (s != null) {
            if ((flags & PacketBuilder.SYN) != 0 && (flags & PacketBuilder.ACK) == 0 && s.isStale()) {
                s.abort(); // 端口复用的新连接
            } else {
                s.onSegment(seq, ack, flags, win, p, dataOff, dataLen);
                return;
            }
        }
        if ((flags & PacketBuilder.RST) != 0) return;

        if ((flags & PacketBuilder.SYN) != 0 && (flags & PacketBuilder.ACK) == 0) {
            String domain = fake.lookup(dst);
            if (domain != null && (dport == 443 || dport == 80 || dport == 22 || dport == 9418)) {
                int mss = parseMss(p, ihl + 20, ihl + doff);
                TcpSession ns = new TcpSession(this, backend, src, sport, dst, dport, domain);
                TcpSession old = sessions.putIfAbsent(key, ns);
                if (old == null) ns.start(seq, mss);
                return;
            }
        }
        // 没有对应会话：回 RST（RFC 793）
        int rseq, rack, rflags;
        if ((flags & PacketBuilder.ACK) != 0) { rseq = ack; rack = 0; rflags = PacketBuilder.RST; }
        else {
            rseq = 0;
            rack = seq + dataLen + ((flags & PacketBuilder.SYN) != 0 ? 1 : 0) + ((flags & PacketBuilder.FIN) != 0 ? 1 : 0);
            rflags = PacketBuilder.RST | PacketBuilder.ACK;
        }
        write(PacketBuilder.tcp(dst, src, dport, sport, rseq, rack, rflags, 0, false, null, 0, 0));
    }

    private static int parseMss(byte[] p, int off, int end) {
        while (off < end) {
            int kind = p[off] & 0xff;
            if (kind == 0) break;
            if (kind == 1) { off++; continue; }
            if (off + 1 >= end) break;
            int l = p[off + 1] & 0xff;
            if (l < 2) break;
            if (kind == 2 && l == 4 && off + 3 < end) return PacketBuilder.get16(p, off + 2);
            off += l;
        }
        return 0;
    }

    /** 后端工厂：443 -> 本机 MITM；其它端口 -> 直连真实上游。 */
    private final TcpSession.Backend backend = new TcpSession.Backend() {
        @Override public Socket open(String domain, int port) throws IOException {
            DomainConfig cfg = config.match(domain);
            if (cfg == null) throw new IOException("域名不在配置中: " + domain);
            switch (port) {
                case 443: {
                    Socket s = new Socket();
                    s.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), mitmPort), 5000);
                    s.setTcpNoDelay(true);
                    MitmServer.writeHeader(s.getOutputStream(), domain);
                    return s;
                }
                case 22:
                    try {
                        return up.connectPlain(domain, 22, cfg);
                    } catch (IOException e) {
                        // 许多网络封锁 22 端口；GitHub 在 ssh.github.com:443 提供 SSH
                        if (!"github.com".equals(domain)) throw e;
                        DomainConfig c2 = config.match("ssh.github.com");
                        return up.connectPlain("ssh.github.com", 443, c2 != null ? c2 : new DomainConfig());
                    }
                default:
                    return up.connectPlain(domain, port, cfg);
            }
        }
    };

    static String ipStr(int ip) {
        return ((ip >> 24) & 0xff) + "." + ((ip >> 16) & 0xff) + "." + ((ip >> 8) & 0xff) + "." + (ip & 0xff);
    }
}
