package com.fastgithub.core;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 上游 DNS。
 * - resolveA：对命中的域名，用 TCP-DNS 向 FallbackDns 并行查询（TCP 可绕开常见的 UDP 污染），与原版 DnsClient 相同。
 * - forward：对其它域名，原样转发给系统 DNS（UDP，截断时回退 TCP）。
 */
public class DnsUpstream implements IpPool.Resolver {
    private final ExecutorService pool = Net.newPool("dns");
    private final AtomicInteger ids = new AtomicInteger((int) (System.nanoTime() & 0x7fff));
    private volatile List<InetSocketAddress> resolveServers = new ArrayList<InetSocketAddress>();
    private volatile List<InetSocketAddress> forwardServers = new ArrayList<InetSocketAddress>();

    /** 解析 "ip" 或 "ip:port" 文本。 */
    public static InetSocketAddress parseServer(String s) {
        try {
            String host = s.trim();
            int port = 53;
            int i = host.lastIndexOf(':');
            if (i > 0 && host.indexOf(':') == i) { // 仅 IPv4:port
                port = Integer.parseInt(host.substring(i + 1));
                host = host.substring(0, i);
            }
            return new InetSocketAddress(java.net.InetAddress.getByName(host), port);
        } catch (Exception e) {
            return null;
        }
    }

    public void setResolveServers(List<String> servers) { resolveServers = toAddrs(servers); }
    public void setForwardServers(List<String> servers) { forwardServers = toAddrs(servers); }

    private static List<InetSocketAddress> toAddrs(List<String> l) {
        List<InetSocketAddress> r = new ArrayList<InetSocketAddress>();
        for (String s : l) { InetSocketAddress a = parseServer(s); if (a != null && !r.contains(a)) r.add(a); }
        return r;
    }

    @Override public List<Inet4Address> resolve(final String domain) throws IOException {
        List<InetSocketAddress> servers = resolveServers;
        if (servers.isEmpty()) throw new IOException("没有可用的 FallbackDns");
        CompletionService<List<Inet4Address>> cs = new ExecutorCompletionService<List<Inet4Address>>(pool);
        List<Future<List<Inet4Address>>> fs = new ArrayList<Future<List<Inet4Address>>>();
        for (final InetSocketAddress s : servers) {
            fs.add(cs.submit(new Callable<List<Inet4Address>>() {
                @Override public List<Inet4Address> call() throws Exception {
                    byte[] q = DnsPacket.buildQuery(domain, DnsPacket.TYPE_A, ids.incrementAndGet() & 0xffff);
                    byte[] r = tcpQuery(s, q, 3000);
                    return r == null ? new ArrayList<Inet4Address>() : DnsPacket.parseA(r, r.length);
                }
            }));
        }
        Set<Inet4Address> all = new LinkedHashSet<Inet4Address>();
        long deadline = System.currentTimeMillis() + 4000;
        boolean got = false;
        try {
            for (int i = 0; i < servers.size(); i++) {
                long wait = got ? 250 : deadline - System.currentTimeMillis();
                if (wait <= 0) break;
                Future<List<Inet4Address>> f = cs.poll(wait, TimeUnit.MILLISECONDS);
                if (f == null) break;
                try {
                    List<Inet4Address> l = f.get();
                    if (!l.isEmpty()) { got = true; all.addAll(l); }
                } catch (Exception ignored) { }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            for (Future<?> f : fs) f.cancel(true);
        }
        return new ArrayList<Inet4Address>(all);
    }

    /** 转发任意请求，失败返回 null。 */
    public byte[] forward(byte[] query, int len) {
        byte[] q = java.util.Arrays.copyOf(query, len);
        for (InetSocketAddress s : forwardServers) {
            try {
                byte[] r = udpQuery(s, q, 2000);
                if (r != null && r.length >= 12 && (r[2] & 0x02) != 0) { // TC
                    byte[] t = tcpQuery(s, q, 3000);
                    if (t != null) r = t;
                }
                if (r != null) return r;
            } catch (IOException ignored) { }
        }
        return null;
    }

    static byte[] udpQuery(InetSocketAddress s, byte[] q, int timeoutMs) throws IOException {
        DatagramSocket ds = new DatagramSocket();
        try {
            ds.setSoTimeout(timeoutMs);
            ds.send(new DatagramPacket(q, q.length, s));
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            while (true) {
                ds.receive(p);
                // 校验事务 ID，丢弃无关报文
                if (p.getLength() >= 2 && buf[0] == q[0] && buf[1] == q[1]) {
                    return java.util.Arrays.copyOf(buf, p.getLength());
                }
            }
        } catch (java.net.SocketTimeoutException e) {
            return null;
        } finally {
            ds.close();
        }
    }

    static byte[] tcpQuery(InetSocketAddress s, byte[] q, int timeoutMs) throws IOException {
        Socket sock = new Socket();
        try {
            sock.connect(s, timeoutMs);
            sock.setSoTimeout(timeoutMs);
            DataOutputStream o = new DataOutputStream(sock.getOutputStream());
            o.writeShort(q.length);
            o.write(q);
            o.flush();
            DataInputStream in = new DataInputStream(sock.getInputStream());
            int n = in.readUnsignedShort();
            byte[] r = new byte[n];
            in.readFully(r);
            return r;
        } finally {
            try { sock.close(); } catch (IOException ignored) { }
        }
    }
}
