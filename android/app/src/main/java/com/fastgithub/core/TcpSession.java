package com.fastgithub.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.Arrays;
import java.util.LinkedList;
import java.util.Random;

/**
 * 一条被 TUN 捕获的 TCP 连接的用户态终结。
 *
 * TUN 链路是进程内的、无丢包无乱序，所以这里实现的是“够用且正确”的最小 TCP：
 * 三次握手、按序接收、窗口流控（双向）、超时重传、FIN 双向关闭、RST。
 * 不协商窗口缩放/SACK（窗口上限 64KB），换来实现简单。
 *
 * 数据流：客户端 -> [recvQueue] -> writer 线程 -> backend socket；
 *         backend socket -> reader 线程 -> sendToClient（受客户端通告窗口限制）。
 */
final class TcpSession {
    interface Backend { Socket open(String domain, int port) throws IOException; }

    private static final int CONNECTING = 0, SYN_RCVD = 1, ESTAB = 2, CLOSED = 3;
    private static final int RCV_BUF = 65535;
    private static final int RTO_INIT = 300, RTO_MAX = 4000;
    private static final byte[] EOF = new byte[0];
    private static final Random RND = new Random();

    private static final class Seg {
        final int seq, flags; final byte[] data; long sentAt;
        Seg(int seq, int flags, byte[] data, long t) { this.seq = seq; this.flags = flags; this.data = data; this.sentAt = t; }
    }

    final int cIp, cPort, sIp, sPort;
    final String domain;
    private final VpnEngine eng;
    private final Backend backendFactory;

    private int state = CONNECTING;
    private int iss, sndUna, sndNxt, rcvNxt, peerWnd = 0;
    private int mss = PacketBuilder.MSS;
    private boolean finRcvd, finSent, finAcked;
    private long lastActive = System.currentTimeMillis();
    private int rto = RTO_INIT, retries = 0, dupAcks = 0;
    private int lastAdvWnd = RCV_BUF;
    private final LinkedList<Seg> unacked = new LinkedList<Seg>();

    private static final class Chunk {
        final int seq; final byte[] data;
        Chunk(int seq, byte[] data) { this.seq = seq; this.data = data; }
    }
    /** 乱序到达、等待空洞被补上的数据，按 seq 升序。 */
    private final LinkedList<Chunk> ooo = new LinkedList<Chunk>();
    private int oooBytes = 0;

    private final LinkedList<byte[]> recvQueue = new LinkedList<byte[]>();
    private int queuedBytes = 0;
    private volatile Socket backend;

    TcpSession(VpnEngine eng, Backend b, int cIp, int cPort, int sIp, int sPort, String domain) {
        this.eng = eng; this.backendFactory = b;
        this.cIp = cIp; this.cPort = cPort; this.sIp = sIp; this.sPort = sPort; this.domain = domain;
    }

    // ---------------------------------------------------------------- 握手 / 后端

    /** 收到首个 SYN：先去连后端，成功后再回 SYN-ACK；失败回 RST。 */
    void start(int clientIsn, int clientMss) {
        synchronized (this) {
            rcvNxt = clientIsn + 1;
            if (clientMss > 0) mss = Math.min(mss, clientMss);
        }
        eng.pool.execute(new Runnable() { @Override public void run() { runWorker(); } });
    }

    private void runWorker() {
        Socket s;
        try {
            s = backendFactory.open(domain, sPort);
        } catch (IOException e) {
            Log.w(domain + ":" + sPort + " 后端连接失败: " + e.getMessage());
            synchronized (this) { if (state == CONNECTING) emitRstForSyn(); closeNow(); }
            return;
        }
        synchronized (this) {
            if (state == CLOSED) { UpstreamConnector.closeQuietly(s); return; }
            backend = s;
            iss = RND.nextInt();
            sndUna = iss; sndNxt = iss + 1;
            state = SYN_RCVD;
            emitSynAck();
        }
        eng.pool.execute(new Runnable() { @Override public void run() { writerLoop(s0()); } });
        readerLoop(s);
    }

    private Socket s0() { return backend; }

    private void emitRstForSyn() {
        eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, 0, rcvNxt, PacketBuilder.RST | PacketBuilder.ACK, 0, false, null, 0, 0));
    }

    private void emitSynAck() {
        eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, iss, rcvNxt, PacketBuilder.SYN | PacketBuilder.ACK,
                advWindow(), true, null, 0, 0));
        lastAdvWnd = advWindow();
    }

    // ---------------------------------------------------------------- 来自客户端的报文

    synchronized void onSegment(int seq, int ack, int flags, int wnd, byte[] buf, int off, int len) {
        lastActive = System.currentTimeMillis();
        if (state == CLOSED) return;
        if ((flags & PacketBuilder.RST) != 0) { closeNow(); return; }
        if (state == CONNECTING) return;                       // 重复 SYN / 过早数据：忽略，客户端会重传
        if ((flags & PacketBuilder.SYN) != 0) {                // SYN-ACK 丢了，客户端重发 SYN
            if (state == SYN_RCVD) emitSynAck();
            return;
        }
        if ((flags & PacketBuilder.ACK) == 0) return;

        if (state == SYN_RCVD) {
            if (ack != sndNxt) return;
            state = ESTAB;
            retries = 0; rto = RTO_INIT;
        }

        // ---- ACK 处理
        if (lt(sndUna, ack) && !lt(sndNxt, ack)) {
            sndUna = ack;
            while (!unacked.isEmpty()) {
                Seg g = unacked.getFirst();
                int end = g.seq + g.data.length + ((g.flags & PacketBuilder.FIN) != 0 ? 1 : 0);
                if (!lt(ack, end)) unacked.removeFirst(); else break;
            }
            if (finSent && ack == sndNxt) finAcked = true;
            retries = 0; rto = RTO_INIT; dupAcks = 0;
        } else if (ack == sndUna && len == 0 && (flags & (PacketBuilder.FIN | PacketBuilder.SYN)) == 0
                && wnd == peerWnd && !unacked.isEmpty()) {
            // 重复 ACK：连续 3 个说明队首报文丢了，快速重传
            if (++dupAcks == 3) {
                Seg g = unacked.getFirst();
                g.sentAt = System.currentTimeMillis();
                writeSeg(g.seq, g.flags, g.data);
                dupAcks = 0;
            }
        }
        peerWnd = wnd;
        notifyAll();

        // ---- 数据 / FIN
        boolean needAck = false;
        int finSeq = seq + len;
        if (len > 0) {
            int skip = rcvNxt - seq;                            // 已经收过的前缀
            if (skip > 0) {
                if (skip >= len) { off += len; len = 0; needAck = true; }
                else { off += skip; len -= skip; seq = rcvNxt; }
            }
            if (len > 0) {
                if (seq != rcvNxt) {                            // 有空洞：缓存乱序数据并发重复 ACK
                    storeOutOfOrder(seq, buf, off, len);
                    emitAck();
                    return;
                }
                int room = RCV_BUF - queuedBytes - oooBytes;
                if (len > room) len = Math.max(room, 0);
                if (len > 0) {
                    recvQueue.add(Arrays.copyOfRange(buf, off, off + len));
                    queuedBytes += len;
                    rcvNxt += len;
                    drainOutOfOrder();
                    notifyAll();
                }
                needAck = true;
            }
        }
        if ((flags & PacketBuilder.FIN) != 0 && !finRcvd && finSeq == rcvNxt) {
            finRcvd = true;
            rcvNxt++;
            recvQueue.add(EOF);
            notifyAll();
            needAck = true;
        }
        if (needAck) emitAck();
        if (finRcvd && finAcked) closeNow();
    }

    // ---------------------------------------------------------------- 后端 -> 客户端

    private void readerLoop(Socket s) {
        byte[] buf = new byte[16 * 1024];
        try {
            InputStream in = s.getInputStream();
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) sendToClient(buf, 0, n);
            }
            sendFin();
        } catch (IOException e) {
            synchronized (this) {
                if (state != CLOSED) {
                    eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, sndNxt, rcvNxt, PacketBuilder.RST | PacketBuilder.ACK, 0, false, null, 0, 0));
                    closeNow();
                }
            }
        }
    }

    private synchronized void sendToClient(byte[] buf, int off, int len) throws IOException {
        while (len > 0) {
            int allow;
            while (true) {
                if (state == CLOSED || finSent) throw new IOException("连接已关闭");
                allow = Math.min(peerWnd - (sndNxt - sndUna), mss);
                if (state == ESTAB && allow > 0) break;
                try { wait(300); } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("中断"); }
            }
            int n = Math.min(len, allow);
            emitData(PacketBuilder.PSH | PacketBuilder.ACK, Arrays.copyOfRange(buf, off, off + n));
            off += n; len -= n;
        }
    }

    private synchronized void sendFin() throws IOException {
        while (state != ESTAB) {
            if (state == CLOSED) return;
            try { wait(300); } catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
        }
        if (finSent) return;
        finSent = true;
        emitData(PacketBuilder.FIN | PacketBuilder.ACK, new byte[0]);
    }

    /** 发送并登记重传队列。调用者持有锁。 */
    private void emitData(int flags, byte[] data) {
        int seq = sndNxt;
        unacked.add(new Seg(seq, flags, data, System.currentTimeMillis()));
        sndNxt += data.length + ((flags & PacketBuilder.FIN) != 0 ? 1 : 0);
        writeSeg(seq, flags, data);
    }

    private void writeSeg(int seq, int flags, byte[] data) {
        int w = advWindow();
        lastAdvWnd = w;
        eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, seq, rcvNxt, flags, w, false, data, 0, data.length));
    }

    private void emitAck() {
        writeSeg(sndNxt, PacketBuilder.ACK, new byte[0]);
    }

    private int advWindow() { return Math.max(0, RCV_BUF - queuedBytes - oooBytes); }

    private void storeOutOfOrder(int seq, byte[] buf, int off, int len) {
        if (oooBytes + len > RCV_BUF - queuedBytes) return;     // 放不下，丢弃让对端重传
        int idx = 0;
        for (Chunk c : ooo) {
            if (c.seq == seq && c.data.length >= len) return;   // 已有
            if ((c.seq - seq) > 0) break;
            idx++;
        }
        ooo.add(idx, new Chunk(seq, Arrays.copyOfRange(buf, off, off + len)));
        oooBytes += len;
    }

    /** 空洞被补上后，把连续的乱序数据并入接收队列。 */
    private void drainOutOfOrder() {
        while (!ooo.isEmpty()) {
            Chunk c = ooo.getFirst();
            int d = rcvNxt - c.seq;
            if (d < 0) break;                                   // 仍有空洞
            ooo.removeFirst();
            oooBytes -= c.data.length;
            if (d >= c.data.length) continue;                   // 完全重复
            byte[] part = d > 0 ? Arrays.copyOfRange(c.data, d, c.data.length) : c.data;
            recvQueue.add(part);
            queuedBytes += part.length;
            rcvNxt += part.length;
        }
    }

    // ---------------------------------------------------------------- 客户端 -> 后端

    private void writerLoop(Socket s) {
        try {
            OutputStream out = s.getOutputStream();
            while (true) {
                byte[] d;
                synchronized (this) {
                    while (recvQueue.isEmpty()) {
                        if (state == CLOSED) return;
                        try { wait(500); } catch (InterruptedException e) { return; }
                    }
                    d = recvQueue.removeFirst();
                }
                if (d == EOF) {
                    try { s.shutdownOutput(); } catch (IOException ignored) { }
                    return;
                }
                out.write(d);
                out.flush();
                synchronized (this) {
                    queuedBytes -= d.length;
                    if (state != CLOSED && advWindow() - lastAdvWnd >= Math.min(16384, RCV_BUF / 2)) emitAck(); // 窗口更新
                }
            }
        } catch (IOException e) {
            synchronized (this) {
                if (state != CLOSED) {
                    eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, sndNxt, rcvNxt, PacketBuilder.RST | PacketBuilder.ACK, 0, false, null, 0, 0));
                    closeNow();
                }
            }
        }
    }

    // ---------------------------------------------------------------- 定时器 / 关闭

    /** 由引擎每 250ms 调用：重传、超时清理。 */
    synchronized void tick(long now) {
        if (state == CLOSED) return;
        long idle = now - lastActive;
        if (state == SYN_RCVD) {
            if (idle > 10_000) { closeNow(); return; }
            if (now - lastActive >= rto * (retries + 1L)) { retries++; emitSynAck(); }
            return;
        }
        if (state == ESTAB) {
            boolean closing = finSent || finRcvd;
            if (idle > (closing ? 60_000 : 30 * 60_000L)) {
                eng.write(PacketBuilder.tcp(sIp, cIp, sPort, cPort, sndNxt, rcvNxt, PacketBuilder.RST | PacketBuilder.ACK, 0, false, null, 0, 0));
                closeNow();
                return;
            }
            if (!unacked.isEmpty()) {
                Seg g = unacked.getFirst();
                if (now - g.sentAt >= rto) {
                    if (++retries > 12) { closeNow(); return; }
                    g.sentAt = now;
                    rto = Math.min(rto * 2, RTO_MAX);
                    writeSeg(g.seq, g.flags, g.data);
                }
            }
        }
    }

    private void closeNow() {
        if (state == CLOSED) return;
        state = CLOSED;
        unacked.clear();
        recvQueue.clear();
        ooo.clear();
        notifyAll();
        Socket s = backend;
        if (s != null) UpstreamConnector.closeQuietly(s);
        eng.remove(this);
    }

    synchronized void abort() { closeNow(); }

    /** 旧会话是否已处于关闭流程（用于识别同四元组的新连接）。 */
    synchronized boolean isStale() { return state == CLOSED || finSent || finRcvd; }

    private static boolean lt(int a, int b) { return (a - b) < 0; }

    // ---------------------------------------------------------------- 键

    static final class Key {
        final int cIp, cPort, sIp, sPort;
        Key(int cIp, int cPort, int sIp, int sPort) { this.cIp = cIp; this.cPort = cPort; this.sIp = sIp; this.sPort = sPort; }
        @Override public boolean equals(Object o) {
            if (!(o instanceof Key)) return false;
            Key k = (Key) o;
            return cIp == k.cIp && cPort == k.cPort && sIp == k.sIp && sPort == k.sPort;
        }
        @Override public int hashCode() { return ((cIp * 31 + cPort) * 31 + sIp) * 31 + sPort; }
    }

    Key key() { return new Key(cIp, cPort, sIp, sPort); }

}
