package com.fastgithub.core;

import java.util.concurrent.atomic.AtomicInteger;

/** IPv4 / TCP / UDP 报文构造与校验和。 */
final class PacketBuilder {
    static final int FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;
    static final int MSS = 1400;

    private static final AtomicInteger ID = new AtomicInteger(1);

    private PacketBuilder() { }

    static byte[] tcp(int srcIp, int dstIp, int sport, int dport, int seq, int ack, int flags, int win,
                      boolean mssOpt, byte[] data, int off, int len) {
        int th = mssOpt ? 24 : 20;
        byte[] p = new byte[20 + th + len];
        ipHeader(p, p.length, 6, srcIp, dstIp);
        int t = 20;
        put16(p, t, sport); put16(p, t + 2, dport);
        put32(p, t + 4, seq); put32(p, t + 8, ack);
        p[t + 12] = (byte) ((th / 4) << 4);
        p[t + 13] = (byte) flags;
        put16(p, t + 14, Math.max(0, Math.min(65535, win)));
        if (mssOpt) { p[t + 20] = 2; p[t + 21] = 4; put16(p, t + 22, MSS); }
        if (len > 0) System.arraycopy(data, off, p, t + th, len);
        put16(p, t + 16, l4Checksum(p, srcIp, dstIp, 6, t, th + len));
        return p;
    }

    static byte[] udp(int srcIp, int dstIp, int sport, int dport, byte[] data) {
        int ul = 8 + data.length;
        byte[] p = new byte[20 + ul];
        ipHeader(p, p.length, 17, srcIp, dstIp);
        put16(p, 20, sport); put16(p, 22, dport); put16(p, 24, ul);
        System.arraycopy(data, 0, p, 28, data.length);
        int c = l4Checksum(p, srcIp, dstIp, 17, 20, ul);
        put16(p, 26, c == 0 ? 0xffff : c);
        return p;
    }

    private static void ipHeader(byte[] p, int total, int proto, int src, int dst) {
        p[0] = 0x45;
        put16(p, 2, total);
        put16(p, 4, ID.getAndIncrement() & 0xffff);
        put16(p, 6, 0x4000); // DF
        p[8] = 64;
        p[9] = (byte) proto;
        put32(p, 12, src); put32(p, 16, dst);
        put16(p, 10, checksum(p, 0, 20, 0));
    }

    private static int l4Checksum(byte[] p, int src, int dst, int proto, int off, int len) {
        long sum = (src >>> 16) + (src & 0xffff) + (dst >>> 16) + (dst & 0xffff) + proto + len;
        return checksum(p, off, len, sum);
    }

    static int checksum(byte[] b, int off, int len, long initial) {
        long sum = initial;
        int i = off, end = off + len;
        while (i + 1 < end) { sum += ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff); i += 2; }
        if (i < end) sum += (b[i] & 0xff) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum & 0xffff);
    }

    static void put16(byte[] b, int o, int v) { b[o] = (byte) (v >> 8); b[o + 1] = (byte) v; }
    static void put32(byte[] b, int o, int v) { b[o] = (byte) (v >> 24); b[o + 1] = (byte) (v >> 16); b[o + 2] = (byte) (v >> 8); b[o + 3] = (byte) v; }
    static int get16(byte[] b, int o) { return ((b[o] & 0xff) << 8) | (b[o + 1] & 0xff); }
    static int get32(byte[] b, int o) { return ((b[o] & 0xff) << 24) | ((b[o + 1] & 0xff) << 16) | ((b[o + 2] & 0xff) << 8) | (b[o + 3] & 0xff); }
}
