package com.fastgithub.core;

import java.io.ByteArrayOutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** 只实现本项目需要的 DNS 报文编解码。 */
public final class DnsPacket {
    public static final int TYPE_A = 1;

    public static final class Query {
        public int id, flags, type, qclass, qEnd;
        public String name;
    }

    private DnsPacket() { }

    static int u16(byte[] b, int o) { return ((b[o] & 0xff) << 8) | (b[o + 1] & 0xff); }

    /** 解析请求，不是标准查询则返回 null。 */
    public static Query parseQuery(byte[] b, int len) {
        if (len < 12) return null;
        int flags = u16(b, 2);
        if ((flags & 0x8000) != 0 || ((flags >> 11) & 0xf) != 0) return null;
        if (u16(b, 4) < 1) return null;
        int[] pos = {12};
        String name = readName(b, len, pos);
        if (name == null || pos[0] + 4 > len) return null;
        Query q = new Query();
        q.id = u16(b, 0);
        q.flags = flags;
        q.name = name;
        q.type = u16(b, pos[0]);
        q.qclass = u16(b, pos[0] + 2);
        q.qEnd = pos[0] + 4;
        return q;
    }

    /** 读取域名（支持压缩指针）。pos[0] 返回名称在原位置之后的偏移。 */
    static String readName(byte[] b, int len, int[] pos) {
        StringBuilder sb = new StringBuilder();
        int p = pos[0];
        int end = -1;
        int jumps = 0;
        while (true) {
            if (p >= len) return null;
            int l = b[p] & 0xff;
            if (l == 0) { p++; break; }
            if ((l & 0xc0) == 0xc0) {
                if (p + 1 >= len || ++jumps > 16) return null;
                if (end < 0) end = p + 2;
                p = ((l & 0x3f) << 8) | (b[p + 1] & 0xff);
                continue;
            }
            if ((l & 0xc0) != 0 || p + 1 + l > len) return null;
            if (sb.length() > 0) sb.append('.');
            sb.append(new String(b, p + 1, l, StandardCharsets.ISO_8859_1));
            p += 1 + l;
        }
        pos[0] = end >= 0 ? end : p;
        return sb.toString();
    }

    /** 构造响应：rcode + 若干 IPv4 应答（addrs 可为空）。 */
    public static byte[] buildResponse(byte[] req, Query q, int rcode, List<byte[]> addrs, int ttl) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        int n = addrs == null ? 0 : addrs.size();
        put16(o, q.id);
        put16(o, 0x8000 | (q.flags & 0x0100) | 0x0080 | (rcode & 0xf));
        put16(o, 1); put16(o, n); put16(o, 0); put16(o, 0);
        o.write(req, 12, q.qEnd - 12);
        for (int i = 0; i < n; i++) {
            put16(o, 0xc00c); put16(o, TYPE_A); put16(o, 1);
            put16(o, (ttl >>> 16) & 0xffff); put16(o, ttl & 0xffff);
            put16(o, 4);
            o.write(addrs.get(i), 0, 4);
        }
        return o.toByteArray();
    }

    public static byte[] buildQuery(String name, int type, int id) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        put16(o, id); put16(o, 0x0100); put16(o, 1); put16(o, 0); put16(o, 0); put16(o, 0);
        for (String label : name.split("\\.")) {
            byte[] lb = label.getBytes(StandardCharsets.ISO_8859_1);
            o.write(lb.length);
            o.write(lb, 0, lb.length);
        }
        o.write(0);
        put16(o, type); put16(o, 1);
        return o.toByteArray();
    }

    /** 提取响应中的 A 记录；响应码非 0 或报文损坏时返回空列表。 */
    public static List<Inet4Address> parseA(byte[] b, int len) {
        List<Inet4Address> r = new ArrayList<Inet4Address>();
        try {
            if (len < 12 || (b[3] & 0x0f) != 0) return r;
            int qd = u16(b, 4), an = u16(b, 6);
            int[] pos = {12};
            for (int i = 0; i < qd; i++) {
                if (readName(b, len, pos) == null) return r;
                pos[0] += 4;
            }
            for (int i = 0; i < an; i++) {
                if (readName(b, len, pos) == null || pos[0] + 10 > len) return r;
                int type = u16(b, pos[0]);
                int rdlen = u16(b, pos[0] + 8);
                int rd = pos[0] + 10;
                if (rd + rdlen > len) return r;
                if (type == TYPE_A && rdlen == 4) {
                    r.add((Inet4Address) InetAddress.getByAddress(new byte[]{b[rd], b[rd + 1], b[rd + 2], b[rd + 3]}));
                }
                pos[0] = rd + rdlen;
            }
        } catch (Exception ignored) { }
        return r;
    }

    private static void put16(ByteArrayOutputStream o, int v) { o.write((v >> 8) & 0xff); o.write(v & 0xff); }
}
