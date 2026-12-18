package com.fastgithub.core;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.TimeZone;

/** 构造 X.509 所需的最小 DER 编码工具（避免引入 BouncyCastle）。 */
final class Der {
    private Der() { }

    static byte[] tlv(int tag, byte[]... parts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] p : parts) body.write(p, 0, p.length);
        byte[] c = body.toByteArray();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(tag);
        if (c.length < 128) {
            o.write(c.length);
        } else if (c.length < 256) {
            o.write(0x81); o.write(c.length);
        } else if (c.length < 65536) {
            o.write(0x82); o.write(c.length >> 8); o.write(c.length & 0xff);
        } else {
            o.write(0x83); o.write(c.length >> 16); o.write((c.length >> 8) & 0xff); o.write(c.length & 0xff);
        }
        o.write(c, 0, c.length);
        return o.toByteArray();
    }

    static byte[] seq(byte[]... p) { return tlv(0x30, p); }
    static byte[] set(byte[]... p) { return tlv(0x31, p); }
    static byte[] octets(byte[] b) { return tlv(0x04, b); }
    static byte[] utf8(String s) { return tlv(0x0c, s.getBytes(StandardCharsets.UTF_8)); }
    static byte[] ia5(String s) { return tlv(0x16, s.getBytes(StandardCharsets.US_ASCII)); }
    static byte[] bool(boolean v) { return tlv(0x01, new byte[]{(byte) (v ? 0xff : 0)}); }
    static byte[] integer(BigInteger v) { return tlv(0x02, v.toByteArray()); }
    static byte[] integer(int v) { return integer(BigInteger.valueOf(v)); }
    static byte[] nul() { return new byte[]{0x05, 0x00}; }
    static byte[] ctx(int n, byte[]... p) { return tlv(0xa0 | n, p); }

    static byte[] bitString(byte[] b, int unused) {
        byte[] c = new byte[b.length + 1];
        c[0] = (byte) unused;
        System.arraycopy(b, 0, c, 1, b.length);
        return tlv(0x03, c);
    }

    static byte[] oid(String dotted) {
        String[] a = dotted.split("\\.");
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(Integer.parseInt(a[0]) * 40 + Integer.parseInt(a[1]));
        for (int i = 2; i < a.length; i++) {
            long v = Long.parseLong(a[i]);
            int n = 1;
            for (long t = v >> 7; t > 0; t >>= 7) n++;
            for (int k = n - 1; k >= 0; k--) {
                int b = (int) ((v >> (7 * k)) & 0x7f);
                o.write(k > 0 ? (b | 0x80) : b);
            }
        }
        return tlv(0x06, o.toByteArray());
    }

    static byte[] utcTime(Date d) {
        SimpleDateFormat f = new SimpleDateFormat("yyMMddHHmmss'Z'");
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return tlv(0x17, f.format(d).getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] name(String cn) {
        return seq(set(seq(oid("2.5.4.3"), utf8(cn))));
    }

    static byte[] ext(String oid, boolean critical, byte[] value) {
        return critical ? seq(oid(oid), bool(true), octets(value)) : seq(oid(oid), octets(value));
    }
}
