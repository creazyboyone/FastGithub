package com.fastgithub.core;

import java.net.InetAddress;
import java.util.Map;
import java.util.regex.Matcher;

/** 单个域名的配置，对应原版 DomainConfig。 */
public final class DomainConfig {
    public boolean tlsSni;
    public String tlsSniPattern;
    public boolean tlsIgnoreNameMismatch;
    public String ipAddress;
    public String destination;
    public boolean hasResponse;
    public int respStatus = 404;
    public String respContentType = "text/plain;charset=utf-8";
    public String respContent;

    public static DomainConfig fromMap(Map<String, Object> m) {
        DomainConfig c = new DomainConfig();
        if (m == null) return c;
        c.tlsSni = Boolean.TRUE.equals(m.get("TlsSni"));
        c.tlsSniPattern = str(m.get("TlsSniPattern"));
        c.tlsIgnoreNameMismatch = Boolean.TRUE.equals(m.get("TlsIgnoreNameMismatch"));
        c.ipAddress = str(m.get("IPAddress"));
        c.destination = str(m.get("Destination"));
        Map<String, Object> r = MiniJson.asMap(m.get("Response"));
        if (r != null) {
            c.hasResponse = true;
            if (r.get("StatusCode") instanceof Number) c.respStatus = ((Number) r.get("StatusCode")).intValue();
            if (str(r.get("ContentType")) != null) c.respContentType = str(r.get("ContentType"));
            c.respContent = str(r.get("ContentValue"));
        }
        return c;
    }

    private static String str(Object o) { return o instanceof String && !((String) o).isEmpty() ? (String) o : null; }

    /** 计算发给上游的 SNI。空串表示不发送 SNI。 */
    public String sniFor(String domain, InetAddress ip) {
        if (!tlsSni) return "";
        String v = tlsSniPattern == null ? "@domain" : tlsSniPattern;
        v = v.replaceAll("(?i)@domain", Matcher.quoteReplacement(domain));
        v = v.replaceAll("(?i)@ipaddress", Matcher.quoteReplacement(ip.getHostAddress()));
        v = v.replaceAll("(?i)@random", String.valueOf(System.nanoTime() & 0x7fffffffL));
        return v;
    }
}
