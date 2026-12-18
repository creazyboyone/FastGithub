package com.fastgithub.core;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * 连接真实上游（对应原版 HttpClientHandler.ConnectCallback）：
 * 逐个尝试优选 IP；TLS 时按配置发送/不发送 SNI，并自行校验证书域名。
 */
public final class UpstreamConnector {
    private static final int CONNECT_TIMEOUT = 10_000;

    private final IpPool pool;
    private final X509TrustManager trust; // 为 null 则使用系统信任库
    private final ConcurrentHashMap<String, SSLContext> contexts = new ConcurrentHashMap<String, SSLContext>();

    public UpstreamConnector(IpPool pool, X509TrustManager trustOverride) {
        this.pool = pool;
        this.trust = trustOverride != null ? trustOverride : systemTrust();
    }

    private static X509TrustManager systemTrust() {
        try {
            TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            f.init((KeyStore) null);
            for (TrustManager t : f.getTrustManagers()) if (t instanceof X509TrustManager) return (X509TrustManager) t;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        throw new IllegalStateException("找不到系统信任库");
    }

    public Socket connectPlain(String domain, int port, DomainConfig cfg) throws IOException {
        IOException last = null;
        List<InetAddress> addrs = pool.get(domain, port, cfg);
        if (addrs.isEmpty()) throw new IOException("无法解析 " + domain);
        for (InetAddress a : addrs) {
            Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(a, port), CONNECT_TIMEOUT);
                s.setTcpNoDelay(true);
                return s;
            } catch (IOException e) {
                last = e;
                closeQuietly(s);
            }
        }
        throw new IOException(domain + ":" + port + " 所有 IP 均连接失败: " + last);
    }

    public Socket connectTls(String domain, int port, DomainConfig cfg) throws IOException {
        IOException last = null;
        List<InetAddress> addrs = pool.get(domain, port, cfg);
        if (addrs.isEmpty()) throw new IOException("无法解析 " + domain);
        SSLContext ctx = context(domain, cfg.tlsIgnoreNameMismatch);
        for (InetAddress a : addrs) {
            Socket raw = new Socket();
            try {
                raw.connect(new InetSocketAddress(a, port), CONNECT_TIMEOUT);
                raw.setTcpNoDelay(true);
                String sni = cfg.sniFor(domain, a);
                // 传 IP 字面量作为 host 时 JSSE 不会发送 SNI
                String host = sni.isEmpty() ? a.getHostAddress() : sni;
                SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
                ssl.setUseClientMode(true);
                ssl.setSoTimeout(CONNECT_TIMEOUT);
                ssl.startHandshake();
                ssl.setSoTimeout(0);
                return ssl;
            } catch (IOException e) {
                last = e;
                closeQuietly(raw);
            }
        }
        throw new IOException(domain + ":" + port + " TLS 连接失败: " + last);
    }

    private SSLContext context(final String domain, final boolean ignoreMismatch) throws IOException {
        String key = domain + "|" + ignoreMismatch;
        SSLContext c = contexts.get(key);
        if (c != null) return c;
        try {
            c = SSLContext.getInstance("TLS");
            c.init(null, new TrustManager[]{new NameCheckingTrust(trust, domain, ignoreMismatch)}, null);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
        contexts.put(key, c);
        return c;
    }

    static void closeQuietly(Socket s) {
        try { s.close(); } catch (IOException ignored) { }
    }

    /** 证书链用系统信任库校验；域名在 SAN 中手动比对（因为 SNI 可能被改写或省略）。 */
    static final class NameCheckingTrust implements X509TrustManager {
        private final X509TrustManager delegate;
        private final String domain;
        private final boolean ignoreMismatch;

        NameCheckingTrust(X509TrustManager d, String domain, boolean ignore) {
            this.delegate = d; this.domain = domain.toLowerCase(java.util.Locale.ROOT); this.ignoreMismatch = ignore;
        }

        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkClientTrusted(chain, authType);
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
            if (ignoreMismatch) return;
            for (String n : dnsNames(chain[0])) if (matches(n, domain)) return;
            throw new CertificateException("证书域名与 " + domain + " 不匹配");
        }

        @Override public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }

        static List<String> dnsNames(X509Certificate c) {
            List<String> r = new ArrayList<String>();
            try {
                Collection<List<?>> san = c.getSubjectAlternativeNames();
                if (san != null) for (List<?> e : san) if (((Integer) e.get(0)) == 2) r.add(((String) e.get(1)).toLowerCase(java.util.Locale.ROOT));
            } catch (Exception ignored) { }
            return r;
        }

        static boolean matches(String dnsName, String domain) {
            if (dnsName.equals(domain)) return true;
            return dnsName.startsWith("*") && domain.endsWith(dnsName.substring(1));
        }
    }
}
