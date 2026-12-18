package com.fastgithub.core;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/**
 * 本机回环上的 TLS 终结 + 反向代理（对应原版 Kestrel + TlsInvade + HttpReverseProxy）。
 * 用户态 TCP 栈把 443 连接接到这里：先发一个 [2字节长度][域名] 的头，之后是原始 TLS 字节流。
 * 客户端侧用我们签发的证书终结 TLS；上游侧按配置（可不带 SNI）连接真实 IP；中间做纯字节转发，
 * 因此 HTTP/1.1 的任何用法（含 WebSocket、大文件）都无需解析。
 */
public final class MitmServer {
    private final CertService certs;
    private final FastGithubConfig config;
    private final UpstreamConnector upstream;
    private final ExecutorService pool = Net.newPool("mitm");
    private volatile ServerSocket server;

    public MitmServer(CertService certs, FastGithubConfig config, UpstreamConnector upstream) {
        this.certs = certs; this.config = config; this.upstream = upstream;
    }

    public int start() throws IOException {
        final ServerSocket ss = new ServerSocket(0, 128, InetAddress.getLoopbackAddress());
        server = ss;
        Thread t = new Thread(new Runnable() {
            @Override public void run() {
                while (!ss.isClosed()) {
                    try {
                        final Socket s = ss.accept();
                        pool.execute(new Runnable() { @Override public void run() { handle(s); } });
                    } catch (IOException e) {
                        if (!ss.isClosed()) Log.e("MITM accept", e);
                    }
                }
            }
        }, "mitm-accept");
        t.setDaemon(true);
        t.start();
        return ss.getLocalPort();
    }

    public void stop() {
        ServerSocket ss = server;
        if (ss != null) try { ss.close(); } catch (IOException ignored) { }
    }

    public static void writeHeader(OutputStream o, String domain) throws IOException {
        byte[] d = domain.getBytes(StandardCharsets.UTF_8);
        o.write(new byte[]{(byte) (d.length >> 8), (byte) d.length});
        o.write(d);
        o.flush();
    }

    private void handle(Socket s) {
        SSLSocket ssl = null;
        Socket up = null;
        String domain = "?";
        try {
            s.setTcpNoDelay(true);
            s.setSoTimeout(10_000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            byte[] d = new byte[in.readUnsignedShort()];
            in.readFully(d);
            domain = new String(d, StandardCharsets.UTF_8);
            final String dom = domain;
            final DomainConfig cfg = config.match(dom);
            if (cfg == null) { UpstreamConnector.closeQuietly(s); return; }

            // 与客户端握手并行地去连接上游，缩短首包时延
            Future<Socket> upF = null;
            if (!cfg.hasResponse) {
                upF = pool.submit(new Callable<Socket>() {
                    @Override public Socket call() throws Exception { return upstream.connectTls(dom, 443, cfg); }
                });
            }

            SSLContext ctx = certs.serverContext(dom);
            ssl = (SSLSocket) ctx.getSocketFactory().createSocket(s, s.getInetAddress().getHostAddress(), s.getPort(), true);
            ssl.setUseClientMode(false);
            ssl.startHandshake();
            s.setSoTimeout(0);

            if (cfg.hasResponse) {
                respond(ssl, cfg);
                return;
            }
            try {
                up = upF.get(40, TimeUnit.SECONDS);
            } catch (Exception e) {
                Throwable c = e.getCause() != null ? e.getCause() : e;
                Log.w(dom + " 连接上游失败: " + c.getMessage());
                upF.cancel(true);
                return;
            }
            Pipe.run(ssl, up);
            ssl = null; up = null; // 由 Pipe 负责关闭
        } catch (Exception e) {
            // 常见：客户端不信任 CA 导致握手失败，只记录一次摘要
            Log.w(domain + " TLS 终结失败: " + e.getMessage());
        } finally {
            if (ssl != null) UpstreamConnector.closeQuietly(ssl); else UpstreamConnector.closeQuietly(s);
            if (up != null) UpstreamConnector.closeQuietly(up);
        }
    }

    /** 域名配置了固定响应（阻断）。 */
    private static void respond(SSLSocket ssl, DomainConfig cfg) throws IOException {
        InputStream in = ssl.getInputStream();
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0, c;
        ssl.setSoTimeout(5000);
        while (head.size() < 16384 && (c = in.read()) >= 0) {
            head.write(c);
            state = (c == '\r' && (state == 0 || state == 2)) ? state + 1 : (c == '\n' && (state == 1 || state == 3)) ? state + 1 : 0;
            if (state == 4) break;
        }
        byte[] body = cfg.respContent == null ? new byte[0] : cfg.respContent.getBytes(StandardCharsets.UTF_8);
        String h = "HTTP/1.1 " + cfg.respStatus + " X\r\nContent-Type: " + cfg.respContentType
                + "\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n";
        OutputStream out = ssl.getOutputStream();
        out.write(h.getBytes(StandardCharsets.UTF_8));
        out.write(body);
        out.flush();
    }
}
