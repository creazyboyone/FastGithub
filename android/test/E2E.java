import com.fastgithub.core.*;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** 端到端测试台：模拟 GitHub 源站 + 完整引擎，经 stdin/stdout 与 tunbridge.py 交换 TUN 报文。 */
public class E2E {
    static final OutputStream OUT = new BufferedOutputStream(new FileOutputStream(FileDescriptor.out), 1 << 16);

    public static void main(String[] a) throws Exception {
        File dir = new File(a[0]);
        File ready = new File(a[1]);
        String mode = a.length > 2 ? a[2] : "mitm";
        final int loss = a.length > 3 ? Integer.parseInt(a[3]) : 0;
        final Random rnd = new Random(42);
        dir.mkdirs();

        // ---- 假源站：自己的 CA，上游连接器只信任它
        CertService originCa = new CertService(new File(dir, "originca"));
        originCa.ensureCa();
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        ts.setCertificateEntry("origin", (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                .generateCertificate(new FileInputStream(originCa.caCertFile())));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        X509TrustManager trust = (X509TrustManager) tmf.getTrustManagers()[0];
        startTlsOrigin(originCa.serverContext("github.com"));
        startPlainOrigin();
        startFakeDns();

        // ---- 被测系统
        FastGithubConfig cfg = new FastGithubConfig();
        cfg.merge("{\"FastGithub\":{\"FallbackDns\":[\"127.0.0.1:5353\"],\"DomainConfigs\":{"
                + "\"github.com\":{\"TlsSni\":false},"
                + "\"*.github.com\":{\"TlsIgnoreNameMismatch\":true},"
                + "\"sni.github.io\":{\"TlsSni\":true,\"TlsIgnoreNameMismatch\":true},"
                + "\"plain.test\":{},"
                + "\"blocked.test\":{\"Response\":{\"StatusCode\":403,\"ContentValue\":\"blocked!\"}}}}}");
        DnsUpstream dns = new DnsUpstream();
        dns.setForwardServers(Arrays.asList("127.0.0.1:5353"));
        IpPool pool = new IpPool(new IpPool.Resolver() {
            public List<Inet4Address> resolve(String d) throws IOException {
                return Collections.singletonList((Inet4Address) InetAddress.getByName("127.0.0.1"));
            }
        }, true);
        UpstreamConnector up = new UpstreamConnector(pool, trust);
        CertService ca = new CertService(new File(dir, "ca"));
        ca.ensureCa();
        int mitmPort = 0;
        MitmServer mitm = null;
        if (mode.equals("mitm")) {
            mitm = new MitmServer(ca, cfg, up);
            mitmPort = mitm.start();
        }
        VpnEngine engine = new VpnEngine(cfg, dns, pool, new FakeIpMap(new File(dir, "fakeip.txt")), up, mitmPort,
                new VpnEngine.PacketSink() {
                    public void write(byte[] p) throws IOException {
                        if (loss > 0 && rnd.nextInt(100) < loss) return; // 模拟丢包
                        synchronized (OUT) {
                            OUT.write(new byte[]{(byte) (p.length >> 24), (byte) (p.length >> 16), (byte) (p.length >> 8), (byte) p.length});
                            OUT.write(p);
                            OUT.flush();
                        }
                    }
                });
        new FileOutputStream(ready).close();

        DataInputStream in = new DataInputStream(new BufferedInputStream(System.in, 1 << 16));
        byte[] buf = new byte[70000];
        while (true) {
            int n;
            try { n = in.readInt(); } catch (EOFException e) { break; }
            in.readFully(buf, 0, n);
            if (loss > 0 && rnd.nextInt(100) < loss) continue; // 模拟丢包
            engine.onPacket(buf, n);
        }
    }

    // -------------------------------------------------------------- 源站

    static void startTlsOrigin(SSLContext ctx) throws IOException {
        final SSLServerSocket ss = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(443, 128, InetAddress.getByName("127.0.0.1"));
        serve(ss, true);
    }

    static void startPlainOrigin() throws IOException {
        serve(new ServerSocket(80, 128, InetAddress.getByName("127.0.0.1")), false);
    }

    static void serve(final ServerSocket ss, final boolean tls) {
        final ExecutorService ex = Executors.newCachedThreadPool();
        Thread t = new Thread(new Runnable() {
            public void run() {
                while (true) {
                    try {
                        final Socket s = ss.accept();
                        ex.execute(new Runnable() { public void run() { handle(s, tls); } });
                    } catch (IOException e) { return; }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    static void handle(Socket s, boolean tls) {
        try {
            String sni = "none";
            if (tls) {
                SSLSocket ssl = (SSLSocket) s;
                ssl.startHandshake();
                List<SNIServerName> names = ((ExtendedSSLSession) ssl.getSession()).getRequestedServerNames();
                if (!names.isEmpty()) sni = ((SNIHostName) names.get(0)).getAsciiName();
            }
            InputStream in = new BufferedInputStream(s.getInputStream());
            OutputStream out = new BufferedOutputStream(s.getOutputStream(), 1 << 16);
            String line = readLine(in);
            if (line == null) return;
            int clen = 0;
            String h;
            while ((h = readLine(in)) != null && !h.isEmpty()) {
                if (h.toLowerCase().startsWith("content-length:")) clen = Integer.parseInt(h.substring(15).trim());
            }
            if (line.startsWith("GET /big")) {
                int size = 30 * 1024 * 1024;
                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + size + "\r\nConnection: close\r\n\r\n").getBytes());
                byte[] chunk = new byte[65536];
                for (int off = 0; off < size; off += chunk.length) {
                    for (int i = 0; i < chunk.length; i++) chunk[i] = (byte) ((off + i) % 251);
                    out.write(chunk, 0, Math.min(chunk.length, size - off));
                }
            } else if (line.startsWith("POST /echo")) {
                MessageDigest md = MessageDigest.getInstance("MD5");
                byte[] b = new byte[65536];
                int left = clen;
                while (left > 0) {
                    int n = in.read(b, 0, Math.min(b.length, left));
                    if (n < 0) break;
                    md.update(b, 0, n);
                    left -= n;
                }
                StringBuilder sb = new StringBuilder();
                for (byte x : md.digest()) sb.append(String.format("%02x", x));
                byte[] body = sb.toString().getBytes();
                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes());
                out.write(body);
            } else {
                byte[] body = ("hello from origin " + (tls ? "tls" : "plain") + " sni=" + sni).getBytes();
                out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\nConnection: close\r\n\r\n").getBytes());
                out.write(body);
            }
            out.flush();
            s.shutdownOutput();
            try { while (in.read() >= 0) { } } catch (IOException ignored) { }
        } catch (Exception e) {
            // ignore
        } finally {
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    static String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int c;
        while ((c = in.read()) >= 0) {
            if (c == '\n') return sb.toString().replace("\r", "");
            sb.append((char) c);
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    /** 模拟“系统 DNS”：任何 A 查询返回 1.2.3.4。 */
    static void startFakeDns() throws IOException {
        final DatagramSocket ds = new DatagramSocket(5353, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(new Runnable() {
            public void run() {
                byte[] b = new byte[512];
                while (true) {
                    try {
                        DatagramPacket p = new DatagramPacket(b, b.length);
                        ds.receive(p);
                        byte[] req = Arrays.copyOf(b, p.getLength());
                        DnsPacket.Query q = DnsPacket.parseQuery(req, req.length);
                        if (q == null) continue;
                        byte[] r = DnsPacket.buildResponse(req, q, 0, Collections.singletonList(new byte[]{1, 2, 3, 4}), 30);
                        ds.send(new DatagramPacket(r, r.length, p.getSocketAddress()));
                    } catch (IOException e) { return; }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }
}
