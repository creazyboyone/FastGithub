package com.fastgithub.core;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Date;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * CA 与服务器证书（对应原版 CertService + CertGenerator）。
 * CA：RSA-2048 自签，10 年；叶子证书：EC P-256（所有域名共用一对密钥，签发很快），1 年。
 */
public final class CertService {
    private static final String SHA256_RSA = "1.2.840.113549.1.1.11";
    private static final char[] PW = "fastgithub".toCharArray();

    private final File dir;
    private final SecureRandom rnd = new SecureRandom();
    private PrivateKey caKey;
    private X509Certificate caCert;
    private byte[] caSki;
    private KeyPair leafKeys;

    private static final class Ctx { final SSLContext ctx; final long created = System.currentTimeMillis(); Ctx(SSLContext c) { ctx = c; } }
    private final ConcurrentHashMap<String, Ctx> cache = new ConcurrentHashMap<String, Ctx>();

    public CertService(File dir) { this.dir = dir; }

    public File caCertFile() { return new File(dir, "fastgithub.crt"); }
    private File caKeyFile() { return new File(dir, "fastgithub.key"); }

    /** 保证 CA 已加载；首次调用会生成。返回是否新生成。 */
    public synchronized boolean ensureCa() throws IOException, GeneralSecurityException {
        if (caCert != null) return false;
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("无法创建目录 " + dir);
        boolean created = false;
        if (!caCertFile().isFile() || !caKeyFile().isFile()) {
            createCa();
            created = true;
        } else {
            byte[] pem = readAll(caCertFile());
            caCert = parsePem(pem);
            caKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(readAll(caKeyFile())));
            caSki = ski(caCert.getPublicKey().getEncoded());
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        leafKeys = g.generateKeyPair();
        return created;
    }

    public byte[] caCertDer() throws GeneralSecurityException { return caCert.getEncoded(); }

    private void createCa() throws IOException, GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        long now = System.currentTimeMillis();
        byte[] spki = kp.getPublic().getEncoded();
        byte[] sk = ski(spki);
        byte[] subject = Der.name("FastGithub");
        byte[] exts = Der.seq(
                Der.ext("2.5.29.19", true, Der.seq(Der.bool(true))),
                Der.ext("2.5.29.15", true, Der.bitString(new byte[]{0x06}, 1)),
                Der.ext("2.5.29.14", false, Der.octets(sk)));
        byte[] der = sign(kp.getPrivate(), subject, subject, spki, new Date(now - 86_400_000L),
                new Date(now + 3650L * 86_400_000L), exts);
        caCert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
        caKey = kp.getPrivate();
        caSki = sk;
        write(caKeyFile(), caKey.getEncoded());
        write(caCertFile(), toPem(der).getBytes(StandardCharsets.US_ASCII));
    }

    /** 为域名签发叶子证书并返回仅含该证书的服务端 SSLContext（带缓存）。 */
    public SSLContext serverContext(String domain) throws GeneralSecurityException {
        Ctx c = cache.get(domain);
        if (c != null && System.currentTimeMillis() - c.created < 300L * 86_400_000L) return c.ctx;
        long now = System.currentTimeMillis();
        byte[] spki = leafKeys.getPublic().getEncoded();
        byte[] san = Der.seq(Der.tlv(0x82, domain.getBytes(StandardCharsets.US_ASCII)));
        byte[] exts = Der.seq(
                Der.ext("2.5.29.19", true, Der.seq()),
                Der.ext("2.5.29.15", true, Der.bitString(new byte[]{(byte) 0x80}, 7)),
                Der.ext("2.5.29.37", false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))),
                Der.ext("2.5.29.17", false, san),
                Der.ext("2.5.29.14", false, Der.octets(ski(spki))),
                Der.ext("2.5.29.35", false, Der.seq(Der.tlv(0x80, caSki))));
        // 签发时间不得早于 CA 的 notBefore、不得晚于 notAfter
        byte[] der = sign(caKey, Der.name("FastGithub"), Der.name(domain), spki,
                new Date(now - 86_400_000L), new Date(now + 365L * 86_400_000L), exts);
        X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));

        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        try { ks.load(null, null); } catch (IOException e) { throw new GeneralSecurityException(e); }
        ks.setKeyEntry("k", leafKeys.getPrivate(), PW, new java.security.cert.Certificate[]{leaf, caCert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, PW);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        cache.put(domain, new Ctx(ctx));
        return ctx;
    }

    private byte[] sign(PrivateKey signer, byte[] issuer, byte[] subject, byte[] spki, Date from, Date to, byte[] exts)
            throws GeneralSecurityException {
        byte[] serial = new byte[8];
        rnd.nextBytes(serial);
        serial[0] &= 0x7f;
        serial[0] |= 0x40; // 保证为正且长度固定
        byte[] algId = Der.seq(Der.oid(SHA256_RSA), Der.nul());
        byte[] tbs = Der.seq(
                Der.ctx(0, Der.integer(2)),
                Der.integer(new BigInteger(serial)),
                algId, issuer,
                Der.seq(Der.utcTime(from), Der.utcTime(to)),
                subject, spki,
                Der.ctx(3, exts));
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(signer);
        s.update(tbs);
        return Der.seq(tbs, algId, Der.bitString(s.sign(), 0));
    }

    private static byte[] ski(byte[] spki) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-1").digest(spki);
    }

    private static X509Certificate parsePem(byte[] pem) throws GeneralSecurityException {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(pem));
    }

    static String toPem(byte[] der) {
        String b64 = java.util.Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder("-----BEGIN CERTIFICATE-----\n");
        for (int i = 0; i < b64.length(); i += 64) sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        return sb.append("-----END CERTIFICATE-----\n").toString();
    }

    private static byte[] readAll(File f) throws IOException {
        java.io.FileInputStream in = new java.io.FileInputStream(f);
        try {
            java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
            byte[] b = new byte[4096]; int n;
            while ((n = in.read(b)) > 0) o.write(b, 0, n);
            return o.toByteArray();
        } finally { in.close(); }
    }

    private static void write(File f, byte[] b) throws IOException {
        FileOutputStream o = new FileOutputStream(f);
        try { o.write(b); } finally { o.close(); }
    }
}
