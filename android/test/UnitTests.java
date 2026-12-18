import com.fastgithub.core.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 无需 JUnit 的单元测试。用法: java UnitTests <assets 目录> */
public class UnitTests {
    static int pass, fail;

    static void check(String name, Object actual, Object expected) {
        if (Objects.equals(actual, expected)) { pass++; System.out.println("  PASS  " + name); }
        else { fail++; System.out.println("  FAIL  " + name + "  期望[" + expected + "] 实际[" + actual + "]"); }
    }

    public static void main(String[] a) throws Exception {
        File assets = new File(a[0]);

        // ---- 用原版 appsettings 加载全部配置
        FastGithubConfig cfg = new FastGithubConfig();
        cfg.merge(read(new File(assets, "appsettings.json")));
        File[] groups = new File(assets, "appsettings").listFiles();
        Arrays.sort(groups);
        for (File g : groups) cfg.merge(read(g));
        check("原版 appsettings.json 的 FallbackDns", cfg.fallbackDns(), Arrays.asList("8.8.8.8:53", "119.29.29.29:53", "114.114.114.114:53"));
        check("无法实现的 Destination 条目被跳过", new TreeSet<String>(cfg.skippedPatterns()),
                new TreeSet<String>(Arrays.asList("cdn.bootcss.com", "ajax.googleapis.com", "fonts.googleapis.com",
                        "themes.googleusercontent.com", "fonts.gstatic.com", "az764295.vo.msecnd.net")));
        check("示范域名 *.fastgithub.com 不生效", cfg.match("a.fastgithub.com"), null);

        // ---- 匹配语义（与原版 DomainPattern 一致：* 不跨 .）
        check("github.com 精确匹配且 TlsSni=false", cfg.match("github.com").tlsSni, false);
        check("api.github.com 优先于 *.github.com", cfg.match("api.github.com").tlsIgnoreNameMismatch, false);
        check("raw.github.com 命中 *.github.com", cfg.match("raw.github.com").tlsIgnoreNameMismatch, true);
        check("a.b.github.com 不命中 *.github.com", cfg.match("a.b.github.com"), null);
        check("大小写不敏感", cfg.match("GitHub.COM") != null, true);
        check("末尾点号", cfg.match("github.com.") != null, true);
        check("raw.githubusercontent.com", cfg.match("raw.githubusercontent.com").tlsIgnoreNameMismatch, true);
        check("vscode-auth.github.com 发送 SNI", cfg.match("vscode-auth.github.com").tlsSni, true);
        check("a.b.azure.com 命中 *.*.azure.com", cfg.match("a.b.azure.com").tlsSni, true);
        check("无关域名", cfg.match("example.org"), null);
        check("githubxcom 不被点号误匹配", cfg.match("githubxcom"), null);

        // ---- SNI 表达式
        DomainConfig d = new DomainConfig();
        d.tlsSni = true; d.tlsSniPattern = "x-@domain-@ipaddress";
        check("SNI 表达式替换", d.sniFor("a.com", java.net.InetAddress.getByName("1.2.3.4")), "x-a.com-1.2.3.4");
        d.tlsSni = false;
        check("TlsSni=false 不发 SNI", d.sniFor("a.com", java.net.InetAddress.getByName("1.2.3.4")), "");

        // ---- JSON 容错
        Map<String, Object> m = MiniJson.asMap(MiniJson.parse("\uFEFF{ /* c */ \"a\": [1, 2,], // x\n \"b\": \"\\u4e2d\\n\" }"));
        check("JSON 注释/尾逗号/BOM/转义", m.get("a").toString() + m.get("b"), "[1.0, 2.0]中\n");

        // ---- DNS 编解码
        byte[] q = DnsPacket.buildQuery("www.github.com", 1, 0x1234);
        DnsPacket.Query pq = DnsPacket.parseQuery(q, q.length);
        check("DNS 查询往返", pq.name + "/" + pq.type + "/" + pq.id, "www.github.com/1/4660");
        byte[] r = DnsPacket.buildResponse(q, pq, 0, Arrays.asList(new byte[]{1, 2, 3, 4}, new byte[]{5, 6, 7, 8}), 60);
        check("DNS 应答解析 A 记录", DnsPacket.parseA(r, r.length).toString(), "[/1.2.3.4, /5.6.7.8]");
        check("乱码报文不崩溃", DnsPacket.parseQuery(new byte[]{1, 2, 3}, 3), null);
        byte[] bad = q.clone(); bad[12] = (byte) 0xc0; bad[13] = 12; // 指针自环
        check("压缩指针自环被拒绝", DnsPacket.parseQuery(bad, bad.length), null);

        // ---- 假 IP 映射
        File f = File.createTempFile("fake", ".txt"); f.delete();
        FakeIpMap fm = new FakeIpMap(f);
        int i1 = fm.allocate("a.com"), i2 = fm.allocate("b.com");
        check("假IP 递增且在 198.18/15", FakeIpMap.inRange(i1) && i2 == i1 + 1, true);
        FakeIpMap fm2 = new FakeIpMap(f);
        check("假IP 映射重启后保持", fm2.lookup(i2) + "/" + fm2.allocate("a.com"), "b.com/" + i1);
        check("范围外/未分配", fm2.lookup(FakeIpMap.BASE + 99) + "" + FakeIpMap.inRange(0x01020304), "nullfalse");
        f.delete();

        // ---- 证书：CA 持久化 + 叶子证书由 CA 签发
        File dir = Files.createTempDirectory("ca").toFile();
        CertService cs = new CertService(dir);
        check("首次生成 CA", cs.ensureCa(), true);
        CertService cs2 = new CertService(dir);
        check("再次加载 CA 不重新生成", cs2.ensureCa(), false);
        check("加载后可签发叶子", cs2.serverContext("github.com") != null, true);
        String pem = new String(Files.readAllBytes(cs.caCertFile().toPath()), StandardCharsets.US_ASCII);
        check("CA 为 PEM", pem.startsWith("-----BEGIN CERTIFICATE-----"), true);

        System.out.println("\n通过 " + pass + "  失败 " + fail);
        System.exit(fail == 0 ? 0 : 1);
    }

    static String read(File f) throws IOException { return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8); }
}
