package com.fastgithub.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import com.fastgithub.core.CertService;
import com.fastgithub.core.DnsUpstream;
import com.fastgithub.core.FakeIpMap;
import com.fastgithub.core.FastGithubConfig;
import com.fastgithub.core.IpPool;
import com.fastgithub.core.Log;
import com.fastgithub.core.MitmServer;
import com.fastgithub.core.UpstreamConnector;
import com.fastgithub.core.VpnEngine;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * VPN 服务：建立 TUN，只把 “DNS 服务器地址” 和 “假 IP 段” 路由进来，其它流量不受影响。
 * 对应原版的 WinDivert 拦截层 + 主机服务。
 */
public class FastGithubVpnService extends VpnService {
    static final String ACTION_START = "com.fastgithub.android.START";
    static final String ACTION_STOP = "com.fastgithub.android.STOP";
    private static final String CHANNEL = "fastgithub";
    private static final int NOTIF_ID = 1;

    static volatile boolean running = false;
    static volatile String lastError = null;

    private ParcelFileDescriptor tun;
    private VpnEngine engine;
    private MitmServer mitm;
    private Thread worker;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopVpn();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (running || worker != null) return START_NOT_STICKY;
        showForeground();
        lastError = null;
        worker = new Thread(new Runnable() {
            @Override public void run() { runVpn(); }
        }, "vpn-main");
        worker.start();
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() { // 用户在系统里关闭或被其它 VPN 取代
        stopVpn();
        stopSelf();
    }

    @Override public void onDestroy() {
        stopVpn();
        super.onDestroy();
    }

    // ------------------------------------------------------------------ 启动

    private void runVpn() {
        try {
            Log.setSink(LogBuffer.INSTANCE);
            Settings st = new Settings(this);
            boolean mitmMode = Settings.MODE_MITM.equals(st.mode());
            FastGithubConfig cfg = loadConfig(st);
            Log.i("已加载 " + cfg.size() + " 条域名规则，模式：" + (mitmMode ? "完整(去SNI+证书)" : "直通(仅优选IP)"));
            if (!cfg.skippedPatterns().isEmpty()) {
                Log.w("以下规则需要改写 URL（Destination），安卓版不支持，已忽略: " + cfg.skippedPatterns());
            }

            List<String> forward = systemDns();
            DnsUpstream dns = new DnsUpstream();
            dns.setResolveServers(cfg.fallbackDns().isEmpty() ? defaultFallback() : cfg.fallbackDns());
            dns.setForwardServers(forward);
            IpPool pool = new IpPool(dns);
            UpstreamConnector up = new UpstreamConnector(pool, null);

            int mitmPort = 0;
            FakeIpMap fake = null;
            if (mitmMode) {
                CertService certs = new CertService(new File(getFilesDir(), "cert"));
                if (certs.ensureCa()) Log.i("已生成新的 CA 证书，请导出并安装后再使用");
                mitm = new MitmServer(certs, cfg, up);
                mitmPort = mitm.start();
                fake = new FakeIpMap(new File(getFilesDir(), "fakeip.txt"));
            }

            Builder b = new Builder()
                    .setSession("FastGithub")
                    .setMtu(1500)
                    .addAddress(VpnEngine.TUN_ADDR, 24)
                    .addDnsServer(VpnEngine.DNS_ADDR)
                    .addRoute(VpnEngine.DNS_ADDR, 32);
            if (mitmMode) b.addRoute(VpnEngine.FAKE_NET, VpnEngine.FAKE_PREFIX);
            applyAppFilter(b, st);

            ParcelFileDescriptor pfd = b.establish();
            if (pfd == null) throw new IOException("无法建立 VPN（未授权或被其它 VPN 占用）");
            tun = pfd;

            final FileOutputStream out = new FileOutputStream(pfd.getFileDescriptor());
            engine = new VpnEngine(cfg, dns, pool, fake, up, mitmPort, new VpnEngine.PacketSink() {
                @Override public void write(byte[] p) throws IOException {
                    synchronized (out) { out.write(p, 0, p.length); }
                }
            });
            running = true;
            Log.i("VPN 已启动");

            FileInputStream in = new FileInputStream(pfd.getFileDescriptor());
            byte[] buf = new byte[32768];
            while (running) {
                int n = in.read(buf);
                if (n < 0) break;
                if (n > 0) engine.onPacket(buf, n);
            }
        } catch (Throwable t) {
            if (running || lastError == null) {
                lastError = String.valueOf(t.getMessage() != null ? t.getMessage() : t);
                Log.e("VPN 异常", t);
            }
        } finally {
            boolean wasRunning = running;
            stopVpn();
            if (!wasRunning || lastError != null) stopSelf();
        }
    }

    private void applyAppFilter(Builder b, Settings st) {
        java.util.Set<String> apps = st.apps();
        try {
            if (apps.isEmpty()) {
                b.addDisallowedApplication(getPackageName()); // 自己的上游连接不能再进 VPN，否则死循环
            } else {
                apps.remove(getPackageName());
                int n = 0;
                for (String a : apps) {
                    try { b.addAllowedApplication(a); n++; } catch (PackageManager.NameNotFoundException ignored) { }
                }
                if (n == 0) b.addDisallowedApplication(getPackageName());
                else Log.i("仅对 " + n + " 个所选应用生效");
            }
        } catch (PackageManager.NameNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ 停止

    private synchronized void stopVpn() {
        running = false;
        if (engine != null) { engine.shutdown(); engine = null; }
        if (mitm != null) { mitm.stop(); mitm = null; }
        if (tun != null) { try { tun.close(); } catch (IOException ignored) { } tun = null; }
        worker = null;
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE); else stopForeground(true);
        Log.i("VPN 已停止");
    }

    // ------------------------------------------------------------------ 配置 / DNS

    private FastGithubConfig loadConfig(Settings st) throws IOException {
        FastGithubConfig cfg = new FastGithubConfig();
        cfg.merge(readAsset("appsettings.json"));
        for (String g : st.groups()) {
            try { cfg.merge(readAsset("appsettings/appsettings." + g + ".json")); }
            catch (IOException e) { Log.w("找不到规则组 " + g); }
        }
        String custom = st.customJson().trim();
        if (!custom.isEmpty()) {
            try { cfg.merge(custom); } catch (RuntimeException e) { Log.w("自定义配置无效，已忽略: " + e.getMessage()); }
        }
        return cfg;
    }

    private String readAsset(String name) throws IOException {
        InputStream in = getAssets().open(name);
        try {
            ByteArrayOutputStream o = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) > 0) o.write(b, 0, n);
            return new String(o.toByteArray(), StandardCharsets.UTF_8);
        } finally { in.close(); }
    }

    private static List<String> defaultFallback() {
        List<String> l = new ArrayList<String>();
        l.add("8.8.8.8:53"); l.add("119.29.29.29:53"); l.add("114.114.114.114:53");
        return l;
    }

    /** 底层网络（非 VPN）正在使用的 DNS，用于转发未命中域名的查询。必须在 establish() 之前调用。 */
    private List<String> systemDns() {
        List<String> r = new ArrayList<String>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c == null || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp == null) continue;
                for (InetAddress a : lp.getDnsServers()) {
                    if (a instanceof java.net.Inet6Address && (a.isLinkLocalAddress() || a.isSiteLocalAddress())) continue;
                    String s = a.getHostAddress();
                    if (!r.contains(s)) r.add(s);
                }
            }
        } catch (RuntimeException e) {
            Log.w("读取系统 DNS 失败: " + e.getMessage());
        }
        for (String s : new String[]{"223.5.5.5", "119.29.29.29"}) if (!r.contains(s)) r.add(s);
        Log.i("未命中域名将转发到: " + r);
        return r;
    }

    // ------------------------------------------------------------------ 通知

    private void showForeground() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(CHANNEL, "FastGithub", NotificationManager.IMPORTANCE_LOW));
        }
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, FastGithubVpnService.class).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE);
        Notification n = new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle("FastGithub 运行中")
                .setContentText("正在加速 GitHub 访问")
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(null, "停止", stop).build())
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(NOTIF_ID, n);
    }
}
