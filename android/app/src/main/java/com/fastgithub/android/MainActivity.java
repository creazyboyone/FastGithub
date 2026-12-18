package com.fastgithub.android;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.fastgithub.core.CertService;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** 单页界面：启停、模式、规则组、CA 导出、应用范围、自定义配置、日志。 */
public class MainActivity extends Activity {
    private static final int REQ_VPN = 1, REQ_EXPORT = 2, REQ_NOTIF = 3;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private Settings st;
    private TextView status, logView, appsSummary;
    private Button toggle;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            boolean on = FastGithubVpnService.running;
            String err = FastGithubVpnService.lastError;
            status.setText(on ? "● 运行中" : (err != null ? "● 已停止：" + err : "○ 未运行"));
            toggle.setText(on ? "停止" : "启动");
            logView.setText(LogBuffer.INSTANCE.snapshot());
            ui.postDelayed(this, 1000);
        }
    };

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        st = new Settings(this);
        com.fastgithub.core.Log.setSink(LogBuffer.INSTANCE);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = dp(16);
        root.setPadding(p, p, p, p);
        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);

        TextView title = text("FastGithub for Android", 22, true);
        root.addView(title);
        root.addView(text("通过本地 VPN 通道劫持 DNS，并为 GitHub 等域名选择最快的真实 IP；完整模式下还会去除 SNI 以绕过基于 SNI 的阻断。", 13, false));

        status = text("", 16, true);
        status.setPadding(0, dp(12), 0, dp(4));
        root.addView(status);
        toggle = new Button(this);
        toggle.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onToggle(); }
        });
        root.addView(toggle);

        // ---- 模式
        root.addView(section("工作模式（重启 VPN 后生效）"));
        RadioGroup rg = new RadioGroup(this);
        final RadioButton full = new RadioButton(this);
        full.setText("完整模式：去 SNI + 证书替换（需安装 CA，仅浏览器等信任用户证书的应用可用）");
        final RadioButton direct = new RadioButton(this);
        direct.setText("直通模式：只返回优选 IP，不需要证书，所有应用可用，但不能去 SNI");
        rg.addView(full); rg.addView(direct);
        (Settings.MODE_MITM.equals(st.mode()) ? full : direct).setChecked(true);
        rg.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(RadioGroup g, int id) {
                st.setMode(full.isChecked() ? Settings.MODE_MITM : Settings.MODE_DIRECT);
            }
        });
        root.addView(rg);

        // ---- 规则组
        root.addView(section("规则组"));
        try {
            String[] files = getAssets().list("appsettings");
            Set<String> names = new TreeSet<String>();
            if (files != null) for (String f : files) {
                if (f.startsWith("appsettings.") && f.endsWith(".json")) names.add(f.substring(12, f.length() - 5));
            }
            final Set<String> on = st.groups();
            for (final String n : names) {
                CheckBox cb = new CheckBox(this);
                cb.setText(n);
                cb.setChecked(on.contains(n));
                cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
                    @Override public void onCheckedChanged(CompoundButton v, boolean c) {
                        if (c) on.add(n); else on.remove(n);
                        st.setGroups(on);
                    }
                });
                root.addView(cb);
            }
        } catch (IOException ignored) { }

        // ---- CA
        root.addView(section("CA 证书（完整模式必需）"));
        Button export = new Button(this);
        export.setText("1. 导出 CA 证书");
        export.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { exportCa(); }
        });
        Button sec = new Button(this);
        sec.setText("2. 打开系统安全设置（安装 CA 证书）");
        sec.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                try { startActivity(new Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS)); }
                catch (RuntimeException e) { toast("无法打开设置"); }
            }
        });
        root.addView(export); root.addView(sec);
        root.addView(text("路径通常为：设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书，选择刚导出的 fastgithub.crt。", 12, false));

        // ---- 应用范围
        root.addView(section("生效应用"));
        appsSummary = text("", 13, false);
        root.addView(appsSummary);
        Button apps = new Button(this);
        apps.setText("选择应用（不选 = 全部）");
        apps.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { pickApps(); }
        });
        root.addView(apps);
        updateAppsSummary();

        // ---- 自定义配置
        root.addView(section("自定义配置（原版 appsettings 的 JSON 格式）"));
        final EditText ed = new EditText(this);
        ed.setTypeface(Typeface.MONOSPACE);
        ed.setTextSize(12);
        ed.setMinLines(4);
        ed.setGravity(android.view.Gravity.TOP);
        ed.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        ed.setHint("{\"FastGithub\":{\"DomainConfigs\":{\"example.com\":{\"TlsSni\":false}}}}");
        ed.setText(st.customJson());
        root.addView(ed);
        Button save = new Button(this);
        save.setText("保存自定义配置");
        save.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                String s = ed.getText().toString();
                try {
                    if (!s.trim().isEmpty()) new com.fastgithub.core.FastGithubConfig().merge(s);
                    st.setCustomJson(s);
                    toast("已保存，重启 VPN 后生效");
                } catch (RuntimeException e) { toast("JSON 无效：" + e.getMessage()); }
            }
        });
        root.addView(save);

        // ---- 日志
        root.addView(section("日志"));
        logView = text("", 11, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextIsSelectable(true);
        root.addView(logView);
    }

    @Override protected void onResume() { super.onResume(); ui.post(refresh); }
    @Override protected void onPause() { super.onPause(); ui.removeCallbacks(refresh); }

    // ------------------------------------------------------------ 启停

    private void onToggle() {
        if (FastGithubVpnService.running) {
            startService(new Intent(this, FastGithubVpnService.class).setAction(FastGithubVpnService.ACTION_STOP));
            return;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }
        Intent i = VpnService.prepare(this);
        if (i != null) startActivityForResult(i, REQ_VPN); else startVpn();
    }

    private void startVpn() {
        startForegroundService(new Intent(this, FastGithubVpnService.class).setAction(FastGithubVpnService.ACTION_START));
    }

    // ------------------------------------------------------------ CA 导出

    private void exportCa() {
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    new CertService(new File(getFilesDir(), "cert")).ensureCa();
                    ui.post(new Runnable() {
                        @Override public void run() {
                            Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                                    .addCategory(Intent.CATEGORY_OPENABLE)
                                    .setType("application/x-x509-ca-cert")
                                    .putExtra(Intent.EXTRA_TITLE, "fastgithub.crt");
                            startActivityForResult(i, REQ_EXPORT);
                        }
                    });
                } catch (Exception e) {
                    final String m = String.valueOf(e);
                    ui.post(new Runnable() { @Override public void run() { toast("生成 CA 失败：" + m); } });
                }
            }
        }).start();
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN && res == RESULT_OK) startVpn();
        if (req == REQ_EXPORT && res == RESULT_OK && data != null && data.getData() != null) {
            Uri u = data.getData();
            try {
                OutputStream o = getContentResolver().openOutputStream(u);
                FileInputStream in = new FileInputStream(new File(getFilesDir(), "cert/fastgithub.crt"));
                try {
                    byte[] b = new byte[4096]; int n;
                    while ((n = in.read(b)) > 0) o.write(b, 0, n);
                } finally { in.close(); o.close(); }
                toast("已导出，请在系统设置中安装为 CA 证书");
            } catch (IOException e) { toast("导出失败：" + e.getMessage()); }
        }
    }

    // ------------------------------------------------------------ 应用选择

    private void updateAppsSummary() {
        Set<String> a = st.apps();
        appsSummary.setText(a.isEmpty() ? "当前：所有应用" : "当前：仅 " + a.size() + " 个应用");
    }

    private void pickApps() {
        PackageManager pm = getPackageManager();
        Intent main = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        final List<String[]> items = new ArrayList<String[]>(); // {label, pkg}
        Set<String> seen = new HashSet<String>();
        for (ResolveInfo ri : pm.queryIntentActivities(main, 0)) {
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName()) || !seen.add(pkg)) continue;
            items.add(new String[]{String.valueOf(ri.loadLabel(pm)), pkg});
        }
        Collections.sort(items, new Comparator<String[]>() {
            @Override public int compare(String[] a, String[] b) { return a[0].compareToIgnoreCase(b[0]); }
        });
        final Set<String> chosen = st.apps();
        String[] labels = new String[items.size()];
        boolean[] checked = new boolean[items.size()];
        for (int i = 0; i < labels.length; i++) {
            labels[i] = items.get(i)[0];
            checked[i] = chosen.contains(items.get(i)[1]);
        }
        new AlertDialog.Builder(this)
                .setTitle("选择生效的应用（完整模式建议只选浏览器）")
                .setMultiChoiceItems(labels, checked, new DialogInterface.OnMultiChoiceClickListener() {
                    @Override public void onClick(DialogInterface d, int which, boolean on) {
                        String pkg = items.get(which)[1];
                        if (on) chosen.add(pkg); else chosen.remove(pkg);
                    }
                })
                .setPositiveButton("保存", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        st.setApps(chosen); updateAppsSummary(); toast("重启 VPN 后生效");
                    }
                })
                .setNeutralButton("全部应用", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int w) {
                        st.setApps(new HashSet<String>()); updateAppsSummary(); toast("重启 VPN 后生效");
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    // ------------------------------------------------------------ 小工具

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density); }

    private TextView text(String s, int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private TextView section(String s) {
        TextView t = text(s, 15, true);
        t.setPadding(0, dp(18), 0, dp(4));
        return t;
    }

    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
}
