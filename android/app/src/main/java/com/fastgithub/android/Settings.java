package com.fastgithub.android;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashSet;
import java.util.Set;

/** 用户设置（SharedPreferences）。 */
final class Settings {
    static final String MODE_MITM = "mitm";
    static final String MODE_DIRECT = "direct";

    private final SharedPreferences sp;

    Settings(Context c) { sp = c.getSharedPreferences("fastgithub", Context.MODE_PRIVATE); }

    String mode() { return sp.getString("mode", MODE_MITM); }
    void setMode(String m) { sp.edit().putString("mode", m).apply(); }

    /** 启用的规则组（对应 assets/appsettings/appsettings.<组>.json），默认只开 github。 */
    Set<String> groups() {
        Set<String> d = new HashSet<String>();
        d.add("github");
        return new HashSet<String>(sp.getStringSet("groups", d));
    }
    void setGroups(Set<String> g) { sp.edit().putStringSet("groups", new HashSet<String>(g)).apply(); }

    String customJson() { return sp.getString("custom", ""); }
    void setCustomJson(String s) { sp.edit().putString("custom", s).apply(); }

    /** 仅对这些应用生效；为空表示所有应用（本应用除外）。 */
    Set<String> apps() { return new HashSet<String>(sp.getStringSet("apps", new HashSet<String>())); }
    void setApps(Set<String> a) { sp.edit().putStringSet("apps", new HashSet<String>(a)).apply(); }
}
