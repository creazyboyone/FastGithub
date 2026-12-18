package com.fastgithub.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** 配置集合：由多份原版格式的 appsettings JSON 合并而成。 */
public final class FastGithubConfig {
    private static final Object NONE = new Object();

    private final Map<String, DomainConfig> byPattern = new LinkedHashMap<String, DomainConfig>();
    private final List<String> fallbackDns = new ArrayList<String>();
    private final List<String> skipped = new ArrayList<String>();
    private volatile List<Entry> sorted = Collections.emptyList();
    private final ConcurrentHashMap<String, Object> cache = new ConcurrentHashMap<String, Object>();

    private static final class Entry {
        final DomainPattern pattern; final DomainConfig cfg;
        Entry(DomainPattern p, DomainConfig c) { pattern = p; cfg = c; }
    }

    /** 合并一份 JSON（可含 FastGithub.DomainConfigs / FastGithub.FallbackDns）。 */
    public synchronized void merge(String json) {
        Map<String, Object> root = MiniJson.asMap(MiniJson.parse(json));
        Map<String, Object> fg = root == null ? null : MiniJson.asMap(root.get("FastGithub"));
        if (fg == null) return;

        List<Object> dns = MiniJson.asList(fg.get("FallbackDns"));
        if (dns != null) {
            fallbackDns.clear();
            for (Object o : dns) if (o instanceof String) fallbackDns.add((String) o);
        }
        Map<String, Object> dcs = MiniJson.asMap(fg.get("DomainConfigs"));
        if (dcs != null) {
            for (Map.Entry<String, Object> e : dcs.entrySet()) {
                // 示范域名不要启用
                if (e.getKey().equalsIgnoreCase("*.fastgithub.com")) continue;
                DomainConfig c = DomainConfig.fromMap(MiniJson.asMap(e.getValue()));
                if (c.destination != null) {
                    // 需要改写请求 URL，纯 TCP 中继无法实现，跳过以免破坏访问
                    skipped.add(e.getKey());
                    continue;
                }
                byPattern.put(e.getKey().toLowerCase(Locale.ROOT), c);
            }
        }
        rebuild();
    }

    private void rebuild() {
        List<Entry> l = new ArrayList<Entry>();
        for (Map.Entry<String, DomainConfig> e : byPattern.entrySet()) {
            l.add(new Entry(new DomainPattern(e.getKey()), e.getValue()));
        }
        Collections.sort(l, new java.util.Comparator<Entry>() {
            @Override public int compare(Entry a, Entry b) { return a.pattern.compareTo(b.pattern); }
        });
        sorted = l;
        cache.clear();
    }

    /** 返回匹配的域名配置，不匹配返回 null。 */
    public DomainConfig match(String domain) {
        if (domain == null) return null;
        String d = domain.toLowerCase(Locale.ROOT);
        if (d.endsWith(".")) d = d.substring(0, d.length() - 1);
        Object o = cache.get(d);
        if (o == null) {
            o = NONE;
            for (Entry e : sorted) {
                if (e.pattern.isMatch(d)) { o = e.cfg; break; }
            }
            cache.put(d, o);
        }
        return o == NONE ? null : (DomainConfig) o;
    }

    public List<String> fallbackDns() { return Collections.unmodifiableList(fallbackDns); }
    public List<String> skippedPatterns() { return Collections.unmodifiableList(skipped); }
    public int size() { return sorted.size(); }
}
