package com.fastgithub.core;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 域名 <-> 假 IP（198.18.0.0/15，RFC 2544 基准测试保留段）映射。
 * 映射落盘，VPN 重启后应用缓存的旧 DNS 结果仍然有效。
 */
public final class FakeIpMap {
    public static final int BASE = Net.ip("198.18.0.0");
    private static final int MAX = (1 << 17) - 2;

    private final Map<String, Integer> byName = new HashMap<String, Integer>();
    private final List<String> byIndex = new ArrayList<String>();
    private final File file;

    public FakeIpMap(File file) {
        this.file = file;
        if (file != null && file.isFile()) {
            try {
                BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8));
                try {
                    String l;
                    while ((l = r.readLine()) != null && byIndex.size() < MAX) {
                        l = l.trim();
                        if (l.isEmpty() || byName.containsKey(l)) continue;
                        byIndex.add(l);
                        byName.put(l, byIndex.size());
                    }
                } finally { r.close(); }
            } catch (IOException e) {
                byIndex.clear(); byName.clear();
            }
        }
    }

    public static boolean inRange(int ip) {
        return (ip & 0xfffe0000) == BASE;
    }

    public synchronized int allocate(String name) {
        Integer i = byName.get(name);
        if (i == null) {
            if (byIndex.size() >= MAX) { byIndex.clear(); byName.clear(); if (file != null) file.delete(); }
            byIndex.add(name);
            i = byIndex.size();
            byName.put(name, i);
            if (file != null) {
                try {
                    FileOutputStream o = new FileOutputStream(file, true);
                    try { o.write((name + "\n").getBytes(StandardCharsets.UTF_8)); } finally { o.close(); }
                } catch (IOException ignored) { }
            }
        }
        return BASE + i;
    }

    public synchronized String lookup(int ip) {
        int off = ip - BASE;
        if (off < 1 || off > byIndex.size()) return null;
        return byIndex.get(off - 1);
    }
}
