package com.fastgithub.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 容忍 // 和 /* 注释、BOM、尾逗号的小型 JSON 解析器，
 * 用来直接读取原版 FastGithub 的 appsettings*.json。
 * 对象 -> LinkedHashMap，数组 -> ArrayList，数字 -> Double。
 */
public final class MiniJson {
    private final String s;
    private int p;

    private MiniJson(String s) { this.s = s; }

    public static Object parse(String text) {
        if (text.length() > 0 && text.charAt(0) == '\uFEFF') text = text.substring(1);
        MiniJson j = new MiniJson(text);
        Object v = j.value();
        j.ws();
        if (j.p != j.s.length()) throw j.err("多余内容");
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : null;
    }

    private IllegalArgumentException err(String m) {
        return new IllegalArgumentException("JSON 解析错误(位置 " + p + "): " + m);
    }

    private void ws() {
        while (p < s.length()) {
            char c = s.charAt(p);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                p++;
            } else if (c == '/' && p + 1 < s.length() && s.charAt(p + 1) == '/') {
                while (p < s.length() && s.charAt(p) != '\n') p++;
            } else if (c == '/' && p + 1 < s.length() && s.charAt(p + 1) == '*') {
                int e = s.indexOf("*/", p + 2);
                if (e < 0) throw err("注释未结束");
                p = e + 2;
            } else {
                break;
            }
        }
    }

    private Object value() {
        ws();
        if (p >= s.length()) throw err("意外结束");
        char c = s.charAt(p);
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            default: break;
        }
        if (s.startsWith("true", p)) { p += 4; return Boolean.TRUE; }
        if (s.startsWith("false", p)) { p += 5; return Boolean.FALSE; }
        if (s.startsWith("null", p)) { p += 4; return null; }
        int st = p;
        while (p < s.length() && "+-0123456789.eE".indexOf(s.charAt(p)) >= 0) p++;
        if (st == p) throw err("无法识别的值");
        return Double.valueOf(s.substring(st, p));
    }

    private Map<String, Object> object() {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        p++;
        while (true) {
            ws();
            if (p >= s.length()) throw err("对象未结束");
            if (s.charAt(p) == '}') { p++; return m; }
            if (s.charAt(p) != '"') throw err("需要字符串键");
            String k = string();
            ws();
            if (p >= s.length() || s.charAt(p) != ':') throw err("缺少冒号");
            p++;
            m.put(k, value());
            ws();
            if (p < s.length() && s.charAt(p) == ',') p++;
        }
    }

    private List<Object> array() {
        List<Object> l = new ArrayList<Object>();
        p++;
        while (true) {
            ws();
            if (p >= s.length()) throw err("数组未结束");
            if (s.charAt(p) == ']') { p++; return l; }
            l.add(value());
            ws();
            if (p < s.length() && s.charAt(p) == ',') p++;
        }
    }

    private String string() {
        StringBuilder b = new StringBuilder();
        p++;
        while (p < s.length()) {
            char c = s.charAt(p++);
            if (c == '"') return b.toString();
            if (c != '\\') { b.append(c); continue; }
            if (p >= s.length()) break;
            char e = s.charAt(p++);
            switch (e) {
                case 'n': b.append('\n'); break;
                case 't': b.append('\t'); break;
                case 'r': b.append('\r'); break;
                case 'b': b.append('\b'); break;
                case 'f': b.append('\f'); break;
                case 'u':
                    if (p + 4 > s.length()) throw err("错误的 \\u 转义");
                    b.append((char) Integer.parseInt(s.substring(p, p + 4), 16));
                    p += 4;
                    break;
                default: b.append(e);
            }
        }
        throw err("字符串未结束");
    }
}
