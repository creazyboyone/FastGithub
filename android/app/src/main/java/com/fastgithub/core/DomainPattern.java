package com.fastgithub.core;

import java.util.Locale;
import java.util.regex.Pattern;

/** 域名表达式：* 表示除 . 之外的任意 0 到多个字符。排序规则与原版 DomainPattern 一致。 */
public final class DomainPattern implements Comparable<DomainPattern> {
    private final String text;
    private final Pattern regex;

    public DomainPattern(String text) {
        this.text = text;
        StringBuilder b = new StringBuilder("^");
        StringBuilder lit = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '*') {
                if (lit.length() > 0) { b.append(Pattern.quote(lit.toString())); lit.setLength(0); }
                b.append("[^.]*");
            } else {
                lit.append(c);
            }
        }
        if (lit.length() > 0) b.append(Pattern.quote(lit.toString()));
        b.append('$');
        this.regex = Pattern.compile(b.toString(), Pattern.CASE_INSENSITIVE);
    }

    public boolean isMatch(String domain) { return regex.matcher(domain).matches(); }

    @Override public int compareTo(DomainPattern o) {
        String[] x = text.toLowerCase(Locale.ROOT).split("\\.", -1);
        String[] y = o.text.toLowerCase(Locale.ROOT).split("\\.", -1);
        int v = x.length - y.length;
        if (v != 0) return v;
        for (int i = x.length - 1; i >= 0; i--) {
            v = x[i].replace('*', '\uffff').compareTo(y[i].replace('*', '\uffff'));
            if (v != 0) return v;
        }
        return 0;
    }

    @Override public String toString() { return text; }
}
