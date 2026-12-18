package com.fastgithub.android;

import com.fastgithub.core.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

/** 内存环形日志，界面定时读取。 */
final class LogBuffer implements Log.Sink {
    static final LogBuffer INSTANCE = new LogBuffer();
    private static final int MAX = 400;

    private final ArrayDeque<String> lines = new ArrayDeque<String>();
    private final SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private LogBuffer() { }

    @Override public synchronized void log(char level, String msg) {
        if (lines.size() >= MAX) lines.removeFirst();
        lines.addLast(fmt.format(new Date()) + " " + level + " " + msg);
    }

    synchronized String snapshot() {
        StringBuilder sb = new StringBuilder();
        for (String s : lines) sb.append(s).append('\n');
        return sb.toString();
    }

    synchronized void clear() { lines.clear(); }
}
