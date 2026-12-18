package com.fastgithub.core;

/** 极简日志门面，Android 层把 Sink 指向界面日志缓冲。 */
public final class Log {
    public interface Sink { void log(char level, String msg); }

    private static final Sink STDERR = new Sink() {
        @Override public void log(char level, String msg) { System.err.println(level + " " + msg); }
    };
    private static volatile Sink sink = STDERR;

    private Log() { }

    public static void setSink(Sink s) { sink = s == null ? STDERR : s; }
    public static void i(String m) { sink.log('I', m); }
    public static void w(String m) { sink.log('W', m); }
    public static void e(String m, Throwable t) {
        sink.log('E', t == null ? m : m + ": " + t);
    }
}
