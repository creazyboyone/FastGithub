package com.fastgithub.core;

import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/** 共享的守护线程池工厂。 */
final class Net {
    private Net() { }

    static ExecutorService newPool(final String name) {
        return Executors.newCachedThreadPool(new ThreadFactory() {
            private final AtomicInteger n = new AtomicInteger();
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r, name + "-" + n.incrementAndGet());
                t.setDaemon(true);
                return t;
            }
        });
    }

    static int ip(String dotted) {
        String[] s = dotted.split("\\.");
        return (Integer.parseInt(s[0]) << 24) | (Integer.parseInt(s[1]) << 16)
                | (Integer.parseInt(s[2]) << 8) | Integer.parseInt(s[3]);
    }
}
