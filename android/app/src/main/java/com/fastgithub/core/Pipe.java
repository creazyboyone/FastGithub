package com.fastgithub.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;

/** 双向字节管道：任一方向结束就关闭两端。 */
final class Pipe {
    private Pipe() { }

    static void run(final Socket a, final Socket b) {
        Thread t = new Thread(new Runnable() {
            @Override public void run() { copy(a, b); }
        }, "pipe-ab");
        t.setDaemon(true);
        t.start();
        copy(b, a);
    }

    private static void copy(Socket from, Socket to) {
        byte[] buf = new byte[16 * 1024];
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) { out.write(buf, 0, n); out.flush(); }
            }
        } catch (IOException ignored) {
        } finally {
            UpstreamConnector.closeQuietly(from);
            UpstreamConnector.closeQuietly(to);
        }
    }
}
