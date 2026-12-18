package com.fastgithub.core;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * 域名 -> 按连接时延排序的真实 IP 列表（对应原版 DomainResolver + IPAddressService）。
 * 结果缓存 5 分钟，解析失败缓存 15 秒。
 */
public final class IpPool {
    public interface Resolver { List<Inet4Address> resolve(String domain) throws IOException; }

    private static final long TTL_OK = 5 * 60_000L;
    private static final long TTL_FAIL = 15_000L;

    private static final class Entry {
        final List<InetAddress> addrs; final long expire;
        Entry(List<InetAddress> a, long e) { addrs = a; expire = e; }
    }

    private final Resolver resolver;
    private final ExecutorService pool = Net.newPool("ippool");
    private final ConcurrentHashMap<String, Entry> cache = new ConcurrentHashMap<String, Entry>();
    private final ConcurrentHashMap<String, Object> locks = new ConcurrentHashMap<String, Object>();

    private final boolean allowLoopback;

    public IpPool(Resolver resolver) { this(resolver, false); }

    /** allowLoopback 仅供测试：正常运行时回环地址（常见的 DNS 污染结果）会被丢弃。 */
    public IpPool(Resolver resolver, boolean allowLoopback) { this.resolver = resolver; this.allowLoopback = allowLoopback; }

    /** 获取排序后的 IP（最快的在前）。可能为空列表。 */
    public List<InetAddress> get(String domain, int port, DomainConfig cfg) {
        String key = domain + ":" + port;
        Entry e = cache.get(key);
        long now = System.currentTimeMillis();
        if (e != null && e.expire > now) return e.addrs;

        Object lock = locks.get(key);
        if (lock == null) { Object n = new Object(); lock = locks.putIfAbsent(key, n); if (lock == null) lock = n; }
        synchronized (lock) {
            e = cache.get(key);
            if (e != null && e.expire > System.currentTimeMillis()) return e.addrs;

            List<InetAddress> list = new ArrayList<InetAddress>();
            if (cfg != null && cfg.ipAddress != null) {
                try { list.add(InetAddress.getByName(cfg.ipAddress)); } catch (Exception ignored) { }
            }
            try {
                for (Inet4Address a : resolver.resolve(domain)) {
                    if ((!allowLoopback && a.isLoopbackAddress()) || a.isAnyLocalAddress() || a.isMulticastAddress()) continue;
                    // 过滤本工具自己的假 IP 段 198.18.0.0/15，防止自环
                    byte[] b = a.getAddress();
                    if ((b[0] & 0xff) == 198 && ((b[1] & 0xff) == 18 || (b[1] & 0xff) == 19)) continue;
                    if (!list.contains(a)) list.add(a);
                }
            } catch (IOException ex) {
                Log.w(domain + " 解析失败: " + ex.getMessage());
            }
            List<InetAddress> ranked = rank(list, port);
            long ttl = ranked.isEmpty() ? TTL_FAIL : TTL_OK;
            if (ranked.isEmpty() && e != null) return e.addrs; // 保留旧结果
            cache.put(key, new Entry(ranked, System.currentTimeMillis() + ttl));
            if (!ranked.isEmpty()) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.min(3, ranked.size()); i++) sb.append(i > 0 ? ", " : "").append(ranked.get(i).getHostAddress());
                Log.i(domain + ":" + port + " -> [" + sb + "]");
            }
            return ranked;
        }
    }

    /** 后台预热，不阻塞调用方。 */
    public void prefetch(final String domain, final int port, final DomainConfig cfg) {
        pool.execute(new Runnable() { @Override public void run() { get(domain, port, cfg); } });
    }

    /** 并发 TCP 连接测速：最快的排前面，连不通的丢掉（全部连不通则保留原顺序）。 */
    private List<InetAddress> rank(List<InetAddress> in, final int port) {
        if (in.size() <= 1) return in;
        CompletionService<InetAddress> cs = new ExecutorCompletionService<InetAddress>(pool);
        List<Future<InetAddress>> fs = new ArrayList<Future<InetAddress>>();
        for (final InetAddress a : in) {
            fs.add(cs.submit(new Callable<InetAddress>() {
                @Override public InetAddress call() {
                    Socket s = new Socket();
                    try {
                        s.connect(new InetSocketAddress(a, port), 2500);
                        return a;
                    } catch (IOException ex) {
                        return null;
                    } finally {
                        try { s.close(); } catch (IOException ignored) { }
                    }
                }
            }));
        }
        List<InetAddress> ok = new ArrayList<InetAddress>();
        long deadline = System.currentTimeMillis() + 3000;
        try {
            for (int i = 0; i < in.size(); i++) {
                long wait = ok.isEmpty() ? deadline - System.currentTimeMillis() : 400;
                if (wait <= 0) break;
                Future<InetAddress> f = cs.poll(wait, TimeUnit.MILLISECONDS);
                if (f == null) break;
                try { InetAddress a = f.get(); if (a != null) ok.add(a); } catch (Exception ignored) { }
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } finally {
            for (Future<?> f : fs) f.cancel(true);
        }
        if (ok.isEmpty()) return in;
        for (InetAddress a : in) if (!ok.contains(a)) ok.add(a); // 慢的放后面兜底
        return ok;
    }
}
