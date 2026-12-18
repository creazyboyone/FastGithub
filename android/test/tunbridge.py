#!/usr/bin/env python3
"""
端到端测试辅助：创建 Linux TUN 设备并配置地址/路由（不依赖 iproute2），
把 TUN 上的 IPv4 报文以 [4字节长度][报文] 的帧格式与子进程(Java 引擎)的 stdin/stdout 互转。
用法: tunbridge.py <java 命令...>   子进程启动后，本脚本继续按 TESTS 环境变量里的 shell 命令执行测试。
"""
import os, sys, fcntl, struct, socket, subprocess, threading, time

TUNSETIFF = 0x400454ca
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000
SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFFLAGS, SIOCGIFFLAGS, SIOCSIFMTU, SIOCADDRT = 0x8916, 0x891c, 0x8914, 0x8913, 0x8922, 0x890b
IFF_UP, IFF_RUNNING = 0x1, 0x40
NAME = b'fgtest0'

def sockaddr(ip, fam=socket.AF_INET):
    return struct.pack('hH4s8x', fam, 0, socket.inet_aton(ip))

def setup():
    tun = os.open('/dev/net/tun', os.O_RDWR)
    fcntl.ioctl(tun, TUNSETIFF, struct.pack('16sH22x', NAME, IFF_TUN | IFF_NO_PI))
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fcntl.ioctl(s, SIOCSIFADDR, struct.pack('16s', NAME) + sockaddr('10.88.0.1'))
    fcntl.ioctl(s, SIOCSIFNETMASK, struct.pack('16s', NAME) + sockaddr('255.255.255.0'))
    fcntl.ioctl(s, SIOCSIFMTU, struct.pack('16sI', NAME, 1500))
    fl = struct.unpack('16sH', fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack('16sH14x', NAME, 0))[:18])[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sH14x', NAME, fl | IFF_UP | IFF_RUNNING))
    # 路由 198.18.0.0/15 -> fgtest0
    dst, gw, mask = sockaddr('198.18.0.0'), sockaddr('0.0.0.0'), sockaddr('255.254.0.0')
    RTF_UP = 1
    import ctypes
    devbuf = ctypes.create_string_buffer(NAME)
    # struct rtentry（x86_64，使用原生对齐）
    buf = struct.pack('@Q16s16s16sHhQQhQQQH', 0, dst, gw, mask, RTF_UP, 0, 0, 0, 0, ctypes.addressof(devbuf), 0, 0, 0)
    fcntl.ioctl(s, SIOCADDRT, buf)
    return tun, devbuf

def main():
    tun, keep = setup()
    proc = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stop = False

    def tun_to_java():
        while not stop:
            try:
                pkt = os.read(tun, 65535)
            except OSError:
                break
            if (pkt[0] >> 4) != 4:
                continue
            try:
                proc.stdin.write(struct.pack('>I', len(pkt)) + pkt); proc.stdin.flush()
            except Exception:
                break

    def java_to_tun():
        f = proc.stdout
        while True:
            h = f.read(4)
            if len(h) < 4: break
            n = struct.unpack('>I', h)[0]
            pkt = f.read(n)
            if len(pkt) < n: break
            os.write(tun, pkt)

    threading.Thread(target=tun_to_java, daemon=True).start()
    threading.Thread(target=java_to_tun, daemon=True).start()
    # 等 Java 写出就绪文件
    ready = os.environ['READY_FILE']
    for _ in range(100):
        if os.path.exists(ready): break
        time.sleep(0.2)
    else:
        print('Java 未就绪'); proc.kill(); sys.exit(2)
    rc = subprocess.call(['bash', os.environ['TEST_SCRIPT']])
    stop = True
    proc.kill()
    sys.exit(rc)

if __name__ == '__main__':
    main()
