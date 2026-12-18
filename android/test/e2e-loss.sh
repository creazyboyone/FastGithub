#!/bin/bash
# 丢包场景：只验证大文件上传/下载的完整性与耗时
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy
alias curl='curl --noproxy "*"'; shopt -s expand_aliases
CA="$WORK/ca/fastgithub.crt"; fail=0
IP=$(python3 - <<'PY'
import socket, struct
q = struct.pack('>HHHHHH', 1, 0x0100, 1, 0, 0, 0) + b'\x06github\x03com\x00' + struct.pack('>HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
for _ in range(10):
    try:
        s.sendto(q, ('10.88.0.2', 53)); r = s.recv(2048); print('.'.join(str(b) for b in r[-4:])); break
    except Exception: pass
PY
)
echo "假IP=$IP  丢包率=${LOSS}%"
EXP=$(python3 -c "
import hashlib
chunk=bytes(i%251 for i in range(251*1000)); size=30*1024*1024
print(hashlib.md5((chunk*(size//len(chunk)+1))[:size]).hexdigest())")
S=$(date +%s.%N)
GOT=$(curl -s --connect-timeout 20 --max-time 240 --cacert "$CA" --resolve github.com:443:$IP https://github.com/big | md5sum | cut -d' ' -f1)
E=$(date +%s.%N); [ "$GOT" == "$EXP" ] && echo "  PASS 下载 30MB 完整 ($(python3 -c "print(round($E-$S,1))")s)" || { echo "  FAIL 下载 ($GOT)"; fail=1; }
head -c 10485760 /dev/urandom > "$WORK/up.bin"; U=$(md5sum "$WORK/up.bin" | cut -d' ' -f1)
S=$(date +%s.%N)
GOT=$(curl -s --connect-timeout 20 --max-time 240 --cacert "$CA" --resolve github.com:443:$IP -X POST --data-binary @"$WORK/up.bin" https://github.com/echo)
E=$(date +%s.%N); [ "$GOT" == "$U" ] && echo "  PASS 上传 10MB 完整 ($(python3 -c "print(round($E-$S,1))")s)" || { echo "  FAIL 上传 ($GOT)"; fail=1; }
exit $fail
