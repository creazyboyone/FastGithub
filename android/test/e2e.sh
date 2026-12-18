#!/bin/bash
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy
export CURL_HOME=/nonexistent
# 由 tunbridge.py 在 TUN 就绪后调用。环境变量: WORK(工作目录) MODE
alias curl='curl --noproxy "*"'; shopt -s expand_aliases
CA="$WORK/ca/fastgithub.crt"
pass=0; fail=0
ok()   { echo "  PASS  $1"; pass=$((pass+1)); }
bad()  { echo "  FAIL  $1  ($2)"; fail=$((fail+1)); }
check(){ if [ "$2" == "$3" ]; then ok "$1"; else bad "$1" "期望[$3] 实际[$2]"; fi; }

dnsq() { python3 - "$@" <<'PY'
import socket, struct, sys
name, qtype = sys.argv[1], int(sys.argv[2])
q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0)
for l in name.split('.'): q += bytes([len(l)]) + l.encode()
q += b'\0' + struct.pack('>HH', qtype, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(q, ('10.88.0.2', 53))
r = s.recv(2048)
an = struct.unpack('>H', r[6:8])[0]
if an == 0: print('EMPTY'); sys.exit()
print('.'.join(str(b) for b in r[-4:]))
PY
}

echo "== DNS"
IP=$(dnsq github.com 1);            echo "     github.com A      -> $IP"
[[ "$MODE" == "direct" || "$IP" == 198.18.* ]] && ok "命中域名返回地址" || bad "命中域名返回地址" "$IP"
check "AAAA 返回空答案" "$(dnsq github.com 28)" "EMPTY"
check "HTTPS(65) 返回空答案" "$(dnsq github.com 65)" "EMPTY"
check "未命中域名转发给系统DNS" "$(dnsq example.org 1)" "1.2.3.4"
IP2=$(dnsq github.com 1); check "同一域名地址稳定" "$IP2" "$IP"
APIIP=$(dnsq api.github.com 1); SNIIP=$(dnsq sni.github.io 1); PLAINIP=$(dnsq plain.test 1); BLKIP=$(dnsq blocked.test 1)

if [ "$MODE" == "direct" ]; then
  [[ "$IP" == 127.0.0.1 ]] && ok "DIRECT 模式返回优选的真实IP" || bad "DIRECT 模式返回优选真实IP" "$IP"
  echo; echo "通过 $pass  失败 $fail"; [ $fail -eq 0 ]; exit
fi
echo "== HTTPS 中间人 (SNI 剥离 / 证书)"
R=$(curl -s --max-time 15 --cacert "$CA" --resolve github.com:443:$IP https://github.com/hello)
check "github.com GET (TlsSni=false → 源站收不到SNI)" "$R" "hello from origin tls sni=none"
R=$(curl -s --max-time 15 --cacert "$CA" --resolve api.github.com:443:$APIIP https://api.github.com/hello)
check "api.github.com 通配 + 忽略证书域名不匹配" "$R" "hello from origin tls sni=none"
CODE=$(curl -s --max-time 15 -o /dev/null -w '%{http_code}' --resolve github.com:443:$IP https://github.com/hello 2>&1)
[[ "$CODE" == "000" ]] && ok "不信任 CA 时客户端拒绝（证书校验有效）" || bad "不信任 CA 时客户端拒绝" "$CODE"
R=$(curl -s --max-time 15 --cacert "$CA" --resolve blocked.test:443:$BLKIP https://blocked.test/x -w ' [%{http_code}]')
check "Response 配置的固定响应" "$R" "blocked! [403]"
R=$(curl -s --max-time 15 --cacert "$CA" --resolve sni.github.io:443:$SNIIP https://sni.github.io/hello 2>&1)
check "TlsSni=true 时发送 SNI" "$R" "hello from origin tls sni=sni.github.io"
openssl verify -CAfile "$CA" <(echo | openssl s_client -connect $IP:443 -servername github.com 2>/dev/null | openssl x509) 2>&1 | grep -q ": OK" \
  && ok "openssl 校验叶子证书链 OK" || bad "openssl 校验叶子证书链" "verify 失败"
echo | openssl s_client -connect $IP:443 -servername github.com -CAfile "$CA" 2>/dev/null | grep -q "Verify return code: 0" \
  && ok "openssl s_client 校验通过" || bad "openssl s_client 校验" "未通过"

echo "== 大流量 / 窗口 / 重传"
EXP=$(python3 - <<'PY'
import hashlib
h = hashlib.md5(); size = 30*1024*1024
chunk = bytes(i % 251 for i in range(251*1000))
data = (chunk * (size // len(chunk) + 1))[:size]
print(hashlib.md5(data).hexdigest())
PY
)
START=$(date +%s.%N)
GOT=$(curl -s --max-time 300 --cacert "$CA" --resolve github.com:443:$IP https://github.com/big | md5sum | cut -d' ' -f1)
END=$(date +%s.%N)
check "下载 30MB md5 一致" "$GOT" "$EXP"
echo "     耗时 $(python3 -c "print(round($END-$START,2))")s"
head -c 20971520 /dev/urandom > "$WORK/up.bin"; UPMD5=$(md5sum "$WORK/up.bin" | cut -d' ' -f1)
GOT=$(curl -s --max-time 120 --cacert "$CA" --resolve github.com:443:$IP -X POST --data-binary @"$WORK/up.bin" https://github.com/echo)
check "上传 20MB md5 一致" "$GOT" "$UPMD5"

echo "== 并发"
rm -f "$WORK"/par.*
for i in $(seq 1 24); do
  ( curl -s --max-time 60 --cacert "$CA" --resolve github.com:443:$IP https://github.com/hello > "$WORK/par.$i" ) &
done
for i in 1 2 3 4; do
  ( curl -s --max-time 300 --cacert "$CA" --resolve github.com:443:$IP https://github.com/big | md5sum | cut -d' ' -f1 > "$WORK/parbig.$i" ) &
done
wait
N=$(for f in "$WORK"/par.*; do cat "$f"; echo; done | grep -c "^hello from origin tls sni=none$"); check "24 个并发小请求" "$N" "24"
N=$(cat "$WORK"/parbig.* | grep -c "$EXP"); check "4 个并发 30MB 下载" "$N" "4"

echo "== 明文端口 80 中继 / 无映射 / 其它端口"
R=$(curl -s --max-time 15 --resolve plain.test:80:$PLAINIP http://plain.test/hello); check "80 端口直连中继" "$R" "hello from origin plain sni=none"
CODE=$(curl -s --max-time 5 -o /dev/null -w '%{http_code}' --connect-timeout 3 http://198.18.200.200/ 2>&1); check "未分配的假IP被 RST" "$CODE" "000"
START=$(date +%s.%N)
curl -s --max-time 5 -o /dev/null --connect-timeout 5 http://$IP:8081/ ; RC=$?
END=$(date +%s.%N)
check "不支持的端口被拒绝(curl exit 7)" "$RC" "7"

echo
echo "通过 $pass  失败 $fail"
[ $fail -eq 0 ]
