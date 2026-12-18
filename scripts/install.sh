#!/usr/bin/env bash
set -Eeuo pipefail
PREFIX=${VPNGATE_PREFIX:-/opt/vpngate-gateway}
PUBLIC_HOST=${VPNGATE_PUBLIC_HOST:-$(hostname -f 2>/dev/null || hostname)}
DRY=0; DOCTOR=0; step=参数; STAGE=; BACKUP=; UNIT=/etc/systemd/system/vpngate-gateway.service
for arg in "$@"; do case "$arg" in --dry-run) DRY=1;; --doctor) DOCTOR=1;; *) echo "未知参数: $arg" >&2; exit 2;; esac; done
repo=$(cd "$(dirname "$0")/.." && pwd)
die(){ echo "失败[$step]：$*" >&2; return 1; }
rollback(){ local rc=$?; trap - ERR; if (( ! DRY )) && [[ -n $BACKUP && -d $BACKUP ]]; then rm -rf -- "$PREFIX"; [[ -d $BACKUP/prefix ]] && mv "$BACKUP/prefix" "$PREFIX"; [[ -f $BACKUP/unit ]] && cp -p "$BACKUP/unit" "$UNIT" || rm -f "$UNIT"; systemctl daemon-reload >/dev/null 2>&1 || true; [[ -f $BACKUP/active ]] && systemctl start vpngate-gateway >/dev/null 2>&1 || true; fi; [[ -n $STAGE ]] && rm -rf "$STAGE"; [[ -n $BACKUP ]] && rm -rf "$BACKUP"; echo "安装失败：[$step]，已回滚；修复上述问题后重试。" >&2; exit "$rc"; }
trap rollback ERR
if (( DOCTOR )); then exec "$repo/scripts/doctor.py"; fi
step=环境自检
[[ $(uname -s) == Linux ]] || die 仅支持Linux
arch=$(uname -m); case "$arch" in x86_64|aarch64|arm64) ;; *) die "不支持架构 $arch";; esac
(( EUID == 0 )) || die 请用sudo运行
for c in python3 curl gzip openssl ss; do command -v "$c" >/dev/null || die "缺少依赖 $c"; done
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die 需要运行中的systemd
for p in "${VPNGATE_SS_PORT:-443}" "${VPNGATE_PIN_PORT:-2053}" "$(( ${VPNGATE_PIN_PORT:-2053} + 1 ))"; do ss -H -ltn "sport = :$p" | grep -q . && die "端口$p已占用" || true; done
if (( DRY )); then printf '[dry-run] Linux %s root；下载并校验 Mihomo>=1.19.34；harvest.py 自动生成配置/密钥；安装并启动 systemd；检查出口 IP/国家\n[dry-run] 将写入 %s/{mihomo,harvest.py,build_clash.py,config.yaml,client*.yaml} 与 %s\n' "$arch" "$PREFIX" "$UNIT"; exit 0; fi
STAGE=$(mktemp -d "${PREFIX}.stage.XXXXXX"); BACKUP=$(mktemp -d "${PREFIX}.backup.XXXXXX"); [[ ! -d $PREFIX ]] || cp -a "$PREFIX" "$BACKUP/prefix"; systemctl is-active --quiet vpngate-gateway && touch "$BACKUP/active" || true; [[ ! -f $UNIT ]] || cp -p "$UNIT" "$BACKUP/unit"
mkdir -p "$STAGE/etc"
step=Mihomo下载与版本校验
asset=linux-amd64; [[ $arch == aarch64 || $arch == arm64 ]] && asset=linux-arm64
rel=$(curl -fsSL https://api.github.com/repos/MetaCubeX/mihomo/releases/latest)
read -r url ver digest < <(python3 -c 'import json,sys; d=json.load(sys.stdin); a=next(x for x in d["assets"] if "'"$asset"'" in x["name"] and x["name"].endswith(".gz")); print(a["browser_download_url"],d["tag_name"].lstrip("v"),(a.get("digest") or "").removeprefix("sha256:"))' <<<"$rel")
[[ -n $ver && $(printf '%s\n1.19.34\n' "$ver" | sort -V | head -1) == 1.19.34 ]] || die "版本不足 ${ver:-unknown}"
curl -fsSL "$url" | gzip -dc > "$STAGE/mihomo"; chmod 755 "$STAGE/mihomo"; [[ -z $digest || $(sha256sum "$STAGE/mihomo" | awk '{print $1}') == "$digest" ]] || die SHA256不匹配
"$STAGE/mihomo" -v 2>&1 | head -1 | grep -F "$ver" >/dev/null || die 版本回显不符
step=生成网关配置与密钥
cp "$repo/scripts/harvest.py" "$repo/scripts/build_clash.py" "$STAGE/"; cp "$repo/templates/gateway-config.yaml" "$STAGE/"
if [[ -d $PREFIX ]]; then for f in "$PREFIX"/sspass*.txt "$PREFIX"/controller-secret.txt "$PREFIX"/harvest_state.json; do [[ ! -e $f ]] || cp -a "$f" "$STAGE/"; done; fi
chmod 700 "$STAGE/etc"; command -v openvpn >/dev/null || die "缺少 openvpn，请安装后重试"
python3 "$STAGE/harvest.py" --dir "$STAGE" --mihomo "$STAGE/mihomo" --service vpngate-gateway --public-host "$PUBLIC_HOST" --country "${VPNGATE_COUNTRY:-JP,KR}" --ss-port "${VPNGATE_SS_PORT:-443}" --pin-port "${VPNGATE_PIN_PORT:-2053}" --no-pool-verify
[[ -s $STAGE/config.yaml ]] || die harvest未生成配置
chmod 600 "$STAGE/config.yaml"; find "$STAGE" -maxdepth 1 -name 'sspass*.txt' -o -name 'controller-secret.txt' | xargs -r chmod 600
"$STAGE/mihomo" -t -d "$STAGE" -f "$STAGE/config.yaml"
step=服务安装与启动
cat > "$UNIT" <<EOF2
[Unit]
Description=VPNGate Mihomo gateway
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=$PREFIX/mihomo -d $PREFIX -f $PREFIX/config.yaml
Restart=always
RestartSec=2
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF2
rm -rf "$PREFIX"; mv "$STAGE" "$PREFIX"; STAGE=; systemctl daemon-reload; systemctl enable --now vpngate-gateway
step=出口自检
egress=$(curl -fsS --max-time 15 'https://ip-api.com/json?fields=query,country'); python3 -c 'import json,sys; d=json.load(sys.stdin); assert d.get("query") and d.get("country")' <<<"$egress"
rm -rf "$BACKUP"; BACKUP=; echo "安装完成。出口：$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["query"],d["country"])' <<<"$egress")"; echo "手机导入文件：$PREFIX/client.yaml；钉死节点：$PREFIX/client-pinned-jp.yaml、client-pinned-kr.yaml（凭据文件权限 0600）"
