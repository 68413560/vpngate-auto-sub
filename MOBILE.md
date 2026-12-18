# 手机国内连接（v0.8.0 补充）

仅用于使用者自己的设备、服务器与账号。自动切换只帮助新连接恢复，现有会话可能中断；同一 IP/运营商上的多个入口不能抵御共同故障。

## 一份手机配置

安装 Python 3 与 PyYAML (`python3 -m pip install PyYAML`)。编辑 `templates/mobile-fronts.yaml`：示例包含两个自有域名的 Worker；可替换或追加自己的机场节点、`gateway-mobile.yaml` 的入口节点，名称必须唯一。至少保留两条独立前置。网关若已接家宽池，在此充当前置会产生双层家宽链路，建议使用独立普通出站网关前置；直接使用网关作为最终出口时无需再拼 OpenVPN。

```sh
python3 scripts/build_clash.py --country JP,KR --tcp-only --no-ur --out pool.yaml
python3 scripts/build_mobile.py --pool pool.yaml --fronts templates/mobile-fronts.yaml --out mobile.yaml
```

把 mobile.yaml 作为完整配置导入 FlClash/ClashMeta，开启系统 VPN。也可上传至自己的带鉴权 HTTPS 地址，在手机添加远程配置；不要公开含密码的订阅。每 30 分钟在自有机器重跑以上命令，成功且 `mihomo -t -f mobile.yaml` 通过后原子替换托管文件，客户端订阅刷新建议 1 小时（具体 UI 支持未实测）。不应将服务端证书私钥放入手机订阅。

前置 fallback 每 60 秒检查、5 秒超时、lazy=false，兼顾手机耗电与故障发现；家宽沿用 180 秒，减少志愿者负担。失败发现不保证恰好 60 秒，手机休眠和探测目标故障会影响结果。前置只供 dialer-proxy 使用，不是最终出口；无 DIRECT 回退，全灭无法出站。fallback 全死时内核可能仍选择首节点重试，REJECT 尾项不是“保证选中 REJECT”，安全性来自没有直连路径。机场 provider 不应包含 DIRECT 或链回家宽的节点。

需要固定出口的工作开始前，在节点选择手动选定具体家宽节点，断线就暂停，不要改回自动。网关钉死入口必须单独连接对应国家端口，不能放入自动池互相回退。

国内使用默认命令带 --tcp-only：Worker 仅传 TCP，多数机场不转发 UDP；这不会把 HY2 的 UDP 入口改成 TCP，也不能使 OpenVPN 裸连变可靠。443/995 排序暂不增加：端口可用性取决于前置到节点路径，常见端口不能消除握手特征，已有质量/存活排序更有依据；以后需路径实测数据再加权。

## 网关入口两档（形态二/五）

采用 `gateway-modern.yaml` 独立进程，避免 harvest 重写丢失入口。将原 SS 自动池密码和 cipher（以实际生成的 client.yaml 为准）填到 gateway-auto，地址保持 loopback。同机运行 `mihomo -t -f gateway-modern.yaml` 后用独立 systemd 服务运行 `mihomo -d /opt/mobile-entry -f /opt/mobile-entry/gateway-modern.yaml`。Docker 可让入口与网关共享网络命名空间；否则改用私有容器地址并只允许入口容器访问 SS。不要把容器 loopback 当宿主机。

本机生成认证密码，每项独立运行：
```sh
umask 077
openssl rand -hex 32 > hy-password.txt
openssl rand -hex 32 > obfs-password.txt
openssl rand -hex 32 > trojan-password.txt
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key
openssl req -new -key server.key -out server.csr -subj '/CN=gateway.example.com' -addext 'subjectAltName=DNS:gateway.example.com'
```
将 CSR 交给支持该流程的 CA，或使用自有 ACME 客户端为该域名申请证书，把完整证书链放 server.crt，续期后重启入口服务。不可关闭客户端证书验证。上述命令供使用者执行，本轮没有生成或读取实际密钥。

安全组与主机防火墙：8443/UDP 给 HY2，8443/TCP 给 Trojan WS；不冲突。SS 443/2053/2054 限制公网访问，仅保留本地入口访问；9090 永不公网开放。可改现代入口到 443，但需先将原 SS 改到其他本地端口。HY2 在 UDP 被封时失败，Trojan WS+TLS 可作 TCP 备选，均不保证国内任意线路可达。SS 保留兼容：载荷加密，但没有 TLS 外观，存在流量特征识别风险，不能称为明文内容协议。

手机节点见 gateway-mobile.yaml。如需现代钉死入口，复制 gateway-auto 出站为 gateway-pin-jp/kr，分别填现有钉死 SS 密码和端口；复制 listener，分别用 8444/8445、独立密码，proxy 指向对应 pin，手机节点同样复制改端口/密码。放行对应 TCP/UDP。不要把 pin 出站改成自动组。验证自动入口及每个 pin 的出口，pin 连查两次应相同；停掉目标 pin 后必须失败。

## Worker 多域名、自检与换域名

deploy_worker.py 无需改动：分别运行 `--name front-a --domain front-a.example.com` 和 `--name front-b --domain front-b.example.net`，各自输出 UUID 填到 mobile-fronts.yaml。令牌仅按既有文档在本地环境设置。多个域名绑同一 Worker 可在 Cloudflare 控制台追加 Custom Domains；独立 Worker 与不同自有域名有更好的故障隔离，仍共用 Cloudflare 网络。workers.dev 在国内可能遭 DNS 污染，应绑定自有域名。

排障顺序：用 `nslookup front-a.example.com` 对比境外可信解析结果；CDN 地址差异本身不是污染证据。用 `curl -Iv https://front-a.example.com/` 检查 DNS、TCP、证书与 TLS（根路径非 200 不代表代理失效），再从手机测速前置和完整家宽链。若固定地址可达，用 `curl --resolve front-a.example.com:443:<已验证的CF地址> -Iv https://front-a.example.com/` 区分 DNS 与 TLS 故障。不要关闭证书校验。

换域名：先部署并验证 B，更新订阅中的 server、servername 与 ws-opts.headers.Host 为 B，再刷新手机配置、测速并验证出口，最后撤下坏域名。只有在明确采用已验证 Cloudflare IP 时 server 可写 IP，SNI/Host 必须保持自己的域名。所谓优选 IP 只是当前运营商路径测试结果，非永久白名单；不能解决整个 IP 段封锁。

## 支持核实记录（2026-12-18）

官方文档 HTTPS 已读取；文档支持不等于手机发行版已集成。本轮未实测 FlClash/ClashMeta 具体构建、真实 Mihomo 启动或国内连通性，旧版 SKILL 中“最新版可用”的断言不能代替核对内核。

| 协议 | Mihomo 服务端 | Mihomo 客户端 | 本轮选择 |
|---|---|---|---|
| Hysteria2 | [listener](https://wiki.metacubex.one/config/inbound/listeners/hysteria2/) users/password、TLS、salamander | [出站](https://wiki.metacubex.one/config/proxies/hysteria2/) 已核实 | UDP 档 |
| Trojan WS+TLS | [listener](https://wiki.metacubex.one/config/inbound/listeners/trojan/) ws-path、证书 | [出站](https://wiki.metacubex.one/config/proxies/trojan/) | TCP 档 |
| VLESS+Reality | [listener](https://wiki.metacubex.one/config/inbound/listeners/vless/) reality-config | [出站](https://wiki.metacubex.one/config/proxies/vless/) reality-opts | 已支持，未选；跨实现兼容需逐版验证 |
| TUIC | listener URL 请求失败，未核实 | [出站](https://wiki.metacubex.one/config/proxies/tuic/) v4/v5 | 未选 |

[ECH 官方字段](https://wiki.metacubex.one/config/proxies/tls/) 已核实支持 ech-opts.enable/config，可通过 DNS 获取配置。Worker 上的 ECH 需要 Cloudflare TLS 边缘、域名 HTTPS DNS 记录和手机内核共同支持；本轮未核实该组合，不默认启用，不把 ECH 当 DNS 污染/IP 封锁修复。自建 listener 的 ECH keypair 不能直接套给 Cloudflare Worker。优选 IP 与 ECH 组合也未实测。
