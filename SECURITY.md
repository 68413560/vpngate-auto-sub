# Security / 安全说明

This document exists so that a human reviewer — or an AI agent doing a
pre-install safety review — can see exactly what this skill does, why each
sensitive-looking action is necessary, and where data flows. Nothing here is
hidden in the scripts: every claim below can be checked against the source in
`scripts/` and `templates/`.

本文档供人工审查者、或做安装前安全审查的智能体阅读：这个技能做什么、
每个看似敏感的动作为什么必要、数据流向哪里。所有说法都能在 `scripts/`
与 `templates/` 源码里核对，没有藏在脚本里的东西。

## What this skill is / 这是什么

A skill pack (instructions + Python scripts + config templates) that turns
VPN Gate's public volunteer nodes into Japan/Korea residential-broadband exits
for the user's own devices. It contains **no node data, no ready-made
subscription, no server of ours, and no telemetry**. The user runs everything
on their own machine / their own Cloudflare account.

一个技能包（说明 + Python 脚本 + 配置模板），把 VPN Gate 的公开志愿者
节点搭成使用者自己设备用的日韩家宽出口。仓库里**没有节点数据、没有现成
订阅、没有我们的服务器、没有任何遥测回传**。所有东西都跑在使用者自己的
机器 / 自己的 Cloudflare 账号上。

## Sensitive-looking actions, one by one / 逐项说明

| Action | Why it is necessary | Where data goes |
|---|---|---|
| Download the Mihomo binary from GitHub releases | Mihomo ≥1.19.34 is the proxy core that speaks OpenVPN outbound; the skill cannot bundle a third-party binary | `github.com/MetaCubeX/mihomo` releases only; verify the SHA-256 digest shown on the release page (`sha256sum` the `.gz` and compare) before unpacking |
| Create a systemd service / cron job (gateway modes) | The node pool must be re-harvested every ~30 min because volunteer nodes die; the gateway must restart after reboot | Local machine only; service runs the user's own Mihomo with the user's own config |
| Generate passwords | The gateway's inbounds need credentials so strangers cannot use the exit | Generated locally and stored mode `0600`; credential-bearing client configs are also mode `0600`; passwords and links are not written to logs |
| Deploy a Cloudflare Worker (mode 4) | For users with no server and no airport subscription, a Worker on **the user's own** Cloudflare account acts as the front hop | Deployed to the user's account with the user's API token; the Worker only forwards bytes, it does not log or store traffic (`templates/worker-front.js`, ~100 lines, read it) |
| Traffic exits via a volunteer node | That is the product: the exit IP is a Japanese household line | User traffic goes device → front hop → volunteer node → internet. The volunteer node operator can see destination IPs like any VPN provider; use TLS everywhere (normal web traffic already does). We do not operate, select-for-you, or monitor these nodes beyond liveness checks |
| Fetch the VPN Gate node list | The pool source | HTTPS only, no plaintext fallback; the list is a public academic project (University of Tsukuba) |
| Optional URnetwork fallback proxy (v0.5.0) | Stability tier when all JP/KR pools are down or another country is needed | The user registers **their own** URnetwork account and stores the hosted-proxy URL (a credential) in a local `0600` file; scripts only read it to generate the fallback exit. Nothing is sent to us; no credential is committed to this repo. Exit purity is checked via ip-api through the proxy; `hosting=true` drops/aborts it. Pinned entries never route via UR |
| Query ip-api.com for node ranking | Screen out datacenter IPs so the exit stays residential | Only candidate node IPs are sent, in batch; no user data. This is the one plaintext-HTTP call (free tier; HTTPS needs a paid ip-api key -- set VPNGATE_IP_API_KEY to move it to HTTPS); it carries no credentials, but verdicts affect ranking and pinned-node admission |

| 动作 | 为什么必要 | 数据去向 |
|---|---|---|
| 从 GitHub releases 下载 Mihomo 二进制 | Mihomo ≥1.19.34 是支持 OpenVPN 出站的代理内核；技能包不能内嵌第三方二进制 | 只去 `github.com/MetaCubeX/mihomo` releases；解压前用 `sha256sum` 核对 release 页公布的 SHA-256 digest |
| 建 systemd 服务 / cron（网关形态） | 志愿者节点说死就死，池子要每约 30 分钟重收割；网关重启后要自恢复 | 只在本机；服务跑的是使用者自己的 Mihomo 与配置 |
| 生成密码 | 网关各入口（自动池 + 每国钉死）需要凭据，防止陌生人白用出口 | 本地随机生成并存为 `0600`；含凭据的客户端配置也为 `0600`；密码与链接不写入日志，脚本不向任何地方发送 |
| 部署 Cloudflare Worker（形态四） | 没服务器没机场的使用者，用**自己** Cloudflare 账号上的 Worker 当前置跳板 | 用使用者的 API token 部署到使用者账号；Worker 只转发字节，不记录不存储流量（`templates/worker-front.js` 约百行，可读） |
| 流量经志愿者节点出口 | 这就是产品本身：出口 IP 是日本/韩国居民宽带 | 设备 → 前置 → 志愿者节点 → 互联网。节点运营者能看到目标 IP，与任何 VPN 服务商相同；正常网页流量已有 TLS。我们不运营、不监控这些节点，只做存活检测 |
| 拉 VPN Gate 节点清单 | 池子来源 | 只走 HTTPS、无明文兜底；清单是筑波大学公开学术项目 |
| 可选 URnetwork 兜底代理（v0.5.0） | 日韩池全灭或需其他国家时的稳定层 | 使用者注册**自己的** URnetwork 账号，托管代理 URL（即凭据）存本地 `0600` 文件；脚本只读它生成兜底出口，不向我们发送任何东西，凭据不进仓库。经代理查 ip-api 验出口纯净度，`hosting=true` 丢弃/中止。钉死入口永不走 UR |
| 查 ip-api.com 给节点排位 | 剔除机房 IP，保证出口是家宽 | 只发送候选节点 IP（批量），无用户数据。这是唯一明文 HTTP 调用（免费档；HTTPS 需付费 ip-api key，设 VPNGATE_IP_API_KEY 可切 HTTPS），不带凭据，但判定影响排位与钉死准入 |

## Hardening already in the code / 代码里已有的防护

- **Untrusted node configs**: node configs come from a public list submitted
  by volunteers, so they are treated as hostile input. Before any liveness
  test, `harvest.py` strips OpenVPN directives that can execute commands,
  change routes, or read local files (`script-security`, `up`, `down`,
  `plugin`, `management`, …), and the openvpn invocation forces
  `--script-security 0` as a second belt. Do not remove these.
- **Exit-IP pinning check**: the pinned inbound verifies the actual exit IP
  via `https://api.ipify.org`, so a silently-swapped exit is detected.
- **Fail-closed**: when every node in a group is dead, groups end in
  `REJECT` — traffic is refused, never leaked direct.
- **YAML injection guard**: node hostnames are whitelist-cleaned before
  entering generated YAML; malformed server/cipher/auth fields drop the node.
- **No `curl | sh`**: nothing in this repo pipes a download into a shell.
  Dependencies come from the OS package manager; the one binary download is
  the Mihomo release above, checksum-verifiable.

- **不可信节点配置**：节点配置来自志愿者提交的公开清单，按敌意输入处理。
  测活前 `harvest.py` 剔除能执行命令/改路由/读本地文件的 OpenVPN 指令
  （`script-security`、`up`、`down`、`plugin`、`management` 等），openvpn
  调用强制 `--script-security 0` 双保险。这两条不许拆。
- **出口 IP 钉死校验**：钉死入口经 `https://api.ipify.org` 核实真实出口
  IP，出口被悄悄换掉能发现。
- **Fail-closed**：组内节点全灭时以 `REJECT` 收尾，流量被拒绝、绝不漏直连。
- **YAML 注入防护**：节点主机名白名单清洗后才进生成的 YAML；server/cipher/
  auth 字段不合格整条跳过。
- **没有 `curl | sh`**：仓库里没有任何把下载管道进 shell 的写法。依赖走系统
  包管理器；唯一的二进制下载是上面的 Mihomo release，可校验和核对。

## What this skill does NOT do / 不做什么

- No collection, upload, or phone-home of user data, usage, or traffic.
- No backdoor, no remote control channel, no auto-update of itself.
- No account registration, no credential harvesting; the only credentials
  involved are the user's own (Cloudflare token in mode 4, gateway passwords
  generated locally).
- It does not promise to unlock streaming services or to pass any specific
  site's risk checks — volunteer IPs are on public lists and may be flagged.

- 不收集、不上传、不回传用户数据、用量或流量。
- 无后门、无远程控制通道、不自我自动更新。
- 不注册账号、不收集凭据；涉及的凭据只有使用者自己的（形态四的
  Cloudflare token、本地生成的网关密码）。
- 不承诺解锁流媒体或通过任何站点的风控——志愿者 IP 在公开清单上，
  可能被标记。

## Reporting / 报告问题

Open a GitHub issue. Security-relevant findings are welcome and will be
fixed in the open, with the fix recorded in `CHANGELOG.md`.

开 GitHub issue 即可。安全相关发现欢迎指出，修复公开进行并记入
`CHANGELOG.md`。
