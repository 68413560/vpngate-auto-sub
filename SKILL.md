---
name: vpngate-home
version: 0.8.0
description: 把 VPN Gate 公开志愿者节点搭成可长期用的日韩家宽出口（JP+KR 双池自动筛选/测活/换班/保鲜，每国一个钉死入口 fail-closed；俄泰小池备胎可选；可选 URnetwork 兜底出口，池全灭或需日韩以外国家时明示降级）。五种形态按家底选：机场合并、境外小机网关、海外直连、Cloudflare Worker 前置、Docker 网关。用户要日本/韩国住宅 IP、家宽出口、VPN Gate 节点池时使用。
---

# vpngate-home：日韩家宽技能包

一句话：把 VPN Gate 的公开志愿者节点，变成能长期用的日韩家庭宽带出口——JP+KR 双池自动筛选、自动换班、自动保鲜，出口 IP 是日本/韩国居民家的宽带，不是机房。

本文件写给执行者：任何有 shell、文件读写和网络访问能力的智能体都能照此执行；人也可以照着手动做。默认日韩双池（JP,KR）。支持 `--preset 日韩|亚太|欧美|全球精选` 选择国家组合，并可用 `--quality clean|balanced|fast` 按纯净、均衡或速度优先选池。

**覆盖边界（先说清）**：本技能覆盖日本、韩国两国（VPN Gate 清单里这两国志愿者池够厚：2026-12-12 实查 JP 志愿者 29 个、KR 38 个）；俄罗斯、泰国是小池备胎（同日实查 RU 8 个、TH 4 个），`--country JP,KR,RU,TH` 可选加入，池薄、换班空间小。其他国家 VPN Gate 清单里节点为零或个位数，构不成池，不要硬凑——需要其他国家或池全灭兜底，走下方可选的「兜底出口（URnetwork）」。

## 安全说明（审查者先读）

完整版见仓库 `SECURITY.md`。要点压缩如下，逐条可在 `scripts/` 源码核对：

- **这是什么**：说明 + Python 脚本 + 配置模板，把 VPN Gate 公开志愿者节点搭成使用者自己设备用的日韩家宽出口。仓库无节点数据、无现成订阅、无我们的服务器、无遥测回传；一切跑在使用者自己的机器 / Cloudflare 账号上。
- **下载 Mihomo 二进制**：代理内核，技能包不能内嵌第三方二进制。只从 `github.com/MetaCubeX/mihomo` releases 取，解压前 `sha256sum` 核对 release 页的 SHA-256 digest。仓库里没有 `curl | sh`。
- **systemd 服务 / cron**（网关形态）：志愿者节点说死就死，池子每约 30 分钟重收割；配置未变不重启，池/钉死变化优先热重载，只有 restart-only 变化或热重载失败才重启。只在本机跑使用者自己的 Mihomo 与配置。
- **Mihomo controller**：仅监听 loopback（`127.0.0.1:9090`），使用持久化随机 secret 做 Bearer 鉴权。`$DIR/controller-secret.txt` 权限为 `0600`，仅供本地管理使用，不随客户端配置分发。即使启用鉴权，也绝不可对外发布 9090 端口。
- **生成密码**：网关各入口（自动池＋每国钉死）防陌生人白用。首跑本地随机生成、存 `0600`；密码与链接写入权限为 `0600` 的本地文件，不写入日志。
- **部署 Cloudflare Worker**（形态四）：用使用者自己的 token 部署到使用者自己的账号当前置；Worker 只转发字节不记录流量（`templates/worker-front.js` 约百行可读）。
- **流量经志愿者节点**：产品本身。节点运营者能看到目标 IP，与任何 VPN 服务商相同；正常流量已有 TLS。我们不运营不监控节点，只测活。
- **不可信输入防护**：节点配置来自公开清单按敌意输入处理——测活前剔除 `script-security`/`up`/`plugin`/`management` 等危险 OpenVPN 指令，openvpn 强制 `--script-security 0`；清单只走 HTTPS；钉死入口经 `https://api.ipify.org` 校验真实出口；组全灭 `REJECT` 不漏直连；主机名白名单清洗防 YAML 注入。
- **唯一明文 HTTP**：ip-api.com 批量查候选节点 IP（免费档），只发节点 IP、无用户数据无凭据；判定影响排位与钉死准入，介意者设 `VPNGATE_IP_API_KEY`（付费 key）切 HTTPS。
- **可选 URnetwork 兜底**：使用者自愿注册自己的 URnetwork 账号、把托管代理 URL 存本地 `0600` 文件；脚本只读该文件生成兜底出口，凭据不进仓库不外发。不注册则完全不启用。
- **不做什么**：不收集/上传/回传用户数据，无后门无远程控制不自我更新，不代注册账号不收集凭据，不承诺解锁流媒体或过风控（志愿者 IP 在公开清单上可能被标记）。

## 先懂这几件事

- **VPN Gate** 是筑波大学的公开学术项目，收集全球志愿者共享出来的自家宽带节点，清单公开、免费。节点是志愿者家里的电脑，说关机就关机——单个节点不可靠，只能靠池子：多备节点、自动测活、死了自动换。
- **OpenVPN** 是这些节点的一种接头方式（节点还支持 SSTP、L2TP，但 Clash/Mihomo 工具链只认 OpenVPN 这一种）。它的握手特征明显，从中国大陆直连会被干扰：节点在国内裸连基本全灭，这是预期现象，不是配置错误。解决办法是让握手从境外发起（形态一、形态二、形态四、形态五），或人本来就在海外（形态三）。
- **客户端内核必须够新**：Mihomo ≥ 1.19.34 才认 OpenVPN 出站；1.19.19 不认，表现为导入后节点全红。Clash Meta for Android 2.11.37 的内置内核偏旧，同样不认；FlClash 最新版内置 1.19.34，可用。
- **public-vpn 段**（清单里 HostName 以 `public-vpn` 开头的节点）是筑波大学的公共中继：一个 IP 挂着上万用户，各家风控库重点标记。它只能当备胎，不能当主力出口。
- **IP 排位口径**（`scripts/build_clash.py` 内置）：候选节点先用 ip-api.com 的 proxy/hosting 字段验一遍，分四档——干净 → proxy-only（被认出是 VPN 出口，只降排位不除名）→ 未知 → hosting=true（机房段，硬标记，只在主池凑不够最低数时当备胎补入）。硬剔除只认机房段：一刀切剔除 proxy 标记，池子会空。
- **出口质量的上限**：志愿者节点里，非公共段、实测存活、非机房段的只是少数（日本一轮约 30 个候选通常 8 个上下入池；韩国池更厚，2026-12-12 实查 38 个志愿者、ip-api 干净 16 个，日本干净 5 个）。池子薄是这个免费来源的固有属性，靠收割养池（累计判活次数）慢慢变厚。双池的意义：一国全灭时另一国顶上，钉死按国家各选各的。

## 第 0 步：盘点资产，选形态

先问清使用者手里有什么，按下表选形态，不要跳步：

| 使用者情况 | 形态 | 一句话原理 |
|---|---|---|
| 已有机场订阅（任何能用的境外节点） | 形态一：机场合并 | 机场当过路门房负责出境，家宽当最终出口 |
| 有一台境外 Linux 小机（自己的/租的/免费领的） | 形态二：网关 | 池子和换班全在机器上跑，手机只连一个普通入口；优先一键部署 `sudo bash scripts/install.sh`（`--dry-run` 预览、失败回滚、`--doctor` 自检） |
| 人在海外 | 形态三：直连订阅 | 无干扰，订阅导入即用 |
| 什么都没有（只有国内网络） | 形态四：Worker 前置 | 免费 Cloudflare 账号上的一个小程序当前置，不用服务器、不用机场 |
| 有境外小机，但不想往宿主机装东西 / 机器上已经在跑 Docker | 形态五：Docker 网关 | 形态二的网关整套装进容器，宿主机只留一个容器和一个数据卷 |
| 想要全自动保鲜、又不想用形态四 | 先领机器，再走形态二或形态五 | 见下方「领一台免费机」 |

### 领一台免费机（什么都没有时）

免绑卡的免费境外机长期存在：免费容器、免费 VPS、云厂商免费档都算。领到后先过验机清单，不合格当场换一台，不要凑合：

**验机清单（跳板要求）**

- [ ] 机器在境外（这是全部意义所在）
- [ ] 出站放得开：能连上 VPN Gate 节点（端口五花八门、多为高位端口，含 UDP/TCP），能拉清单。很多免费机只放行几个常用端口——这种直接淘汰，是免费机最常见的死法
- [ ] 入站有办法让手机连进来（四档，命中哪档用哪档）：①有公网 IP 且能放行端口，最省事，云厂商记得在安全组放行；②NAT 小机有端口映射，用映射出来的端口当入口；③平台只给 HTTPS 形式的端口暴露（不少免费容器只有这种），裸 TCP 入口穿不过 HTTPS 反代，要走 WebSocket 型入口，见形态二「入口变体」；④完全没有入站，用 Cloudflare 命名隧道借门（需要使用者有 Cloudflare 账号和一个能改解析的域名，免费域名可以）
- [ ] Linux（Ubuntu/Debian 均可）＋ root 或 sudo
- [ ] 内存 512MB 以上即可；CPU 一核；硬盘可忽略
- [ ] 能常驻不休眠：闲置就停、到期回收的免费机只适合练手
- [ ] 流量够用：全部上网流量都从它过，免费机流量包小的话看视频烧得快

注意：**跳板自己的 IP 干不干净无所谓**。它只是门房，最终出口是志愿者的家宽，风控看到的是家宽的 IP。再脏的免费机 IP 都能当跳板。

## 形态一：机场合并（有机场订阅）

链路：手机 → 机场节点（前置）→ 家宽节点 → 网站。机场订阅负责「新鲜」，家宽组负责「纯」，全灭时自动降级。

1. 生成家宽池（在任意能联网的机器上）：
   ```bash
   python3 scripts/build_clash.py --country JP,KR --tcp-only --out vpngate-jp-kr.yaml
   ```
   - 默认双池产出 16 个节点（每国 8 个），分组 `自动切换-JP` / `自动切换-KR` / `自动切换`（fallback，日优先）；只想要一国就 `--country JP` 或 `--country KR`
   - **`--tcp-only` 默认不能省**：多数机场节点不转发 UDP，`proto: udp` 的家宽节点挂在这种前置后面握手必挂（表现为前置连不上/节点全红）。只有确认前置节点支持 UDP 转发时才可去掉
2. 打开 `templates/airport-merge.yaml`，填两处：
   - `proxy-providers.airport.url` 填使用者自己的机场订阅链接
   - 把第 1 步产出的 `vpngate-jp-kr.yaml` 里 `proxies:` 段的节点整块粘贴到模板的 `proxies:` 段，每个节点块末尾加一行 `dialer-proxy: "前置"`；节点名同步补进「家宽出口」组的名单。节点尽量多放（双池默认产出 16 个），冗余就是可用时长
3. 把合并后的文件作为一份配置导入客户端（FlClash 等，内核 ≥ 1.19.34），选中「节点选择 → 总出口」
4. 验证：开 ip 查询页，出口应为日本住宅运营商（如 SoftBank、KDDI）或韩国住宅运营商（如 KT、SK Broadband、LG）家庭宽带段，不是机场节点的机房 IP
5. 保鲜：机场部分由客户端按 provider 的 interval 自动拉取；家宽静态名单有半衰期（约一到两周，取决于池子厚度），过期后重跑第 1–2 步覆盖即可。不想手动重做，就把这件事挂成自己的定时任务（每 3–7 天重跑生成＋合并＋推送到使用者的托管地址）

纪律提醒：这种形态没有钉死入口。注册、登录类怕中途换 IP 的活，开工前在「家宽出口」组里手动选定一个节点（注意国家，别中途日韩互跳），全程不换，做完再放回自动。

## 形态二：网关（有境外小机）

链路：手机 → 普通 SS 入口 → 小机上的 Mihomo → 收割池里的家宽节点 → 网站。更新全在机器内部发生，手机端配置永远不变。

### 部署步骤（在小机上以 root 执行）

1. 验机：过一遍第 0 步的验机清单
2. 装依赖：
   ```bash
   apt-get update && apt-get install -y python3 openvpn curl flock
   ```
3. 装 Mihomo ≥ 1.19.34（版本是硬线，低了不认 OpenVPN 出站）：
   ```bash
   # 到 https://github.com/MetaCubeX/mihomo/releases 取对应架构的二进制，
   # 先 sha256sum 核对 release 页公布的 SHA-256 digest 再解压，
   # 放到 /opt/vpngate-gw/mihomo 并 chmod +x，用 --version 核对版本
   ```
4. 放脚本并建服务：
   ```bash
   mkdir -p /opt/vpngate-gw
   cp scripts/build_clash.py scripts/harvest.py /opt/vpngate-gw/
   cat > /etc/systemd/system/vpngate-gw.service <<'EOF'
   [Unit]
   Description=vpngate gateway
   After=network.target
   [Service]
   ExecStart=/opt/vpngate-gw/mihomo -d /opt/vpngate-gw -f /opt/vpngate-gw/config.yaml
   Restart=always
   [Install]
   WantedBy=multi-user.target
   EOF
   systemctl daemon-reload && systemctl enable vpngate-gw
   ```
   没有 systemd 的环境：跳过本步，收割时加 `--no-restart`，用自己的进程管理方式拉起 Mihomo。
5. 首跑收割（默认 JP,KR 双池，生成池子、各入口密码、客户端文件）：
   ```bash
   cd /opt/vpngate-gw
   python3 harvest.py --dir /opt/vpngate-gw \
     --mihomo /opt/vpngate-gw/mihomo --service vpngate-gw \
     --public-host <这台机器的公网 IP 或域名> \
     --country JP,KR --ss-port 443 --pin-port 2053
   ```
   - 入口共三个：自动池（443）＋日本钉死（2053）＋韩国钉死（2054，`--pin-port` 起连续分配，可用 `--pin-ports 2053,2054` 显式指定）。密码首跑随机生成，存在 `sspass.txt` / `sspass-pinned.txt`（日本，沿用旧文件名）/ `sspass-pinned-kr.txt`（均为 `0600`）；配置与链接在同目录 `client.yaml` / `client-pinned-jp.yaml` / `client-pinned-kr.yaml`（均为 `0600`）。把客户端配置安全地交给使用者。只跑一国：`--country JP`，入口退回旧版两个、分组名不变
   - `--public-host` 不填，客户端文件里会留占位符，交付前必须补
6. 放行端口：在云厂商安全组/防火墙放行自动池与两个钉死共三个 TCP 端口（443/2053/2054，入方向）。只放行机器内部防火墙不够，云安全组是另一道门

### 入口变体（免费机的端口受限时）

- **只有端口映射**：把 `--ss-port` / `--pin-ports` 换成映射到本机的端口即可（双池共三个），其余不变（映射须为 TCP）
- **只有 HTTPS 暴露**：SS 是裸 TCP，穿不过平台的 HTTPS 反代。另起一个轻量入口进程（Mihomo 或 sing-box 的 VLESS+WS listener）监听本机一个端口，把流量转进网关的本机 SS 端口；平台的 HTTPS 暴露指到这个 WS 端口，客户端按「平台域名＋443＋TLS＋WS」连。钉死入口同理再开一个 WS 路径。这个入口进程独立于收割，收割重写配置不影响它
- **走 Cloudflare 命名隧道**：cloudflared 把本机入口映射到使用者自己的域名，入口同样建议用上面的 WS 型，客户端按域名＋443＋TLS 连
7. 挂保鲜 cron（每 30 分钟收割一轮；`log()` 自己写 harvest.log，cron 只收 stderr，否则每行双写）：
   ```bash
   cat > /etc/cron.d/vpngate-harvest <<'EOF'
   */30 * * * * root flock -n /run/vpngate-harvest.lock /usr/bin/python3 /opt/vpngate-gw/harvest.py --dir /opt/vpngate-gw --mihomo /opt/vpngate-gw/mihomo --service vpngate-gw --public-host <公网 IP 或域名> 2>> /opt/vpngate-gw/harvest.err
   EOF
   ```
8. 交付验证（缺一不可）：
   - `systemctl is-active vpngate-gw` 为 active
   - 从另一台机器经自动池入口查出口：应为日本或韩国住宅运营商 IP
   - 经两个钉死入口各连查两次：出口 IP 两次完全一致、国家对得上，且分别等于 `harvest_state.json` 里 `pinned_by_country.JP.ip` / `pinned_by_country.KR.ip`

### 收割逻辑（harvest.py 每轮做的事）

1. 拉全量清单，逐国取全部非 public-vpn 节点为候选（默认 JP,KR 两国各收割一轮，一国无池时另一国照常出配置并在日志告警）
2. 逐个用真 OpenVPN 实测存活（并发，单个 25 秒超时）＋ ip-api 验 hosting/proxy
3. 入池条件：实测存活且 hosting=false；proxy=false 优先，其次按累计判活次数（state 文件累积）排序。admitted 与 unknown_alive 两层各自有 TCP 时只留 TCP，proto 缺失或解析异常按非 TCP；层内无 TCP 时整层保留，避免池子被清零
4. 拼分组：每国优选（`优选-JP`/`优选-KR`，url-test）→ 每国自动切换（fallback，优选全灭才落备胎组）→ 总自动切换（fallback，日优先、韩次之、全灭 REJECT）；备胎组（url-test）装 public-vpn 段＋机房备胎。单国运行时分组名退回旧版（优选/自动切换/钉死）
5. 每国钉死一个节点，默认只在判死、下线或生产路径不通时换人。pin 的 Mihomo 数据面验证需两次出口成功，最多 3 次尝试、间隔 3 秒；一次会话成功的节点可能重拨黑洞，不能只凭一次放行。加 `--risk-scoring` 会把入池节点和当前钉死的 IP 发给评分源，初选和换钉优先低风险，优选池排序不变。按默认阈值，活钉死风险 ≥70、候选 ≤30 且低至少 40 分才考虑换人。候选须通过 Mihomo 生产路径实测，最多试 6 个符合阈值的候选，都不通就回测原钉：原钉通则保留，原钉也不通则按生产路径判死、再试其余候选。换钉记入 `PINNED SWITCH` 日志，风险换钉的原因形如 `risk:94->28`。旧版单钉状态（`pinned`）首跑自动迁移到 `pinned_by_country`，日本钉死密码文件与端口不变，老客户端不用重导入
6. 默认按 admitted 顺序逐个验证数据面，每国独立计时。凑满 `TOP_N`、测过 `TOP_N+6` 个或用完 300 秒预算即停止；每次开测前检查预算，最后一测可以超时收尾。已验证的 pin 直接入池，不重复测、不占测量次数或时间预算。仅当 `verified < 3` 时降级，依次用未测 admitted（含预算耗尽后剩余的节点）、`unknown_alive`、已测失败的 admitted（原顺序）补至 `TOP_N`。达到 3 个后只用既有的 unknown demoted 层补位，未测/已测失败 admitted 绝不回填，补不满允许池子不足 `TOP_N`。`--no-pool-verify` 可关闭此层验证，耗时估算见下方参数说明。
7. 每轮从工作目录的 `controller-secret.txt` 读取持久化随机 secret，缺失时生成并以 `0600` 保存，写入网关配置。新配置先过 `mihomo -t` 校验才替换；配置未变不重启，池/钉死变化通过带鉴权的 loopback controller 热重载，restart-only 段变化或热重载失败才重启，日志缺键不能改变已激活结果。
8. 安全纪律（别拆）：节点配置来自志愿者提交的公开清单、按不可信输入处理——测活前 `harvest.py` 会剔除能执行命令/改路由/读本地文件的危险指令（`script-security`、`up`、`plugin`、`management` 等），openvpn 调用强制 `--script-security 0`；清单只走 HTTPS 拉取、无明文兜底。自己改脚本时这两条不许去掉，收割器通常以 root 跑 cron

### 入口的分工（双池三个入口）

- **自动池入口**（`client.yaml` / 日志里的 auto pool 链接）：日常侦察、比价、看地区内容。节点自动换班，IP 会漂移，国家也可能日韩互跳
- **钉死入口**（`client-pinned-jp.yaml` / `client-pinned-kr.yaml`，`client-pinned.yaml` 沿指第一国）：注册、登录、走验证专用，按国家选入口。它直指单个节点——目标节点死了就直接断网，绝不自动跳 IP、更不跳国家。断了就是信号：停手，等下一轮收割确认换钉后再继续

## 形态三：直连订阅（人在海外）

1. 生成订阅文件：
   ```bash
   python3 scripts/build_clash.py --country JP,KR --out vpngate-jp-kr.yaml
   ```
2. 把文件变成固定链接（任选其一）：
   - **自己的服务器放静态文件**：输出到 Web 静态目录（如 nginx/Caddy 的站点目录），路径里带一段随机字符串当口令。订阅地址 = `https://你的域名/<随机路径>/vpngate-jp-kr.yaml`
   - **GitHub 托管（只限公开仓库）**：把 YAML 推到公开仓库，订阅地址用 raw 链接 `https://raw.githubusercontent.com/<用户名>/<仓库>/main/vpngate-jp-kr.yaml`，可套 jsDelivr CDN `https://cdn.jsdelivr.net/gh/<用户名>/<仓库>@main/vpngate-jp-kr.yaml`。私有仓库的 raw 链接带临时令牌，会过期，不能当长期订阅地址。公开仓库等于公开订阅，谁拿到链接谁能用；不想公开的用 Secret Gist（地址是一长串不可猜字符串）或回到服务器托管
3. 挂定时刷新（每 3 小时一轮，覆盖同一地址）：
   ```bash
   0 */3 * * * cd /opt/vpngate-auto-sub && /usr/bin/python3 scripts/build_clash.py --country JP,KR --out <托管路径>/vpngate-jp-kr.yaml >> /var/log/vpngate.log 2>&1
   ```
   脚本自带熔断：拉不到清单或筛完有效节点为 0 时非零退出且不覆盖旧文件，坏刷新盖不掉好订阅
4. 客户端导入订阅链接，把订阅自动更新间隔设为 3 小时以内。地址一次导入、终身不变

## 形态四：Worker 前置（什么都没有）

链路：手机/电脑 → Cloudflare Worker（免费账号）→ 家宽节点 → 网站。Worker 只做一件事：把 OpenVPN 握手从 Cloudflare 的境外网络发起，绕开国内直连的干扰；最终出口仍是志愿者家宽。没有服务器、没有机场、不用绑卡。2026-12 实测整链通过（国内网络 → Worker → 日本节点，出口为 KDDI 家庭宽带段）。

前置条件：一个能改解析的域名，托管在同一个 Cloudflare 账号下。没有域名的先去领一个免费域名（免绑卡的免费域名服务长期存在，领到后把 NS 改到 Cloudflare 即可，NS 生效要等几分钟到数小时）。这一步省不掉：**`workers.dev` 域名在中国大陆被 DNS 污染**（解析直接给假地址），不绑自有域名，这条路在国内基本连不上。

1. 注册 Cloudflare 免费账号（邮箱注册、免绑卡），把域名托管进来（改 NS 到 Cloudflare，免费域名同理）
2. 在控制台 My Profile → API Tokens，用「Edit Cloudflare Workers」模板建一枚令牌；**绑域名还要 Zone → Zone → Read，模板默认不含，建令牌时在 Zone 权限里手动加一行**（事后编辑令牌补也行）。账号 ID 在域名概览页或 Workers 概览页右侧。令牌只从环境变量喂给脚本、不落盘；部署完可在控制台删除或轮换它
3. 部署 Worker（一条命令，脚本在 `scripts/deploy_worker.py`）：
   ```bash
   CF_API_TOKEN=<令牌> CF_ACCOUNT_ID=<账号ID> \
   python3 scripts/deploy_worker.py --domain front.<你的域名>
   ```
   - 脚本会生成一个 UUID、把 `templates/worker-front.js` 推上去、绑好域名，最后打印 FRONT 节点配置片段。UUID 记好，客户端要用
   - 也可以在控制台 Workers 页面手动粘贴 `templates/worker-front.js` 的代码部署（先把里面的 UUID 占位符换成自己的），再在该 Worker 的设置里绑自定义域名。**代码必须整段粘贴，不要手敲**——手敲必抄错括号引号，表现是部署成功、连接一握手就断。绑域名前先确认 DNS 列表里没有同名的 A/AAAA/CNAME 记录，有就先删，否则绑定会因冲突失败。手动部署的人，FRONT 节点片段在 `templates/worker-merge.yaml` 开头，照着填
4. 生成家宽池并合并（用形态四专用模板，不要套形态一的机场模板）：
   ```bash
   python3 scripts/build_clash.py --country JP,KR --tcp-only --out vpngate-jp-kr.yaml
   ```
   - **`--tcp-only` 不能省**：Worker 带不了 UDP，`proto: udp` 的节点挂上来必挂。过滤后池子比其他形态更薄，是这条路的固有代价
   - 打开 `templates/worker-merge.yaml`：填 FRONT 的域名与 UUID，把生成文件里 `proxies:` 段的节点整块粘进去，每个节点末尾加一行 `dialer-proxy: "FRONT"`，节点名补进「家宽出口」组
   - **FRONT 只能被 `dialer-proxy` 引用，绝不能放进任何测速/选择组**——它延迟最低，一旦入组会被测速直接选中，出口就变成 Cloudflare 机房 IP
   - 在国内拉不到 VPN Gate 清单时（直连超时），先借任意临时通道把生成这一步跑完，或用 `--csv` 喂一份清单快照；生成只需要发生一次，不必在裸连环境里硬拉
5. 把合并后的文件导入客户端（内核 ≥ 1.19.34），验证出口为日本或韩国住宅运营商

使用注意：

- **首连可能要重试一次**：隧道第一次建立偶尔超时（预热），再连一次通常即通；通了之后同一隧道可复用。刚绑完域名时证书与解析也要几十秒到几分钟才生效，绑完先等一会儿再测。把这些写进预期，不要当成部署失败来回折腾
- 这种形态没有钉死入口（同形态一）：注册、登录类活开工前在节点组里手动选定一个节点，全程不换
- Worker 本身不用保鲜；家宽名单半衰期约 1–2 周，过期重跑第 4 步重新合并（生成文件会覆盖，FRONT 与 `dialer-proxy` 每次都要重加）
- **UUID 就是这条链的密码**：泄露出去等于把 Worker 变成开放代理，谁都能拿它当跳板。带真实 UUID 的配置片段不要外传
- 免费档额度对个人使用足够（转发本身 CPU 开销极小）；这条线只配短活的纪律同其他形态（见「交付纪律」）

## 形态五：Docker 网关（有境外小机，不想污染宿主机）

链路与形态二完全相同：手机 → 普通 SS 入口 → 容器里的 Mihomo → 收割池里的家宽节点 → 网站。区别只在部署方式——收割器、Mihomo、openvpn 测活全在容器里，宿主机不装依赖、不建 systemd 服务，删容器即卸载。**钉死入口有**，与形态二一样是自动池＋每国钉死（双池共三个入口），钉死 fail-closed 语义不变。

适用人群：有一台境外小机（过第 0 步验机清单），但不想往宿主机装包/改系统；或机器上已经用 Docker 管其他服务，想把网关也收进容器统一启停、迁移时搬数据卷就走。不适用：平台不给 `NET_ADMIN` 权限或 `/dev/net/tun` 设备（不少免费容器平台如此，openvpn 测活建不了隧道，整池会判死）、只给 HTTPS 形式端口暴露（裸 TCP 入口穿不过，见形态二「入口变体」或改走形态四）。

### 与形态二的区别

| | 形态二：裸机网关 | 形态五：Docker 网关 |
|---|---|---|
| 宿主机改动 | 装 python3/openvpn/curl、建 systemd 服务、写 cron | 只装 Docker 本身（已有则零改动） |
| 进程管理 | systemd 拉 Mihomo，cron 跑收割；配置未变不重启，池/钉死变化优先 controller 热重载，restart-only 变化或失败才重启 | 容器入口脚本循环：收割（`--no-restart`）→ 哈希比较，池/钉死变化 controller 热重载，必要时重启 Mihomo；容器靠 `restart: unless-stopped` 保活 |
| 迁移/卸载 | 手动搬 `/opt/vpngate-gw` 并重建服务 | 搬数据卷＋compose 文件；卸载删容器和卷 |
| 性能 | 裸机直跑 | 容器网络多一层 NAT 转发，个人用量无感；CPU/内存开销与裸机基本相同 |
| 额外要求 | 无 | `NET_ADMIN`＋`/dev/net/tun`、容器 DNS 必须显式指定（见下） |

### 部署步骤（在境外小机上）

先按形态二第 3 步取对应架构的 Mihomo ≥ 1.19.34 二进制，命名为 `mihomo` 放在仓库根目录，与下面要写的 `Dockerfile`、`docker-compose.yml`、`entrypoint.sh` 同级，镜像在小机上自己 build。

1. 写 `Dockerfile`：
   ```dockerfile
   FROM debian:bookworm-slim
   RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 openvpn curl ca-certificates util-linux \
    && rm -rf /var/lib/apt/lists/*
   COPY scripts/build_clash.py scripts/harvest.py /opt/vpngate-gw/
   COPY mihomo entrypoint.sh /opt/vpngate-gw/
   RUN chmod +x /opt/vpngate-gw/mihomo /opt/vpngate-gw/entrypoint.sh
   ENTRYPOINT ["/opt/vpngate-gw/entrypoint.sh"]
   ```
   Debian bookworm-slim 的 `coreutils` 提供 `sha256sum`，无需单独安装；`curl` 用于数据面验证和 controller API。
2. 写 `entrypoint.sh`（启动先沿用旧配置开门，再收割；哈希比对决定不动/热重载/重启，另带每分钟 watchdog 防优选粘死节点）：
   ```sh
   #!/bin/sh
   set -u
   DIR=/data
   API=http://127.0.0.1:9090
   MIHOMO_PID=""
   LOADED_HASH=""
   # Copy of the config the running Mihomo actually loaded (0600: it
   # carries listener passwords, like config.yaml itself). Used to tell
   # a hot-reloadable change (pool/pin churn) from one that needs a
   # process restart (listener or controller changes are not applied
   # by a non-forced API reload), and as a rollback if a restart dies.
   LOADED_CFG="$DIR/.loaded-config.yaml"

   harvest() {
     flock -n /run/vpngate-harvest.lock python3 /opt/vpngate-gw/harvest.py \
       --dir "$DIR" --mihomo /opt/vpngate-gw/mihomo --no-restart \
       --public-host "${PUBLIC_HOST:?set PUBLIC_HOST}" \
       --country "${COUNTRY:-JP,KR}" \
       --ss-port "${SS_PORT:-443}" --pin-port "${PIN_PORT:-2053}"
   }

   config_hash() {
     sha256sum "$DIR/config.yaml" 2>/dev/null | cut -d' ' -f1
   }

   mark_loaded() {
     LOADED_HASH=$(config_hash)
     cp "$DIR/config.yaml" "$LOADED_CFG" 2>/dev/null
     chmod 600 "$LOADED_CFG" 2>/dev/null
   }

   start_mihomo() {
     # Does not mark_loaded: callers do that once the process is known
     # alive, so LOADED_CFG always holds a config that actually ran.
     /opt/vpngate-gw/mihomo -d "$DIR" -f "$DIR/config.yaml" &
     MIHOMO_PID=$!
   }

   mihomo_alive() {
     # kill -0 alone is not enough: a crashed Mihomo stays a zombie child
     # of this shell until waited on, and kill -0 succeeds on zombies.
     [ -n "$MIHOMO_PID" ] && kill -0 "$MIHOMO_PID" 2>/dev/null || return 1
     state=$(cut -d' ' -f3 "/proc/$MIHOMO_PID/stat" 2>/dev/null)
     [ -n "$state" ] && [ "$state" != "Z" ]
   }

   # Start Mihomo and only mark the config loaded once the process is
   # verified alive; if it dies on this config, roll back to the last
   # config that actually ran (harvest validates with mihomo -t, so this
   # is a last resort) and verify that one too before marking.
   start_verified() {
     start_mihomo
     sleep 2
     if mihomo_alive; then
       mark_loaded
       return 0
     fi
     wait "$MIHOMO_PID" 2>/dev/null
     if [ -f "$LOADED_CFG" ] && ! cmp -s "$LOADED_CFG" "$DIR/config.yaml"; then
       echo "mihomo died on new config, rolling back to loaded config" >&2
       cp "$LOADED_CFG" "$DIR/config.yaml"
       start_mihomo
       sleep 2
       if mihomo_alive; then
         mark_loaded
         return 0
       fi
       wait "$MIHOMO_PID" 2>/dev/null
     fi
     echo "mihomo failed to start" >&2
     return 1
   }

   restart_mihomo() {
     echo "restarting mihomo" >&2
     if [ -n "$MIHOMO_PID" ]; then
       kill "$MIHOMO_PID" 2>/dev/null
       wait "$MIHOMO_PID" 2>/dev/null
     fi
     start_verified
   }

   # Sections a non-forced API reload does not re-apply: the listeners
   # (ports/passwords/proxy targets) and the top-level socket settings.
   # If any of those changed, only a restart picks the change up.
   restart_only_part() {
     { grep -E '^(mixed-port|allow-lan|mode|log-level|ipv6|external-controller|secret):' "$1"
       sed -n '/^listeners:/,$p' "$1"
     } 2>/dev/null
   }

   controller_curl() {
     if [ -f "$DIR/controller-secret.txt" ]; then
       token=$(cat "$DIR/controller-secret.txt") || return 1
       printf 'Authorization: Bearer %s\n' "$token" | curl -H @- "$@"
     else
       curl "$@"
     fi
   }

   hot_reload() {
     code=$(controller_curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
       -X PUT "$API/configs" -H 'Content-Type: application/json' \
       -d "{\"path\":\"$DIR/config.yaml\"}" 2>/dev/null) || code=000
     [ "$code" = "204" ] || return 1
     mihomo_alive || return 1
     code=$(controller_curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
       "$API/version" 2>/dev/null) || code=000
     [ "$code" = "200" ]
   }

   apply_config() {
     new_hash=$(config_hash)
     if ! mihomo_alive; then
       echo "mihomo not running, starting it" >&2
       start_verified
       return
     fi
     if [ -n "$new_hash" ] && [ "$new_hash" = "$LOADED_HASH" ]; then
       echo "config unchanged, mihomo untouched" >&2
       return
     fi
     if [ -f "$LOADED_CFG" ] \
        && [ "$(restart_only_part "$LOADED_CFG")" != \
             "$(restart_only_part "$DIR/config.yaml")" ]; then
       echo "listener/controller settings changed, restart required" >&2
       restart_mihomo
       return
     fi
     if hot_reload; then
       mark_loaded
       echo "config hot-reloaded via API, existing connections kept" >&2
     else
       echo "hot reload failed, falling back to restart" >&2
       restart_mihomo
     fi
   }

   # Between harvests the fastest pool node can die while the url-test
   # group's "now" stays stuck on it (fallback does not fail over either),
   # black-holing the auto entry even though other pool nodes are alive.
   # Probe through the mixed port once a minute; on failure force a group
   # delay retest (a PUT /proxies/<group> only sets "fixed" and does not
   # move "now" off the dead node), then re-probe. Persistent failure or
   # a dead pin triggers an early harvest, at most once per 10 minutes.
   watchdog_probe() {
     code=$(curl -s -o /dev/null --max-time 8 \
       -x http://127.0.0.1:7890 -w '%{http_code}' \
       https://www.google.com/generate_204 2>/dev/null) || code=000
     [ "$code" = "204" ]
   }

   watchdog_api() {
     python3 - "$API" "$1" "$DIR/controller-secret.txt" <<'PY'
   import json
   import sys
   from urllib.parse import quote
   from urllib.request import Request, urlopen

   api = sys.argv[1]
   switch_preferred = sys.argv[2] == "1"
   headers = {}
   try:
       with open(sys.argv[3]) as secret_file:
           headers["Authorization"] = "Bearer " + secret_file.read().strip()
   except FileNotFoundError:
       pass

   def controller_open(url, timeout):
       return urlopen(Request(url, headers=headers), timeout=timeout)

   try:
       with controller_open(api + "/proxies", timeout=5) as response:
           proxies = json.load(response).get("proxies", {})
   except Exception:
       print("api_error")
       raise SystemExit(1)

   preferred_switched = False
   if switch_preferred:
       # Probe already failed; retest even if the alive flag lags.
       # Covers both single-country groups and per-country suffixes.
       for name in proxies:
           if name.startswith("优选") or name.startswith("自动切换"):
               try:
                   with controller_open(
                       api + "/group/" + quote(name, safe="") + "/delay"
                       "?url=https%3A%2F%2F1.1.1.1%2Fcdn-cgi%2Ftrace"
                       "&timeout=5000",
                       timeout=8,
                   ) as response:
                       if 200 <= response.status < 300:
                           preferred_switched = True
               except Exception:
                   pass

   pinned_dead = any(
       isinstance(group, dict)
       and group_name.startswith("钉死")
       and bool(group.get("now"))
       and isinstance(proxies.get(group.get("now")), dict)
       and proxies[group.get("now")].get("alive") is False
       for group_name, group in proxies.items()
   )

   print("preferred_switched=%d pinned_dead=%d"
         % (preferred_switched, pinned_dead))
   PY
   }

   trap 'kill "$MIHOMO_PID" 2>/dev/null; exit 0' TERM INT

   if [ -f "$DIR/config.yaml" ]; then
     # Serve immediately on the previous config; the first harvest below
     # refreshes it and apply_config hot-reloads (or restarts once if the
     # old config predates the API controller). Waiting for a harvest
     # before starting Mihomo would leave the gateway down for minutes
     # on every container recreate.
     start_verified
   else
     harvest
     while [ ! -f "$DIR/config.yaml" ]; do
       echo "no config yet, retry harvest in 60s" >&2
       sleep 60; harvest
     done
     start_verified
   fi

   LAST_SCHEDULED_HARVEST=0
   LAST_EARLY_HARVEST=0
   HEALTH_FAILS=0
   PINNED_DEAD_TICKS=0

   while :; do
     now=$(date +%s)
     if [ "$LAST_SCHEDULED_HARVEST" -eq 0 ] \
        || [ "$((now - LAST_SCHEDULED_HARVEST))" -ge 1800 ]; then
       # Apply whatever config is on disk after the harvest, even if the
       # harvest exited nonzero: the config may already have been swapped
       # before a late failure, and the running Mihomo would otherwise
       # keep dead nodes forever. The hash comparison in apply_config is
       # what decides, not the exit code.
       harvest || echo "harvest failed (rc=$?), applying config if it changed" >&2
       apply_config
       LAST_SCHEDULED_HARVEST=$(date +%s)
     fi

     probe_ok=0
     watchdog_state=""
     if watchdog_probe; then
       probe_ok=1
       watchdog_state=$(watchdog_api 0 2>/dev/null) || watchdog_state=""
     else
       echo "watchdog probe failed" >&2
       watchdog_state=$(watchdog_api 1 2>/dev/null) || watchdog_state=""
       case "$watchdog_state" in
         *"preferred_switched=1"*)
           echo "watchdog forced group delay retest" >&2
           if watchdog_probe; then
             probe_ok=1
             echo "watchdog probe recovered" >&2
           else
             echo "watchdog probe still failed after switch" >&2
           fi
           ;;
       esac
     fi

     if [ "$probe_ok" -eq 1 ]; then
       HEALTH_FAILS=0
     else
       HEALTH_FAILS=$((HEALTH_FAILS + 1))
     fi
     case "$watchdog_state" in
       *"pinned_dead=1"*)
         PINNED_DEAD_TICKS=$((PINNED_DEAD_TICKS + 1))
         ;;
       *)
         PINNED_DEAD_TICKS=0
         ;;
     esac

     if [ "$HEALTH_FAILS" -ge 2 ] || [ "$PINNED_DEAD_TICKS" -ge 2 ]; then
       now=$(date +%s)
       if [ "$((now - LAST_EARLY_HARVEST))" -ge 600 ]; then
         echo "watchdog triggering early harvest" >&2
         LAST_EARLY_HARVEST=$now
         harvest || echo "early harvest failed (rc=$?), applying config if it changed" >&2
         apply_config
         LAST_SCHEDULED_HARVEST=$(date +%s)
         HEALTH_FAILS=0
         PINNED_DEAD_TICKS=0
       fi
     fi

     sleep 60
   done
   ```
   - 收割退出状态不决定是否应用：入口脚本始终比较哈希；配置未变不动 Mihomo，池/钉死变化通过 controller `PUT /configs` 非 force 热重载并检查 `/version`，保留连接与监听。监听器、controller 等 restart-only 配置发生变化或热重载失败时才重启；重启后验证进程真活（排除僵尸）才标记已加载，死在新配置上自动回滚上一份已加载配置
   - **旧配置升级**：`controller-secret.txt` 尚不存在时，热重载和 watchdog 请求不带鉴权头。首轮收割生成随机 secret 文件（`0600`）并写入新配置，新增的 `secret` 属于 restart-only 段，会触发一次重启使运行配置对齐。此后热重载和 watchdog 都带 Bearer 鉴权；轮换 secret 也需要重启。裸机由收割脚本执行同样的变更判断。
   - `/data/.loaded-config.yaml` 保存已加载配置副本（权限 `0600`），用于哈希判断和回滚；启动时先用已存在的 `config.yaml` 启动 Mihomo，再执行收割，不等收割完才开门
   - watchdog：每 60 秒经 mixed 端口探一次 `generate_204`。收割间隔内最快节点失效时，优选 url-test 的 `now` 会粘在死节点不切换、fallback 也不 failover，池里明明有活节点却全断；探活失败时对优选/自动切换组强制 `GET /group/<组>/delay` 重测（`PUT /proxies/<组>` 只设 fixed、移不动 now），复探恢复即止。探活或钉死 dead 连续 2 个 tick 触发提前收割（最小间隔 600 秒，30 分钟定时收割不变）
   - 收割器把密码与客户端配置存进数据卷的 `sspass.txt` / `sspass-pinned.txt` / `sspass-pinned-kr.txt` 和 `client.yaml` / `client-pinned-jp.yaml` / `client-pinned-kr.yaml`（均为 `0600`）；容器日志只显示文件位置，不打印凭据
3. 写 `docker-compose.yml`：
   ```yaml
   services:
     vpngate-gw:
       build: .
       container_name: vpngate-gw
       restart: unless-stopped
       cap_add:
         - NET_ADMIN
       devices:
         - /dev/net/tun:/dev/net/tun
       dns:
         - 1.1.1.1
         - 8.8.8.8
       environment:
         PUBLIC_HOST: <这台机器的公网 IP 或域名>
         SS_PORT: "443"
         PIN_PORT: "2053"
       ports:
         - "443:443"
         - "2053:2053"
         - "2054:2054"
       volumes:
         - vpngate-data:/data
   volumes:
     vpngate-data:
   ```
   - **`dns:` 必须写**：不写时容器用宿主机局域网 DNS，隧道起来后不可达，出口 IP 核对会全失败（Issue #1 实测坑）。用 `docker run` 时等价写法是 `--dns 1.1.1.1 --dns 8.8.8.8`
   - **`cap_add: NET_ADMIN` 与 `/dev/net/tun` 必须给**：收割测活要真建 OpenVPN 隧道，缺了整池判死。平台不给这两样，这条形态走不通，改走形态二或四
   - **端口映射**：`ports` 左边是宿主机端口、右边是容器端口，必须与 `SS_PORT` / `PIN_PORT` 对齐（韩国钉死是 `PIN_PORT+1`，即 2054，别漏映射）；宿主机 443 被占就改左边和环境变量一起换（NAT 小机用平台映射给的端口）。云安全组/防火墙放行宿主机侧三个 TCP 端口，同形态二
   - **数据卷不能省**：配置、判活账本、钉死记录、各入口密码都在 `/data`。不挂卷，容器一重建密码就变、账本清零，手机端要重新导入
4. 起容器并验证：
   ```bash
   docker compose up -d --build
   docker compose logs -f   # 看首跑收割状态；凭据在权限受限的数据卷文件中
   ```
   交付验证同形态二第 8 步：经自动池入口查出口为日本或韩国住宅运营商；经两个钉死入口各连查两次出口 IP 一致且分别等于数据卷 `harvest_state.json` 的 `pinned_by_country.JP.ip` / `pinned_by_country.KR.ip`。

不用 compose 的等价 `docker run`（先 `docker build -t vpngate-gw .`）：
```bash
docker run -d --name vpngate-gw --restart unless-stopped \
  --cap-add NET_ADMIN --device /dev/net/tun \
  --dns 1.1.1.1 --dns 8.8.8.8 \
  -e PUBLIC_HOST=<公网 IP 或域名> \
  -p 443:443 -p 2053:2053 -p 2054:2054 \
  -v vpngate-data:/data vpngate-gw
```

## 兜底出口（可选）：URnetwork

日韩双池是主力（快、能钉死）；URnetwork 是**稳定因素**，不是替代：池全灭时不至于断线，需要日韩以外国家时有出口。代价写清：慢（实测约 0.57 Mbps 量级，只配小流量）、出口 IP 不钉死会漂、个别提供者是机房网段。**钉死活（注册/登录）永不走 UR**——钉死入口与每国自动组里都没有它，它只坐在总自动 fallback 末尾、`REJECT` 之前：池子活着时轮不到它，全灭才明示降级切过去，再不行 `REJECT` 不漏直连。不注册就跳过本节，主力不受影响。

现行口径（2026-12-12 核 ur.io 官方页）：免费档每天 30 GiB、**1 个**活跃 HTTPS 托管代理（旧口径 5 个已变）、免绑卡免 KYC；SOCKS5/WireGuard 是 Pro（$5/月）。出口经社区提供者家庭连接，多国可选。官方页：https://ur.io/products 、https://ur.io/docs/hosted-proxies 。

### 注册与拿凭据（智能体带使用者做）

1. 打开 https://ur.io 注册：邮箱＋密码即可（也支持手机、Google、Apple、钱包、免资料 Instant Account）。使用者只给邮箱、点验证码/确认邮件；密码由使用者自己定，智能体不保存账号密码。
2. 登录后进 **Proxies**（https://ur.io/app/proxies ）→ **Create proxy** → 类型选 **HTTPS**（免费档；SOCKS5 带 Pro 徽标别选）→ 选地点（国家/地区/城市，或 Best available）→ **Create HTTPS proxy**。
3. 复制代理 URL，形如 `https://<token>.<host>:<port>`。**URL 即凭据**（token 是唯一凭证）：存成本地文件并 `chmod 600`，不进仓库、不发聊天、不写日志。泄露就在 ur.io 删掉该代理重建。
4. 顺手确认不把自己变出口：账号设置里 Provide 保持关闭/Never（装 App 不会自动当出口，Android 默认关；确认一遍不吃亏）。

### 接入（五种形态通用）

- 订阅/合并形态：`build_clash.py --ur-proxy-file <0600文件> --check-ur`（或环境变量 `VPNGATE_UR_PROXY`；`--no-ur` 强制不用）。`--check-ur` 先经 UR 出口查 ip-api：`hosting=true` 直接中止生成不覆盖旧订阅，换个地点重建代理再试；`proxy=true` 只警告（公开出口常见）。
- 网关/Docker 形态：把 URL 文件放网关目录 `ur-proxy.txt`（`chmod 600`），harvest 每轮自动读取（或 `--ur-proxy-file` 指定、`--no-ur` 关闭）。每轮先验出口纯净度：`hosting=true` 本轮丢弃 UR、只剩池子＋`REJECT` 并记日志；验不过（unknown）保留。接入后多一个 **UR 入口**（默认端口 2055，`--ur-port` 可改，安全组/端口映射记得放行），客户端文件 `client-ur.yaml`，密码 `sspass-ur.txt`（0600）。
- 切 UR 前的纪律：它是降级不是升级。自动池全灭切过去后，速度慢、IP 可能漂移，适合查资料、比价、临时顶上；注册登录等钉死池恢复，或手动选 UR 入口时心里清楚 IP 不保证连贯。

## 客户端：Clash Verge（桌面端）注意事项

文档其余部分以手机端 FlClash 为例，桌面端 Clash Verge Rev 同样可用（内置 Mihomo 内核），但有几个坑（以下 Verge 条目尚未在真机验证，来自 Issue #1 反馈与外部审查）：

- **内核版本**：OpenVPN 出站 Mihomo v1.19.25 起才有，本技能已验证版本 1.19.34；设置里看内核版本，低于 1.19.25 不认 OpenVPN 出站，1.19.25–1.19.33 未验。偏旧就切 Alpha 内核或升级 Verge。节点全红先查这个
- **导入方式**：形态一/四的合并文件是完整配置，用「本地配置/拖拽 YAML」导入，不要当订阅链接加（它不会自动更新，家宽名单过期要重生成再导入）；形态三的订阅链接才走订阅导入
- **Merge/Script 增强会覆盖**：Verge 的全局/配置增强（Merge、Script）可能改掉模板的 `dns:` 段、proxy-groups，甚至重命名 `dialer-proxy` 指向的前置组，修复会被静默冲掉，表现为导入成功但前置不通或 DNS 泄漏。排障先关掉全部增强再测，确认通了再逐个加回、逐个验
- **端口与模式**：模板 `mixed-port: 7890` 与 Verge 默认 7897 不同，以导入配置为准，别两边混填；系统代理模式不代理 UDP，桌面端建议开 TUN 模式（需服务模式/管理员权限），否则部分应用绕过代理
- **TUN 栈**：开 TUN 时网络栈选 system 或 mixed，不要 gvisor——套娃代理（前置+OpenVPN）高延迟下 gvisor 易吞吐暴跌/假死
- **前置域名解析**：前置机场节点若是域名，`proxy-server-nameserver` 必须走直连 DNS（模板已带），别让 Merge/Script 改成经代理组解析，否则 TUN 下前置自己先 DNS 死锁
- **更新后重启内核**：Verge 更新订阅/配置后旧 OpenVPN 常驻连接可能不销毁，排障时重启内核（或退出重开 Verge），只点刷新不算数

## 保鲜机制总览

| 形态 | 谁在更新 | 更新什么 | 使用者要做什么 |
|---|---|---|---|
| 一（机场合并） | 客户端自动拉机场部分；家宽部分靠冗余＋定期重生成 | 机场名单（自动）、家宽静态名单（半衰期约 1–2 周） | 基本不管；家宽名单过期时重跑一次生成合并（或交给智能体挂定时） |
| 二（网关） | 机器上的收割 cron，每 30 分钟 | 整池实测、换班、换钉判定、配置热替换 | 什么都不用管，手机端配置不变 |
| 三（直连订阅） | 生成机上的 cron，每 3 小时 | 订阅文件覆盖同一托管地址 | 客户端开自动更新即可 |
| 四（Worker 前置） | 家宽静态名单定期重生成后重新合并；Worker 本身不更新 | 家宽名单（半衰期约 1–2 周） | 名单过期时重跑生成＋合并（FRONT 与 dialer-proxy 要重加） |
| 五（Docker 网关） | 容器入口脚本每 30 分钟收割；哈希未变不动 Mihomo，池/钉死变化热重载，必要时才重启 | 整池实测、换班、换钉判定、配置热替换 | 什么都不用管，手机端配置不变；宿主机只保证 Docker 与容器活着 |

## 交付纪律（原样传达给使用者，不要删改）

- 注册、登录、走验证：用钉死入口（形态二、五），或开工前在节点组里手动钉死一个节点（形态一、三、四），全程不换，做完再放回自动
- 钉死的语义是 fail-closed：目标节点死了就断网，这是设计如此，不是故障；绝不允许为了「不断线」把钉死入口改成自动跳 IP
- 重要账号、密码、支付：永远不走这条线。节点是陌生人家的电脑，这条线只配侦察、比价、地区情报、注册前线这类短活
- public-vpn 段只当备胎：它的 IP 被上万人共用、被风控库重点标记，自动池落到备胎组时，出口质量按最差预期算
- 出身干净不等于前科清白：同一日韩 IP，不同检测站能给出从「极度纯净」到中风险的完全不同的分。别拿池子里的 IP 当长期身份
- 每个节点只用 VPN Gate 的公开账号（vpn/vpn）连接，不收集、不保存任何节点方的凭据
- 国家别中途跳：自动池可能日韩互跳，地区敏感的活选 `自动切换-JP` / `自动切换-KR` 组或对应钉死入口，别用总自动切换
- DNS 必须跟流量同出口：所有模板和脚本生成的配置都带 `dns:` 段，nameserver 用 DoH 并以 `#组名` 指定经家宽组解析，客户端用 fake-ip 防本地抢先解析。删掉或改成本地 DNS，出口 IP 再干净也会被「IP 一国、DNS 另一国」出卖（ping0 等站专查这个）

## 故障速查

| 现象 | 先查什么 |
|---|---|
| 导入后节点全红/全部超时 | 客户端内核版本。低于 Mihomo 1.19.34 不认 OpenVPN 出站，升级客户端（或换 FlClash 最新版）再试，不要先怀疑节点 |
| 在国内直连订阅全灭 | 预期现象：OpenVPN 握手被干扰。改走形态一（挂前置）、形态二/五（网关）或形态四（Worker 前置），不是配置写错了 |
| 网关手机连不上，但机器上服务正常 | 云安全组是否放行了三个入口端口（443/2053/2054，入方向 TCP）。机器内防火墙和云安全组是两道门，缺一不可 |
| 韩国钉死入口连不上、日本的正常 | 2054 端口漏放行/漏映射（双池新增的第三个入口），或韩国池本轮无活节点看 `harvest.log` 的 `pool[KR]` |
| 自动池能用、钉死入口不通 | 看 `harvest.log` 最近一轮：该国钉死节点可能刚被判死、正在换钉（日志有 `PINNED SWITCH [JP/KR]` 行）。等一轮收割（≤30 分钟）再连；查 `harvest_state.json` 的 `pinned_by_country` 与出口是否一致 |
| 池子越来越薄、优选经常落备胎 | 免费池的固有波动。查 `harvest.log` 的 alive/admitted 计数：候选 30 多个、实测活 10 个上下、入池 8 个上下属正常区间；连续多轮入池为个位数低位，才需要考虑换时段或放宽 `--top-n` |
| 出口 IP 不是日韩/不是住宅段 | 形态一先查 `dialer-proxy` 是否每个家宽节点都加了、以及「总出口」是否选中；形态二/五查当前是否落到了备胎组；形态四先查 FRONT 是否被误放进测速组（被选中时出口是 Cloudflare 机房 IP）、再查每个家宽节点的 `dialer-proxy` |
| 形态四：节点一片超时/红 | 先查池子里是否混了 `proto: udp` 节点——Worker 带不了 UDP，生成时漏加 `--tcp-only` 就会这样；剔掉 UDP 节点或重跑生成 |
| 刷新后订阅变空/配置没了 | 脚本有熔断，正常情况下不会发生；先看日志里是 fetch 失败还是 0 节点退出，旧文件应仍在原地 |
| 形态四：workers.dev 地址连不上 | DNS 污染（国内解析给假地址），不是部署问题。必须绑自有域名，用域名连 |
| 形态四：第一次连超时、第二次就通 | 隧道预热现象，属正常。先重试一次再下结论 |
| DNS 泄漏检测显示解析器不在日韩（在本地/机房） | 配置里的 `dns:` 段被删了或客户端开了 DNS 覆写。用模板/脚本重新生成配置导入；FlClash 等客户端若有「覆写 DNS」开关，关掉或按模板的 dns 段设置 |
| 形态一：前置连不上/家宽节点全红，机场本身正常 | 多半是 UDP：机场节点不转发 UDP 而家宽池里混了 `proto: udp` 节点。生成时加 `--tcp-only` 重跑合并 |
| Clash Verge 导入后不通，手机端同配置正常 | 查 Verge 内核版本（≥1.19.34）、Merge/Script 增强是否覆盖 dns/分组、是否误把合并文件当订阅导入。见「客户端：Clash Verge」节 |
| 网关自动池/钉死入口用一会儿全断、重启就好 | 网关侧使用 IP 字面量健康检查 `https://1.1.1.1/cdn-cgi/trace`、`expected-status: 200`、30 秒、`timeout: 3000` 和 `lazy: false`；死节点粘住的代价更高，30 秒检查可更快触发重拨，形态五另有 watchdog 强制组重测兜底。重跑收割应用新配置 |
| 形态五：出口 IP 核对全失败 | 容器 DNS 没显式指定：compose 写 `dns: [1.1.1.1, 8.8.8.8]`（docker run 加 `--dns 1.1.1.1 --dns 8.8.8.8`），隧道起来后容器默认的局域网 DNS 不可达 |
| 形态五：整池判死、一个节点都入不了池 | 先查 `cap_add: NET_ADMIN` 与 `/dev/net/tun` 设备给了没有——缺了 openvpn 测活建不了隧道；平台不给这两样就改走形态二或四 |
| 形态五：容器在跑但手机连不上入口 | 查端口映射三处对齐：compose `ports` 左侧宿主机端口（含韩国钉死 2054）、环境变量 `SS_PORT`/`PIN_PORT`、云安全组放行端口；再看 `docker compose logs` 里 Mihomo 是否真起来了 |
| 形态五：重建容器后密码变了、手机要重新导入 | 数据卷没挂或卷被删：`/data` 必须挂命名卷，密码与账本都在里面 |
| 形态五：收割日志正常但出口一直是旧节点 | 检查 `config.yaml` 与 `.loaded-config.yaml` 哈希、controller `/version` 及 entrypoint 热重载日志；池/钉死变化应通过 loopback API 热重载，监听器等 restart-only 变化才重启 |
| UR 兜底没生效/自动池全灭直接断 | 查 UR 文件在不在（订阅形态 `--ur-proxy-file`、网关 `<dir>/ur-proxy.txt`，0600）、URL 形状对不对；网关看 `harvest.log` 的 `UR exit check` 行，`hosting` 本轮会被丢弃，换地点重建代理 |
| UR 入口连不上、日韩入口正常 | 2055 端口漏放行/漏映射，或 UR 免费额度当天用完（30 GiB/天，UTC 零点重置），或代理被删/闲置约 30 天被回收，去 ur.io Proxies 页确认还在 |
| 出口突然变慢、IP 不是日韩 | 多半池全灭已降级切 UR（明示降级，属设计）。看日志池计数，池恢复后自动切回；注册登录别在这时做 |
| 形态四：Worker 部署成功但一连就断 | 多半是手动粘贴/手敲代码时抄错了字符。改用 `scripts/deploy_worker.py` 接口推送，或整段重新粘贴模板代码 |

## 附：脚本速查

**scripts/build_clash.py**——订阅生成器（形态一、三用，形态二的备胎层也由它产出）

```
python3 scripts/build_clash.py [--country JP,KR] [--out vpngate-jp-kr.yaml] [--top-n 8] [--min-main 3] [--csv 快照文件] [--tcp-only] [--ur-proxy-file <0600文件>] [--check-ur] [--no-ur]
```

- `--country` 国家代码逗号列表，默认 `JP,KR` 双池（每国一组 `自动切换-<CC>`，总 `自动切换` fallback 日优先）；`JP,KR,RU,TH` 加俄泰备胎小池；单代码即旧版单池。`--top-n` 每国主池数量，默认 8；`--min-main` 主池最低线，默认 3，机房备胎只补到这条线；`--csv` 读本地清单快照（离线调试），不给则在线拉官方清单，拉取失败直接报错退出；`--tcp-only` 剔除 `proto: udp` 节点（前置带不了 UDP 时用：形态四必加，形态一默认加、确认机场支持 UDP 转发才可省）
- `--ur-proxy-file`/`--ur-proxy`/`VPNGATE_UR_PROXY`：可选 URnetwork 兜底出口（见「兜底出口」节），坐总 fallback 末尾 `REJECT` 前；`--check-ur` 生成前验出口纯净度，`hosting=true` 中止；`--no-ur` 强制不用。无 UR 配置时与旧版一致
- 环境变量：`VPNGATE_IP_CHECK=0` 关掉 IP 检测退回纯评分排序；`VPNGATE_IP_CHECK_BUDGET` 检测时间预算秒数，默认 25。检测结果本地缓存 6 小时
- 输出：stdout 只给一行 JSON 摘要，其余诊断走 stderr；写文件先写临时文件再原子替换

**scripts/deploy_worker.py**——Worker 前置部署（形态四用）

```
CF_API_TOKEN=<令牌> CF_ACCOUNT_ID=<账号ID> \
python3 scripts/deploy_worker.py [--domain front.example.com] [--name vpngate-front] [--uuid <UUID>]
```

- 把 `templates/worker-front.js` 推到使用者的 Cloudflare 账号：UUID 不给则自动生成并替换进代码；给 `--domain` 则绑自定义域名（域名须已托管在该账号下），不给则启用 workers.dev 地址并打印污染警告
- 最后打印 FRONT 节点配置片段（vless＋ws＋tls），加进 Mihomo 配置后给每个家宽节点配 `dialer-proxy: "FRONT"`
- 只依赖 python3 标准库；令牌用「Edit Cloudflare Workers」模板创建

**scripts/harvest.py**——网关收割器（形态二用，跑在网关机上；形态五跑在容器里，加 `--no-restart`）

```
python3 scripts/harvest.py --dir <工作目录> --mihomo <mihomo 二进制路径> \
  --service <systemd 服务名> --public-host <公网 IP 或域名> \
  [--country JP,KR] [--ss-port 443] [--pin-port 2053] [--pin-ports 2053,2054] [--top-n 8] \
  [--risk-scoring] [--risk-url-template 'https://ip.xbuding.com/ip/{ip}'] [--risk-cache-ttl 10800] \
  [--risk-pin-min 70] [--risk-candidate-max 30] [--risk-switch-gap 40] [--risk-unknown-score 60] \
  [--concurrency 4] [--test-timeout 25] [--ss-password <密码>] \
  [--pin-password <密码>] [--no-restart] [--no-pool-verify] [--pool-verify-budget 300] \
  [--ur-proxy-file <0600文件>] [--ur-port 2055] [--no-ur]
```

- 工作目录里维护：`config.yaml`（生产配置）、`harvest_state.json`（判活账本＋`pinned_by_country` 每国钉死记录）、`harvest.log`、`controller-secret.txt`（随机生成并持久化，0600）、`sspass.txt` / `sspass-pinned.txt` / `sspass-pinned-kr.txt`（密码，0600）、`client.yaml` / `client-pinned-jp.yaml` / `client-pinned-kr.yaml`（交付给使用者的客户端配置）
- `--country` 默认 `JP,KR` 双池；`--pin-port` 是第一国钉死端口、其余国家连续顺延（JP 2053、KR 2054），`--pin-ports` 显式逐国指定；`--pin-password` 只管第一国，其余国家密码文件自动生成
- **`--risk-scoring` 默认关闭**。开启后，收割器会经 HTTPS 把入池节点和当前钉死的 IP 发给评分源（默认 `ip.xbuding.com`）。自定义 `--risk-url-template` 须在路径或查询参数中含 `{ip}`，响应须含 `Risk: NN%`。成功结果存入 `harvest_state.json` 的 `risk_cache`，`--risk-cache-ttl` 默认 10800 秒（3 小时，设 0 每轮重查），7 天清理，失败不缓存
- `--risk-pin-min` 设原钉风险下限（70），`--risk-candidate-max` 设候选上限（30），`--risk-switch-gap` 设最小降幅（40）。未知分只按 `--risk-unknown-score`（60）参与排序，不触发风险换钉。同分沿用入池次序，四项均取 0–100 的整数
- 密码不给参数时：有文件读文件，没有就随机生成并存为 `0600`；客户端配置文件同为 `0600`，脚本不把密码或链接写入日志
- UR 兜底：默认读 `<dir>/ur-proxy.txt`（存在即启用，0600），`--ur-proxy-file` 指定、`--no-ur` 关闭；每轮验出口纯净度，`hosting=true` 本轮丢弃；UR 入口默认 2055（`--ur-port`），客户端 `client-ur.yaml`、密码 `sspass-ur.txt`
- `--no-restart`：只校验＋换配置，不动服务（非 systemd 环境用，形态五容器内必加，重启 Mihomo 由入口脚本做）
- 默认优先 TCP：admitted 与 unknown 两层各自有 TCP 时过滤非 TCP；层内没有 TCP 则保留整层。pin 与池候选均需两次出口验证成功，最多尝试 3 次，间隔 3 秒；一次成功不能证明会话可重拨
- 池数据面验证默认开启：依次验证 admitted，凑满 `TOP_N`、已测 `TOP_N+6` 个或耗尽本国预算即止。pin 已验证，不占预算和测量数。仅 `verified < 3` 时按未测 admitted → `unknown_alive` → 已测失败 admitted（原顺序）降级回填至 `TOP_N`；`verified >= 3` 时只用既有的 unknown demoted 层补位，未测/已测失败 admitted 绝不回填。`--no-pool-verify` 关闭验证并恢复 admitted + unknown 的旧顺序。
- `--pool-verify-budget`：每国独立的池验证预算，默认 300 秒，`0` 不限时，负数无效。按耗时构成估算（非实测）：成功节点通常有固定等待 2 + 3 秒和两次 curl 出口请求，约 6–9 秒；`TOP_N=8` 全过约 1 分钟/国。失败节点最坏会发起 3 次 curl，每次上限 25 秒，另有启动、重试等待和清理开销。默认双国串行验证预算合计约 10 分钟；只在开测前检查预算，不中断在途测试，因此每国还可能多花最后一个节点的最坏耗时。这不是整轮收割的硬上限。
- 网关 url-test/fallback 检查间隔为 30 秒（url-test `tolerance: 50`，两组 `timeout: 3000`）；客户端订阅仍为 180 秒。controller 仅监听 `127.0.0.1:9090`，通过 `controller-secret.txt`（0600）中的持久化随机 secret 鉴权，绝不可对外发布 9090 端口。
- 依赖：python3、openvpn 二进制、Mihomo ≥ 1.19.34、curl（生产路径实测用）
# v0.8 池子加厚

`build_clash.py` 默认 `--top-n 16`，会把每国全部合格行送入 ip-api（缓存复用并按批次上限分批）。hosting 与 public-vpn 永远显示为备胎；`clean` 不接纳备胎，`balanced/fast` 可补满。默认 `<out>.state.json` 累积 72 小时快照，损坏自动退回单次快照；`--no-state` 可关闭。主 API 与日文 API 默认并集；第三方 jsDelivr 镜像默认关闭，`VPNGATE_USE_MIRROR=1` 才并集，镜像经过同一 CSV/信誉/测活流程，报告输出端点贡献与漏斗。源头仍是部分志愿者清单，池厚不代表全网覆盖。

## 手机国内连接加固

以 [MOBILE.md](MOBILE.md) 为本轮入口部署与订阅拼装的最新说明，旧形态一的机场回退描述由全灭不直连取代。前置可进入专用测速组，但不得成为最终出口。手机内核版本需现场核对。

## 场景预设（仅在已有可用外网前置时）

`build_clash.py --scenario privacy|ai|streaming|gaming|shopping|devtest|rotation` 映射国家、quality 与节点数：privacy=JP/KR clean 8；ai=US/GB/DE/JP balanced 12；streaming=JP/US/GB/DE balanced 12；gaming=JP/KR fast 8；shopping=JP/US/GB/DE clean 8；devtest=全球精选 balanced 16；rotation=JP/KR fast 16。场景用途仅为合法隐私、地区内容可用性及开发测试。当前生成器健康检查固定 180 秒，自动切换组均自动；钉死入口可在生成配置中手动选择。

## 自动保鲜

可用 `DEST=/私有托管路径 SCENARIO=privacy scripts/refresh_subscription.sh`，每 3–7 天由 cron 调用。配置 Mihomo CLI 后会先生成、可选合并、`mihomo -t` 校验，通过后才原子替换；失败保留旧文件。托管端应设为私有，订阅链接、凭据及私钥不得提交或公开。示例：`17 4 */3 * * DEST=/srv/private/sub.yaml SCENARIO=privacy /path/to/repo/scripts/refresh_subscription.sh`。流媒体/AI 解锁没有实测，不作结论。

### 断线恢复预算（设计值，未真机实测）
| 故障 | 发现 | 切换 | 总预算 |
|---|---|---|---|
| 家宽节点死（自动池） | 健康检查 ≤30 秒 | fallback/url-test 切下一节点 | ≤60 秒 |
| 前置死（多前置） | 健康检查 ≤30 秒 | fallback 切下一前置 | ≤60 秒 |
| Mihomo 进程死 | systemd 立即发现 | RestartSec=2 拉起 | ≤10 秒 |
| 网关机器重启 | systemd 自启 | 池子用上次配置先起、收割随后刷新 | ≤60 秒恢复入口 |
| 钉死节点死 | 下一轮收割（约 30 分钟） | 换钉 | **例外**：钉死 fail-closed，恢复慢于一分钟；要快恢复用自动池入口 |
