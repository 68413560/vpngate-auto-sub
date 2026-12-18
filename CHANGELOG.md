# 升级日志

每条写清：改了什么、修的是哪个 bug、怎么验的。新的在上。
版本规则（2026-12-11 定）：按天归组——2026-12-09 首发 v0.1、12-10 一批 v0.2、12-11 一批 v0.3；以后大改动进一位，小修记日志不跳号。日志中旧「v2 / v2.1 / v3」是内部迭代名，对应关系：v2、v2.1 属 v0.1，v3 重构属 v0.2。

## v0.8.0 · 2026-12-18 · 加厚候选池与快照累积

- 面板状态条加池子健康判语（告急/偏薄/健康一眼看懂）、空状态给下一步。
- 场景预设 `--scenario`（隐私/AI/流媒体/游戏/比价/多地区测试/轮换）、订阅自动保鲜脚本（校验后原子替换）、网关一键部署 `scripts/install.sh`（自动生成配置密钥、失败回滚、--dry-run/--doctor）、断线恢复预算（节点/前置死 60 秒内切换，钉死为例外明示）。

- 待推版追加手机国内连接加固（不另升版本）：多前置模板、严格 TCP 订阅合并器、HY2/Trojan WS+TLS 独立入口模板与 MOBILE.md；移除模板直接出口回退。官方支持与未实测边界分别记录。

- 全部合格行进入信誉校验；默认池深提升至 16，hosting/public-vpn 仅作明确标注的最后备胎，balanced/fast 可补满，clean 仍只收干净节点。
- 主 API、日本官方 API 与可选 jsDelivr 镜像并集去重；单端点失败不阻断，镜像默认关闭，`VPNGATE_USE_MIRROR=1` 才启用并在报告中列出来源。
- build_clash 默认写入 `<out>.state.json`，累积 72 小时内快照并集；损坏 state 自动降级单次快照。
- 输出 ip-api 漏斗计数与备胎清单；源头仍是部分志愿者清单，池厚受上游限制。

## v0.7.0 · 2026-12-18 · 国家预设、选优分档与官方备用清单

- 日本官方 API 与主 API 默认并集，进入原有筛选及测活管线；第三方镜像开关 `VPNGATE_USE_MIRROR` 默认关闭。其他候选 IP 源（公开代理清单、WARP、Proton 免费档、Tor）调研后未接入：非家宽或无合规公开入口。
- 新增 `--preset`（日韩、亚太、欧美、全球精选）与 `--quality clean|balanced|fast`；build_clash、harvest 使用同一排序口径，池薄时自动保留候选并降级补足。
- VPN Gate 清单本轮按要求未实查（本机此前为空响应）；预设基于仓库既有公开分布记录，未知国家会自然空池并告警。

## v0.6.0 · 2026-12-15 · 网页控制台工作台

- **改什么**：将 `scripts/console.py` 页面升级为中文工作台，加入节点状态汇总、四档纯净度、表格筛选/排序、当前节点标记、延迟列、最多 4 并发的可见节点测速、复制与订阅操作；API 增加 `summary` 和每节点 `purity`，`/api/nodes` 也提供 purity。刷新保留筛选控件与延迟结果，出口 IP 仍按需探测，订阅仍按原始字节下载。保留 token、CSP/no-store/nosniff、textContent、Clash secret 隔离、拒绝携凭据重定向、回环默认绑定及只读降级。
- **为什么**：把原有查看和单项操作页扩展成可管理节点池的本地工作台，同时维持单文件标准库与既有安全边界。
- **怎么验**：`python3 -B -m unittest discover -s tests` 实跑 **85 例全绿**；`python3 -m py_compile scripts/console.py` 通过。新增测试覆盖统计计数/纯净度分布/均值、四档 purity、工作台控件及页面无 `innerHTML`。未验真实 Mihomo、浏览器交互与剪贴板、真实出口 IP 探测。

## v0.5.2 · 2026-12-15 · 审查修复（重定向凭据 / 慢连接 / 上游上限）

- **改什么**：①`scripts/deploy_worker.py` 的 Cloudflare API 调用禁用重定向跟随——urllib 默认跟随 30x 并把 `Authorization: Bearer <CF token>` 转发到重定向目标主机，现与 console.py 一致走 `_NoRedirect` opener，30x 按 HTTPError 返回 `success=False`（既有两例 mock 由 urlopen 改 build_opener）；②`scripts/console.py` Handler 连接设 10 秒 socket 超时，未认证慢连接（只发半截请求行）不再无限期占线程，测速等服务端内部长等待不受影响；③`_fetch_json` 上游响应上限 8 MiB，超限抛「上游响应过大」，不再一次性吃内存。`/api/egress` 上游失败返回 200 `{"ip": null}` 是既定降级口径（既有三例锁定），不改。
- **怎么验**：`python3 -B -m unittest discover -s tests` 83 用例全绿（新增 3 例：deploy 重定向不跟随且 opener 带 _NoRedirect、上游超 8 MiB 拒绝、Handler 超时 10 秒）；未联网实测 Cloudflare API 重定向与真实 Mihomo/egress 上游，均为本地 mock/回环验证。三语 README 版本更新为 v0.5.2。

## v0.5.1 · 2026-12-14 · 网页控制台小样（可选组件）

- **改什么**：新增纯 Python 标准库单文件 `scripts/console.py`，内嵌中文页面；读取报告与订阅，按名称合并节点字段、保留原始 YAML 配置片段，提供信誉展示、按需出口 IP 探测和订阅导出。显式配置 Clash/Mihomo 本地 API 后探活，成功才显示代理组切换与每节点延迟测速，失败自动降级只读；每行可复制片段与带 token 的订阅链接。默认仅绑定 `127.0.0.1`，随机 token 保护所有页面和 API，非回环绑定警告；添加 CSP/no-store/nosniff，动态文本用 textContent 防 XSS，Clash secret 仅通过 Bearer 头发送并阻止上游重定向携带凭据。中文 README 补启动、三层机制与安全说明，三语 README 第 3 行版本更新为 v0.5.1；原有三个脚本不变。
- **为什么**：给本地节点池提供可选的查看和操作入口；没有控制 API 或客户端暂不可达时仍能查看节点、导出订阅并复制配置，不影响现有命令行路径。
- **怎么验**：`python3 -B -m unittest discover -s tests` 共 80 用例全绿（旧 52＋新增 `tests/test_console.py` 28 例），覆盖 token/安全响应头、报告合并与损坏回退、YAML 引号和分组隔离、订阅下载、只读降级、本地假 Clash 的探活/切换/延迟/Bearer 转发、上游错误与重定向拒绝、按需出口探测与失败回退、默认绑址和非回环警告；`python3 -m py_compile scripts/console.py` 通过。测试只连接 127.0.0.1 本地服务，临时文件限制在仓库内；未验真实 Mihomo、浏览器交互与剪贴板、真实公网出口 IP 探测。

## v0.5 · 2026-12-14 · 第三轮审查修复（小修，不跳号）

- **改什么**：①临时文件符号链接劫持——harvest 密码/状态/配置拷贝与 build_clash 输出/缓存的原子写全部改 `tempfile.mkstemp` 随机同目录临时文件（O_EXCL、0600、fsync 后 replace），不再用可预测的 `tmp.<pid>`；②CLI 数值范围校验——harvest `--top-n>=1`、`--concurrency 1..64`、`--test-timeout 1..600`，build_clash `--top-n>=1`、`--min-main>=0`，非法值启动前参数错误退出；③deploy_worker `--name`/`--domain` 校验——名称只许 ASCII 字母数字下划线连字符，域名按 DNS 标签规则校验，防 API 路径与打印 YAML 注入；④信誉 IP 与内嵌 remote 一致性——remote 为 IP 字面量且与 CSV IP 不一致的节点默认排除（信誉判定针对的地址必须就是实际连接地址），域名 remote 记未核实（报告 `remote_ip_match: null`）不误杀；不一致占比异常高（可核对数>=4 且占比>50%）时判断数据源本身对不齐，降级为只标记不排除，占比与动作写 stderr 日志、节点报告与 summary `remote_check`。
- **为什么**：第三轮审查 7 条——root 运行时可预测临时名可被预置符号链接覆写任意文件；信誉检查查 CSV IP、实际连 remote，两边不对账等于检查可被绕过。
- **怎么验**：`python3 -B -m unittest discover -s tests` 52 用例全绿（新增 `tests/test_round4_residual.py` 9 例：预置符号链接哨兵不被写、CLI 非法值退出码、部署注入拒绝、不一致排除与高占比降级标记）；未验真机 Mihomo/systemd 与真实清单不一致占比（首跑看 `remote-check` 日志行）。

## v0.5 · 2026-12-14 · 第二轮审查残留修复（小修，不跳号）

- **改什么**：①节点清单完整性校验——表头必需字段、`*vpn_servers` 开头必须有结尾 `*`、每行字段齐全、Content-Length 对账，截断/残缺响应整份拒绝、不再当小池激活；②ip-api 部分失败不再清零已得判定（按批隔离失败），未知判定存活节点降级进优选池（排已知干净之后、永不钉死），日志与统计明示；③激活事务——客户端文件与显式密码只在新配置真正激活后发布，激活失败恢复旧 pin 状态、首装失败不留未验证的活动配置，回滚/备份原子替换且 0600，mihomo 二进制缺失不再崩；④`--tcp-only` 严格化——协议解析不出（无 proto 行）不再默认当 TCP，未知协议/越界端口节点整条跳过；⑤含凭据文件权限——订阅 YAML、网关配置及 `.bak`、客户端 YAML 一律原子写 0600；⑥ip-api 可选 HTTPS——设 `VPNGATE_IP_API_KEY` 走付费 HTTPS 端点（免费档仍明文，文档已明示判定影响钉死准入、不再声称只影响排位）。
- **为什么**：第二轮全链路/深审/安全审查的残留项——未验证节点钉死、备胎命名、SS UDP、旧 pin 准入此前已修，本轮补齐回滚首装、未知判定排除、CSV 截断、非事务发布等。
- **怎么验**：`python3 -B -m unittest discover -s tests` 43 用例全绿（新增 `tests/test_round2_residual.py` 21 例覆盖上述每项）；未验真机 Mihomo/systemd 与真 ip-api 付费端点。

## v0.5 · 2026-12-13 · README 星数徽章（小修，不跳号）

- **改什么**：`README.md` 与 `README.en.md` 顶部加 shields.io GitHub 星数徽章，带 `cacheSeconds=60` 压缓存，星数显示接近实时；点击跳 stargazers 页。
- **为什么**：引用页星数缓存落后，涨星快时显示对不上仓库主页实数。
- **怎么验**：两份 README 徽章链接一致、Markdown 图片语法完整；无脚本与版本变更。

## v0.5 · 2026-12-12 · URnetwork 兜底出口（大改动进一位）

- **为什么**：池子薄（JP 入池约 8、KR 约 8），全灭就断线；日韩以外国家清单构不成池。URnetwork 免费档（2026-12-12 核 ur.io 官方页：30 GiB/天、1 个活跃 HTTPS 托管代理、邮箱注册免绑卡免 KYC）作稳定层：慢（约 0.57 Mbps 量级）、IP 不钉死、个别提供者机房网段，只兜底不替代主力。
- **改什么**：技能新增可选步骤「兜底出口（URnetwork）」——智能体带使用者注册（使用者只给邮箱点验证码，密码自定不保存）、Proxies 页建 HTTPS 代理、URL 存本地 0600 文件不进仓库；不注册跳过不影响主力。脚本：`build_clash.py --ur-proxy/--ur-proxy-file/$VPNGATE_UR_PROXY/--check-ur/--no-ur`，UR 坐总自动 fallback 末尾、`REJECT` 之前（单池加「自动切换总」包装组，池全空时可只出 UR 配置）；`harvest.py` 读 `<dir>/ur-proxy.txt`（或 `--ur-proxy-file`），每轮验出口纯净度（ip-api `hosting=true` 本轮丢弃 UR 并记日志），多一个 UR 入口（默认 2055、`client-ur.yaml`、`sspass-ur.txt` 0600）。钉死组与每国自动组永不带 UR，注册登录不漂移。备胎池子进程强制 `--no-ur` 并剥环境变量，保持纯 VPN Gate。
- **怎么验**：合成清单生成五例 YAML 解析通过——无 UR、双池+UR（自动切换=[JP,KR,UR,REJECT]）、单池 SOCKS5 UR（自动切换总=[自动切换,UR,REJECT]）、池全空只 UR、坏 URL 报错退出；网关拼装双池+UR（总 fallback 末尾 UR、钉死组无 UR、UR 入口 2055）与无 UR 单池均解析通过；无 UR 生成与 v0.4.0 脚本逐字节一致；脚本编译通过。未验：真 UR 账号连通（凭据不进仓库、不用自家账号测），占位地址验生成；`--check-ur` 真出口判定待使用者配好后首跑看日志。

## v0.4 · 2026-12-12 · 日韩双池（大改动进一位）

- **为什么**：用户要的不止日本。2026-12-12 经新加坡网关实查 VPN Gate 清单：KR 志愿者 38 个、ip-api 干净 16 个（KT/SK/LG 真家宽、hosting 0），比 JP（志愿者 29、干净 5）还厚；RU 8 个干净 6、TH 4 个全干净可作备胎小池；其他国家清单里零到个位数，构不成池。定位从「日本家宽」扩为「日韩家宽」，俄泰可选备胎，其他国家明说不在覆盖范围。
- **脚本国家参数化**：`build_clash.py --country` 与 `harvest.py --country` 改逗号列表，默认 `JP,KR` 双池；`JP,KR,RU,TH` 加俄泰备胎；单代码即旧版单池（分组名、入口数不变，老配置零迁移）。build_clash 每国一组 `自动切换-<CC>`＋总 `自动切换` fallback（日优先、全灭 REJECT），节点名本带国家前缀复用；一国池空时降级出其余国家并告警，全空仍熔断不覆盖旧文件。
- **网关每国钉死**：harvest 逐国收割、逐国钉死（`pinned_by_country`，旧 `pinned` 状态首跑自动迁移，日本钉死端口 2053 与密码文件不变、老客户端不用重导入；韩国钉死 2054、密码 `sspass-pinned-kr.txt`）；分组 `优选-<CC>`/`自动切换-<CC>`/`钉死-<CC>`＋总自动切换；入口共三个（自动池 443＋JP 钉死＋KR 钉死），`--pin-ports` 可逐国指定，端口碰撞启动即报错。客户端文件 `client-pinned-jp.yaml`/`client-pinned-kr.yaml`，`client-pinned.yaml` 沿指第一国。
- **文档同步**：SKILL description/标题/覆盖边界/五种形态步骤/入口分工/故障速查/脚本速查，README 中英定位与入口说明，SECURITY 与模板注释；版本号 v0.4.0。
- **验证**：真实清单（经新加坡网关拉取，本机直拉曾截断）计数 JP 42/志愿者 29/clean 5、KR 38/38/clean 16、RU 8/8/clean 6、TH 4/4/clean 4；双池生成 16 节点（JP 8＋KR 8）、四国 28 节点、单 JP 8 节点兼容旧分组；三份 YAML 解析通过、组员全可解析、节点名唯一；网关配置拼装双池（9 组 3 入口）与单池旧名（5 组 2 入口）YAML 解析通过、组员无悬空；两脚本 py_compile 通过。未验：真机网关双池整轮收割（生产网关未动，升级时注意安全组/端口映射补 2054）。

## v0.3 · 2026-12-11 · 安全说明（过安装审查）

- 有用户智能体安装时判「未通过安全审查」：技能长相高危（下载 Mihomo 二进制、systemd 服务、生成密码、部署 Cloudflare Worker、流量经第三方志愿者节点），审查模型缺上下文。新增 `SECURITY.md`（中英双语）逐项写清每个敏感动作为什么必要、数据流向、不做什么（无遥测回传、无后门、密码本地生成 0600、节点清单公开来源、危险 OpenVPN 指令过滤＋`--script-security 0`、出口 IP 校验钉死、Worker 只转发不记录）；SKILL.md 开头加「安全说明（审查者先读）」压缩段；README 中英加安全一节链接 SECURITY.md。
- 脚本收敛：Mihomo 安装步加 SHA256 校验（核对 GitHub release 页 digest，上游以 digest 形式提供、无独立校验和文件）；全仓无 `curl | sh` 类写法，无需改。
- 小修不跳号，仍属 v0.3 批次。

## v0.3 · 2026-12-11 · 形态五（Docker 网关）独立成形态

- 此前 Docker 跑网关只有故障速查里一条 `--dns` 提醒（Issue #1 反馈者即 Docker 实测），选形态表与部署步骤里没有它，用户容易漏掉容器特有要求。现独立为形态五：适用人群、与形态二对照表（宿主机改动/进程管理/迁移卸载/性能/额外要求）、Dockerfile＋entrypoint.sh＋docker-compose.yml 完整示例（`--dns` 必须、`NET_ADMIN`＋`/dev/net/tun` 必须、端口映射三处对齐、数据卷不能省）、等价 `docker run`、钉死入口与形态二相同（双入口、fail-closed）。容器内无 systemd，收割加 `--no-restart`、入口脚本循环收割后重启 Mihomo。
- 同步：SKILL.md description 与选形态表、保鲜总览、交付纪律、故障速查（Docker 行改形态五行并补整池判死/连不上入口/密码变/旧节点四行）、脚本速查；README.md 新增五种形态表；README.en.md 对照表加行、双入口与故障速查同步。
- 验证：三文档形态数一致（均为五种）、Markdown 表格列数一致、本地链接目标存在。

## v0.3 · 2026-12-11 · 英文说明 README.en.md

- 新增完整英文版 README（卖点/安装/四种形态/客户端支持/故障速查/边界与风险/MIT），内容与中文版及 SKILL.md 一致，未验证项如实标注（Clash Verge 未真机验、钉死掉线为缓解非根治、不承诺解锁流媒体）。中文 README 顶部加语言切换链接，英文版顶部回链。此前补的 MIT LICENSE 一并在英文版注明。
- 验证：本地链接目标文件存在、Markdown 表格列数一致。

## v0.3 · 2026-12-11 · Fable 代码审查核实属实七条修复

外部模型审查（Fable 5.2）+ 本地逐条核实，属实七条全修；幻觉指控（缩进损坏 YAML、未实现 dialer-proxy 等）不采纳。ip-api 明文、全死不降级是已知取舍，comp-lzo/SHA1 存疑慎动，均未改。

- **bug 1（节点名截断碰撞）**：harvest 截 24 字符、build_clash 截 18，同前缀不同节点可重名，Mihomo 重名代理报错/覆盖。修法：统一命名规则收进 `build_clash.node_name()` 两脚本共用——清洗后主机名截 24 + IP 与完整主机名的 4 位哈希后缀，同前缀也唯一。
- **bug 2（节点名未转义进 YAML）**：HostName 直接进引号 name，含引号/换行即破配置甚至注入。修法：白名单清洗（只留字母数字 `._-`）；server/cipher/auth 发射前过 `safe_token` 校验，不合格的节点整条跳过不静默改值。
- **bug 3（systemctl 无超时）**：restart/is-active 无 timeout，systemd 异常时 cron 无限挂、后续轮次堆积。修法：统一 `_systemctl_restart()` 带 30 秒超时并捕获异常记 WARN。
- **bug 4（子域名启用不查返回值）**：deploy_worker 启用 workers.dev 子域名不查结果，403 也报部署成功。修法：查 `success`，失败报错并提示权限/绑域名后重跑，退出码 1。
- **bug 5（测试端口窄窗碰撞）**：mihomo 路径测试端口固定 18000+pid%400，与残留实例/并行收割撞端口静默失败。修法：绑 127.0.0.1:0 让系统分配空闲端口。
- **bug 6（密码生成竞态）**：get_password 两进程同跑可各生成一个密码互相覆盖，客户端拿着输家的密码认证失败。修法：全程 flock（path+'.lock'）+ 临时文件原子替换，0600 不变。
- **bug 7（worker-front 无背压、不关 writer）**：cleanup 只丢 writer 引用不关，socket 写端锁泄漏；上行不看 desiredSize、下行不看 bufferedAmount，大流量内存累积。修法：cleanup 关 writer；上行队列满等 ready，下行缓冲超 1MB 暂停读。
- **验证**：py_compile 通过；命名小测——同前缀两节点、含引号换行的恶意 HostName、public-vpn 节点四名全唯一且无引号/空格/换行；恶意主机名节点生成的配置 YAML 解析通过且只有一条代理，server 字段带引号的节点被整条跳过；8 进程并发 get_password 只生成一个密码、文件 0600；worker-front.js 语法检查通过。未验：真机网关下一轮收割（新命名会让节点名变化，钉死/订阅需刷新一次）、Worker 背压真流量体感。

## v0.3 · 2026-12-11 · 外部审查补三处（假 fail-closed / 健康检查误判 / Verge 文档）

- **隐患 1（假 fail-closed）**：钉死组是单节点 fallback，Mihomo 在组内无一成员测活通过时回退硬连第一个成员，不是拒绝——钉死节点死了仍会反复撞死节点，「fail-closed」名不副实。
  - 修法：钉死组末尾显式补 `REJECT`（`[钉死节点, REJECT]`）。同病一并处理：网关「自动切换」fallback、形态一模板「总出口」fallback 末尾都补 `REJECT`（全灭拒绝，不硬连、不漏直连）。url-test 组不补：它嵌在 fallback 内由外层 REJECT 兜底，且 REJECT 进测速组语义不明；形态三/四的 url-test 全灭时硬连首节点，流量仍走节点不泄漏，只是不通。
- **隐患 2（健康检查误判）**：健康检查 `http://1.1.1.1/cdn-cgi/trace` 未配 `expected-status`（默认任意状态码算活），机场屏蔽/劫持 1.1.1.1 或家宽路由器截胡时任意回包都判活；且实测该 http 地址返回 301 跳 https。60 秒全量测活（`lazy: false`）还烧机场流量、易触发家宽宿主连接频率限制。
  - 修法：全部健康检查（build_clash、harvest、三模板、proxy-provider）改 `https://1.1.1.1/cdn-cgi/trace`（实测 200，TLS 防截胡）+ `expected-status: 200` + `interval: 60→180`；`lazy: false` 保留——分组未被选中时也要发现死节点/逼钉死重拨，代价是后台测活流量，180 秒已摊薄。
- **文档（Clash Verge 专节补齐）**：全局 Merge/Script 冲突提醒（排障先全关再逐个加回）；内核版本写清 OpenVPN 出站 v1.19.25 起、已验证 1.19.34、Verge 未真机验；TUN 栈推荐 system/mixed 不用 gvisor；`proxy-server-nameserver` 必须直连；更新订阅后重启内核排障。
- **验证**：harvest 网关配置生成实跑，YAML 解析通过（钉死/自动切换组末尾 REJECT、健康检查 https+200+180+lazy false）；三模板占位符替换后 YAML 解析通过；脚本 py_compile 通过；全仓无旧健康检查设置残留。未验：REJECT 尾在真 Mihomo 上的全灭拒绝行为、Verge 真机导入、钉死 EOF 重拨体感——等 Issue #1 反馈者复测。

## v0.3 · 2026-12-11 · 前置连不上修复（Issue #1 实测反馈 + Clash Verge 桌面端）

- **bug 1（DNS 死锁，Issue #1 第 1 条）**：健康检查地址是域名 `www.gstatic.com/generate_204`，而 DNS 经节点组解析；当前节点一死，DNS 跟着断，健康检查解析不了域名、永远发现不了死节点，自动池和钉死入口一起卡死。客户端模板（形态一/四）同病。
  - 修法：全部健康检查（build_clash、harvest、三个模板、proxy-provider）改 IP 字面量 `http://1.1.1.1/cdn-cgi/trace`（不依赖 DNS），`interval: 300→60`、`lazy: true→false`。
- **bug 2（钉死入口掉线不恢复，Issue #1 第 2 条）**：Mihomo OpenVPN 出站约 1 分钟被对端 EOF 断开后不重连，钉死入口直指单节点、无健康检查，断到下一轮收割。
  - 修法：钉死入口改指单节点 fallback 组「钉死」（组里只有钉死节点，fail-closed 不跳 IP 不变），60 秒 IP 字面量健康检查逼 Mihomo 重拨。正牌 openvpn 客户端方案未采纳（改动面大），留作后续观察。
- **bug 3（gw-path 误杀，Issue #1 第 3 条）**：生产路径实测要求出口 IP 严格等于清单 IP，出口与清单不同但同为日本家宽（hosting=false）的好节点被判失败。
  - 修法：放宽为出口在目标国家且 hosting=false 即通过。
- **bug 4（形态一前置连不上）**：形态一生成命令没带 `--tcp-only`，多数机场节点不转发 UDP，`proto: udp` 家宽节点挂前置后握手必挂；文档只在形态四提醒了这点。
  - 修法：形态一默认 `--tcp-only`，确认前置支持 UDP 才可省；故障速查加对应行。
- **bug 5（模板过期）**：机场/网关模板示例块 `data-ciphers` 仍是 GCM 在前的旧写法（脚本 12-10 已修、模板漏改），照抄示例即数据面黑洞。
  - 修法：模板示例只写节点自身 cipher。
- **文档**：新增「客户端：Clash Verge（桌面端）」节（内核版本、本地配置导入 vs 订阅、Merge/Script 增强覆盖、端口/TUN）；cron 日志双写修正（Issue #1 第 4 条）；Docker 部署加 `--dns` 提醒（第 6 条）。速度排序（第 5 条）未做，池子薄时按速度砍节点会进一步缩池，留观察。
- **验证**：harvest 网关配置生成函数实跑，YAML 解析通过（分组含「钉死」、listener 指向正确、无 gstatic 残留）；三模板占位符替换后 YAML 解析通过；脚本 py_compile 通过。本机出口拉 VPN Gate 清单被断（Remote end closed），订阅全链连通未在本机复现，待网关机下一轮收割与用户侧验证。

## v0.2 · 2026-12-10 · README 补获取方式

- **问题**：README 没写怎么克隆/安装，只有「把链接发给智能体」，手动用户和想装技能的人找不到入口。
- **修法**：README 加「获取」一节（`git clone` + `npx skills add erick-hj010/vpngate-auto-sub`）；SKILL.md 补 frontmatter（name/description），skills CLI 才能识别。已实测 `npx skills add` 安装成功。
- **定位**：不止 Muse——面向所有智能体。README 明写 Muse / Codex / Gemini CLI / OpenCode / Cursor / Antigravity 等 20 多种都认（skills CLI 实测安装输出即含这些），仓库内无任何单一品牌绑定。

## v0.2 · 2026-12-10 · 数据面黑洞修复（cipher 顺序）

- **bug**：生成的节点配置把 `data-ciphers` 写成 `[AES-128-GCM, AES-256-GCM, 节点自身cipher]`。Mihomo 1.19.34 按列表第一个 cipher 跑数据面，节点是 AES-128-CBC 时握手能过、数据全黑洞（dial 全部超时），表现就是「池子看着活、实际断线」，钉死入口的生产路径实测（gw-path）也因此长期 FAIL。
- **修法**：`harvest.py`、`build_clash.py` 生成配置时 `data-ciphers` 只写节点自己声明的那一个 cipher。
- **验证**：同一节点三种写法对照实测——GCM 在前：超时；只写 CBC / CBC 在前：0.8 秒返回正确出口 IP。生产网关打补丁后重跑收割，gw-path 转 PASS。

## v0.2 · 2026-12-10 · 安全修复（外部测评指出，三条全属实）

- **高危 bug**：收割器测活时把志愿者清单里的 OpenVPN 配置原样喂给真 openvpn，没有过滤危险指令。恶意条目塞 `script-security 2` + `up` 脚本即可在网关机上以 root 执行任意命令，cron 每 30 分钟自动跑等于定时开后门。
  - 修法：测活前剔除危险指令（`script-security`、`up/down`、`route-up`、`plugin`、`management`、改路由/读本地文件类等），openvpn 调用强制 `--script-security 0`；SKILL.md 写明此纪律不许拆。
  - 验证：塞了恶意指令的配置实测，危险行全被剥掉，正常节点不受影响。
- **中危 bug**：拉节点清单有 http 明文兜底，被中间人篡改可喂毒清单，正好接上高危那个洞。
  - 修法：只走 https，拉不到大声失败、保留旧配置，不降级明文。
- **低危（保留）**：IP 干净度检测走 ip-api 明文接口——免费档只有 http、https 是付费功能。判定只影响排位、不决定任何执行，伪造答案最坏让一轮排位不准，故保留并在代码里注明。
- **顺带修**：钉死节点出口 IP 核查原走 http 且流量穿过被测节点本身，节点可伪造回包冒充出口 IP；改走 https 回显服务。

## v0.2 · 2026-12-10 · DNS 泄漏修复

- **bug**：网关/客户端 DNS 查询不走隧道，从本地解析器出，出口 IP 与 DNS 解析器不同国，等于泄漏真实位置。
- **修法**：四种形态统一——网关侧 DoH 经节点组出（`https://8.8.8.8/dns-query#组名`），客户端 fake-ip + DNS 走隧道；节点全灭时 DNS 一并断、不回退本地解析（宁断不漏）。
- **验证**：实测出口 IP 与 DNS 解析器同为日本。

## v0.2 · 2026-12-10 · 形态四（Worker 前置）审核修复

- **bug**（Gemini 审核指出）：域名绑定用 POST 新建、重复绑会冲突；zone 匹配不是最长后缀、子域可能绑错 zone；绑定失败不报错、静默继续；Worker socket 不清理、入参不校验。
- **修法**：绑定改 PUT upsert、最长后缀匹配 zone、绑定失败硬报错；`build_clash.py` 加 `--tcp-only` 过滤；Worker 补 socket 清理与校验；补 worker-merge 模板与交叉引用对齐。

## v0.2 · 2026-12-10 · 形态四新增 + 入口分档

- 新增无服务器形态：Cloudflare Worker 前置（VLESS-WS 拨号 VPN Gate 节点），国内实测端到端通。
- 免费机端口受限时入口分三档：端口映射 / 只有 HTTPS 暴露走 WS 入口 / Cloudflare 命名隧道。

## v0.2 · 2026-12-10 · v3 技能包重构

- 仓库从「给人用的工具」重构成「给人和任何智能体用的技能包」：SKILL.md 为主体（四种形态、选形态表、保鲜表、交付纪律、故障速查），`scripts/` 收割器通用化（路径/端口/密码参数化、首跑自动生成密码），`templates/` 配置模板，短 README。

## v0.1 · 2026-12-09 · v2.1

- **bug**：同一 IP 多条记录重复入池；候选被淘汰后池子补不满；临时文件多进程同名互踩。
- **修法**：IP 去重、候选回填、临时文件带 pid。

## v0.1 · 2026-12-09 · v2

- argparse CLI、内置拉清单；**bug**：池子为空时仍写出空订阅覆盖旧的——加空池守卫，失败保留上一份好配置。

## v0.1 · 2026-12-09 · init

- 首版：拉清单 → ip-api 验 hosting/proxy 分层（hosting 才算 flagged，proxy 只降位）→ 生成带自动测速组的 Mihomo 订阅。
- v0.8.0 追記：`--scenario` の場面別マッピング、私有ホスト向け検証後原子更新スクリプトと三言語案内を追加。チェック間隔は現状固定 180 秒。
