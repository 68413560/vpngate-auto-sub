# vpngate-home: Japan/Korea Residential Exit Skill Pack
Country presets (`--preset`) and quality tiers (`--quality clean|balanced|fast`) are supported, with automatic thin-pool fallback.

[中文](README.md) | English · Version v0.7.0

[![GitHub stars](https://img.shields.io/github/stars/erick-hj010/vpngate-auto-sub?cacheSeconds=60)](https://github.com/erick-hj010/vpngate-auto-sub/stargazers)

Turn VPN Gate's public volunteer nodes into Japan/Korea residential-broadband exits you can actually keep using: JP+KR dual pools are screened automatically, liveness-tested, rotated when nodes die, and kept fresh on a schedule, with one pinned entry per country. Exit IPs are real household broadband lines in Japan/Korea, not datacenters. Coverage is Japan and Korea (Russia/Thailand thin spare pools optional), plus an optional URnetwork fallback exit: when every pool is down or you need another country, traffic degrades explicitly to URnetwork (free email sign-up, 30 GiB/day free tier; slow, exit IP not pinned, never used for pinned sign-up/login work). This repository is a skill pack — written for an AI agent to execute, usable by hand too. It contains only scripts and templates: no node data, no ready-made subscription.

## Install

```bash
git clone https://github.com/erick-hj010/vpngate-auto-sub.git
cd vpngate-auto-sub
```

Or install it as an agent skill with the skills CLI (one command, works with Muse, Codex, Gemini CLI, OpenCode, Cursor, Antigravity, and 20+ other agents):

```bash
npx skills add erick-hj010/vpngate-auto-sub
```

## With an agent: one sentence

Any agent that can run commands and read/write files works — Muse, Codex, Gemini CLI, OpenCode, Cursor, Antigravity, no brand lock-in. Send it this repository's link and say:

> Set up Japan/Korea residential exits following SKILL.md.

It will first inventory what you have — an existing proxy subscription means merge mode, an overseas VPS means gateway mode (or Docker gateway mode if you don't want to touch the host), living abroad means direct mode, nothing at all means a free Cloudflare Worker as the front hop — then deploy, schedule the refresh, and hand you the entry links.

## Without an agent: manual path

Follow `SKILL.md`: step 0 picks a deployment mode, then execute that mode's steps. Three scripts:

- `scripts/build_clash.py` — fetch the node list, rank IPs, generate a Mihomo subscription with per-country auto speed-test groups (default JP,KR dual pool; merge mode and direct mode)
- `scripts/harvest.py` — the harvester that runs on your overseas VPS: every 30 minutes it live-tests each country pool, maintains it, rotates dead nodes, and manages the per-country pinned entries (gateway and Docker gateway modes). Optional `--risk-scoring` (off by default) sends node IPs to a scoring service and prefers low-risk pins
- `scripts/deploy_worker.py` — push the front-hop Worker to your own free Cloudflare account and bind a domain (Worker mode, no server needed)

Templates live in `templates/`: subscription-merge config, gateway config, Worker front code, and Worker merge config, each with commented placeholders.

## Deployment modes

| What you have | Mode | How it works |
|---|---|---|
| An existing proxy subscription (any working overseas node) | 1. Subscription merge | Your subscription gets you out; the residential pool is the final exit |
| An overseas Linux VPS (owned, rented, or free tier) | 2. Gateway | Pool and rotation run on the box; your phone connects to one plain entry |
| You live outside mainland China | 3. Direct subscription | No interference; import the subscription and go |
| Nothing (mainland network only) | 4. Worker front | A small program on a free Cloudflare account acts as the front hop — no server, no subscription, no card |
| An overseas VPS with Docker (don't want to pollute the host) | 5. Docker gateway | Mode 2 packaged into a container; the host keeps only the container and a data volume |

Modes 2 and 5 give you three entries: an **auto-pool entry** for everyday use (nodes rotate, IP and even country may drift) and **one pinned entry per country** (JP and KR; each points at a single node, fail-closed: if that node dies the connection drops instead of silently switching IPs or countries). With UR configured, gateway modes gain a fourth UR entry (default port 2055). Modes 1, 3, and 4 have no pinned entry — pin a node manually in the group before any sign-up or login, and don't switch mid-task.

## Client support

- **Kernel**: Mihomo with OpenVPN outbound support (landed in v1.19.25; this skill is verified against 1.19.34). Older kernels don't recognize OpenVPN nodes at all — if every node imports red, upgrade the client first.
- **Mobile**: FlClash (latest, bundles Mihomo 1.19.34) is the reference client. Clash Meta for Android 2.11.37 bundles an older kernel and does not work.
- **Desktop**: Clash Verge Rev works in principle (bundled Mihomo), but this path has **not been verified on a real machine yet** — the notes come from Issue #1 reports and external review. Watch the kernel version, and note that Verge's global Merge/Script enhancements can silently overwrite the template's `dns:` section, proxy groups, or the group name `dialer-proxy` points at. See the "Clash Verge" section in `SKILL.md` (Chinese) for details.

## Ground rules (short version; details in SKILL.md)

- Sign-ups and logins: use the pinned entry, or manually pin one node. Never switch IP mid-task. If the pinned entry drops, that's a signal to stop, not a fault to route around.
- Important accounts, passwords, and payments never go over this line. The nodes are strangers' home computers; this exit is for reconnaissance, price checks, regional content, and sign-up front lines only.
- DNS must exit through the same path as traffic. Every template and generated config ships a `dns:` section (DoH resolved through the residential group, fake-ip on the client). Deleting it or overriding DNS locally leaks your real location even with a clean exit IP.

## Boundaries and honest limits

- **Nodes are volunteers' home PCs.** They shut down without notice. A single node is unreliable by nature; the pool, liveness testing, and rotation exist precisely because of that. The usable pool is thin — out of ~30 Japanese candidates in a round, typically only ~8 make it in; the Korean pool is thicker (38 volunteers, 16 clean by ip-api on 2026-12-12, vs 5 clean for Japan). That's inherent to a free public source.
- **Optional URnetwork fallback (v0.5.0).** Register your own free URnetwork account (email + password, no card/KYC), create one HTTPS hosted proxy (free tier: 30 GiB/day, 1 active proxy as of 2026-12-12), store its URL in a local `0600` file. It sits at the tail of the auto fallback, before `REJECT`: pools carry traffic while alive, UR only when all pools are down, then reject — never a silent leak. Exit purity is checked via ip-api (`hosting=true` drops/aborts). Slow (~0.57 Mbps class) and IP drifts, so it is a stability tier, not a replacement. Skip it and nothing changes. Details in SKILL.md (Chinese), official pages: https://ur.io/products and https://ur.io/docs/hosted-proxies .
- **Coverage is Japan/Korea.** Those are the two countries whose volunteer pools are thick enough (live count 2026-12-12: JP 29 volunteers, KR 38; Russia 8 and Thailand 4 work as thin spare pools via `--country JP,KR,RU,TH`). Other countries have zero-to-single-digit nodes in the list and cannot form a pool.
- **The node list is public, and IPs get flagged.** VPN Gate is a public academic project (University of Tsukuba); its node list is open, and risk databases ingest it. The `public-vpn` segment (the university's shared relays, tens of thousands of users per IP) is heavily flagged and is kept only as a last-resort fallback. Even clean-looking residential IPs can score anywhere from "very pure" to medium risk depending on the checker. Don't treat a pool IP as a long-term identity, and don't expect streaming unlocks — no such promise is made.
- **Pinned-entry dropouts are mitigated, not cured.** Mihomo's OpenVPN outbound can be dropped by the peer after roughly a minute; the pinned entry now sits behind a single-node fallback group with health checks that force a redial, but a short stall is still possible. This is a workaround, not a root fix.
- **Direct connection from mainland China will mostly fail.** The OpenVPN handshake is interfered with; that's expected, not a config error. Modes 1, 2, 4, and 5 exist to initiate the handshake from overseas.
- Node source: VPN Gate's public list. IP classification: ip-api.com (`proxy`/`hosting` fields; note the free tier is plain HTTP; set VPNGATE_IP_API_KEY for HTTPS).

## Troubleshooting

| Symptom | Check first |
|---|---|
| All nodes red / timing out after import | Client kernel version. Below Mihomo 1.19.34 there's no OpenVPN outbound; 1.19.34 is the verified version. Upgrade before blaming nodes |
| Direct subscription is all dead from mainland China | Expected: handshake interference. Use mode 1, 2, 4, or 5 |
| Mode 1: front hop won't connect, residential nodes all red, subscription itself fine | Probably UDP: most subscription nodes don't forward UDP, and `proto: udp` pool nodes can't handshake through them. Regenerate with `--tcp-only` |
| Mode 4: a wall of timeouts | Same UDP issue — Workers can't carry UDP. Regenerate with `--tcp-only` |
| Mode 4: `workers.dev` address unreachable | DNS pollution in mainland China, not a deployment problem. Bind your own domain |
| Mode 4: first connection times out, second works | Tunnel warm-up. Retry once before debugging |
| Gateway: phone can't connect but the service is up on the box | Cloud security group must allow all three entry ports 443/2053/2054 (TCP inbound). Host firewall and cloud security group are two separate gates |
| Korean pinned entry dead, Japanese one fine | Port 2054 not allowed/mapped (the third entry added by the dual pool), or the KR pool had no live node this round — check `pool[KR]` in `harvest.log` |
| Auto pool works, a pinned entry doesn't | Check `harvest.log`: that country's pinned node may have just been declared dead and is being re-pinned (`PINNED SWITCH [JP/KR]` line). Wait one harvest round (≤30 min) |
| Exit IP isn't Japanese/Korean / isn't residential | Mode 1: every pool node needs its `dialer-proxy` line and the master group selected. Modes 2/5: you may have fallen through to the fallback segment. Mode 4: the FRONT node must never sit in a speed-test group — if selected, your exit is a Cloudflare datacenter IP |
| DNS leak check shows a resolver outside Japan/Korea | The config's `dns:` section was deleted or the client overrides DNS. Regenerate from the template; turn off any client "override DNS" switch |
| Clash Verge won't connect while the same config works on mobile | Kernel version, Merge/Script enhancements overwriting `dns:`/groups, or the merged file imported as a subscription instead of a local config. Restart the kernel after updating — stale OpenVPN connections may not be torn down on refresh |
| Gateway works for a while, then everything drops until restart | Old configs health-checked a domain name, which deadlocks against DNS routed through the group. Current configs health-check an IP literal (`https://1.1.1.1/cdn-cgi/trace`, `expected-status: 200`, 180s). Regenerate to pick up the fix |
| Mode 5: exit-IP checks all fail | Container DNS not set explicitly: `dns: [1.1.1.1, 8.8.8.8]` in compose (or `--dns 1.1.1.1 --dns 8.8.8.8` with docker run); the default LAN DNS is unreachable once the tunnel is up |
| Mode 5: whole pool declared dead, nothing admitted | Check `cap_add: NET_ADMIN` and the `/dev/net/tun` device — without them the OpenVPN liveness test can't build a tunnel. If the platform won't grant them, use mode 2 or 4 |
| Mode 5: container runs but phone can't reach the entries | Align all three: compose `ports` host side, `SS_PORT`/`PIN_PORT` env, and the cloud security group; then check `docker compose logs` that Mihomo actually started |
| Mode 5: passwords changed after recreating the container | The `/data` volume wasn't mounted or was deleted — passwords and the liveness ledger live there |

## Security

Downloading a binary, creating a service, generating passwords, deploying a Worker, traffic exiting via volunteer nodes — why each is necessary, where data flows, and what this skill does not do are itemized in [SECURITY.md](SECURITY.md). No telemetry, no backdoor, passwords generated locally (0600), dangerous OpenVPN directives stripped, fail-closed when the pool is dead. Read it before installing (human or agent reviewer).

## More Agent Skills

- [agent-temp-mail](https://github.com/erick-hj010/agent-temp-mail) — zero-config end-to-end test inbox for AI coding agents: create a test mailbox, wait for mail, extract the verification code, and verify hosted auth flows (Supabase/Clerk/Resend) end to end. `npx skills add erick-hj010/agent-temp-mail`

## License

MIT. See [LICENSE](LICENSE).
# v0.8.0 deeper pools

The default pool is 16 nodes per country. All eligible rows are reputation checked; hosting/public-vpn entries remain explicitly labeled spares. Endpoint union, 72-hour snapshot state, and funnel reporting show where pool depth comes from. VPN Gate is still only a partial volunteer list.

Mobile connections from mainland China: [delivery guide](MOBILE.md) includes automatic front failover, HY2/Trojan WS+TLS templates and a subscription builder. Client builds and live connectivity remain unverified.

Scenario presets: `python3 scripts/build_clash.py --scenario privacy` (see SKILL.md for mappings). Self-hosted scheduled refresh and secret handling are documented there. Reported speed is source-declared; purity is an ip-api label, not a measured service-unlock result.
