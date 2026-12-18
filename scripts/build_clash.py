#!/usr/bin/env python3
# Part of the vpngate-home skill package -- see ../SKILL.md for the full playbook.
"""Build a Mihomo (Clash) config from the VPN Gate node list: per-country pools +
url-test auto-switch groups. Default JP+KR dual pool (v0.4.0); --country takes a
comma list (JP,KR main; RU,TH thin spare pools).

Pipeline: fetch CSV (online from the VPN Gate API, or a local snapshot via --csv)
-> filter by --country -> Score pre-rank (wider candidate net) -> fast IP reputation
check -> main pool ranks clean first, then proxy-only nodes (demoted, not excluded);
hosting=true (datacenter range) is the ONLY hard flag: those are spares used ONLY to
top the pool up to --min-main -> generate YAML. (Soft rule set by user 2026-12-09:
ip-api "proxy" fires on nearly every public VPN exit, so it must not exclude.)

IP check (added 2026-12-09): single source = ip-api.com /batch (proxy/hosting flags),
batched POSTs of at most 100 IPs per request for all candidates. Why single source
(verified 2026-12-09 from this egress): proxycheck.io free quota is per-IP and already
exhausted on the shared egress IP; getipintel rejects gmail contact addresses
(code -5); ipwho.is free tier no longer returns its security flags. So this is ONE
library's word, not a cross-check -- ip-api "proxy" roughly means "seen as VPN/proxy
exit", "hosting" means datacenter range. A second source can be plugged into
ip_check() later without touching the ranking code.

Failure policy: any check failure/timeout degrades to plain Score order (verdict=None),
logged in the summary JSON + stderr. The check has a hard time budget and never blocks
generation. Disable entirely with VPNGATE_IP_CHECK=0. Time budget via
VPNGATE_IP_CHECK_BUDGET (seconds; legacy name VPNGATE_CHECK_BUDGET still honored).
Results are cached 6h in ip_check_cache.json next to this script (keeps ip-api's
45 req/min free limit comfortably away; one refresh = one batch request).

Safety: if a run yields zero usable nodes the script exits non-zero and does NOT
overwrite the previous output file. Output YAML and the cache JSON are written
atomically (.tmp + os.replace). stdout carries only the JSON summary; all
diagnostics go to stderr.
"""
import argparse, base64, csv, hashlib, io, ipaddress, re, sys, json, os, tempfile, time
import urllib.request, urllib.error, urllib.parse

# HTTPS only, deliberately no plain-HTTP fallback: list contents are not
# just displayed -- harvest.py feeds node configs to a real openvpn binary
# and builds gateway configs from them, so a MITM-poisoned list is an
# attack vector, not a data-quality issue. If your egress cannot reach
# the HTTPS endpoint, the fetch fails loudly and the previous config
# stays in place.
API_URLS = ("https://www.vpngate.net/api/iphone/",
            "https://www.vpngate.jp/api/iphone/")
MIRROR_URL = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv"
FETCH_TIMEOUT = 30          # seconds per attempt, for the online CSV fetch
CAND_EXTRA = 6
COUNTRY_PRESETS = {"日韩": ["JP", "KR"], "JP-KR": ["JP", "KR"],
                   "亚太": ["JP", "KR", "TH", "SG", "AU"],
                   "欧美": ["US", "CA", "GB", "DE", "FR", "NL"],
                   "全球精选": ["JP", "KR", "US", "GB", "DE", "AU"]}
SCENARIOS = {
    "privacy": ("JP,KR", "clean", 8, 30, 8), "ai": ("US,GB,DE,JP", "balanced", 16, 30, 12),
    "streaming": ("JP,US,GB,DE", "balanced", 16, 30, 12), "gaming": ("JP,KR", "fast", 8, 30, 8),
    "shopping": ("JP,US,GB,DE", "clean", 16, 30, 8), "devtest": ("全球精选", "balanced", 16, 30, 16),
    "rotation": ("JP,KR", "fast", 16, 30, 16),
}
RECOVERY_INTERVAL = 30
BATCH_MAX = 100             # ip-api /batch hard limit per request
CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip_check_cache.json")
CACHE_TTL = 6 * 3600
UR_PROXY_NAME = "UR兜底"  # optional URnetwork hosted-proxy fallback (v0.5.0)

CHECK_ENABLED = os.environ.get("VPNGATE_IP_CHECK", "1") != "0"
CHECK_BUDGET = float(os.environ.get("VPNGATE_IP_CHECK_BUDGET")
                     or os.environ.get("VPNGATE_CHECK_BUDGET", "25"))  # seconds, whole check stage
LAST_ENDPOINT_STATS = {}


REQUIRED_CSV_FIELDS = ("HostName", "IP", "CountryShort", "Score", "Speed",
                       "NumVpnSessions", "OpenVPN_ConfigData_Base64")


def validate_csv_text(raw):
    """Reject a truncated / malformed node list instead of treating the
    surviving rows as the whole pool (a partial list would delist live
    pins and activate a shrunken pool). The live API wraps the CSV in
    '*vpn_servers' ... '*' markers; when the opening marker is present
    the closing one is required. Every data row must carry every header
    field (a cut-off last line shows up as missing fields / extra
    columns). Raises ValueError with a short reason."""
    lines = [l for l in str(raw).splitlines() if l.strip()]
    if not lines:
        raise ValueError("empty node list")
    if lines[0].strip() == "*vpn_servers" and lines[-1].strip() != "*":
        raise ValueError("node list truncated (no closing '*' marker)")
    body = [l for l in lines if not l.startswith("*")]
    body = [l[1:] if l.startswith("#") else l for l in body]
    if not body:
        raise ValueError("node list has no header row")
    reader = csv.DictReader(io.StringIO("\n".join(body)))
    fields = reader.fieldnames or []
    missing = [f for f in REQUIRED_CSV_FIELDS if f not in fields]
    if missing:
        raise ValueError("node list header missing fields: %s"
                         % ",".join(missing))
    rows = 0
    for r in reader:
        rows += 1
        if None in r or any(r.get(f) is None for f in fields):
            raise ValueError("node list row %d is truncated/malformed" % rows)
    if not rows:
        raise ValueError("node list has no data rows")
    return raw


def fetch_csv_text(csv_path):
    """Return the raw VPN Gate CSV text, from a local snapshot or online.
    Online fetch failure is fatal: exit non-zero instead of silently reusing
    stale data (stale nodes are worse than a loud failure -- cron keeps the
    last good subscription because we never overwrite on failure). The
    body is integrity-checked (Content-Length + validate_csv_text) so a
    truncated-but-200 response is a loud failure, not a shrunken pool."""
    if csv_path:
        with open(csv_path, "rb") as f:
            raw = f.read().decode("utf-8", errors="replace")
        try:
            return validate_csv_text(raw)
        except ValueError as e:
            print("ERROR: local CSV snapshot invalid: %s" % e, file=sys.stderr)
            sys.exit(1)
    last_err = None
    urls = list(API_URLS)
    if os.environ.get("VPNGATE_USE_MIRROR", "0") == "1":
        urls.append(MIRROR_URL)
    chunks = []
    endpoint_stats = {}
    for url in urls:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
                body = resp.read()
                declared = resp.headers.get("Content-Length")
                if declared is not None and int(declared) != len(body):
                    raise ValueError("truncated response: Content-Length "
                                     "%s, got %d bytes" % (declared, len(body)))
            text = validate_csv_text(body.decode("utf-8", errors="replace"))
            endpoint_stats[url] = len(parse_rows(text, "JP"))
            chunks.append(text)
            continue
        except Exception as e:
            last_err = e
            print("WARN: fetch from %s failed (%s)" % (url, e), file=sys.stderr)
    if not chunks:
        print("ERROR: failed to fetch VPN Gate list from all endpoints: %s" % last_err, file=sys.stderr)
        sys.exit(1)
    # Merge valid endpoint snapshots, preserving the first header/markers.
    lines = [l for l in chunks[0].splitlines() if l and not l.startswith("*")]
    for text in chunks[1:]:
        body = [l for l in text.splitlines() if l and not l.startswith("*")]
        lines.extend(body[1:] if body and body[0].startswith("#") else body[1:])
    merged = "*vpn_servers\n" + "\n".join(lines) + "\n*\n"
    globals()["LAST_ENDPOINT_STATS"] = endpoint_stats
    return validate_csv_text(merged)


def parse_rows(raw, country):
    validate_csv_text(raw)
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for r in reader:
        if r.get("CountryShort") != country:
            continue
        try:
            score = int(r["Score"]); speed = int(r["Speed"]); sess = int(r["NumVpnSessions"])
        except Exception:
            continue
        rows.append((score, speed, sess, r))
    rows.sort(key=lambda x: -x[0])
    # The same physical server sometimes appears as several rows (same IP,
    # different ports/hostnames). Keep only the highest-Score row per IP so one
    # box cannot eat several pool slots (and one IP is reputation-checked once).
    seen = set()
    deduped = []
    for item in rows:
        ip = item[3].get("IP")
        if ip in seen:
            continue
        seen.add(ip)
        deduped.append(item)
    return deduped


# ---------------- fast IP reputation check (single source: ip-api.com batch) ----------------

def _load_cache():
    try:
        with open(CACHE_PATH) as f:
            cache = json.load(f)
            return {ip: entry for ip, entry in cache.items()
                    if isinstance(entry, dict) and isinstance(entry.get("ts"), (int, float))
                    and isinstance(entry.get("v"), dict)
                    and all(isinstance(entry["v"].get(key), bool) for key in ("hosting", "proxy"))}
    except Exception:
        return {}

# Remote-vs-CSV-IP consistency (round-4 review): reputation verdicts are
# for the CSV IP, but Mihomo connects to the embedded config's remote.
# IP-literal remotes that differ from the CSV IP are excluded -- unless
# mismatches are so common the data source itself must be misaligned
# (checked >= 4 and mismatch ratio > 50%), in which case excluding
# would gut the pool: degrade to marking nodes in the report instead.
REMOTE_MISMATCH_DEGRADE_MIN_CHECKED = 4
REMOTE_MISMATCH_DEGRADE_RATIO = 0.5
LAST_REMOTE_STATS = {}


def _atomic_write_text(path, text):
    """Atomic 0600 write via unpredictable same-dir temp (mkstemp).
    A predictable tmp.<pid> name could be pre-planted as a symlink."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _save_cache(cache):
    # Prune expired entries on save so the file cannot grow without bound,
    # and write atomically so overlapping cron runs cannot corrupt it.
    now = time.time()
    cache = {ip: ent for ip, ent in cache.items()
             if now - ent.get("ts", 0) < CACHE_TTL}
    try:
        _atomic_write_text(CACHE_PATH, json.dumps(cache))
    except Exception:
        pass

def ip_api_url(path):
    """ip-api endpoint URL. The free tier is plain HTTP only (HTTPS is a
    paid feature), so the default stays HTTP -- but verdicts now also
    gate pin admission, not just ranking, so a paid key can move the
    whole reputation channel to HTTPS: set VPNGATE_IP_API_KEY (uses
    pro.ip-api.com) or VPNGATE_IP_API_BASE=https://<host> (must be
    HTTPS; an http:// override is refused so the knob cannot quietly
    downgrade an already-HTTPS setup)."""
    base = os.environ.get("VPNGATE_IP_API_BASE", "").strip().rstrip("/")
    key = os.environ.get("VPNGATE_IP_API_KEY", "").strip()
    if base:
        if not base.startswith("https://"):
            raise ValueError("VPNGATE_IP_API_BASE must be https://")
    elif key:
        base = "https://pro.ip-api.com"
    else:
        base = "http://ip-api.com"
    url = base + path
    if key:
        url += ("&" if "?" in url else "?") + "key=" + urllib.parse.quote(key)
    return url


def ip_check(ips):
    """Return (verdicts, degraded, elapsed).
    verdicts: ip -> {"flagged": bool, "proxy": bool, "hosting": bool} or None if unknown.
    flagged = hosting ONLY (soft rule, 2026-12-09); proxy is kept as a separate field
    and only demotes within the main pool. Any failure -> all unknown + degraded=True.
    """
    t0 = time.monotonic()
    ips = list(dict.fromkeys(ips))  # one verdict per unique IP, however often listed
    verdicts = {ip: None for ip in ips}
    if not CHECK_ENABLED:
        print("WARN: IP check disabled via VPNGATE_IP_CHECK=0; ranking by Score only",
              file=sys.stderr)
        return verdicts, True, 0.0
    cache = _load_cache()
    now = time.time()
    todo = []
    for ip in ips:
        ent = cache.get(ip)
        if ent and now - ent.get("ts", 0) < CACHE_TTL:
            v = dict(ent["v"])
            v["flagged"] = bool(v.get("hosting"))  # normalize pre-soft-rule cache entries
            verdicts[ip] = v
        else:
            todo.append(ip)
    if todo:
        # Per-chunk failure isolation: one failed batch must not wipe
        # verdicts already obtained (cache or earlier chunks) -- those
        # IPs stay known, only the failed chunk degrades to unknown.
        for i in range(0, len(todo), BATCH_MAX):
            chunk = todo[i:i + BATCH_MAX]
            body = json.dumps([{"query": ip} for ip in chunk]).encode()
            remaining = CHECK_BUDGET - (time.monotonic() - t0)
            if remaining <= 0:
                print("WARN: IP check budget exhausted; %d IPs unknown"
                      % sum(1 for v in verdicts.values() if v is None),
                      file=sys.stderr)
                break
            try:
                req = urllib.request.Request(
                    ip_api_url("/batch?fields=query,status,proxy,hosting"),
                    data=body, headers={"Content-Type": "application/json"})
                timeout = min(15.0, remaining)
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if not isinstance(data, list):
                    raise ValueError("ip-api batch returned non-list: %s"
                                     % type(data).__name__)
            except Exception as e:
                print("WARN: IP check batch failed (%s); %d IPs unknown, "
                      "keeping verdicts already obtained"
                      % (e, len(chunk)), file=sys.stderr)
                continue
            for item in data:
                if not isinstance(item, dict):
                    continue
                ip = item.get("query")
                if (ip in chunk and item.get("status") == "success"
                        and all(isinstance(item.get(key), bool) for key in ("hosting", "proxy"))):
                    v = {"flagged": bool(item.get("hosting")),
                         "proxy": bool(item.get("proxy")),
                         "hosting": bool(item.get("hosting"))}
                    verdicts[ip] = v
                    cache[ip] = {"ts": now, "v": v}
        _save_cache(cache)
    elapsed = time.monotonic() - t0
    degraded = any(v is None for v in verdicts.values())
    if degraded:
        print("WARN: IP check partial (some IPs unknown); unknown IPs rank between "
              "clean and flagged", file=sys.stderr)
    return verdicts, degraded, elapsed


# ---------------- optional URnetwork fallback exit (v0.5.0) ----------------
# URnetwork (ur.io) free plan: 30 GiB/day, ONE active HTTPS hosted proxy,
# exits through community providers in many countries. It is the STABILITY
# tier only: slow, exit IP not pinned, some providers sit on hosting
# networks. The JP/KR pools stay primary; UR sits at the tail of the auto
# fallback, before REJECT, so it carries traffic only when every pool is
# down (explicit degradation, never a silent IP jump for pinned work --
# pinned entries never route via UR). No UR config = v0.4 behavior exactly.
# The proxy URL carries its token as the only credential: treat it like a
# password, keep it in a 0600 file, never commit it.

def parse_ur_proxy(url):
    """Parse an URnetwork hosted-proxy URL into Mihomo fields.
    Accepts https://<token>.<host>:<port> (every plan) and
    socks5h://<token>:x@<host>:<port> (UR Pro). Raises ValueError with a
    token-free message on anything else."""
    url = str(url or "").strip()
    u = urllib.parse.urlsplit(url)
    if u.scheme == "https" and u.hostname and u.port:
        return {"type": "http", "server": u.hostname, "port": u.port,
                "tls": True, "username": None, "password": None}
    if u.scheme in ("socks5h", "socks5") and u.hostname and u.port and u.username:
        return {"type": "socks5", "server": u.hostname, "port": u.port,
                "tls": False, "username": urllib.parse.unquote(u.username),
                "password": urllib.parse.unquote(u.password or "x")}
    raise ValueError("unrecognized UR proxy URL shape (want "
                     "https://<token>.<host>:<port> or "
                     "socks5h://<token>:x@<host>:<port>)")


def ur_proxy_block(url):
    """Mihomo proxy block for the UR fallback exit."""
    f = parse_ur_proxy(url)
    lines = ['  - name: %s' % json.dumps(UR_PROXY_NAME),
             "    type: %s" % f["type"],
             "    server: %s" % json.dumps(f["server"]),
             "    port: %d" % f["port"]]
    if f["username"]:
        lines.append("    username: %s" % json.dumps(f["username"]))
        lines.append("    password: %s" % json.dumps(f["password"]))
    if f["tls"]:
        lines.append("    tls: true")
        lines.append("    sni: %s" % f["server"])
    lines.append("    udp: false")
    return "\n".join(lines)


def load_ur_proxy(cli_url=None, cli_file=None, default_file=None):
    """Resolve the optional UR proxy URL: --ur-proxy > $VPNGATE_UR_PROXY >
    --ur-proxy-file > default_file (harvest: <dir>/ur-proxy.txt if present).
    Returns the URL string or None. Warns if the file is group/world
    readable -- the URL is a credential."""
    if cli_url:
        return cli_url.strip()
    env = os.environ.get("VPNGATE_UR_PROXY", "").strip()
    if env:
        return env
    path = cli_file or default_file
    if path and os.path.exists(path):
        try:
            mode = os.stat(path).st_mode & 0o777
            if mode & 0o077:
                print("WARN: UR proxy file %s is mode %o; chmod 600 it "
                      "(the URL is a credential)" % (path, mode),
                      file=sys.stderr)
        except OSError:
            pass
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    return line
    return None


def check_ur_exit(url, timeout=20):
    """Purity-check the UR exit before trusting it as fallback: fetch the
    exit IP through the proxy, then ip-api hosting/proxy verdict.
    Returns (status, detail): status in {"clean","proxy","hosting",
    "unknown"}. HTTPS proxies only (stdlib has no SOCKS client); SOCKS5
    returns unknown. Never raises, never logs the token."""
    f = parse_ur_proxy(url)
    if f["type"] != "http":
        return "unknown", "socks5 exit not checked (no stdlib socks client)"
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": url, "https": url}))
        req = urllib.request.Request(
            ip_api_url("/json/?fields=status,query,countryCode,proxy,hosting"),
            headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8", errors="replace"))
        if d.get("status") != "success":
            return "unknown", "ip-api via UR proxy: %s" % d.get("status")
        detail = "exit %s (%s) proxy=%s hosting=%s" % (
            d.get("query"), d.get("countryCode"),
            d.get("proxy"), d.get("hosting"))
        if d.get("hosting"):
            return "hosting", detail
        return ("proxy" if d.get("proxy") else "clean"), detail
    except Exception as e:
        return "unknown", "UR exit check failed: %s" % type(e).__name__


def parse_ovpn(b64):
    cfg = base64.b64decode("".join(str(b64).split()), validate=True).decode(
        "utf-8", errors="replace")
    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+([A-Za-z0-9-]+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else None,
        # No proto line = unknown protocol, NOT tcp: --tcp-only must
        # not admit a node whose protocol could not be parsed.
        "proto": (proto.group(1).lower() if proto else None),
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"), "cert": block("cert"), "key": block("key"),
    }

def yq(s, indent):
    pad = " " * indent
    return "\n".join(pad + l for l in s.splitlines())


def clean_name_part(s, limit=24):
    """Whitelist-clean a node-supplied string for use inside a quoted YAML
    name: quotes/backslashes/control chars from a hostile or odd HostName
    must not break (or inject into) the generated config."""
    s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or ""))
    s = re.sub(r"-{2,}", "-", s).strip("-._")[:limit].strip("-._")
    return s or "node"


def node_name(country, r):
    """The ONE node naming rule (build_clash + harvest share it): cleaned
    hostname truncated to 24 chars PLUS a 4-hex suffix hashed from IP +
    full hostname, so same-prefix nodes never collide after truncation
    (Mihomo rejects/overwrites duplicate proxy names)."""
    host = str(r.get("HostName", "")).replace("public-vpn", "pubvpn")
    suffix = hashlib.sha1(
        ("%s|%s" % (r.get("IP", ""), host)).encode()).hexdigest()[:4]
    return "%s-%s-%s" % (country, clean_name_part(host), suffix)


_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def safe_token(s):
    """True if a node-supplied scalar (server/cipher/auth) is safe to emit
    unquoted into YAML; anything else means skip the node, not sanitize
    silently into a different value."""
    return bool(s) and bool(_TOKEN_RE.match(str(s)))


def _remote_unverified(server):
    try:
        ipaddress.ip_address(server)
        return False
    except ValueError:
        return True


def build_country_pool(raw, country, top_n, min_main, tcp_only, quality="balanced", state=None):
    """One country's pool: (proxy_blocks, names, report, verdicts, degraded, elapsed)."""
    rows = parse_rows(raw, country)
    now = time.time()
    seen_ips = {x[3].get("IP") for x in rows}
    for ent in (state or {}).get(country, {}).values():
        if ent.get("ip") in seen_ips or now - ent.get("last_seen", 0) > 72 * 3600:
            continue
        r = ent.get("row")
        if r:
            rows.append((int(r.get("Score", 0)), int(r.get("Speed", 0)), int(r.get("NumVpnSessions", 0)), r))
    eligible = []
    remote_checked = remote_mismatch = 0
    mismatch_hosts = set()
    for item in rows:
        row = item[3]
        if not row.get("HostName") or not row.get("IP"):
            continue
        try:
            parsed = parse_ovpn(row["OpenVPN_ConfigData_Base64"])
        except (KeyError, TypeError, ValueError):
            continue
        proto = parsed["proto"] or ""
        if not (proto.startswith("tcp") or proto.startswith("udp")):
            continue
        if tcp_only and not proto.startswith("tcp"):
            continue
        if not (parsed["port"] and 1 <= parsed["port"] <= 65535):
            continue
        if parsed["ca"] and all(safe_token(parsed[key]) for key in ("server", "cipher", "auth")):
            # Reputation is checked on the CSV IP; the connection goes to
            # the embedded remote. Only IP-literal remotes can be compared
            # without DNS -- hostname remotes stay unverified (match=None
            # in the report), never silently treated as verified.
            try:
                remote_ip = str(ipaddress.ip_address(parsed["server"]))
            except ValueError:
                remote_ip = None
            if remote_ip is not None:
                remote_checked += 1
                if remote_ip != row["IP"]:
                    remote_mismatch += 1
                    mismatch_hosts.add(row["HostName"])
            eligible.append(item)
    ratio = (remote_mismatch / remote_checked) if remote_checked else 0.0
    degrade = (remote_checked >= REMOTE_MISMATCH_DEGRADE_MIN_CHECKED
               and ratio > REMOTE_MISMATCH_DEGRADE_RATIO)
    LAST_REMOTE_STATS[country] = {
        "checked": remote_checked, "mismatch": remote_mismatch,
        "ratio": round(ratio, 3),
        "action": "degrade-mark" if degrade else "exclude"}
    if remote_checked:
        print("remote-check %s: checked=%d mismatch=%d ratio=%.1f%% action=%s"
              % (country, remote_checked, remote_mismatch, ratio * 100,
                 LAST_REMOTE_STATS[country]["action"]), file=sys.stderr)
    if mismatch_hosts and not degrade:
        eligible = [x for x in eligible
                    if x[3]["HostName"] not in mismatch_hosts]
    rows = eligible
    pub = [x for x in rows if x[3]["HostName"].startswith("public-vpn")]
    oth = [x for x in rows if not x[3]["HostName"].startswith("public-vpn")]
    # Every eligible volunteer row is checked. Public-vpn rows are retained as
    # a final backup tier and never consume volunteer candidate slots.
    rows = oth + pub

    verdicts, check_degraded, check_elapsed = ip_check([r["IP"] for (_, _, _, r) in rows])

    def _tier(item):
        """0 clean (proxy&hosting false) -> 1 proxy-only (demoted, stays in main pool)
        -> 2 unknown (check degraded) -> 3 hosting=true (hard flag, spare tier)."""
        v = verdicts.get(item[3]["IP"])
        if v is None:
            return 2
        if v["hosting"]:
            return 3
        return 1 if v["proxy"] else 0

    # Main pool: clean first, then proxy-only, then unknown -- each tier by Score.
    # Hosting-flagged nodes are spares, only topping the pool up to MIN_MAIN.
    def quality_key(x):
        # Keep purity tier first; fast mode uses measured throughput, while
        # clean mode keeps Score as a stability tie breaker.
        return (_tier(x), -(x[1] if quality == "fast" else x[0]), -x[0], -x[2])
    ordered = sorted(rows, key=quality_key)
    # public-vpn (university relay segment) never takes a main-pool slot;
    # it only backfills as a labelled spare below.
    volunteers = [x for x in ordered
                  if not x[3].get("HostName", "").startswith("public-vpn")]
    if quality == "clean":
        main_pool = [x for x in volunteers if _tier(x) == 0][:top_n]
    else:
        main_pool = [x for x in volunteers if _tier(x) < 3][:top_n]
    spares = []
    if quality != "clean" and len(main_pool) < top_n:
        flagged_sorted = sorted((x for x in rows if _tier(x) == 3), key=lambda x: -x[0])
        spares = flagged_sorted[: top_n - len(main_pool)]
    if quality != "clean" and len(main_pool) + len(spares) < top_n:
        public_sorted = sorted((x for x in rows if x[3].get("HostName", "").startswith("public-vpn")
                                and x not in spares), key=lambda x: -x[0])
        spares += public_sorted[:top_n - len(main_pool) - len(spares)]
    rows = main_pool + spares
    spare_ips = {r["IP"] for (_, _, _, r) in spares}

    proxies = []
    names = []
    report = []
    for i, (score, speed, sess, r) in enumerate(rows, 1):
        try:
            o = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception as e:
            print("skip", r["HostName"], e, file=sys.stderr); continue
        if not o["server"] or not o["ca"]:
            print("skip incomplete", r["HostName"], file=sys.stderr); continue
        if not all(safe_token(o[k]) for k in ("server", "cipher", "auth")):
            print("skip unsafe yaml field", r["HostName"], file=sys.stderr)
            continue
        is_spare = r["IP"] in spare_ips
        name = "%s-%02d-%s%s" % (country, i,
                                 node_name(country, r)[len(country) + 1:],
                                 "·备胎-已标记" if is_spare else "")
        names.append(name)
        v = verdicts.get(r["IP"])
        report.append({"name": name, "host": r["HostName"], "ip": r["IP"], "score": score,
                       "speed_mbps": round(speed / 1e6), "sessions": sess,
                       "tier": "spare" if is_spare else "main",
                       "ip_flagged": (v["flagged"] if v else None),
                       "ip_check": ({"proxy": v["proxy"], "hosting": v["hosting"]} if v else None),
                       "server": o["server"], "port": o["port"], "proto": o["proto"],
                       "remote_ip_match": (False if r["HostName"] in mismatch_hosts
                                           else None if _remote_unverified(o["server"])
                                           else True)})
        p = []
        p.append('  - name: "%s"' % name)
        p.append("    type: openvpn")
        p.append("    server: %s" % o["server"])
        p.append("    port: %d" % o["port"])
        p.append("    proto: %s" % o["proto"])
        p.append("    udp: %s" % ("true" if o["proto"] == "udp" else "false"))
        p.append('    username: "vpn"')
        p.append('    password: "vpn"')
        p.append("    cipher: %s" % o["cipher"])
        # Only the node's own declared cipher: Mihomo 1.19.34 uses the
        # first data-ciphers entry, so listing GCM ahead of a CBC node's
        # cipher handshakes fine but blackholes all data traffic
        # (verified 2026-12-10: GCM-first = dial timeout, CBC = works).
        p.append("    data-ciphers: [%s]" % o["cipher"])
        p.append("    data-ciphers-fallback: %s" % o["cipher"])
        p.append("    auth: %s" % o["auth"])
        p.append('    comp-lzo: "no"')
        p.append("    ca: |")
        p.append(yq(o["ca"], 6))
        if o["cert"]:
            p.append("    cert: |")
            p.append(yq(o["cert"], 6))
        if o["key"]:
            p.append("    key: |")
            p.append(yq(o["key"], 6))
        proxies.append("\n".join(p))

    if not names:
        print("WARN: no usable %s nodes in this run" % country, file=sys.stderr)

    return proxies, names, report, verdicts, check_degraded, check_elapsed


def parse_countries(spec):
    out = []
    for c in str(spec).split(","):
        c = c.strip().upper()
        if c and c not in out:
            out.append(c)
    return out

def expand_countries(country=None, preset=None):
    if preset:
        if preset not in COUNTRY_PRESETS:
            raise ValueError("unknown preset %s" % preset)
        return list(COUNTRY_PRESETS[preset])
    return parse_countries(country or "JP,KR")


def main():
    ap = argparse.ArgumentParser(
        description="Build a Mihomo subscription from the VPN Gate node list.")
    ap.add_argument("--country", default="JP,KR",
                    help="country code(s), comma-separated (default: JP,KR dual pool; "
                         "RU/TH are thin spare pools; single code = legacy single pool)")
    ap.add_argument("--preset", choices=sorted(COUNTRY_PRESETS), help="named country set; overrides --country")
    ap.add_argument("--scenario", choices=sorted(SCENARIOS), help="scenario preset: privacy, ai, streaming, gaming, shopping, devtest, rotation")
    ap.add_argument("--interval", type=int, help="health check interval seconds (capped at 30 for recovery target)")
    ap.add_argument("--quality", choices=("clean", "balanced", "fast"), default="balanced",
                    help="selection tier: clean, balanced (default), or speed-first fast")
    ap.add_argument("--out", default=None,
                    help="output YAML path (default: vpngate-{countries}.yaml)")
    ap.add_argument("--top-n", type=int, default=16,
                    help="main pool size per country (default: 16)")
    ap.add_argument("--min-main", type=int, default=3,
                    help="main pool floor per country; hosting-flagged spares only "
                         "top up to this (default: 3)")
    ap.add_argument("--csv", default=None,
                    help="local VPN Gate CSV snapshot to read instead of fetching online")
    ap.add_argument("--ur-proxy", default=None,
                    help="optional URnetwork hosted-proxy URL as fallback exit "
                         "(or $VPNGATE_UR_PROXY); tail of auto fallback, before REJECT")
    ap.add_argument("--ur-proxy-file", default=None,
                    help="file holding the UR proxy URL (keep mode 0600)")
    ap.add_argument("--check-ur", action="store_true",
                    help="purity-check the UR exit (ip-api hosting/proxy) before "
                         "generating; hosting=true exit aborts generation")
    ap.add_argument("--no-ur", action="store_true",
                    help="ignore any UR proxy config (env/file)")
    ap.add_argument("--tcp-only", action="store_true",
                    help="drop proto: udp nodes (needed when the dialer front cannot carry UDP, e.g. form 4 Worker front)")
    ap.add_argument("--state", default=None, help="pool accumulation state (default: <out>.state.json)")
    ap.add_argument("--no-state", action="store_true", help="disable accumulated snapshot state")
    args = ap.parse_args()
    if args.scenario:
        country, quality, top_n, interval, _ = SCENARIOS[args.scenario]
        args.country, args.preset, args.quality, args.top_n = country, None, quality, top_n
        args.interval = interval
    if args.interval is None:
        args.interval = RECOVERY_INTERVAL
    if not 5 <= args.interval <= 300:
        ap.error("--interval must be in 5..300")
    if args.top_n < 1:
        ap.error("--top-n must be >= 1")
    if args.min_main < 0:
        ap.error("--min-main must be >= 0")

    ur_url = None if args.no_ur else load_ur_proxy(args.ur_proxy, args.ur_proxy_file)
    if ur_url:
        try:
            parse_ur_proxy(ur_url)
        except ValueError as e:
            print("ERROR: %s" % e, file=sys.stderr); return 1
        if args.check_ur:
            status, detail = check_ur_exit(ur_url)
            print("UR exit check: %s (%s)" % (status, detail), file=sys.stderr)
            if status == "hosting":
                print("ERROR: UR exit is on a hosting network; pick another "
                      "location/proxy on ur.io, config not overwritten",
                      file=sys.stderr)
                return 1
    try:
        countries = expand_countries(args.country, args.preset)
    except ValueError as e:
        ap.error(str(e))
    if not countries:
        print("ERROR: no country given", file=sys.stderr); return 1
    out_path = args.out or "vpngate-%s.yaml" % "-".join(c.lower() for c in countries)

    raw = fetch_csv_text(args.csv)
    state_path = None if args.no_state else (args.state or out_path + ".state.json")
    try:
        with open(state_path, encoding="utf-8") if state_path else io.StringIO("{}"): state = json.load(_)
    except Exception:
        state = {}
    all_proxies, all_names, all_report = [], [], []
    per_country = {}
    verdicts_all, degraded_any, elapsed_total = {}, False, 0.0
    for country in countries:
        proxies, names, report, verdicts, degraded, elapsed = build_country_pool(
            raw, country, args.top_n, args.min_main, args.tcp_only, args.quality, state)
        bucket = state.setdefault(country, {})
        for item in report:
            bucket[item["ip"]] = {"ip": item["ip"], "last_seen": time.time(), "row": next((x[3] for x in parse_rows(raw, country) if x[3].get("IP") == item["ip"]), None)}
        per_country[country] = names
        all_proxies += proxies; all_names += names; all_report += report
        verdicts_all.update(verdicts)
        degraded_any = degraded_any or degraded
        elapsed_total += elapsed
        print("country %s: %d nodes" % (country, len(names)), file=sys.stderr)

    # Empty-pool fuse: never overwrite a good subscription with an empty one.
    # A single empty country in a multi-pool run degrades to the rest, loudly.
    if not all_names and not ur_url:
        print("ERROR: no usable nodes for %s; keeping previous %s untouched"
              % (",".join(countries), out_path), file=sys.stderr)
        return 1
    if not all_names:
        print("WARN: pools empty; config carries UR fallback only",
              file=sys.stderr)
    for country in countries:
        if not per_country[country]:
            print("WARN: country %s pool empty this run; config carries the rest"
                  % country, file=sys.stderr)

    def group_list(names):
        return "\n".join('      - "%s"' % n for n in names)

    single = len(countries) == 1
    check_interval = min(RECOVERY_INTERVAL, getattr(args, "interval", RECOVERY_INTERVAL))
    groups = []
    auto_names = []
    for country in countries:
        names = per_country[country]
        if not names:
            continue
        gname = "自动切换" if single else "自动切换-%s" % country
        auto_names.append(gname)
        groups.append("""  - name: "%s"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: %d
    tolerance: 80
    lazy: false
    proxies:
%s""" % (gname, check_interval, group_list(names)))
    if not single and len(auto_names) > 1:
        members = auto_names + ([UR_PROXY_NAME] if ur_url else [])
        groups.append("""  - name: "自动切换"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: %d
    lazy: false
    proxies:
%s
      - REJECT""" % (check_interval, group_list(members)))
    if len(auto_names) == 1 and auto_names[0] != "自动切换":
        # one country came up empty: keep the DNS-referenced group name
        groups[0] = groups[0].replace('name: "%s"' % auto_names[0],
                                      'name: "自动切换"', 1)
        auto_names = ["自动切换"]
    if ur_url and (single or len(auto_names) <= 1):
        # single-pool (or one pool empty / UR-only): wrap pool + UR in a
        # fallback so UR carries only when the pool is down, REJECT last
        members = (["自动切换"] if auto_names else []) + [UR_PROXY_NAME]
        groups.append("""  - name: "自动切换总"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: %d
    lazy: false
    proxies:
%s
      - REJECT""" % (check_interval, group_list(members)))
    sel_members = (["自动切换总"] if ur_url and (single or len(auto_names) <= 1)
                   else ["自动切换"] if auto_names else [UR_PROXY_NAME])
    sel_members += [g for g in auto_names if g not in sel_members]
    if ur_url and UR_PROXY_NAME not in sel_members:
        sel_members.append(UR_PROXY_NAME)
    groups.append("""  - name: "节点选择"
    type: select
    proxies:
%s
%s""" % (group_list(sel_members), group_list(all_names)))

    dns_group = sel_members[0]
    yaml = """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: false
  enhanced-mode: redir-host
  nameserver:
    - https://8.8.8.8/dns-query#%s
    - https://1.1.1.1/dns-query#%s
  proxy-server-nameserver:
    - 223.5.5.5
    - 8.8.8.8
  default-nameserver:
    - 223.5.5.5

proxies:
%s

proxy-groups:
%s

rules:
  - MATCH,节点选择
""" % (dns_group, dns_group,
       "\n".join(all_proxies + ([ur_proxy_block(ur_url)] if ur_url else [])),
       "\n".join(groups))

    # 0600: the YAML can carry the UR credential and node keys.
    _atomic_write_text(out_path, yaml)
    if state_path:
        try: _atomic_write_text(state_path, json.dumps(state, ensure_ascii=False))
        except Exception as e: print("WARN: state save failed: %s" % e, file=sys.stderr)

    main_ok = sum(1 for x in all_report if x["tier"] == "main")
    spare_ok = sum(1 for x in all_report if x["tier"] == "spare")
    print("nodes: %d (main %d, spares %d) -> %s"
          % (len(all_names), main_ok, spare_ok, out_path), file=sys.stderr)
    print(json.dumps(all_report, ensure_ascii=False), file=sys.stderr)
    summary = {
        "countries": countries,
        "country": countries[0] if single else ",".join(countries),
        "out": out_path,
        "ur_fallback": bool(ur_url),
        "backup_names": list(dict.fromkeys(entry["name"] for entry in all_report
                         if entry["host"].startswith("public-vpn")))[:max(1, len(countries))],
        "spare_names": list(dict.fromkeys(entry["name"] for entry in all_report
                         if entry["tier"] == "spare")),
        "ip_check": {
            "sources": ["ip-api.com/batch (proxy/hosting)"],
            "degraded": degraded_any,
            "candidates_checked": len(verdicts_all),
            "flagged_candidates": sum(1 for v in verdicts_all.values() if v and v["flagged"]),
            "proxy_candidates": sum(1 for v in verdicts_all.values() if v and v["proxy"] and not v["hosting"]),
            "unknown_candidates": sum(1 for v in verdicts_all.values() if v is None),
            "elapsed_sec": round(elapsed_total, 2),
        },
        "remote_check": dict(LAST_REMOTE_STATS),
        "pool": {"main": main_ok, "spare_topped_up": spare_ok,
                 "total": len(all_names), "min_main": args.min_main,
                 "top_n": args.top_n,
                 "per_country": {c: len(per_country[c]) for c in countries}},
    }
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
