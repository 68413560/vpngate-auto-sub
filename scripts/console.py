#!/usr/bin/env python3
"""Optional, token-protected local console; Python standard library only.

The YAML reader intentionally handles only block-style entries in top-level
proxies. It is not a general YAML parser; original entry blocks stay intact.
"""
import argparse
import hmac
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

EGRESS_URL = "https://api.ipify.org?format=json"
MAX_UPSTREAM_BYTES = 8 * 1024 * 1024
REPORT_NAMES = ("report.json", "nodes.json", "build_clash-report.json")
CONFIG_NAMES = ("sub.yaml", "subscription.yaml", "vpngate.yaml", "clash.yaml",
                "mihomo.yaml", "config.yaml")
FIELDS = ("name", "host", "ip", "score", "speed_mbps", "sessions", "tier",
          "ip_flagged", "ip_check", "server", "port", "proto", "remote_ip_match")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="VPN Gate 本地网页控制台（可选）")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--report")
    parser.add_argument("--config")
    parser.add_argument("--clash-api")
    parser.add_argument("--clash-secret")
    parser.add_argument("--egress-url", default=EGRESS_URL)
    return parser.parse_args(argv)


def discover(candidates, directories=None):
    """Prefer the working directory, then the script directory and its parent."""
    if directories is None:
        script_dir = Path(os.path.relpath(__file__)).parent
        directories = (Path("."), script_dir, script_dir.parent)
    for directory in directories:
        for name in candidates:
            path = Path(directory) / name
            if path.is_file():
                return str(path)
    return None


def _scalar(value):
    value = value.strip()
    if value.startswith('"'):
        try:
            result, end = json.JSONDecoder().raw_decode(value)
            tail = value[end:]
            if isinstance(result, str) and (not tail.strip() or tail.lstrip().startswith("#")):
                return result
        except ValueError:
            pass
        return None
    if value.startswith("'"):
        match = re.fullmatch(r"'((?:[^']|'')*)'\s*(?:#.*)?", value)
        return match[1].replace("''", "'") if match else None
    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if value in ("", "null", "Null", "NULL", "~"):
        return None
    return value


def parse_yaml_proxies(text):
    lines = text.splitlines(keepends=True)
    section = []
    inside = False
    for line in lines:
        if not inside:
            if re.fullmatch(r"proxies:\s*(?:#.*)?", line.rstrip("\r\n")):
                inside = True
            continue
        if re.match(r"^[^\s#-][^:]*:", line):
            break
        section.append(line)
    # Only the outer list creates nodes; nested lists (e.g. certificates) do not.
    entries = []
    list_indent = None
    for index, line in enumerate(section):
        match = re.match(r"^( *)-\s+(\S.*)", line)
        if match and (list_indent is None or len(match[1]) == list_indent):
            if list_indent is None:
                list_indent = len(match[1])
            entries.append(index)
    nodes = []
    for start, end in zip(entries, entries[1:] + [len(section)]):
        block = section[start:end]
        node = dict.fromkeys(("name", "server", "port", "proto", "type"))
        for offset, line in enumerate(block):
            if offset == 0:
                field_line = re.sub(r"^ *-\s+", "", line)
            else:
                indent = len(line) - len(line.lstrip(" "))
                if indent != list_indent + 2:
                    continue
                field_line = line.lstrip(" ")
            match = re.match(r"(name|server|port|proto|type):\s*(.*?)\s*$", field_line)
            if match:
                value = _scalar(match[2])
                if match[1] == "port" and value is not None:
                    try:
                        value = int(value)
                    except (TypeError, ValueError):
                        pass
                node[match[1]] = value
        if isinstance(node["name"], str) and node["name"]:
            node["snippet"] = "".join(block)
            nodes.append(node)
    return nodes


def _read(path):
    if path is None:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _minimal_snippet(node):
    return "\n".join(("  - " if i == 0 else "    ") + key + ": " +
                     json.dumps(node.get(key), ensure_ascii=False)
                     for i, key in enumerate(("name", "server", "port", "proto"))) + "\n"


def load_nodes(report_path, config_path):
    try:
        report = json.loads(_read(report_path))
    except (ValueError, TypeError):
        report = []
    if isinstance(report, dict):
        report = report.get("nodes", report.get("report", []))
    if not isinstance(report, list):
        report = []
    merged = {}
    for item in report:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            node = dict.fromkeys(FIELDS)
            node.update(item)
            merged[node["name"]] = node
    for config_node in parse_yaml_proxies(_read(config_path)):
        name = config_node["name"]
        if name not in merged:
            merged[name] = dict.fromkeys(FIELDS)
        node = merged[name]
        for key, value in config_node.items():
            if key == "snippet" or node.get(key) is None:
                node[key] = value
    for node in merged.values():
        if not node.get("snippet"):
            node["snippet"] = _minimal_snippet(node)
    return list(merged.values())


class _NoRedirect(HTTPRedirectHandler):
    # Do not forward the Clash bearer token to a redirect destination.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _UpstreamError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


def _fetch_json(url, timeout, secret=None, method="GET", payload=None, decode=True):
    headers = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + secret
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        # Ignore environment proxies, especially for local controller traffic.
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        with opener.open(Request(url, data=data, headers=headers, method=method),
                         timeout=timeout) as response:
            raw = response.read(MAX_UPSTREAM_BYTES + 1)
            if len(raw) > MAX_UPSTREAM_BYTES:
                raise _UpstreamError("上游响应过大")
            return json.loads(raw) if decode and raw else {}
    except HTTPError as exc:
        status = exc.code
        exc.close()
        raise _UpstreamError("上游 HTTP %d" % status, status) from None
    except (OSError, ValueError, HTTPException) as exc:
        # No upstream body, credentials or URL in client-visible error messages.
        raise _UpstreamError("上游请求失败（%s）" % type(exc).__name__) from None


def _clash_status(api, secret):
    state = {"configured": bool(api), "alive": False, "version": None,
             "groups": [], "error": None}
    if not api:
        return state
    try:
        version = _fetch_json(api + "/version", 2, secret)
        proxies = _fetch_json(api + "/proxies", 2, secret)
        if not isinstance(version, dict) or not isinstance(proxies, dict):
            raise _UpstreamError("上游响应格式错误")
        entries = proxies.get("proxies")
        if not isinstance(entries, dict):
            raise _UpstreamError("上游代理列表格式错误")
        groups = [{"name": name, "now": value.get("now"), "all": value["all"]}
                  for name, value in entries.items()
                  if isinstance(value, dict) and isinstance(value.get("all"), list)]
        state.update(alive=True, version=str(version["version"]) if
                     version.get("version") is not None else None, groups=groups)
    except _UpstreamError as exc:
        state["error"] = str(exc)
    return state


PAGE = r'''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPN Gate 本地控制台</title><style>
:root{color-scheme:light dark;font-family:system-ui,sans-serif}body{max-width:1440px;margin:2rem auto;padding:0 1rem}
button,select{padding:.5rem;margin:.2rem;cursor:pointer}section{margin:1rem 0;padding:1rem;border:1px solid #888;border-radius:8px}
#banner{font-weight:bold}table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border:1px solid #888;padding:.5rem;text-align:left;overflow-wrap:anywhere}
.scroll{overflow-x:auto}#notice{min-height:1.5em}small{display:block}button:disabled{cursor:default;opacity:.5}[hidden]{display:none!important}
</style></head><body><h1>VPN Gate 本地控制台</h1>
<section><div id="banner">正在读取状态…</div><button id="refresh">刷新状态</button>
<p>出口 IP：<strong id="egress">未知</strong> <button id="detect">探测出口 IP</button></p>
<small>探测的是控制台进程当前网络出口；只有它的流量经过代理时才代表代理出口。</small>
<div id="clashControls" hidden><label>代理组 <select id="groups"></select></label><span id="current"></span></div></section>
<section><h2>订阅导出</h2><button id="download">下载 YAML</button><button id="copyYaml">复制 YAML 内容</button>
<small>切不了节点时，可复制每行配置片段到客户端，或复制订阅链接导入；链接包含访问 token，请妥善保管。</small></section>
<p id="notice" role="status"></p><div id="empty" hidden>暂无节点，请通过 --report report.json / --config sub.yaml 指定文件。</div>
<div class="scroll"><table><thead><tr><th>名称</th><th>服务器</th><th>端口</th><th>协议</th><th>评分</th><th>速度 Mbps</th><th>会话</th><th>tier</th><th>信誉 / IP 一致性</th><th>操作</th></tr></thead><tbody id="nodes"></tbody></table></div>
<script>
'use strict';
const token=new URLSearchParams(location.search).get('token')||'';
const byId=id=>document.getElementById(id);
let state={nodes:[],source:{},clash:{alive:false,groups:[]}};
const shown=value=>value===null||value===undefined?'未知':String(value);
// All dynamic text uses textContent (never HTML interpolation), including names and errors.
const text=(tag,value)=>{const el=document.createElement(tag);el.textContent=shown(value);return el;};
const notice=value=>{byId('notice').textContent=value;};
const endpoint=path=>{const url=new URL(path,location.href);url.searchParams.set('token',token);return url.href;};
async function api(path,options={}) {
  const response=await fetch(endpoint(path),{...options,headers:{'X-Console-Token':token,...options.headers}});
  if(!response.ok){let message='请求失败（'+response.status+'）';try{message=(await response.json()).error||message;}catch(_){}throw new Error(message);}
  return response;
}
async function copy(value){await navigator.clipboard.writeText(value);notice('已复制');}
function action(label,fn){const el=text('button',label);el.onclick=()=>Promise.resolve().then(fn).catch(err=>notice(err.message));return el;}
function currentGroup(){
  const group=state.clash.groups.find(g=>g.name===byId('groups').value);
  byId('current').textContent='当前节点：'+shown(group&&group.now);
  for(const button of document.querySelectorAll('button[data-node]'))button.disabled=!group||!group.all.includes(button.dataset.node);
}
function render(){
  const live=state.clash.alive;
  byId('banner').textContent=live?'Clash 已连接 · 版本 '+shown(state.clash.version):'只读降级 · '+(state.clash.configured?('Clash 不可用：'+shown(state.clash.error)):'未配置 Clash API');
  byId('clashControls').hidden=!live;
  const select=byId('groups'),old=select.value;select.replaceChildren();
  for(const group of state.clash.groups){const option=text('option',group.name);option.value=group.name;select.append(option);}
  if(state.clash.groups.some(g=>g.name===old))select.value=old;
  currentGroup();
  byId('download').disabled=!state.source.config;byId('copyYaml').disabled=!state.source.config;
  byId('empty').hidden=state.nodes.length!==0;
  const body=byId('nodes');body.replaceChildren();
  for(const node of state.nodes){
    const row=document.createElement('tr');
    for(const value of [node.name,node.server??node.host??node.ip,node.port,node.proto??node.type,node.score,node.speed_mbps,node.sessions,node.tier])row.append(text('td',value));
    const check=node.ip_check||{};
    row.append(text('td','ip_flagged: '+shown(node.ip_flagged)+' / proxy: '+shown(check.proxy)+' / hosting: '+shown(check.hosting)+' / remote_ip_match: '+shown(node.remote_ip_match)));
    const buttons=document.createElement('td');
    buttons.append(action('复制配置片段',()=>copy(node.snippet)));
    const link=action('复制订阅链接',()=>copy(endpoint('/api/subscription')));link.disabled=!state.source.config;buttons.append(link);
    if(live){
      const change=action('切到此节点',async()=>{try{await api('/api/clash/switch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({group:select.value,name:node.name})});await refresh();notice('已切换节点');}catch(err){await refresh();throw err;}});
      const group=state.clash.groups.find(g=>g.name===select.value);change.dataset.node=node.name;change.disabled=!group||!group.all.includes(node.name);buttons.append(change);
      buttons.append(action('测速',async()=>{try{const result=await(await api('/api/clash/delay?'+new URLSearchParams({name:node.name,timeout:'5000'}))).json();notice(shown(node.name)+' 延迟：'+shown(result.delay)+' ms');}catch(err){await refresh();throw err;}}));
    }
    row.append(buttons);body.append(row);
  }
}
async function refresh(){try{state=await(await api('/api/status')).json();render();}catch(err){state.clash={configured:state.clash.configured,alive:false,groups:[],error:err.message};render();notice(err.message);}}
byId('groups').onchange=currentGroup;
byId('refresh').onclick=refresh;
byId('detect').onclick=async()=>{try{const result=await(await api('/api/egress')).json();byId('egress').textContent=shown(result.ip);}catch(err){byId('egress').textContent='未知';notice(err.message);}};
byId('download').onclick=()=>{const link=document.createElement('a');link.href=endpoint('/api/subscription');link.download='subscription.yaml';link.click();};
byId('copyYaml').onclick=async()=>{try{await copy(await(await api('/api/subscription')).text());}catch(err){notice(err.message);}};
refresh();
setInterval(refresh,15000);
</script></body></html>'''


def make_server(host, port, report=None, config=None, clash_api=None,
                clash_secret=None, egress_url=EGRESS_URL, token=None):
    token = secrets.token_urlsafe(32) if token is None else token
    report = str(report) if report is not None else discover(REPORT_NAMES)
    config = str(config) if config is not None else discover(CONFIG_NAMES)
    api = clash_api.rstrip("/") if clash_api else None

    def redact(value):
        if isinstance(value, str):
            return value.replace(clash_secret, "[已隐藏]") if clash_secret else value
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, dict):
            return {redact(key): redact(item) for key, item in value.items()}
        return value

    class Handler(BaseHTTPRequestHandler):
        request_timeout = 10

        def setup(self):
            super().setup()
            # 未认证慢连接不能无限期占用线程（请求行/头/体读取均受此限）。
            self.connection.settimeout(self.request_timeout)

        def log_message(self, *args):
            # Default access logs include query tokens; keep them off stderr.
            pass

        def reply(self, status, body, content_type="application/json; charset=utf-8", extra=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def json(self, status, value):
            self.reply(status, json.dumps(redact(value), ensure_ascii=False).encode("utf-8"))

        def authorized(self):
            url = urlsplit(self.path)
            self.route = url.path
            self.query = parse_qs(url.query, keep_blank_values=True)
            candidates = [self.headers.get("X-Console-Token", "")]
            candidates.extend(self.query.get("token", []))
            if any(candidate and hmac.compare_digest(candidate.encode("utf-8"), token.encode("utf-8"))
                   for candidate in candidates):
                return True
            self.json(401, {"error": "访问 token 缺失或错误"})
            return False

        def require_clash(self):
            if not _clash_status(api, clash_secret)["alive"]:
                self.json(503, {"error": "Clash API 未配置或不可用，当前为只读模式"})
                return False
            return True

        def upstream_error(self, exc):
            value = {"error": str(exc)}
            if exc.status is not None:
                value["status"] = exc.status
            self.json(502, value)

        def do_GET(self):
            if not self.authorized():
                return
            if self.route == "/":
                self.reply(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            elif self.route == "/api/status":
                self.json(200, {"nodes": load_nodes(report, config),
                                "source": {"report": report, "config": config},
                                "clash": _clash_status(api, clash_secret)})
            elif self.route == "/api/nodes":
                self.json(200, {"nodes": load_nodes(report, config)})
            elif self.route == "/api/subscription":
                if config is None:
                    self.json(404, {"error": "暂无订阅，请传入 --config"})
                    return
                try:
                    content = Path(config).read_bytes()
                except OSError:
                    self.json(404, {"error": "订阅文件读取失败"})
                    return
                self.reply(200, content, "application/yaml",
                           {"Content-Disposition": 'attachment; filename="subscription.yaml"'})
            elif self.route == "/api/egress":
                ip = None
                try:
                    result = _fetch_json(egress_url, 3)
                    if isinstance(result, dict) and isinstance(result.get("ip"), str):
                        ip = result["ip"]
                except _UpstreamError:
                    pass
                self.json(200, {"ip": ip})
            elif self.route == "/api/clash/delay":
                name = self.query.get("name", [""])[0]
                if not name:
                    self.json(400, {"error": "缺少 name"})
                    return
                try:
                    timeout = int(self.query.get("timeout", ["5000"])[0])
                    if not 1 <= timeout <= 60000:
                        raise ValueError
                except ValueError:
                    self.json(400, {"error": "timeout 必须为 1..60000 的整数（毫秒）"})
                    return
                if not self.require_clash():
                    return
                query = urlencode({"timeout": timeout, "url": "http://www.gstatic.com/generate_204"})
                try:
                    result = _fetch_json(api + "/proxies/" + quote(name, safe="") + "/delay?" + query,
                                         timeout / 1000 + 2, clash_secret)
                    self.json(200, result)
                except _UpstreamError as exc:
                    self.upstream_error(exc)
            else:
                self.json(404, {"error": "路径不存在"})

        def do_POST(self):
            if not self.authorized():
                return
            if self.route != "/api/clash/switch":
                self.json(404, {"error": "路径不存在"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 65536:
                    raise ValueError
                value = json.loads(self.rfile.read(length))
                if not isinstance(value, dict) or not all(
                        isinstance(value.get(key), str) and value[key] for key in ("group", "name")):
                    raise ValueError
            except (ValueError, UnicodeError):
                self.json(400, {"error": "需要 JSON 字符串参数 group 和 name"})
                return
            if not self.require_clash():
                return
            try:
                _fetch_json(api + "/proxies/" + quote(value["group"], safe=""),
                            2, clash_secret, "PUT", {"name": value["name"]}, decode=False)
                self.json(200, {"ok": True})
            except _UpstreamError as exc:
                self.upstream_error(exc)

        def unsupported(self):
            if self.authorized():
                self.json(405, {"error": "不支持的请求方法"})

        do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = unsupported

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET

    return Server((host, port), Handler), token


def main():
    args = parse_args()
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = args.host.lower() == "localhost"
    if not loopback:
        print("!!! 警告：控制台绑定非回环地址 %s；网络中的其他设备可能访问，请保护访问 token！ !!!" % args.host,
              file=sys.stderr, flush=True)
    server, token = make_server(args.host, args.port, args.report, args.config,
                               args.clash_api, args.clash_secret, args.egress_url)
    display_host = "[%s]" % args.host if ":" in args.host else args.host
    print("http://%s:%s/?%s" % (display_host, server.server_port, urlencode({"token": token})), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
