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


def node_purity(node):
    check = node.get("ip_check")
    if not isinstance(check, dict):
        return "未知"
    hosting, proxy = check.get("hosting"), check.get("proxy")
    if not isinstance(hosting, bool) or not isinstance(proxy, bool):
        return "未知"
    if hosting:
        return "机房"
    return "proxy标记" if proxy else "干净"


def node_summary(nodes):
    distribution = {key: 0 for key in ("干净", "proxy标记", "机房", "未知")}
    for node in nodes:
        node["purity"] = node_purity(node)
        distribution[node["purity"]] += 1
    def average(field):
        values = [node.get(field) for node in nodes if isinstance(node.get(field), (int, float)) and not isinstance(node.get(field), bool)]
        return round(sum(values) / len(values), 2) if values else None
    main = sum(node.get("tier") == "main" for node in nodes)
    clean = distribution["干净"]
    if not nodes:
        health = "无节点：先跑一轮收割或生成订阅"
    elif main == 0:
        health = "池子告急：没有主池节点，只剩备胎"
    elif main < 3:
        health = "池子偏薄：主池 %d 个，建议开镜像或加国家" % main
    elif clean == 0:
        health = "可用但无干净节点：出口纯净度一般"
    else:
        health = "健康：主池 %d 个，干净 %d 个" % (main, clean)
    return {"total": len(nodes), "main": main,
            "spare": sum(node.get("tier") == "spare" for node in nodes), "purity": distribution,
            "average_score": average("score"), "average_speed_mbps": average("speed_mbps"),
            "health": health}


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
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VPN Gate 本地工作台</title><style>
:root{color-scheme:light dark;font-family:system-ui,sans-serif;--line:color-mix(in srgb,CanvasText 22%,transparent)}*{box-sizing:border-box}body{max-width:1600px;margin:1.5rem auto;padding:0 1rem}section,.card{border:1px solid var(--line);border-radius:10px;padding:.8rem;margin:.8rem 0;background:Canvas}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:.6rem}.metric{font-size:1.25rem;font-weight:bold}.toolbar{display:flex;flex-wrap:wrap;align-items:end;gap:.55rem}.field{display:flex;flex-direction:column;gap:.2rem}button,input,select{font:inherit;padding:.48rem;border:1px solid var(--line);border-radius:6px}button{cursor:pointer}button:disabled{opacity:.5;cursor:default}.scroll{overflow:auto;max-height:68vh}table{border-collapse:collapse;width:100%;min-width:1200px}th,td{text-align:left;padding:.5rem;border-bottom:1px solid var(--line);overflow-wrap:anywhere}thead{position:sticky;top:0;background:Canvas;z-index:1}tbody tr:nth-child(even){background:color-mix(in srgb,CanvasText 5%,Canvas)}tbody tr.current{outline:2px solid #4b9b65;background:color-mix(in srgb,#4b9b65 14%,Canvas)}.badge{border-radius:99px;padding:.18rem .45rem;font-weight:bold}.clean{background:#c8f1d3;color:#155b2b}.flag{background:#ffe3a3;color:#684600}.hosting{background:#ffc9c9;color:#7c1717}.unknown{background:#ddd;color:#444}.actions{min-width:240px}#notice{min-height:1.5em}[hidden]{display:none!important}@media(max-width:600px){body{padding:0 .5rem}.field{flex:1 1 145px}button{min-height:42px}}
</style></head><body><h1>VPN Gate 本地工作台</h1>
<section><h2>状态面板</h2><div class="cards"><div class="card"><small>节点总数</small><div class="metric" id="total">—</div><small id="tiers">main — · spare —</small></div><div class="card"><small>纯净度分布</small><div id="puritySummary">—</div></div><div class="card"><small>平均评分 / 速度</small><div id="averages">—</div></div><div class="card"><small>Clash 状态 / 版本</small><div id="clashState">—</div></div><div class="card"><small>代理组 / 当前节点</small><div id="groupSummary">—</div><small id="currentNode"></small></div><div class="card"><small>报告 / 订阅来源</small><div id="sources">—</div></div><div class="card"><small>最近刷新</small><div id="lastRefresh">—</div><small>出口 IP：<span id="egress">未探测</span></small><button id="detect">按需探测</button></div></div><p id="banner" role="status"></p><label id="groupControl" hidden>代理组 <select id="groups"></select></label><button id="refresh">刷新状态</button></section>
<section><h2>筛选与排序</h2><div class="toolbar"><label class="field">关键词<input id="search" type="search" placeholder="名称 / 服务器 / IP"></label><label class="field">tier<select id="tier"><option value="">全部</option><option>main</option><option>spare</option></select></label><label class="field">纯净度<select id="purity"><option value="">全部</option><option>干净</option><option>proxy标记</option><option>机房</option><option>未知</option></select></label><label class="field">协议<select id="proto"><option value="">全部协议</option></select></label><label class="field">最低评分<input id="minScore" type="number" step="any"></label><label class="field">最低速度 Mbps<input id="minSpeed" type="number" step="any"></label><label><input id="groupOnly" type="checkbox"> 仅当前组内</label><label class="field">排序字段<select id="sort"><option value="score">评分</option><option value="speed_mbps">速度</option><option value="sessions">会话</option><option value="delay">延迟</option><option value="name">名称</option></select></label><label class="field">顺序<select id="direction"><option value="desc">降序</option><option value="asc">升序</option></select></label><button id="reset">重置</button></div><p><strong id="count">显示 0 / 共 0</strong> · <button id="batch" disabled>测速可见节点</button> <span id="progress" role="status"></span></p></section>
<section><h2>订阅与复制</h2><button id="download">下载 YAML</button><button id="copyYaml">复制 YAML</button><button id="copyLink">复制订阅链接</button><button id="copyVisible">复制筛选后节点配置片段</button><small>剪贴板不可用时会提示手动复制。</small></section><p id="notice" role="status" aria-live="polite"></p><div id="empty" hidden>暂无节点。先跑 harvest.py 收割或 build_clash.py 生成订阅，再用 --report/--config 指定文件重启面板。</div>
<div class="scroll"><table><thead><tr><th>名称</th><th>服务器</th><th>端口</th><th>协议</th><th>评分</th><th>速度</th><th>会话</th><th>tier</th><th>纯净度</th><th>IP 一致性</th><th>延迟</th><th>操作</th></tr></thead><tbody id="nodes"></tbody></table></div>
<script>'use strict';
const token=new URLSearchParams(location.search).get('token')||'',$=id=>document.getElementById(id);let state={nodes:[],source:{},summary:{},clash:{alive:false,groups:[]}},delays=new Map(),busy=false;const val=x=>x==null?'未知':String(x),el=(tag,x)=>{let e=document.createElement(tag);e.textContent=val(x);return e},note=x=>$('notice').textContent=x,endpoint=p=>{let u=new URL(p,location.href);u.searchParams.set('token',token);return u.href};
async function api(p,o={}){let r=await fetch(endpoint(p),{...o,headers:{'X-Console-Token':token,...o.headers}});if(!r.ok){let m='请求失败（'+r.status+'）';try{m=(await r.json()).error||m}catch(_){}throw Error(m)}return r}async function copy(s){try{if(!navigator.clipboard?.writeText)throw Error();await navigator.clipboard.writeText(s);note('已复制')}catch(_){window.prompt('剪贴板不可用，请手动复制：',s);note('剪贴板不可用，已提示手动复制')}}function button(label,fn){let b=el('button',label);b.onclick=()=>Promise.resolve().then(fn).catch(e=>note(e.message));return b}
function grp(){return state.clash.groups.find(g=>g.name===$('groups').value)}function visible(){let g=grp(),q=$('search').value.trim().toLowerCase(),a=state.nodes.filter(n=>{let host=n.server??n.host??n.ip;return(!q||[n.name,host,n.ip].some(v=>String(v??'').toLowerCase().includes(q)))&&(!$('tier').value||n.tier===$('tier').value)&&(!$('purity').value||n.purity===$('purity').value)&&(!$('proto').value||String(n.proto??n.type??'未知')===$('proto').value)&&(!Number.isFinite(+$('minScore').value)||$('minScore').value===''||Number(n.score)>=+$('minScore').value)&&(!Number.isFinite(+$('minSpeed').value)||$('minSpeed').value===''||Number(n.speed_mbps)>=+$('minSpeed').value)&&(!$('groupOnly').checked||!!g&&g.all.includes(n.name))});let f=$('sort').value,d=$('direction').value==='asc'?1:-1;a.sort((x,y)=>{let A=f==='delay'?delays.get(x.name)?.value:f==='name'?x.name:x[f],B=f==='delay'?delays.get(y.name)?.value:f==='name'?y.name:y[f];if(A==null)return B==null?0:1;if(B==null)return-1;return(typeof A==='string'?A.localeCompare(B):A-B)*d});return a}
function draw(){let rows=visible(),g=grp(),body=$('nodes');body.replaceChildren();$('count').textContent='显示 '+rows.length+' / 共 '+state.nodes.length;$('empty').hidden=!!state.nodes.length;$('batch').disabled=!state.clash.alive||busy;for(let n of rows){let r=document.createElement('tr');if(g&&g.now===n.name)r.className='current';for(let x of [n.name,n.server??n.host??n.ip,n.port,n.proto??n.type,n.score,n.speed_mbps,n.sessions,n.tier])r.append(el('td',x));let c=document.createElement('td'),badge=el('span',n.purity);badge.className='badge '+({'干净':'clean','proxy标记':'flag','机房':'hosting','未知':'unknown'}[n.purity]||'unknown');c.append(badge);if(g&&g.now===n.name)c.append(el('strong',' 当前'));r.append(c,el('td',n.remote_ip_match===true?'一致':n.remote_ip_match===false?'不一致':'未知'));let delay=delays.get(n.name);r.append(el('td',delay?(delay.ok?delay.value+' ms':'失败'):'未测'));let acts=document.createElement('td');acts.className='actions';acts.append(button('复制片段',()=>copy(n.snippet)));let sw=button('切到此节点',async()=>{await api('/api/clash/switch',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({group:$('groups').value,name:n.name})});await refresh();note('已切换节点')});sw.disabled=!state.clash.alive||!g||!g.all.includes(n.name);acts.append(sw);let test=button('测速',()=>probe(n));test.disabled=!state.clash.alive;acts.append(test);r.append(acts);body.append(r)}}
async function probe(n){try{let x=await(await api('/api/clash/delay?'+new URLSearchParams({name:n.name,timeout:'5000'}))).json();delays.set(n.name,{ok:true,value:x.delay})}catch(_){delays.set(n.name,{ok:false})}draw()}
async function batch(){if(busy)return;let a=visible(),g=grp(),inGroup=a.filter(n=>g&&g.all.includes(n.name)),skip=a.length-inGroup.length;if(!state.clash.alive){note('Clash 不可用，无法测速');return}if(!inGroup.length){note('没有组内节点可测速；组外跳过 '+skip+' 个');return}busy=true;$('batch').disabled=true;let done=0,cursor=0;$('progress').textContent='已完成 0 / '+inGroup.length+'；组外跳过 '+skip+' 个';async function worker(){while(cursor<inGroup.length){let n=inGroup[cursor++];await probe(n);done++;$('progress').textContent='已完成 '+done+' / '+inGroup.length+'；组外跳过 '+skip+' 个'}}await Promise.all(Array.from({length:Math.min(4,inGroup.length)},worker));busy=false;draw();note('批量测速完成；组外跳过 '+skip+' 个')}
function render(){let c=state.clash,s=state.summary||{},sel=$('groups'),old=sel.value;sel.replaceChildren();for(let g of c.groups){let o=el('option',g.name);o.value=g.name;sel.append(o)}if(c.groups.some(g=>g.name===old))sel.value=old;$('groupControl').hidden=!c.alive;$('clashState').textContent=c.alive?'已连接 · '+val(c.version):'只读降级 · '+(c.configured?val(c.error):'未配置');$('banner').textContent=(s.health||'')+(c.alive?'':' · Clash 未连接，只读查看');let g=grp();$('groupSummary').textContent=g?g.name:'未连接';$('currentNode').textContent='当前节点：'+val(g&&g.now);$('total').textContent=val(s.total??state.nodes.length);$('tiers').textContent='main '+val(s.main)+' · spare '+val(s.spare);let d=s.purity||{};$('puritySummary').textContent=['干净','proxy标记','机房','未知'].map(k=>k+' '+val(d[k]??0)).join(' · ');$('averages').textContent='评分 '+val(s.average_score)+' · '+(s.average_speed_mbps==null?'速度未知':s.average_speed_mbps+' Mbps');let base=x=>x?String(x).split(/[\\/]/).pop():'未知';$('sources').textContent='报告：'+base(state.source.report)+' · 订阅：'+base(state.source.config);$('lastRefresh').textContent=new Date().toLocaleString();for(let id of ['download','copyYaml','copyLink','copyVisible'])$(id).disabled=!state.source.config;let p=$('proto'),oldProto=p.value,protocols=[...new Set(state.nodes.map(n=>String(n.proto??n.type??'未知')))].sort();p.replaceChildren(el('option','全部协议'));p.options[0].value='';for(let x of protocols){let o=el('option',x);o.value=x;p.append(o)}if(protocols.includes(oldProto))p.value=oldProto;draw()}
async function refresh(){try{state=await(await api('/api/status')).json();render()}catch(e){state.clash={configured:state.clash.configured,alive:false,groups:[],error:e.message};render();note(e.message)}}
for(let id of ['search','tier','purity','proto','minScore','minSpeed','groupOnly','sort','direction'])$(id).addEventListener('input',draw);$('reset').onclick=()=>{for(let id of ['search','tier','purity','proto','minScore','minSpeed'])$(id).value='';$('groupOnly').checked=false;$('sort').value='score';$('direction').value='desc';draw()};$('groups').onchange=()=>{let g=grp();$('groupSummary').textContent=g?g.name:'未连接';$('currentNode').textContent='当前节点：'+val(g&&g.now);draw()};$('refresh').onclick=refresh;$('batch').onclick=batch;
$('detect').onclick=async()=>{ $('egress').textContent='探测中…';try{$('egress').textContent=val((await(await api('/api/egress')).json()).ip)}catch(e){$('egress').textContent='未知';note(e.message)}};$('download').onclick=()=>{let a=document.createElement('a');a.href=endpoint('/api/subscription');a.download='subscription.yaml';a.click()};$('copyYaml').onclick=async()=>{try{await copy(await(await api('/api/subscription')).text())}catch(e){note(e.message)}};$('copyLink').onclick=()=>copy(endpoint('/api/subscription'));$('copyVisible').onclick=()=>copy(visible().map(n=>n.snippet).join('\n'));refresh();setInterval(refresh,15000);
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
                nodes = load_nodes(report, config)
                summary = node_summary(nodes)
                self.json(200, {"nodes": nodes, "summary": summary,
                                "source": {"report": report, "config": config},
                                "clash": _clash_status(api, clash_secret)})
            elif self.route == "/api/nodes":
                nodes = load_nodes(report, config)
                node_summary(nodes)
                self.json(200, {"nodes": nodes})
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
