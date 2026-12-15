#!/usr/bin/env python3
"""deploy_worker.py — 形态四（Worker 前置）的部署脚本。

把 templates/worker-front.js 推到使用者自己的 Cloudflare 免费账号，
可选绑一个自有域名，最后打印客户端要用的 FRONT 节点配置片段。

用法：
  CF_API_TOKEN=<令牌> CF_ACCOUNT_ID=<账号ID> \
  python3 scripts/deploy_worker.py [--domain front.example.com] [--name vpngate-front] [--uuid <UUID>]

令牌在 Cloudflare 控制台 My Profile → API Tokens 用「Edit Cloudflare Workers」
模板创建；若还要用 --domain 绑域名，令牌需另带 Zone → Zone → Read
（模板默认不含，建令牌时在 Zone 权限里手动加一行，或事后编辑令牌补上）。
账号 ID 在控制台的域名概览页或 Workers 概览页右侧。
令牌只从环境变量读，不落盘、不打印；部署完成后可在控制台删除或轮换它。
只依赖 python3 标准库。
"""
import argparse
import json
import os
import re
import sys
import urllib.request
import uuid as uuidlib

API = "https://api.cloudflare.com/client/v4"
PLACEHOLDER = "REPLACE-WITH-YOUR-OWN-UUID"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止跟随重定向：urllib 默认会把 Authorization 头转发到重定向目标。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def call(token, method, path, body=None, ctype="application/json"):
    data = None
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers["Content-Type"] = ctype
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(req, timeout=60) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return json.loads(raw)
        except Exception:
            return {"success": False,
                    "errors": [{"message": f"HTTP {e.code}: {raw[:200]}"}]}
    except Exception as e:
        return {"success": False, "errors": [{"message": str(e)}]}


def upload_script(token, account, name, code_text):
    boundary = "----vpngate" + uuidlib.uuid4().hex[:16]
    meta = json.dumps({"main_module": "worker.js", "compatibility_date": "2025-01-01"})
    parts = []
    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
                 f"Content-Type: application/json\r\n\r\n{meta}\r\n")
    parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; "
                 f"filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n")
    body = "".join(parts).encode() + code_text.encode() + f"\r\n--{boundary}--\r\n".encode()
    return call(token, "PUT", f"/accounts/{account}/workers/scripts/{name}",
                body=body, ctype=f"multipart/form-data; boundary={boundary}")


def find_zone_id(token, domain):
    """在账号的 zone 列表里找 domain 的最长后缀匹配（兼容二级公共后缀的免费域名）。"""
    page = 1
    best = None
    while True:
        response = call(token, "GET", f"/zones?per_page=100&page={page}")
        if not response.get("success"):
            return None, "查 zone 列表失败：" + str(response.get("errors"))
        for zone in response.get("result") or []:
            zone_name = zone.get("name", "").lower()
            if domain == zone_name or domain.endswith("." + zone_name):
                if best is None or len(zone_name) > len(best["name"]):
                    best = zone
        if page >= (response.get("result_info") or {}).get("total_pages", 1):
            break
        page += 1
    if best is None:
        return None, f"账号下没有 {domain} 所属的 zone（域名要先托管在本账号下）"
    return best["id"], ""


def bind_domain(token, account, name, domain):
    zone_id, err = find_zone_id(token, domain)
    if zone_id is None:
        return err
    lst = call(token, "GET", f"/accounts/{account}/workers/domains")
    if not lst.get("success"):
        return "查询域名绑定失败：" + str(lst.get("errors"))
    payload = {"hostname": domain, "service": name,
               "environment": "production", "zone_id": zone_id}
    for d in (lst.get("result") or []):
        if d.get("hostname") == domain:
            r = call(token, "PUT",
                     f"/accounts/{account}/workers/domains/{d['id']}", payload)
            return "" if r.get("success") else "改绑失败：" + str(r.get("errors"))
    # 新绑：Custom Domains 端点用 PUT 做幂等 upsert（没有 POST 创建）
    r = call(token, "PUT", f"/accounts/{account}/workers/domains", payload)
    return "" if r.get("success") else "绑定失败：" + str(r.get("errors"))


def valid_worker_name(name):
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name or ""))


def valid_domain(domain):
    if not domain or len(domain) > 253:
        return False
    return all(label and len(label) <= 63 and re.fullmatch(
        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in domain.split("."))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="vpngate-front")
    ap.add_argument("--domain", default="", help="自有域名，如 front.example.com（强烈建议绑，见 SKILL.md 形态四）")
    ap.add_argument("--uuid", default="", help="不给则自动生成一个新的")
    ap.add_argument("--code", default="", help="worker 代码路径，默认 templates/worker-front.js")
    args = ap.parse_args()
    args.domain = args.domain.rstrip(".").lower()
    if not valid_worker_name(args.name):
        print("--name 只能包含 ASCII 字母、数字、下划线和连字符（1-64）",
              file=sys.stderr)
        return 1
    if args.domain and not valid_domain(args.domain):
        print("--domain 不是合法的 DNS 主机名", file=sys.stderr)
        return 1

    token = os.environ.get("CF_API_TOKEN", "")
    account = os.environ.get("CF_ACCOUNT_ID", "")
    if not token or not account:
        print("缺 CF_API_TOKEN 或 CF_ACCOUNT_ID 环境变量", file=sys.stderr)
        return 1

    code_path = args.code or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "templates", "worker-front.js")
    code = open(code_path, encoding="utf-8").read()

    if args.uuid:
        try:
            my_uuid = str(uuidlib.UUID(args.uuid))  # 顺带校验格式并统一成小写
        except Exception:
            print("--uuid 不是合法 UUID，拒绝部署（避免把坏值写进 Worker 代码）",
                  file=sys.stderr)
            return 1
    else:
        my_uuid = str(uuidlib.uuid4())

    if PLACEHOLDER in code:
        code = code.replace(PLACEHOLDER, my_uuid)
    elif my_uuid not in code:
        print("代码里没有 UUID 占位符，且 --uuid 给的值也不在代码里。\n"
              "说明这份代码已经写死了一个 UUID：要么用 --uuid 传入代码里的那个值，"
              "要么换回带占位符的模板。拒绝部署，避免客户端与 Worker 的 UUID 不一致。",
              file=sys.stderr)
        return 1

    r = upload_script(token, account, args.name, code)
    if not r.get("success"):
        print("部署失败：", r.get("errors"), file=sys.stderr)
        return 1
    print(f"Worker {args.name} 部署成功")

    host = args.domain
    if args.domain:
        err = bind_domain(token, account, args.name, args.domain)
        if err:
            print(err, file=sys.stderr)
            print("Worker 已部署，但域名没绑上；修好上面的问题后重跑本脚本即可",
                  file=sys.stderr)
            return 1
        print(f"域名 {args.domain} 绑定成功")
    else:
        sub = call(token, "GET", f"/accounts/{account}/workers/subdomain")
        acct_sub = (sub.get("result") or {}).get("subdomain")
        if not sub.get("success") or not acct_sub:
            print("Worker 已部署，但无法取得 workers.dev 子域名", file=sys.stderr)
            return 1
        en = call(token, "POST",
                  f"/accounts/{account}/workers/scripts/{args.name}/subdomain",
                  {"enabled": True})
        if not en.get("success"):
            print("Worker 已部署，但 workers.dev 子域名启用失败：",
                  en.get("errors"), file=sys.stderr)
            print("多半是 token 缺 Workers Scripts 编辑权限；"
                  "补好权限或改绑自有域名后重跑本脚本即可", file=sys.stderr)
            return 1
        host = f"{args.name}.{acct_sub}.workers.dev"
        print("警告：未绑自有域名，暂用 workers.dev 地址。"
              "workers.dev 在中国大陆被 DNS 污染、基本连不上，正式用务必绑域名后重跑本脚本")

    print("\n把下面这个节点加进你的 Mihomo 配置，并给每个家宽节点加 dialer-proxy: \"FRONT\"：\n")
    print(f"""- name: "FRONT"
  type: vless
  server: {host}
  port: 443
  uuid: {my_uuid}
  tls: true
  servername: {host}
  network: ws
  udp: false
  ws-opts:
    path: "/"
    headers:
      Host: {host}""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
