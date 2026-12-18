#!/usr/bin/env python3
"""Local gateway health summary; does not expose secrets."""
import json, os, subprocess, urllib.request

def main():
    prefix = os.environ.get("VPNGATE_PREFIX", "/opt/vpngate-gateway")
    result = {"service": "unknown", "pool_depth": None, "egress": None,
              "pinned_state": "unknown", "last_rotation": None}
    try:
        result["service"] = subprocess.check_output(
            ["systemctl", "is-active", "vpngate-gateway"], text=True, timeout=5).strip()
    except Exception: pass
    config = os.path.join(prefix, "etc", "config.yaml")
    try:
        text = open(config, encoding="utf-8").read()
        result["pool_depth"] = sum(1 for line in text.splitlines() if "type: openvpn" in line)
        result["pinned_state"] = "configured" if 'name: "钉死"' in text else "absent"
    except OSError: pass
    try:
        with urllib.request.urlopen("https://ip-api.com/json?fields=query,country", timeout=8) as r:
            result["egress"] = json.load(r)
    except Exception as e: result["egress"] = {"error": str(e)}
    try: result["last_rotation"] = os.path.getmtime(os.path.join(prefix, "etc", "config.yaml"))
    except OSError: pass
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["service"] == "active" else 1
if __name__ == "__main__": raise SystemExit(main())
