#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fetch the two free-node upstreams, convert / dedupe / merge them into one
Clash / Mihomo config (sub.yaml + meta.json).

Upstreams:
  1. https://github.com/zhuhaiuk/free-nodes        (clash_config.yaml, Clash YAML)
  2. https://github.com/free-nodes/v2rayfree       (sub, base64 share links)
"""
import base64
import collections
import copy
import hashlib
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ZH_URL = "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml"
V2_URL = "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub"

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "template.yaml"
OUT_YAML = ROOT / "sub.yaml"
OUT_META = ROOT / "meta.json"

GROUP_SELECT = "🚀 节点选择"
GROUP_AUTO = "⚡ 自动选择"
GROUP_FINAL = "🐟 漏网之鱼"


# --------------------------------------------------------------------------
# fetch
# --------------------------------------------------------------------------
def fetch(url: str) -> bytes:
    last = None
    for i in range(3):
        try:
            sep = "&" if "?" in url else "?"
            req = urllib.request.Request(
                f"{url}{sep}ts={int(time.time())}",
                headers={
                    "User-Agent": "mihomo-sub-sync/1.0",
                    "Cache-Control": "no-cache",
                    "Accept": "*/*",
                },
            )
            with urllib.request.urlopen(req, timeout=40) as r:
                data = r.read()
            if not data:
                raise RuntimeError("empty response")
            return data
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"fetch failed: {url}: {last}")


# --------------------------------------------------------------------------
# v2rayfree share links -> mihomo proxy dicts
# --------------------------------------------------------------------------
def _q1(qs, key, default=None):
    v = qs.get(key)
    return v[0] if v else default


def _b64(s: str) -> bytes:
    s = s.strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


# Xray xhttp "extra" JSON -> Mihomo xhttp-opts keys
_EXTRA_STR_KEYS = {
    "xPaddingBytes": "x-padding-bytes",
    "xPaddingKey": "x-padding-key",
    "xPaddingHeader": "x-padding-header",
    "xPaddingPlacement": "x-padding-placement",
    "xPaddingMethod": "x-padding-method",
    "uplinkHTTPMethod": "uplink-http-method",
    "sessionPlacement": "session-placement",
    "sessionKey": "session-key",
    "sessionTable": "session-table",
    "sessionLength": "session-length",
    "seqPlacement": "seq-placement",
    "seqKey": "seq-key",
    "uplinkDataPlacement": "uplink-data-placement",
    "uplinkDataKey": "uplink-data-key",
    "uplinkChunkSize": "uplink-chunk-size",
    "scMaxEachPostBytes": "sc-max-each-post-bytes",
    "scMinPostsIntervalMs": "sc-min-posts-interval-ms",
}
_EXTRA_BOOL_KEYS = {"xPaddingObfsMode": "x-padding-obfs-mode"}
_EXTRA_INT_KEYS = {"maxReceiveBufferPerStream": "max-receive-buffer-per-stream"}
_REUSE_KEYS = {
    "maxConcurrency": "max-concurrency",
    "maxConnections": "max-connections",
    "cMaxReuseTimes": "c-max-reuse-times",
    "hMaxRequestTimes": "h-max-request-times",
    "hMaxReusableSecs": "h-max-reusable-secs",
    "hKeepAlivePeriod": "h-keep-alive-period",
}


def _apply_extra(xo: dict, extra_raw: str) -> None:
    try:
        extra = json.loads(extra_raw)
    except Exception:  # noqa: BLE001
        return
    if not isinstance(extra, dict):
        return
    for k, dst in _EXTRA_STR_KEYS.items():
        if k in extra and extra[k] is not None:
            xo[dst] = str(extra[k])
    for k, dst in _EXTRA_BOOL_KEYS.items():
        if k in extra:
            xo[dst] = bool(extra[k])
    for k, dst in _EXTRA_INT_KEYS.items():
        if k in extra and extra[k] is not None:
            try:
                xo[dst] = int(extra[k])
            except Exception:  # noqa: BLE001
                pass
    xmux = extra.get("xmux")
    if isinstance(xmux, dict):
        rs = {}
        for k, dst in _REUSE_KEYS.items():
            if k in xmux and xmux[k] is not None:
                rs[dst] = str(xmux[k])
        if rs:
            xo["reuse-settings"] = rs


def _parse_vless(link: str, name: str) -> dict:
    u = urllib.parse.urlsplit(link)
    qs = urllib.parse.parse_qs(u.query)
    p = {
        "name": name,
        "type": "vless",
        "server": u.hostname,
        "port": u.port or 443,
        "uuid": urllib.parse.unquote(u.username or ""),
        "udp": True,
    }
    net = _q1(qs, "type", "tcp")
    sec = _q1(qs, "security", "none")
    if sec in ("tls", "reality"):
        p["tls"] = True
    if sec == "reality":
        ro = {}
        if _q1(qs, "pbk"):
            ro["public-key"] = _q1(qs, "pbk")
        if _q1(qs, "sid"):
            ro["short-id"] = _q1(qs, "sid")
        if ro:
            p["reality-opts"] = ro
    sni = _q1(qs, "sni")
    if sni:
        p["servername"] = sni
    fp = _q1(qs, "fp")
    if fp:
        p["client-fingerprint"] = fp
    flow = _q1(qs, "flow")
    if flow:
        p["flow"] = flow
    pe = _q1(qs, "packetEncoding")
    if pe in ("xudp", "none", "packetaddr"):
        p["packet-encoding"] = pe
    alpn = _q1(qs, "alpn")
    if alpn:
        p["alpn"] = alpn.split(",")

    if net == "ws":
        p["network"] = "ws"
        wo = {"path": _q1(qs, "path", "/")}
        host = _q1(qs, "host") or sni
        if host:
            wo["headers"] = {"Host": host}
        p["ws-opts"] = wo
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": _q1(qs, "serviceName", "")}
    elif net == "xhttp":
        p["network"] = "xhttp"
        xo = {"path": _q1(qs, "path", "/")}
        if _q1(qs, "host"):
            xo["host"] = _q1(qs, "host")
        if _q1(qs, "mode"):
            xo["mode"] = _q1(qs, "mode")
        if _q1(qs, "extra"):
            _apply_extra(xo, _q1(qs, "extra"))
        p["xhttp-opts"] = xo
    # "tcp" / "raw" -> mihomo default (tcp)
    return p


def _parse_trojan(link: str, name: str) -> dict:
    u = urllib.parse.urlsplit(link)
    qs = urllib.parse.parse_qs(u.query)
    p = {
        "name": name,
        "type": "trojan",
        "server": u.hostname,
        "port": u.port or 443,
        "password": urllib.parse.unquote(u.username or ""),
        "udp": True,
    }
    sni = _q1(qs, "sni")
    if sni:
        p["sni"] = sni
    fp = _q1(qs, "fp")
    if fp:
        p["client-fingerprint"] = fp
    if _q1(qs, "type") == "ws":
        p["network"] = "ws"
        wo = {"path": _q1(qs, "path", "/")}
        host = _q1(qs, "host") or sni
        if host:
            wo["headers"] = {"Host": host}
        p["ws-opts"] = wo
    return p


def _parse_hysteria2(link: str, name: str) -> dict:
    u = urllib.parse.urlsplit(link)
    qs = urllib.parse.parse_qs(u.query)
    p = {
        "name": name,
        "type": "hysteria2",
        "server": u.hostname,
        "port": u.port or 443,
        "password": urllib.parse.unquote(u.username or ""),
        "udp": True,
    }
    sni = _q1(qs, "sni")
    if sni:
        p["sni"] = sni
    if _q1(qs, "insecure") == "1":
        p["skip-cert-verify"] = True
    return p


def _parse_ss(link: str, name: str) -> dict:
    body = link.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
    userinfo, hostport = body.rsplit("@", 1)
    if ":" in userinfo:
        method, pwd = urllib.parse.unquote(userinfo).split(":", 1)
    else:
        dec = _b64(userinfo).decode("utf-8", "replace")
        method, pwd = dec.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    host = host.strip("[]")
    return {
        "name": name,
        "type": "ss",
        "server": host,
        "port": int(port),
        "cipher": method,
        "password": pwd,
        "udp": True,
    }


def _parse_vmess(link: str, name: str) -> dict:
    raw = link.split("://", 1)[1]
    obj = json.loads(_b64(raw).decode("utf-8"))
    net = (obj.get("net") or "tcp").lower()
    p = {
        "name": obj.get("ps") or name,
        "type": "vmess",
        "server": obj.get("add"),
        "port": int(obj.get("port") or 443),
        "uuid": obj.get("id"),
        "alterId": int(obj.get("aid") or 0),
        "cipher": obj.get("scy") or "auto",
        "udp": True,
    }
    if str(obj.get("tls", "")).lower() == "tls":
        p["tls"] = True
        if obj.get("sni"):
            p["servername"] = obj["sni"]
        if obj.get("alpn"):
            p["alpn"] = str(obj["alpn"]).split(",")
        if obj.get("fp"):
            p["client-fingerprint"] = obj["fp"]
    if net == "ws":
        p["network"] = "ws"
        wo = {"path": obj.get("path") or "/"}
        if obj.get("host"):
            wo["headers"] = {"Host": obj["host"]}
        p["ws-opts"] = wo
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": obj.get("path") or ""}
    elif net in ("h2", "http"):
        p["network"] = "h2"
        p["h2-opts"] = {
            "host": [obj["host"]] if obj.get("host") else [],
            "path": obj.get("path") or "/",
        }
    return p


def parse_link(link: str) -> dict:
    name = urllib.parse.unquote(link.split("#", 1)[1]) if "#" in link else ""
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vless":
        return _parse_vless(link, name)
    if scheme == "trojan":
        return _parse_trojan(link, name)
    if scheme in ("hysteria2", "hy2"):
        return _parse_hysteria2(link, name)
    if scheme == "ss":
        return _parse_ss(link, name)
    if scheme == "vmess":
        return _parse_vmess(link, name)
    raise ValueError(f"unsupported scheme: {scheme}")


def parse_v2_sub(raw: bytes):
    txt = raw.decode("utf-8", "ignore").strip()
    if "://" not in txt:  # base64 body
        txt = base64.b64decode(txt + "=" * (-len(txt) % 4)).decode("utf-8", "ignore")
    proxies, skipped = [], []
    for line in txt.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            proxies.append(parse_link(line))
        except Exception as e:  # noqa: BLE001
            skipped.append((line[:60], str(e)))
    return proxies, skipped


# --------------------------------------------------------------------------
# merge / dedupe
# --------------------------------------------------------------------------
def normalize(p: dict) -> dict:
    q = dict(p)
    # zhuhai.uk sometimes writes placeholder credentials: "null" / "None"
    if q.get("username") in ("null", None) and q.get("password") in ("null", "None", None):
        q.pop("username", None)
        q.pop("password", None)
    return q


def cred_key(p: dict) -> str:
    t = p["type"]
    if t in ("vless", "vmess"):
        return str(p.get("uuid"))
    if t in ("trojan", "hysteria2", "anytls"):
        return str(p.get("password"))
    if t == "ss":
        return f"{p.get('cipher')}:{p.get('password')}"
    return f"{p.get('username')}:{p.get('password')}"


def merge(v2_proxies, zh_proxies):
    seen = {}
    out = []
    dups = []
    for src, arr in (("free-nodes", v2_proxies), ("zhuhai.uk", zh_proxies)):
        for p in arr:
            n = normalize(p)
            if not n.get("server") or not n.get("port"):
                continue
            k = (n["type"], n["server"], str(n["port"]), cred_key(n))
            if k in seen:
                dups.append((src, p.get("name"), seen[k]))
                continue
            seen[k] = f"{src}:{p.get('name')}"
            out.append((src, n))
    # make names unique
    used = set()
    for src, p in out:
        base = p.get("name") or f"{p['type']}-{p['server']}"
        name = base
        i = 2
        while name in used:
            name = f"{base} ({i})"
            i += 1
        used.add(name)
        p["name"] = name
    return out, dups


def build(v2_proxies, zh_proxies):
    tpl = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    merged, dups = merge(v2_proxies, zh_proxies)
    proxies = [p for _, p in merged]
    names = [p["name"] for p in proxies]

    cfg = dict(tpl)
    cfg["proxies"] = proxies
    cfg["proxy-groups"] = [
        {"name": GROUP_SELECT, "type": "select", "proxies": [GROUP_AUTO, "DIRECT"] + names},
        {
            "name": GROUP_AUTO,
            "type": "url-test",
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "lazy": False,
            "proxies": names,
        },
        {"name": GROUP_FINAL, "type": "select", "proxies": [GROUP_SELECT, GROUP_AUTO, "DIRECT"]},
    ]
    cfg["rules"] = ["GEOSITE,CN,DIRECT", "GEOIP,CN,DIRECT", f"MATCH,{GROUP_FINAL}"]

    meta = {
        "total": len(proxies),
        "by_source": dict(collections.Counter(s for s, _ in merged)),
        "by_type": dict(collections.Counter(p["type"] for p in proxies)),
        "duplicates_removed": len(dups),
        "upstream": {"v2rayfree_raw": len(v2_proxies), "zhuhaiuk_raw": len(zh_proxies)},
    }
    return cfg, meta, dups


def main() -> int:
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}] fetching upstreams ...")
    zh_raw = fetch(ZH_URL)
    v2_raw = fetch(V2_URL)

    zh_doc = yaml.safe_load(zh_raw.decode("utf-8", "ignore")) or {}
    zh_proxies = zh_doc.get("proxies") or []
    if not isinstance(zh_proxies, list) or len(zh_proxies) < 5:
        raise SystemExit(f"zhuhai.uk parsed too few proxies: {len(zh_proxies) if isinstance(zh_proxies, list) else type(zh_proxies)}")

    v2_proxies, skipped = parse_v2_sub(v2_raw)
    if len(v2_proxies) < 5:
        raise SystemExit(f"v2rayfree parsed too few proxies: {len(v2_proxies)}")

    cfg, meta, dups = build(v2_proxies, zh_proxies)

    text = yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False, default_flow_style=False, width=100000)
    old = OUT_YAML.read_text(encoding="utf-8") if OUT_YAML.exists() else ""
    changed = old != text
    if changed:
        OUT_YAML.write_text(text, encoding="utf-8", newline="\n")
    prev = {}
    if OUT_META.exists():
        try:
            prev = json.loads(OUT_META.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001
            prev = {}
    if changed or not prev.get("updated_utc"):
        meta["updated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    else:
        meta["updated_utc"] = prev["updated_utc"]
    # keep a stable key order: updated_utc first
    meta = {"updated_utc": meta.pop("updated_utc"), **meta}
    meta["sha256"] = hashlib.sha256(text.encode()).hexdigest()
    OUT_META.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    print("changed:", changed)
    print("v2rayfree:", len(v2_proxies), "zhuhai.uk:", len(zh_proxies), "dups removed:", len(dups))
    print("total:", meta["total"], meta["by_type"], meta["by_source"])
    if skipped:
        print("skipped lines:", skipped[:10])
    return 0


if __name__ == "__main__":
    sys.exit(main())