#!/usr/bin/env python3
"""
VPN Subscription Parser

Behavior by format:
  - Clash/Mihomo YAML  → pass through intact, only deduplicate proxy names
  - Base64-wrapped YAML → decode, then same as above
  - Base64 URI list     → parse each URI into proxies (no full config available)
  - sing-box JSON       → convert outbounds to Mihomo proxy dicts
"""

import base64
import json
import re
import sys
import urllib.parse
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import requests
import yaml


class SubscriptionParser:

    HEADERS = {
        "User-Agent": "mihomo",
        "Accept": "application/json,application/x-yaml,text/yaml,text/plain",
    }

    def __init__(self, user_agent: Optional[str] = None, headers: Optional[Dict] = None):
        self.headers = requests.structures.CaseInsensitiveDict(self.HEADERS)
        self.headers.update(headers or {})
        if user_agent:
            self.headers["User-Agent"] = user_agent

    # ── Fetch ────────────────────────────────────────────────────────────────

    def fetch(self, url: str) -> Tuple[str, Dict]:
        resp = requests.get(url, headers=self.headers, timeout=20)
        resp.raise_for_status()
        return resp.text, dict(resp.headers)

    # ── Entry point ──────────────────────────────────────────────────────────

    def parse(self, url: str) -> Dict:
        """
        Returns:
          {
            "clash_config": dict | None,   # full config if provider sent YAML — use this directly
            "proxies":      list | None,   # proxy list only, for URI-list / sing-box sources
            "userinfo":     dict | None,   # traffic info from Subscription-Userinfo header
          }

        Callers should prefer clash_config when present, and fall back to proxies otherwise.
        """
        raw, headers = self.fetch(url)
        clash_config, proxies = self._parse_content(raw)
        return {
            "clash_config": clash_config,
            "proxies":      proxies,
            "userinfo":     self._parse_userinfo(headers),
        }

    # ── Format detection ─────────────────────────────────────────────────────

    @staticmethod
    def _detect_format(content: str) -> str:
        """Return 'yaml', 'singbox', 'uri_list', or 'base64'."""
        if re.search(r"^proxies\s*:", content, re.MULTILINE):
            return "yaml"
        # Also catch full Clash configs that have no proxies key but have other Clash keys
        if re.search(r"^(port|mixed-port|proxy-groups|rules|dns)\s*:", content, re.MULTILINE):
            return "yaml"
        if content.strip().startswith("{"):
            return "singbox"
        first = next((l.strip() for l in content.splitlines() if l.strip() and not l.lstrip().startswith("#")), "")
        if re.match(r"[a-z][a-z0-9+.-]*://", first, re.IGNORECASE):
            return "uri_list"
        return "base64"

    # ── Core dispatcher ──────────────────────────────────────────────────────

    def _parse_content(self, content: str) -> Tuple[Optional[Dict], Optional[List[Dict]]]:
        """
        Returns (clash_config, proxies).
        Exactly one of the two will be non-None.
        """
        fmt = self._detect_format(content)

        if fmt == "yaml":
            # ----------------------------------------------------------------
            # Provider sent a full Clash config.
            # Preserve it entirely — only fix duplicate proxy names.
            # ----------------------------------------------------------------
            cfg = yaml.safe_load(content)
            if isinstance(cfg.get("proxies"), list):
                cfg["proxies"] = self._deduplicate(cfg["proxies"])
            return cfg, None

        if fmt == "singbox":
            cfg = json.loads(content)
            proxies = [p for ob in cfg.get("outbounds", [])
                       if (p := self._singbox_to_mihomo(ob))]
            return None, self._deduplicate(proxies)

        if fmt == "uri_list":
            proxies = [p for line in content.splitlines()
                       if (p := self._parse_uri(line.strip()))]
            return None, self._deduplicate(proxies)

        # base64 — decode and recurse once
        decoded = self._b64decode(content)
        if not decoded.strip() or self._detect_format(decoded) == "base64":
            raise ValueError("Empty or unsupported subscription format")
        return self._parse_content(decoded)

    # ── Base64 ───────────────────────────────────────────────────────────────

    @staticmethod
    def _b64decode(s: str) -> str:
        s = s.strip().replace("-", "+").replace("_", "/")
        s += "=" * ((4 - len(s) % 4) % 4)
        return base64.b64decode(s).decode("utf-8", errors="replace")

    # ── URI dispatch ─────────────────────────────────────────────────────────

    def _parse_uri(self, line: str) -> Optional[Dict]:
        if not line or line.startswith("#"):
            return None
        scheme = line.split("://")[0].lower() if "://" in line else ""
        try:
            if scheme == "ss":                      return self._parse_ss(line)
            if scheme == "ssr":                     return self._parse_ssr(line)
            if scheme == "vmess":                   return self._parse_vmess(line)
            if scheme == "vless":                   return self._parse_vless(line)
            if scheme == "trojan":                  return self._parse_trojan(line)
            if scheme == "anytls":                  return self._parse_anytls(line)
            if scheme in ("hysteria2", "hy2"):      return self._parse_hysteria2(line)
            if scheme == "tuic":                    return self._parse_tuic(line)
        except (ValueError, KeyError, TypeError, IndexError):
            raise ValueError("Invalid subscription node") from None
        raise ValueError("Unsupported subscription node protocol")

    # ── Shared parser utilities ───────────────────────────────────────────────

    @staticmethod
    def _split_name(body: str) -> Tuple[str, str]:
        if "#" in body:
            body, name = body.rsplit("#", 1)
            return body, urllib.parse.unquote(name).strip()
        return body, ""

    @staticmethod
    def _qsl(s: str) -> Dict:
        return dict(urllib.parse.parse_qsl(s, keep_blank_values=True))

    def _b64field(self, s: str) -> str:
        """Decode a single Base64 field, return empty string on failure."""
        try:
            return self._b64decode(s)
        except Exception:
            return ""

    # ── Protocol parsers ─────────────────────────────────────────────────────

    def _parse_ss(self, line: str) -> Dict:
        body, name = self._split_name(line[5:])
        plugin_str = ""
        if "?" in body:
            body, plugin_str = body.split("?", 1)
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            try:
                userinfo = self._b64decode(userinfo)
            except Exception:
                userinfo = urllib.parse.unquote(userinfo)
            method, password = userinfo.split(":", 1)
        else:
            decoded = self._b64decode(body)
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        p = {"name": name or f"ss-{host}:{port}", "type": "ss",
             "server": host, "port": int(port), "cipher": method, "password": password}
        if plugin_str:
            params = self._qsl(plugin_str)
            plugin = params.get("plugin", "")
            opts = dict(kv.split("=", 1) for kv in params.get("plugin-opts", "").split(";") if "=" in kv)
            if "obfs" in plugin:
                p["plugin"] = "obfs"
                p["plugin-opts"] = {"mode": opts.get("obfs", "http"), "host": opts.get("obfs-host", "")}
            elif "v2ray-plugin" in plugin:
                p["plugin"] = "v2ray-plugin"
                p["plugin-opts"] = {"mode": opts.get("mode", "websocket"),
                                    "tls": "tls" in opts,
                                    "host": opts.get("host", ""),
                                    "path": opts.get("path", "/")}
        return p

    def _parse_ssr(self, line: str) -> Dict:
        decoded = self._b64decode(line[6:])
        main, _, qs = decoded.partition("/?")
        params = self._qsl(qs)
        host, port, protocol, method, obfs, pass_b64 = main.split(":")[:6]
        name = urllib.parse.unquote(self._b64decode(params["remarks"])) if "remarks" in params else f"ssr-{host}"
        return {"name": name, "type": "ssr", "server": host, "port": int(port),
                "cipher": method, "password": self._b64decode(pass_b64), "obfs": obfs,
                "obfs-param": self._b64field(params.get("obfsparam", "")),
                "protocol": protocol,
                "protocol-param": self._b64field(params.get("protoparam", ""))}

    def _parse_vmess(self, line: str) -> Dict:
        obj = json.loads(self._b64decode(line[8:]))
        p = {"name": obj.get("ps") or obj.get("add", "vmess"), "type": "vmess",
             "server": obj["add"], "port": int(obj["port"]),
             "uuid": obj["id"], "alterId": int(obj.get("aid", 0)),
             "cipher": obj.get("scy") or "auto", "udp": True}
        if obj.get("tls") == "tls":
            p["tls"] = True
            if obj.get("sni"): p["servername"] = obj["sni"]
            if obj.get("fp"):  p["client-fingerprint"] = obj["fp"]
        net = obj.get("net", "tcp")
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {"path": obj.get("path", "/"), "headers": {"Host": obj.get("host", "")}}
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": obj.get("path", "")}
        elif net == "h2":
            p["network"] = "h2"
            p["h2-opts"] = {"host": [obj.get("host", "")], "path": obj.get("path", "/")}
        return p

    def _parse_vless(self, line: str) -> Dict:
        body, name = self._split_name(line[8:])
        uuid, rest = body.split("@", 1)
        hostport, _, qs = rest.partition("?")
        host, port = hostport.rsplit(":", 1)
        params = self._qsl(qs)
        p = {"name": name or f"vless-{host}", "type": "vless",
             "server": host, "port": int(port), "uuid": uuid, "udp": True}
        if params.get("flow"):  p["flow"] = params["flow"]
        sec = params.get("security", "none")
        if sec in ("tls", "reality"):
            p["tls"] = True
            if params.get("sni"): p["servername"] = params["sni"]
            if params.get("fp"):  p["client-fingerprint"] = params["fp"]
            if sec == "reality":
                p["reality-opts"] = {"public-key": params.get("pbk", ""), "short-id": params.get("sid", "")}
        net = params.get("type", "tcp")
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {"path": params.get("path", "/"), "headers": {"Host": params.get("host", "")}}
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": params.get("serviceName", "")}
        elif net == "h2":
            p["network"] = "h2"
            p["h2-opts"] = {"host": [params.get("host", "")], "path": params.get("path", "/")}
        return p

    def _parse_anytls(self, line: str) -> Dict:
        uri = urllib.parse.urlsplit(line)
        credentials, separator, _ = uri.netloc.rpartition("@")
        if not separator or not credentials or not uri.hostname or not uri.port:
            raise ValueError("Invalid AnyTLS endpoint")
        params = self._qsl(uri.query)
        node = {
            "name": urllib.parse.unquote(uri.fragment).strip() or f"anytls-{uri.hostname}",
            "type": "anytls", "server": uri.hostname, "port": uri.port,
            "password": urllib.parse.unquote(credentials), "udp": True,
            "client-fingerprint": params.get("fp", "chrome"),
        }
        if params.get("sni"):
            node["sni"] = params["sni"]
        if params.get("insecure", params.get("allowInsecure", "0")).lower() in ("1", "true"):
            node["skip-cert-verify"] = True
        if params.get("alpn"):
            node["alpn"] = params["alpn"].split(",")
        return node

    def _parse_trojan(self, line: str) -> Dict:
        body, name = self._split_name(line[9:])
        password, rest = body.split("@", 1)
        hostport, _, qs = rest.partition("?")
        host, port = hostport.rsplit(":", 1)
        params = self._qsl(qs)
        p = {"name": name or f"trojan-{host}", "type": "trojan",
             "server": host, "port": int(port),
             "password": urllib.parse.unquote(password), "udp": True}
        if params.get("sni"):             p["sni"] = params["sni"]
        if params.get("allowInsecure") == "1": p["skip-cert-verify"] = True
        if params.get("fp"):              p["client-fingerprint"] = params["fp"]
        net = params.get("type", "")
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {"path": params.get("path", "/"), "headers": {"Host": params.get("host", "")}}
        elif net == "grpc":
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": params.get("serviceName", "")}
        return p

    def _parse_hysteria2(self, line: str) -> Dict:
        body, name = self._split_name(re.sub(r"^(hysteria2|hy2)://", "", line))
        auth, rest = body.split("@", 1)
        hostport, _, qs = rest.partition("?")
        host, port_str = hostport.rsplit(":", 1)
        params = self._qsl(qs)
        p = {"name": name or f"hy2-{host.strip('[]')}", "type": "hysteria2",
             "server": host.strip("[]"), "port": int(port_str.split("-")[0]),
             "password": urllib.parse.unquote(auth), "udp": True}
        if params.get("sni"):       p["sni"] = params["sni"]
        if params.get("insecure") == "1": p["skip-cert-verify"] = True
        if params.get("obfs"):
            p["obfs"] = params["obfs"]
            p["obfs-password"] = params.get("obfs-password", "")
        return p

    def _parse_tuic(self, line: str) -> Dict:
        body, name = self._split_name(line[7:])
        userinfo, rest = body.split("@", 1)
        uuid, password = userinfo.split(":", 1)
        hostport, _, qs = rest.partition("?")
        host, port = hostport.rsplit(":", 1)
        params = self._qsl(qs)
        p = {"name": name or f"tuic-{host}", "type": "tuic",
             "server": host, "port": int(port),
             "uuid": uuid, "password": urllib.parse.unquote(password), "udp": True}
        if params.get("sni"):  p["sni"] = params["sni"]
        cc = params.get("congestion_control") or params.get("congestion-control", "")
        if cc: p["congestion-controller"] = cc
        if params.get("alpn"):
            p["alpn"] = [a.strip() for a in params["alpn"].split(",")]
        if params.get("insecure") == "1": p["skip-cert-verify"] = True
        return p

    # ── sing-box ─────────────────────────────────────────────────────────────

    @staticmethod
    def _singbox_to_mihomo(ob: Dict) -> Optional[Dict]:
        t, tag = ob.get("type"), ob.get("tag", "")
        s, port = ob.get("server", ""), ob.get("server_port", 0)
        tls = ob.get("tls", {})
        sni = tls.get("server_name", "")
        if t == "shadowsocks":
            return {"name": tag, "type": "ss", "server": s, "port": port,
                    "cipher": ob.get("method"), "password": ob.get("password")}
        if t == "vmess":
            p = {"name": tag, "type": "vmess", "server": s, "port": port,
                 "uuid": ob.get("uuid"), "alterId": ob.get("alter_id", 0), "cipher": "auto", "udp": True}
            if tls.get("enabled"):
                p["tls"] = True
                if sni: p["servername"] = sni
            return p
        if t == "trojan":
            p = {"name": tag, "type": "trojan", "server": s, "port": port,
                 "password": ob.get("password"), "udp": True}
            if sni: p["sni"] = sni
            return p
        if t == "hysteria2":
            p = {"name": tag, "type": "hysteria2", "server": s, "port": port,
                 "password": ob.get("password"), "udp": True}
            if sni: p["sni"] = sni
            return p
        if t == "tuic":
            return {"name": tag, "type": "tuic", "server": s, "port": port,
                    "uuid": ob.get("uuid"), "password": ob.get("password"), "udp": True}
        return None  # selector / urltest / direct / dns — skip

    # ── Subscription-Userinfo header ─────────────────────────────────────────

    @staticmethod
    def _parse_userinfo(headers: Dict) -> Optional[Dict]:
        info = headers.get("subscription-userinfo", "")
        if not info:
            return None
        data = {k: float(v) for k, v in re.findall(r"(\w+)=(\d+(?:\.\d+)?)", info)}
        if not data:
            return None
        GB = 1024 ** 3
        result = {
            "upload_gb":   data.get("upload",   0) / GB,
            "download_gb": data.get("download", 0) / GB,
            "total_gb":    data.get("total",    0) / GB,
        }
        if "expire" in data:
            result["expire"] = datetime.fromtimestamp(data["expire"]).strftime("%Y-%m-%d %H:%M:%S")
        return result

    # ── Dedup ────────────────────────────────────────────────────────────────

    @staticmethod
    def _deduplicate(proxies: List[Dict]) -> List[Dict]:
        seen: Dict[str, int] = {}
        for p in proxies:
            base = p["name"]
            if base in seen:
                seen[base] += 1
                p["name"] = f"{base} #{seen[base]}"
            else:
                seen[base] = 0
        return proxies

    # ── Output helpers ───────────────────────────────────────────────────────

    @staticmethod
    def to_yaml(data: Dict) -> str:
        return yaml.dump(data, allow_unicode=True, default_flow_style=False, sort_keys=False)


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: parser.py <https://sub-url>  OR  parser.py <local-file>")
        sys.exit(1)

    parser = SubscriptionParser()
    target = sys.argv[1]

    if target.startswith("http"):
        result = parser.parse(target)
        ui = result["userinfo"]
        if ui:
            print(f"[INFO] Traffic: ↓{ui['download_gb']:.2f} GB  ↑{ui['upload_gb']:.2f} GB"
                  f"  / {ui['total_gb']:.2f} GB total"
                  + (f"  expires {ui['expire']}" if "expire" in ui else ""),
                  file=sys.stderr)

        if result["clash_config"] is not None:
            # ── Full Clash YAML from provider: write it directly ──────────
            cfg = result["clash_config"]
            n = len(cfg.get("proxies") or [])
            print(f"[INFO] Full Clash config received ({n} proxies). Writing as-is.", file=sys.stderr)
            output = parser.to_yaml(cfg)
        else:
            # ── URI list / sing-box: only proxies are available ───────────
            proxies = result["proxies"] or []
            print(f"[INFO] URI list / sing-box source ({len(proxies)} proxies).", file=sys.stderr)
            output = parser.to_yaml({"proxies": proxies})

    else:
        content = open(target, encoding="utf-8").read()
        clash_config, proxies = parser._parse_content(content)
        if clash_config is not None:
            output = parser.to_yaml(clash_config)
        else:
            output = parser.to_yaml({"proxies": proxies or []})
	
    with open("config.yaml.generated", "w", encoding="utf-8") as generated:
        generated.write(output)
