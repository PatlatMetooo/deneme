"""
Proxy Test Aracı v4.0
HTTPS CONNECT tünel doğrulama, anonimlik/IP sızıntısı analizi,
otomatik protokol algılama, hız testi, çoklu format girdi/çıktı (TXT/CSV/JSON/HTML),
kalıcı yapılandırma, CLI (argparse) ve etkileşimli Rich TUI.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import html
import ipaddress
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

import requests
from requests.adapters import HTTPAdapter
from rich import box
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.prompt import FloatPrompt, IntPrompt, Prompt
from rich.table import Table

try:
    import socks  # type: ignore[import-untyped]  # noqa: F401

    SOCKS_AVAILABLE = True
except ImportError:
    SOCKS_AVAILABLE = False

VERSION = "4.0"
CONFIG_FILE = Path("proxy_checker_config.json")

console = Console()

HTTPS_TUNNEL_PROBES: tuple[str, ...] = (
    "https://cp.cloudflare.com/generate_204",
    "https://www.google.com/generate_204",
    "https://www.gstatic.com/generate_204",
)

IP_ENDPOINTS_FULL: tuple[str, ...] = (
    "http://ip-api.com/json/?fields=status,message,country,countryCode,city,isp,org,as,mobile,proxy,hosting,query",
    "https://ipwho.is/",
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/ip",
)

IP_ENDPOINTS_HTTP_ONLY: tuple[str, ...] = (
    "http://ip-api.com/json/?fields=status,message,country,countryCode,city,isp,org,as,mobile,proxy,hosting,query",
    "http://api.ipify.org?format=json",
    "http://ifconfig.me/ip",
)

REAL_IP_ENDPOINTS: tuple[str, ...] = (
    "https://api.ipify.org?format=json",
    "https://ipwho.is/",
    "https://ifconfig.me/ip",
)

ANONYMITY_URL_HTTPS = "https://httpbin.org/get"
ANONYMITY_URL_HTTP = "http://httpbin.org/get"
SPEED_TEST_URL_TEMPLATE = "https://speed.cloudflare.com/__down?bytes={size}"

SUPPORTED_SCHEMES: frozenset[str] = frozenset(
    {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}
)

PROXY_REVEAL_HEADERS: frozenset[str] = frozenset(
    {
        "via",
        "x-forwarded-for",
        "forwarded",
        "x-real-ip",
        "client-ip",
        "proxy-connection",
        "x-proxy-id",
        "forwarded-for",
        "x-client-ip",
        "http-via",
        "http-x-forwarded-for",
    }
)

class ProxyStatus(str, Enum):
    OK = "OK"
    HTTP_ONLY = "HTTP_ONLY"
    TRANSPARENT_LEAK = "IP_LEAK"
    AUTH_FAILED = "AUTH_407"
    RATE_LIMITED = "RATE_429"
    TIMEOUT_CONN = "CONN_TIMEOUT"
    TIMEOUT_READ = "READ_TIMEOUT"
    SSL_ERROR = "SSL_ERROR"
    TUNNEL_FAIL = "TUNNEL_FAIL"
    PROXY_ERROR = "PROXY_ERROR"
    CONNECTION_ERROR = "CONN_ERROR"
    CAPTIVE_PORTAL = "INVALID_RESP"
    SOCKS_MISSING = "SOCKS_MISSING"
    FORMAT_ERROR = "FORMAT_ERROR"
    TARGET_FAIL = "TARGET_FAIL"
    CANCELLED = "CANCELLED"
    ERROR = "ERROR"


class AnonymityLevel(str, Enum):
    ELITE = "Elite"
    ANONYMOUS = "Anonymous"
    TRANSPARENT = "Transparent"
    UNKNOWN = "-"


STATUS_LABELS_TR: dict[str, str] = {
    ProxyStatus.OK.value: "ÇALIŞIYOR",
    ProxyStatus.HTTP_ONLY.value: "HTTP_ONLY",
    ProxyStatus.TRANSPARENT_LEAK.value: "IP SIZINTISI",
    ProxyStatus.AUTH_FAILED.value: "KİMLİK HATASI (407)",
    ProxyStatus.RATE_LIMITED.value: "RATE LIMIT (429)",
    ProxyStatus.TIMEOUT_CONN.value: "BAĞLANTI ZAMAN AŞIMI",
    ProxyStatus.TIMEOUT_READ.value: "YANIT ZAMAN AŞIMI",
    ProxyStatus.SSL_ERROR.value: "SSL HATASI",
    ProxyStatus.TUNNEL_FAIL.value: "TÜNEL YOK",
    ProxyStatus.PROXY_ERROR.value: "PROXY HATASI",
    ProxyStatus.CONNECTION_ERROR.value: "BAĞLANTI YOK",
    ProxyStatus.CAPTIVE_PORTAL.value: "GEÇERSİZ YANIT",
    ProxyStatus.SOCKS_MISSING.value: "PYSOCKS EKSİK",
    ProxyStatus.FORMAT_ERROR.value: "FORMAT HATASI",
    ProxyStatus.TARGET_FAIL.value: "HEDEF BAŞARISIZ",
    ProxyStatus.CANCELLED.value: "İPTAL",
    ProxyStatus.ERROR.value: "HATA",
}

RETRYABLE_STATUSES: frozenset[ProxyStatus] = frozenset(
    {
        ProxyStatus.TIMEOUT_CONN,
        ProxyStatus.TIMEOUT_READ,
        ProxyStatus.RATE_LIMITED,
        ProxyStatus.CONNECTION_ERROR,
    }
)


@dataclass
class AppConfig:
    workers: int = 20
    timeout: float = 8.0
    connect_timeout: float = 5.0
    retries: int = 1
    retry_backoff: float = 0.4
    require_tunnel: bool = True
    require_target_ok: bool = False
    socks_dns_remote: bool = True
    auto_protocol: bool = False
    check_anonymity: bool = True
    check_speed: bool = False
    speed_bytes: int = 100_000
    verify_ssl: bool = True
    target_url: str = ""
    target_expected_status: str = "200-399"
    target_keyword: str = ""
    mask_auth_in_report: bool = False
    max_ping_filter_ms: int = 0
    country_filter: str = ""
    export_formats: list[str] = field(
        default_factory=lambda: ["txt", "csv", "json", "html"]
    )
    export_colon_txt: bool = False
    output_dir: str = "raporlar"
    default_input_file: str = "proxies.txt"
    show_all_rows: bool = False
    terminal_row_limit: int = 100
    probe_url: str = "https://cp.cloudflare.com/generate_204"
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )

    def sanitize(self) -> None:
        self.workers = max(1, min(200, int(self.workers)))
        self.timeout = max(2.0, min(60.0, float(self.timeout)))
        self.connect_timeout = max(1.0, min(self.timeout, float(self.connect_timeout)))
        self.retries = max(0, min(5, int(self.retries)))
        self.retry_backoff = max(0.0, min(5.0, float(self.retry_backoff)))
        self.speed_bytes = max(16_384, min(5_000_000, int(self.speed_bytes)))
        self.max_ping_filter_ms = max(0, int(self.max_ping_filter_ms))
        self.terminal_row_limit = max(10, min(5000, int(self.terminal_row_limit)))
        valid_fmts = {"txt", "csv", "json", "html"}
        self.export_formats = [f.lower() for f in self.export_formats if f.lower() in valid_fmts]
        if not self.export_formats:
            self.export_formats = ["txt", "json"]


@dataclass
class ProxyInfo:
    raw: str
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str = ""
    explicit_scheme: bool = False
    is_ipv6: bool = False

    def with_scheme(self, new_scheme: str) -> ProxyInfo:
        return ProxyInfo(
            raw=self.raw,
            scheme=new_scheme,
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            explicit_scheme=self.explicit_scheme,
            is_ipv6=self.is_ipv6,
        )

    @property
    def host_formatted(self) -> str:
        return f"[{self.host}]" if self.is_ipv6 else self.host

    @property
    def has_auth(self) -> bool:
        return self.username is not None

    @property
    def normalized(self) -> str:
        auth = ""
        if self.username is not None:
            enc_u = quote(self.username, safe="")
            enc_p = quote(self.password, safe="")
            auth = f"{enc_u}:{enc_p}@"
        return f"{self.scheme}://{auth}{self.host_formatted}:{self.port}"

    @property
    def display(self) -> str:
        return f"{self.scheme}://{self.host_formatted}:{self.port}"

    @property
    def masked(self) -> str:
        if self.has_auth:
            return f"{self.scheme}://***:***@{self.host_formatted}:{self.port}"
        return self.display

    def to_colon_format(self) -> str:
        if self.has_auth:
            return f"{self.host_formatted}:{self.port}:{self.username}:{self.password}"
        return f"{self.host_formatted}:{self.port}"

    @property
    def proxies_dict(self) -> dict[str, str]:
        url = self.normalized
        return {"http": url, "https": url}

    def dedup_key(self, ignore_scheme: bool = False) -> tuple[Any, ...]:
        s = "" if ignore_scheme else self.scheme
        return (s, self.host.lower(), self.port, self.username or "", self.password)


@dataclass
class ProxyCheckResult:
    raw: str
    proxy: str
    normalized: str
    colon: str
    scheme: str
    status: str
    status_label: str
    error_detail: str
    tunnel: str
    target_status: str
    target_ok: bool | None
    target_ping_ms: int | None
    ip: str
    country: str
    country_code: str
    city: str
    isp: str
    asn: str
    proxy_type: str
    ip_api_flagged: bool | None
    anonymity: str
    leaked_headers: list[str]
    ip_leaked: bool
    ping_ms: int | None
    speed_kbs: float | None
    ok: bool
    http_only: bool
    source: str
    attempts: int
    tested_at: str

    def export_dict(self, mask_auth: bool = False) -> dict[str, Any]:
        data = asdict(self)
        if mask_auth:
            data["normalized"] = self.proxy
            data["raw"] = self.proxy
            data["colon"] = self.proxy
        return data

class ConfigManager:
    @staticmethod
    def load(path: Path = CONFIG_FILE) -> AppConfig:
        cfg = AppConfig()
        if not path.exists():
            return cfg
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                valid_fields = set(AppConfig.__dataclass_fields__.keys())
                for key, val in raw.items():
                    if key in valid_fields:
                        setattr(cfg, key, val)
                cfg.sanitize()
        except Exception as exc:
            console.print(f"[yellow]Uyarı: Config okunamadı ({exc}), varsayılanlar kullanılıyor.[/yellow]")
        return cfg

    @staticmethod
    def save(cfg: AppConfig, path: Path = CONFIG_FILE) -> None:
        cfg.sanitize()
        try:
            path.write_text(
                json.dumps(asdict(cfg), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as exc:
            console.print(f"[yellow]Uyarı: Config kaydedilemedi: {exc}[/yellow]")

_DOMAIN_RE = re.compile(
    r"(?i)^(?:localhost|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$"
)
_IPV6_HOSTPORT_RE = re.compile(r"^\[([^\]]+)\]:(\d{1,5})$")
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")


class ProxyParser:
    @staticmethod
    def _is_valid_port(val: str) -> bool:
        return val.isdigit() and 1 <= int(val) <= 65535

    @staticmethod
    def _is_ip(val: str) -> bool:
        try:
            ipaddress.ip_address(val)
            return True
        except ValueError:
            return False

    @staticmethod
    def _looks_like_domain(val: str) -> bool:
        return bool(_DOMAIN_RE.fullmatch(val))

    @classmethod
    def _is_valid_host(cls, val: str) -> bool:
        return cls._is_ip(val) or cls._looks_like_domain(val)

    @staticmethod
    def _split_host_port(host_port: str) -> tuple[str, int, bool] | None:
        if host_port.startswith("["):
            m = _IPV6_HOSTPORT_RE.fullmatch(host_port)
            if not m:
                return None
            host, port_s = m.group(1), m.group(2)
            if not ProxyParser._is_valid_port(port_s) or not ProxyParser._is_ip(host):
                return None
            return host, int(port_s), True

        if host_port.count(":") != 1:
            return None
        host, port_s = host_port.split(":", 1)
        if not host or not ProxyParser._is_valid_port(port_s):
            return None
        if not ProxyParser._is_valid_host(host):
            return None
        return host, int(port_s), False

    @staticmethod
    def _normalize_scheme(scheme: str, socks_dns_remote: bool) -> str | None:
        s = scheme.strip().lower()
        if s not in SUPPORTED_SCHEMES:
            return None
        if socks_dns_remote:
            if s == "socks5":
                return "socks5h"
            if s == "socks4":
                return "socks4a"
        return s

    @classmethod
    def parse(
        cls,
        raw_proxy: str,
        default_scheme: str = "http",
        socks_dns_remote: bool = True,
    ) -> ProxyInfo | None:
        """
        Desteklenen formatlar:
          - ip:port / [ipv6]:port / domain:port
          - scheme://ip:port / scheme://[ipv6]:port
          - scheme://user:pass@ip:port (URL-encoded veya şifre içi '@' destekli)
          - user:pass@ip:port
          - ip:port:user:pass (şifre içi ':' destekli)
          - user:pass:ip:port
        """
        cleaned = raw_proxy.strip().strip('"').strip("'")
        if not cleaned or cleaned.startswith("#"):
            return None
        cleaned = _INLINE_COMMENT_RE.sub("", cleaned).strip()
        if not cleaned:
            return None

        explicit_scheme = "://" in cleaned
        if explicit_scheme:
            scheme_raw, rest = cleaned.split("://", 1)
            scheme = cls._normalize_scheme(scheme_raw, socks_dns_remote)
            if not scheme:
                return None
            rest = rest.split("/", 1)[0].split("?", 1)[0]
        else:
            scheme = cls._normalize_scheme(default_scheme, socks_dns_remote) or "http"
            rest = cleaned

        if "@" in rest:
            auth_part, host_port = rest.rsplit("@", 1)
            hp = cls._split_host_port(host_port)
            if not hp:
                return None
            host, port, is_ipv6 = hp
            if ":" in auth_part:
                u_raw, p_raw = auth_part.split(":", 1)
            else:
                u_raw, p_raw = auth_part, ""
            if explicit_scheme:
                user = unquote(u_raw)
                pwd = unquote(p_raw)
            else:
                user = u_raw
                pwd = p_raw
            return ProxyInfo(
                raw=cleaned,
                scheme=scheme,
                host=host,
                port=port,
                username=user,
                password=pwd,
                explicit_scheme=explicit_scheme,
                is_ipv6=is_ipv6,
            )

        
        if rest.startswith("["):
            hp = cls._split_host_port(rest)
            if not hp:
                return None
            host, port, is_ipv6 = hp
            return ProxyInfo(
                raw=cleaned,
                scheme=scheme,
                host=host,
                port=port,
                explicit_scheme=explicit_scheme,
                is_ipv6=is_ipv6,
            )

        parts = rest.split(":")
        if len(parts) == 2:
            hp = cls._split_host_port(rest)
            if not hp:
                return None
            host, port, is_ipv6 = hp
            return ProxyInfo(
                raw=cleaned,
                scheme=scheme,
                host=host,
                port=port,
                explicit_scheme=explicit_scheme,
                is_ipv6=is_ipv6,
            )

        if len(parts) >= 4:
            p0, p1, p2, p3 = parts[0], parts[1], parts[2], parts[3]
            
            if len(parts) == 4 and cls._is_ip(p2) and cls._is_valid_port(p3) and not cls._is_ip(p0):
                return ProxyInfo(
                    raw=cleaned,
                    scheme=scheme,
                    host=p2,
                    port=int(p3),
                    username=p0,
                    password=p1,
                    explicit_scheme=explicit_scheme,
                )
            
            if cls._is_valid_host(p0) and cls._is_valid_port(p1):
                _, _, user, pwd = rest.split(":", 3)
                return ProxyInfo(
                    raw=cleaned,
                    scheme=scheme,
                    host=p0,
                    port=int(p1),
                    username=user,
                    password=pwd,
                    explicit_scheme=explicit_scheme,
                )
            
            if len(parts) == 4 and cls._is_valid_host(p2) and cls._is_valid_port(p3):
                return ProxyInfo(
                    raw=cleaned,
                    scheme=scheme,
                    host=p2,
                    port=int(p3),
                    username=p0,
                    password=p1,
                    explicit_scheme=explicit_scheme,
                )

        return None

    @classmethod
    def load_file(cls, path: Path) -> list[str]:
        suffix = path.suffix.lower()
        text = path.read_text(encoding="utf-8-sig", errors="replace")

        if suffix == ".json":
            return cls._load_json(text)
        if suffix == ".csv":
            return cls._load_csv(text)
        return [
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    @staticmethod
    def _load_json(text: str) -> list[str]:
        data = json.loads(text)
        items: list[Any]
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            items = data["results"]
        elif isinstance(data, list):
            items = data
        else:
            return []

        lines: list[str] = []
        for item in items:
            if isinstance(item, str) and item.strip():
                lines.append(item.strip())
            elif isinstance(item, dict):
                val = (
                    item.get("normalized")
                    or item.get("raw")
                    or item.get("proxy")
                    or item.get("address")
                )
                if isinstance(val, str) and val.strip():
                    lines.append(val.strip())
        return lines

    @staticmethod
    def _load_csv(text: str) -> list[str]:
        lines: list[str] = []
        sample_lines = [ln for ln in text.splitlines() if ln.strip()][:5]
        if not sample_lines:
            return lines
        try:
            dialect = csv.Sniffer().sniff("\n".join(sample_lines), delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel

        reader = csv.reader(text.splitlines(), dialect)
        rows = list(reader)
        if not rows:
            return lines

        header = [h.strip().lower() for h in rows[0]]
        has_header = any(
            h in {"proxy", "normalized", "raw", "ip", "host", "port", "address", "username", "user"}
            for h in header
        )
        start_idx = 1 if has_header else 0

        if has_header:
            idx_map = {h: i for i, h in enumerate(header)}
            for row in rows[start_idx:]:
                if not row:
                    continue
                for col in ("normalized", "proxy", "raw", "address"):
                    if col in idx_map and idx_map[col] < len(row) and row[idx_map[col]].strip():
                        lines.append(row[idx_map[col]].strip())
                        break
                else:
                    ip_col = idx_map.get("ip", idx_map.get("host"))
                    port_col = idx_map.get("port")
                    if ip_col is not None and port_col is not None:
                        if ip_col < len(row) and port_col < len(row):
                            host = row[ip_col].strip()
                            port = row[port_col].strip()
                            u_col = idx_map.get("username", idx_map.get("user"))
                            p_col = idx_map.get("password", idx_map.get("pass"))
                            user = row[u_col].strip() if u_col is not None and u_col < len(row) else ""
                            pwd = row[p_col].strip() if p_col is not None and p_col < len(row) else ""
                            scheme_col = idx_map.get("scheme", idx_map.get("protocol"))
                            scheme = (
                                row[scheme_col].strip().lower()
                                if scheme_col is not None and scheme_col < len(row)
                                else ""
                            )
                            if host and port:
                                prefix = f"{scheme}://" if scheme else ""
                                if user:
                                    lines.append(f"{prefix}{quote(user, safe='')}:{quote(pwd, safe='')}@{host}:{port}")
                                else:
                                    lines.append(f"{prefix}{host}:{port}")
        else:
            for row in rows:
                if row and row[0].strip() and not row[0].strip().startswith("#"):
                    lines.append(row[0].strip())
        return lines

    @classmethod
    def deduplicate(
        cls,
        raw_lines: list[str],
        ignore_scheme: bool = False,
        socks_dns_remote: bool = True,
    ) -> tuple[list[str], int]:
        seen: set[Any] = set()
        unique: list[str] = []
        dupes = 0
        for line in raw_lines:
            info = cls.parse(line, socks_dns_remote=socks_dns_remote)
            key = info.dedup_key(ignore_scheme=ignore_scheme) if info else ("RAW", line.strip())
            if key in seen:
                dupes += 1
                continue
            seen.add(key)
            unique.append(line.strip())
        return unique, dupes

def _status_code_matches(code: int, spec: str) -> bool:
    if not spec.strip():
        return 200 <= code < 400
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            if parts[0].isdigit() and parts[1].isdigit():
                lo, hi = int(parts[0]), int(parts[1])
                if lo <= code <= hi:
                    return True
        elif token.isdigit() and code == int(token):
            return True
    return False


def _ip_in_text(ip: str, text: str) -> bool:
    if not ip or not text:
        return False
    if ":" in ip:
        tokens = re.split(r"[\s,;\"'\[\]()]+", text.lower())
        return ip.lower() in tokens
    return bool(re.search(rf"(?<![0-9.]){re.escape(ip)}(?![0-9.])", text))


def _classify_exception(exc: Exception) -> tuple[ProxyStatus, str]:
    msg = str(exc)
    low = msg.lower()

    if isinstance(exc, requests.exceptions.InvalidSchema):
        if "socks" in low:
            return ProxyStatus.SOCKS_MISSING, "pip install requests[socks]"
        return ProxyStatus.FORMAT_ERROR, msg[:80]

    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return ProxyStatus.TIMEOUT_CONN, "Bağlantı zaman aşımı"
    if isinstance(exc, requests.exceptions.ReadTimeout):
        return ProxyStatus.TIMEOUT_READ, "Yanıt zaman aşımı"
    if isinstance(exc, requests.exceptions.SSLError):
        return ProxyStatus.SSL_ERROR, "SSL/TLS doğrulama hatası"

    if isinstance(exc, requests.exceptions.ProxyError):
        if "407" in low or "proxy authentication required" in low or "authentication" in low:
            return ProxyStatus.AUTH_FAILED, "407 Kimlik doğrulama reddedildi"
        if "403" in low or "forbidden" in low:
            return ProxyStatus.TUNNEL_FAIL, "403 Tünel erişimi engellendi"
        if "missing dependencies for socks" in low:
            return ProxyStatus.SOCKS_MISSING, "pip install requests[socks]"
        if "timed out" in low or "timeout" in low:
            return ProxyStatus.TIMEOUT_CONN, "Proxy bağlantı zaman aşımı"
        if "connection refused" in low or "refused" in low:
            return ProxyStatus.CONNECTION_ERROR, "Bağlantı reddedildi"
        if "unreachable" in low:
            return ProxyStatus.CONNECTION_ERROR, "Ağ/Host ulaşılamaz"
        return ProxyStatus.PROXY_ERROR, "Proxy bağlantı hatası"

    if isinstance(exc, requests.exceptions.ConnectionError):
        if "timed out" in low:
            return ProxyStatus.TIMEOUT_CONN, "Bağlantı zaman aşımı"
        if "connection refused" in low:
            return ProxyStatus.CONNECTION_ERROR, "Bağlantı reddedildi"
        if "reset" in low:
            return ProxyStatus.CONNECTION_ERROR, "Bağlantı sıfırlandı"
        return ProxyStatus.CONNECTION_ERROR, "Bağlantı kurulamadı"

    if isinstance(exc, (json.JSONDecodeError, ValueError)):
        return ProxyStatus.CAPTIVE_PORTAL, "Beklenmeyen / HTML yanıt"

    return ProxyStatus.ERROR, f"{type(exc).__name__}: {msg[:60]}"


def _format_speed(speed_kbs: float | None) -> str:
    if speed_kbs is None:
        return "-"
    if speed_kbs >= 1024:
        return f"{speed_kbs / 1024:.2f} MB/s"
    return f"{speed_kbs:.0f} KB/s"


def _mask_ip(ip: str) -> str:
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:3]) + ":****"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return "***"

class ProxyEngine:
    def __init__(self, config: AppConfig, real_ip: str | None = None) -> None:
        self.config = config
        self.real_ip = real_ip

    @staticmethod
    def detect_real_ip(timeout: float = 4.0) -> str | None:
        with requests.Session() as session:
            session.trust_env = False
            session.headers.update({"User-Agent": "Mozilla/5.0"})
            for url in REAL_IP_ENDPOINTS:
                try:
                    resp = session.get(url, timeout=(timeout, timeout))
                    if resp.status_code != 200:
                        continue
                    if "ipify.org" in url or "ipwho.is" in url:
                        data = resp.json()
                        ip = data.get("ip") if isinstance(data, dict) else None
                    else:
                        ip = resp.text.strip()
                    if isinstance(ip, str) and ProxyParser._is_ip(ip):
                        return ip
                except Exception:
                    continue
        return None

    def _build_session(self, info: ProxyInfo) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        session.verify = self.config.verify_ssl
        adapter = HTTPAdapter(pool_connections=2, pool_maxsize=2, max_retries=0)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        session.proxies.update(info.proxies_dict)
        session.headers.update({"User-Agent": self.config.user_agent})
        return session

    def _timeout_tuple(self, override_read: float | None = None) -> tuple[float, float]:
        r = override_read if override_read is not None else self.config.timeout
        c = min(self.config.connect_timeout, r)
        return (c, r)

    def _check_https_tunnel(
        self, session: requests.Session
    ) -> tuple[bool, str, ProxyStatus | None, int | None, str]:
        probes = (self.config.probe_url,) + tuple(
            u for u in HTTPS_TUNNEL_PROBES if u != self.config.probe_url
        )
        last_status = ProxyStatus.TUNNEL_FAIL
        last_label = "FAIL"
        last_detail = ""

        for idx, url in enumerate(probes):
            start = time.perf_counter()
            try:
                resp = session.get(
                    url,
                    timeout=self._timeout_tuple(),
                    allow_redirects=False,
                )
                elapsed_ms = round((time.perf_counter() - start) * 1000)
                if resp.status_code in (200, 204):
                    return True, "OK", None, elapsed_ms, ""
                if resp.status_code == 407:
                    return False, "AUTH_407", ProxyStatus.AUTH_FAILED, elapsed_ms, "407 Kimlik doğrulama hatası"
                last_label = f"HTTP_{resp.status_code}"
                last_detail = f"Tünel probu HTTP {resp.status_code}"
                last_status = ProxyStatus.TUNNEL_FAIL
                
                if idx < len(probes) - 1 and resp.status_code in (403, 404, 429, 500, 502, 503):
                    continue
                return False, last_label, last_status, elapsed_ms, last_detail
            except Exception as exc:
                st, detail = _classify_exception(exc)
                return False, st.value, st, None, detail

        return False, last_label, last_status, None, last_detail

    def _parse_ip_response(self, url: str, resp: requests.Response) -> dict[str, Any] | None:
        if resp.status_code != 200:
            return None

        if "ip-api.com" in url:
            data = resp.json()
            if not isinstance(data, dict) or data.get("status") != "success":
                return None
            ip = str(data.get("query", "")).strip()
            if not ProxyParser._is_ip(ip):
                return None
            if data.get("mobile"):
                ptype = "Mobile"
            elif data.get("hosting"):
                ptype = "Datacenter"
            else:
                ptype = "Res/ISP"
            return {
                "ip": ip,
                "country": str(data.get("country") or "-"),
                "country_code": str(data.get("countryCode") or ""),
                "city": str(data.get("city") or ""),
                "isp": str(data.get("isp") or data.get("org") or "-"),
                "asn": str(data.get("as") or "-"),
                "proxy_type": ptype,
                "ip_api_flagged": bool(data.get("proxy", False)),
                "source": "ip-api.com",
            }

        if "ipwho.is" in url:
            data = resp.json()
            if not isinstance(data, dict) or not data.get("success", False):
                return None
            ip = str(data.get("ip", "")).strip()
            if not ProxyParser._is_ip(ip):
                return None
            conn = data.get("connection") or {}
            return {
                "ip": ip,
                "country": str(data.get("country") or "-"),
                "country_code": str(data.get("country_code") or ""),
                "city": str(data.get("city") or ""),
                "isp": str(conn.get("isp") or conn.get("org") or "-"),
                "asn": f"AS{conn['asn']}" if conn.get("asn") else "-",
                "proxy_type": "-",
                "ip_api_flagged": None,
                "source": "ipwho.is",
            }

        if "ipify.org" in url:
            data = resp.json()
            if not isinstance(data, dict):
                return None
            ip = str(data.get("ip", "")).strip()
            if not ProxyParser._is_ip(ip):
                return None
            return {
                "ip": ip,
                "country": "Bilinmiyor",
                "country_code": "",
                "city": "",
                "isp": "-",
                "asn": "-",
                "proxy_type": "-",
                "ip_api_flagged": None,
                "source": "api.ipify.org",
            }

        if "ifconfig.me" in url:
            ip = resp.text.strip()
            if not ProxyParser._is_ip(ip):
                return None
            return {
                "ip": ip,
                "country": "Bilinmiyor",
                "country_code": "",
                "city": "",
                "isp": "-",
                "asn": "-",
                "proxy_type": "-",
                "ip_api_flagged": None,
                "source": "ifconfig.me",
            }

        return None

    def _fetch_ip_info(
        self,
        session: requests.Session,
        use_https_fallbacks: bool,
    ) -> tuple[dict[str, Any] | None, int | None, ProxyStatus, str]:
        endpoints = IP_ENDPOINTS_FULL if use_https_fallbacks else IP_ENDPOINTS_HTTP_ONLY
        last_status = ProxyStatus.CONNECTION_ERROR
        last_detail = "Dış IP alınamadı"

        for url in endpoints:
            start = time.perf_counter()
            try:
                per_timeout = min(self.config.timeout, 5.5) if "ip-api.com" in url else self.config.timeout
                resp = session.get(url, timeout=self._timeout_tuple(per_timeout))
                elapsed_ms = round((time.perf_counter() - start) * 1000)

                if resp.status_code == 429:
                    last_status = ProxyStatus.RATE_LIMITED
                    last_detail = f"429 ({url.split('/')[2]})"
                    continue
                if resp.status_code == 407:
                    return None, elapsed_ms, ProxyStatus.AUTH_FAILED, "407 Kimlik doğrulama reddedildi"

                parsed = self._parse_ip_response(url, resp)
                if parsed:
                    return parsed, elapsed_ms, ProxyStatus.OK, ""

                last_status = ProxyStatus.CAPTIVE_PORTAL
                last_detail = f"Geçersiz yanıt (HTTP {resp.status_code})"
            except Exception as exc:
                st, detail = _classify_exception(exc)
                last_status = st
                last_detail = detail
                if st in (ProxyStatus.AUTH_FAILED, ProxyStatus.SOCKS_MISSING):
                    return None, None, st, detail

        return None, None, last_status, last_detail

    def _check_anonymity(
        self,
        session: requests.Session,
        use_https: bool,
        exit_ip: str,
    ) -> tuple[AnonymityLevel, list[str], bool]:
        if self.real_ip and exit_ip != "-" and exit_ip == self.real_ip:
            return AnonymityLevel.TRANSPARENT, ["exit_ip==real_ip"], True

        url = ANONYMITY_URL_HTTPS if use_https else ANONYMITY_URL_HTTP
        try:
            resp = session.get(url, timeout=self._timeout_tuple(min(self.config.timeout, 5.5)))
            if resp.status_code != 200:
                return AnonymityLevel.UNKNOWN, [], False
            data = resp.json()
            if not isinstance(data, dict):
                return AnonymityLevel.UNKNOWN, [], False

            origin = str(data.get("origin") or "")
            raw_headers = data.get("headers") or {}
            headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}

            if self.real_ip:
                if _ip_in_text(self.real_ip, origin):
                    return AnonymityLevel.TRANSPARENT, ["origin"], True
                for h_name, h_val in headers.items():
                    if _ip_in_text(self.real_ip, h_val):
                        return AnonymityLevel.TRANSPARENT, [h_name], True

            leaked = sorted(h for h in headers if h in PROXY_REVEAL_HEADERS)
            if leaked:
                return AnonymityLevel.ANONYMOUS, leaked, False

            return AnonymityLevel.ELITE, [], False
        except Exception:
            return AnonymityLevel.UNKNOWN, [], False

    def _check_target_url(
        self, session: requests.Session
    ) -> tuple[bool, str, int | None, str]:
        url = self.config.target_url.strip()
        if not url:
            return True, "-", None, ""

        start = time.perf_counter()
        try:
            with session.get(
                url,
                timeout=self._timeout_tuple(),
                allow_redirects=True,
                stream=True,
            ) as resp:
                elapsed_ms = round((time.perf_counter() - start) * 1000)
                status_ok = _status_code_matches(resp.status_code, self.config.target_expected_status)
                if not status_ok:
                    return False, f"HTTP {resp.status_code}", elapsed_ms, f"Beklenen: {self.config.target_expected_status}"

                if self.config.target_keyword:
                    kw = self.config.target_keyword.lower()
                    collected = bytearray()
                    limit = 262_144  # 256 KB
                    for chunk in resp.iter_content(chunk_size=16_384):
                        if not chunk:
                            break
                        collected.extend(chunk)
                        if len(collected) >= limit:
                            break
                    body = collected.decode(resp.encoding or "utf-8", errors="ignore").lower()
                    if kw not in body:
                        return False, f"KW_FAIL ({resp.status_code})", elapsed_ms, "Anahtar kelime bulunamadı"

                return True, f"HTTP {resp.status_code}", elapsed_ms, ""
        except Exception as exc:
            st, detail = _classify_exception(exc)
            return False, st.value, None, detail

    def _check_speed(
        self, session: requests.Session, stop_event: threading.Event | None
    ) -> float | None:
        size = self.config.speed_bytes
        url = SPEED_TEST_URL_TEMPLATE.format(size=size)
        hard_limit_sec = max(self.config.timeout, 12.0)
        try:
            with session.get(
                url,
                timeout=self._timeout_tuple(hard_limit_sec),
                stream=True,
            ) as resp:
                if resp.status_code != 200:
                    return None
                t_start = time.perf_counter()
                downloaded = 0
                for chunk in resp.iter_content(chunk_size=16_384):
                    if stop_event and stop_event.is_set():
                        return None
                    if chunk:
                        downloaded += len(chunk)
                    if downloaded >= size or (time.perf_counter() - t_start) > hard_limit_sec:
                        break
                elapsed = max(time.perf_counter() - t_start, 0.001)
                if downloaded < 4096:
                    return None
                return round((downloaded / 1024.0) / elapsed, 1)
        except Exception:
            return None

    def _make_error_result(
        self,
        raw: str,
        info: ProxyInfo | None,
        status: ProxyStatus,
        detail: str = "",
        attempts: int = 1,
    ) -> ProxyCheckResult:
        now = datetime.now().isoformat(timespec="seconds")
        return ProxyCheckResult(
            raw=raw.strip(),
            proxy=info.display if info else raw.strip(),
            normalized=info.normalized if info else raw.strip(),
            colon=info.to_colon_format() if info else raw.strip(),
            scheme=info.scheme if info else "-",
            status=status.value,
            status_label=STATUS_LABELS_TR.get(status.value, status.value),
            error_detail=detail,
            tunnel="-",
            target_status="-",
            target_ok=None,
            target_ping_ms=None,
            ip="-",
            country="-",
            country_code="",
            city="",
            isp="-",
            asn="-",
            proxy_type="-",
            ip_api_flagged=None,
            anonymity=AnonymityLevel.UNKNOWN.value,
            leaked_headers=[],
            ip_leaked=False,
            ping_ms=None,
            speed_kbs=None,
            ok=False,
            http_only=False,
            source="-",
            attempts=attempts,
            tested_at=now,
        )

    def _test_with_info(
        self,
        info: ProxyInfo,
        stop_event: threading.Event | None = None,
    ) -> ProxyCheckResult:
        if info.scheme.startswith("socks") and not SOCKS_AVAILABLE:
            return self._make_error_result(
                info.raw,
                info,
                ProxyStatus.SOCKS_MISSING,
                "Kurulum: pip install \"requests[socks]\"",
                attempts=1,
            )

        last_status = ProxyStatus.ERROR
        last_detail = ""
        attempts_used = 0
        max_attempts = self.config.retries + 1

        for attempt in range(max_attempts):
            if stop_event and stop_event.is_set():
                return self._make_error_result(
                    info.raw, info, ProxyStatus.CANCELLED, "Kullanıcı durdurdu", attempts_used
                )
            attempts_used += 1

            with self._build_session(info) as session:
               
                tunnel_ok, tunnel_label, tunnel_err, tunnel_ping_ms, tunnel_detail = (
                    self._check_https_tunnel(session)
                )

                
                if tunnel_err in (ProxyStatus.AUTH_FAILED, ProxyStatus.SOCKS_MISSING):
                    return self._make_error_result(
                        info.raw, info, tunnel_err, tunnel_detail, attempts_used
                    )

            
                ip_info, ip_ping_ms, ip_err, ip_detail = self._fetch_ip_info(
                    session, use_https_fallbacks=tunnel_ok
                )
                http_reachable = ip_info is not None

                
                if not http_reachable and not tunnel_ok:
                    last_status = ip_err if ip_err != ProxyStatus.OK else (tunnel_err or ProxyStatus.CONNECTION_ERROR)
                    last_detail = ip_detail or tunnel_detail
                    if last_status in RETRYABLE_STATUSES and attempt < max_attempts - 1:
                        wait = self.config.retry_backoff * (attempt + 1)
                        if stop_event:
                            stop_event.wait(wait)
                        else:
                            time.sleep(wait)
                        continue
                    return self._make_error_result(
                        info.raw, info, last_status, last_detail, attempts_used
                    )

                exit_ip = ip_info["ip"] if ip_info else "-"
                country = ip_info["country"] if ip_info else "-"
                country_code = ip_info["country_code"] if ip_info else ""
                city = ip_info["city"] if ip_info else ""
                isp = ip_info["isp"] if ip_info else "-"
                asn = ip_info["asn"] if ip_info else "-"
                proxy_type = ip_info["proxy_type"] if ip_info else "-"
                ip_api_flagged = ip_info["ip_api_flagged"] if ip_info else None
                source = ip_info["source"] if ip_info else "-"
                ping_ms = tunnel_ping_ms if tunnel_ping_ms is not None else ip_ping_ms

                
                anonymity = AnonymityLevel.UNKNOWN
                leaked_headers: list[str] = []
                ip_leaked = False
                if self.config.check_anonymity and (tunnel_ok or http_reachable):
                    anonymity, leaked_headers, ip_leaked = self._check_anonymity(
                        session, use_https=tunnel_ok, exit_ip=exit_ip
                    )

               
                target_ok: bool | None = None
                target_status = "-"
                target_ping_ms: int | None = None
                target_detail = ""
                if self.config.target_url and (tunnel_ok or not self.config.require_tunnel):
                    t_ok, t_stat, t_ping, t_det = self._check_target_url(session)
                    target_ok = t_ok
                    target_status = t_stat
                    target_ping_ms = t_ping
                    target_detail = t_det

                
                speed_kbs: float | None = None
                if self.config.check_speed and tunnel_ok and not ip_leaked:
                    speed_kbs = self._check_speed(session, stop_event)

                
                if ip_leaked:
                    status = ProxyStatus.TRANSPARENT_LEAK
                    ok = False
                    http_only = False
                    detail = "Gerçek IP karşı tarafa sızıyor"
                elif tunnel_ok:
                    if self.config.require_target_ok and target_ok is False:
                        status = ProxyStatus.TARGET_FAIL
                        ok = False
                        http_only = False
                        detail = target_detail or target_status
                    else:
                        status = ProxyStatus.OK
                        ok = True
                        http_only = False
                        detail = ""
                elif http_reachable:
                    if not self.config.require_tunnel:
                        if self.config.require_target_ok and target_ok is False:
                            status = ProxyStatus.TARGET_FAIL
                            ok = False
                            http_only = True
                            detail = target_detail or target_status
                        else:
                            status = ProxyStatus.HTTP_ONLY
                            ok = False
                            http_only = True
                            detail = tunnel_detail
                    else:
                        last_status = ProxyStatus.TUNNEL_FAIL
                        last_detail = tunnel_detail or tunnel_label
                        if attempt < max_attempts - 1 and tunnel_err in RETRYABLE_STATUSES:
                            if stop_event:
                                stop_event.wait(self.config.retry_backoff * (attempt + 1))
                            else:
                                time.sleep(self.config.retry_backoff * (attempt + 1))
                            continue
                        status = ProxyStatus.HTTP_ONLY
                        ok = False
                        http_only = True
                        detail = last_detail
                else:
                    status = tunnel_err or ProxyStatus.ERROR
                    ok = False
                    http_only = False
                    detail = tunnel_detail

                return ProxyCheckResult(
                    raw=info.raw,
                    proxy=info.display,
                    normalized=info.normalized,
                    colon=info.to_colon_format(),
                    scheme=info.scheme,
                    status=status.value,
                    status_label=STATUS_LABELS_TR.get(status.value, status.value),
                    error_detail=detail,
                    tunnel=tunnel_label,
                    target_status=target_status,
                    target_ok=target_ok,
                    target_ping_ms=target_ping_ms,
                    ip=exit_ip,
                    country=country,
                    country_code=country_code,
                    city=city,
                    isp=isp,
                    asn=asn,
                    proxy_type=proxy_type,
                    ip_api_flagged=ip_api_flagged,
                    anonymity=anonymity.value,
                    leaked_headers=leaked_headers,
                    ip_leaked=ip_leaked,
                    ping_ms=ping_ms,
                    speed_kbs=speed_kbs,
                    ok=ok,
                    http_only=http_only,
                    source=source,
                    attempts=attempts_used,
                    tested_at=datetime.now().isoformat(timespec="seconds"),
                )

        return self._make_error_result(info.raw, info, last_status, last_detail, attempts_used)

    def check_single(
        self,
        raw_proxy: str,
        stop_event: threading.Event | None = None,
    ) -> ProxyCheckResult:
        info = ProxyParser.parse(
            raw_proxy,
            default_scheme="http",
            socks_dns_remote=self.config.socks_dns_remote,
        )
        if not info:
            return self._make_error_result(
                raw_proxy, None, ProxyStatus.FORMAT_ERROR, "Desteklenmeyen format"
            )

        if self.config.auto_protocol and not info.explicit_scheme:
            candidates = ["http"]
            if SOCKS_AVAILABLE:
                candidates.append("socks5h" if self.config.socks_dns_remote else "socks5")
                candidates.append("socks4a" if self.config.socks_dns_remote else "socks4")

            best_res: ProxyCheckResult | None = None
            for scheme in candidates:
                if stop_event and stop_event.is_set():
                    break
                res = self._test_with_info(info.with_scheme(scheme), stop_event=stop_event)
                if res.ok:
                    return res
                if best_res is None or (res.http_only and not best_res.http_only):
                    best_res = res
                if res.status == ProxyStatus.AUTH_FAILED.value:
                    return res
            return best_res or self._make_error_result(raw_proxy, info, ProxyStatus.ERROR)

        return self._test_with_info(info, stop_event=stop_event)

def apply_filters(results: list[ProxyCheckResult], cfg: AppConfig) -> list[ProxyCheckResult]:
    countries = {c.strip().upper() for c in cfg.country_filter.split(",") if c.strip()}
    out: list[ProxyCheckResult] = []
    for r in results:
        if r.ok or r.http_only:
            if cfg.max_ping_filter_ms > 0 and (r.ping_ms is None or r.ping_ms > cfg.max_ping_filter_ms):
                continue
            if countries and r.country_code.upper() not in countries:
                continue
        out.append(r)
    return out


def sort_results(results: list[ProxyCheckResult]) -> list[ProxyCheckResult]:
    return sorted(
        results,
        key=lambda r: (
            not r.ok,
            not r.http_only,
            not r.ip_leaked,
            r.ping_ms if r.ping_ms is not None else 999_999,
        ),
    )


def build_summary(results: list[ProxyCheckResult], duration_sec: float = 0.0) -> dict[str, Any]:
    working = [r for r in results if r.ok]
    http_only = [r for r in results if r.http_only and not r.ok]
    leaked = [r for r in results if r.ip_leaked]
    failed = [r for r in results if not r.ok and not r.http_only and not r.ip_leaked]

    unique_ips = {r.ip for r in working if r.ip != "-"}
    pings = [r.ping_ms for r in working if r.ping_ms is not None]
    speeds = [r.speed_kbs for r in working if r.speed_kbs is not None]

    countries = Counter(
        f"{r.country} ({r.country_code})" if r.country_code else r.country
        for r in working
        if r.country != "-"
    )
    errors = Counter(r.status_label for r in failed)
    anonymity_counts = Counter(r.anonymity for r in working)
    scheme_counts = Counter(r.scheme for r in working)

    return {
        "total": len(results),
        "working_https": len(working),
        "http_only": len(http_only),
        "ip_leaked": len(leaked),
        "failed": len(failed),
        "unique_exit_ips": len(unique_ips),
        "avg_ping_ms": round(sum(pings) / len(pings)) if pings else None,
        "min_ping_ms": min(pings) if pings else None,
        "avg_speed_kbs": round(sum(speeds) / len(speeds), 1) if speeds else None,
        "duration_sec": round(duration_sec, 2),
        "rps": round(len(results) / duration_sec, 1) if duration_sec > 0 else 0.0,
        "top_countries": dict(countries.most_common(10)),
        "top_errors": dict(errors.most_common(8)),
        "anonymity": dict(anonymity_counts),
        "schemes": dict(scheme_counts),
    }


class ReportExporter:
    @staticmethod
    def export(
        results: list[ProxyCheckResult],
        cfg: AppConfig,
        duration_sec: float = 0.0,
        prefix: str = "proxy_rapor",
    ) -> list[Path]:
        out_dir = Path(cfg.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        sorted_res = sort_results(results)
        summary = build_summary(sorted_res, duration_sec)
        created: list[Path] = []

        working_list = list(
            dict.fromkeys(
                (r.colon if cfg.export_colon_txt else r.normalized)
                for r in sorted_res
                if r.ok
            )
        )
        http_only_list = list(
            dict.fromkeys(
                (r.colon if cfg.export_colon_txt else r.normalized)
                for r in sorted_res
                if r.http_only and not r.ok
            )
        )
        failed_list = list(dict.fromkeys(r.raw for r in sorted_res if not r.ok and not r.http_only))

        formats = set(cfg.export_formats)

        if "txt" in formats:
            if working_list:
                p_ok = out_dir / f"calisanlar_{ts}.txt"
                p_ok.write_text("\n".join(working_list) + "\n", encoding="utf-8")
                created.append(p_ok)
            if http_only_list:
                p_ho = out_dir / f"http_only_{ts}.txt"
                p_ho.write_text("\n".join(http_only_list) + "\n", encoding="utf-8")
                created.append(p_ho)
            if failed_list:
                p_fa = out_dir / f"hatali_{ts}.txt"
                p_fa.write_text("\n".join(failed_list) + "\n", encoding="utf-8")
                created.append(p_fa)

        if "csv" in formats:
            p_csv = out_dir / f"{prefix}_{ts}.csv"
            ReportExporter._write_csv(p_csv, sorted_res, mask_auth=cfg.mask_auth_in_report)
            created.append(p_csv)

        if "json" in formats:
            p_json = out_dir / f"{prefix}_{ts}.json"
            payload = {
                "generated_at": datetime.now().isoformat(timespec="seconds"),
                "version": VERSION,
                "summary": summary,
                "config": {
                    "require_tunnel": cfg.require_tunnel,
                    "auto_protocol": cfg.auto_protocol,
                    "target_url": cfg.target_url,
                    "check_anonymity": cfg.check_anonymity,
                    "check_speed": cfg.check_speed,
                    "mask_auth_in_report": cfg.mask_auth_in_report,
                },
                "results": [r.export_dict(mask_auth=cfg.mask_auth_in_report) for r in sorted_res],
            }
            p_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            created.append(p_json)

        if "html" in formats:
            p_html = out_dir / f"{prefix}_{ts}.html"
            ReportExporter._write_html(
                p_html, sorted_res, summary, mask_auth=cfg.mask_auth_in_report
            )
            created.append(p_html)

        return created

    @staticmethod
    def _write_csv(path: Path, results: list[ProxyCheckResult], mask_auth: bool) -> None:
        headers = [
            "proxy_normalized",
            "proxy_display",
            "scheme",
            "status",
            "status_label",
            "tunnel",
            "anonymity",
            "ip_leaked",
            "leaked_headers",
            "target_status",
            "target_ping_ms",
            "ip",
            "country",
            "country_code",
            "city",
            "proxy_type",
            "isp",
            "asn",
            "ip_api_flagged",
            "ping_ms",
            "speed_kbs",
            "error_detail",
            "source",
            "attempts",
            "tested_at",
        ]
        with path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            for r in results:
                norm = r.proxy if mask_auth else r.normalized
                writer.writerow(
                    [
                        norm,
                        r.proxy,
                        r.scheme,
                        r.status,
                        r.status_label,
                        r.tunnel,
                        r.anonymity,
                        r.ip_leaked,
                        ",".join(r.leaked_headers),
                        r.target_status,
                        r.target_ping_ms if r.target_ping_ms is not None else "",
                        r.ip,
                        r.country,
                        r.country_code,
                        r.city,
                        r.proxy_type,
                        r.isp,
                        r.asn,
                        "" if r.ip_api_flagged is None else r.ip_api_flagged,
                        r.ping_ms if r.ping_ms is not None else "",
                        r.speed_kbs if r.speed_kbs is not None else "",
                        r.error_detail,
                        r.source,
                        r.attempts,
                        r.tested_at,
                    ]
                )

    @staticmethod
    def _write_html(
        path: Path,
        results: list[ProxyCheckResult],
        summary: dict[str, Any],
        mask_auth: bool,
    ) -> None:
        rows_html: list[str] = []
        for r in results:
            if r.ok:
                badge_cls = "ok"
            elif r.ip_leaked:
                badge_cls = "leak"
            elif r.http_only:
                badge_cls = "warn"
            else:
                badge_cls = "fail"

            copy_val = r.proxy if mask_auth else r.normalized
            loc = f"{r.country_code} {r.city}".strip() or r.country
            ping_val = r.ping_ms if r.ping_ms is not None else 999999
            speed_val = r.speed_kbs if r.speed_kbs is not None else -1

            rows_html.append(
                f"<tr data-status='{html.escape(badge_cls)}' data-country='{html.escape(r.country_code)}'>"
                f"<td class='mono'>{html.escape(r.proxy)}"
                f" <button class='cp' data-v='{html.escape(copy_val, quote=True)}'>Kopyala</button></td>"
                f"<td><span class='badge {badge_cls}'>{html.escape(r.status_label)}</span></td>"
                f"<td>{html.escape(r.tunnel)}</td>"
                f"<td>{html.escape(r.anonymity)}</td>"
                f"<td>{html.escape(r.target_status)}</td>"
                f"<td class='mono'>{html.escape(r.ip)}</td>"
                f"<td>{html.escape(loc)}</td>"
                f"<td>{html.escape(r.proxy_type)}</td>"
                f"<td>{html.escape(r.isp)}</td>"
                f"<td data-sort='{ping_val}'>{r.ping_ms if r.ping_ms is not None else '-'}</td>"
                f"<td data-sort='{speed_val}'>{html.escape(_format_speed(r.speed_kbs))}</td>"
                f"<td class='dim'>{html.escape(r.error_detail)}</td>"
                f"</tr>"
            )

        avg_ping = f"{summary['avg_ping_ms']} ms" if summary["avg_ping_ms"] is not None else "-"
        doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>Proxy Test Raporu v{VERSION}</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --line: #334155;
    --txt: #e2e8f0; --dim: #94a3b8;
    --ok: #22c55e; --warn: #eab308; --fail: #ef4444; --leak: #f97316; --acc: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--txt); padding: 24px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; color: var(--acc); }}
  .sub {{ color: var(--dim); font-size: 13px; margin-bottom: 18px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr)); gap: 10px; margin-bottom: 18px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; }}
  .kpi .lbl {{ font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .val {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .bar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; align-items: center; }}
  input, select {{ background: var(--card); color: var(--txt); border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  input {{ min-width: 240px; flex: 1; }}
  .wrap {{ overflow-x: auto; border: 1px solid var(--line); border-radius: 10px; background: var(--card); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--line); text-align: left; white-space: nowrap; }}
  th {{ position: sticky; top: 0; background: #0b1220; color: var(--dim); cursor: pointer; user-select: none; }}
  th:hover {{ color: var(--txt); }}
  tr:hover {{ background: rgba(56, 189, 248, .06); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, monospace; }}
  .dim {{ color: var(--dim); }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 11px; }}
  .badge.ok {{ background: rgba(34,197,94,.18); color: var(--ok); }}
  .badge.warn {{ background: rgba(234,179,8,.18); color: var(--warn); }}
  .badge.fail {{ background: rgba(239,68,68,.18); color: var(--fail); }}
  .badge.leak {{ background: rgba(249,115,22,.22); color: var(--leak); }}
  .cp {{ margin-left: 6px; padding: 2px 6px; font-size: 10px; border-radius: 5px; border: 1px solid var(--line); background: transparent; color: var(--dim); cursor: pointer; }}
  .cp:hover {{ color: var(--txt); border-color: var(--acc); }}
</style>
</head>
<body>
  <h1>Proxy Test Raporu v{VERSION}</h1>
  <div class="sub">Oluşturulma: {html.escape(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))} · Süre: {summary['duration_sec']} sn</div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Toplam</div><div class="val">{summary['total']}</div></div>
    <div class="kpi"><div class="lbl">HTTPS OK</div><div class="val" style="color:var(--ok)">{summary['working_https']}</div></div>
    <div class="kpi"><div class="lbl">HTTP-Only</div><div class="val" style="color:var(--warn)">{summary['http_only']}</div></div>
    <div class="kpi"><div class="lbl">IP Sızıntısı</div><div class="val" style="color:var(--leak)">{summary['ip_leaked']}</div></div>
    <div class="kpi"><div class="lbl">Hatalı</div><div class="val" style="color:var(--fail)">{summary['failed']}</div></div>
    <div class="kpi"><div class="lbl">Benzersiz IP</div><div class="val" style="color:var(--acc)">{summary['unique_exit_ips']}</div></div>
    <div class="kpi"><div class="lbl">Ort. Ping</div><div class="val">{avg_ping}</div></div>
  </div>
  <div class="bar">
    <input id="q" type="text" placeholder="IP, ülke, ISP, hata veya proxy ara...">
    <select id="st">
      <option value="">Tüm Durumlar</option>
      <option value="ok">HTTPS OK</option>
      <option value="warn">HTTP-Only</option>
      <option value="leak">IP Sızıntısı</option>
      <option value="fail">Hatalı</option>
    </select>
    <span id="cnt" class="sub" style="margin:0"></span>
  </div>
  <div class="wrap">
    <table id="tbl">
      <thead><tr>
        <th>Proxy</th><th>Durum</th><th>Tünel</th><th>Anonimlik</th><th>Hedef</th>
        <th>Dış IP</th><th>Konum</th><th>Tür</th><th>ISP</th>
        <th>Ping (ms)</th><th>Hız</th><th>Detay</th>
      </tr></thead>
      <tbody>{''.join(rows_html)}</tbody>
    </table>
  </div>
<script>
const q = document.getElementById('q'), st = document.getElementById('st'), cnt = document.getElementById('cnt');
const tbody = document.querySelector('#tbl tbody');
function filterRows() {{
  const term = q.value.toLowerCase(), s = st.value;
  let shown = 0;
  for (const tr of tbody.rows) {{
    const okQ = !term || tr.innerText.toLowerCase().includes(term);
    const okS = !s || tr.dataset.status === s;
    const vis = okQ && okS;
    tr.style.display = vis ? '' : 'none';
    if (vis) shown++;
  }}
  cnt.textContent = shown + ' kayıt gösteriliyor';
}}
q.addEventListener('input', filterRows);
st.addEventListener('change', filterRows);
let sortDir = 1, lastCol = -1;
document.querySelectorAll('#tbl th').forEach((th, idx) => {{
  th.addEventListener('click', () => {{
    sortDir = (lastCol === idx) ? -sortDir : 1; lastCol = idx;
    const rows = Array.from(tbody.rows);
    rows.sort((a, b) => {{
      const av = a.cells[idx].dataset.sort ?? a.cells[idx].innerText.trim();
      const bv = b.cells[idx].dataset.sort ?? b.cells[idx].innerText.trim();
      const an = parseFloat(av), bn = parseFloat(bv);
      if (!isNaN(an) && !isNaN(bn)) return (an - bn) * sortDir;
      return av.localeCompare(bv, 'tr') * sortDir;
    }});
    rows.forEach(r => tbody.appendChild(r));
  }});
}});
tbody.addEventListener('click', e => {{
  if (e.target.classList.contains('cp')) {{
    const v = e.target.dataset.v;
    if (navigator.clipboard) navigator.clipboard.writeText(v);
    e.target.textContent = '✓';
    setTimeout(() => e.target.textContent = 'Kopyala', 1000);
  }}
}});
filterRows();
</script>
</body>
</html>"""
        path.write_text(doc, encoding="utf-8")

def render_single_detail(r: ProxyCheckResult) -> None:
    color = "green" if r.ok else ("dark_orange" if r.ip_leaked else ("yellow" if r.http_only else "red"))
    loc = f"{r.country} ({r.country_code})" if r.country_code else r.country
    if r.city:
        loc += f" · {r.city}"
    flagged_txt = (
        "[red]Evet[/red]" if r.ip_api_flagged is True else ("[green]Hayır[/green]" if r.ip_api_flagged is False else "-")
    )
    leaked_txt = ", ".join(r.leaked_headers) if r.leaked_headers else "-"
    lines = [
        f"[bold]Proxy:[/bold] {rich_escape(r.proxy)}",
        f"[bold]Durum:[/bold] [{color}]{rich_escape(r.status_label)}[/{color}]  |  [bold]Protokol:[/bold] {rich_escape(r.scheme)}  |  [bold]Deneme:[/bold] {r.attempts}",
        f"[bold]HTTPS Tünel:[/bold] {rich_escape(r.tunnel)}  |  [bold]Anonimlik:[/bold] {rich_escape(r.anonymity)}  |  [bold]Sızan Header:[/bold] {rich_escape(leaked_txt)}",
        f"[bold]Dış IP:[/bold] [magenta]{rich_escape(r.ip)}[/magenta]  |  [bold]Konum:[/bold] {rich_escape(loc)}",
        f"[bold]Tür:[/bold] {rich_escape(r.proxy_type)}  |  [bold]ISP:[/bold] {rich_escape(r.isp)}  |  [bold]ASN:[/bold] {rich_escape(r.asn)}",
        f"[bold]Bilinen Proxy Bayrağı:[/bold] {flagged_txt}",
        f"[bold]Ping:[/bold] {f'{r.ping_ms} ms' if r.ping_ms is not None else '-'}  |  [bold]Hız:[/bold] {_format_speed(r.speed_kbs)}",
    ]
    if r.target_status != "-":
        tp = f" ({r.target_ping_ms} ms)" if r.target_ping_ms is not None else ""
        lines.append(f"[bold]Hedef Yanıtı:[/bold] {rich_escape(r.target_status)}{tp}")
    if r.error_detail:
        lines.append(f"[bold]Detay:[/bold] [dim]{rich_escape(r.error_detail)}[/dim]")

    console.print()
    console.print(Panel("\n".join(lines), title="Tekli Proxy Raporu", border_style=color, expand=False))
    console.print()


def render_results_table(
    results: list[ProxyCheckResult],
    cfg: AppConfig,
    duration_sec: float = 0.0,
) -> dict[str, Any]:
    sorted_res = sort_results(results)
    summary = build_summary(sorted_res, duration_sec)
    exit_ip_counts = Counter(r.ip for r in sorted_res if r.ip != "-")

    table = Table(
        title=f"Proxy Test Sonuçları ({len(sorted_res)} kayıt)",
        box=box.ROUNDED,
        show_lines=False,
        header_style="bold cyan",
    )
    table.add_column("Proxy", style="cyan", no_wrap=True)
    table.add_column("Durum", justify="center")
    table.add_column("Tünel", justify="center")
    table.add_column("Anonimlik", justify="center")
    if cfg.target_url:
        table.add_column("Hedef", style="blue", justify="center")
    table.add_column("Dış IP", style="magenta", justify="center")
    table.add_column("Konum / Tür", style="green")
    table.add_column("Ping", justify="right")
    if cfg.check_speed:
        table.add_column("Hız", justify="right", style="cyan")

    limit = len(sorted_res) if cfg.show_all_rows else cfg.terminal_row_limit
    for r in sorted_res[:limit]:
        if r.ok:
            st_txt = f"[bold green]✔ {rich_escape(r.status_label)}[/bold green]"
            tun_txt = f"[green]{rich_escape(r.tunnel)}[/green]"
        elif r.ip_leaked:
            st_txt = f"[bold dark_orange]⚠ {rich_escape(r.status_label)}[/bold dark_orange]"
            tun_txt = f"[yellow]{rich_escape(r.tunnel)}[/yellow]"
        elif r.http_only:
            st_txt = "[bold yellow]~ HTTP_ONLY[/bold yellow]"
            tun_txt = f"[red]{rich_escape(r.tunnel)}[/red]"
        else:
            st_txt = f"[bold red]✘ {rich_escape(r.status_label)}[/bold red]"
            tun_txt = f"[dim]{rich_escape(r.tunnel)}[/dim]"

        if r.anonymity == AnonymityLevel.ELITE.value:
            anon_txt = "[green]Elite[/green]"
        elif r.anonymity == AnonymityLevel.ANONYMOUS.value:
            anon_txt = "[yellow]Anonymous[/yellow]"
        elif r.anonymity == AnonymityLevel.TRANSPARENT.value:
            anon_txt = "[red]Transparent[/red]"
        else:
            anon_txt = "[dim]-[/dim]"

        ip_txt = rich_escape(r.ip)
        if r.ip != "-" and exit_ip_counts[r.ip] > 1:
            ip_txt += f" [dim yellow]×{exit_ip_counts[r.ip]}[/dim yellow]"

        loc_parts = []
        if r.country_code:
            loc_parts.append(r.country_code)
        elif r.country != "-":
            loc_parts.append(r.country)
        if r.city:
            loc_parts.append(r.city[:14])
        if r.proxy_type != "-":
            loc_parts.append(f"[{r.proxy_type}]")
        loc_txt = rich_escape(" · ".join(loc_parts) or "-")

        if r.ping_ms is None:
            ping_txt = "[dim]-[/dim]"
        elif r.ping_ms < 300:
            ping_txt = f"[green]{r.ping_ms} ms[/green]"
        elif r.ping_ms < 800:
            ping_txt = f"[yellow]{r.ping_ms} ms[/yellow]"
        else:
            ping_txt = f"[red]{r.ping_ms} ms[/red]"

        row = [rich_escape(r.proxy), st_txt, tun_txt, anon_txt]
        if cfg.target_url:
            t_str = r.target_status
            if r.target_ping_ms is not None:
                t_str += f" ({r.target_ping_ms}ms)"
            row.append(rich_escape(t_str))
        row.extend([ip_txt, loc_txt, ping_txt])
        if cfg.check_speed:
            row.append(_format_speed(r.speed_kbs))
        table.add_row(*row)

    console.print()
    console.print(table)
    if len(sorted_res) > limit:
        console.print(
            f"[dim]... ve {len(sorted_res) - limit} satır daha (tamamı rapora kaydedilir veya '--show-all' ile gösterilir).[/dim]"
        )

    avg_p = f"{summary['avg_ping_ms']} ms" if summary["avg_ping_ms"] is not None else "-"
    min_p = f"{summary['min_ping_ms']} ms" if summary["min_ping_ms"] is not None else "-"
    extra_speed = f" | Ort. Hız: [cyan]{_format_speed(summary['avg_speed_kbs'])}[/cyan]" if cfg.check_speed else ""

    console.print(
        Panel(
            f"Toplam: [bold cyan]{summary['total']}[/bold cyan] | "
            f"HTTPS OK: [bold green]{summary['working_https']}[/bold green] | "
            f"HTTP-Only: [bold yellow]{summary['http_only']}[/bold yellow] | "
            f"IP Sızıntısı: [bold dark_orange]{summary['ip_leaked']}[/bold dark_orange] | "
            f"Hatalı: [bold red]{summary['failed']}[/bold red]\n"
            f"Benzersiz Çıkış IP: [bold magenta]{summary['unique_exit_ips']}[/bold magenta] | "
            f"Min/Ort. Ping: [yellow]{min_p} / {avg_p}[/yellow]"
            f"{extra_speed} | "
            f"Süre: {summary['duration_sec']} sn ({summary['rps']} proxy/sn)",
            title="Özet",
            border_style="bright_blue",
        )
    )

    if summary["top_countries"] or summary["top_errors"]:
        parts: list[str] = []
        if summary["top_countries"]:
            c_txt = ", ".join(f"{k}: {v}" for k, v in list(summary["top_countries"].items())[:6])
            parts.append(f"[green]Ülkeler:[/green] {rich_escape(c_txt)}")
        if summary["top_errors"]:
            e_txt = ", ".join(f"{v}× {k}" for k, v in list(summary["top_errors"].items())[:5])
            parts.append(f"[red]Hatalar:[/red] {rich_escape(e_txt)}")
        console.print("\n".join(parts))
    console.print()
    return summary

def run_batch(
    lines: list[str],
    cfg: AppConfig,
    real_ip: str | None = None,
) -> tuple[list[ProxyCheckResult], float]:
    engine = ProxyEngine(cfg, real_ip=real_ip)
    stop_event = threading.Event()
    results: list[ProxyCheckResult] = []
    ok_c = 0
    ho_c = 0
    fail_c = 0
    t0 = time.perf_counter()

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=cfg.workers)
    futures: list[concurrent.futures.Future[ProxyCheckResult]] = []

    try:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TextColumn("[green]✔{task.fields[ok]}[/green] [yellow]~{task.fields[ho]}[/yellow] [red]✘{task.fields[fail]}[/red]"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(
                "[cyan]Taranıyor...",
                total=len(lines),
                ok=0,
                ho=0,
                fail=0,
            )
            futures = [
                executor.submit(engine.check_single, line, stop_event)
                for line in lines
            ]
            for future in concurrent.futures.as_completed(futures):
                res = future.result()
                results.append(res)
                if res.ok:
                    ok_c += 1
                elif res.http_only:
                    ho_c += 1
                else:
                    fail_c += 1
                progress.update(task, advance=1, ok=ok_c, ho=ho_c, fail=fail_c)
    except KeyboardInterrupt:
        stop_event.set()
        executor.shutdown(wait=False, cancel_futures=True)
        console.print(
            "\n[bold yellow]Test kullanıcı tarafından durduruldu.[/bold yellow] "
            f"Tamamlanan {len(results)} sonuç gösteriliyor.\n"
        )
    else:
        executor.shutdown(wait=True)

    duration = time.perf_counter() - t0
    return results, duration

def _prompt_save_and_export(results: list[ProxyCheckResult], cfg: AppConfig, duration: float) -> None:
    if not results:
        return
    if Prompt.ask("Sonuçları dışa aktar? (TXT / CSV / JSON / HTML)", choices=["e", "h"], default="e") == "e":
        created = ReportExporter.export(results, cfg, duration_sec=duration)
        if created:
            console.print("[bold green]Oluşturulan raporlar:[/bold green]")
            for p in created:
                console.print(f"  • {p}")
            console.print()
        else:
            console.print("[yellow]Kaydedilecek uygun çıktı bulunamadı.[/yellow]\n")


def _settings_menu(cfg: AppConfig) -> None:
    while True:
        console.print(
            Panel(
                f"[1] Performans      → Worker: [cyan]{cfg.workers}[/cyan] | Timeout: [cyan]{cfg.timeout}s[/cyan] | Retry: [cyan]{cfg.retries}[/cyan]\n"
                f"[2] Test Kapsamı    → Tünel Zorunlu: [cyan]{cfg.require_tunnel}[/cyan] | Oto-Protokol: [cyan]{cfg.auto_protocol}[/cyan] | Anonimlik: [cyan]{cfg.check_anonymity}[/cyan] | Hız: [cyan]{cfg.check_speed}[/cyan] | SSL Doğrula: [cyan]{cfg.verify_ssl}[/cyan]\n"
                f"[3] Hedef & Filtre  → Hedef: [cyan]{cfg.target_url or 'Yok'}[/cyan] | Kod: [cyan]{cfg.target_expected_status}[/cyan] | KW: [cyan]{cfg.target_keyword or 'Yok'}[/cyan] | Ülke: [cyan]{cfg.country_filter or 'Tümü'}[/cyan] | Maks Ping: [cyan]{cfg.max_ping_filter_ms or 'Sınırsız'}[/cyan]\n"
                f"[4] Rapor & Çıktı   → Formatlar: [cyan]{','.join(cfg.export_formats)}[/cyan] | Klasör: [cyan]{cfg.output_dir}[/cyan] | Colon TXT: [cyan]{cfg.export_colon_txt}[/cyan] | Auth Maskele: [cyan]{cfg.mask_auth_in_report}[/cyan]\n"
                f"[5] Varsayılana Sıfırla\n"
                f"[0] Ana Menüye Dön",
                title="Ayarlar (Otomatik Kaydedilir)",
                border_style="cyan",
            )
        )
        c = Prompt.ask("Seçim", choices=["0", "1", "2", "3", "4", "5"], default="0")
        if c == "0":
            return
        elif c == "1":
            cfg.workers = IntPrompt.ask("Eşzamanlı worker (1-200)", default=cfg.workers)
            cfg.timeout = FloatPrompt.ask("Timeout saniye (2-60)", default=cfg.timeout)
            cfg.connect_timeout = FloatPrompt.ask("Bağlantı timeout saniye", default=min(cfg.connect_timeout, cfg.timeout))
            cfg.retries = IntPrompt.ask("Retry sayısı (0-5)", default=cfg.retries)
        elif c == "2":
            cfg.require_tunnel = Prompt.ask("HTTPS tünel zorunlu mu?", choices=["e", "h"], default="e" if cfg.require_tunnel else "h") == "e"
            cfg.auto_protocol = Prompt.ask("Oto-protokol (http/socks5h/socks4a)?", choices=["e", "h"], default="e" if cfg.auto_protocol else "h") == "e"
            cfg.check_anonymity = Prompt.ask("Anonimlik ve IP sızıntısı kontrolü?", choices=["e", "h"], default="e" if cfg.check_anonymity else "h") == "e"
            cfg.check_speed = Prompt.ask("Hız testi (Cloudflare indirme)?", choices=["e", "h"], default="e" if cfg.check_speed else "h") == "e"
            if cfg.check_speed:
                cfg.speed_bytes = IntPrompt.ask("Hız testi boyutu (byte, örn 100000)", default=cfg.speed_bytes)
            cfg.verify_ssl = Prompt.ask("SSL sertifika doğrulaması açık mı?", choices=["e", "h"], default="e" if cfg.verify_ssl else "h") == "e"
            cfg.socks_dns_remote = Prompt.ask("SOCKS uzak DNS (socks5h/4a)?", choices=["e", "h"], default="e" if cfg.socks_dns_remote else "h") == "e"
        elif c == "3":
            entered = Prompt.ask("Hedef URL (boş=yok)", default=cfg.target_url).strip()
            if entered and not entered.startswith(("http://", "https://")):
                entered = "https://" + entered
            cfg.target_url = entered
            if cfg.target_url:
                cfg.target_expected_status = Prompt.ask("Beklenen HTTP kodları (örn 200-399 veya 200,204)", default=cfg.target_expected_status)
                cfg.target_keyword = Prompt.ask("Sayfada aranacak kelime (boş=yok)", default=cfg.target_keyword).strip()
                cfg.require_target_ok = Prompt.ask("Hedef başarısızsa proxy hatalı sayılsın mı?", choices=["e", "h"], default="e" if cfg.require_target_ok else "h") == "e"
            cfg.country_filter = Prompt.ask("Ülke filtresi (örn TR,DE,US - boş=tümü)", default=cfg.country_filter).strip().upper()
            cfg.max_ping_filter_ms = IntPrompt.ask("Maksimum ping filtresi ms (0=sınırsız)", default=cfg.max_ping_filter_ms)
        elif c == "4":
            fmts = Prompt.ask("Çıktı formatları (txt,csv,json,html)", default=",".join(cfg.export_formats))
            cfg.export_formats = [x.strip().lower() for x in fmts.split(",") if x.strip()]
            cfg.output_dir = Prompt.ask("Rapor klasörü", default=cfg.output_dir).strip() or "raporlar"
            cfg.export_colon_txt = Prompt.ask("TXT çıktısı ip:port:user:pass olsun mu?", choices=["e", "h"], default="e" if cfg.export_colon_txt else "h") == "e"
            cfg.mask_auth_in_report = Prompt.ask("JSON/CSV/HTML raporlarda şifreleri maskele?", choices=["e", "h"], default="e" if cfg.mask_auth_in_report else "h") == "e"
            cfg.show_all_rows = Prompt.ask("Tabloda tüm satırları göster (limitsiz)?", choices=["e", "h"], default="e" if cfg.show_all_rows else "h") == "e"
        elif c == "5":
            cfg_new = AppConfig()
            for k in AppConfig.__dataclass_fields__:
                setattr(cfg, k, getattr(cfg_new, k))
            console.print("[yellow]Ayarlar varsayılana sıfırlandı.[/yellow]")

        cfg.sanitize()
        ConfigManager.save(cfg)
        console.print("[green]Ayarlar kaydedildi.[/green]\n")


def _discover_proxy_files() -> list[Path]:
    found: list[Path] = []
    for ext in ("*.txt", "*.csv", "*.json"):
        for p in sorted(Path(".").glob(ext)):
            if p.name == CONFIG_FILE.name:
                continue
            found.append(p)
    return found[:8]


def _prepare_real_ip(cfg: AppConfig) -> str | None:
    if not cfg.check_anonymity:
        return None
    with console.status("[dim]Gerçek dış IP tespit ediliyor (sızıntı kontrolü için)...[/dim]", spinner="dots"):
        ip = ProxyEngine.detect_real_ip()
    if ip:
        console.print(f"[dim]Referans dış IP alındı ({_mask_ip(ip)}) — raporlarda gizli tutulur.[/dim]")
    else:
        console.print("[dim]Referans dış IP alınamadı; IP sızıntısı karşılaştırması atlanacak.[/dim]")
    return ip


def interactive_main(cfg: AppConfig) -> None:
    console.clear()
    socks_note = "[green]Aktif[/green]" if SOCKS_AVAILABLE else "[yellow]Pasif (pip install \"requests[socks]\")[/yellow]"
    console.print(
        Panel.fit(
            f"[bold cyan]PROXY TEST ARACI v{VERSION}[/bold cyan]\n"
            "[dim]HTTPS Tünel · Anonimlik & IP Sızıntısı · GeoIP/ISP · Hız · HTML/CSV/JSON/TXT[/dim]\n"
            f"[dim]SOCKS4/5 Desteği:[/dim] {socks_note}",
            border_style="bright_blue",
        )
    )

    real_ip: str | None = None
    last_results: list[ProxyCheckResult] = []
    last_duration = 0.0

    while True:
        tunnel_state = "ZORUNLU" if cfg.require_tunnel else "OPSİYONEL"
        console.print(
            f"[dim]Aktif: Workers={cfg.workers} | Timeout={cfg.timeout}s | "
            f"Tünel={tunnel_state} | OtoProto={cfg.auto_protocol} | "
            f"Anon={cfg.check_anonymity} | Hız={cfg.check_speed} | "
            f"Hedef={cfg.target_url or 'Yok'}[/dim]"
        )
        console.print("[1] Tekli Proxy Test Et")
        console.print("[2] Dosyadan Toplu Test Et (.txt / .csv / .json)")
        console.print("[3] Son Sonuçlar (Görüntüle / Dışa Aktar / Hatalıları Tekrar Test Et)")
        console.print("[4] Ayarlar")
        console.print("[5] Çıkış")

        secim = Prompt.ask("\nSeçimin", choices=["1", "2", "3", "4", "5"], default="1")

        if secim == "1":
            console.print(
                "[dim]Formatlar: ip:port | [ipv6]:port | user:pass@ip:port | ip:port:user:pass | socks5://user:pass@ip:port[/dim]"
            )
            p = Prompt.ask("Proxy gir")
            if cfg.check_anonymity and real_ip is None:
                real_ip = _prepare_real_ip(cfg)
            engine = ProxyEngine(cfg, real_ip=real_ip)
            with console.status("[bold yellow]Test ediliyor...[/bold yellow]", spinner="dots"):
                res = engine.check_single(p)
            last_results = [res]
            last_duration = 0.0
            render_single_detail(res)
            if res.ok or res.http_only:
                _prompt_save_and_export([res], cfg, 0.0)

        elif secim == "2":
            files = _discover_proxy_files()
            if files:
                console.print("[dim]Bulunan dosyalar: " + ", ".join(f.name for f in files) + "[/dim]")
            entered = Prompt.ask("Dosya yolu", default=cfg.default_input_file).strip().strip('"')
            path = Path(entered)
            if not path.exists():
                console.print(f"[bold red]Hata:[/bold red] [yellow]{rich_escape(str(path))}[/yellow] bulunamadı.\n")
                continue
            try:
                raw_lines = ProxyParser.load_file(path)
            except Exception as exc:
                console.print(f"[bold red]Dosya okuma hatası:[/bold red] {exc}\n")
                continue

            unique_lines, dupes = ProxyParser.deduplicate(
                raw_lines,
                ignore_scheme=cfg.auto_protocol,
                socks_dns_remote=cfg.socks_dns_remote,
            )
            if not unique_lines:
                console.print("[bold red]Hata:[/bold red] Dosyada test edilecek geçerli satır yok.\n")
                continue
            if dupes:
                console.print(f"[dim]{dupes} kopya kayıt elendi; {len(unique_lines)} benzersiz proxy test edilecek.[/dim]")

            if cfg.check_anonymity and real_ip is None:
                real_ip = _prepare_real_ip(cfg)

            results, duration = run_batch(unique_lines, cfg, real_ip=real_ip)
            filtered = apply_filters(results, cfg)
            last_results = filtered
            last_duration = duration
            render_results_table(filtered, cfg, duration_sec=duration)
            _prompt_save_and_export(filtered, cfg, duration)

        elif secim == "3":
            if not last_results:
                console.print("[yellow]Henüz çalıştırılmış bir test yok.[/yellow]\n")
                continue
            console.print("[1] Tabloyu Yeniden Göster  [2] Dışa Aktar  [3] Hatalıları Yeniden Test Et  [0] Geri")
            sub = Prompt.ask("Seçim", choices=["0", "1", "2", "3"], default="1")
            if sub == "1":
                render_results_table(last_results, cfg, duration_sec=last_duration)
            elif sub == "2":
                _prompt_save_and_export(last_results, cfg, last_duration)
            elif sub == "3":
                failed_lines = list(dict.fromkeys(r.raw for r in last_results if not r.ok and not r.ip_leaked))
                if not failed_lines:
                    console.print("[green]Yeniden test edilecek hatalı proxy yok.[/green]\n")
                    continue
                console.print(f"[cyan]{len(failed_lines)} hatalı proxy yeniden test ediliyor...[/cyan]")
                re_res, re_dur = run_batch(failed_lines, cfg, real_ip=real_ip)
                kept = [r for r in last_results if r.ok or r.ip_leaked]
                last_results = apply_filters(kept + re_res, cfg)
                last_duration = re_dur
                render_results_table(last_results, cfg, duration_sec=re_dur)
                _prompt_save_and_export(last_results, cfg, re_dur)

        elif secim == "4":
            _settings_menu(cfg)
            if not cfg.check_anonymity:
                real_ip = None

        elif secim == "5":
            break

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"Proxy Test Aracı v{VERSION} (argümansız çalıştırılırsa etkileşimli menü açılır)"
    )
    p.add_argument("-f", "--file", help="Proxy dosyası (.txt, .csv, .json)")
    p.add_argument("-s", "--single", help="Tek proxy test et")
    p.add_argument("--stdin", action="store_true", help="Proxy listesini stdin'den oku")
    p.add_argument("-w", "--workers", type=int, help="Eşzamanlı worker sayısı (1-200)")
    p.add_argument("-t", "--timeout", type=float, help="Timeout saniye")
    p.add_argument("--retries", type=int, help="Retry sayısı (0-5)")
    p.add_argument("--auto-protocol", action="store_true", help="Şemasız proxy'lerde http/socks5h/socks4a dene")
    p.add_argument("--no-tunnel", action="store_true", help="HTTPS tünel zorunluluğunu kapat")
    p.add_argument("--no-anonymity", action="store_true", help="Anonimlik/IP sızıntısı kontrolünü kapat")
    p.add_argument("--speed", action="store_true", help="Hız testi yap (Cloudflare)")
    p.add_argument("--speed-bytes", type=int, help="Hız testi indirme boyutu (byte)")
    p.add_argument("--insecure", action="store_true", help="SSL sertifika doğrulamasını kapat")
    p.add_argument("--target", help="Hedef URL testi")
    p.add_argument("--expect-status", help="Beklenen HTTP kod aralığı (örn 200-399 veya 200,204)")
    p.add_argument("--keyword", help="Hedef sayfada aranacak kelime")
    p.add_argument("--require-target", action="store_true", help="Hedef başarısızsa proxy hatalı sayılsın")
    p.add_argument("--country", help="Ülke filtresi (örn TR,DE,US)")
    p.add_argument("--max-ping", type=int, help="Maksimum ping filtresi (ms)")
    p.add_argument("--export", help="Otomatik çıktı formatları: txt,csv,json,html")
    p.add_argument("--colon-export", action="store_true", help="TXT çıktısını host:port:user:pass formatında yaz")
    p.add_argument("--mask-auth", action="store_true", help="Raporlarda şifreleri maskele")
    p.add_argument("--output-dir", help="Rapor çıktı klasörü")
    p.add_argument("--show-all", action="store_true", help="Terminalde tüm satırları göster")
    p.add_argument("--no-save", action="store_true", help="Otomatik dosya kaydını kapat")
    return p


def main() -> int:
    cfg = ConfigManager.load()

    if len(sys.argv) == 1:
        interactive_main(cfg)
        return 0

    args = build_arg_parser().parse_args()

    if args.workers is not None:
        cfg.workers = args.workers
    if args.timeout is not None:
        cfg.timeout = args.timeout
    if args.retries is not None:
        cfg.retries = args.retries
    if args.auto_protocol:
        cfg.auto_protocol = True
    if args.no_tunnel:
        cfg.require_tunnel = False
    if args.no_anonymity:
        cfg.check_anonymity = False
    if args.speed:
        cfg.check_speed = True
    if args.speed_bytes is not None:
        cfg.speed_bytes = args.speed_bytes
    if args.insecure:
        cfg.verify_ssl = False
    if args.target is not None:
        t = args.target.strip()
        cfg.target_url = t if t.startswith(("http://", "https://")) or not t else f"https://{t}"
    if args.expect_status is not None:
        cfg.target_expected_status = args.expect_status
    if args.keyword is not None:
        cfg.target_keyword = args.keyword
    if args.require_target:
        cfg.require_target_ok = True
    if args.country is not None:
        cfg.country_filter = args.country.upper()
    if args.max_ping is not None:
        cfg.max_ping_filter_ms = args.max_ping
    if args.export is not None:
        cfg.export_formats = [x.strip().lower() for x in args.export.split(",") if x.strip()]
    if args.colon_export:
        cfg.export_colon_txt = True
    if args.mask_auth:
        cfg.mask_auth_in_report = True
    if args.output_dir is not None:
        cfg.output_dir = args.output_dir
    if args.show_all:
        cfg.show_all_rows = True
    cfg.sanitize()

    real_ip = _prepare_real_ip(cfg)

    if args.single:
        engine = ProxyEngine(cfg, real_ip=real_ip)
        res = engine.check_single(args.single)
        render_single_detail(res)
        if not args.no_save and (res.ok or res.http_only):
            ReportExporter.export([res], cfg)
        return 0 if res.ok else 1

    raw_lines: list[str] = []
    if args.stdin:
        raw_lines = [ln.strip() for ln in sys.stdin if ln.strip() and not ln.strip().startswith("#")]
    elif args.file:
        p = Path(args.file)
        if not p.exists():
            console.print(f"[bold red]Hata:[/bold red] {rich_escape(str(p))} bulunamadı.")
            return 2
        raw_lines = ProxyParser.load_file(p)
    else:
        console.print("[yellow]--file, --single veya --stdin belirtmelisiniz (menü için argümansız çalıştırın).[/yellow]")
        return 2

    unique_lines, dupes = ProxyParser.deduplicate(
        raw_lines,
        ignore_scheme=cfg.auto_protocol,
        socks_dns_remote=cfg.socks_dns_remote,
    )
    if not unique_lines:
        console.print("[bold red]Test edilecek geçerli proxy satırı yok.[/bold red]")
        return 2
    if dupes:
        console.print(f"[dim]{dupes} kopya kayıt elendi; {len(unique_lines)} benzersiz proxy test ediliyor.[/dim]")

    results, duration = run_batch(unique_lines, cfg, real_ip=real_ip)
    filtered = apply_filters(results, cfg)
    render_results_table(filtered, cfg, duration_sec=duration)

    if not args.no_save:
        created = ReportExporter.export(filtered, cfg, duration_sec=duration)
        if created:
            console.print("[green]Raporlar kaydedildi:[/green] " + ", ".join(str(p) for p in created))

    return 0 if any(r.ok for r in filtered) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        console.print("\n[dim]Çıkış yapıldı.[/dim]")
        sys.exit(130)
