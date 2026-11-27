#!/usr/bin/env python3
"""Build public, syntax-screened Xray subscription feeds for HTunnel.

This collector does not connect to proxy endpoints. A published item is
syntax-valid and source-seen, not guaranteed reachable, private, or safe.
Only public HTTPS source pages and feeds listed in sources.json are fetched.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import json
import re
import sys
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
SOURCE_FILE = ROOT / "sources.json"
FEEDS_DIR = ROOT / "feeds"
MAX_BYTES = 3 * 1024 * 1024
MAX_AGE_DAYS = 30
MAX_ITEMS = 2000
USER_AGENT = "HTunnel-Source-Library/1.0 (+https://github.com/shmm66/HTunnel-Source-Library)"
ALLOWED_HOSTS = {"raw.githubusercontent.com", "t.me"}
URI_RE = re.compile(r"(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>\"']+")
UUID_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
PROTOCOLS = ("vless", "vmess", "trojan", "ss", "hysteria2")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def host_allowed(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return host in ALLOWED_HOSTS


def fetch_text(url: str, timeout: int = 18) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not host_allowed(parsed.hostname or ""):
        raise ValueError("Source URL must use HTTPS and an approved public host")
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/plain,text/html,*/*"})
    with urlopen(request, timeout=timeout) as response:
        final = urlsplit(response.geturl())
        if final.scheme != "https" or not host_allowed(final.hostname or ""):
            raise ValueError("Redirected outside the approved HTTPS hosts")
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Source exceeds the 3 MiB size limit")
        charset = response.headers.get_content_charset() or "utf-8"
    return data.decode(charset, errors="replace")


class TelegramTextExtractor(HTMLParser):
    """Extract visible message text and config links from t.me/s pages."""
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.message_depth = 0
        self.parts: list[str] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "div" and "tgme_widget_message_text" in (values.get("class") or ""):
            self.message_depth = 1
        elif self.message_depth and tag == "div":
            self.message_depth += 1
        if tag == "a":
            href = values.get("href") or ""
            if href.lower().startswith(("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://")):
                self.hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        if self.message_depth and tag == "div":
            self.message_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.message_depth:
            self.parts.append(data)


def decode_subscription(text: str, encoding: str = "auto") -> str:
    if encoding == "plain":
        return text
    compact = re.sub(r"\s+", "", text)
    if encoding == "base64" or (len(compact) >= 32 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact or "")):
        try:
            padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
            if URI_RE.search(decoded):
                return decoded
        except (binascii.Error, ValueError, UnicodeError):
            if encoding == "base64":
                raise ValueError("Base64 subscription could not be decoded")
    if encoding == "base64":
        raise ValueError("Base64 subscription contains no supported URI entries")
    return text


def extract_uris(text: str) -> list[str]:
    cleaned = html.unescape(text).replace("\\/", "/")
    found: list[str] = []
    for match in URI_RE.finditer(cleaned):
        item = match.group(0).rstrip(".,;!)]}>")
        if item and item not in found:
            found.append(item)
    return found


def get_host_port(authority: str) -> tuple[str, int] | None:
    try:
        parsed = urlsplit("//" + authority)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return None
    if not host or port is None or not (1 <= port <= 65535):
        return None
    if len(host) > 253 or any(ch.isspace() for ch in host):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            return None
    except ValueError:
        # A domain name, not an IP literal.
        if not re.fullmatch(r"(?i)(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
            return None
        if ".." in host or host.startswith(".") or host.endswith("."):
            return None
    return host, port


def truthy(value: Any) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def insecure_flag(params: dict[str, Any]) -> bool:
    return any(truthy(params.get(key, "")) for key in ("allowInsecure", "allow_insecure", "insecure", "skip-cert-verify", "skip_cert_verify"))


def decode_vmess(uri: str) -> dict[str, Any] | None:
    payload = uri[len("vmess://"):].split("#", 1)[0].strip()
    try:
        padded = payload + ("=" * ((4 - len(payload) % 4) % 4))
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        host = str(data.get("add") or data.get("address") or "")
        try:
            port = int(data.get("port"))
        except (TypeError, ValueError):
            return None
        if not get_host_port(f"{host}:{port}") or not UUID_RE.fullmatch(str(data.get("id") or "")):
            return None
        tls = str(data.get("tls") or "").lower()
        if tls not in {"tls", "reality"}:
            return None
        if truthy(data.get("allowInsecure", False)) or truthy(data.get("skip-cert-verify", False)):
            return None
        return {"host": host, "port": port, "security": tls}
    except (ValueError, TypeError, UnicodeError, binascii.Error, json.JSONDecodeError):
        return None


def parse_config(uri: str) -> dict[str, Any] | None:
    uri = uri.strip().replace("&amp;", "&")
    if not uri:
        return None
    try:
        parsed = urlsplit(uri)
        scheme = parsed.scheme.lower()
        if scheme == "hy2":
            scheme = "hysteria2"
        if scheme not in PROTOCOLS:
            return None
        if scheme == "vmess":
            endpoint = decode_vmess(uri)
            if not endpoint:
                return None
            return {"protocol": scheme, **endpoint}

        params = {key: values[-1] for key, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        if insecure_flag(params):
            return None

        if scheme == "ss":
            # SIP002 form, or legacy base64(method:password@host:port).
            netloc = parsed.netloc
            host = parsed.hostname
            port = parsed.port
            method = unquote(parsed.username or "")
            if host is None or port is None:
                raw = unquote(netloc.split("#", 1)[0])
                try:
                    padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
                    decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
                    credentials, endpoint_text = decoded.rsplit("@", 1)
                    method = credentials.split(":", 1)[0]
                    endpoint = get_host_port(endpoint_text)
                    if not endpoint:
                        return None
                    host, port = endpoint
                except (ValueError, UnicodeError, binascii.Error):
                    return None
            else:
                if not method:
                    try:
                        raw = unquote(parsed.netloc.split("@", 1)[0])
                        padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
                        decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
                        method = decoded.split(":", 1)[0]
                    except (ValueError, UnicodeError, binascii.Error):
                        return None
                if not get_host_port(f"{host}:{port}"):
                    return None
            if not method or method.lower() in {"none", "plain"}:
                return None
            return {"protocol": scheme, "host": host, "port": port, "security": "cipher"}

        host = parsed.hostname or ""
        try:
            port = parsed.port
        except ValueError:
            return None
        if not get_host_port(f"{host}:{port}") if port is not None else True:
            return None
        username = unquote(parsed.username or "")
        if scheme == "vless":
            if not UUID_RE.fullmatch(username):
                return None
            security = str(params.get("security") or "").lower()
            if security not in {"tls", "reality"}:
                return None
        elif scheme == "trojan":
            if not username:
                return None
            security = str(params.get("security") or "tls").lower()
            if security not in {"tls", "reality"}:
                return None
        elif scheme == "hysteria2":
            if not username and not parsed.password:
                return None
            security = str(params.get("security") or "tls").lower()
            if security == "none":
                return None
        else:
            return None
        return {"protocol": scheme, "host": host, "port": port, "security": security}
    except (ValueError, TypeError):
        return None


def fingerprint(uri: str) -> str:
    canonical = uri.split("#", 1)[0].strip()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def collect_source(source: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    source_id = str(source.get("id") or "unnamed")
    url = str(source.get("url") or "")
    started = time.monotonic()
    try:
        body = fetch_text(url)
        if source.get("kind") == "telegram":
            parser = TelegramTextExtractor()
            parser.feed(body)
            body = "\n".join(parser.parts + parser.hrefs)
        body = decode_subscription(body, str(source.get("encoding") or "auto"))
        candidates = extract_uris(body)
        valid = []
        for item in candidates:
            parsed = parse_config(item)
            if parsed:
                valid.append(item)
        return valid, {
            "id": source_id, "kind": source.get("kind", "raw"), "ok": True,
            "found": len(candidates), "accepted": len(valid),
            "elapsed_ms": int((time.monotonic() - started) * 1000)
        }
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
        return [], {
            "id": source_id, "kind": source.get("kind", "raw"), "ok": False,
            "accepted": 0, "error": str(exc)[:240],
            "elapsed_ms": int((time.monotonic() - started) * 1000)
        }


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def main() -> int:
    config = load_json(SOURCE_FILE, {})
    sources = config.get("raw_sources", [])
    for channel in config.get("telegram_channels", []):
        name = str(channel).strip().lstrip("@")
        if re.fullmatch(r"[A-Za-z0-9_]{5,32}", name):
            sources.append({"id": "telegram-" + name.lower(), "kind": "telegram", "url": "https://t.me/s/" + name, "encoding": "plain", "trust": "community"})
    prior_doc = load_json(FEEDS_DIR / "pool.json", {})
    prior_items = prior_doc.get("configs", []) if isinstance(prior_doc, dict) else []
    prior = {item.get("fingerprint"): item for item in prior_items if isinstance(item, dict) and item.get("fingerprint")}
    now = utc_now()
    now_text = iso(now)
    fresh: dict[str, dict[str, Any]] = {}
    source_results: list[dict[str, Any]] = []

    for source in sources:
        items, result = collect_source(source)
        source_results.append(result)
        for uri in items:
            parsed = parse_config(uri)
            if not parsed:
                continue
            key = fingerprint(uri)
            old = fresh.get(key) or prior.get(key) or {}
            source_ids = set(old.get("source_ids") or [])
            source_ids.add(str(source.get("id") or "unknown"))
            fresh[key] = {
                "fingerprint": key,
                "uri": uri,
                "protocol": parsed["protocol"],
                "host": parsed["host"],
                "port": parsed["port"],
                "security": parsed["security"],
                "source_ids": sorted(source_ids),
                "first_seen": old.get("first_seen") or now_text,
                "last_seen": now_text,
                "state": "fresh",
                "reachability": "not_tested",
                "syntax_valid": True
            }

    merged = dict(fresh)
    cutoff = now.timestamp() - MAX_AGE_DAYS * 86400
    for key, item in prior.items():
        if key in merged:
            continue
        last_seen = parse_time(item.get("last_seen"))
        if last_seen and last_seen.timestamp() >= cutoff:
            preserved = dict(item)
            preserved["state"] = "fallback"
            preserved["reachability"] = "not_tested"
            merged[key] = preserved

    if not merged:
        raise RuntimeError("No valid candidates and no last-seen fallback. Refusing to publish an empty feed.")

    configs = sorted(
        merged.values(),
        key=lambda item: (item.get("state") != "fresh", item.get("protocol", ""), item.get("fingerprint", ""))
    )[:MAX_ITEMS]
    fresh_items = [item for item in configs if item.get("state") == "fresh"]
    fallback_items = [item for item in configs if item.get("state") == "fallback"]

    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    write_text(FEEDS_DIR / "all.txt", "\n".join(item["uri"] for item in configs) + "\n")
    write_text(FEEDS_DIR / "fresh.txt", "\n".join(item["uri"] for item in fresh_items) + ("\n" if fresh_items else ""))
    write_text(FEEDS_DIR / "fallback.txt", "\n".join(item["uri"] for item in fallback_items) + ("\n" if fallback_items else ""))
    for protocol in PROTOCOLS:
        group = [item["uri"] for item in configs if item.get("protocol") == protocol]
        write_text(FEEDS_DIR / (protocol + ".txt"), "\n".join(group) + ("\n" if group else ""))

    pool = {
        "schema_version": 1,
        "generated_at": now_text,
        "policy": "Syntax-screened public candidates; no device-side or runner-side reachability guarantee.",
        "counts": {"total": len(configs), "fresh": len(fresh_items), "fallback": len(fallback_items)},
        "configs": configs
    }
    status = {
        "schema_version": 1,
        "generated_at": now_text,
        "repository": "https://github.com/shmm66/HTunnel-Source-Library",
        "schedule": "best-effort every 30 minutes (UTC)",
        "source_count": len(source_results),
        "successful_sources": sum(1 for item in source_results if item.get("ok")),
        "failed_sources": sum(1 for item in source_results if not item.get("ok")),
        "candidate_counts": pool["counts"],
        "reachability_tested": False,
        "source_results": source_results
    }
    write_text(FEEDS_DIR / "pool.json", json.dumps(pool, ensure_ascii=False, indent=2) + "\n")
    write_text(FEEDS_DIR / "status.json", json.dumps(status, ensure_ascii=False, indent=2) + "\n")

    print(json.dumps({
        "ok": True,
        "generated_at": now_text,
        "sources": len(source_results),
        "successful_sources": status["successful_sources"],
        "failed_sources": status["failed_sources"],
        "counts": pool["counts"],
        "reachability_tested": False
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
