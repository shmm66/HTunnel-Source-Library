#!/usr/bin/env python3
"""Collect and independently verify public Telegram MTProxy links.

A passing result means a real unauthenticated MTProto relay check reached a
valid resPQ response from this GitHub Actions runner at the recorded time.
It does not certify the proxy operator or guarantee reachability from a user's
carrier, country, phone, or later time.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import html
import ipaddress
import json
import re
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "telegram_proxy_sources.json"
FEEDS_DIR = ROOT / "feeds"
MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_CANDIDATES_PER_RUN = 300
WORKERS = 10
CONNECT_TIMEOUT = 2.5
RESPONSE_TIMEOUT = 3.0
RECENT_HOURS = 24
ALLOWED_SOURCE_HOSTS = {"raw.githubusercontent.com", "t.me", "iwizard7.github.io"}
LINK_RE = re.compile(r"(?i)(?:https?://t\.me/proxy|tg://proxy)\?[^\s<>\"']+")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    return (value or utc_now()).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8", newline="\n")


def fetch_source(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() not in ALLOWED_SOURCE_HOSTS:
        raise ValueError("Source must use HTTPS on an approved public host")
    request = Request(
        url,
        headers={
            "User-Agent": "HTunnel-Telegram-Proxy-Library/1.0",
            "Accept": "text/plain,text/html,*/*",
        },
    )
    with urlopen(request, timeout=20) as response:
        final = urlsplit(response.geturl())
        if final.scheme != "https" or (final.hostname or "").lower() not in ALLOWED_SOURCE_HOSTS:
            raise ValueError("Source redirected outside the approved hosts")
        body = response.read(MAX_SOURCE_BYTES + 1)
        if len(body) > MAX_SOURCE_BYTES:
            raise ValueError("Source exceeded the size limit")
        charset = response.headers.get_content_charset() or "utf-8"
    return body.decode(charset, errors="replace")


def extract_links(content: str) -> list[str]:
    content = html.unescape(content).replace("\\/", "/")
    found: list[str] = []
    for match in LINK_RE.finditer(content):
        link = match.group(0).rstrip(".,;!)]}>")
        if link not in found:
            found.append(link)
    return found


def parse_query_preserve_plus(url: str) -> dict[str, str]:
    query = urlsplit(url).query
    values: dict[str, str] = {}
    for part in query.split("&"):
        if not part:
            continue
        key, separator, value = part.partition("=")
        values[unquote(key)] = unquote(value if separator else "")
    return values


def valid_server_name(server: str) -> bool:
    server = server.strip().rstrip(".")
    if not server or len(server) > 253 or any(ch.isspace() for ch in server):
        return False
    try:
        ip = ipaddress.ip_address(server)
        return ip.is_global
    except ValueError:
        try:
            ascii_name = server.encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if len(ascii_name) > 253:
            return False
        labels = ascii_name.split(".")
        if len(labels) < 2:
            return False
        return all(
            1 <= len(label) <= 63
            and re.fullmatch(r"(?i)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )


def valid_secret(secret: str) -> bool:
    secret = secret.strip()
    if not secret or len(secret) > 512:
        return False
    try:
        raw = bytes.fromhex(secret)
        if len(raw) >= 16:
            if secret.lower().startswith(("ee", "dd")):
                return len(raw) >= 17
            return len(raw) >= 16
    except ValueError:
        pass
    try:
        import base64
        token = secret.replace("-", "+").replace("_", "/")
        token += "=" * ((4 - len(token) % 4) % 4)
        raw = base64.b64decode(token, validate=False)
        return len(raw) >= 16
    except Exception:
        return False


def normalize_proxy_link(raw: str) -> dict | None:
    raw = html.unescape(raw.strip()).rstrip(".,;!)]}>")
    try:
        parts = urlsplit(raw)
        if parts.scheme.lower() == "tg":
            if parts.netloc.lower() != "proxy":
                return None
        elif parts.scheme.lower() in {"http", "https"}:
            if (parts.hostname or "").lower() != "t.me" or parts.path.rstrip("/") != "/proxy":
                return None
        else:
            return None

        query = parse_query_preserve_plus(raw)
        server = query.get("server", "").strip().rstrip(".")
        port_raw = query.get("port", "").strip()
        secret = query.get("secret", "").strip()
        if not valid_server_name(server) or not valid_secret(secret):
            return None
        try:
            port = int(port_raw)
        except ValueError:
            return None
        if not 1 <= port <= 65535:
            return None

        params = urlencode(
            {"server": server, "port": str(port), "secret": secret},
            quote_via=quote,
            safe="",
        )
        https_link = "https://t.me/proxy?" + params
        deep_link = "tg://proxy?" + params
        key = hashlib.sha256(
            f"{server.lower()}|{port}|{secret.lower()}".encode("utf-8")
        ).hexdigest()
        return {
            "id": key,
            "server": server,
            "port": port,
            "secret": secret,
            "link": https_link,
            "deep_link": deep_link,
        }
    except (ValueError, UnicodeError):
        return None


def collect_candidates(config: dict) -> tuple[list[dict], list[dict]]:
    source_groups: list[tuple[str, list[dict]]] = []
    source_results: list[dict] = []
    sources = list(config.get("raw_sources", []))
    sources.extend(
        {
            "id": "telegram-" + str(channel).strip().lstrip("@").lower(),
            "kind": "telegram",
            "url": "https://t.me/s/" + str(channel).strip().lstrip("@"),
        }
        for channel in config.get("telegram_channels", [])
    )

    for source in sources:
        source_id = str(source.get("id") or "unknown")
        started = time.monotonic()
        try:
            body = fetch_source(str(source.get("url") or ""))
            links = extract_links(body)
            group: list[dict] = []
            for link in links:
                item = normalize_proxy_link(link)
                if item:
                    item["source_ids"] = [source_id]
                    group.append(item)
            source_groups.append((source_id, group))
            source_results.append(
                {
                    "id": source_id,
                    "ok": True,
                    "links_found": len(links),
                    "valid_candidates": len(group),
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                }
            )
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            source_results.append(
                {
                    "id": source_id,
                    "ok": False,
                    "valid_candidates": 0,
                    "error": str(exc)[:180],
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                }
            )

    # Interleave sources so that one large feed cannot starve all other sources.
    by_id: dict[str, dict] = {}
    ordered: list[dict] = []
    max_len = max((len(group) for _, group in source_groups), default=0)
    for index in range(max_len):
        for _, group in source_groups:
            if index >= len(group):
                continue
            item = group[index]
            old = by_id.get(item["id"])
            if old:
                old["source_ids"] = sorted(set(old["source_ids"]) | set(item["source_ids"]))
                continue
            by_id[item["id"]] = item
            ordered.append(item)
            if len(ordered) >= MAX_CANDIDATES_PER_RUN:
                return ordered, source_results
    return ordered, source_results


def has_only_public_dns(server: str, port: int) -> bool:
    try:
        ip = ipaddress.ip_address(server)
        return ip.is_global
    except ValueError:
        pass

    try:
        rows = socket.getaddrinfo(server, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addresses = {row[4][0].split("%", 1)[0] for row in rows}
    if not addresses:
        return False
    try:
        # Reject a domain if any returned address is private, loopback, link-local,
        # multicast, reserved, or otherwise non-public. The checker resolves again,
        # so this is defense-in-depth rather than an absolute DNS pin.
        return all(ipaddress.ip_address(address).is_global for address in addresses)
    except ValueError:
        return False


def check_one(item: dict) -> dict:
    if not has_only_public_dns(item["server"], item["port"]):
        return {"id": item["id"], "ok": False, "error_code": "NON_PUBLIC_OR_UNRESOLVED_DNS"}
    try:
        from mtproxy_checker import CheckOptions, check_proxy

        options = CheckOptions(
            connect_timeout=CONNECT_TIMEOUT,
            response_timeout=RESPONSE_TIMEOUT,
        )
        result = check_proxy(item["link"], options)
        if result.ok:
            return {
                "id": item["id"],
                "ok": True,
                "rtt_ms": round(float(result.rtt_ms or 0), 1),
                "dc": result.dc,
                "mode": str(getattr(result.mode, "value", result.mode) or ""),
            }
        code = getattr(result.error_code, "value", result.error_code)
        return {"id": item["id"], "ok": False, "error_code": str(code or "CHECK_FAILED")}
    except Exception as exc:
        # Do not log endpoint credentials or arbitrary exception details.
        return {"id": item["id"], "ok": False, "error_code": type(exc).__name__}


def parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def main() -> int:
    config = load_json(CONFIG_PATH, {})
    candidates, source_results = collect_candidates(config)
    if not any(row.get("ok") for row in source_results):
        raise RuntimeError("All Telegram proxy sources failed; previous published feeds are left unchanged.")
    if not candidates:
        raise RuntimeError("No valid Telegram proxy candidates found; refusing to overwrite the existing list.")

    checked_at = iso()
    previous = load_json(FEEDS_DIR / "telegram-proxies.json", {})
    previous_items = previous.get("proxies", []) if isinstance(previous, dict) else []
    previous_by_id = {
        item.get("id"): item for item in previous_items
        if isinstance(item, dict) and item.get("id")
    }
    current_by_id = {item["id"]: item for item in candidates}
    results: list[dict] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as executor:
        future_map = {executor.submit(check_one, item): item for item in candidates}
        for future in concurrent.futures.as_completed(future_map):
            results.append(future.result())

    successful_ids = {row["id"]: row for row in results if row.get("ok")}
    working: list[dict] = []
    for key, outcome in successful_ids.items():
        item = dict(current_by_id[key])
        item.update(
            {
                "status": "verified",
                "verification": "mtproto_obfuscated2_req_pq_multi_resPQ",
                "checked_at": checked_at,
                "rtt_ms": outcome.get("rtt_ms"),
                "dc": outcome.get("dc"),
                "mode": outcome.get("mode"),
            }
        )
        working.append(item)
    working.sort(key=lambda item: (item.get("rtt_ms") is None, item.get("rtt_ms") or 999999, item["server"]))

    cutoff = utc_now().timestamp() - RECENT_HOURS * 3600
    recent_by_id = {item["id"]: item for item in working}
    for key, item in previous_by_id.items():
        if key in recent_by_id:
            continue
        last_checked = parse_timestamp(item.get("checked_at"))
        if last_checked and last_checked.timestamp() >= cutoff:
            stale = dict(item)
            stale["status"] = "recently_verified_not_retested"
            recent_by_id[key] = stale
    recent = sorted(
        recent_by_id.values(),
        key=lambda item: (item.get("status") != "verified", item.get("rtt_ms") is None, item.get("rtt_ms") or 999999),
    )

    FEEDS_DIR.mkdir(parents=True, exist_ok=True)
    write_text(
        FEEDS_DIR / "telegram-proxies.txt",
        "\n".join(item["link"] for item in working) + ("\n" if working else ""),
    )
    write_text(
        FEEDS_DIR / "telegram-proxies-recent.txt",
        "\n".join(item["link"] for item in recent) + ("\n" if recent else ""),
    )
    payload = {
        "schema_version": 1,
        "generated_at": checked_at,
        "verification": "MTProxy obfuscated2 handshake + MTProto req_pq_multi + valid resPQ",
        "tested_from": "GitHub Actions runner; not the HTunnel user's device/network",
        "count": len(working),
        "proxies": working,
    }
    recent_payload = {
        "schema_version": 1,
        "generated_at": checked_at,
        "note": "Entries marked recently_verified_not_retested are not confirmed by this run.",
        "count": len(recent),
        "proxies": recent,
    }
    status = {
        "schema_version": 1,
        "generated_at": checked_at,
        "sources_total": len(source_results),
        "sources_ok": sum(1 for row in source_results if row.get("ok")),
        "sources_failed": sum(1 for row in source_results if not row.get("ok")),
        "candidates": len(candidates),
        "tested": len(results),
        "verified_this_run": len(working),
        "failed_or_unresolved": len(results) - len(working),
        "recent_including_stale": len(recent),
        "checker": "alimghmi/mtproxychecker@80224c93c47242575107c83eb603d675e49226e8",
        "verification_scope": "runner-side MTProto handshake; user's own device/network must re-test",
        "source_results": source_results,
    }
    write_text(FEEDS_DIR / "telegram-proxies.json", json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    write_text(FEEDS_DIR / "telegram-proxies-recent.json", json.dumps(recent_payload, ensure_ascii=False, indent=2) + "\n")
    write_text(FEEDS_DIR / "telegram-proxies-status.json", json.dumps(status, ensure_ascii=False, indent=2) + "\n")

    print(
        json.dumps(
            {
                "ok": True,
                "sources_ok": status["sources_ok"],
                "sources_failed": status["sources_failed"],
                "candidates": len(candidates),
                "tested": len(results),
                "verified_this_run": len(working),
                "recent_including_stale": len(recent),
                "checked_at": checked_at,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
