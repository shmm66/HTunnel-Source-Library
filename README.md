# HTunnel Source Library

Public, automatically refreshed source library for the HTunnel Android client.

**Repository:** https://github.com/shmm66/HTunnel-Source-Library

## Client feed endpoints

Use these unauthenticated HTTPS URLs in HTunnel:

| Feed | Raw URL |
|---|---|
| Combined Xray subscription (fresh + retained fallback) | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/all.txt |
| Newly collected Xray candidates | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/fresh.txt |
| Retained Xray fallback candidates | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/fallback.txt |
| Structured Xray pool | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/pool.json |
| Xray collector/source report | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/status.json |
| **Telegram MTProto proxies verified in the latest run** | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/telegram-proxies.json |
| **Copy-ready Telegram proxy links (one per line)** | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/telegram-proxies.txt |
| Recently verified Telegram proxies (may be stale) | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/telegram-proxies-recent.json |
| Telegram MTProto test/source status | https://raw.githubusercontent.com/shmm66/HTunnel-Source-Library/main/feeds/telegram-proxies-status.json |

Telegram proxy JSON entries provide:
- `link`: an HTTPS `https://t.me/proxy?server=...&port=...&secret=...` link that can be copied or opened in Telegram.
- `deep_link`: the equivalent `tg://proxy?... ` link.
- `status`: `verified` only when the latest runner-side MTProto test passed.
- `checked_at`, `rtt_ms`, and the source IDs.

For the HTunnel Android UI, tapping a proxy row should copy the entry's `link` value to the clipboard. A separate open action may launch that same HTTPS URI with Android `ACTION_VIEW`; Telegram handles the import/connection confirmation. The feed itself does not install or activate anything on the user's device.

## Automatic collection

GitHub Actions runs on a best-effort 30-minute UTC schedule and can also be started manually from **Actions → Update public feeds → Run workflow**. GitHub may delay scheduled jobs during busy periods, so this is not a real-time availability guarantee.

The workflow:
1. Fetches approved public GitHub raw feeds and public Telegram channel previews.
2. Collects and syntax-checks VLESS, VMess, Trojan, Shadowsocks, and Hysteria2 links for the Xray feed.
3. Separately collects MTProto links from public lists and channels.
4. Independently tests Telegram proxies with a real MTProto obfuscated2 handshake, unauthenticated `req_pq_multi`, and valid `resPQ` response.
5. Publishes only MTProto links that passed the latest handshake in `telegram-proxies.txt` / `telegram-proxies.json`.
6. Keeps a separate recent-history feed; older checks are explicitly marked as not retested.

No personal GitHub API token, Telegram account, phone number, or bot token is needed. GitHub Actions uses repository-scoped `GITHUB_TOKEN` permissions to commit generated feeds.

## Status meaning

- Xray `syntax_valid: true` means an entry passed static format/policy checks; it is not a connectivity test.
- Xray `state: fresh` means observed in the latest collection pass; `fallback` means previously seen and retained.
- Telegram `status: verified` means a real protocol check succeeded from the GitHub Actions runner at `checked_at`.
- Telegram `recently_verified_not_retested` means it passed a prior check within the recent-retention window but did not pass a new check in the current run.
- The user's network may block a proxy that works from a GitHub runner. HTunnel should allow users to refresh/retest locally.

## Sources and protocol separation

Xray sources are declared in `sources.json`. Telegram MTProto sources and public channel names are declared separately in `telegram_proxy_sources.json`.

MTProto links are intentionally excluded from Xray feeds. Likewise, VLESS/VMess/Trojan/SS/Hysteria2 links are not Telegram MTProto proxies. SOCKS5 and HTTP proxy lists are not accepted as MTProto entries.

The Telegram checker dependency is `alimghmi/mtproxychecker`, pinned to commit `80224c93c47242575107c83eb603d675e49226e8`; its repository declares an MIT license. It verifies a live MTProto relay response without logging in to a Telegram account.

## Safety and privacy

Telegram's official documentation says an MTProxy requires server, port, and secret, and recommends using proxies from sources the user trusts. A successful protocol handshake verifies only that the proxy relayed to Telegram at test time; it does not certify its operator. Public proxy operators can observe connection metadata and may promote a channel in Telegram. Do not use unknown public proxies for sensitive activity.

There is no guarantee that a free public proxy remains online, unblocked, fast, or trustworthy. An automated test from the GitHub runner cannot certify access from every country, ISP, device, or moment. Keep the device-side test in HTunnel and show the last test time.

## Add or remove sources

Edit `sources.json` or `telegram_proxy_sources.json`. The collector accepts only HTTPS source hosts `raw.githubusercontent.com` and `t.me` by default. Review source changes carefully. Do not add private subscriptions, private Telegram groups, account credentials, or personal proxy secrets.

## Local validation

Requires Python 3.10+. Xray collection uses only the standard library. Telegram handshake checks use the pinned MIT-licensed checker dependency.

```sh
python -m pip install "git+https://github.com/alimghmi/mtproxychecker.git@80224c93c47242575107c83eb603d675e49226e8"
python -m unittest discover -s tests -v
python collector.py
python telegram_proxy_collector.py
```

## Initial upstream sources

- https://github.com/0xRadikal/Free-v2ray-Configs
- https://github.com/chaishpish/free_server_v2ray
- https://github.com/V2RayRoot/V2RayConfig
- https://github.com/iampedii/whitedns-sub
- https://github.com/4n0nymou3/multi-proxy-config-fetcher
- https://github.com/iwizard7/MTProxy_list
- https://github.com/tgmtproxy/telegram-mtproto-proxy-list
- https://github.com/tgmtproxy/mtproxy
- Public channels: @mtproxies, @mtp4tg, @TelMTProto, @Raydikalx

Upstream projects and proxy operators are independent of HTunnel. Their availability, privacy practices, licensing, and safety are not endorsed by this repository.
