# Changelog

## v1.10.0 (Plus line)

* **New `block_page_url` setting**: redirect (302) blocked visitors to a page of your own, for example a PHP page on another server, with its endpoint included. The plugin adds `ip`, `host`, `scenario` and `time` to the query string. When it is empty, nothing changes: `block_page_file`, then `block.html`, then the built-in page. Capture mode only.
* The URL is validated (`http`/`https`, a host, no credentials or fragment); an invalid one stops blocking until fixed, like any other setting. If the page is served by the same Zoraxy and host, the built-in page is shown instead of redirecting, so there is no loop.
* The UI shows the URL in the Blocking tile (read-only) and says when visitors are being redirected.

## v1.9.1 (Plus line)

* **CrowdSec insights panel reorganised** into three blocks: Decisions (with the total and the action as a label next to it), Activity (alerts and most triggered scenarios) and Health.
* **Bars show the share of the total** (with the percentage next to the count) instead of the size relative to the largest one, and **their colour follows how full they are**: blue when small, through green and amber, to red when one item holds most of the total.
* Each list shows its top 6 plus an "Others" row with the rest, so the cards keep the same height. The `crowdsecurity/` prefix is hidden (the full name is in the tooltip); other authors are shown in full.
* "Central API errors" is now a status line: green when there are none, a list of errors only when there are.
* Numbers use the same thousands separator everywhere (Spanish used to leave it out for 4-digit figures).

## v1.9.0 (Plus line)

* **The allowlist now lives in `config.yaml`** (new `allowlist` setting: IPs, CIDR ranges and DDNS host names), like every other setting. It could be lost or changed by mistake from the UI; now it is only edited in the file, and the UI panel shows it read-only (with what each host name resolves to). Restart the plugin to apply changes.
* An invalid entry (for example a range that would exempt everyone) is reported and blocking stays off until it is fixed, as with any other invalid setting.
* **Upgrading keeps your exceptions.** If an `allowlist.json` from an older version exists, its entries keep working, are marked in the UI and logged as a warning; copy them to `allowlist` in `config.yaml` and delete the file. The plugin never deletes it.
* The write endpoints `allow-add` and `allow-remove` are removed, and with them the CSRF check that only they needed: the plugin API is now read-only.

## v1.8.5 (Plus line)

* **AppSec panel figures always add up.** "Allowed" is now worked out as checked minus blocked minus could-not-check, instead of being counted separately. With the v1.8.4 calibration, "allowed" could end up equal to "checked" (for example 14,891 checked, 28 blocked, 14,891 allowed). A `stats.json` saved with a wrong "allowed" is corrected on start.
* Calibration and the CrowdSec-metric floor only raise "checked" and "blocked"; checked is never left below blocked plus could-not-check.

## v1.8.4 (Plus line)

* **Calibrate the AppSec totals.** Two optional settings, `appsec_baseline_checked` and `appsec_baseline_blocked` (default 0 = off), set a starting point for the AppSec panel. At start each total becomes the larger of the plugin's own count and the value you set, so restarting never adds it twice and a lower number never lowers a total. Use it to start from the real number of AppSec blocks your CrowdSec already has (for example from `cscli alerts list`). Blocked requests are also counted as checked.
* **"Checked" follows CrowdSec's own count.** While insights are on, the plugin raises its checked total to `cs_appsec_reqs_total` when CrowdSec reports more (checked every 30 seconds; it never lowers it). That metric restarts from zero when CrowdSec restarts, and it includes requests from any other client that uses the same AppSec.
* **Fix: statistics could be lost when the plugin stopped.** Two saves ran at shutdown and the second returned at once while the first was still writing, so the process could exit before `stats.json` was complete. A save now finishes before another one returns.
* No credentials were added: the plugin still only uses the bouncer key and CrowdSec's metrics.

## v1.8.3 (Plus line)

* **AppSec totals now survive a restart.** The AppSec panel counters (checked, allowed, blocked, failures, average time) are saved with the other statistics in `stats.json` and restored when the plugin starts. Until now they started from zero every time. They are kept in the file even while AppSec is switched off.
* **Blocks recorded before this version are partly recovered.** If `stats.json` has no AppSec totals yet, the "blocked" figure is rebuilt from the AppSec blocks still in the recent list. Older checked/allowed counts cannot be recovered.
* **Recent blocks list now keeps the last 150** (it was 100).
* **Overview strip:** it still uses CrowdSec's own AppSec metric first. When CrowdSec reports 0 blocks (some versions do not count in-band blocks) but the plugin has blocked requests, it shows the plugin's count, labelled "(plugin count)".

## v1.8.2 (Plus line)

* **The "Community list pulled" card no longer shows "never" by mistake.** Some CrowdSec versions leave the last-pull gauge (`cs_capi_last_pull_timestamp`) at 0 even though the community list is loaded. In that case the card now shows how many community-list (`CAPI`) decisions your CrowdSec has active (from `cs_active_decisions`), labelled "Community list · active in your CrowdSec", or "no data" if there is nothing to show. When CrowdSec does report the pull time, the card shows it as before.
* The number is what your CrowdSec applies now, not the size of the list at CrowdSec.

## v1.8.1 (Plus line)

* The plugin description shown in Zoraxy's store now presents this as the Plus (enhanced) edition and mentions AppSec, instead of "experimental line".
* The README introduces the repository as the Plus edition and includes the AppSec panel screenshot, plus refreshed Configuration and insights screenshots (fictional data only).
* No functional changes: the binary behaves exactly like v1.8.0.

## v1.8.0 (Plus line)

* **Optional AppSec (WAF) support, off by default.** New settings `appsec_enabled` (default `false`), `appsec_url` (default `http://127.0.0.1:7422`), `appsec_timeout` (default `500ms`) and `appsec_on_failure` (`allow` default, or `block`). While `appsec_enabled` is false the plugin works exactly as before and never contacts AppSec; its settings are not even validated.
* When on, a request with no ban from a non-exempt address is also checked by CrowdSec's AppSec. A match blocks it like a ban (block page or deny), recorded with scenario and origin `appsec`. If AppSec cannot answer, `appsec_on_failure` decides; after 5 failures in a row it is left alone for 15 seconds, at most 128 calls run at once, and `X-Crowdsec-Appsec-*` headers sent by visitors are never passed on.
* New AppSec panel in the UI (shown only while on) and an "AppSec (WAF)" tile in the Configuration card, in English and Spanish.
* Limits that come from Zoraxy: plugins do not receive the request body, so body rules cannot match; the challenge action is treated as a block.

## v1.7.0 (Plus line)

* **The plugin screen is available in English and Spanish.** New setting `language: en | es` in `config.yaml` (default `en`; anything else is rejected at start-up). It translates every label, table, message and the overview tiles. The Configuration card shows the language in a new "Interface and logs" tile, together with `log_level`.
* Not translated on purpose: the visitor block page (you own `block.html`), log lines, and the technical diagnostics CrowdSec or the network return (for example a connection error), which are shown as they come.

## v1.6.0 (Plus line)

* **New `overview` section in the CrowdSec insights panel:** the same six totals CrowdSec's own console shows, as a row of tiles at the top: remediation component API calls (with the number of bouncers), log processor alert sends (with API calls and heartbeats), AppSec requests (and blocked), allowlist hits (and allowed), parser events (and unparsed), and the percentage parsed with the average parsing time. All of it comes from CrowdSec's Prometheus metrics, which the panel already reads; no new request is made. AppSec shows 0 when it is not running.
* `insights_sections` accepts `overview`; an empty list (the default) shows it together with the other sections.

## v1.5.1 (Plus line)

* The Configuration card has a new look: four tiles (connection, blocking, client address, insights) with an icon and accent colour each, setting names in monospace, on/off switches, chips for lists, a "set" badge for the API key, and badges saying it is read-only and needs a restart. It adapts to light and dark themes and to phones.

## v1.5.0 (Plus line)

* **The whole configuration is written by hand in `config.yaml`; the UI no longer writes it.** The Configuration card shows every setting the plugin is using, read-only and under the name it has in the file. Change the file and restart the plugin (disable and enable it in Zoraxy).
* `POST /api/config` is gone (answers 405); `GET /api/config` and `/api/status` still report the configuration. The key is never returned.
* Removed the code that existed only to save from the UI (`Manager.Apply`, `PluginConfig.Save`, the live re-connection and the "poke" of the insights reader).
* The allowlist is still managed from the UI: it is stored in `allowlist.json`, not in `config.yaml`.

## v1.4.4 (Plus line)

* **Security hardening:** every request that changes something (`POST /api/config`, `allow-add`, `allow-remove`) must carry the `X-Zoraxy-Csrf` header that Zoraxy adds when it proxies the plugin UI; otherwise it is answered with 403 and nothing changes. A web page on another site can no longer drive the plugin API.
* `POST /api/config` no longer accepts the connection settings (`agent_url`, `api_key`, `lapi_*`, `insights_metrics_url`): they are edited by hand in `config.yaml`, so what runs in memory can no longer differ from the file. The UI never sent them.
* A decision that CrowdSec re-sends with the same ID but a type other than `ban` now lifts the old ban instead of leaving it in force.
* "Check an IP" gives the same verdict as the real request path even if the stream to CrowdSec is stopped (it used to say "would not block" while the cached bans were still enforced).
* Removed code that nothing used (`Manager.ZoraxyVersion`, `Cache.GetBan`) and moved a test-only helper into the tests. The README table now lists `insights_enabled`, `insights_refresh` and `insights_sections`.

## v1.4.3 (Plus line)

* The plugin is easier to tell apart from the stable one in Zoraxy: its description now starts with "PLUS (experimental line…)", and the UI title shows a "Plus" badge.

## v1.4.2 (Plus line)

* The connection settings (Local API address and key, TLS files, metrics address) are no longer editable in the UI: they are written by hand in `config.yaml` (restart the plugin after changing them). The Configuration panel shows what the plugin is using, read-only. Every other setting stays editable in the UI.
* A save from the UI now takes the connection settings from `config.yaml` as it is at that moment, so a value edited by hand can never be overwritten by the older ones the plugin started with.
* The onboarding message points to `config.yaml`.

## v1.4.1 (Plus line)

* UI: the result of "Save and apply" now appears right under the button (it used to show only at the top of the long page, out of sight), says "Not saved: <reason>" on failure, and the button is disabled while it saves.
* A configuration that cannot be saved from the UI is now also written to the plugin log (warning), with the reason.

## v1.4.0 (Plus line)

* New optional feature **CrowdSec insights**: the plugin reads CrowdSec's own Prometheus metrics endpoint (the `prometheus` section of CrowdSec's `config.yaml`, default `http://127.0.0.1:6060/metrics`) and shows genuine CrowdSec data in a new panel: active decisions by origin, action and scenario; alerts; the scenarios that triggered most; the bouncers and machines the Local API sees (requests, heartbeat); and when the Central API (community blocklist) was last pulled, with its errors.
* Off by default. Settings `insights_enabled`, `insights_metrics_url`, `insights_refresh` (at least 5s, default 30s) and `insights_sections` (`decisions`, `alerts`, `scenarios`, `lapi`, `capi`, `info`; empty = all), editable in the UI (Configuration > CrowdSec insights) or in `config.yaml`. Each section can be switched on or off on its own. While it is off nothing is requested.
* Read-only and outside the request path: one GET per interval in its own goroutine, 5 s timeout, 8 MiB cap, redirects are not followed, and error messages never include the configured address. CrowdSec exposes totals, not per-address data.
* If CrowdSec's metrics level is `aggregated` or a counter has not appeared yet, the panel says which sections have no data instead of showing zeros.

## Plus line

* Repository created as a copy of the stable fork at v1.3.6, with its own plugin ID, name, binary name (`zoraxycrowdsecbouncerplus`) and bouncer type so it can be installed alongside the stable plugin. No functional changes yet.

## v1.3.6 (fork Carlos-uy)

* UI: removed the **Blocked (active)** card added in v1.3.5. It was calculated from the plugin's own recent blocks and could not match what CrowdSec shows (CrowdSec does not tell bouncers about other components' blocks), so it gave a misleading reading. The other cards and their names are unchanged.

## v1.3.5 (fork Carlos-uy)

* UI: new card **Blocked (active)**: the distinct IPs blocked in the last 24 hours (among the last 100 recent blocks) whose ban is still active in CrowdSec. It goes down when a ban is removed, unlike the cumulative counter. The old **Blocked** card is now called **Blocked count**.

## v1.3.4 (fork Carlos-uy)

* UI: the two block page buttons no longer touch each other when they wrap onto two lines on a phone (they sit in a row with a gap).

## v1.3.3 (fork Carlos-uy)

* UI on narrow screens (phones): tables keep a readable minimum width and their box scrolls sideways, instead of squeezing every column until the text broke letter by letter; two-column areas stack, the cards go two per row, and the empty-table messages stay visible.
* UI: singular wording in the decisions summary ("1 range", "1 ban", "1 single address").

## v1.3.2 (fork Carlos-uy)

* UI: "Active decisions" panel with the bans broken down by origin (CAPI, cscli, lists…) and by scenario, and how many are single addresses, ranges or IPv6.
* Connection diagnosis: every 30 s (and right after saving the configuration) the plugin asks the Local API whether it is reachable and accepts the API key, and the UI explains the failure (unreachable, TLS problem, key refused, wrong URL) instead of only "no recent answer".

## v1.3.1 (fork Carlos-uy)

* UI: redesigned with theme-aware cards and panels (readable in Zoraxy's light and dark mode), a connection pill in the header, and tables whose long values (hosts, scenarios, IPs) wrap instead of being cut at the edges.

## v1.3.0 (fork Carlos-uy)

Security

* The client address now comes from Zoraxy's resolved `client_ip` (Zoraxy 3.3.5+) or from forwarding headers sent by a *trusted* proxy only. Before, `X-Forwarded-For` / `CF-Connecting-IP` written by the visitor decided which address was checked, so a banned visitor could evade the ban. New settings `ip_source` and `trusted_proxies`.
* IPv4 addresses presented as IPv6 (`::ffff:a.b.c.d`) now match IPv4 decisions.
* `config.yaml` is written with mode `0600`, and the API key can come from `CROWDSEC_BOUNCER_API_KEY`.
* The unauthenticated `/api/headers` endpoint was removed.

Reliability

* A decision without origin no longer panics the sniff handler (a panic meant the request was let through).
* The sniff handler recovers from unexpected errors and lets the request through instead of failing.
* Metrics no longer take an exclusive lock per request, host labels are capped (a client-chosen `Host` could grow memory without limit), and a key collision between origin and host was fixed.
* The block page sets its headers before the status code (they were silently dropped), plus `no-store` and `nosniff`.
* The update check was rewritten: it follows this fork's releases, has a timeout, no data races and a working rate limit.
* A bad or incomplete configuration no longer stops the plugin (`Fatalf` removed); the UI shows the problem.

Features

* Allowlist of IPs, CIDR ranges and DDNS host names; private networks are never blocked unless `allow_private_ips: false`.
* UI: connection status, last decisions update, recent blocks with scenario, top IPs, per-host counters, "Check an IP", full configuration editor applied without restart. Counters persist in `stats.json`.
* Block page with `{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}` (`block.html` or `block_page_file`); `block_mode: deny` for Zoraxy 3.3.6+.
* `origins` filter and TLS options for the CrowdSec Local API.
* Custom plugin store files (`index.json`, `.introspect`, `.releaseurl`) and releases that are no longer marked pre-release, so `releases/latest` works.

Maintenance

* CI runs tests with `-race`, `govulncheck` and a pinned `staticcheck`; releases check the tag against the plugin version.
* `docker-compose.yml` takes the Zoraxy version from `ZORAXY_VERSION`.
* The vendored plugin library keeps its local hardening and gained `ClientIP` and `Deny` support (see `mod/zoraxy_plugin/README.md`).

## v1.2.4 (before the fork)

* chore(deps): bump github.com/sirupsen/logrus from 1.9.4 to 1.10.2
* fix(realip): prefer CF-Connecting-IP over X-Real-IP when behind Cloudflare
* fix: index CrowdSec decisions to avoid scanning the blocklist per request
* perf: replace prefix map with an incrementally updated prefix trie

## v1.2.3 (before the fork)

- Add pre-commit hooks and .introspect validation.
- Updated local test environment documentation.
- Add requisite files for adding the plugin to the Zoraxy plugin store.
- Compile the plugin for all supported platforms and architectures in the release workflow, and upload the binaries as release artifacts.

## v1.2.2 (before the fork)

- Updated dependencies to address security vulnerabilities.
- Updated the bouncer's user agent to match the CrowdSec Local API's expected format.
- Replaced per-request CrowdSec Local API queries with the CrowdSec decision stream.
- Added a concurrent in-memory cache for active IP and CIDR ban decisions.
- Added configurable stream update frequency, defaulting to 10 seconds.
- Retained the last known decision cache during temporary Local API update failures.

## v1.2.1 (before the fork)

- Reworked the embedded web UI into a dedicated web module with an API-backed server.
- Added a standalone development web server tool for UI work.
- Improved shutdown behavior and refactored plugin configuration, dynamic capture, and signal handling into separate modules.
- Updated the UI styling and fixed the font mismatch between the plugin and the Zoraxy dashboard.
- Added CI workflow improvements, including linting, concurrency controls, and explicit permissions.
- Updated documentation and dependency versions.

## v1.2.0 (before the fork)

- Added a basic metrics dashboard and theme-aware web UI.
- Added a version check with rate limiting.
- Fixed origin label handling in the web UI.
- Improved the web UI theme integration with the Zoraxy dashboard.
- Expanded the README and Web UI documentation.

## v1.1.1 (before the fork)

- Improved the web UI and added update-check support.
- Reduced log verbosity for unknown metrics.

## v1.1.0 (before the fork)

- Updated release documentation and README details for the 1.1 series.

## v1.0.5 (before the fork)

- Added metrics handling and Prometheus integration.
- Added structured logging and improved debug-mode behavior.
- Integrated metrics support into dynamic capture endpoints.
- Updated installation and configuration documentation.

## v1.0.4 (before the fork)

- Improved client IP extraction logic for forwarded request headers.
- Reduced logging noise in normal operation.

## v1.0.3 (before the fork)

- Improved IP extraction fallback behavior for X-Forwarded-For headers.

## v1.0.2 (before the fork)

- Further improved real IP detection and error handling for forwarded requests.

## v1.0.1 (before the fork)

- Fixed startup ordering so the configuration is loaded before serving introspection endpoints.

## v1.0.0 (before the fork)

- Initial public release of the CrowdSec bouncer plugin with installation guidance, configuration support, and core blocking functionality.
