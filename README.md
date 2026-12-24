# Zoraxy CrowdSec Bouncer Plus

> **Thank you to the original creator, AnthonyMichaelTDM!** This plugin grew from your work: you built the first CrowdSec bouncer for Zoraxy and shared it with everyone. Original repository:
> <https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer>
> Without that foundation, none of the improvements below would exist. 🙏

> **About this repository.** This is the **Plus** edition of the bouncer: an enhanced version that makes better use of what CrowdSec offers. On top of the blocking you already know it adds live insights read from CrowdSec's own metrics, optional AppSec (WAF) checks, a read-only Configuration card, and an interface in English and Spanish. It started from [Carlos-uy/zoraxy_crowdsec_bouncer](https://github.com/Carlos-uy/zoraxy_crowdsec_bouncer) v1.3.6 and has its own plugin identity, so both can be installed side by side in Zoraxy. The stable repository keeps the original, minimal behaviour and only receives compatibility and bug fixes.

CrowdSec integration for the [Zoraxy](https://zoraxy.aroz.org/) reverse proxy: every request is checked against the bans of your CrowdSec instance and blocked before it reaches your services.

![Zoraxy CrowdSec Bouncer in dark mode](assets/overview-dark.png)

## Highlights

**Safer blocking**

- **Trusted client address.** The address checked against CrowdSec comes from Zoraxy (3.3.5+) or from the direct peer plus forwarding headers *only* when that peer is a trusted proxy. A visitor can no longer hide a banned address by sending `X-Forwarded-For` or `CF-Connecting-IP` themselves. IPv4 addresses written as IPv6 (`::ffff:a.b.c.d`) are matched too.
- **Fail open, never down.** A problem inside the plugin never blocks traffic, and a bad configuration no longer takes the plugin down: the UI shows what to fix.
- **Allowlist** of IPs, CIDR ranges and DDNS host names that are never blocked, set in `config.yaml` (the UI shows it, read-only); private networks are exempt by default.
- **Deny mode** (`block_mode: deny`, Zoraxy 3.3.6+): Zoraxy answers 403 itself, without a round trip to the plugin.

**Everything in the UI**

- Four summary cards: active decisions, **Blocked count**, processed requests and block rate (see [Summary cards](#summary-cards)).
- Connection status with a **diagnosis** (unreachable, TLS problem, key refused, wrong URL) and CrowdSec answer time.
- **Active decisions** broken down by origin (CAPI, cscli, lists…) and by scenario, and how many are single addresses, ranges or IPv6.
- Recent blocks (IP, host, scenario, origin), top blocked IPs, per-host counters; all of it **persists across restarts**.
- **Check an IP**: shows whether an address is banned, allowlisted or private, and why.
- **Configuration card**: shows every setting the plugin is using, read-only. Everything is written by hand in `config.yaml` (the comments in that file explain each setting) and applies after a plugin restart. The API key can live in an environment variable instead of the file.
- **Custom block page** with `{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}` and a live preview.
- Modern, theme-aware design (light and dark) that adapts to phones: tables slide sideways instead of squeezing the text.

**Data straight from CrowdSec (optional, off by default)**

- **CrowdSec insights** panel read from CrowdSec's own Prometheus metrics: a row of totals (remediation calls, log processor traffic, AppSec, allowlist hits, parser health), active decisions, alerts, scenarios that triggered, Local API bouncers and machines, and the last community blocklist pull. Every section can be switched on or off (see [CrowdSec insights](#crowdsec-insights-optional)).

**AppSec / WAF (optional, off by default)**

- Can also send each request that has no ban to CrowdSec's AppSec component and block it when a rule matches (see [AppSec](#appsec-waf-optional)). With `appsec_enabled: false`, the default, the plugin behaves exactly as without this feature and never contacts AppSec.

**CrowdSec options**

- Filter by `origins`, TLS towards the Local API, configurable refresh interval.

See [CHANGELOG.md](CHANGELOG.md) for the details of every release.

## How it works

Since the plugin has to look at all incoming requests, it is a [Dynamic Capture plugin](https://zoraxy.aroz.org/plugins/html/3.%20Basic%20Examples/4.%20Dynamic%20Capture%20Example.html): Zoraxy asks it about each request (`/d_sniff`) and, when the answer is "block", sends the request to the plugin's capture handler (`/d_capture`), which returns the block page.

The bouncer uses CrowdSec's decision stream mode. It keeps the active IP and CIDR bans in memory, requests an initial snapshot at startup and then periodically retrieves only the changes, so there is no Local API lookup per request.

## Screenshots

| Active decisions | Recent blocks |
| --- | --- |
| ![Active decisions](assets/panel-decisions.png) | ![Recent blocks](assets/panel-recent.png) |

| Configuration | Allowlist |
| --- | --- |
| ![Configuration](assets/panel-config.png) | ![Allowlist](assets/panel-allowlist.png) |

| Check an IP | Block page |
| --- | --- |
| ![Check an IP](assets/panel-check.png) | ![Block page](assets/panel-blockpage.png) |

| CrowdSec insights | Insights in the Configuration card |
| --- | --- |
| ![CrowdSec insights](assets/insights-dark.png) | ![Insights in the Configuration card](assets/insights-config.png) |

| AppSec (WAF), when enabled |
| --- |
| ![AppSec panel](assets/panel-appsec.png) |

| Light mode | On a phone |
| --- | --- |
| ![Light mode](assets/overview-light.png) | ![Phone layout](assets/mobile-dark.png) |

## Installation

> [!warning]
> These instructions assume Zoraxy running more or less bare metal (for example in an LXC). They are known to be inaccurate when Zoraxy runs in a Docker container, see
> <https://github.com/tobychui/zoraxy/discussions/338#discussioncomment-14613481>.
> The gist is that you need to:
>
> - put your plugins in a directory that you mount to `/opt/zoraxy/plugin/` instead of `/opt/zoraxy/plugins/`
> - run CrowdSec in another container on the **same virtual network** as Zoraxy (so they can talk to each other), and mount your Zoraxy logs into that container so CrowdSec can monitor traffic

General instructions for plugins: <https://zoraxy.aroz.org/plugins/html/1.%20Introduction/3.%20Installing%20Plugin.html>

### From the plugin store (recommended)

In Zoraxy: *Plugins → App Store → Settings → Add Source* and use

```text
https://raw.githubusercontent.com/Carlos-uy/crowdsec_plugins_zoraxy/refs/heads/main/index.json
```

then *Resync*, install the plugin and open it from the Plugins section.

On first start, the plugin creates a `config.yaml` file if one does not already exist. If `api_key` is still unset, the plugin starts in onboarding mode so the UI remains available while blocking stays disabled.

![Onboarding state in the plugin UI](assets/onboarding.png)

To finish onboarding, edit `config.yaml` in the plugin folder, set `agent_url` and `api_key`, and restart the plugin. The UI never writes that file: it only shows what the plugin is using.

> Zoraxy only updates a plugin installed from a store when the binary is named exactly like the plugin's folder
> (`zoraxycrowdsecbouncerplus`). If you installed it by hand under another name, rename it before using *Update*.

### From GitHub Releases

Create a directory for the plugin if it doesn't exist:

```bash
mkdir -p /opt/zoraxy/plugins/zoraxycrowdsecbouncerplus
```

Then, copy the link to the latest binary from the [releases page](https://github.com/Carlos-uy/crowdsec_plugins_zoraxy/releases) and use `wget` to download it to the `zoraxycrowdsecbouncerplus` directory:

```bash
cd /opt/zoraxy/plugins/zoraxycrowdsecbouncerplus
# wget <LINK_TO_LATEST_BINARY>
wget https://github.com/Carlos-uy/crowdsec_plugins_zoraxy/releases/download/v1.4.3/zoraxycrowdsecbouncerplus_linux_amd64 -O zoraxycrowdsecbouncerplus
chmod +x zoraxycrowdsecbouncerplus
```

Do the same for the `config.yaml` file:

```bash
wget https://github.com/Carlos-uy/crowdsec_plugins_zoraxy/releases/download/v1.4.3/config.yaml
```

### From Source

Clone the repository inside the Zoraxy plugins directory, then build the plugin:

```bash
cd /opt/zoraxy/plugins
git clone https://github.com/Carlos-uy/crowdsec_plugins_zoraxy.git zoraxycrowdsecbouncerplus

cd zoraxycrowdsecbouncerplus
go build
chmod +x zoraxycrowdsecbouncerplus
```

## Developer tooling

This repo includes a `pre-commit` configuration for Go formatting, vetting, and validating the generated `.introspect` payload.

Install the hook locally with:

```bash
make install-hooks
```

Run the checks manually with:

```bash
pre-commit run --all-files
```

## Post installation

After installing the plugin, and getting to the point where on the zoraxy dashboard you can see it and that it is healthy, you need to do one more thing to actually get it to work:

- add the plugin to a tag, and also add every service you want protected to the same tag.

You'll also need to do some setup with crowdsec, see <https://github.com/tobychui/zoraxy/discussions/338#discussioncomment-12566727>.

## Configuration

The settings live in `config.yaml` next to the plugin (created with mode `0600` because it holds the API key). **All settings are edited by hand in that file and need a plugin restart** (disable and enable the plugin in Zoraxy); the plugin UI shows them read-only and never writes the file. The release also ships a commented sample `config.yaml`.

| Key | Default | Meaning |
| --- | --- | --- |
| `api_key` | – | CrowdSec bouncer key (`sudo cscli bouncers add zoraxy-crowdsec-bouncer-plus`). The environment variable `CROWDSEC_BOUNCER_API_KEY`, when set in Zoraxy's environment, takes precedence and keeps the key out of the file. |
| `agent_url` | `http://127.0.0.1:8080` | CrowdSec Local API. |
| `stream_update_frequency` | `10s` | How often decision changes are pulled. |
| `insights_enabled` | `false` | Show the optional CrowdSec insights panel (see [CrowdSec insights](#crowdsec-insights-optional)). |
| `insights_refresh` | `30s` | How often the metrics are read (at least `5s`). |
| `insights_sections` | `[]` | Which insights sections to show; empty means all. |
| `language` | `en` | Language of the plugin screen: `en` (English) or `es` (Español). The visitor block page is not affected. |
| `appsec_enabled` | `false` | Also ask CrowdSec's AppSec (WAF) about requests that have no ban (see [AppSec](#appsec-waf-optional)). Off: the plugin never contacts AppSec. |
| `appsec_url` | `http://127.0.0.1:7422` | AppSec `listen_addr` from CrowdSec's acquisition file. Only read when `appsec_enabled` is on. |
| `appsec_timeout` | `500ms` | How long one AppSec answer may take (`50ms` to `10s`). |
| `appsec_on_failure` | `allow` | `allow` lets the request through when AppSec cannot answer; `block` treats it as blocked. |
| `appsec_baseline_checked`, `appsec_baseline_blocked` | `0` | Optional calibration of the AppSec panel totals: at start each total becomes the larger of the plugin's count and this value (restarting never adds it twice). `0` = off. |
| `log_level` | `warning` | `trace`, `debug`, `info`, `warning`, `error`. |
| `is_proxied_behind_cloudflare` | `true` | Believe `CF-Connecting-IP` when the connection comes from Cloudflare's ranges. |
| `ip_source` | `auto` | `auto`: the address Zoraxy resolved, else the direct peer plus headers of trusted proxies. `zoraxy`: only Zoraxy's address. `headers`: ignore Zoraxy's address. |
| `trusted_proxies` | `[]` | IPs/CIDRs of other proxies in front of Zoraxy whose `X-Forwarded-For` / `X-Real-IP` is believed. Ranges broader than /8 (IPv4) or /16 (IPv6) are rejected. |
| `allow_private_ips` | `true` | Never block private, loopback, link-local and CGNAT addresses. |
| `allowlist` | `[]` | IPs, CIDR ranges and DDNS host names that are never blocked, whatever the lists say (host names are re-resolved every 5 minutes). Ranges broader than /8 (IPv4) or /16 (IPv6) are rejected; an invalid entry stops blocking until fixed. The UI only shows the list. An `allowlist.json` left by versions before v1.9.0 is still read and applied; copy its entries here and delete the file. |
| `block_mode` | `capture` | `capture`: the plugin answers with the block page. `deny`: Zoraxy answers 403 itself (needs Zoraxy 3.3.6+; on older versions the plugin falls back to `capture` and says so in the UI). |
| `block_page_file` | – | `.html` file in the plugin folder. Empty: `block.html` if it exists, else the built-in page. |
| `block_page_url` | – | URL of a page of yours (for example a PHP page on another server, endpoint included) that blocked visitors are **redirected to (302)** instead of seeing the block page. The plugin adds `?ip=…&host=…&scenario=…&time=…` (RFC 3339, UTC) to it; your page must show them escaped and never trust them. Only `http`/`https`, no credentials. `capture` mode only. If the page is served by the same Zoraxy and host, the built-in page is shown to avoid a redirect loop. Empty: no redirect. |
| `origins` | `[]` | Only enforce decisions from these origins (e.g. `crowdsec`, `cscli`, `CAPI`). Empty: all. |
| `lapi_ca_cert_path`, `lapi_cert_path`, `lapi_key_path`, `lapi_insecure_skip_verify` | – | TLS towards the Local API (files are read by the plugin; edit them in `config.yaml`). |

### Which address is checked

- **Zoraxy only (direct exposure):** the TCP peer. Forwarding headers sent by visitors are ignored.
- **Behind Cloudflare:** keep `is_proxied_behind_cloudflare: true`. `CF-Connecting-IP` is honoured only when the connection really
  comes from Cloudflare's published ranges.
- **Behind another proxy (nginx, a load balancer…):** list its address in `trusted_proxies` (or configure Zoraxy's own trusted-proxy
  setting, 3.3.5+), and make sure it overwrites `X-Forwarded-For` instead of passing the visitor's value through.

### CrowdSec insights (optional)

The plugin can show data that comes straight from CrowdSec instead of numbers it counts itself. It reads CrowdSec's Prometheus endpoint, which CrowdSec exposes on `http://127.0.0.1:6060/metrics` by default (the `prometheus` section of CrowdSec's `config.yaml`; its `level` must be `full`, the default, for decisions and alerts).

It is **off by default**; nothing is requested until you turn it on in `config.yaml` and restart the plugin:

```yaml
insights_enabled: true
insights_metrics_url: http://127.0.0.1:6060/metrics
insights_refresh: 30s          # at least 5s
insights_sections: []          # empty = all; or pick from the list below
```

| Section | Shows | CrowdSec metric |
|---|---|---|
| `overview` | a row of six totals: remediation component API calls, log processor alert sends (with API calls and heartbeats), AppSec requests and blocks, allowlist hits and how many allowed, parser events and unparsed ones, percentage parsed and average parsing time | `cs_lapi_bouncer_requests_total`, `cs_lapi_machine_requests_total`, `cs_appsec_reqs_total`, `cs_appsec_block_total`, `cs_node_wl_hits_total`, `cs_node_wl_hits_ok_total`, `cs_parser_hits_total`, `cs_parser_hits_ko_total`, `cs_parsing_time_seconds` |
| `decisions` | active decisions by origin, action and scenario | `cs_active_decisions` |
| `alerts` | local alerts by scenario | `cs_alerts` |
| `scenarios` | scenarios that triggered most | `cs_bucket_overflowed_total` |
| `lapi` | bouncers and machines seen by the Local API, requests, last heartbeat | `cs_lapi_bouncer_requests_total`, `cs_lapi_decisions_ok_total`, `cs_lapi_decisions_ko_total`, `cs_machines_last_heartbeat_timestamp` |
| `capi` | when the community blocklist was last pulled, and Central API errors | `cs_capi_last_pull_timestamp`, `cs_capi_errors_total` |
| `info` | CrowdSec's own info labels | `cs_info` |

The plugin must be able to reach that address. If CrowdSec runs in Docker, publish the port or point `insights_metrics_url` at the container, and set `listen_addr` in CrowdSec's `prometheus` section so it listens on an address the plugin can reach. It is read-only: one request per interval, in the background, never in the path of a visitor's request. CrowdSec only exposes totals, so this panel has no per-address lists, and its counters restart when CrowdSec restarts.

### AppSec / WAF (optional)

CrowdSec's AppSec component is a WAF: it inspects each request against rules (virtual patching of known exploited vulnerabilities, generic attack rules). The plugin can ask it about every request that has no ban. It is **off by default**; turn it on in `config.yaml` and restart the plugin:

```yaml
appsec_enabled: true
appsec_url: http://127.0.0.1:7422   # AppSec listen_addr (CrowdSec acquisition file), reachable from Zoraxy
appsec_timeout: 500ms               # 50ms to 10s
appsec_on_failure: allow            # allow (default) or block
```

CrowdSec side (the plugin only talks to it): install a collection such as `crowdsecurity/appsec-virtual-patching` and `crowdsecurity/appsec-generic-rules`, add an `appsec` datasource to CrowdSec's acquisition with `listen_addr`, and restart CrowdSec. The plugin authenticates with the bouncer key it already has. In Docker, `listen_addr` must be reachable from the Zoraxy container (for example `0.0.0.0:7422` on the Docker network); never publish that port to the internet.

How it behaves:

- **Order:** the address is checked first against the allowlist, private ranges and CrowdSec bans. Only a request that has no ban and comes from a non-exempt address is sent to AppSec, so banned and exempt addresses cost nothing.
- **A match** blocks the request exactly like a ban: the block page in `capture` mode, a plain 403 in `deny` mode. It shows in the recent blocks with scenario `appsec` and origin `appsec`. `captcha` and `challenge` answers are treated as a block.
- **If AppSec cannot answer** (down, slow, refuses the key): `appsec_on_failure` decides. After 5 failures in a row the plugin stops asking for 15 seconds so a dead AppSec never slows visitors, and at most 128 calls run at once.
- **Load:** Zoraxy already asks the plugin about every request; AppSec adds one local HTTP call per checked request. The rule evaluation itself runs inside CrowdSec (see CrowdSec's [benchmark](https://docs.crowdsec.net/docs/appsec/benchmark)). Out-of-band rules, which never delay the request, work too.
- **Limits that come from Zoraxy:** plugins are given the method, URL, headers and client address of a request, **not its body**. Rules that inspect the body (POST payloads, uploads) cannot match; the request is sent to AppSec as a bodiless GET with the real method in a header. CrowdSec's challenge action (bot detection) cannot be relayed to the browser.
- The UI shows an **AppSec** panel (checked, blocked, allowed, could not check, average answer time) only while it is on.

### Files the plugin creates next to its binary

`config.yaml`, `stats.json` (counters, last 150 blocks, top IPs, AppSec totals), and your optional `block.html`. (`allowlist.json` is no longer written; see the `allowlist` setting.)

### Example block page

[`examples/block.html`](examples/block.html) is a ready-to-use custom page: an interactive particle background that reacts to mouse and touch, a small padlock that gets locked with a key, a message explaining that the block lasts as long as the security system decides (and can be permanent), and the details of the request (`{{IP}}`, `{{HOST}}`, `{{SCENARIO}}`, `{{TIME}}`). It is a single self-contained file (about 77 KB, no external requests), so it also works for visitors who are blocked.

![Example block page](assets/blockpage-example.png)

To use it, copy it next to the plugin binary as `block.html` (or point `block_page_file` to it). The embedded logo is the same icon this repository already ships as `icon.png`; swap the `<img>` for your own logo if you prefer.

> CrowdSec and its logo belong to CrowdSec. This project is an independent community plugin and is not affiliated with or endorsed by CrowdSec.

## Web UI

The web UI is available from the Zoraxy web interface in the "Plugins" section. It matches the theme of Zoraxy (dark or light) and checks periodically whether a new version is available, telling you when there is one.

It shows the connection state and its diagnosis, the number of active decisions and when they were last refreshed, counters per host, the last 150 blocked requests (IP, host, scenario, origin), the most blocked IPs, a "Check an IP" box, the allowlist (read-only), the configuration and a preview of the block page.

### Summary cards

![Summary cards](assets/cards.png)

| Card | What it shows | Goes down? |
| --- | --- | --- |
| **Active decisions** | Bans currently active in CrowdSec, synchronised every few seconds (`stream_update_frequency`). | Yes, when a ban expires or is removed. |
| **Blocked count** | Total requests blocked since the counters started (kept in `stats.json`). | No: it is cumulative. |
| **Processed** | Total requests checked. | No: it is cumulative. |
| **Block rate** | Blocked count divided by processed. | Varies. |


### Onboarding mode

If `api_key` is not set yet, the plugin starts in onboarding mode: the UI stays available, but blocking is disabled until `api_key` is set in `config.yaml` and the plugin is restarted.

## Local E2E Testing with Docker Compose

This repository includes a [docker-compose.yml](docker-compose.yml) for local end-to-end testing.

The compose stack runs:

- Zoraxy (`zoraxydocker/zoraxy`) with mounted plugin and config directories
- CrowdSec Local API (`crowdsecurity/crowdsec`) for bouncer integration testing
- A simple internal test upstream (`test_webserver`) for proxy route testing

### Quick start (Make tasks)

Use the new dependent Make targets to bootstrap local testing:

```bash
# Onboarding flow (api_key intentionally unset)
make test-env-onboarding

# Fully configured flow (auto-generates CrowdSec API key and writes config)
make test-env-ready
```

Other helpers:

```bash
make test-env-logs
make test-env-down
```

Both `make test-env-onboarding` and `make test-env-ready` also pre-generate the
local Zoraxy config needed for this test stack:

- a proxy rule for `localhost` -> `test_webserver:5678`
- a `protected` plugin group containing `com.carlosuy.zoraxycrowdsecbouncerplus`

### 1. Build the plugin into the mounted plugin directory

```bash
mkdir -p build/plugins/zoraxycrowdsecbouncerplus
go build -o build/plugins/zoraxycrowdsecbouncerplus/zoraxycrowdsecbouncerplus .
chmod +x build/plugins/zoraxycrowdsecbouncerplus/zoraxycrowdsecbouncerplus
```

### 2. Start the stack

```bash
docker compose up -d
```

If Docker container picker fails in Zoraxy, set the socket path explicitly before starting compose:

```bash
export DOCKER_SOCKET_PATH="${XDG_RUNTIME_DIR}/docker.sock"
docker compose up -d
```

Open Zoraxy at <http://localhost:8000>.
The container HTTP listener is also exposed at <http://localhost:18080>.
For browser testing through Zoraxy, open <https://localhost:8443>.

### 3. Create a CrowdSec bouncer API key

```bash
docker compose exec crowdsec cscli bouncers add zoraxy-crowdsec-bouncer-plus
```

Copy the generated API key into your plugin config file at:

```text
build/plugins/zoraxycrowdsecbouncerplus/config.yaml
```

When running in compose, set:

```yaml
agent_url: http://crowdsec:8080
```

### 4. Verify the preloaded Zoraxy config

The local test bootstrap preloads the proxy route and plugin group for you.

In Zoraxy, verify that:

1. the plugin is enabled from the Plugins page.
2. the `protected` plugin group contains the CrowdSec bouncer plugin.
3. the `localhost` host rule exists and is tagged with `protected`.

### 5. Test first-start and onboarding behavior

By default, the plugin creates `config.yaml` on first start if it does not exist and exits.

- If `api_key` is still unset, the plugin enters onboarding mode.
- In onboarding mode, the UI/API still works but blocking is disabled.
- The UI will show an onboarding warning.

You can verify onboarding mode in logs:

```bash
docker compose logs zoraxy | grep -i onboarding
```

### 6. Iterate on code changes

After making local code changes:

```bash
go build -o build/plugins/zoraxycrowdsecbouncerplus/zoraxycrowdsecbouncerplus .
docker compose restart zoraxy
```

### 7. Tear down

```bash
docker compose down
```
