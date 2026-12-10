<h1 align="center">Agent Egress Sentinel</h1>

<p align="center">Zero-dependency network traffic sniffer, domain classifier, SSRF guard, and egress radar for AI agents and LLM runtimes.</p>

<p align="center">
  <a href="#support--license"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/version-2.8.0-blue?style=flat-square" alt="Version 2.8.0">
  <img src="https://img.shields.io/badge/python-3.9+-yellow?style=flat-square" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-zero-lightgrey?style=flat-square" alt="Zero runtime dependencies">
</p>

![Agent Egress Sentinel hero banner](assets/hero-banner.svg)

![Agent Egress Sentinel Hero Banner](public/assets/banner.png)

- **Zoth Studio v2 Route**: [https://zoth.nullai.tech/tools/agent-egress-sentinel](https://zoth.nullai.tech/tools/agent-egress-sentinel)
- **Repository**: [https://github.com/1nc0gn30/agent-egress-sentinel](https://github.com/1nc0gn30/agent-egress-sentinel)
- **Loopback Endpoints**: Web Radar `http://127.0.0.1:8095` • Egress Proxy `http://127.0.0.1:8195`

| Web Radar `127.0.0.1:8095` | Egress Proxy `127.0.0.1:8195` | Runtime dependencies `0` | Quarantine modes `4` |
| :--- | :--- | :--- | :--- |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/agent-egress-sentinel.git
cd agent-egress-sentinel
python3 -m pip install -e .

# Start Web Radar (:8095) and Egress Proxy (:8195)
agent-egress-sentinel serve --web-host 127.0.0.1 --web-port 8095 --proxy-host 127.0.0.1 --proxy-port 8195 --quarantine block_telemetry
```

Or run directly from the checkout:

```bash
python3 server.py --web-port 8095 --proxy-port 8195
```

Open `http://127.0.0.1:8095` (append `?theme=light`, `?theme=dark`, or `?embed=1` as needed).

---

## What It Does

- **Userspace HTTP & HTTPS `CONNECT` Proxy (`127.0.0.1:8195`)**: Intercepts outbound traffic from any AI runtime without installing root CA certificates, logging destination domains, status codes, byte volumes, and latency into SQLite WAL.
- **Pre-Relay TLS ClientHello SNI Inspection**: Parses SNI hostnames in memory and re-evaluates `RulesEngine.is_allowed(sni_domain)` **before** relaying TLS handshake bytes upstream, blocking SNI fronting attempts.
- **SSRF & Self-Control-Plane Protection**: Resolves DNS with pinned connections and blocks RFC1918 (`10/8`, `172.16/12`, `192.168/16`), cloud metadata / link-local (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), and Sentinel's own loopback ports (`127.0.0.1:8095`, `127.0.0.1:8195`) by default—even under `zero_egress`.
- **4 Quarantine Modes & Live Rule Editor**: `allow_all`, `block_telemetry`, `zero_egress`, and `allowlist_only`, plus live allowlist/blocklist editing (`POST`/`DELETE` `/api/rules/*`) with wildcard support (`*.telemetry.example.com`).
- **Dual-Theme Radar & HAR 1.2 / OpenAPI 3.0 Export**: Editorial Ivory Light Mode and Obsidian Dark Mode (`?theme=light|dark`, `?embed=1`) with color roles that follow Google Material 3 baseline tokens, live SSE stream, and HAR 1.2 / OpenAPI 3.0 synthesis.
- **Policy Dry-Run Lab**: Paste candidate hosts and preview live ALLOW/BLOCK verdicts with category and reason via read-only `GET /api/check` — plus one-click copy and `.md` report download, zero traffic recorded.

---

## How It Works

```mermaid
flowchart LR
    A["Agent process<br/>HTTP_PROXY / HTTPS_PROXY -&gt; 127.0.0.1:8195"] --> B["Egress proxy :8195<br/>DNS pinning + SSRF guard + pre-relay TLS SNI check"]
    B --> C["RulesEngine<br/>allow_all | block_telemetry | zero_egress | allowlist_only"]
    C --> D[("EgressCollector<br/>SQLite WAL")]
    D --> E["Web radar :8095<br/>SSE /api/stream"]
    D --> F["Stdio MCP server"]
    D --> G["Live TUI"]
```

```text
Agent Process (HTTP_PROXY / HTTPS_PROXY -> 127.0.0.1:8195)
        │
        ▼
EgressProxy (:8195) ──► DNS Pinning + SSRF Guard + Pre-Relay TLS SNI Check
        │                    └── RulesEngine (allow_all | block_telemetry | zero_egress | allowlist_only)
        ▼
EgressCollector (SQLite WAL) ──► Web Radar (:8095) + SSE (/api/stream) + Stdio MCP + Live TUI
```

### Security Controls

- Strict `Origin` validation (exact loopback regex + `1..65535` integer port check, `Vary: Origin`, `403` on foreign `OPTIONS`/`POST`/`DELETE`) and `Host` header validation (`403` on foreign hosts to block DNS rebinding).
- Per-user `0600` API token (`~/.config/agent-egress-sentinel/token`) required via `X-Sentinel-Token` or `Authorization: Bearer <token>` on `POST /api/run`.
- Zero external CDN dependencies (no Google Fonts or third-party scripts).

---

## ZothOS CLI, Live TUI & Stdio MCP Commands

| Command | Purpose |
| :--- | :--- |
| `agent-egress-sentinel --version` | Print installed version (`2.8.0`) |
| `agent-egress-sentinel --status` | Check live daemon health on `:8095` |
| `agent-egress-sentinel --json` | Emit live telemetry JSON |
| `agent-egress stats --port 8095 --json` | Show captured-traffic summary stats |
| `agent-egress-sentinel token` | Print the local `0600` API token required for `POST /api/run` |
| `agent-egress-sentinel-tui --once` | Render one live terminal radar snapshot and exit |
| `agent-egress-sentinel-tui --json` | Emit live daemon/SQLite telemetry JSON and exit |
| `agent-egress run --agent-name researcher_01 --proxy-port 8195 --quarantine block_telemetry --export-har session.har -- python3 my_agent.py` | Run an agent command under proxy supervision on `:8195` and export HAR 1.2 |
| `agent-egress export -o agent-traffic.har` | Export captured traffic to HAR 1.2 |
| `agent-egress openapi -o openapi-spec.json` | Synthesize an OpenAPI 3.0 spec from captured traffic |
| `agent-egress-sentinel mcp --port 8095` | Start zero-dependency JSON-RPC 2.0 stdio MCP server |

```bash
# Inspect version, live daemon health, and telemetry JSON
agent-egress-sentinel --version
agent-egress-sentinel --status
agent-egress-sentinel --json
agent-egress stats --port 8095 --json

# Retrieve the local 0600 API token required for POST /api/run
agent-egress-sentinel token

# Launch live terminal radar TUI querying :8095
agent-egress-sentinel-tui --once
agent-egress-sentinel-tui --json

# Run an AI agent command under proxy supervision on :8195 and export HAR 1.2
agent-egress run --agent-name researcher_01 --proxy-port 8195 --quarantine block_telemetry --export-har session.har -- python3 my_agent.py

# Export captured traffic to HAR 1.2 or OpenAPI 3.0
agent-egress export -o agent-traffic.har
agent-egress openapi -o openapi-spec.json

# Start zero-dependency JSON-RPC 2.0 stdio MCP server
agent-egress-sentinel mcp --port 8095
```

### MCP Tools (`agent-egress-sentinel mcp`)

The stdio server speaks the Model Context Protocol (JSON-RPC 2.0 over stdio) and exposes three tools:

| Tool | Purpose |
| :--- | :--- |
| `egress_audit_status` | Audit live egress telemetry, domain counts, quarantine mode, and optional domain filter |
| `egress_set_quarantine` | Switch live quarantine policy (`allow_all`, `block_telemetry`, `zero_egress`, `allowlist_only`) |
| `egress_manage_rules` | List, add, or remove domains in the allowlist or blocklist (`list`, `add_block`, `remove_block`, `add_allow`, `remove_allow`) |

---

## REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Dual-theme Web Radar Dashboard (`?theme=light\|dark&embed=1`) |
| `GET` | `/health`, `/api/health`, `/status` | Daemon health, `version` (`2.8.0`), `web_port`, `proxy_port`, `protected_ports` |
| `GET` | `/api/stats` | Aggregated request, domain, byte, latency, and quarantine counts |
| `GET` | `/api/domains` | Per-domain statistics and categories |
| `GET` | `/api/traffic?limit=100&offset=0` | Bounded captured events (`limit` `1..500`, filterable by `domain`, `category`, `agent`) |
| `GET` | `/api/rules` | Active quarantine mode, allowlist, blocklist, and protected ports |
| `GET` | `/api/check?host=...&port=443` | Read-only policy dry-run verdict (`category`, `allowed`, `reason`) — records nothing |
| `GET` | `/api/export`, `/api/openapi` | Download HAR 1.2 archive or OpenAPI 3.0.3 blueprint |
| `GET` | `/api/stream` | Live Server-Sent Events (SSE) traffic feed |
| `POST` | `/api/quarantine` | Switch quarantine mode (`{"mode": "zero_egress"}`) |
| `POST` | `/api/rules/block`, `/api/rules/allow` | Add domain or wildcard rule (`{"domain": "api.segment.io"}`) |
| `DELETE` | `/api/rules/block?domain=...`, `/api/rules/allow?domain=...` | Remove custom domain rule (also `POST /api/rules/remove`) |
| `POST` | `/api/run` | Token-gated (`X-Sentinel-Token` / `Bearer`) supervised command runner |
| `POST` | `/api/clear` | Clear captured egress logs |

---

## Testing & Verification

```bash
PYTHONPATH=src python3 -m pytest -q tests
agent-egress-sentinel --version
agent-egress-sentinel-tui --once
```

---

<details>
<summary>Repository layout</summary>

```text
agent-egress-sentinel/
├── assets/
│   └── hero-banner.svg
├── bin/
│   ├── agent-egress
│   ├── agent-egress-sentinel
│   └── agent-egress-sentinel-tui
├── electron/
│   └── main.cjs
├── prompts/
│   └── motion_graphics_showreel.md
├── public/
│   ├── assets/
│   │   └── banner.png
│   ├── index.html
│   └── radar_engine.js
├── scripts/
│   └── verify_ui.py
├── server.py
├── src/
│   └── agent_egress_sentinel/
│       ├── cli.py
│       ├── collector.py
│       ├── mcp_server.py
│       ├── process_runner.py
│       ├── proxy.py
│       ├── rules_engine.py
│       └── server.py
└── tests/
    ├── conftest.py
    ├── test_bind_host.py
    ├── test_check_endpoint.py
    ├── test_origin_guard.py
    ├── test_security_and_proxy.py
    ├── test_sentinel.py
    ├── test_static_traversal.py
    └── test_verdict_summary.py
```

</details>

---

## Support & License

100% free and open access under the MIT License (zero paywalls).

- **Buy Us a Coffee (Stripe)**: [https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- **Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)
- **Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform** ([https://nullai.tech](https://nullai.tech))
