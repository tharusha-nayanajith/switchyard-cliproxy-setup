# Switchyard — Codex Account Pool for CLIProxyAPI

Custom build of [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) with **soonest-reset-first** Codex quota routing and **Switchyard**, an embedded web dashboard for managing pooled ChatGPT Plus / Business (Team) Codex accounts.

> **Privacy note:** No accounts, OAuth tokens, logs, or `config.yaml` are committed to this repository (`auths/`, `logs/`, `config.yaml`, `*.exe`, and `static/` are gitignored).

---

## Features Added

### 1. Soonest-Reset-First Routing (`routing.strategy: "soonest-reset"`)
- Automatically burns whichever available Codex account's **7-day weekly window resets soonest** (tie-breaking on earliest 5h reset, then deterministic ID, while always putting limit-reached accounts last).
- Background `/backend-api/wham/usage` quota polling on startup and every 5 minutes (`sdk/cliproxy/service_codex_quota.go`).
- Passive live rate-limit header tracking (`x-codex-primary-*` / `x-codex-secondary-*`) on every upstream response.
- Works alongside `session-affinity: true` so active threads stay pinned (preserving prompt cache) while new threads and rate-limit failovers pick the soonest-resetting account.

### 2. Switchyard Web Dashboard (`/pool`)
Served directly by `cli-proxy-api` (restricted to `localhost` and Tailscale `100.64.0.0/10`):
- **Live transit-rail burn order** showing `#1 Active Burn`, failover order, and paused siding tracks.
- **Live 5h & 7d quota meters** with reset countdowns, 15s auto-sync, and on-demand **Refresh quotas**.
- **Privacy-first email blur:** Emails start blurred by default; click any individual email to unblur/re-blur, or use the top **Reveal all / Blur emails** toggle.
- **Add Codex Account:** Built-in **Device Code** login (incognito-friendly for multi-account sign-in) and **Browser OAuth** (`localhost:1455`).
- **Pool Controls:** Instant ON/OFF switches per account, safe 2-step delete, live routing strategy switcher (`soonest-reset` / `fill-first` / `round-robin`), **Session affinity** toggle, and activity log viewer.

---

## Quick Setup

### 1. Build
```bash
go build -o cli-proxy-api ./cmd/server
# On Windows:
go build -o cli-proxy-api.exe ./cmd/server
```

### 2. Create `config.yaml`
Create `config.yaml` in the repo root (gitignored):

```yaml
host: "127.0.0.1"
port: 8317
remote-management:
  allow-remote: false
  secret-key: "change-me-management-secret"
  disable-control-panel: false
auth-dir: "./auths"
api-keys:
  - "change-me-local-api-key"
usage-statistics-enabled: true
request-retry: 3
max-retry-interval: 30
quota-exceeded:
  switch-project: true
  switch-preview-model: true
routing:
  strategy: "soonest-reset"
  session-affinity: true
  session-affinity-ttl: "1h"
ws-auth: true
logging-to-file: true
```

### 3. Start the Proxy & Open Switchyard
```bash
./cli-proxy-api
```
Then open **`http://127.0.0.1:8317/pool`** in your browser and click **Add account** (Device Code mode lets you sign in to multiple accounts cleanly using Incognito windows or separate Chrome profiles).

### 4. Point Codex CLI / T3 Code to the Proxy
Add to `~/.codex/config.toml`:

```toml
model_provider = "cliproxy"

[model_providers.cliproxy]
name = "CLIProxyAPI"
base_url = "http://127.0.0.1:8317/v1" # or your Tailscale Serve HTTPS URL
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false           # recommended for clean mid-turn interrupts over HTTP SSE
experimental_bearer_token = "change-me-local-api-key"
```

Optional: expose securely over your Tailscale tailnet only:
```bash
tailscale serve --bg --https=8317 http://127.0.0.1:8317
```

---

## Key Files
- `internal/api/pool_dashboard.go` — Switchyard API endpoints, device/OAuth enrollment, live quota refresh, local/Tailscale middleware
- `internal/api/pool_dashboard.html` — Embedded Switchyard frontend
- `sdk/cliproxy/auth/soonest_reset.go` & `soonest_reset_test.go` — `SoonestResetSelector` and `QuotaResetTracker`
- `sdk/cliproxy/service_codex_quota.go` — Periodic `/backend-api/wham/usage` background poller
