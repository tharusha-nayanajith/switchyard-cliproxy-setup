# Kiro API

This checkout includes the Kiro provider from CLIProxyAPI PR #6000, with shared
protocol translation for the Responses API used by Codex CLI.

## Build and authenticate

Run these commands from the repository directory in PowerShell:

```powershell
go build -o cli-proxy-api.exe ./cmd/server

# Import the Kiro IDE/AWS SSO credentials cached on this computer.
.\cli-proxy-api.exe --config config.yaml --kiro-import

# Or sign in with AWS Builder ID using device authorization.
.\cli-proxy-api.exe --config config.yaml --kiro-login

# Start the API using the host, port, and API keys in config.yaml.
.\cli-proxy-api.exe --config config.yaml
```

If `KIRO_API_KEY` is set, `--kiro-login` validates and saves that key instead of
starting device authorization. Account files are saved under the configured
`auth-dir`; OAuth access tokens are refreshed automatically.

The management API also supports `GET` or `POST /v0/management/kiro-auth-url`,
with methods such as `builder-id`, `google`, `github`, `auto-import`, and
`api-key`. Send credentials in a POST body. Use the existing management
authentication configured for this server.

## Call the API

The provider supports:

- `GET /v1/models`
- `POST /v1/chat/completions`
- `POST /v1/messages`
- `POST /v1/responses`

Both streaming and non-streaming requests support text and tool calls. Use
`kiro-auto` for Kiro's automatic model selection, or prefix a specific model
with `kiro/`, such as `kiro/claude-sonnet-4.6`. The live model catalog updates
automatically when the server runs without `--local-model`.

```powershell
$env:CLI_PROXY_API_KEY = '<an API key from config.yaml>'
$headers = @{ Authorization = "Bearer $env:CLI_PROXY_API_KEY" }
$body = @{
    model = 'kiro-auto'
    input = 'Reply with one short greeting.'
    store = $false
} | ConvertTo-Json

Invoke-RestMethod -Uri 'http://127.0.0.1:8317/v1/responses' `
    -Method Post -Headers $headers -ContentType 'application/json' -Body $body
```

## Codex CLI

Add a custom provider to your user configuration at `~/.codex/config.toml`:

```toml
[model_providers.kiro]
name = "Kiro via CLIProxyAPI"
base_url = "http://127.0.0.1:8317/v1"
env_key = "CLI_PROXY_API_KEY"
wire_api = "responses"
supports_websockets = false
```

With the proxy running and `CLI_PROXY_API_KEY` set, select it for a session:

```powershell
codex -c 'model_provider="kiro"' --model kiro-auto
```

The client API key authenticates to CLIProxyAPI. Kiro credentials are held by
the server. Requests consume the imported Kiro account's usage allowance.

## Limitations

Kiro does not expose server-side Responses compaction or a token-counting
endpoint; these requests return HTTP 501. Send conversation history in each
request rather than relying on stored Responses IDs. Kiro can report credits
without token counts, so zero token usage does not mean a request was free.

Kiro uses provider-specific service endpoints. Authentication and available
models can change when Kiro updates its service.
