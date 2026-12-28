# Takos Forms

Pure-edge form builder and submission collector built with `@takos-inc/edge-kit`, featuring shareable public submission links (`/f/:slug`), anti-bot honeypot + per-IP rate limiting, formula-safe CSV/JSON exports, SSRF-hardened HTTPS webhooks, and a Streamable-HTTP MCP server (`2025-11-25`).

## Features

- **Typed form builder**: Define `text`, `textarea`, `email`, `number`, `select`, and `checkbox` fields with required/range/length validation.
- **Public submission pages (`/f/:slug`)**: Shareable standalone forms with hidden honeypot spam filtering and atomic per-IP/per-form hourly rate limiting (`HTTP 429` + `Retry-After`, storing only SHA-256 IP hashes).
- **Submissions dashboard & safe export**: Search, inspect, and delete responses, or stream complete CSV and JSON exports. JSON is the lossless structured format; CSV is spreadsheet-oriented with OWASP formula-injection neutralization on all headers and cells and schema-evolution preservation across renamed/removed fields.
- **SSRF-protected webhooks**: Optional HTTPS-only notifications that reject non-443 ports, credentials, internal/metadata hosts, and private/loopback/link-local/ULA/IPv4-mapped IPv6 ranges, with `redirect: "manual"` and a strict 5-second timeout.
- **Pure-edge runtime**: Zero `node:*` or `bun:*` runtime imports, zero idle compute cost, dual Takoform Edge `SQLiteDatabase/1.0.0` + Cloudflare D1 support.
- **Streamable-HTTP MCP (`2025-11-25`)**: Stateless JSON-RPC 2.0 endpoint at `/mcp` protected by Takosumi Interface OAuth (`taksrv_*` + RFC 9728 metadata) or write-only `MCP_AUTH_TOKEN`.

## MCP Tools (`/mcp`)

| Tool | Description |
| --- | --- |
| `list_forms` | List forms with submission counts and optional status filter. |
| `get_form` | Retrieve a form's schema and configuration by ID or slug. |
| `create_form` | Create a form with typed fields, rate limit, and optional HTTPS webhook URL. |
| `update_form` | Update an existing form's schema, status, rate limit, or webhook URL. |
| `list_submissions` | Inspect and filter submissions for a form. |
| `export_submissions` | Export submissions as formula-safe CSV or structured JSON. |

## Deploy (OpenTofu / Takoform Edge v1 & v2)

Owner UI and `/api/*` authentication fail closed by default. Takosumi-managed installs automatically deliver OIDC variables (`takosumi_accounts_issuer_url`, `takosumi_accounts_client_id`, `takosumi_accounts_owner_sub`). For standalone deployments, configure OIDC or supply `app_access_token` (or explicitly opt in to `-var allow_unauthenticated_access=true` for private/local testing only):

```sh
cd deploy/takoform-edge-v1 # or deploy/takoform-edge-v2
tofu init -lockfile=readonly
TF_VAR_app_access_token="<strong-random-token>" tofu apply
```

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `edge_resource_ids`.

## Local Development & Release Pinning

```sh
env -u NODE_ENV bun install
env -u NODE_ENV bun run build
env -u NODE_ENV bun run check
```

Artifact pinning uses the 3-commit immutable `raw.githubusercontent.com` flow:

1. Commit rebuilt payloads under `deploy/takoform-edge-v1/artifacts/` (`SHA1`).
2. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --write-manifests takos-inc/takos-forms <SHA1>` and commit the generated manifests (`SHA2`).
3. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --pin-variables takos-inc/takos-forms <SHA2>` and commit `deploy/takoform-edge-v1/variables.tf`.

## License

MIT — see [LICENSE](LICENSE).
