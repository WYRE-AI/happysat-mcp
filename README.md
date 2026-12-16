# happysat-mcp

Read-only MCP sidecar for **Invarosoft PartnerHub CSAT** (the API surface used for HappySat surveys/responses). Built for Conduit gateway mode (`AUTH_MODE=gateway`).

Design: [Linear WYREAI-2073](https://linear.app/wyre-ai/issue/WYREAI-2073). Upstream OpenAPI: [PartnerHub swagger](https://api.myitportal.net/swagger/v1/swagger.json).

## Caveats

- The PartnerHub OpenAPI **never names HappySat**. The link to HappySat is inferred from Invarosoft product/support docs (CSAT/NPS) and is **not vendor-confirmed** in the API itself.
- **API key provisioning is undocumented** publicly (no PartnerHub/HappySat support article found for where partners create the key).
- **Response shapes / token lifetime are unverified** — swagger has almost no schemas; a live PartnerHub key is required to confirm JSON shapes and Authenticate body format.
- Do **not** contact Rival MSP or any customer from this workstream unless Aaron initiates.

## Tools (v1)

| Tool | Upstream | Tier (Jev) |
| --- | --- | --- |
| `happysat_list_surveys` | `GET /CSAT/{page}/{page_size}` | `pending-jev` |
| `happysat_get_survey` | `GET /CSAT/{survey_id}` | `pending-jev` |
| `happysat_list_responses` | `GET /CSAT/{survey_id}/response/{page}/{page_size}` | `pending-jev` |
| `happysat_get_response_details` | `GET /CSAT/{survey_id}/response/{response_id}/details` | `pending-jev` |
| `happysat_list_clients` | `GET /Client/{page}/{page_size}` | `pending-jev` |

All tools are annotated `readOnlyHint: true`. There are no write/admin tools in v1. Device endpoints are out of scope. See `tool-tiers.json` — Jev (TypeSafe) was not reachable for classification; tiers are `pending-jev` (never defaulted to admin).

Pagination: pass `page` / `page_size` only; one page per call; `page_size` capped at 100 until a live max is known. Path IDs reject `.`, `..`, and separators.

## Auth

1. Gateway sends `X-HappySat-Api-Key` (PartnerHub API key).
2. Sidecar calls `GET https://api.myitportal.net/Authenticate?apiKey=…` and reads the access token.
3. CSAT/Client calls use `Authorization: Bearer <token>` only — the long-lived key is never placed on those URLs.
4. Fixed upstream origin: `https://api.myitportal.net` (no user base URL).
5. API keys and bearer tokens are never logged; error bodies are redacted.

HTTP transport also requires `X-Gateway-S2S` HMAC verification. Startup **fails closed** if `CONDUIT_S2S_SECRET` is empty or a known placeholder. Local-only bypass: `MCP_ALLOW_INSECURE_DEV=1` (binds `127.0.0.1`).

## Run

```bash
npm ci --ignore-scripts
npm test
npm run build

# stdio (dev)
HAPPYSAT_API_KEY=… npm start

# HTTP gateway-shaped local
MCP_ALLOW_INSECURE_DEV=1 AUTH_MODE=gateway MCP_TRANSPORT=http npm run start:http
```

Docker / Compose default to `AUTH_MODE=gateway` and require `CONDUIT_S2S_SECRET` (name only — never commit a value).

## Layout

Mirrors WYRE sidecars (`foundu-mcp` / `gorelo-mcp` / `customer-thermometer-mcp`):

`src/{index,http,server,client,s2s-verify,tools}`, Dockerfile, `/mcp` + `/health`, request-scoped credentials, Vitest with mocked upstream, CI `test.yml`.
