# internal/proxy

The proxy itself. `cmd/immich-share-guard` reads the settings, builds a
`Config` and calls `New`.

| Path | Contents |
|---|---|
| `config.go` | `Config` and its defaults |
| `proxy.go` | Request handling: the order of the checks, and forwarding |
| `check.go` | Checks against the allowlist, and credential stripping |
| `client.go` | The client's address, and what the front end reports |
| `response.go` | Response rewriting and error responses |
| `redact.go` | Request details for log messages, without credentials |
| `routes.go` | The allowlist: routes, parameters and validators |
| `body.go` | Request body validation and re-encoding |
| `upload.go` | Upload validation and re-encoding |
| `deadline.go` | Time limits for reading request bodies and writing responses |
| `deadline_test.go` | Tests of those limits and of when bodies are read |
| `sharecheck.go` | Asks Immich whether a share exists and is accessible |
| `cookies.go` | Signed cookies that prove a visitor knows a password or slug |
| `scrub.go` | Removal of server paths from JSON responses |
| `gate.go` | Limits on guessing share passwords and slugs |
| `loglimit.go` | Limit on log messages caused by clients |
| `drift.go` | Drift check of the allowlist against Immich's OpenAPI spec |
| `shape.go` | Request shapes for the drift check |
| `util.go` | Small helpers shared by the package |
| `reviewed-api.json` | Reviewed request shapes, built into the binary |
| `testdata/` | The reviewed Immich spec |
| `proxy_test.go` | Tests of request handling |
| `gate_test.go` | Tests of the gate by itself |
| `cookies_test.go` | Tests of the signed cookies |
| `guess_test.go` | Tests of what guessing does to the attacker and to other visitors |
| `loglimit_test.go` | Tests of the log limits |
| `redact_test.go` | Tests of what is logged of long URLs |
| `scrub_test.go` | Tests of the JSON rewriting |
| `drift_test.go` | Tests of the drift check and reviewed shapes |
| `helpers_test.go` | Shared test helpers: a fake Immich upstream and test proxies |
