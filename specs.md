# audit-syslog-bridge — Specification

> This repository is checked out as the `audit-syslog-bridge/` submodule of [GameplanePanel/Gameplane](https://github.com/GameplanePanel/Gameplane). Paths such as `docs/`, `operator/`, `api/`, `charts/` and `web/` below refer to that repository.

**Status:** pre-v1 (released with Gameplane, from the commit its `audit-syslog-bridge` pointer names)  
**Module / package:** `github.com/GameplanePanel/gameplane/audit-syslog-bridge`

## Purpose

Optional, schema-agnostic HTTP-JSON → RFC 5424 syslog relay. Sits behind the API's audit webhook sink (add-on chart `gameplane-audit-syslog-bridge`) to forward audit events to a syslog/SIEM collector. It does not look at the body, so the relay itself is generic; its intake lets in the Gameplane API only (see Auth).

## Responsibilities

- Listen on HTTPS with a client certificate required (mTLS), accept `POST /` with a JSON body, forward it as one RFC 5424 syslog record
- Encode the received timestamp, hostname, app-name, and collapse the JSON body to a single-line MSG field
- Frame the message for the wire: RFC 6587 octet-counting (`<len> <msg>`) for TCP (reliable stream framing), bare message for UDP (one datagram)
- Maintain a lazily-dialed, reused syslog connection; before reusing a TCP connection, check that the collector has not closed it and redial if it has; reconnect once on write error (except for a record too large for one UDP datagram)
- Bound each write with a deadline (default 5s) to prevent a hung collector from blocking the HTTP handler indefinitely
- Provide `/healthz` for Kubernetes probes on a plain port of its own that answers a status and nothing else
- Refuse to start without its certificate (`PKI_DIR`)
- Check the `Authorization` header on POST / against `AUTH_HEADER` when it is set; refuse to start without `AUTH_HEADER` unless `ALLOW_UNAUTHENTICATED=true`

## Non-goals / boundaries

NOT Gameplane-specific — forwards the received JSON body as the syslog MSG without parsing it (surrounding whitespace trimmed, control characters replaced by spaces), so it does not understand the Gameplane audit schema. See README.md for config/run instructions.

## Directory & package layout

Single flat package (`main`), split by concern:

- `main.go`: package doc, `Version`, `run` (signal wiring) and `main`
- `config.go`: environment variable names and defaults, `config`, `loadConfig`, `checkEnv`, `envOr`, `requireAuth`
- `syslog.go`: facility/severity tables, RFC 5424 field validation, `buildSyslog` (header + control-character scrub), `frameFor` (RFC 6587 octet counting)
- `forwarder.go`: the collector connection (`forwarder`: lazy dial, reuse, liveness probe, one reconnect, per-frame write deadline)
- `server.go`: intake limits and timeouts, the per-request forwarding deadline, `server`/`newServer` (config validation), the HTTP handler and `/healthz`, `authMatches`, `serve`/`newHTTPServer`, `newHealthServer`
- `tls.go`: the intake's certificate (`intakeTLS`, read again per connection) and the check of the caller's role (`fromAPI`)
- `peek_linux.go` / `peek_other.go`: non-blocking `MSG_PEEK` liveness check on Linux, stub elsewhere
- Tests: `bridge_test.go` (end-to-end handler, forwarder and lifecycle tests) plus one `<file>_test.go` for each source file except `main.go` and `peek_other.go` (`config_test.go`, `syslog_test.go`, `forwarder_test.go`, `server_test.go`, `peek_linux_test.go`), `tls_test.go` with `certs_test.go` (callers let in and refused, missing certificate, health port), `config_check_test.go` (startup checks), `deadline_test.go` (per-request forwarding deadline), `tls_drop_test.go` (dropping a stalled TLS connection without delay) and `udp_oversize_test.go` (a record too large for one UDP datagram)
- `go.mod` (own module, not in Gameplane's `go.work`; stdlib only), `Dockerfile` (built from the Gameplane repository root), `README.md`

## External interface / contracts

**Listeners:** the intake (`LISTEN_ADDR`, `:8515`, mTLS) and the health port (`HEALTH_ADDR`, `:8081`, plain, `GET /healthz` only: `404` for other paths and `405` for other methods, both with an empty body).

**Intake endpoints:**
- `POST /` — forward JSON body as syslog record
  - Request: any Content-Type, JSON body up to 64 KiB
  - Response: `204 No Content` (record written to collector connection; best effort, may be lost if collector closes concurrently); `400 Bad Request` if body empty, unreadable or over 64 KiB; `401 Unauthorized` if `AUTH_HEADER` is set and does not match; `405 Method Not Allowed` for GET/other; `413 Request Entity Too Large` if the record is too large for one UDP datagram (permanent: the sender should not retry it); `502 Bad Gateway` if forward to collector fails for any other reason
- `GET /healthz` — Kubernetes probe
  - Response: `200 OK` with body "ok"

**Transports:**
- TCP (RFC 6587 octet-counting framing): `<decimal-length> <message>`, reliable for audit trails
- UDP: bare message, one datagram per record; a record too large for one datagram is not sent and gets `413`; the bridge does not retry it and keeps the socket
- TLS: wraps TCP in verified TLS 1.2+; `SYSLOG_TLS=true` (requires `SYSLOG_NETWORK=tcp`). `SYSLOG_TLS` must be `true`, `false` or empty: any other value (such as `TRUE` or `yes`) stops startup, so a typo cannot silently send records in plaintext

**Auth:**
- Caller: TLS 1.3 with a client certificate of the authority in `ca.crt` whose one URI is `spiffe://gameplane.internal/ns/<namespace>/part/api`. Any other caller is refused in the handshake. Files are read again for each new connection; damaged ones refuse new connections
- Shared token: when the `AUTH_HEADER` environment variable is set, the HTTP request `Authorization` header must match exactly (constant-time comparison of SHA-256 digests); without it the relay refuses to start unless `ALLOW_UNAUTHENTICATED=true`, which accepts any POST

## Key invariants

- Forwards the received JSON body without parsing, validating or understanding it (schema-agnostic). It is not byte for byte: `strings.TrimSpace` removes leading and trailing whitespace (a body empty after that is `400`), and `buildSyslog` replaces every control character with a space (see RFC 5424 below) and turns invalid UTF-8 bytes into U+FFFD
- Prefers TCP over UDP for audit/compliance trails (UDP has no delivery confirmation; TCP surfaces a dead collector as a 502)
- Connection reuse: lazily dials once, then reuses; before a TCP connection is reused, a liveness check (a zero-wait socket peek on Linux, falling back to a 5 ms read when the peek is inconclusive or elsewhere) looks for a close by the collector, and the bridge redials if it finds one; on write error, closes and reconnects once before surfacing the error, except when a record is too large for one UDP datagram (`EMSGSIZE`), which keeps the socket and is not retried. The probe is best-effort, not a delivery guarantee: a collector close whose FIN/RST lands after the probe goes unnoticed, and one record may then be written into the dead connection (reported as `204`: written to connection, best effort); the next write detects the close and reconnects, returning `204` on successful retry or `502` if the retry fails. Syslog framing has no acknowledgement, so this cannot be closed without a different transport
- Write deadline per frame (5s default) prevents a collector that accepts but does not drain from blocking indefinitely and wedging the handler behind the connection mutex; the handler also gives each request an overall forwarding deadline (`forwardTimeout`, 10 s: twice the API's 5 s webhook client timeout) covering the wait for the connection, the dial, the write and the one retry, after which it answers `502`. The deadline does not rely on the sender cancelling; it also caps each write deadline, and no retry starts once it has passed. A dropped TLS connection is closed at the socket without a `close_notify` alert, because crypto/tls gives that alert its own 5 s write deadline and a collector that stopped reading would otherwise hold the `502` up to 5 s past the deadline.
- RFC 5424 compliance: formats message as `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`; replaces every control character (C0, DEL and C1) in the body with a space, so each syslog record is one line and a body cannot inject terminal escapes or extra records; PROCID, MSGID, STRUCTURED-DATA are "-"
- `APP_NAME` and `SYSLOG_HOSTNAME` are validated at startup the same way `FACILITY`/`SEVERITY` are: each must be 1*max PRINTUSASCII (RFC 5424 %d33-126, no spaces or control bytes), APP-NAME capped at 48 bytes and HOSTNAME at 255 bytes, or `newServer` rejects the config before the process starts serving. An empty value is accepted and rendered as the RFC 5424 nil value `-`; when `SYSLOG_HOSTNAME` is empty the OS hostname is used instead, and an OS hostname that fails the same check (or can't be read) falls back to `-`

## Dependencies

**Go 1.27.5** (`toolchain go1.27.5` in `go.mod` and the `golang:1.27.5-alpine` image builder, for the GO-2026-7051 standard library fix; the `go` minimum stays 1.27.4 so Gameplane's dev containers, which build with `GOTOOLCHAIN=local`, still compile it), own `go.mod` (not part of Gameplane's `go.work`)

**Imports:** stdlib only (`crypto/tls`, `net`, `net/http`, `log/slog`, `sync`, `time`, `context`, etc.). No external dependencies.

## Security considerations

- **Auth boundary:** the caller's certificate (role `api`), then the shared token (`AUTH_HEADER` env var) gates who may inject records (token: constant-time comparison; required unless `ALLOW_UNAUTHENTICATED=true` opts in to an open intake)
- **TLS transport:** `SYSLOG_TLS=true` wraps the TCP connection in verified TLS 1.2+, protecting audit events in transit
- **Trust boundary:** API ← audit-syslog-bridge ← SIEM/syslog collector. The bridge forwards each body once (not parsed; whitespace trimmed and control characters replaced) and is stateless, so it does not amplify or replay events
- **DoS mitigation:** inbound body capped at 64 KiB; each request must arrive in full (headers and body) within 15 s (`http.Server.ReadTimeout`, with a 10 s header bound) and idle keep-alive connections close after 120 s; the per-frame write deadline and the 10 s per-request forwarding deadline bound the collector side, so a misbehaving client/collector cannot wedge the process

## Testing & coverage

**Coverage gate:** 85% (`.testcoverage.yml`). Tests cover HTTP handler (methods, auth, empty and oversized body), RFC 5424 framing, APP-NAME/HOSTNAME/facility/severity validation, TCP/UDP forward, connection reuse, reconnect after the collector closes the connection (plain TCP and TLS), reconnect-after-write-failure, write deadline enforcement, the per-request forwarding deadline (502 without sender cancel, write capped by the context deadline, no retry after it), forward-failure 502 (including a collector that has gone away), the 413 for a record too large for one UDP datagram (connection kept, next record delivered), the intake read bound, graceful shutdown on context cancel, listen errors, env-var defaults and every variable read, the PRI computation, and the Linux socket peek (idle, pending data, peer close, TLS unwrap). Uncovered: `main()`/`run()` process signal wiring, which is not unit-testable, and a few error branches. CI measured 91.6% on 2026-12-21.

## References

- [`README.md`](README.md) — behavior table, config env-vars, transport tradeoffs, run instructions
- [`docs/security.md`](https://github.com/GameplanePanel/Gameplane/blob/master/docs/security.md) — audit integrity, threat model, pre-auth privacy (login page anonymity is separate; the bridge sits behind auth)
- [`docs/install.md#audit-log`](https://github.com/GameplanePanel/Gameplane/blob/master/docs/install.md#audit-log) — Helm values to enable syslog-bridge, auth-header Secret wiring
- API audit webhook sink (`api/internal/audit/audit.go`) — `WebhookSink` calls `POST https://gameplane-audit-syslog-bridge.<namespace>.svc:8515/` with audit events
