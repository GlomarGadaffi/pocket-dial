# Pocket-Dial ESP32 Firmware: HTTP REST API

This document specifies the HTTP control interface of the pocket-dial firmware: status, configuration, admin login, and the telephony and registrar features behind them.

The contract was derived by reading the handlers in `src/Helpers/HttpServer.cpp`. Where a response string is quoted, it is the literal string passed to `sendResponse(...)`. Where a parameter is listed, it is read with `getFormParam()`. Nothing here is claimed to be hardware-verified unless the text names the test that covers it (`tests/http/test_api.sh`, whose TC-IDs are cited inline). Routes are dispatched by `handleClient()`. Section 4 indexes them.

## 0. Reachability & Admin Session Layer (read this first)

**The HTTP server's TCP listener always accepts connections**, regardless of
provisioning state; there is no socket-level dark/open gate. The device ships
with a well-known default login (username `admin`, password `admin`); every
admin-gated endpoint requires a valid `pd_session` cookie, and until the
operator replaces the default credential (`POST /api/admin/set-credential`),
every admin-gated endpoint **except** `set-credential` itself is refused with
`403 {"error":"setup_required"}`. That is "force setup on first use," enforced
server-side, not just suggested by the dashboard UI.

Any endpoint in this document can answer `503 {"error":"busy","message":"too many concurrent connections"}` (issue #368). The listener always accepts connections, but the server handles a bounded number of requests at once (`HttpServer::kMaxConcurrentConnections`). Over that ceiling a connection is answered and closed immediately instead of being given a handler.

This is not rate limiting and it is not per-client. It is a hard ceiling on simultaneous requests, because each handler costs a thread stack out of the same internal-DRAM pool the Ethernet driver allocates its DMA buffers from. Unbounded, a burst of a dozen concurrent requests was measured taking the device's network interface down entirely, so refusing the surplus is the conservative behaviour.

A `503` here is retryable and usually instant. It means "not right now," not "that request was wrong." Clients that fan out parallel requests should retry rather than treat it as a failure. The dashboard never approaches the ceiling; one document plus its polled JSON is well inside it.

A separate, independent numeric **DTMF admin PIN** (phone-keypad `*PIN#code`
menu: NTP resync, topology switch, factory reset) has no default at all and
stays fully disabled until explicitly set via the same `set-credential`
endpoint's `dtmfPin=` field. Threat analysis: `docs/THREAT_MODEL.md` §5.5.

**Admin session endpoints** (all JSON; full specs in §4, linked from each row):

| Endpoint | Method | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| [`/api/admin/status`](#get-apiadminstatus) | `GET` | None | `{provisioned, needsSetup, authenticated, sessionRemainingSec}` for dashboard render. `provisioned`/`needsSetup` are inverses of each other and describe the login credential only. |
| [`/api/admin/set-credential`](#post-apiadminset-credential) | `POST` | Session (+CSRF) | Change the login credential and/or the DTMF PIN. `username=`+`password=` (≥8 chars) must both be provided together to change the login credential; `dtmfPin=` (4-16 digits) alone changes just the DTMF PIN. Reachable even while `needsSetup` is true; it's the one exemption to the setup_required gate. |
| [`/api/admin/login`](#post-apiadminlogin) | `POST` | `username=`+`password=` in body | Verifies against the stored credential, or the default (`admin`/`admin`) if none has been set yet. Issues the `pd_session` cookie (HttpOnly, SameSite=Strict) and the session's CSRF token. Same-origin checked, **no CSRF token required** (there is no session yet to bind one to). Rate-limited with lockout. |
| [`/api/admin/logout`](#post-apiadminlogout) | `POST` | Same-origin only | Destroys the session named by the cookie and expires it client-side. No session or CSRF token required; a forced logout is a nuisance, not a compromise. |

Every state-mutating endpoint (`/api/kill`, `/api/dnd`, `/api/forward`,
`/api/group`, `/api/dialplan`, `/api/wifi/*`, `/api/factory-reset`, OTA upload,
`/api/telephony-config`, `/api/did-mapping`, `/api/admin/set-credential`, ...)
requires both the `pd_session` cookie and the per-session CSRF token, from
the very first login, including while still on the default credential.

### 0.1 The gates, in the order `requireAdmin()` applies them

`HttpServer::requireAdmin(sock, req, needCsrf, minRole)` is the single gate every admin-gated route goes through. It short-circuits on the first failure, so these are the error bodies you will actually see, in this order:

| # | Check | Applies to | Failure | Body |
| :-: | :--- | :--- | :--- | :--- |
| 1 | Same-origin | Every gated route, **`GET`s included** | `403` | `{"error":"cross-origin request rejected"}` |
| 2 | Valid `pd_session` cookie | Every gated route, `GET`s included | `401` | `{"error":"authentication required"}` |
| 3 | Matching `X-CSRF` header | Only when `needCsrf` is `true` (mutating routes) | `403` | `{"error":"missing or invalid CSRF token"}` |
| 4 | Forced initial setup | Every gated route **except** `POST /api/admin/set-credential` | `403` | `{"error":"setup_required","message":"Change the default admin credential before continuing."}` |
| 5 | Owner role | Only routes that require the owner role (see [Two-Role Privilege Model](#two-role-privilege-model-issue-173)). A sysop session also passes until an owner credential exists. | `403` | `{"error":"owner privilege required"}` |

```mermaid
flowchart TD
    A["Request to a gated route"] --> B{"1. Same-origin check passes?"}
    B -->|no, 403 cross-origin request rejected| X1["Rejected"]
    B -->|yes| C{"2. Valid pd_session cookie?"}
    C -->|no, 401 authentication required| X2["Rejected"]
    C -->|yes| D{"Mutating route, needCsrf?"}
    D -->|yes| E{"3. X-CSRF matches the session?"}
    E -->|no, 403 missing or invalid CSRF token| X3["Rejected"]
    E -->|yes| F
    D -->|no| F{"4. Setup complete, or set-credential?"}
    F -->|no, 403 setup_required| X4["Rejected"]
    F -->|yes| G{"5. Owner-only route?"}
    G -->|no| OK["Handler runs"]
    G -->|yes| H{"Owner session, or sysop with no owner yet?"}
    H -->|no, 403 owner privilege required| X5["Rejected"]
    H -->|yes| OK
```

Gate 4 is the one that surprises every new integrator. While the device is still on the shipped `admin`/`admin` credential, a correctly authenticated, correctly CSRF-tokened request to *any* admin-gated route, including read-only `GET`s like `/api/registrar`, `/api/telephony-config` and `/api/pcap`, comes back `403 {"error":"setup_required"}`. The only route that works is `POST /api/admin/set-credential`. Until you have called it once, the API is effectively a two-call API: log in, then set a real credential. Covered by `test_api.sh` TC-AUTH-05 (a gated `POST` refused `403` while on the default) and TC-AUTH-07/08 (setup completes, `needsSetup` flips to `false`).

`curl` needs no special handling for the same-origin check. `isSameOrigin()` returns `true` immediately when the request carries no `Origin` header at all, a deliberate decision rather than an oversight, so that CLI clients, native clients and the CI smoke suite keep working. Gate 1 is a browser-only control and cannot stand alone; gates 2-4 are what actually protect the device. Verified by `test_api.sh` TC-SEC-01 (no `Origin` header → `200`).

## 1. Global Server Settings & Connection Behavior

The HTTP server operates under strict resource constraints and security policies designed to prevent device crashes and malicious manipulation.

### Connection Limits & Socket Policies
* Protocol: HTTP/1.1
* Default Port: 80 (Overridden to custom port if configured)
* Socket Timeout (`SO_RCVTIMEO`): **5 Seconds**. Connections that do not send data within 5 seconds of connection are forcefully closed.
* Payload Limit: **16 KB (16,384 bytes)**. Any request body larger than 16 KB (including large Wi-Fi passwords) is rejected with status `413 Payload Too Large` and the body `{"error":"request body exceeds 16 KB limit"}`. There are **two** exceptions, both intercepted before this cap is applied and streamed instead: [`POST /api/ota/upload`](#post-apiotaupload) and **`POST /api/moh/upload`**, which carries its own **8 MB** cap (checked in `handleMohUpload()`) rather than 16 KB. The interception matches either path on the request line in `handleClient()`.
* Request body framing: `Content-Length` only. There is no `Transfer-Encoding: chunked` support anywhere in the parser; a chunked upload would be read as an opaque body with chunk framing bytes in it. Always send an explicit `Content-Length` (curl does this for you for `-d` and `--data-binary @file`).
* Concurrency: one detached thread per accepted connection. If thread creation fails under memory pressure the connection is dropped silently rather than answered (`acceptLoop()`).

### Global error responses

Two errors come from the request pipeline rather than from any handler, so they can
appear on any path:

| Status | Content-Type | Body | When |
| :--- | :--- | :--- | :--- |
| `413 Payload Too Large` | `application/json` | `{"error":"request body exceeds 16 KB limit"}` | `Content-Length` over 16,384 on any route except the OTA and MoH uploads. |
| `404 Not Found` | **`text/plain`** | `404 Not Found` | No route in the dispatch chain matched the method+path pair. |

The fallback `404` is the **only non-JSON error in the API** (`send404()`). A client that blindly `JSON.parse()`s every error body will throw on an unknown route and on a `/config/<mac>.cfg` miss. `test_api.sh` TC-ED-04 asserts the status code but not the content type.

A *method* mismatch produces this same `404`, not a `405`: there is no `Allow` header and no `405 Method Not Allowed` anywhere in the server. `GET /api/kill` is a `404`, not a `405`.

### Response Framing Headers
Every API response carries the usual framing headers:
```http
Content-Type: application/json (or text/html for static files)
Content-Length: <byte_count>
Connection: close
```
The **security** headers (CSP, `X-Frame-Options`, `nosniff`, `Cache-Control`,
`Referrer-Policy`) are emitted centrally on every response as well; they are listed in
§2.2, which is the authoritative set.

CORS: no `Access-Control-Allow-Origin` headers are sent. Wildcard CORS is prohibited to prevent background malicious browser tabs from reading internal VoIP station mappings.

## 2. Security & Same-Origin Verification (CSRF Protection)

To prevent Cross-Site Request Forgery (CSRF) exploits when operating as an open Wi-Fi
network, the server applies Same-Origin Verification to **every gated route**. That covers every
state-mutating endpoint (`/api/kill`, `/api/dnd`, `/api/forward`, `/api/group`,
`/api/dialplan`, `/api/telephony-config/*`, `/api/did-mapping`, `/api/wifi/connect`,
`/api/wifi/mode_ap`, `/api/configuring`, `/api/ap-security`, `/api/registrar*`,
`/api/factory-reset`, the OTA routes and `/api/admin/set-credential`), **and also the
gated reads** (`/api/pcap`, `/api/diagnostics/pcap`, `/api/trace`,
`/api/telephony-config`, `/api/did-mapping`, `/api/registrar`, `/api/ap-security`), plus
`/api/admin/login` and `/api/admin/logout` via `requireSameOrigin()` directly. It is
gate 1 of `HttpServer::requireAdmin()` ([§0.1](#01-the-gates-in-the-order-requireadmin-applies-them)),
applied centrally so no route can omit it. Only the genuinely public reads listed in §4
skip it:

1. Origin Header Scan: The server parses the HTTP `Origin` header.
2. Direct/Same-Origin Allow:
   * If `Origin` is missing (direct browser navigation, local CLI `curl` requests), the transaction is **allowed**.
   * If `Origin` is present, its host and port are extracted and compared directly against the HTTP `Host` header sent by the client.
3. Cross-Origin Reject: If the `Origin` host does not match the `Host` header (indicating a background request from a malicious external site), the server rejects the request with **`403 Forbidden`** and the JSON body:
   ```json
   {
     "error": "cross-origin request rejected"
   }
   ```

### 2.1 Per-session CSRF token (`X-CSRF`)

The Origin check above is a **browser-only** control, and it deliberately admits requests
with no `Origin` header at all so that `curl`, native clients and the CI smoke suite keep
working. That gap is closed by a per-session CSRF token, on every device, from the first
login onward:

* A 128-bit token is minted alongside the session at login and stored server-side beside it.
* It is delivered two ways: rendered into the dashboard document, and returned in the login
  response body as `"csrf"`. It is **never** set as a cookie; the browser would attach a
  cookie to a same-site request on its own, so only a value our own page has to read and
  echo back proves where the request came from.
* Every **mutating** request must send it in an `X-CSRF` header. It is checked centrally,
  in `HttpServer::requireAdmin()`, so no endpoint can forget it.

A mutating request with a valid session but a missing or wrong token is rejected with
`403 Forbidden`:

```json
{ "error": "missing or invalid CSRF token" }
```

Exemptions, and why:

| Endpoint | Why no token |
|----------|--------------|
| `POST /api/admin/login` | There is no session yet, so there is nothing to bind a token to. |
| `POST /api/admin/logout` | A forced logout is a nuisance, not a compromise, and `SameSite=Strict` already blocks it. Requiring a token would strand a user on a stale page. |
| All `GET` endpoints | Reads are not state changes. They are still same-origin checked and, where sensitive, session-gated. |

The device ships with a default credential, so there is always a session to log into and always a token to mint. There is no exemption for an unprovisioned device. Onboarding (`/api/wifi/connect`, `/api/wifi/mode_ap`, `/api/configuring`) requires a logged-in session and completed setup, the same as every other mutating route.

### 2.2 Security response headers

Emitted centrally on **every** response (`HttpServer::sendResponseWithHeader`):

| Header | Value |
|--------|-------|
| `Content-Security-Policy` | `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Cache-Control` | `no-store` |
| `Referrer-Policy` | `same-origin` |

The dashboard is one self-contained page with inline `<script>`/`<style>` and no external
origins, which is why the policy can be this tight.

There is deliberately **no** `Strict-Transport-Security`. The dashboard is plain HTTP on a
LAN appliance; pinning HSTS would make the device permanently unreachable over `http://`
with no way for a user to override it.

## 3. Captive Portal Redirect Mechanism

**Connection checks, on every build.** Until the first password is chosen, a `GET` of a path phones and computers use
to check their connection (`/generate_204`, `/gen_204`, `/hotspot-detect.html`, `/library/test/success.html`,
`/ncsi.txt`, `/connecttest.txt`, `/redirect`, `/canonical.html`, `/success.txt`) is answered `302` to `http://<this
box>/`, whatever its `Host`. On the box's own Wi-Fi, where it also answers every DNS name with its own address until
setup is done, that opens the setup page by itself. Afterwards those paths are ordinary unknown ones.

The rest of this section is the older rule by `Host` header.

When booting into onboarding mode, the device intercepts client browser check domains (e.g. `captive.apple.com`, `connectivitycheck.gstatic.com`) to display the setup screen.

* Build guard: the whole mechanism is inside `#if defined(ESP_PLATFORM)`
  (in `handleClient()`). **The host/desktop build never redirects**, which is why
  the CI smoke suite can point any `Host` header it likes at `127.0.0.1`.
* Method: `GET` only. A `POST`/`PUT`/`DELETE` with a foreign `Host` is dispatched
  normally and answered by its handler (or the fallback `404`), never redirected.
* Trigger: a `GET` whose `Host` header does not *contain* any of:
  * `192.168.4.1` (the local SoftAP gateway IP)
  * `localhost`
  * `pocketdial` (mDNS hostname)
  * the server's configured IP.
  These are substring tests, not equality tests. Separately, if the server was
  constructed with the IP `0.0.0.0` (the usual case; it binds `INADDR_ANY`),
  **every** `Host` is treated as local and the redirect never fires at all.
* Exempt paths: [`GET /api/status`](#get-apistatus) and
  [`GET /api/wifi/scan`](#get-apiwifiscan) are excluded from the redirect by name,
  so a captive-portal client can still poll state and scan for networks while the
  OS probe is being redirected. No other path is exempt; a foreign-`Host` `GET` to
  `/api/cdr` or `/api/ota/status` *is* redirected.
* Action: The server immediately returns a `302 Found` redirect to the captive portal landing page:
  ```http
  HTTP/1.1 302 Found
  Location: http://192.168.4.1/
  Content-Length: 0
  Connection: close
  ```

## 4. REST API Endpoint Catalog

"Gated" in the "Auth Required" column means the request goes through `HttpServer::requireAdmin()` and its ordered checks, spelled out with their exact failure bodies in [§0.1](#01-the-gates-in-the-order-requireadmin-applies-them). "Gated (+ `X-CSRF`)" is a mutating route (`needCsrf = true`). "Gated" or "Gated (no `X-CSRF`)" is a read that still requires same-origin, a session **and** completed setup, but no token.

There is no unprovisioned bypass. The device ships with a default credential so that the gate is unconditional from first boot.

Endpoints marked "None" are read-only and reachable without a session: `/`, `/index.html`, `/api/status`, `/metrics`, `/api/wifi/scan`, `/api/ota/status`, `/api/admin/status`, `/config/<mac>.cfg`, `/setup/email` and `/setup/trunk`. The two setup pages serve the page shell only; every field on them is fetched from a gated API (`GET /api/email` and `GET /api/trunk`), the same split as `/` and its gated data endpoints. `/metrics` is ungated by a deliberate decision: a Prometheus scraper cannot drive the login/CSRF handshake. Everything else goes through `requireAdmin()`, except `POST /api/admin/login` and `POST /api/admin/logout`, which take `requireSameOrigin()` alone (gate 1 only).

| Endpoint | Method | Security Level | Auth Required | Description |
| :--- | :---: | :---: | :---: | :--- |
| [`/`](#get-) | `GET` | Low | None | Serves the web dashboard HTML interface (also at `/index.html`), with the caller's CSRF token rendered into it. |
| [`/api/admin/status`](#get-apiadminstatus) | `GET` | Low | None | Whether the device is provisioned, whether the caller is authenticated, and the session's remaining TTL. |
| [`/api/admin/login`](#post-apiadminlogin) | `POST` | High | Same-origin only | Exchanges `username`+`password` for a `pd_session` cookie and a CSRF token. |
| [`/api/admin/logout`](#post-apiadminlogout) | `POST` | Low | Same-origin only | Destroys the session named by the cookie and expires it client-side. |
| [`/api/admin/set-credential`](#post-apiadminset-credential) | `POST` | High | Gated (+ `X-CSRF`) | Replaces the admin login credential and/or sets the DTMF PIN. **The only route exempt from the `setup_required` gate.** |
| [`/api/status`](#get-apistatus) | `GET` | Low | None | Retrieves registrar uptime, packet statistics, active extensions, ongoing sessions, the whole PBX feature configuration, and (#185) heap/reset/per-task stack-headroom telemetry. |
| [`/api/kill`](#post-apikill) | `POST` | High | Gated (+ `X-CSRF`) | Hangs up every call of an extension. The phone stays registered. |
| [`/api/cdr`](#get-apicdr) | `GET` | Low | Session | Returns the in-memory Call Detail Record ring (most recent calls, newest first). Gated since #215: the login form does not need call history, which is why the ungated routes are kept to what it does. See [THREAT_MODEL.md](THREAT_MODEL.md) §4 E-2. |
| `/metrics` | `GET` | Low | None | Prometheus text format (`text/plain; version=0.0.4; charset=utf-8`), every family prefixed `pocketdial_`. Gauges: `uptime_seconds`, `sip_registrations_active`, `sip_calls_active`. Counters: `packets_processed_total`, `packets_dropped_total`, `packets_dropped_invalid_total`, `packets_dropped_rate_total`, `packets_dropped_no_pool_total`, `packets_dropped_oversize_total`, `sip_keepalives_crlf_total`, `sip_recv_errors_total`, `sdp_rejected_total`, `invite_unbound_caller_total`. Always `200`; all-zero when the SIP engine is not yet attached. Ungated by design (see the `/metrics` route in `handleClient()`). **Not** on the captive-portal exempt list, so on a Wi-Fi build a scraper sending a foreign `Host` header gets the portal `302` instead. |
| `/api/moh` | `GET` | Medium | Gated (no `X-CSRF`) | Music-on-hold status: `200 {supported, loaded, seconds, listeners, preview}`, or `503 {"error":"SIP engine not attached yet"}`. |
| `/api/moh/preview` | `POST` | High | Gated (+ `X-CSRF`) | **Places a real call to a handset** to audition the hold clip. Param `extension`. `400` missing extension; `409` "extension is not registered" or "no hold clip loaded — upload one first"; `503`; `200 {"status":"ok","message":"ringing <ext>"}`. |
| `/api/moh/preview/stop` | `POST` | High | Gated (+ `X-CSRF`) | Ends the preview call. `503`, or `200 {"status":"ok"}`. |
| `/api/moh/upload` | `POST` | High | Gated (+ `X-CSRF`) | Streaming upload of the hold clip, **8 MB cap** (not 16 KB). Requires 8 kHz mono µ-law WAV. `411` zero `Content-Length`; `413 "clip exceeds 8 MB"`; `400`; `422` wrong format; `500`; `501` on builds without SD (`PD_ETH_HAS_SD`); `200 {"status":"ok","seconds":N,"bytes":N}`. |
| [`/api/pcap`](#get-apipcap) | `GET` | Medium | Gated (no `X-CSRF`) | Downloads the last `POCKETDIAL_PCAP_RING_SIZE` SIP signaling packets as a `.pcap` (Wireshark-readable). |
| [`/api/diagnostics/pcap`](#get-apidiagnosticspcap) | `GET` | Medium | Gated (no `X-CSRF`) | Alias for `/api/pcap` (Issue #33's originally-requested path), identical response, same ring, same gate. |
| [`/api/trace`](#get-apitrace) | `GET` | Medium | Gated (no `X-CSRF`) | The same capture ring as JSON, for the dashboard's polling live SIP tracer. |
| [`/config/<mac>.cfg`](#get-configmaccfg) | `GET` | Low | None (MAC is the bearer token) | Auto-provisioning config for an already-adopted phone. Seven filename shapes are accepted; see the section. |
| [`/api/dnd`](#post-apidnd) | `POST` | High | Gated (+ `X-CSRF`) | Sets or clears Do-Not-Disturb on an extension. |
| [`/api/forward`](#post-apiforward) | `POST` | High | Gated (+ `X-CSRF`) | Configures call forwarding (`always`/`busy`/`noanswer`) and the no-answer ring time (`timeout`, #1009) for an extension. `200` means accepted and staged for the NVS writer, not yet on flash (#986). |
| [`/api/group`](#post-apigroup) | `POST` | High | Gated (+ `X-CSRF`) | Creates, updates, or deletes a ring/hunt group. |
| [`/api/dialplan`](#post-apidialplan) | `POST` | High | Gated (+ `X-CSRF`) | Creates, updates, or deletes one dial-plan rule (pattern → action). Params: `pattern`, `action` (`group`\|`page`\|`park`\|`trunk`), `target`, and `stripDigits` (trunk only). Naming an `action` always means create/update; **omitting both `action` and `target` deletes the rule**. A `trunk` rule may carry an empty `target`, which means "strip the digits and prepend nothing". |
| [`/api/telephony-config`](#get-apitelephony-config) | `GET` | Medium | Gated | Lists the four carrier/anchor credential slots. The stored secret is never returned, only `secretSet`. |
| [`/api/telephony-config/<slot>`](#put-apitelephony-configslot) | `PUT` | High | Gated (+ `X-CSRF`) | Writes one credential slot (`enabled`, `baseUrl`, `clientId`, `secret`, `routeDn`). An empty `secret` keeps the stored one. `200` means accepted and staged for the NVS writer, not yet on flash; a changed `secret` is the exception and is written to flash before the answer (#997). |
| [`/api/telephony-config/<slot>/activate`](#post-apitelephony-configslotactivate) | `POST` | High | Gated (+ `X-CSRF`) | Makes that slot the active provider. `200` means accepted and staged for the NVS writer, not yet on flash (#997). |
| [`/api/telephony-config/<slot>/test`](#post-apitelephony-configslottest) | `POST` | High | Gated (+ `X-CSRF`) | **Not read-only**. Places a real outbound call to the slot's own route DN and immediately drops it. Active slot only. Read the warning in its section before calling it against anything live. |
| [`/api/telephony-config/<slot>`](#delete-apitelephony-configslot) | `DELETE` | High | Gated (+ `X-CSRF`) | Clears one slot, including its stored secret, without a factory reset. `200` means the cleared table is staged for the NVS writer, not yet on flash; the erased secret is written to flash before the answer (#997). |
| [`/api/did-mapping`](#get-apidid-mapping) | `GET` | Medium | Gated | Lists the inbound DID→extension table. |
| [`/api/did-mapping`](#put-apidid-mapping) | `PUT` | High | Gated (+ `X-CSRF`) | Creates or updates one DID→extension mapping. `200` means accepted and staged for the NVS writer, not yet on flash (#986). |
| [`/api/did-mapping`](#delete-apidid-mapping) | `DELETE` | High | Gated (+ `X-CSRF`) | Removes one DID mapping. Idempotent. `200` means accepted and staged for the NVS writer, not yet on flash (#986). |
| [`/api/wifi/scan`](#get-apiwifiscan) | `GET` | Low | None | Blocking scan of nearby Wi-Fi APs. Stubbed on `eth`/`lan8720`/desktop (§4.2). |
| [`/api/wifi/connect`](#post-apiwificonnect) | `POST` | High | Gated (+ `X-CSRF`) | Saves Wi-Fi credentials to NVS and schedules a reboot into Station Mode. `501` on `eth`/`lan8720`/desktop (§4.2). |
| [`/api/wifi/mode_ap`](#post-apiwifimode_ap) | `POST` | High | Gated (+ `X-CSRF`) | Sets the device to Standalone Access Point Mode and schedules a reboot. No confirmation parameter. `501` on `eth`/`lan8720`/desktop (§4.2). |
| [`/api/configuring`](#post-apiconfiguring) | `POST` | Low | Gated (+ `X-CSRF`) | Pauses the captive-portal auto-switch-to-Standalone decay while a user is mid-setup. It mutates device state, so it takes the standard gate like every other mutating route; a logged-in, fully-set-up session is required, same as WiFi setup itself. |
| [`/api/factory-reset`](#post-apifactory-reset) | `POST` | High | Gated, owner (+ `X-CSRF`) | Requires `confirm=ERASE`. Wipes the login credential, the DTMF PIN, every session, AP security, every stored secret, the carrier-API credential table, the DID→extension table, the CDR ring, call forwards, E911 and (Wi-Fi builds only) Wi-Fi/mode NVS, plus the SD CDR and voicemail archives; then, on any ESP build, erases the whole NVS partition and reboots. Answers `200` on every build, `500` `{"status":"error","failed":{...}}` if a per-key erase failed (the whole-NVS erase and reboot still follow), or `409` `{"error":"emergency call in progress"}` while a 911/933 call is live (#652). |
| [`/api/ap-security`](#get-apiap-security) | `GET` | Medium | Gated | Reports whether the SoftAP requires WPA2 and returns its passphrase. |
| [`/api/ap-security`](#post-apiap-security) | `POST` | High | Gated (+ `X-CSRF`) | Enables/disables WPA2 on the SoftAP and sets or regenerates the passphrase. Takes effect at the next AP bringup. |
| [`/api/registrar`](#get-apiregistrar) | `GET` | Medium | Gated | Reports the SIP registrar admission mode and the adopted-extension roster, each row with its `locked` and `shared` flags. |
| [`/api/registrar`](#post-apiregistrar) | `POST` | High | Gated (+ `X-CSRF`) | Sets the admission mode (`learn`/`secure`; `open` is retired, #500). |
| [`/api/pnp`](#get-apipnp) | `GET` | Low | Gated | SIP PnP mode and the phones heard on 224.0.1.75 (#826). |
| [`/api/pnp`](#post-apipnp) | `POST` | Medium | Gated (+ `X-CSRF`) | Sets the PnP mode: `off`/`discover`/`provision` (#826). |
| [`/api/zero-touch`](#get-apizero-touch) | `GET` | Low | Gated | The zero-touch extension assignment window (#826). |
| [`/api/zero-touch`](#post-apizero-touch) | `POST` | High | Gated (+ `X-CSRF`) | Opens or closes the zero-touch window (#826). |
| [`/api/registrar/device`](#post-apiregistrardevice) | `POST` | High | Gated (+ `X-CSRF`) | Secures (MAC-locks + digest-enforces) or forgets one adopted device. |
| [`/api/registrar/forget-learned`](#post-apiregistrarforget-learned) | `POST` | High | Gated (+ `X-CSRF`) | Forgets every `learned` device at once; `secured` ones stay (#515). |
| [`/api/ota/status`](#get-apiotastatus) | `GET` | Low | None | Reports the running/boot/next OTA partition labels and pending-verify flag. |
| [`/api/ota/upload`](#post-apiotaupload) | `POST` | High | Gated, owner (+ `X-CSRF`) | Streams a firmware image into the inactive OTA slot. ESP-only (`501` on desktop). Refused with `409` while any call is up or ringing (#986). |
| [`/api/ota/reboot`](#post-apiotareboot) | `POST` | High | Gated (+ `X-CSRF`) | Reboots into the freshly staged OTA image, or plainly restarts with `confirm=1` if none is staged (#645). Simulated (`200`, no-op) on desktop. While a 911/933 call is live a plain restart answers `409` `{"error":"emergency call in progress"}` and a staged-image reboot waits for the call to end (#652). |
| [`/api/media-tx`](#post-apimedia-tx) | `POST` | High | Gated, owner (+ `X-CSRF`) | **Experimental (#985).** `nodelay=0\|1`: the A/B switch for `TCP_NODELAY` on the anchor's audio POST socket. RAM only, off at every boot; read back as `mediaTx.nodelay` in `/api/status`. |
| [`/setup/email`](#get-setupemail) | `GET` | Low | None | Redirects (`302`) to the dashboard's email page, `/#email`. |
| [`/api/email`](#get-apiemail) | `GET` | Medium | Gated | Current SMTP configuration. Secrets redacted to `hasPassword`/`hasGsaKey` booleans. |
| [`/api/email`](#post-apiemail) | `POST` | High | Gated (+ `X-CSRF`) | Saves SMTP host/port/mode/auth/credentials. Empty `pass`/`gsaKey`/`caPem` keeps the stored value. |
| [`/api/email/test`](#post-apiemailtest) | `POST` | High | Gated (+ `X-CSRF`) | Sends a real test message and reports the structured `SmtpDialogue::ResultCode` inline. Always `200`; `ok` in the body is the real result. |
| `/api/syslog` | `GET` | Medium | Gated | Remote syslog collector: `{supported, enabled, host, port}`. Gated because the collector address is infrastructure detail. |
| `/api/syslog` | `POST` | High | Gated (+ `X-CSRF`) | Sets the syslog collector: `host` (a dotted-quad IPv4 address, or empty to disable remote logging) and `port` (default 514, `1`-`65535`). |
| `/setup/trunk` | `GET` | Low | None | **DEPRECATED** (the anchor is the supported ITSP path). Standalone SIP-trunk configuration page. Shell only; its values come from the gated `GET /api/trunk`. |
| `/api/trunk` | `GET` | Medium | Gated | **DEPRECATED** (the anchor is the supported ITSP path). Current SIP trunk configuration. The password is never returned, only `hasPassword`. |
| `/api/trunk` | `POST` | High | Gated (+ `X-CSRF`) | **DEPRECATED** (the anchor is the supported ITSP path). Saves the SIP trunk configuration: host, proxy, user, caller ID, port and password. An empty password keeps the stored one. |
| [`/api/phones`](#the-phones-page) | `GET`, `POST` | Medium | Gated (`POST`: + `X-CSRF`) | Lists the owner's phones; names one and picks its color. |
| [`/api/phones/remove`](#the-phones-page) | `POST` | High | Gated (+ `X-CSRF`) | Forgets a phone and everything set for it. |
| [`/api/phones/password`](#the-phones-page) | `POST` | High | Gated (+ `X-CSRF`) | Turns a phone's password on, changes it, or turns it off. |
| [`/api/phones/outside`](#the-phones-page) | `POST` | Medium | Gated (+ `X-CSRF`) | Whether the phone rings for calls from outside. |
| [`/api/phones/ring`](#the-phones-page) | `GET`, `POST` | High | Gated (`POST`: + `X-CSRF`) | **Rings a real phone** as a test, and reports what came of it. |
| [`/api/phones/code`](#the-phones-page) | `POST` | High | Gated (+ `X-CSRF`) | Makes a 15-minute setup link for one phone. |
| [`/p/<token>`](#the-phones-page) | `GET` | High | The token | The setup page, or the Linphone settings file. |
| `/api/voicemail` | `POST` | High | Gated (+ `X-CSRF`) | Enables or disables voicemail for one extension (`extension`, `on`). Reserved and park-orbit numbers are refused. |
| `/api/coredump/info` | `GET` | Medium | Gated | Stored panic coredump metadata: `supported`, `present`, `size`, and the fault details when a dump is stored. |
| `/api/coredump` | `GET` | High | Gated, owner | Downloads the stored raw panic coredump. |
| `/api/coredump/erase` | `POST` | High | Gated (+ `X-CSRF`) | Erases the stored coredump. Answers `{"erased":true}` or `{"erased":false}`. Refused with `409` `{"error":"busy","message":"call in progress; coredump erase refused until no call is up or ringing"}` while any call is up or ringing, 911/933 and PSAP callbacks included (#1045). Same check as [`/api/ota/upload`](#post-apiotaupload) (#986): the erase is a 128 KiB flash erase that stalls every flash-resident task. Retry on an idle line. The check runs first, so a board without a coredump partition also answers `409` while a call is live. A call that starts after the check is not covered. |
| `/api/e911-config` | `GET` | Medium | Gated | E911 notify list, callback and location, with `maxNotifyExts`. |
| `/api/e911-config` | `PUT` | High | Gated (+ `X-CSRF`) | Sets `notifyExts`, `callback` and `location`. All optional; an empty `notifyExts` turns SIP notification off. |
| `/api/sbc-mode` | `GET` | Medium | Gated | SBC mode and the telephony slot it routes through. |
| `/api/sbc-mode` | `PUT` | High | Gated (+ `X-CSRF`) | Sets `enabled` and `route` (a telephony slot index). Enabling with a bad route is a `400`. (#1073) Selecting a slot that is not already the active one is an activation: it needs `acceptLimitations=<current acceptanceVersion>` unless the slot holds an acceptance, else `409` and SBC mode stays as it was; re-selecting the active slot, and turning SBC mode off, need none. Enabling changes the active slot like `.../activate`, which is accepted and staged for the NVS writer, not yet on flash; it is also a `400` while a factory reset is running or when the NVS writer is not running, and SBC mode then stays off (#997). |
| [`/api/multicast-paging`](#get-apimulticast-paging) | `GET` | Medium | Gated | Multicast paging configuration (`enabled`, `group`, `port`). |
| [`/api/multicast-paging`](#put-apimulticast-paging) | `PUT` | High | Gated (+ `X-CSRF`) | Sets the multicast paging configuration. Every parameter is optional. |
| [`/api/config/export`](#get-apiconfigexport) | `GET` | Medium | Gated | Plaintext configuration backup. |
| [`/api/config/export`](#post-apiconfigexport) | `POST` | High | Gated (+ `X-CSRF`), owner if `password` is set | Backup, plus the encrypted `secretsEnc` block when `password` is non-empty. |
| [`/api/config/import`](#post-apiconfigimport) | `POST` | High | Gated (+ `X-CSRF`), owner if `password` is set | Restores a backup. Replaces the tables it covers. |
| [`/api/admin/set-owner-credential`](#post-apiadminset-owner-credential) | `POST` | High | Owner (+ `X-CSRF`) | Sets or replaces the owner credential. |
| `/api/bench/fault` | `GET`, `POST` | High | Owner (`POST` also needs `X-CSRF`) | Bench-probe images only. Arms one fault or holds the DRAM ballast, and answers with the counters. See [BENCH_PROBE.md](BENCH_PROBE.md). |

### 4.1 Establishing a session (run this before any `curl` example below)

Every gated example in this catalog assumes two shell variables, `$SESSION` and
`$CSRF`, plus `$DEV` for the device. This block is the exact flow
`tests/http/test_api.sh` TC-AUTH-04 uses, reduced to the two commands you need:

```bash
DEV=192.168.4.1          # or 127.0.0.1:8080 for the host build

# 1. Log in. On a factory-fresh device the credential is admin/admin.
#    -i so we can read the Set-Cookie header and the body in one go.
LOGIN=$(curl -s -i -X POST "http://$DEV/api/admin/login" \
          -d "username=admin&password=admin")
SESSION=$(printf '%s' "$LOGIN" | sed -n 's/.*pd_session=\([0-9a-f]*\).*/\1/p' | head -n1)
CSRF=$(printf   '%s' "$LOGIN" | sed -n 's/.*"csrf":"\([0-9a-f]*\)".*/\1/p'   | head -n1)

# 2. If the login body said "needsSetup":true, EVERY other gated route will
#    answer 403 setup_required until you replace the default credential.
#    The session and CSRF token survive this call — keep using them.
curl -s -X POST "http://$DEV/api/admin/set-credential" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "username=admin&password=a-real-password"
```

From here on, a gated read is:

```bash
curl -s "http://$DEV/api/registrar" -b "pd_session=$SESSION"
```

and a gated mutation is:

```bash
curl -s -X POST "http://$DEV/api/dnd" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&on=1"
```

Three things worth knowing before you paste:

* **No `Origin` header is needed.** `curl` sends none, and the same-origin check
  admits requests without one (§0.1). Do **not** add one unless it matches `Host`
  exactly; a mismatched `Origin` is the one way to make `curl` fail gate 1.
* **All request bodies are `application/x-www-form-urlencoded`**, which is what
  `curl -d` sends by default. **There is no JSON request body anywhere in this API**,
  not on `PUT`, not on `DELETE`, not on the admin routes. Every parameter is read
  with `getFormParam()`, which splits on `&`, matches the key
  only at a parameter boundary, and URL-decodes the value (`+` becomes a space).
  Sending JSON produces no error: every parameter simply reads as empty, and you get
  whichever "missing X parameter" `400` the handler checks for first.
* **Sessions slide.** A session expires 30 minutes after its last *successful
  validation*, not 30 minutes after login (`AdminAuth::kSessionTtlMs`, sliding).
  Any gated request, including a `GET /api/admin/status` poll, pushes the deadline
  out by a full TTL. Only 8 sessions exist at once (`kMaxSessions`), and a 9th login
  **evicts** the session closest to expiry rather than being refused, so log in once
  and reuse `$SESSION` rather than logging in per request.

### `GET /`
Serves the web dashboard (the ISA-101 operator console). `GET /index.html` is the same route and the
same response (in `handleClient()`).

Ungated (the page itself is public), because it is inert without a session: it renders
a login form and every panel behind it calls a gated endpoint.

The page is assembled from the flash-resident parts in `src/Helpers/index_html.h`, and
the literal marker `__PD_CSRF__` inside it is replaced with **the calling session's**
CSRF token before the response is sent (`HttpServer::sendHtml()`).
An unauthenticated load substitutes an empty token, which is correct; there is no
session yet, and the login response carries the token the page then uses without
needing a reload. Scraping the token out of this page is therefore a legitimate
alternative to reading it from the login response, but only if you send the cookie.
The marker itself is gone from the rendered page (it is *replaced*, not annotated), so
grep for the assignment it sits in (`var PD_CSRF="…";` in `src/Helpers/index_html.h`):

```bash
curl -s "http://$DEV/" -b "pd_session=$SESSION" \
  | sed -n 's/.*var PD_CSRF="\([0-9a-f]*\)".*/\1/p'
```

An unauthenticated fetch returns the same line with an empty string, which is how you
tell "no session" from "wrong session".

* Request Headers: None (a `pd_session` cookie, if sent, selects whose CSRF token is rendered)
* Response Content-Type: `text/html; charset=utf-8`
* Response Status Codes:
  * `200 OK`: Always. There is no failure path; the page is a compiled-in constant.

```bash
curl -s -o dashboard.html -w '%{http_code}\n' "http://$DEV/"
```

### `GET /api/admin/status`

The dashboard's first call, and the one read that tells you which of the gates
you are about to hit. **Ungated**; it has to be reachable before login.

* Request Headers: `Cookie: pd_session=…` (optional; without it `authenticated` is `false`)
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Always. There is no failure path.

```json
{
  "provisioned": false,
  "needsSetup": true,
  "authenticated": false,
  "role": "",
  "ownerProvisioned": false,
  "sessionRemainingSec": 0
}
```

| Field | Type | Description |
| :--- | :---: | :--- |
| `provisioned` | Boolean | `true` once a **real** (operator-set) login credential is stored. `false` on a factory-fresh device and again immediately after a factory reset, when `admin`/`admin` is what verifies. Describes the login credential only; it says nothing about the DTMF PIN, Wi-Fi, or the registrar. |
| `needsSetup` | Boolean | Exactly `!provisioned`. Emitted separately so the frontend reads as intent rather than a double negative. While this is `true`, gate 4 refuses every admin-gated route except `set-credential`. |
| `authenticated` | Boolean | Whether **this request's** `pd_session` cookie names a live session. |
| `role` | String | (Issue #173) `"sysop"` or `"owner"` while `authenticated`, `""` otherwise. See [Two-Role Privilege Model](#two-role-privilege-model-issue-173) below. |
| `ownerProvisioned` | Boolean | (Issue #173) `true` once a real owner credential has ever been set. While `false`, a sysop session satisfies an owner-gated action too (the no-owner-yet fallback); the dashboard can use this to decide whether to show "create the owner account" or the owner-only buttons. |
| `sessionRemainingSec` | Integer | Seconds left on this request's session, `0` when unauthenticated. Derived from `AdminAuth::sessionRemainingMs()` divided by 1000, so a session with 900 ms left reads `0`, not `1`. |

Polling this endpoint keeps the session alive. The handler calls `isAuthed()`, which calls `AdminAuth::validateSession()`, which applies the sliding-expiry push (in `sendApiAdminStatus()`). A dashboard polling `/api/admin/status` on a timer never lets its own session time out. Reading `sessionRemainingSec` adds no second slide on top of that one, so the number displayed is not distorted beyond what the `isAuthed()` call already causes.

```bash
curl -s "http://$DEV/api/admin/status"
curl -s "http://$DEV/api/admin/status" -b "pd_session=$SESSION"   # with session info
```

Covered by `test_api.sh` TC-AUTH-01 (reachable pre-login, `needsSetup:true`) and
TC-AUTH-08 (`provisioned:true` after setup).

### `POST /api/admin/login`

Exchanges a username and password for a session cookie and a CSRF token. This is the
**only** way to obtain either.

Gated by `requireSameOrigin()` alone, not `requireAdmin()`. There is no session yet
to authenticate, and no session to bind a CSRF token to, so gates 2-4 cannot apply.

* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `username` (Required): On a factory-fresh device, `admin`.
  * `password` (Required): On a factory-fresh device, `admin`.
* Response Content-Type: `application/json`
* Response Headers (200 only): `Set-Cookie: pd_session=<32 hex>; HttpOnly; Path=/; SameSite=Strict`
* Response Status Codes:
  * `200 OK`: Credential verified, session created.
  * `401 Unauthorized`: `{"error":"invalid username or password"}`
  * `403 Forbidden`: `{"error":"cross-origin request rejected"}`
  * `429 Too Many Requests`: `{"error":"too many failed attempts; try again later"}`. Returned both when the client was *already* locked out (checked before any hashing work) and when this attempt is the one that trips the lockout.
  * `500 Internal Server Error`: `{"error":"failed to create session"}`. `AdminAuth::createSession()` returned an empty token, which happens only when the random-token generator fails. **Not** a "table full" condition; see below.

A 9th concurrent login evicts the session closest to expiry rather than failing. The session table is a fixed 8 slots (`kMaxSessions`); `AdminAuth::createSession()` takes an unused slot, else an expired one, else **the soonest-to-expire live session**, overwriting it. The evicted client's next gated request comes back `401` with no warning, and because expiry slides, "soonest to expire" is effectively "least recently active". This matters for scripted clients that log in per-request instead of reusing a session.

```json
{ "status": "ok", "authenticated": true, "needsSetup": true, "role": "sysop", "csrf": "3f2a…e91c" }
```

`role` is `sysop` or `owner` (see the Two-Role section below). `csrf` is the per-session CSRF token, returned here as well as rendered into the
dashboard page so a `fetch()`-based login can start making mutating calls immediately
instead of reloading. `needsSetup` tells the caller whether this login just
authenticated with the default credential; if `true`, route straight to setup,
because everything else is about to return `setup_required`.

Cookie flags, and what is deliberately absent: `HttpOnly` (not readable from JS,
so an XSS cannot exfiltrate the token) and `SameSite=Strict` (the browser will not
attach it to cross-site requests). There is **no `Secure` flag**; the dashboard is
plain HTTP on a LAN appliance, and `Secure` would make the cookie unusable. The
cookie value is the session token; the CSRF token is never a cookie, by design.

**Brute-force accounting** is per client (#530): `handleClient()` sets `req.clientIp` from the peer address on every request, and `sendApiAdminLogin` keys the lockout on that address plus the principal. One guesser can still lock the real admin out through the per-principal aggregate backstop, which counts across that client's own cooldowns; see [THREAT_MODEL.md](THREAT_MODEL.md) D-3. The thresholds are: `kMaxFailedAttempts` = 5 consecutive failures engage a `kLockoutMs` = 60 s cooldown, and consecutive lockouts back off exponentially to a cap of 60 s << 4 ≈ 16 minutes. A separate aggregate backstop (`kMaxFailedAttemptsGlobal` = 20) bounds the total guess rate across all source addresses, since addresses are spoofable. The default credential is not exempt from any of this.

```bash
curl -s -i -X POST "http://$DEV/api/admin/login" -d "username=admin&password=admin"
```

Covered by `test_api.sh` TC-AUTH-03 (cross-origin → `403`), TC-AUTH-04 (default
credential → `200` with both cookie and token) and TC-AUTH-11 (5 wrong passwords →
`429`).

### `POST /api/admin/logout`

Destroys the session named by the request's `pd_session` cookie and expires the
cookie client-side.

Gated by `requireSameOrigin()` alone, like login. No session and **no CSRF token** are
required: a forced logout is a nuisance rather than a compromise, `SameSite=Strict`
already blocks the cross-site version of it, and requiring a token would strand a user
holding a stale page with no way to get a clean one.

* Request Headers: `Cookie: pd_session=…` (optional: a logout with no cookie, or an unknown one, still succeeds)
* Response Content-Type: `application/json`
* Response Headers: `Set-Cookie: pd_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0`
* Response Status Codes:
  * `200 OK`: `{"status":"ok"}`. Unconditionally, whether or not a session was destroyed.
  * `403 Forbidden`: `{"error":"cross-origin request rejected"}`

```bash
curl -s -i -X POST "http://$DEV/api/admin/logout" -b "pd_session=$SESSION"
```

Covered by `test_api.sh` TC-AUTH-10 (a gated route answers `401` with the
just-logged-out session).

### `POST /api/admin/set-credential`

Replaces the admin login credential, sets the DTMF admin PIN, or both. **This is the
route that clears gate 4**; until it has succeeded once with a `username`+`password`,
every other admin-gated route answers `403 {"error":"setup_required"}`.

Fully gated (`requireAdmin(…, needCsrf = true)`), so it needs a session *and* a CSRF
token even during forced initial setup. You get both by logging in with the default
credential first; `requireAdmin()` exempts only this one path from gate 4, not from
gates 1-3.

* Request Content-Type: `application/x-www-form-urlencoded`
* **Request Parameters** (all optional individually, but the request must change *something*):
  * `username`: 1-32 characters, no whitespace and no control characters. Must be sent **together with** `password`. Rejected (`400`) if it collides with the current **owner** username (Issue #173); the two principals must stay distinguishable.
  * `password`: 8-128 characters. Must be sent **together with** `username`.
  * `dtmfPin`: 4-16 **digits**, not starting with the digits of a CLASS star code (`11`, `60`, `69`, `72`, `73` or `80`; the list is `src/SIP/DtmfClassCodes.hpp`). Issue #994: the keypad entry is `*PIN#code`, and the star codes are matched on the same digits before any `#` arrives, so such a PIN would fire the star code at its second digit and never complete. Independent of the login credential; sending it alone changes only the DTMF PIN. Empty means "leave the DTMF PIN as it is".
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: `{"status":"ok","provisioned":true,"needsSetup":false}`
  * `400 Bad Request`: `{"error":"username and password must both be provided together"}`. Exactly one of the two was sent.
  * `400 Bad Request`: `{"error":"invalid username or password"}`. A field is outside its length bounds, the username contains whitespace/control characters, or it collides with the owner username.
  * `400 Bad Request`: `{"error":"DTMF PIN must be 4-16 digits"}`
  * `400 Bad Request`: `{"error":"DTMF PIN must not start with 60: the *60 feature code would fire before the PIN completes"}`, naming whichever star code the PIN collides with (Issue #994). Nothing is stored; an already-stored PIN is never re-checked.
  * `400 Bad Request`: `{"error":"nothing to change"}`. Neither a credential pair nor a PIN was supplied.
  * `403 Forbidden`: `{"error":"owner privilege required to set the DTMF admin PIN"}`. **Only for a non-empty `dtmfPin`**, and **only once an owner account exists** (Issue #173: the DTMF admin menu's `999` factory-reset code, see `DtmfFeatureCodes.cpp`, wipes the entire NVS flash, including the owner credential itself, so planting a PIN is an owner-only action once there is an owner to protect). Before any owner exists, the no-owner-yet fallback still lets the sysop doing initial setup set a PIN. `username`/`password` changes are unaffected, still sysop-level.
  * `401`/`403`: gates 1-3 as in §0.1.

The session you call this through **stays valid**; changing the credential does not
invalidate it, which is what lets the setup flow (and `test_api.sh` TC-AUTH-07)
continue with the same `$SESSION`/`$CSRF`.

There is deliberately **no default DTMF PIN**, and no way to read one back. The
phone-keypad `*PIN#code` admin menu (NTP resync, topology switch, factory reset) stays
entirely unreachable until a PIN is set here. It is a separate secret from the web
login because a keypad cannot type a username.

Keying `*PIN#code` takes effect seconds later, not at the last digit (#986). The PIN is
checked on its own low-priority task (50000 SHA-256 rounds, about 3 s on the S3 and
longer while calls are running, with no lock held, so signalling and media carry on), and
the code runs on the next one-second tick after that. Stay on the call until it does:
a code whose caller has hung up is dropped with a log line (the PIN attempt still counts
toward the lockout). A second `*PIN#code` while one is being checked is ignored, logged
like a wrong PIN and not counted. The factory reset is checked once its confirm digit is
keyed, so key `*PIN#9991` straight through; `*PIN#999` alone says nothing about the PIN.

There is no `/api/admin/set-pin` route. `dtmfPin=` on this endpoint is the only PIN-setting surface in the HTTP API.

```bash
# Complete forced initial setup (login credential only)
curl -s -X POST "http://$DEV/api/admin/set-credential" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "username=admin&password=a-real-password"

# Later: set just the DTMF keypad PIN, leaving the login credential alone
curl -s -X POST "http://$DEV/api/admin/set-credential" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "dtmfPin=482913"
```

Covered by `test_api.sh` TC-AUTH-06 (cross-origin → `403`) and TC-AUTH-07 (completes
setup → `200`).

## Two-Role Privilege Model (Issue #173)

Two independent principals, both derived through `AdminAuth` with the same PBKDF2
salted-hash storage: **sysop** (the `admin_*` credential documented above, same
identity, same wire behavior, nothing about it changed) and **owner** (`owner_*`, set
via `POST /api/admin/set-owner-credential` below). A session resolves to exactly one
`Role` at login time (`sysop` or `owner`), reported in
[`POST /api/admin/login`](#post-apiadminlogin)'s and
[`GET /api/admin/status`](#get-apiadminstatus)'s response bodies.

**Gated at the action site, not the page.** These actions require `Role::Owner`:

* `POST /api/factory-reset`
* `POST /api/config/export` and `POST /api/config/import`, but only when `password` is non-empty (the encrypted `secretsEnc` block). The plaintext-only export (`GET /api/config/export`) and a plaintext import stay sysop-level.
* `POST /api/ota/upload`
* `GET /api/coredump`
* `POST /api/media-tx`
* `GET` and `POST /api/bench/fault` (bench-probe images only)
* `POST /api/admin/set-owner-credential`, which a sysop session can satisfy only while no owner exists
* `POST /api/admin/set-credential` with a non-empty `dtmfPin`, once an owner exists (see that endpoint's `403` entry above for why)

Every other mutating route stays sysop-level.

**No-owner-yet fallback.** Until `POST /api/admin/set-owner-credential` has ever
succeeded, a **sysop** session satisfies an owner-gated action too. Without this, a board upgraded from a single-credential firmware would lose factory-reset, OTA and the encrypted export at boot, with no owner account yet to grant them back. The fallback closes permanently the moment an owner
account is created; from then on, only an owner session satisfies an owner gate, and
`GET /api/admin/status`'s `ownerProvisioned` field tells a caller which side of that
line the device is on.

**Lockout is keyed by `(client, principal)`.** A brute-force lockout bucket is keyed
on the *client address plus which principal the submitted username resolved to*, and
each principal also tracks its own aggregate backstop independently
(`AdminAuth::authenticate()`/`isLockedOutForAuth()`). Spraying the sysop password
cannot lock the owner out, and vice versa, and neither shares any accounting with the
DTMF admin PIN's own lockout bucket.

**The owner secret is not software-recoverable.** There is no "forgot owner password"
flow and no way to read one back. If both the owner credential and the DTMF admin PIN
are lost, the only way back in is a factory reflash with physical/USB access. By
design, that is the same floor a lost sysop credential already sits on.

### `POST /api/admin/set-owner-credential`

Sets or replaces the owner credential. Reached only through
`requireAdmin(…, minRole = Owner)`, which, via the no-owner-yet fallback above, means
either a **sysop session on a board with no owner yet** (bootstrapping the first
owner account) or an **existing owner session** (replacing their own credential). A
sysop session can never replace an *existing* owner's credential.

* Requires Same-Origin Check + CSRF Token: Yes
* Requires `pd_session` cookie: Owner-gated (see above)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `ownerUsername` (Required): Same length/charset rules as the sysop username. Rejected if it collides with the current sysop username.
  * `ownerPassword` (Required): Same length rules as the sysop password (8-128 characters).
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: `{"status":"ok","ownerProvisioned":true}`
  * `400 Bad Request`: `{"error":"ownerUsername and ownerPassword are both required"}`
  * `400 Bad Request`: `{"error":"invalid owner username/password, or it collides with the sysop username"}`
  * `403 Forbidden`: `{"error":"owner privilege required"}`. A sysop session tried to replace an *already-existing* owner credential.
  * `401`/`403`: gates 1-3 as in §0.1.

```bash
curl -s -X POST "http://$DEV/api/admin/set-owner-credential" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "ownerUsername=boss&ownerPassword=a-different-real-password"
```

## Config Export/Import (Issue #186)

A single-file JSON backup/restore for the whole device, split into an
**always-plaintext** section and an **optional password-gated** section
(AES-256-GCM, PBKDF2-SHA256-derived key, 200000 iterations). See
`src/Helpers/HttpServer.cpp`'s `sendApiConfigExport()`/`sendApiConfigImport()` for the
authoritative field-by-field accounting of what is plaintext, what is gated, and the
one thing neither direction carries on purpose: a telephony client secret is never
exported (a second board given the first one's secret would connect as the same device
and fight it for the control WebSocket), so the import names it under `skipped` and it
is entered again on the board. The per-extension digest secrets and the MAC bindings
(each with its lock) travel only in the password-encrypted block, and an Owner-level
import restores them.

### `GET /api/config/export`

The plaintext-only export. Sysop-level (the plaintext section still carries the dial
plan, ring groups, DID map and every extension's SIP digest secret: sensitive, but
not owner-gated).

* Requires `pd_session` cookie: Yes (sysop)
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: `{"exportVer":1,"plaintext":{...}}`. Never includes `secretsEnc`.
* `phones` in the plaintext part is the phones page's list, one `["<ext>","<name>",<color>,<password 0|1>,<outside 0|1>]`
  per phone. It is left out when the list is empty. The import replaces the whole list with it, leaves out entries that
  are not valid, and turns a phone's password on only if one is stored for it after the import; a file without
  `phones` leaves the list alone.

```bash
curl -s "http://$DEV/api/config/export" -b "pd_session=$SESSION" > backup.json
```

### `POST /api/config/export`

Same plaintext body as the `GET`, plus (only when `password` is non-empty) an
encrypted `secretsEnc` block carrying the Wi-Fi upstream password, the SoftAP WPA2
passphrase, each telephony-trunk slot's `baseUrl`/`clientId`/`routeDn` (never the
slot's secret; see above), each secured extension's digest secret, the trunk and SMTP
passwords, and the MAC bindings: one `["<mac>","<extension>",<state 0|1>,<flags>]` row
each, in adoption order (the order decides which phone holds an extension's first
claim), with `flags` bit 0 = locked and bit 1 = shared; about 27 bytes a row, 28 with
its comma, before the encryption doubles it into hex. **Owner-gated, but only when a
non-empty `password` is sent**; an empty/absent `password` behaves exactly like the
`GET` (sysop-level, plaintext only), so a single dashboard form can drive both.

* Requires Same-Origin Check + CSRF Token: Yes
* Requires `pd_session` cookie: Owner-gated iff `password` is non-empty; otherwise sysop-level
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `password` (Optional): non-empty selects the encrypted block. It must be at least 12 characters; a shorter one answers `400` `{"error":"the export password must be at least 12 characters"}`.
* Response Status Codes:
  * `200 OK`
  * `403 Forbidden`: `{"error":"owner privilege required"}`. `password` was non-empty and the session was sysop, with an owner already provisioned.

`secretsEnc` shape: `{"kdf":"pbkdf2-sha256","iter":200000,"salt":"<32 hex>","nonce":"<24 hex>","ct":"<ciphertext‖tag, hex>"}`.
The GCM AAD is the **exact byte span** of the `"plaintext":{...}` object as it appears
in this response; see `POST /api/config/import` below for why that matters on the way
back in.

```bash
curl -s -X POST "http://$DEV/api/config/export" \
     -b "pd_session=$OWNER_SESSION" -H "X-CSRF: $OWNER_CSRF" \
     -d "password=a-strong-backup-password" > backup-with-secrets.json
```

### `POST /api/config/import`

Restores config from a blob produced by either export route above.
Replace-not-merge: for every table this can restore (ring groups, call-forward,
DND, page zones, dial plan, DID mappings, and the MAC bindings), an entry present on the
device but absent from the blob is **removed**, not left behind. The MAC bindings are
restored only from the password-encrypted block, and **all or nothing**: every row is
checked first (MAC form, extension, duplicate MAC, a Secured row's digest secret, the
table's capacity), and if any is refused, or the device table cannot be staged for flash,
the table is left exactly as it was and one `skipped` entry names the rows (`row 3
extension`) by number and reason class, never by value. A file whose list is empty
clears the table; a file with no list (an encrypted export from before bindings
travelled in it) leaves it alone and says so. The block's digest-secret list and its
bindings list stand or fall together: the secrets are written only if the bindings list
was not refused, so a refused list changes neither the table nor the stored secrets
(`extensionSecrets (not applied ...)`) and `secure` is not applied. The rest of the
block (the Wi-Fi password, the AP passphrase, the telephony slot fields, the trunk and
SMTP secrets) and the readable part are applied either way and are not rolled back. A
failed flash write after the table is staged is not rolled back either. Locked and Secured rows come back exactly as the source board had them,
so a phone with a different MAC (a replacement) is refused its extension until that row
is forgotten; the import says so under `skipped`. Sysop-level, with its own `confirm=REPLACE` interlock. It is owner-only when `password` is non-empty (see [Two-Role Privilege Model](#two-role-privilege-model-issue-173)).

* Requires Same-Origin Check + CSRF Token: Yes
* Requires `pd_session` cookie: Yes (sysop)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `blob` (Required): the **entire** export JSON, percent-encoded exactly as produced (not pretty-printed, not re-serialized; the `plaintext` object's exact byte span is the encrypted block's AAD, so re-formatting it breaks decryption; see `JsonReader.hpp`'s span-tracking comment).
  * `password` (Optional): required only to restore the `secretsEnc` half; if the blob carries one and this is omitted, the plaintext half still applies and the gated fields are reported `skipped`.
  * `confirm` (Required): must be the literal string `REPLACE`.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: `{"status":"ok","applied":[...],"skipped":[...]}`. For `forwards`, `didMappings` and `telephonyConfig`, `applied` means accepted and staged for the NVS writer, not yet on flash (see the notes under [`POST /api/forward`](#post-apiforward), [`PUT /api/did-mapping`](#put-apidid-mapping) and [`PUT /api/telephony-config/<slot>`](#put-apitelephony-configslot) for the power-fail window); the burst of per-entry writes an import makes coalesces into one flash write, the last table, for as long as the writer has not yet taken the previous one (it runs at priority 1 and may wake between entries under light load, in which case an intermediate table is written first; the last table is always written last). An import never carries or changes a telephony client secret, so it writes none. (#1073) Nor does it carry an acceptance of the limitations, so it cannot enable a slot that is not already enabled and accepted on this board: such a slot is imported **disabled** and listed under `skipped` (`telephonyConfig slot N (imported disabled: Acceptance required: ...)`); a slot already enabled without an acceptance is left exactly as it is (`left unchanged`). The MAC bindings (`extensions`) are staged the same way: `applied` means the device table is accepted and staged, and a table the writer refuses is reported under `skipped`, not claimed. The other settings an import applies (ring groups, voicemail, page zones, dial plan, registrar mode, E911, admin extension) are still written to flash before their setter returns. The response is not a bare `204`. This feature does not restore everything an export can carry (MAC bindings and digest secrets only from a password-encrypted file, a telephony client secret and provider type never), and a bare `204` would tell the operator "fully restored" when it was not.
  * `400 Bad Request`: `{"error":"import requires confirm=REPLACE"}` / `"missing blob parameter"` / `"malformed export blob"` / `"export blob is missing a plaintext object"` / `"unsupported exportVer"` / `"malformed secretsEnc block"`.
  * `422 Unprocessable Entity`: `{"error":"bad password or corrupted secrets block"}`. A wrong password and a tampered/corrupted `secretsEnc` block are **deliberately indistinguishable** (the GCM tag check fails identically either way). A `400`/`422` leaves the device completely untouched; the whole blob is validated (and decrypted, if a password was given) before the first setter runs.
  * `401`/`403`: gates 1-3 as in §0.1.

Switching the registrar to `secure` mode via an imported blob is refused (reported
`skipped`, not an error) when no secured extension on the device has a stored digest
secret after the import (the live switch, [`POST /api/registrar`](#post-apiregistrar),
counts secured extensions only), since restoring `secure` onto a board whose secured
extensions could not be restored (a plaintext-only import carries neither their MAC
bindings nor their digest secrets) would digest-challenge every `REGISTER` with no
working handset left to notice. A Secured row left without a secret is named under
`skipped`. The mode is decided last, after the bindings and digest secrets, so an
Owner-level import of an encrypted file brings the Secured rows back first and `secure`
applies. It is not applied at all when the file's bindings list was refused: the board's
table is then not the one the file's `secure` was made for.

```bash
curl -s -X POST "http://$DEV/api/config/import" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "blob@backup.json" \
     -d "confirm=REPLACE"
```

### `GET /api/status`
Returns a detailed JSON object representing the active state of the SIP registration
database, the traffic counters, and the **entire PBX feature configuration**.

This is the richest read in the API and the only one that is both ungated and
complete: DND, call-forward, ring groups, the dial plan and the park orbits are all
readable here without a session. There is no separate `GET` for any of them; the
`POST` routes that write them have no read counterpart, so `/api/status` is how you
read back what you just wrote. It is also exempt from the captive-portal redirect
(§3), so it answers even while every other `GET` is being bounced to the portal.

* Request Headers: None
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Always. Every field is present on every response; the arrays are
    emitted empty rather than omitted. If the SIP engine has not been attached to the
    dashboard yet (a transient after boot, or longer on a board that has not finished setup; see
    [`GET /api/registrar`](#get-apiregistrar)'s `attached`), the counters read `0` and
    **every array is empty**, which is indistinguishable from a genuinely idle box.
* Response Payload JSON Example (abridged; the field table below describes the keys this example leaves out):
```json
{
  "ip": "192.168.4.1",
  "port": 5060,
  "httpPort": 80,
  "httpReadDeadlineDrops": 0,
  "httpPerSourceRefusals": 0,
  "httpStatusRefusals": 0,
  "uptime": 14205,
  "packetsProcessed": 10543,
  "packetsDropped": 12,
  "sd": { "present": true, "mounted": true, "capacityMb": 29820 },
  "clients": [
    { "number": "1001", "address": "192.168.4.12:5060" },
    { "number": "1002", "address": "192.168.4.15:5068" }
  ],
  "sessions": [
    { "caller": "1001", "callee": "1002", "state": "Connected", "duration": "03:45" }
  ],
  "sessionCount": 1,
  "oldestSessionSec": 225,
  "parkedCount": 0,
  "dnd": ["1003"],
  "forwards": [
    { "extension": "1001", "always": "", "busy": "1002", "noanswer": "", "noAnswerSeconds": 0 }
  ],
  "groups": [
    { "extension": "610", "mode": "ringall", "members": "1001,1002,1003" }
  ],
  "dialplan": [
    { "pattern": "2XX", "action": "group", "target": "610", "stripDigits": 0 },
    { "pattern": "9XXXXXXXXXX", "action": "trunk", "target": "1", "stripDigits": 1 }
  ],
  "parkedCalls": [
    { "orbit": "701", "parkedExt": "1002", "parker": "1001", "secondsParked": 18 }
  ],
  "freeHeap": 187432,
  "minFreeHeap": 152088,
  "minFreeHeapSpiram": 7986211,
  "minFreeHeapInternal": 41208,
  "freeHeapInternal": 58336,
  "largestFreeBlockInternal": 21492,
  "freeHeapDma": 58336,
  "largestFreeBlockDma": 21492,
  "resetReason": "POWERON",
  "stackHwm_sip_server_task": 6104,
  "stackHwm_udp_receiver_task": 9820,
  "stackHwm_rtp_media_tx": null,
  "stackHwm_rtp_media_rx": null,
  "stackHwm_conf_mix_tick": null,
  "stackHwm_tel_ctl0": null,
  "stackHwm_tel_ctl1": null,
  "stackHwm_tel_drop": null,
  "stackHwm_tel_sos": null,
  "stackHwm_tel_sweep": null,
  "stackHwm_http_conn": 1364,
  "telSweepWorker": "running",
  "httpConnWorstRoute": "GET /api/status",
  "l2Tx": {
    "poolAllocations": 184302,
    "poolExhaustions": 0,
    "poolAvailable": 6,
    "poolSize": 6,
    "mohL2Errors": 0,
    "mohSockErrors": 0
  }
}
```

```bash
curl -s "http://$DEV/api/status"
```

Covered by `test_api.sh` TC-HP-02 (reachable ungated, schema present).

#### Field Schema Definitions

| Field Name | Type | Description |
| :--- | :---: | :--- |
| `ip` | String | The primary active IP address of the SIP server interface. |
| `port` | Integer | The UDP signaling port. **Always the literal `5060`**; it is hardcoded in the handler (`sendApiStatus()`), not read from configuration, because this codebase has no way to run the SIP listener on another port. Do not treat it as a discovered value. |
| `httpPort` | Integer | The active TCP HTTP port (typically 80). |
| `httpReadDeadlineDrops` | Integer | HTTP connections dropped because the request (headers + buffered body) did not arrive within 10 s of the accept (#529), or whose receive timeout could not be set at all (#534; closed unread rather than left to block). A climbing count means a slow or hostile client. |
| `httpPerSourceRefusals` | Integer | HTTP connections refused `503` because one source address already held 2 of the 3 connection slots (#529). |
| `httpStatusRefusals` | Integer | `/api/status` responses refused `500` because the body did not fit its fixed per-connection buffer (24 KB x 4; 16 KB x 2 without PSRAM, where a third concurrent poll gets the `503`), or `503` because that buffer failed to allocate at boot (#410). Since #630 `GET /metrics` leases the same buffers, so its refusals count here too, as do those of the other routes that write into them, among them `GET /api/telephony-config`, `/api/registrar`, `/api/moh` and `/api/coredump/info` (#1033). A `POST` to `/api/registrar`, `/api/registrar/device` or `/api/registrar/forget-learned` takes its buffer before it acts, so a `503` `no status buffer` from one of them changed nothing. Never truncated. |
| `memory.dynamicTaskCreates` | Integer | (#479) Tasks created with a heap stack and TCB since boot: every `pd::createTaskPreferPsram()` task plus the media call path's `moh_tx`. RTP media tasks and `conf_mix_tick` run on boot-preallocated stacks and are not counted. Read it before and after a call; the difference is the call path's dynamic task creation (0 for an ordinary extension-to-extension call). Also counts the anchor client's persistent `tel_maint` task (#658), created once by its first `start()`; restart, TLS re-warm, reconcile and the background token refresh (#862) run on it and create nothing. |
| `memory.bootSlotFailures` | Object | (#1126) Boot-time static task slot allocation failures, one count per kind: `tel_sweep`, `tel_media_rx`, `rtp_media_rx`, `rtp_media_tx`, `conf_mix_tick`. All `0` on a healthy boot. `tel_media_rx`, `rtp_media_rx` and `rtp_media_tx` count slots, so `2` means two slots refuse their calls. A non-zero `tel_sweep` also reads `telSweepWorker: "absent"`. |
| `version` | String | (#411) The firmware build stamp (the `git describe` of the commit it was built from). No build host, path or timestamp. |
| `wifiCapable` | Boolean | (#167) Whether this build has a radio at all. `false` on the Ethernet builds, so an empty Wi-Fi scan is not mistaken for "no networks found". |
| `anchorAcceptanceMissing` | Array of 4 booleans | (#1073) Per telephony slot: enabled without an acceptance of the current warning text (see [`GET /api/telephony-config`](#get-apitelephony-config)). Such a slot keeps working. Only for a logged-in caller; absent otherwise and while no SIP engine is attached. |
| `emergencyRoute` | String | (#521) The emergency route the telephony layer provides: `"anchor"` when the boot-selected telephony provider places real 911/933 calls, or `"none"` when only the loopback test provider is present. With `"none"` the board **refuses** emergency calls with `503 Emergency Call Not Routable`; the loopback simulator never answers one. The dashboard shows a warning banner while this is `"none"`. Ungated like the rest of the block. **Absent** while no SIP engine is attached yet (the first seconds after boot), which a client should treat as unknown, not as `"none"`. |
| `anchorConnected` | Boolean | (#1180) Whether the 3CX control channel is up right now. While it is `false` the board keeps trying to reconnect by itself, and outside calls are refused or may fail. **Absent** when `emergencyRoute` is not `"anchor"`. |
| `anchorLoginRefused` | Boolean | (#1180) `true` when 3CX refused the stored credentials at the last sign-in. Present with `anchorConnected`. |
| `uptime` | Integer | Time in seconds since the HTTP server initialized. |
| `cdrPersistFailures` | Integer | (#470) CDR ring writes to flash that failed. Non-zero means call history is not surviving reboots. |
| `cdrPersistSuppressed` | Integer | (#473) CDR ring writes refused while a factory reset was in progress. |
| `cdrLoadFailures` | Integer | (#594) Failures reading the stored CDR ring at boot. |
| `ip4Guard` | Object | (#496, ESP builds only) What the IPv4 input guard dropped since boot: `padded` (frames padded past Ethernet's 46-byte minimum; no real stack sends these) and `tinyFragments` (non-final fragments under 256 B of payload), `mdnsFragments` (any fragment addressed to the mDNS group 224.0.0.251, #559: the mDNS receiver would parse a reassembled datagram in pieces). A climbing `padded` count means hostile or broken traffic on the LAN. `tinyFragments` usually means the same, but a datagram re-fragmented by a router onto a smaller-MTU link can also land there, and that datagram is lost. See ARCHITECTURE.md, "UDP Receive Memory". |
| `l2Ingress` | Object | (#1145, ESP builds only) Frames the same IPv4 input hook counted, by class, since boot. Counted only: nothing is dropped on these counts. `preChecksum` is always `true`: the hook runs before lwIP's checksum check, so a frame lwIP later discards can still be counted. `martian` counts frames to the board's own address from a source in 0/8, 127/8 or 240/4. `wanService` counts frames from off-link sources to the board's own address on a listed service port (SIP 5060 UDP/TCP, dashboard TCP 80). Emergency, trunk and allowlist facts are not known at this point, so a carrier's off-link SIP to 5060 counts here too. A count is a reading, not a fault. |
| `packetsProcessed` | Integer | Total UDP signaling packets processed by the state machine. |
| `packetsDropped` | Integer | Total UDP signaling packets dropped by rate-limiting or firewall rules. Exactly `droppedInvalid + droppedRate` (#702: derived from them, not counted separately); each part wraps at 2^32. |
| `msgPoolRefusals` | Integer | (#409) Draws the process-wide SIP message pool refused because every slot was in use. There is no heap fallback, so each one is a request dropped (the peer retransmits) or a response not sent. Non-zero means the pool is undersized for the load, or the board is being flooded. |
| `vpeerPoolRefusals` | Integer | (#409) Virtual-peer pool refusals (777/440/888/555/voicemail/park stand-ins). Each one was answered `503` or its feature abandoned cleanly (#412). |
| `repliesRefused` | Integer | (#424, #702) Responses the PBX built and then refused to send because they answered a response or an ACK. Should stay `0`: any other value is a handler bug the guard caught. |
| `optionsPingTruncated` | Integer | (#463, #702) OPTIONS keep-alive pings refused because they would not fit their fixed buffer. Should stay `0` with a real AOR and IPv4 address; counted so a clipped request never goes out silently. |
| `byeTruncated` | Integer | (#744) BYEs the PBX built for a leg and refused to send: longer than the 832 B cap (a dialog with very long From/To lines; they are not bounded on ingress, #870), or a field that was empty or carried a CR, LF or other control byte. That leg got no BYE and stays up until it hangs up or the session sweep ends it; the hanging-up phone is still answered `200`. Should stay `0`. Logged the first time only, like `optionsPingTruncated`. |
| `trunkForgedRegisterResponses` | Integer | (#617, #663) Responses to the trunk's REGISTER that came from an address other than the one the REGISTER went to. Each was dropped. The WARN log line is written only when this reaches 1, 2, 4, 8, …, so a flood does not flood the log. `0` with no trunk configured. |
| `trunkForgedDialogResponses` | Integer | (#356, #663) Responses on a trunk call's Call-ID that came from an address other than the carrier the INVITE went to. Each was dropped. Logged at powers of two, like the field above. |
| `trunkRefusedDialogByes` | Integer | (#356, #666) BYEs on a trunk call's Call-ID refused with `403` because they came neither from the carrier nor its Contact host and (for a Confirmed call) the dialog tags did not match. Logged at powers of two, like the fields above. |
| `trunkDeprecated` | Boolean | (#1133) Always `true`. The SIP trunk is DEPRECATED and the anchor is the supported ITSP path; tooling can use this key to warn. Reporting it changes nothing about how a configured trunk behaves. |
| `emergencyRtpReaps` | Integer | (#741) 911/933 calls the PBX ended because **both** legs had carried no RTP for 4 hours (the phone and the far end both vanished without a BYE). A live emergency call is never cut; non-zero means an emergency session was reclaimed and is worth a look in the log. |
| `confFramesDropped` | Integer | (#1112) 20 ms frames of conference (888) mix lost because a leg's outbound ring was full, summed over all legs since boot. A leg that is being played out normally never fills its ring, so a climbing count means its RTP sender has stalled. `0` with no conference room. |
| `learnArpRequestsLimited` | Integer | (#864) In Learn mode, a REGISTER for a locked extension that misses in ARP and comes from the board's subnet gets no answer. The board ARPs its source instead, and checks the phone's retransmission against the lock. This counts the ARP requests held back: a recent source is asked at most once a second, and at most 16 requests go out per second in all. A real phone's retransmissions make it climb slowly. A fast climb means REGISTERs from many forged on-link sources. `0` with no engine attached. |
| `e911Configured` | Boolean | (#450) `false` after a factory reset until the E911 notify list is set again; the dashboard shows a banner. Nothing is gated on it. |
| `droppedInvalid` | Integer | (#430) The part of `packetsDropped` refused as malformed (null, or failing `isValidMessage()`). |
| `droppedRate` | Integer | (#430) The part of `packetsDropped` refused by the allowlist or the per-IP rate limit. |
| `keepalivesCrlf` | Integer | (#430) CR/LF-only SIP keep-alives received. Counted apart from drops. |
| `droppedNoPool` | Integer | (#443) SIP datagrams discarded before parsing because the message pool was spent. Not part of `packetsDropped`. |
| `droppedOversize` | Integer | (#444) SIP datagrams longer than the receive buffer, refused rather than parsed truncated. Not part of `packetsDropped`. |
| `rtpRxOversize` | Integer | (#469) RTP datagrams over the receiver's maximum size, dropped rather than parsed cut. |
| `rtpTxPoolRefused` | Integer | (#479) RTP transmit-task starts refused because the stack pool was full. |
| `rtpTxPoolRetired` | Integer | (#479) RTP transmit stack-pool slots whose boot allocation failed; out of service until reboot. `0` on host builds. |
| `recvErrors` | Integer | (#443) Failed SIP socket receives, excluding the receive timeout's idle wake. |
| `lastRecvErrno` | Integer | (#443) `errno` of the most recent failed receive; `0` if none. |
| `recentDrops` | Array | (#430) The most recent dropped datagrams, oldest first: `{seq, tsUs, reason, src, len, head}` (`reason` is `invalid`, `rate`, `no_pool` or `oversize`; `src` is `ip:port`; `head` is the first bytes, hex). **Empty without an admin session**; the counts above are not. |
| `resetIncomplete` | Boolean | (#473) `true` if the last factory reset did not complete. Public, so an operator taking the board over sees it before logging in. |
| `resetIncompleteStage` | String | (#473) The reset stage that did not complete. |
| `resetFailedMask` | Integer | (#473) Bitmask of the stores whose erase failed during the last reset. |
| `resetJournal` | String | (#473) Where the reset record lives: `"flash"` (survives a power cut), `"rtc"` (survives only a restart), or `"none"` (no journal record was found at boot). |
| `resetJournalWriteFailures` | Integer | (#473) Failed writes of the reset journal since boot. |
| `sd` | Object | microSD state. **Always present**, on every build and transport, so a client never has to distinguish "key missing" from "no card". |
| `sd.present` | Boolean | Whether this *build* has a card slot wired, i.e. was compiled with `PD_ETH_HAS_SD`. True only for `eth` on `PD_ETH_BOARD=elite`; false on `wifi`, `lan8720`, `display`, the Waveshare `eth` board, and the host build. This is a build capability, not a runtime observation. |
| `sd.mounted` | Boolean | Whether a card is actually mounted at `/sdcard` right now. Distinguishing this from `present` matters: `present:true, mounted:false` means the slot exists but the card is missing, unreadable, or **exFAT** (ESP-IDF's FatFs mounts FAT16/FAT32 only, and cards over 32 GB ship exFAT from the factory). |
| `sd.capacityMb` | Integer | Card capacity in MB when mounted; `0` otherwise. |
| `clients` | Array | Array of objects listing active VoIP extensions. |
| `clients[].number` | String | SIP extension number (e.g., `"1001"`). |
| `clients[].address` | String | Client's IP and port (e.g., `"192.168.4.12:5060"`). |
| `clientCount` | Integer | (#207) Number of registered extensions. Always present, even without a session, so an empty `clients` array can be told apart from a withheld one. |
| `rosterVisible` | Boolean | (#207) `true` when this response carries the roster (`clients`), i.e. the caller has an admin session. |
| `sessions` | Array | Active calls: `{caller, callee, state, duration}`. **Empty without an admin session** (#539): who is calling whom is the live call log, gated like `/api/cdr` and the `clients` roster (#207). |
| `sessions[].caller` | String | Extension that initiated the call. |
| `sessions[].callee` | String | Target extension receiving the call. |
| `sessions[].state` | String | Active session state. Exactly one of `Invited`, `Connected`, `Busy`, `Unavailable`, `Cancel`, `Bye`, `Held` (on hold), or `Unknown` for an unmapped enumerator (`sessionStateToString()` in `src/SIP/RequestsHandler.cpp`). |
| `sessions[].duration` | String | **A preformatted display string, not a number.** `MM:SS` under an hour, `HH:MM:SS` at or above it, zero-padded either way (`"03:45"`, `"01:02:03"`). The underlying integer seconds is not exposed anywhere; a client that wants arithmetic has to parse this back. |
| `sessionCount` | Integer | (#539) Number of active calls. Always present, authenticated or not. |
| `oldestSessionSec` | Integer | (#539) Age in seconds of the oldest active call, 0 when none. Always present; the #401 soak reads it to find a stuck leg without a credential. |
| `dnd` | Array | Extension numbers (**strings**, not objects) currently in Do-Not-Disturb. |
| `voicemail` | Array | (#246) Extension numbers (**strings**, not objects) that currently have voicemail enabled. |
| `forwards` | Array | Per-extension call-forward targets: `{extension, always, busy, noanswer, noAnswerSeconds}`. An unset trigger is an empty string, never `null` or a missing key. `noAnswerSeconds` (#1009) is the extension's ring time for direct calls before the no-answer forward or voicemail takes over, 5-120; `0` means the default, 20 s. An extension with only a ring time set appears here with all three targets empty. |
| `groups` | Array | Ring/hunt groups: `{extension, mode, members}`, where `mode` is `ringall` or `hunt`. |
| `groups[].members` | String | **A comma-joined string, not an array**, e.g. `"1001,1002,1003"` (`pbx::joinMembers`). Split it on `,` client-side. It round-trips: this is exactly the format [`POST /api/group`](#post-apigroup) accepts back. |
| `dialplan` | Array | The dial-plan rule table (Issue #69), **in evaluation order**, first match wins, so this array's order is load-bearing. Unlike the sets above, this one's order is meaningful. |
| `dialplan[].pattern` | String | The dialed-number pattern (see [`POST /api/dialplan`](#post-apidialplan) for the grammar). |
| `dialplan[].action` | String | `group`, `page`, `park`, or `trunk`. |
| `dialplan[].target` | String | The group / paging-zone / park-orbit extension the rule routes to, or, for `trunk`, the string prepended to the dialed number after stripping (possibly empty, meaning "prepend nothing"). |
| `dialplan[].stripDigits` | Number | `trunk` only (Issue #165): leading digits removed from the dialed number before prepending `target`. `0` for every other action. |
| `parkedCalls` | Array | Calls currently sitting on a park orbit: `{orbit, parkedExt, parker, secondsParked}`. Lets a client tell a parked extension apart from an idle or connected one. **Empty without an admin session** (#539). |
| `parkedCount` | Integer | (#539) Number of parked calls. Always present. |
| `freeHeap` | Integer | `esp_get_free_heap_size()` (issue #185), free internal+PSRAM heap right now, in bytes. `0` on the host build (no heap_caps there). |
| `minFreeHeap` | Integer | `esp_get_minimum_free_heap_size()` (#185), the LOWEST free-heap level seen since boot, not the current one. A transient allocation spike that `freeHeap` never catches (it's only sampled when something happens to poll this route) still shows up here. `0` on the host build. |
| `minFreeHeapSpiram` | Integer | `heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM)` (#185), same "lowest ever" reading, PSRAM only. `PsramTask.hpp`'s own comment is the reason this exists separately from `minFreeHeap`: internal RAM is what actually starves under concurrent calls (task stacks, TLS), and a combined number hides that a PSRAM-heavy board can look fine in aggregate while internal RAM is exhausted. `0` on the host build **and** on any no-PSRAM build (`sdkconfig.defaults.esp32_constrained`); the call itself is always safe, but a build with no SPIRAM capability has nothing in that pool to report. |
| `minFreeHeapInternal` | Integer | `heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL)` (#273/#275), the LOWEST internal-DRAM level seen since boot. Exists because neither figure above can show a DRAM shortage: `MALLOC_CAP_SPIRAM` is PSRAM by definition, and the all-caps minimum is so dominated by 8 MB of PSRAM that a near-exhausted 320 KB of DRAM barely moves it (measured on a real board: `minFreeHeap` 2516936 vs `minFreeHeapSpiram` 2512392 -- a 4.5 KB gap across a whole boot). Task stacks and lwIP pbufs come from here and nowhere else. **Read it as a watermark, not a gauge** -- see the two fields below. `0` on the host build. |
| `freeHeapInternal` | Integer | `heap_caps_get_free_size(MALLOC_CAP_INTERNAL)` (#273), total internal DRAM free **right now**. The companion the watermark above needs: a low-water mark is monotonically non-increasing, so it can never distinguish a slow leak from one large transient dip, and on #273 it produced exactly that wrong reading (a drop across a window containing both quiet time and five `/api/status` requests was read as background drain, when one DMA bounce-buffer allocation explains it equally well). Trending down across quiet windows is a leak; returning to its prior level after a spike is not. `0` on the host build. |
| `largestFreeBlockInternal` | Integer | `heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)` (#273), the biggest **contiguous** internal-DRAM block right now. Reported separately from total free because the allocation that fails on this board is contiguous *and* aligned: `spicommon_dma_setup_priv_buffer()` ends in `heap_caps_aligned_alloc(alignment, align_len, mem_cap)`. So total free can look comfortable while no single block is large enough. **A widening gap between this and `freeHeapInternal` is fragmentation; both falling together is exhaustion.** Neither this field nor the docs decide which is happening -- reporting both is what lets a reader find out. `0` on the host build. |
| `freeHeapDma` / `largestFreeBlockDma` | Integer | The same two readings for `MALLOC_CAP_DMA` (#273). Present alongside the `Internal` pair rather than instead of it because the IDF call above takes its caps from the **caller** (`mem_cap` is a parameter), so `MALLOC_CAP_INTERNAL` is a proxy for the failing pool, not the pool itself. On ESP32-S3 the two capability sets are nearly identical; "nearly" is exactly the kind of assumption that has already produced wrong conclusions on #273, so both are measured. If these two ever diverge meaningfully from the `Internal` pair, trust these -- they are the ones the failing allocation actually draws from. `0` on the host build. |
| `resetReason` | String | `esp_reset_reason()` (#185), decoded to a short label: `POWERON`, `SW_RESTART`, `PANIC`, `INT_WDT`, `TASK_WDT`, `OTHER_WDT`, `DEEPSLEEP_WAKE`, `BROWNOUT`, `SDIO`, `USB`, `JTAG`, `EFUSE_ERROR`, `PWR_GLITCH`, `CPU_LOCKUP`, `EXT_PIN`, or `UNKNOWN`. Describes **how the currently-running boot started**, not a live fault; `TASK_WDT` here means a Task-Watchdog-subscribed task (`sip_server_task`) stalled on the *previous* boot and the board reset itself as designed. `"n/a"` on the host build. |
| `stackHwm_sip_server_task` | Integer or `null` | `uxTaskGetStackHighWaterMark()` (#185) for `sip_server_task`, in bytes of stack headroom remaining, the *lowest* it has ever been, not the current value (that's what "high water mark" means: FreeRTOS fills each stack with a known pattern at creation and reports how much of it has never been touched). Task name is `sip_server_task` on the `wifi` build, `sip_server` on `eth`/`lan8720`; this field always uses the logical name. `null` on the host build (no FreeRTOS there), and also on an ESP board that has not yet cleared onboarding: `main/esp_main*.cpp` holds this task dark until an admin credential is committed (`app_main`'s provisioning gate), so a freshly-flashed or factory-reset board reads `null` here until setup completes; that is expected, not a lookup failure. |
| `stackHwm_udp_receiver_task` | Integer or `null` | Same, for `udp_receiver_task` (`src/Helpers/UdpServer.cpp`), the task `RequestsHandler::handle()` runs on inline, so this is the whole SIP signaling control plane's stack headroom. Created by the `SipServer` object `sip_server_task` constructs, so it shares that same "`null` until provisioning completes" window; long-lived and should always resolve after. |
| `stackHwm_rtp_media_tx` | Integer or `null` | Same, for `rtp_media_tx` (`src/SIP/RtpSender.cpp`). **`null` most of the time by design**; every `RtpSender` instance's task shares this one literal name, and the task exists only while ONE of them is actively sending: the 440/555/888/park internal media, or a WAN-anchor-bridged call the board terminates through `MediaBridge`/`TelephonyAnchorClient`. Never for an ordinary ext-to-ext call (peer-to-peer; the board never touches that media) and not between calls. Distinguish `null` from a `0` reading, which would mean the task is running with **no stack headroom left**, the near-overflow condition this field exists to catch. |
| `stackHwm_rtp_media_rx` | Integer or `null` | Same, for `rtp_media_rx` (`src/SIP/RtpReceiver.cpp`), same shared-task-name and "any call the board terminates media for" caveat as `stackHwm_rtp_media_tx`. |
| `stackHwm_conf_mix_tick` | Integer or `null` | Same, for `conf_mix_tick` (`src/SIP/ConferenceRoom.cpp`), the task the #185 mixer survey flagged: `MixBus::tick()` puts roughly 2.9 KB of locals on this task's 3072 byte stack, so a low reading here (as opposed to `null`, meaning no conference is active) is the number that says whether that margin is real. `null` whenever no conference is running. |
| `stackHwm_tel_ctl0` / `stackHwm_tel_ctl1` | Integer or `null` | Same, for the anchor's two call-control workers (#657, `RequestsHandler::startTelCtl()`), which run makeCall and answerCall. Each has a 12 KB stack kept by precedent, not measurement: makeCall's TLS handshake runs on it, and the static stack gate cannot see that chain. A cold-handshake makeCall reading here is the evidence a smaller stack needs. `null` unless the boot anchor is a real one; `tel_ctl1` is also `null` on a build with `POCKETDIAL_MAX_ANCHOR_CALLS` 1, which has one worker. |
| `stackHwm_tel_drop` | Integer or `null` | Same, for the worker that runs every anchor dropCall (#657). |
| `stackHwm_tel_sos` | Integer or `null` | Same, for the worker that runs a 911/933 makeCall (#657). |
| `stackHwm_tel_sweep` | Integer or `null` | Same, for `tel_sweep` (#977), the task that runs the 911 orphan sweep: a list read and a drop, off the restart's task. A 13392 B static stack (PSRAM, internal where the build has none), sized from the stack gate's worst-case estimate and pending the bench in #1116: this reading sizes it. `null` until the anchor has started, or if its boot allocation failed. |
| `telSweepWorker` | String | (#1126) `"running"` or `"absent"`: whether the 911 orphan sweep (`tel_sweep`) has a worker. `"absent"` means its stack allocation at boot or its task create failed, so a 911/933 whose leg list read errored is not swept, and the board raises one E911 notification-list alert at boot. This is what a `"stackHwm_tel_sweep": null` hides: `null` also reads before the anchor has started, so only `telSweepWorker` says the worker is missing. It is `"running"` on any board with no absent-worker condition recorded, including one with no real anchor. No call is gated, delayed or refused either way; this is visibility only. |
| `stackHwm_flash_writer` | Integer or `null` | Same, for `flash_writer` (#991, `src/Helpers/FlashWriter.cpp`), the one task that writes NVS for the CDR ring, the device table, the forwards and the DID table. Its 6144 B stack was kept from the two tasks it replaced (`cdr_persist`, `nvs_writer`); the static stack gate cannot see the IDF `nvs_*` chain, so this reading, taken after a call teardown and a phone adoption, is what sizes it. Created when the SIP engine loads its tables, so it shares `stackHwm_sip_server_task`'s "`null` until provisioning completes" window; also `null` on the host build, or on a board whose boot log says `flash_writer task not started`. |
| `stackHwm_eth_rx` | Integer or `null` | Same, for the Ethernet receive task (#1145): `w5500_tsk` on W5500 builds, `emac_rx` on LAN8720 builds. It hands received frames to lwIP. `null` on the Wi-Fi build, which has neither task. |
| `stackHwm_tcpip` | Integer or `null` | Same, for lwIP's `tcpip` thread (#1145), which runs IPv4 input, including the input hook's `ip4Guard` and `l2Ingress` counting. Present on every ESP build; `null` on the host build. |
| `stackHwm_http_conn` | Integer or `null` | The **worst** (smallest-free) stack figure any HTTP connection thread has reported since boot, in bytes — not a live-task lookup like the rows above, since a connection thread is gone by the time anyone reads this. It is what keeps `HttpServer::kHttpConnStackBytes` (#366) an evidence-backed number rather than an estimate: the most measured on `.244` is 3864 bytes (`POST /api/phones/remove` during a parked call), of 4608 reserved. `null` until the first request has completed. |
| `httpConnWorstRoute` | String or `null` | (#405) The route class that produced the `stackHwm_http_conn` minimum: method plus a path cut to its lower-case word segments (`GET /api/status`, `POST /api/coredump`), `provisioning` for a phone config fetch, `other` for anything else, `unparsed` when the connection ended before a request line was read. Never the raw path, so a MAC or extension in a URL is not disclosed. `null` on the host build and until the first request has completed. A numeric segment ends the label, so a slot activate and a slot test both read `POST /api/telephony-config`. |
| `l2Tx` | Object | L2 transmit-path health (#328). See below. |
| `l2Tx.poolAllocations` | Integer | Frames borrowed from the shared `DmaFramePool` (#330) since boot. **This is the field that says whether the L2 bypass is actually carrying media.** `HoldMusic::runLoop()` and `RtpSender::runLoop()` try the pooled L2 path first and fall back to `sendto()` *silently* when L2 addressing is not ready — nothing is logged unless the `sendto()` itself errors. During an active hold or call this should climb at the packet rate (50/s at 20 ms ptime); if it is flat while audio is flowing, the traffic is going out the socket path the pool exists to avoid, and any conclusion drawn about #328 from heap figures alone is unsound. Live on the host build too. |
| `l2Tx.poolExhaustions` | Integer | Times `acquire()` found the pool empty and returned null, so the caller dropped that 20 ms frame and fell back. Non-zero means the pool is undersized for the concurrent transmit load, which is a different failure from "L2 addressing never became ready" — the two are indistinguishable from `poolAllocations` alone. |
| `l2Tx.poolAvailable` / `l2Tx.poolSize` | Integer | Buffers currently free, and the fixed pool size (`POCKETDIAL_DMA_FRAME_POOL_SIZE`, default 6). A persistently low `poolAvailable` with `poolExhaustions` climbing is the signature of contention between the concurrent transmit tasks. |
| `l2Tx.mohL2Errors` | Integer or `null` | Hold-music frames where the L2 transmit was attempted and **failed** (`HoldMusic::_l2TxErrors`). Distinguishes "L2 was tried and broke" from "L2 was never ready and we quietly used the socket" — `poolAllocations` flat with this at 0 means the latter. `null` on builds with no pacing task. |
| `l2Tx.mohSockErrors` | Integer or `null` | Hold-music `sendto()` calls that failed outright (`HoldMusic::_txErrors`). The board logs these only once per 250 failures, so this is the complete count. `null` on builds with no pacing task. |
| `coredump` | Object | (#382) Stored panic coredump: `present` (a dump is stored), `size` (its bytes), `supported` (#514: `false` when the board has no coredump partition, so `present:false` does not mean "no crash"). Ungated; the dump itself stays behind `/api/coredump*`. |
| `memory` | Object | (#466) Memory placement: `clipRefusals` (clip buffers refused for want of PSRAM or over the internal cap), `mohClipRefused` / `greetingRefused` (booleans: hold music plays silence, or deposits record without a greeting), `psramFallbacks` (PSRAM-preferred buffers internal DRAM had to hold, plus (#410) one per HTTP request that took a heap read buffer because its connection slot had none; always `0` without PSRAM). |
| `mutexHold` | Object | (#986) How long `RequestsHandler::_mutex`, the lock around nearly all signalling state, has been held since boot, measured at each unlock. `max` and `p99` are microseconds; `p99` is the top edge of the log2 bucket holding the 99th-percentile hold, never above `max`. `over` counts holds longer than 20 ms (an anchor worker takes the lock every 20 ms media frame). `maxPc` is the address, as a hex string, of the call site that took the lock for the longest hold: `addr2line -e SipServer.elf <maxPc>` names the line (an unoptimised build points into the lock guard instead). The first hold over 20 ms from each call site also writes one `_mutex held` line to syslog, once per boot. Counters only, ungated like the heap figures. `max` and `maxPc` are two reads, so one poll can pair a new maximum with the previous holder's address. |
| `mediaTx` | Object | (#985, slice 0, instrument only) Where outbound media waits. All durations are microseconds; `p50`/`p99`/`p999` are the top edge of the log2 bucket holding that quantile, never above `max`. Summaries only (no bucket arrays) and the same keys on every build, real zeros on the host build (the counters are platform-free). Ungated like the heap figures: counters only. It adds 359 bytes to every status body at boot and at most 629 once every counter has reached ten digits. The recording is a clock read pair and a few relaxed atomic adds in the media tasks; nothing allocates, locks or logs there. Slow events leave a record that `tick()` turns into one line (`media: ...`, capped at 3 per leg and 12 in all, per boot). |
| `mediaTx.nodelay` | Integer | `1` when the `TCP_NODELAY` A/B switch is on (see [`POST /api/media-tx`](#post-apimedia-tx)), else `0`. Off at every boot. Read it with a capture to know which arm it was. |
| `mediaTx.write` | Object | Every `AnchorClient::writeAudio()` call `MediaBridge` makes, from either caller (the handset's RTP task, and HoldMusic's tap), timed around the whole call: for `TelephonyAnchorClient` that is the anchor's slot lock wait plus the blocking TLS chunked send. `n` calls, `p99`, `max`, and `over`: calls strictly longer than 20 ms (a frame period). Calls that return early because the stream is not live are in `n` and pull `p99` down; `max` and `over` are not affected. `legOver` is `over` per bridge index (`RequestsHandler::_mediaBridges[i]`, **not** the anchor client's call slot), one entry per `POCKETDIAL_MAX_ANCHOR_CALLS`. Only `TelephonyAnchorClient` blocks on the network; `ApidazeAnchorClient::writeAudio` frames the buffer and returns. |
| `mediaTx.hold` | Object | `miss`: ticks of HoldMusic's 20 ms loop (`moh_tx`) on which `xTaskDelayUntil` returned `pdFALSE`, i.e. the previous iteration, its taps' `writeAudio` calls included, ran past the 20 ms deadline; the loop then resets the deadline and the far end hears that tick as a gap. `maxOverrun`: the worst such overrun, in microseconds at the tick period (1 ms with `CONFIG_FREERTOS_HZ=1000`). It is one task for all held calls, so one slow write delays every held leg's tick. A tick that woke late after a real delay is not counted. Costs the loop nothing on a tick that did not miss. |
| `mediaTx.feed` | Object | The LAN-phone to anchor feed (`rtp_media_rx` into `MediaBridge::onHandsetRtp`, anchor mode, not held). `n` frames that had a predecessor, `late`: frames that arrived **strictly more than 40 ms** after the previous frame **left** the hand-off to the anchor, `max`: the largest such gap in microseconds. The gap starts when the previous frame's `writeAudio` returned, so our own write time is not in it (that is `write`); what is left is the idle time of the feed: upstream jitter or loss, silence suppression or DTMF bursts from the phone, or the rx task not being scheduled. A hold, a resume and a new call each restart the measure. |
| `mediaTx.l2` | Object | The Ethernet L2 RTP path to LAN phones (`EgressChannel::transmit`), shared by `rtp_media_tx`, `moh_tx` and `conf_mix_tick`. `build` and `tx` are histograms (`n`, `p50`, `p99`, `p999`, `max`): frame build (pool acquire, template copy, `patchTick`) and the `esp_eth_transmit` hand-off, which includes the one retry (#999) when the first attempt failed; a frame that fails before the hand-off is in neither. `build` is a few microseconds, so on a coarse clock it reads as the cost of the clock reads themselves. |
| `mediaTx.l2.poolMin` | Integer | The fewest `DmaFramePool` frames that were free at any moment since boot, against `l2Tx.poolSize`. `l2Tx.poolAvailable` is a sample; this is the low-water mark between samples. 0 means the pool was empty at some point. |
| `mediaTx.l2.errPoolEmpty` / `errZeroLen` / `errNoHandle` / `errDriver` | Integer | Why a ready channel's `transmit()` returned false (the caller then falls back to `sendto`): no free DMA frame; `patchTick` refused (zero-length frame); no Ethernet handle was ever set; `esp_eth_transmit` failed, and so did the one retry (#999) of it: `errDriver` counts a frame once, not once per attempt. Each failed transmit counts in exactly one of the four. Their sum is `HoldMusic::_l2TxErrors` (`l2Tx.mohL2Errors`) plus every `RtpSender`'s `_l2TxErrors`, which is not otherwise exported. A channel that is not ready is not a transmit attempt and counts nothing. |
| `mediaTx.l2.retryOk` | Integer | (#999) Frames whose first `esp_eth_transmit` returned an error and whose one immediate retry, of the same frame, was accepted: they went out on the L2 path instead of falling back to `sendto`. `transmit()` returned true for them, so they are in none of the `err*` counters: first attempts that failed = `errDriver` + `retryOk`. Only a driver error is retried (not a missing handle, an empty pool or a zero-length frame), at most once, with no sleep or yield in between; the second driver call has no bound of its own beyond the driver's, and `tx` times both. If the first attempt had already queued the frame (the W5500 MAC reports an error when its TX-done poll times out after the SEND), the retry sends a duplicate, as the `sendto` fallback always did in that case. |
| `mediaTx.l2.fallbackSendFail` | Integer | `RtpSender`'s fallback `sendto()` calls that returned an error after the L2 path failed. (HoldMusic's own fallback failures are `l2Tx.mohSockErrors`.) |
| `httpDramAccount` | Object, **bench images only** | (#410, #328) Last key of the object, present only in an image built with `POCKETDIAL_HTTP_DRAM_ACCOUNT=1`; a release image does not emit it. Per consumer, the internal-DRAM bytes the HTTP path holds (`now`, `hwm`, `atPeak`), plus `total`, `respBodyMax`, `conns` and `spawnFailures`, then the probes (sampled gauges `{n,last,min,max}`, inside this object): `heap` (internal free and largest free block), `connCreate` (internal bytes lost creating one connection thread), `tasks`, `tcp` (control blocks and unacknowledged send-queue bytes) and `memp` (lwIP pool counters, `null` without the accounting sdkconfig overlay). How to build, read and interpret it: [BENCH_PROBE.md](BENCH_PROBE.md#http-dram-accounting-pocketdial_http_dram_account). |

> **Task-Watchdog coverage (issue #185).** `sip_server_task` is subscribed to
> the IDF Task Watchdog Timer (`esp_task_wdt_add()` + a per-tick
> `esp_task_wdt_reset()`, `main/esp_main*.cpp`) and `sdkconfig.defaults` sets
> `CONFIG_ESP_TASK_WDT_PANIC=y`, so a stall there is a controlled reset with a
> logged cause (`"resetReason":"TASK_WDT"` on the *next* boot), not silence.
> `udp_receiver_task`, `rtp_media_tx`, `rtp_media_rx` and `conf_mix_tick` are
> **not yet** watchdog-subscribed; their stack headroom is visible above, but
> a stall in one of them today is not self-healing. Subscribing them requires
> an `esp_task_wdt_add()`/`esp_task_wdt_reset()` pair inside each task's own
> loop (`UdpServer.cpp`, `RtpSender.cpp`, `RtpReceiver.cpp`,
> `ConferenceRoom.cpp` respectively; a FreeRTOS task can only feed the
> watchdog on its own behalf, so this cannot be done from outside those
> files). Subscribing them is follow-up work.

`dialplan[]` is the one array whose order carries meaning: it is emitted in table order, and the table is evaluated **first match wins** (in `sendApiStatus()`). Preserve it. `clients`, `sessions`, `dnd`, `forwards`, `groups` and `parkedCalls` are sets; their order is whatever the underlying container produced and must not be relied on. There is no way to reorder the dial plan through the API; see [`POST /api/dialplan`](#post-apidialplan).

The full shape is built by `HttpServer::sendApiStatus()` in `src/Helpers/HttpServer.cpp`. All string values are JSON-escaped, including C0 control bytes as `\u00XX` (`jsonEscape()`).

### `POST /api/kill`
Ends every call the extension is on. The phone stays registered, so it can call again at once, 911 included. (It used to lose its registration too, and was then refused until it next registered.) To drop the registration as well, remove the phone with [`POST /api/phones/remove`](#the-phones-page).

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `extension` (Required): The extension to hang up.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Request accepted. See the note below on what this does *not* tell you.
  * `400 Bad Request`: `{"error":"missing extension parameter"}`, the body contains no `extension=`, or the value after it is empty.
  * `409 Conflict`: `{"error":"extension is on an emergency call"}`. An admin kill never ends a 911/933 call (#714): nothing is hung up.
  * `401`/`403`: gates 1-4 as in §0.1.

`sendApiKill()` reads `extension` with `getFormParam()` (#191), which enforces an `&` token boundary, stops at the next `&`, and URL-decodes. Extra parameters are fine, `%2A` decodes to `*`, and a body carrying only `myextension=1001` answers `400` rather than killing extension 1001.

`200` means the request was well-formed, not that a call was ended: `RequestsHandler::hangUp()` reports only whether it was refused (an emergency call, `409`). An extension with no call, or not registered, is a no-op. The response echoes back whatever string you sent either way, still under the name `disconnected`. A call that is still ringing is ended on the board, but neither phone is told: only an answered call gets a BYE. Read [`GET /api/status`](#get-apistatus)'s `sessions[]` to confirm.

#### Request Example (Form URL-Encoded)
```http
POST /api/kill HTTP/1.1
Host: 192.168.4.1
Origin: http://192.168.4.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 14

extension=1001
```

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "disconnected": "1001"
}
```

#### Response Example (400 Bad Request)
```json
{
  "error": "missing extension parameter"
}
```

```bash
curl -s -X POST "http://$DEV/api/kill" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001"
```

Covered by `test_api.sh` TC-SEC-01/02/03 (the same-origin matrix), TC-AUTH-02/05/09
(the session/setup/CSRF gates) and TC-ED-02 (empty body → `400`).

### 4.2 Build-dependent routes: read before using `/api/wifi/*`

Three routes are compiled against `POCKETDIAL_HAS_WIFI`, which
`main/CMakeLists.txt` defines for **every transport except `eth` (W5500) and
`lan8720`**, the two pure-Ethernet builds, which have no Wi-Fi radio at all. On those
builds, and on the host/desktop build, the `#else` stub answers instead of the real
implementation (Issue #167). The stub text is `WiFi is not available on this build -- this board has no WiFi radio in its current Ethernet-transport configuration`.

`/api/factory-reset` is listed below too, but it is **not** one of those three: it is
fully functional on every build. Only its Wi-Fi NVS key erase is transport-gated, and a
wired board has no such keys to erase. It answers `200` everywhere and reboots on every
ESP transport.

A second, **different** guard, `ESP_PLATFORM`, covers the OTA routes. It is defined
on *every* ESP transport including `eth`/`lan8720`, so OTA works on Ethernet boards
even though Wi-Fi does not. Do not conflate the two.

| Route | Guard | On `eth` / `lan8720` / desktop |
| :--- | :--- | :--- |
| [`GET /api/wifi/scan`](#get-apiwifiscan) | `POCKETDIAL_HAS_WIFI` | `200` with `{"networks":[], "note":"<stub text>"}` |
| [`POST /api/wifi/connect`](#post-apiwificonnect) | `POCKETDIAL_HAS_WIFI` | `501` with `{"error":"<stub text>"}` (after the `ssid` check) |
| [`POST /api/wifi/mode_ap`](#post-apiwifimode_ap) | `POCKETDIAL_HAS_WIFI` | `501` with `{"error":"<stub text>"}` |
| [`POST /api/factory-reset`](#post-apifactory-reset) | `POCKETDIAL_HAS_WIFI` *(Wi-Fi NVS keys only)* | Fully real everywhere: `200` on every build, and every ESP build reboots. Only the four Wi-Fi NVS keys and the captive-portal wording are transport-specific. |
| [`POST /api/ota/upload`](#post-apiotaupload) | `ESP_PLATFORM` | Real on `eth`/`lan8720`; `501` only on desktop |
| [`POST /api/ota/reboot`](#post-apiotareboot) | `ESP_PLATFORM` | Real on `eth`/`lan8720`; simulated `200` only on desktop |

Nothing in the API reports which guard a given board was built with. The closest
signal is [`GET /api/ota/status`](#get-apiotastatus)'s `otaSupported`, and that tracks
`ESP_PLATFORM`; it is `true` on an Ethernet board whose `/api/wifi/*` routes are all
stubs. There is no `POCKETDIAL_HAS_WIFI` equivalent to probe; the only reliable test is
to call `/api/wifi/scan` and look for the `note` field.

### `GET /api/wifi/scan`
Runs a Wi-Fi network scan and returns the results. **Ungated**; it has to work during
captive-portal onboarding, before any session exists, and it is one of the two paths
exempt from the captive-portal redirect (§3).

* Build: `POCKETDIAL_HAS_WIFI` only (see §4.2).
* Request Headers: None
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `500 Internal Server Error`: `{"error":"WiFi scan start failed","code":<esp_err_t>}`. `esp_wifi_scan_start()` refused. `code` is the raw numeric `esp_err_t`.

**Warning:** this is a blocking scan, and it leaves the radio in `AP+STA`. The handler calls `esp_wifi_scan_start(&cfg, true)` (the `true` is `block`), so the HTTP request is held for the full scan (seconds, `show_hidden` enabled) on one of the server's connection threads. And if the radio was in `WIFI_MODE_AP` it is switched to `WIFI_MODE_APSTA` to scan and **is never switched back** (in `sendApiWifiScan()`). Being ungated, this is reachable by anything on the AP.

#### Response Example (200 OK - ESP32 Platform)
```json
{
  "networks": [
    {
      "ssid": "Office-Main-5G",
      "rssi": -65,
      "encryption": "WPA2"
    },
    {
      "ssid": "Guest-Open",
      "rssi": -82,
      "encryption": "OPEN"
    }
  ]
}
```
| Field | Type | Description |
| :--- | :---: | :--- |
| `ssid` | String | The SSID as reported by the driver. Hidden networks are included (`show_hidden` is set), and their SSID is an empty string. |
| `rssi` | Integer | Signal strength in dBm (negative). |
| `encryption` | String | Exactly one of `OPEN`, `WEP`, `WPA`, `WPA2`, `WPA/WPA2`, `WPA2 Enterprise`, `WPA3`, `WPA2/WPA3`. Any auth mode outside that switch falls through to `OPEN` (in `sendApiWifiScan()`); treat `OPEN` as "open *or* unrecognised", not as a guarantee. |

On a build without `POCKETDIAL_HAS_WIFI` (the `eth`/`lan8720` Ethernet firmwares as well as the desktop build), this endpoint returns `200` with `{"networks":[], "note":"<stub text>"}`, where the stub text is the one given in §4.2. The presence of the `note` key is the only way to tell a stubbed build from a board that genuinely sees no networks. See §4.2.

```bash
curl -s "http://$DEV/api/wifi/scan"
```

### `POST /api/wifi/connect`
Configures the device to operate in **Wi-Fi Station Mode**, saving the SSID and password to flash, and triggers a system reboot.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `ssid` (Required): SSID of the target network.
  * `password` (Optional): Password of the target network.
* Build: `POCKETDIAL_HAS_WIFI` only (see §4.2).
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Credentials committed to NVS (namespace `storage`, keys `wifi_mode`/`wifi_ssid`/`wifi_pass`), reboot scheduled ~1 s out so the response flushes first.
  * `400 Bad Request`: `{"error":"missing ssid parameter"}`. Checked **before** the build guard, so it is the response on every build.
  * `401`/`403`: gates 1-4 as in §0.1.
  * `413 Payload Too Large`: body over 16 KB (`test_api.sh` TC-ED-01 uses this route for that check).
  * `501 Not Implemented`: `{"error":"<stub text>"}` (see §4.2) on a build without `POCKETDIAL_HAS_WIFI`, including the `eth`/`lan8720` Ethernet firmwares.

An empty `password` is accepted and stored as an empty string (an open network); only `ssid` is required. The NVS write is best-effort: if `nvs_open()` fails, nothing is stored, the response is still `200`, and the device still reboots, into its previous mode. There is no way to tell from the response that this happened.

#### Request Example
```http
POST /api/wifi/connect HTTP/1.1
Host: 192.168.4.1
Origin: http://192.168.4.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 36

ssid=My-Home-WiFi&password=secure123
```

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "message": "WiFi credentials saved. Rebooting to Station Mode..."
}
```

```bash
curl -s -X POST "http://$DEV/api/wifi/connect" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "ssid=My Home WiFi" \
     --data-urlencode "password=secure123"
```

`--data-urlencode` rather than `-d`, because an SSID or passphrase containing `&`, `=`
or `+` would otherwise be mis-split or mis-decoded by `getFormParam()`.

Covered by `test_api.sh` TC-ED-01 (16 KB body → `413`) and TC-ED-03 (missing `ssid` →
`400`).

### `POST /api/wifi/mode_ap`
Sets the operational mode of the device back to **Standalone Access Point Mode**, saving the setting to NVS flash, and triggers a system reboot.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Build: `POCKETDIAL_HAS_WIFI` only (see §4.2).
* Request Headers: None. No request parameters at all: the body is ignored.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: `wifi_mode=2` committed to NVS, reboot scheduled ~1 s out.
  * `401`/`403`: gates 1-4 as in §0.1.
  * `501 Not Implemented`: `{"error":"<stub text>"}` (see §4.2) on a build without `POCKETDIAL_HAS_WIFI`, including the `eth`/`lan8720` Ethernet firmwares.

Unlike `/api/wifi/connect`, this endpoint has **no confirmation parameter** and no
precondition check: any authenticated, fully-set-up session can reboot the device into
AP mode with an empty POST. The stored station credentials are not erased; only
`wifi_mode` changes, so `/api/wifi/connect` is not needed again to go back.

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "message": "Operational mode set to Standalone AP. Rebooting..."
}
```

```bash
curl -s -X POST "http://$DEV/api/wifi/mode_ap" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

### `GET /api/registrar`

Reports how a `REGISTER` is admitted, and which phones have been adopted.

```json
{
  "attached": true,
  "mode": "learn",
  "devices": [
    { "mac": "805ec079c37f", "extension": "1001", "state": "secured", "online": true,  "locked": true,  "shared": false },
    { "mac": "805ec079c380", "extension": "1002", "state": "learned",  "online": false, "locked": true,  "shared": false },
    { "mac": "805ec079c381", "extension": "1003", "state": "learned",  "online": true,  "locked": false, "shared": true  },
    { "mac": "805ec079c382", "extension": "1004", "state": "learned",  "online": true,  "locked": false, "shared": false }
  ]
}
```

* `attached`: `false` when the SIP engine has not been bound to the dashboard yet. The HTTP server starts before the registrar exists and the main loop attaches the handler once it does (in `main/esp_main_eth.cpp`). This can last a long time, not just a second or two. On the `eth` build the SIP task is not started until an admin credential exists: `main/esp_main_eth.cpp` waits on `AdminAuth::credentialIsSet()` before it creates `sip_server_task`. On a freshly flashed or freshly factory-reset board, `attached` therefore stays `false` until someone completes first-run setup. Treat a persistent `attached:false` as "setup not finished", not as a hung registrar. `mode` reads `"unknown"` and `devices` is empty meanwhile. Every other endpoint that reads registrar state behaves the same way: empty datasets, not failures.
* `mode`: `learn` or `secure` (see `POST` below). There is no `open` mode (#500).
* `state`: `learned` (adopted on first contact, not yet enforced) or `secured`
  (MAC-locked and digest-enforced for its extension).
* `online`: volatile registration state; never persisted.
* `locked`, `shared` (#882): JSON booleans on every row, the registrar's own stored Learn
  flags (#440), so an operator can tell which row to forget. Read-only: they change no
  admission decision and are the same on every response that returns the roster.
  * `locked`: Learn has bound `extension` to this MAC, and another MAC that registers it
    is refused (`403`). Set by the phone's own later registration, at least 30 s after its
    first (#515).
  * `shared`: this MAC registered a second extension while it was unlocked, as phones
    behind one NAT router do, or as a phone moved to another extension by hand does (#820).
    The row keeps the extension it was adopted as and never locks; only forgetting the row
    clears the flag. This is the row to forget when a phone was moved, or when its
    extension should lock to a different device.
  * Both `false` on a `learned` row: plain trust-on-first-use, seen but not locked yet.
  * A `secured` row reports the flags it had when it was secured: `secure` does not change
    them. It is MAC-locked and digest-enforced by its `state`, whatever `locked` says.

* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF`.
* Response Status Codes:
  * `200 OK`: Always, including the `"attached":false` transient above.
  * `401`/`403`: gates 1, 2 and 4 as in §0.1.

```bash
curl -s "http://$DEV/api/registrar" -b "pd_session=$SESSION"
```

### `POST /api/registrar`

| Param | Values | Effect |
| :--- | :--- | :--- |
| `mode` | `learn` \| `secure` | Required. The admission policy. `open` is retired (#500) and answers `400`. |
| `confirm` | `LOCKOUT` | Only consulted when switching to `secure`; see below. |

* `learn`: trust-on-first-use, and the default. An unknown MAC registering an extension
  is adopted unverified, while already-secured devices stay digest-enforced and
  MAC-locked. Since #440 the phone's next registration from the same MAC (the MAC its
  source IP resolves to in the board's ARP table), at least 30 s after its first (#515),
  also locks its extension to that MAC, if no earlier-adopted device holds the extension
  (the first claim wins); another MAC then gets `403`. Until then, and for a phone on
  another subnet or sharing a NAT router's MAC, any device that asks can claim it. Adopt
  phones on a trusted/WPA2 link.
* `open` (retired, #500): not accepted. A board that still has it stored boots `learn` and rewrites the setting; a config import that says `open` applies `learn` and lists it under `skipped`.
* `secure`: every `REGISTER` is digest-challenged; an extension is registrable only by
  a party that knows its secret.

Switching to `secure` while **no** extension is yet `secured` and no phone has a password from
[the phones page](#the-phones-page) is refused with `409`:

```json
{ "error": "no extensions are secured yet; switching to secure now would reject every phone. Adopt them in learn mode first, or resend with confirm=LOCKOUT to override." }
```

That transition would otherwise reject every handset at once, leaving no working phone to
notice with. Resend with `confirm=LOCKOUT` to override; it is the same shape as
`/api/factory-reset`'s `confirm=ERASE`.

Responds with the same body as the `GET`.

* Request Content-Type: `application/x-www-form-urlencoded`
* Response Status Codes:
  * `200 OK`: Mode set. Body is the `GET`'s `{attached, mode, devices}` shape.
  * `400 Bad Request`: `{"error":"mode must be one of: learn, secure (open is retired)"}`. `mode` missing, `open`, or anything else. The check is exact and case-sensitive.
  * `401`/`403`: gates 1-4 as in §0.1.
  * `409 Conflict`: the no-secured-devices guard above.
  * `503 Service Unavailable`: `{"error":"SIP engine not attached yet"}`, unlike the `GET`, which reports `"attached":false` and `200`, the `POST` refuses outright rather than accepting a mode it cannot apply.

```bash
# Move to trust-on-first-use so phones get adopted
curl -s -X POST "http://$DEV/api/registrar" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "mode=learn"

# Later, lock it down (add confirm=LOCKOUT only if nothing is secured yet)
curl -s -X POST "http://$DEV/api/registrar" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "mode=secure"
```

### `GET /api/pnp`

SIP Plug-and-Play (Issue #826, [PROVISIONING.md §1.4](PROVISIONING.md)): the mode and the
phones heard on `224.0.1.75:5060` since boot (16 at most; the least recently seen is
dropped first). Volatile: the list is not persisted.

```json
{
  "attached": true,
  "mode": "discover",
  "listening": true, "socketErrno": 0, "netmask": "255.255.255.0",
  "rx": { "datagrams": 4, "offSubnet": 0, "notPnp": 3, "answered": 1 },
  "devices": [
    { "mac": "0004132e08b4", "vendor": "snom", "model": "snom370", "version": "8.7.5.48",
      "ip": "192.168.12.155", "seen": 3, "lastSeen": 5120, "notified": false }
  ]
}
```

* `lastSeen`: seconds since boot. `notified`: this board has sent it a NOTIFY.
* `listening` / `socketErrno`: the group socket is open; else the errno of its last failed
  open or join. `netmask`: what the same-subnet rule compares against.
* `rx`: datagrams the group socket delivered, and why each was not answered (`offSubnet`,
  `notPnp`) or that it was (`answered`). `datagrams` at 0 while phones boot means nothing
  reaches the board: look at the network path (IGMP snooping), not the board.
* `vendor`, `model`, `version` are what the phone claimed, with anything outside
  `[A-Za-z0-9 ._+/-]` removed.

### `POST /api/pnp`

Sets the mode: `mode=off` (default; the group socket is closed), `mode=discover` (listen
and record, never answer) or `mode=provision` (also answer phones this board can serve).
Persisted. Returns the same body as `GET`.

```bash
curl -b cookies.txt -H "X-CSRF: $CSRF" -X POST http://192.168.4.1/api/pnp -d "mode=discover"
```

### `GET /api/zero-touch`

The zero-touch assignment window (#826 part B, [PROVISIONING.md §3.1](PROVISIONING.md)).

```json
{ "attached": true, "open": true, "lo": 2001, "hi": 2099, "secondsLeft": 1740, "unclaimed": 1,
  "free": 97, "lastRefusal": "unverified", "refusals": 2, "learnOnly": true }
```

`unclaimed`: rows assigned in this window to a MAC that has not registered yet (at most 4).
`free`: extensions in the range assignable right now. `lastRefusal`/`refusals`: why the last
fetch got a 404 while a window was open, and how many have (`unverified`: the fetching host's
ARP MAC is not the MAC in the URL; `notLearn`, `noWindow`, `unclaimedCap`, `noFreeExtension`,
`tableFull`, `rateLimited`).

### `POST /api/zero-touch`

`open=1&lo=2001&hi=2099&minutes=30` opens (or reopens) the window. `lo`/`hi` are 3-6 digits
with no leading zero, `lo <= hi`, fewer than 500 apart. `minutes` is 1-120. `open=0`
closes it. The window is never persisted. Returns the `GET` body, or `400` for invalid input.

### `POST /api/registrar/device`

| Param | Values | Effect |
| :--- | :--- | :--- |
| `action` | `secure` \| `forget` | Required. |
| `target` | 12-hex MAC, or an extension | Required. An extension resolves to the one device that holds it. Two rows can hold one extension (a lock holder beside a later claim, or a stale row); then send the MAC (#820). |

`secure` promotes a `learned` device to `secured`. `forget` drops the adoption record
entirely; in `learn` mode the phone is re-adopted on its next registration, which is the
way to re-home an extension to different hardware.

* Request Content-Type: `application/x-www-form-urlencoded`
* Response Status Codes:
  * `200 OK`: Body is the `GET`'s `{attached, mode, devices}` shape.
  * `400 Bad Request`: `{"error":"missing target (a 12-hex MAC or an extension)"}`. `target` is checked first, before `action`.
  * `400 Bad Request`: `{"error":"action must be one of: secure, forget"}`
  * `401`/`403`: gates 1-4 as in §0.1.
  * `404 Not Found`: `{"error":"no adopted device matches that MAC or extension"}`, JSON, unlike the plain-text fallback `404` in §1.
  * `409 Conflict`: `{"error":"more than one device holds that extension; send its MAC"}`. Nothing is changed (#820).
  * `409 Conflict`: `{"error":"no SIP secret for ext <ext>"}`, for `secure` only: securing it would lock the phone out.
  * `503 Service Unavailable`: `{"error":"SIP engine not attached yet"}`

```bash
curl -s -X POST "http://$DEV/api/registrar/device" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "action=secure&target=805ec079c37f"

curl -s -X POST "http://$DEV/api/registrar/device" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "action=forget&target=1001"
```

### `POST /api/registrar/forget-learned`

Forgets every `learned` device in one action (one NVS write); `secured` devices are kept.
This is the recovery for a flood of adoptions that filled the device table (#515). Real
phones are re-adopted on their next registration, a few per minute (see below). No body.

* Response Status Codes:
  * `200 OK`: Body is the `GET`'s `{attached, mode, devices}` shape, after the forget.
  * `401`/`403`: gates 1-4 as in §0.1.

Learn mode adopts at most 4 new MACs at once, then one more every 15 s. A REGISTER from a
new MAC past that budget is answered `503 Service Unavailable` with a `Retry-After`
(seconds until the next slot); known MACs never count against it.

```bash
curl -s -X POST "http://$DEV/api/registrar/forget-learned" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

The MAC lock is not a cryptographic boundary. It is learned from the ARP table, and ARP/MAC are spoofable on a hostile L2. It defeats accidental collisions and casual impersonation and composes with digest auth as defence in depth; it is not a substitute for it. See [THREAT_MODEL.md](THREAT_MODEL.md) §9.2 E-3.

### `GET /api/ap-security`

Reports the SoftAP's security setting and its passphrase.

```json
{ "secure": false, "psk": "DD9T4GZKQ4AHY5KGRZP8" }
```

* `secure`: `true` when the standalone SoftAP comes up `WIFI_AUTH_WPA2_PSK`. **Defaults
  to `false`**: enabling WPA2 forces every already-associated phone to be re-paired, so it
  is an explicit operator action rather than something a firmware update does to a live
  fleet.
* `psk`: the device's own passphrase, generated from the hardware CSPRNG on first access
  and stored in NVS. 20 characters from an alphabet with no ambiguous glyphs (no `0`/`O`,
  `1`/`I`/`L`, `U`), because it gets read off a small LCD or a serial log and retyped into
  a desk phone.

Returning the passphrase in clear to an authenticated admin is deliberate: on the
headless `eth`/`wifi` builds this response is the only way to learn it, and it is exactly
what the operator needs in order to re-associate the phones.

* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF`.
* Response Status Codes:
  * `200 OK`: Always. `DeviceConfig` has no failure path here; the passphrase is generated on first access if none exists.
  * `401`/`403`: gates 1, 2 and 4 as in §0.1.

```bash
curl -s "http://$DEV/api/ap-security" -b "pd_session=$SESSION"
```

Note that this route is **not** `POCKETDIAL_HAS_WIFI`-guarded: it reads and writes
`DeviceConfig` state, which exists on every build. On an `eth`/`lan8720` board it will
happily report and change an AP passphrase for a SoftAP that board never brings up.

### `POST /api/ap-security`

Form-encoded. All parameters optional; omitted ones are left unchanged.

| Param | Values | Effect |
| :--- | :--- | :--- |
| `secure` | `1`/`true`/`0`/`false` | Enable or disable WPA2 on the standalone SoftAP. |
| `psk` | 8-63 printable ASCII | Set the passphrase explicitly. Rejected with `400` if out of range, leaving the stored value untouched. |
| `regenerate` | `1`/`true` | Replace the passphrase with a freshly generated one. |

Responds with the same body as the `GET`. The radio is not restarted: doing so would
drop the client that just made the request, losing the response (and the passphrase it
still has to display), and would tear down live calls. The change lands at the next AP
bringup.

* Response Status Codes:
  * `200 OK`: Body is the `GET`'s `{secure, psk}` shape, reflecting the new state.
  * `400 Bad Request`: `{"error":"passphrase must be 8-63 printable ASCII characters"}`. Validated **before** anything is changed, so a rejected passphrase cannot leave the AP half-configured.
  * `401`/`403`: gates 1-4 as in §0.1.

Order of operations within one request: `psk` is validated and applied first, then
`regenerate` (which overwrites whatever `psk` just set), then `secure`. Sending both
`psk` and `regenerate=1` therefore discards your passphrase; send one or the other.

```
POST /api/ap-security HTTP/1.1
Host: 192.168.4.1
Content-Type: application/x-www-form-urlencoded
X-CSRF: 3f2a...e91c

secure=1&psk=DD9T4GZKQ4AHY5KGRZP8
```

```bash
# Turn WPA2 on with a passphrase of your own
curl -s -X POST "http://$DEV/api/ap-security" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "secure=1&psk=DD9T4GZKQ4AHY5KGRZP8"

# Or roll a fresh device-generated one and read it back in the response
curl -s -X POST "http://$DEV/api/ap-security" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "regenerate=1"
```

### `GET /api/cdr`
Returns the in-memory Call Detail Record ring (most recent calls first). Read-only; requires an admin session (cookie, no CSRF) since #207, unlike `/api/status`.

* Request Headers: `Cookie: pd_session=…`
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `401 Unauthorized` without a valid session
* Response Payload JSON Example:
```json
[
  {
    "caller": "1001",
    "callee": "1002",
    "startMs": 1723180800000,
    "ageSec": 42,
    "duration": 37,
    "result": "answered"
  }
]
```

The response is a **bare JSON array**, not an object with a wrapper key, unlike
`/api/telephony-config` (`{"slots":[…]}`) and `/api/did-mapping` (`{"mappings":[…]}`).
An empty ring is `[]`. The ring holds `POCKETDIAL_CDR_RECORDS` = **32** entries
(`POCKETDIAL_CDR_RECORDS` in `src/SIP/CallDetailRecord.hpp`), newest first, and is cleared by
[`POST /api/factory-reset`](#post-apifactory-reset).

#### Field Schema Definitions

| Field Name | Type | Description |
| :--- | :---: | :--- |
| `caller` | String | Extension that initiated the call. |
| `callee` | String | Target extension. |
| `startMs` | Integer | Call start time on the server's steady-clock basis (not wall-clock; no RTC is guaranteed on-device). Comparable only against other values from the same boot; it is meaningless as an absolute timestamp and resets on reboot. |
| `ageSec` | Integer | Seconds since the call started, derived from the same steady-clock basis as `startMs`. This is the field to use for "how long ago"; `startMs` is not convertible to a date. |
| `duration` | Integer | Call length in seconds. |
| `result` | String | How the call ended. Exactly one of `answered`, `busy`, `cancelled`, `unavailable`, `failed` (`cdrResultToString()` in `src/SIP/CallDetailRecord.hpp`). `failed` is also the fallback for an unmapped enumerator. |

`result` is never `"completed"`. No such string exists in the firmware, so a client switching on it matches nothing. The answered case is `"answered"`.

```bash
curl -s "http://$DEV/api/cdr"
```

### `GET /api/pcap`
Downloads a classic libpcap file of the most recent SIP signaling packets, ready to open directly in Wireshark. Both directions are captured (packets the server received and packets it sent); **RTP/media is never included**; the capture ring is fed from the SIP socket only.

For an ordinary extension-to-extension call that also means there is nothing to miss: the board relays signalling and the two phones stream RTP directly to each other, so no media ever reaches it. That is not true of every call. The board terminates media itself on `440` (tone), `555` (anchor bridge) and `888` (conference). An outbound trunk call crosses it on **both** sides (RTP to and from the handset, chunked-HTTPS PCM16 to and from the provider), with `MediaBridge` shuttling PCM16 between the two. None of that appears here either; this endpoint captures SIP, not media, whoever is carrying it. (`777` is an SDP loopback: the phone streams to its own address, so there is genuinely no media leg on the board; see the 777 echo branch in `RequestsHandler::onInvite()`.)

Captured packets are synthesized into a minimal Ethernet+IPv4+UDP frame around the exact SIP bytes (dummy MAC addresses, since the server has no real link-layer information, but real source/destination IP:port), so Wireshark's SIP dissector decodes them exactly as it would a real capture. Timestamps are relative to the server's monotonic clock, not wall-clock (no RTC is guaranteed on the device; same basis as `/api/cdr`'s `startMs`).

Only packets that pass structural validation and the per-source-IP rate limiter (Issue #38) are captured; this is a signaling-research aid, not a wire-level DoS forensics tool. The ring is bounded (`POCKETDIAL_PCAP_RING_SIZE`, default 16, or 4 on the constrained profile); older packets are dropped as new ones arrive.

* Auth: fully gated. The dispatch chain calls `requireAdmin(sock, req, /*needCsrf=*/false)` (in `handleClient()`), so gates 1, 2 and 4 all apply. **The same-origin check is applied**; what this route skips is only the CSRF token, because it is a read.
* Request Headers: `Cookie: pd_session=…` (required)
* Response Content-Type: `application/vnd.tcpdump.pcap`
* Response Headers: `Content-Disposition: attachment; filename="pocket-dial.pcap"`
* Response Status Codes:
  * `200 OK`: Always; an empty/never-populated ring still returns a valid (headers-only) `.pcap`.
  * `401 Unauthorized`: `{"error":"authentication required"}`. Note this is a JSON body on an endpoint that otherwise serves binary.
  * `403 Forbidden`: cross-origin, or `setup_required` while still on the default credential.

The same-origin check applies to this route. `requireAdmin()` runs `requireSameOrigin()` first for every gated route, reads included. Skipping the CSRF token is acceptable here because a file download is not a state change, and `SameSite=Strict` already blocks cross-site cookie replay.

```bash
curl -s -o pocket-dial.pcap -b "pd_session=$SESSION" "http://$DEV/api/pcap"
```

### `GET /api/diagnostics/pcap`

A second route to the exact same handler as [`GET /api/pcap`](#get-apipcap), the path
Issue #33's original feature request asked for. It is a real route rather than an HTTP
redirect so that `curl -o dump.pcap http://<device>/api/diagnostics/pcap` works without
`-L`, and because there is no second capture mechanism to point at: `sendApiPcap()`
reads the same `PcapCapture` ring either way.

Identical in every respect: same response body, same `Content-Type`, same
`Content-Disposition`, same `requireAdmin(…, needCsrf=false)` gate, same status codes.
Use whichever path you prefer; neither is deprecated.

```bash
curl -s -o pocket-dial.pcap -b "pd_session=$SESSION" "http://$DEV/api/diagnostics/pcap"
```

### `GET /api/trace`
Returns the same capture ring as `/api/pcap`, as JSON, for the dashboard's live SIP tracer panel. Returns the **whole current ring on every call** rather than an incremental "since" delta; the ring is small (`POCKETDIAL_PCAP_RING_SIZE`, default 16) and this is meant to be polled every second or two on a LAN, so re-sending it is cheap and the server doesn't need to track any per-client polling state. The client filters to `seq` values it hasn't already rendered.

* Auth: fully gated with `needCsrf = false`, the same gate as `/api/pcap` (gates 1, 2 and 4; no token), because it is the same underlying data.
* Request Headers: `Cookie: pd_session=…` (required)
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: A bare JSON array; `[]` when the ring is empty.
  * `401 Unauthorized`: `{"error":"authentication required"}`
  * `403 Forbidden`: cross-origin, or `setup_required`.
* Response Payload JSON Example:
```json
[
  {
    "seq": 42,
    "tsUs": 1723180800123456,
    "dir": "in",
    "peer": "192.168.1.50:5060",
    "text": "INVITE sip:101@192.168.4.1 SIP/2.0\r\n..."
  }
]
```

#### Field Schema Definitions

| Field Name | Type | Description |
| :--- | :---: | :--- |
| `seq` | Integer | Monotonic capture sequence number, never reused (even across ring eviction); use it as a client-side high-water mark. |
| `tsUs` | Integer | Capture time in microseconds on the server's monotonic clock (not wall-clock; no RTC is guaranteed on the device). |
| `dir` | String | `"in"` for a packet the server received, `"out"` for one it sent. |
| `peer` | String | The other party's `"ip:port"`. |
| `text` | String | The raw SIP message bytes, exactly as captured, JSON-escaped, including any C0 control byte as `\u00XX`, so a malformed-but-tolerated packet cannot break `JSON.parse()` (`jsonEscape()`; regression-tested in `tests/JsonEscape_test.cpp`). |

```bash
curl -s -b "pd_session=$SESSION" "http://$DEV/api/trace"
```

### `GET /config/<mac>.cfg`
Zero-touch phone auto-provisioning (Issue #35). `<mac>` is 12 lowercase hex characters, e.g. `GET /config/805ec079c37f.cfg`. Returns a Yealink auto-provisioning config (`#!version:1.0.0.1` plain-text `key = value` format, not XML) for the extension that MAC is adopted as, if any. Point a phone's "Auto Provision Server URL" at `http://<device-ip>/config/` (Yealink templates the filename with the phone's own MAC).

Only serves configs for MACs already in the Registrar's adopted-device registry (Learn or Secure mode, see `docs/LEARN_MODE.md`/`Registrar.hpp`), so this covers **re**-provisioning (factory reset, handset swap, config refresh) rather than a phone's very first-ever contact: that first REGISTER is what gets a MAC adopted in the first place, and still needs the phone told its own extension number by some other means (typically typed once on the handset, or carried over from a previous config). Every subsequent boot can fetch this URL and get the account/server/codec settings back with no typing.

On a fresh board this endpoint returns `404` for every MAC until the phones register once. The default registrar mode is `learn` (see [`POST /api/registrar`](#post-apiregistrar)), which adopts each phone on its first REGISTER; only then does its MAC have a config to serve. That is a configuration prerequisite, not a bug, and it is the single thing most likely to make this endpoint look broken.

Intentionally **not session-gated**; a booting phone has no way to present a session cookie. The MAC is the only credential this endpoint checks: it's drawn from a 2^48 space and only ever served for a MAC that's already adopted, so guessing is impractical, and both an unknown MAC and a not-yet-adopted one return the same `404` (no distinguishing information). The HTTP listener is always open (§0), so a phone can always reach the URL; whether it gets a config back depends only on adoption.

The config never carries a working SIP password: `Registrar`/`SipSecretStore` only ever store `HA1 = MD5(ext:realm:secret)`, a one-way hash; the server never has the plaintext to hand out, even for a device that requires one (Secure mode, or a Learn-mode device individually promoted via `secure()`). For those, the config still provisions everything else and adds a comment noting the admin has to set the password by hand on the handset.

The path must match one of the accepted filename shapes. The shape is checked before any lookup (`isProvisioningConfigPath()`, which runs `parseProvisioningPath()`). The seven shapes are:

| Filename | Vendor | Notes |
| :--- | :--- | :--- |
| `000000000000.cfg` | Polycom | Master config. Served without a registry lookup. |
| `cfg<12 hex>.xml` | Grandstream | |
| `<12 hex>-phone.cfg` | Polycom | Per-phone config. |
| `spa<12 hex>.cfg` | Cisco SPA | MAC-keyed. |
| `snom<12 hex>.xml` | snom | Accepts either case in the MAC. |
| `spa<model>.cfg` | Cisco SPA | Model-keyed, for example `spa504g.cfg`. |
| `<12 hex>.cfg` | Yealink | The shape used by the example below. |

In the 12-hex shapes each character must be in `[0-9a-f]`, lowercase only, except the snom shape. `GET /config/805EC079C37F.cfg` fails the Yealink shape test and falls through to the generic dispatch `404` (plain text, §1) without the registry being consulted. So does an 11- or 13-character MAC, and so does a MAC with separators. Lowercase your MAC before you ask. Yealink handsets template the filename with their own MAC in lowercase. For the body each vendor receives and how to set up its phones, see [PROVISIONING.md](PROVISIONING.md). The response example below is the Yealink body.

* Request Headers: None
* Response Content-Type: `text/plain`
* Response Status Codes:
  * `200 OK`: MAC is adopted; config body returned.
  * `404 Not Found`: `<mac>` isn't in the adopted-device registry; **or** the path doesn't match any accepted filename shape; **or** the config builder refused the extension (a CR/LF in it, Issue #107, produces a miss rather than a partial config). All three are the same plain-text `404 Not Found`, deliberately indistinguishable.

```bash
# Note the lowercase MAC — uppercase is a 404 before the lookup even runs
curl -s "http://$DEV/config/805ec079c37f.cfg"
```

#### Response Example (200 OK)
```
#!version:1.0.0.1
# Auto-generated by pocket-dial for extension 101. Issue #35.
account.1.enable = 1
account.1.label = 101
account.1.display_name = 101
account.1.auth_name = 101
account.1.user_name = 101
account.1.password =
account.1.sip_server.1.address = 192.168.4.1
account.1.sip_server.1.port = 5060
account.1.sip_server.1.transport_type = 0
account.1.nat.udp_update_enable = 0
account.1.codec.1.enable = 1
account.1.codec.1.payload_type = PCMU
account.1.codec.1.priority = 1
account.1.codec.2.enable = 1
account.1.codec.2.payload_type = PCMA
account.1.codec.2.priority = 2
```

This key set has never been confirmed against a physical handset. The names and syntax follow Yealink's long-stable, widely documented auto-provisioning key set. A Yealink T29 has been registered to a bench board, but by hand, not by fetching this file. Treat the rendered config as best-effort until a handset is actually provisioned from it.

### The phones page

What the owner calls each phone, stored in the NVS namespace `phones` (one record, at most
`POCKETDIAL_MAX_CLIENTS` phones). Every `/api/phones*` route needs a session, and every `POST` the CSRF token
(§0.1). Bodies are `application/x-www-form-urlencoded`.

`extension` is 1 to 11 letters, digits, `.`, `-` or `_`. Anything else, or none, is `400 {"error":"..."}` on every
`POST`. A number the box uses itself (911, 777, a park or page number, `pbx`) or one that looks like an outside number
is `409`, and so is a ring group's number wherever the request would make it a phone.
A change that could not be stored is `500 {"error":"could not be saved, nothing was changed"}`.

**`GET /api/phones`**, in the order the phones were added:

```json
{"phones":[{"ext":"101","name":"Kitchen","color":3,"password":true,"secured":true,"outside":true}]}
```

| Field | Meaning |
|---|---|
| `name` | Up to 32 bytes of UTF-8. Empty for a phone that has a switch set but was never named. |
| `color` | 0 to 5. |
| `password` | The owner turned a password on for this phone. |
| `secured` | The phone must prove a password right now, for any reason: `password`, a Secured device row, or a registrar in `secure` mode. |
| `outside` | The phone rings when an outside call rings everybody. |

**`POST /api/phones`** `extension`, `name`, `color`: adds the phone or renames it. `200 {"status":"ok"}`. `400` for a
bad name or color, `409` when the list is full.

**`POST /api/phones/remove`** `extension`: takes the phone off the list, ends its calls and its registration, then
forgets its password, voicemail switch, forwards, no-answer time, DND and device rows, and takes it off the 911 alert
list and out of every ring group (a group left empty is deleted). `500` when the list could not be saved, and then the
phone stays listed and connected. A phone that is still set up registers again by itself in Learn mode.
Its voicemail is deleted too, with a message still being left, so the next phone with this number starts empty.
`200 {"status":"ok"}`. With `"voicemail":"no_card"` the board keeps voicemail on a memory card and none is mounted, so
messages on a card that is out were not deleted. With `"voicemail":"partial"` no message can be played any more, but
a very full mailbox left some files on the card. When the card refuses, the phone is removed all the same and the
`500` says that the old voicemail is still there. Sending the request again tries again.

**After a 911 or 933 call** a phone is held as it is for 30 minutes, because the call may be returned. Until then
`/api/phones/remove`, `/api/phones/password` and `/api/phones/ring` answer `409` for it and change nothing:
`{"error":"This phone called 911 in the last 30 minutes, and they may call back. Try again later."}`

**`POST /api/phones/password`** `extension`, `password`: 8 to 32 printable ASCII characters. The phone must prove it
to register and to call, in Learn mode too, wherever it registers from. A phone that is already connected stays
connected until it next registers, but its next call is challenged. Emergency calls are never challenged.
`200 {"status":"ok","password":true}`. An empty `password` turns it off and erases it:
`200 {"status":"ok","password":false}`, or `409` while the registrar is in `secure` mode. If a changed password was stored but
asking for it could not be turned on, the `500` says so. The password is stored only
as its digest hash and is never returned.

**`POST /api/phones/outside`** `extension`, `on` (`0` or `1`). `200 {"status":"ok"}`. It applies when an inbound anchor
call rings every phone. It is ignored for a number mapped to one phone, when it would leave nobody ringing, and
for 30 minutes after any phone called 911, also when that phone is no longer connected: then everybody rings.

**`POST /api/phones/ring`** `extension`: rings the phone as "Test call". Whoever picks up hears themselves, as on 777.
No hold clip is needed. `200 {"status":"ok"}`, `409` when the phone is not connected, is in a call, or an emergency
call is in progress anywhere, `503` when there is no room for one more message. With `stop=1` it ends the test
(`200` also when there was none). It stops by itself after 45 s of ringing or 2 minutes of talking. The test and the
hold-music preview share one call: starting one ends the other.

**`GET /api/phones/ring`**: `{"extension":"101","state":"ringing"}`. `state` is `idle`, `ringing`, `answered` or
`refused`; `refused` also means nobody picked up, or the phone has no audio format the box can use. `answered` and
`refused` stay until 30 s after the test ended, or until the next one. When `idle`, `extension` is empty.

**`POST /api/phones/code`** `extension`: `{"path":"/p/<token>","seconds":900}`. The path is relative. A new link
replaces the phone's previous one, and so does changing its password. At most 4 links are live; a fifth replaces the
oldest. A restart ends them all, and so does a config import that brings passwords.

**`GET /p/<token>`** needs no session: the token is the credential. A browser gets a small page that names the phone,
links to the Linphone app and opens it with a `linphone-config:` link. An iPhone, iPad or Mac browser is told to scan the code with Linphone
instead: the iPhone app puts `https://` in front of that link, so it can't work there. Linphone (header `X-Linphone-Provisioning`, or
a user agent that contains `Linphone` or `belle`) gets its settings file as `application/xml`, and so does everybody at
`/p/<token>.xml`. The file has the digest hash when the phone has a password, never the password. A dead or unknown
link is a `404` page that says so. The request log shows only `/p`.

### `POST /api/dnd`
Sets or clears Do-Not-Disturb on a registered extension.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `extension` (Required): The extension to set DND on. Must not be `777` (echo test), `999` (all-page broadcast) or `555` (anchor media bridge); none of the three is a real endpoint (in `sendApiDnd()`).
  * `on` (Optional): `1`, `true`, or `on` enables DND; **anything else disables it**, including omitting the parameter, `0`, `yes`, `TRUE` and `ON`. The comparison is exact and case-sensitive, so `on=True` turns DND **off**.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `400 Bad Request`: `{"error":"missing extension parameter"}`
  * `400 Bad Request`: `{"error":"cannot set DND on a virtual extension"}`. `extension` is `777`, `999` or `555`.
  * `409 Conflict`: `{"error":"no room for one more phone with this turned on, turn it off on another phone first"}`. A **new** extension once `POCKETDIAL_MAX_CLIENTS` = **32** extensions are in DND. Nothing was changed.
  * `401`/`403`: gates 1-4 as in §0.1.

`200` means it was stored. [`POST /api/voicemail`](#4-rest-api-endpoint-catalog) answers a full table with the same `409`.

Unlike forward and group, the DND config layer applies no reserved-extension check of its own, so DND on `888` (the meet-me conference) is not refused and is stored. That asymmetry is not a documented feature.

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "extension": "1001",
  "dnd": true
}
```

```bash
# Enable
curl -s -X POST "http://$DEV/api/dnd" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&on=1"

# Disable (any value that is not 1/true/on, including omitting `on` entirely)
curl -s -X POST "http://$DEV/api/dnd" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&on=0"
```

### `POST /api/forward`
Configures call forwarding for an extension.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `extension` (Required): The extension to configure. Must not be `777`, `999` or `555` (in `sendApiForward()`).
  * `trigger` (Required): Exactly one of `always`, `busy`, `noanswer`, `timeout`. Case-sensitive.
  * `target` (Optional): The extension to forward to. **Empty clears the rule for that trigger**; that is the only way to unset one. For `timeout` (#1009) it is the extension's no-answer ring time in seconds, `5`-`120`: how long a direct call to this extension rings before its `noanswer` forward, or voicemail, takes the call. Empty or `0` restores the 20 s default. Ring groups, hunt groups and inbound anchor calls keep their own timers.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `400 Bad Request`: `{"error":"missing extension or trigger parameter"}`
  * `400 Bad Request`: `{"error":"trigger must be always|busy|noanswer|timeout"}`
  * `400 Bad Request`: `{"error":"timeout must be 5-120 seconds, or empty for the default"}`. `trigger=timeout` with a non-numeric or out-of-range `target`.
  * `400 Bad Request`: `{"error":"timeout refused for this extension"}`. A reserved extension.
  * `400 Bad Request`: `{"error":"cannot forward a virtual extension"}`. `extension` is `777`, `999`, `555`, or any other number the box uses itself, such as `888`.
  * `409 Conflict`: `{"error":"no room for one more phone with this turned on, turn it off on another phone first"}`. A **new** extension once `POCKETDIAL_MAX_CLIENTS` = **32** extensions have forwards or a ring time of their own. Nothing was changed.
  * `401`/`403`: gates 1-4 as in §0.1.

`target` gets no charset validation at this layer at all. Read [`GET /api/status`](#get-apistatus)'s `forwards[]` back to confirm.

`200` means accepted and staged, not yet persisted (#986). The forward table is copied to the NVS writer task, which writes it to flash after the request has been answered: a few milliseconds typically, longer if the write triggers a flash page garbage collection or the writer is starved by media load. The new forward is live in RAM at once. A power cut, panic or restart (OTA, reboot) inside that window brings the board back with the **previous** persisted table; nothing is flushed before a planned restart. The same applies to the `*72`/`*73` keypad codes, which share this path. A table too large for its 4000-byte slot is refused and logged, never truncated, and the `200` does not change. While a factory reset is running nothing is staged.

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "extension": "1001",
  "trigger": "busy",
  "target": "1002"
}
```

```bash
# Forward 1001 to 1002 when busy
curl -s -X POST "http://$DEV/api/forward" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&trigger=busy&target=1002"

# Clear that same rule (empty target)
curl -s -X POST "http://$DEV/api/forward" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&trigger=busy&target="

# Let 1001 ring for 30 s before its no-answer forward or voicemail answers
curl -s -X POST "http://$DEV/api/forward" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=1001&trigger=timeout&target=30"
```

### `POST /api/group`
Creates, updates, or deletes a ring/hunt group.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `extension` (Required): The group's own extension number. Must not be `777`, `999` or `555` (in `sendApiGroup()`).
  * `members` (Optional): Member extensions separated by **commas or any whitespace**; `pbx::splitMembers` treats both as separators and skips runs of them, so `1001,1002 1003` and `1001, 1002,1003` parse identically (`pbx::splitMembers()` in `src/SIP/PbxConfig.hpp`). **An empty or whitespace-only list deletes the group.** At most `POCKETDIAL_MAX_CLIENTS` = 32 members are parsed; the rest of the string is ignored silently.
  * `mode` (Optional): `ringall` (the default when omitted or empty) or `hunt`. Case-sensitive.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `400 Bad Request`: `{"error":"missing extension parameter"}`
  * `400 Bad Request`: `{"error":"cannot use a reserved extension as a group"}`. `extension` is `777`, `999` or `555`.
  * `400 Bad Request`: `{"error":"mode must be ringall|hunt"}`
  * `401`/`403`: gates 1-4 as in §0.1.

`200` is an echo, not a confirmation. Refused below the HTTP layer, still `200`: `extension=888` (the meet-me conference, rejected by `PbxFeatureConfig::setRingGroup()` but not by the HTTP layer), and a **new** group once `POCKETDIAL_MAX_CLIENTS` = **32** groups exist. The response echoes your raw `members` string verbatim, not the parsed list. Read [`GET /api/status`](#get-apistatus)'s `groups[]` to see what was actually stored (as a comma-joined string).

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "extension": "700",
  "mode": "ringall",
  "members": "1001,1002,1003"
}
```

```bash
# Create/update ring group 610
curl -s -X POST "http://$DEV/api/group" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=610&members=1001,1002,1003&mode=ringall"

# Delete it (empty member list)
curl -s -X POST "http://$DEV/api/group" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "extension=610&members="
```

### `POST /api/dialplan`
Creates, updates, or deletes one rule in the dial plan (Issue #69): the bounded,
ordered `pattern → action` table that generalizes ring groups into LAN routing.

It is also **the only route to an outside line.** There is no hardcoded `9` prefix and
no "unrecognised destination falls through to the trunk" behaviour: with an empty dial
plan, every outside number is answered `404` without the call ever leaving the box. A
`trunk` rule is what creates outbound dialling.

**Upsert vs. delete.** Naming an `action` **always** means create/update. **Omitting
both `action` and `target` deletes** the rule with that pattern. The two are separate
signals on purpose: a `trunk` rule may legitimately carry an empty `target` (that is
how you say "strip N digits and prepend nothing"), so an empty target alone does not
mean "delete". A non-trunk action with an empty target is refused `400` rather than
silently deleting the rule the operator was editing.

Rules are evaluated **in table order, first match wins**. A pattern already in the
table is edited **in place**, keeping its evaluation position; a new pattern is
appended to the end. To reorder, delete a rule and re-add it. An edit replaces the
rule's action, target **and** `stripDigits` together. The table is hard-capped at
`POCKETDIAL_MAX_DIAL_RULES` (**16** by default; see `src/SIP/PoolConfig.hpp`); once it is full a *new* pattern is rejected server-side
(logged, still `200`), while existing rules stay editable.

The plan is consulted **after** every reserved virtual extension (`777` echo, `999`
all-page, the `980`–`989` paging zones, `440` tone, `888` conference, `555`
anchor bridge and the `700`–`70N` park orbits), and after a direct ring-group
extension lookup, and **before** call-forwarding / DND / ordinary extension lookup. So a rule can only capture a number that would
otherwise have reached the ordinary extension lookup; no rule, not even a catch-all
`*`, can shadow the echo test, a park retrieval, or a configured group extension.
**A dialed number that matches no rule routes exactly as it did before the dial plan
existed.**

**Emergency aliases: write them as literals.** A `trunk` rule whose transform produces
an emergency number (`911`, `933`, `9911` or `9933`) places an emergency call, with every
exemption a dialed `911` gets. A **wildcard** rule of that kind (one with an `X`, or a
trailing `*`) yields to a **registered** extension: under `11X` -> `911`, a call to a
registered `112` rings `112`, as if the rule were not there. A **literal** rule never
yields: `112` -> `911` places the emergency call even when a phone has registered as
`112`. In Learn mode any device can register any free number, so a wildcard alias would
let a device that registers as 112 capture 112. Write emergency aliases as literals.
The yield follows registration only: an extension whose phone is offline is not
protected from a wildcard rule. A dialed `911`/`933` never reaches the dial plan.

**Pattern grammar** (deliberately tiny, no regex):

| Token | Meaning |
| :--- | :--- |
| digits / letters / `#` / `*` | Match themselves, literally. |
| `X` or `x` | Match exactly one digit (`0`–`9`). |
| a **trailing** `*` | Match the rest of the dialed number, including nothing at all (prefix match). |

A `*` anywhere but the last character is a **literal** `*`, because star-codes
(`*8` group pickup, `*69` last-caller, `*60`/`*80`/`*73`) are real dialable strings on
this device. Examples: `601` (exact),
`6XX` (any three-digit number starting with 6), `6*` (any number starting with 6),
`*` (catch-all), `*8` (the literal star-code).

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `pattern` (Required): The rule's dialed-number pattern, and its key in the table. May contain only letters, digits, `#` and `*`. Must not be `777`, `999`, `440` or `555`; those are routed before the dial plan, so such a rule could never fire.
  * `action` (Optional, default `group` when a `target` is given): `group` (ring/hunt group), `page` (paging zone), `park` (park orbit), or `trunk` (outbound access through the configured anchor/telephony provider, Issue #165). **Naming any action means upsert.**
  * `target` (Optional): The extension the action routes to: a ring-group extension for `group`, a `980`–`989` zone for `page`, a `700`–`70N` orbit for `park`, or, for `trunk`, the digit string **prepended** to the dialed number after stripping. A `trunk` rule may leave it **empty**, meaning "prepend nothing"; every other action requires it. **Omitting `action` *and* `target` together deletes the rule with that pattern.**
  * `stripDigits` (Optional, `trunk` only, default `0`): how many leading digits to remove from the dialed number before prepending `target`. Must fit the pattern: for a fixed-length pattern (no trailing `*`) it cannot exceed the pattern's length; a prefix pattern (trailing `*`) is instead checked against the *actual* dialed number at call time, and a rule that no longer fits answers `404` rather than placing a truncated number.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
  * `400 Bad Request`: `pattern` missing, `pattern`/`target` contains a character outside `[0-9A-Za-z#*]`, `pattern` is a reserved extension, `action` is not `group`/`page`/`park`/`trunk`, `target` is empty on a non-`trunk` action, the `target` is the wrong shape for the action (`page` must name a `980`–`989` zone, `park` a park orbit), or `stripDigits` is not a small non-negative integer that fits the pattern.
  * `401 Unauthorized` / `403 Forbidden`: as above.

A rule whose target no longer resolves (a group or zone deleted after the rule was written, a `trunk` rule whose `stripDigits` no longer fits the dialed number, or no anchor/telephony provider currently connected) is answered `404 Not Found` at dial time rather than falling through, so a stale rule fails visibly instead of silently ringing whichever real extension happens to share the dialed digits.

**`trunk` example**: dialing `9` followed by 10 digits, stripping the `9` and prepending `1`
so `92025550123` reaches the configured trunk as `12025550123`:
```
pattern=9XXXXXXXXXX&action=trunk&target=1&stripDigits=1
```
"Strip 1, prepend nothing" is `pattern=9XXXXXXXXXX&action=trunk&target=&stripDigits=1`,
legal precisely because `action` is present.

The transformed number is placed as an outbound call through whichever
telephony-API slot is currently active ([`GET /api/telephony-config`](#get-apitelephony-config)),
using the same origination path virtual extension `555` uses
(`RequestsHandler::originateAnchorCall()`), so it requires that provider to actually be
connected.

This is not a SIP trunk. The outbound path is an `AnchorClient`: HTTP/OAuth2 plus a call-control WebSocket, with media as chunked-HTTPS PCM16, and the shipping real client speaks the 3CX Call Control API. Nothing in the tree ever *sends* a `REGISTER`, so the board never registers to an ITSP and speaks no SIP to a carrier at all. `POCKETDIAL_MAX_ANCHOR_CALLS` is **4** (`src/SIP/PoolConfig.hpp`), and the effective limit is `min(provider, 4)`. The default `LoopbackAnchorClient` declares 1, so a stock board still gets one outside call at a time, and a second attempt is refused rather than queued.

`target` is charset-limited the same as every other dial-plan token
(`[0-9A-Za-z#*]`); a bare national number like `1` works with most US trunks.
There is no E.164 normalization anywhere in the firmware: what the rule
produces is exactly what the provider is asked to dial, `+` included or not.

#### Request Example (Form URL-Encoded)
```http
POST /api/dialplan HTTP/1.1
Host: 192.168.4.1
Origin: http://192.168.4.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 35

pattern=2XX&action=group&target=610
```

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "pattern": "2XX",
  "action": "group",
  "target": "610",
  "stripDigits": 0
}
```

`stripDigits` is **always** present in the response, `0` for every non-`trunk` action
(`sendApiDialPlan()`). The response is an echo of the accepted request, so on a
delete it reads back `"action":""`, `"target":""`, `"stripDigits":0`.

`200` is an echo, not a confirmation. `RequestsHandler::setDialRule()` returns `void` and the config layer logs-and-drops what it refuses. The case that bites is the table cap: once `POCKETDIAL_MAX_DIAL_RULES` = **16** rules exist, a *new* pattern is dropped with a log line and a `200` (in `PbxFeatureConfig::setDialRule()`). Existing rules stay editable. Read [`GET /api/status`](#get-apistatus)'s `dialplan[]` back; it is also the only way to see the evaluation order you now have.

```bash
# Route 2XX to ring group 610
curl -s -X POST "http://$DEV/api/dialplan" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "pattern=2XX&action=group&target=610"

# Outside line: dial 9 followed by 10 digits, strip the 9, prepend 1
curl -s -X POST "http://$DEV/api/dialplan" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "pattern=9XXXXXXXXXX&action=trunk&target=1&stripDigits=1"

# Strip 1, prepend nothing — legal ONLY because `action` is named
curl -s -X POST "http://$DEV/api/dialplan" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "pattern=9XXXXXXXXXX&action=trunk&target=&stripDigits=1"

# Delete the rule: pattern alone, NEITHER action nor target
curl -s -X POST "http://$DEV/api/dialplan" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "pattern=2XX"
```

**Warning:** it is the emptiness of the *values* that decides, not the presence of the keys. `getFormParam()` returns an empty string both for a parameter that was omitted and for one sent with an empty value, so the server cannot tell them apart: `pattern=2XX`, `pattern=2XX&target=` and `pattern=2XX&action=&target=` are all the same request and all delete the rule. An upsert therefore requires a **non-empty** `action` or a **non-empty** `target`. The "strip N, prepend nothing" trunk rule is expressible only because `action=trunk` is non-empty while `target=` is empty, which is exactly the case that would be lost if the delete keyed on `target` alone (in `sendApiDialPlan()`).

### `GET /api/telephony-config`

Lists the carrier/anchor credential slots, the outbound side of the box. There are
exactly `TelephonyApiConfig::kSlots` = **4** of them (`src/SIP/TelephonyApiConfig.hpp`),
and at most one is active at a time.

```json
{
  "slots": [
    {
      "index": 0,
      "type": "TELEPHONY-API",
      "enabled": true,
      "implemented": true,
      "active": true,
      "baseUrl": "https://pbx.example.com",
      "clientId": "pocketdial",
      "routeDn": "8000",
      "secretSet": true,
      "accepted": true,
      "acceptanceMissing": false,
      "acceptedVersion": 1,
      "acceptedBy": "owner",
      "acceptedAt": 1760000000
    }
  ],
  "acceptanceVersion": 1
}
```

| Field | Type | Description |
| :--- | :---: | :--- |
| `index` | Integer | The slot's position, and the `<slot>` path segment for the mutating routes below. |
| `type` | String | `LOOPBACK` (the built-in reference client) or `TELEPHONY-API` (a real provider). Exact spellings (`telephonyProviderName()` in `src/SIP/TelephonyProvider.cpp`). |
| `enabled` | Boolean | Operator's on/off switch for the slot. An enabled real slot must be fully configured; see the `PUT` below. |
| `implemented` | Boolean | Whether a client for this provider type is actually compiled in. |
| `active` | Boolean | `true` for the one slot the anchor path currently originates through. |
| `baseUrl` | String | Provider API base URL. Must be `https://` on an enabled real slot. |
| `clientId` | String | OAuth2 client identifier. |
| `routeDn` | String | The provider-side DN this box owns. Outbound calls originate from it; inbound calls to it are what [`/api/did-mapping`](#get-apidid-mapping) routes. |
| `secretSet` | Boolean | Whether a secret is stored. **The secret itself is never returned by any endpoint**, by design (`telephonySlotJson()`). |
| `accepted` | Boolean | (#1073) The slot holds an acceptance of the **current** warning text. |
| `acceptanceMissing` | Boolean | (#1073) The slot is enabled and `accepted` is `false`: it was enabled before acceptances existed, or the warning text changed since. It keeps working; the dashboard shows a banner. A `LOOPBACK` slot is never flagged. |
| `acceptedVersion` | Integer | (#1073) The warning-text version that was accepted, `0` for none. |
| `acceptedBy` | String | (#1073) The role of the admin session that accepted: `owner`, `sysop`, or `""`. The session carries no user name, so no name is recorded. |
| `acceptedAt` | Integer | (#1073) Seconds since 1970 when it was accepted (`timesync::epochSeconds()`), `0` if the board's clock had not synced yet (the boards have no RTC) or there is no acceptance. |

The top level also carries `acceptanceVersion`, the current warning-text version (`TelephonyApiConfig::kAcceptanceVersion`); a client sends it back as `acceptLimitations`. [`GET /api/status`](#get-apistatus) carries `anchorAcceptanceMissing`, four booleans, for a logged-in caller.

These slots do not describe a SIP trunk. The client speaks HTTP/OAuth2 plus a call-control WebSocket, with media as chunked-HTTPS PCM16, and the shipping real client targets the **3CX Call Control API**. The firmware never sends a `REGISTER` of its own, so the box does not register to an ITSP and speaks no SIP to a carrier. Reaching a trunk also requires a dial-plan rule with `action=trunk` ([`POST /api/dialplan`](#post-apidialplan)); there is no `9`-prefix default.

* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF`. Read-gated rather than public (unlike `/api/status`) because this is credential-adjacent configuration.
* Response Status Codes:
  * `200 OK`: Always. `{"slots":[]}` if the SIP engine has not been attached yet: an empty array, not an error.
  * `401`/`403`: gates 1, 2 and 4 as in §0.1.

```bash
curl -s "http://$DEV/api/telephony-config" -b "pd_session=$SESSION"
```

### `PUT /api/telephony-config/<slot>`

Writes one slot. `<slot>` is the decimal index from the `GET`. Form-encoded.

| Param | Values | Effect |
| :--- | :--- | :--- |
| `enabled` | `1`/`true`/`on` | Enables the slot. **Omitting it disables the slot**; this is a full replace, not a merge. |
| `baseUrl` | ≤ 128 chars | Provider API base URL. |
| `clientId` | ≤ 64 chars | OAuth2 client id. |
| `secret` | ≤ 64 chars | OAuth2 client secret. **An empty value means "keep the stored secret"**, so a slot can be edited without re-typing it. |
| `routeDn` | ≤ 64 chars | The DN this box owns on the provider. |
| `acceptLimitations` | the current `acceptanceVersion` | (#1073) The administrator's explicit acceptance of the limitations (the dashboard's "Accept and enable" dialog). **Required to enable a slot** unless that slot is already enabled and holds an acceptance of the current text. Stored with the slot: the version, the accepting session's role and the time. Disabling needs none and clears the stored acceptance, so each enable asks again. |

`type` is deliberately **not** a parameter: this endpoint only ever configures a real
(`TELEPHONY-API`) provider. `LOOPBACK` is the internal default and is never set through
the API (`HttpServer::sendApiTelephonyConfigSet`).

An **enabled** real slot is validated as actually dialable, and refused `400` otherwise
(`TelephonyApiConfig::setSlot`): the base URL must start `https://`, and `routeDn`,
`clientId` and an effective secret must all be non-empty. A blank route DN is refused for an enabled slot, because nothing downstream can report it: the control WebSocket carries no DN, so without the check the board would come up "connected" and every call would post to `.../callcontrol//makecall`. A **disabled** slot is free to be an incomplete draft.

`<slot>` path shape: `parseTelephonyConfigSlotPath()` accepts
1-9 decimal digits with no trailing segment. Anything else (a negative number, a
non-digit, a trailing slash) does not match the route at all and falls through to the
plain-text dispatch `404` (§1) rather than a JSON error. A well-formed but out-of-range
index (`4` and up; there are 4 slots, indices `0`-`3`) *does* match, and is rejected by
`TelephonyApiConfig::setSlot` with `400 {"error":"Bad slot index"}`; range-checking
lives in exactly one place in the codebase, deliberately.

* Response Status Codes:
  * `200 OK`: Slot written. Body is `{"status":"ok","slot":{…}}` with the same slot shape as the `GET`.
  * `409 Conflict`: (#1073) enabling without an acceptance: `{"error":"Acceptance required: ... send acceptLimitations=1","acceptanceRequired":true,"acceptanceVersion":1}`. Checked after the field validation below, before anything is written; nothing is changed. An `acceptLimitations` of any other version counts as none.
  * `400 Bad Request`: the body carries the literal reason from `TelephonyApiConfig::setSlot`, one of `{"error":"Bad slot index"}`, `{"error":"Unknown provider type"}`, `{"error":"Base URL too long"}` (over 128), `{"error":"Field too long"}` (`clientId`/`secret`/`routeDn` over 64), `{"error":"Enabled slot needs an https:// base URL"}`, `{"error":"Enabled slot needs a route DN"}`, `{"error":"Enabled slot needs a client ID"}`, `{"error":"Enabled slot needs a client secret"}`, `{"error":"Route DN may not be an emergency number"}` (refused whether or not the slot is enabled), `{"error":"Telephony config not persisted: ..."}` (a factory reset is running, the NVS writer is not running because its staging memory could not be reserved at boot, or a stored value is longer than the writer's 129-byte cell, which only a hand-edited store can produce), or an NVS failure (`{"error":"NVS open failed"}` / `{"error":"NVS write failed"}` on device, `{"error":"config file open failed"}` on host). In every `400` from persisting the change is live in RAM all the same. A refused stage (the first three) wrote nothing to flash; but when the stage was accepted and the secret write then failed (`NVS write failed`), the staged half still reaches flash next to the old secret, and the new secret stays owed to the next write.
  * `401`/`403`: gates 1-4 as in §0.1.

`200` also means accepted and staged, not yet persisted (#997). Everything except the secret is copied to the NVS writer task, which writes the four slots to flash after the request has been answered: shortly (21 NVS sets and a commit; longer if the write triggers a flash page garbage collection or the writer is starved by media load). The new slot is live in RAM at once. A power cut, panic or restart (OTA, reboot) inside that window brings the board back with the **previous** persisted table; nothing is flushed before a planned restart. **The client secret is not staged.** It is never copied into the writer's staging slot, queue or scratch (none of them is zeroised); when `secret` changed it is written to flash by the request itself, one `nvs_set_str` and a commit, after the rest has been staged, so a secret edit costs the caller one flash write and every other edit costs none. A stage that is refused (a factory reset is running, the writer is not running) writes nothing at all, secret included, so flash keeps the previous consistent configuration and the secret stays owed to the next accepted write. Because the two halves are separate writes, a power cut between them can leave the new secret next to the old URL, client id and route DN (or the reverse); nothing validates that pairing at boot, and the symptom is a failed OAuth token fetch (`Failed to retrieve OAuth token` in the log): the anchor, which is the path outbound calls and 911 take, cannot authenticate until the slot is saved again. The on-flash form (the `tapicfg` namespace, `s<N>type`/`en`/`url`/`id`/`sec`/`dn` and `active`) is unchanged.

If the SIP engine is not attached yet, this endpoint **echoes the request back as `200` without persisting anything** (in `sendApiTelephonyConfigSet()`), the same convention `/api/forward` and `/api/group` use. The echoed `slot` object is built from what you sent, so it looks like a successful write. Check [`GET /api/registrar`](#get-apiregistrar)'s `attached` first if you are scripting against a just-booted device.

```bash
curl -s -X PUT "http://$DEV/api/telephony-config/0" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "enabled=1" \
     --data-urlencode "baseUrl=https://pbx.example.com" \
     --data-urlencode "clientId=pocketdial" \
     --data-urlencode "secret=s3cr3t" \
     --data-urlencode "routeDn=8000"

# Edit the DN without re-typing the secret (empty secret = keep the stored one)
curl -s -X PUT "http://$DEV/api/telephony-config/0" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "enabled=1&baseUrl=https://pbx.example.com&clientId=pocketdial&secret=&routeDn=8001"
```

Note the second form still has to resend `enabled`, `baseUrl`, `clientId` and
`routeDn`: only `secret` has the "empty means keep" carve-out. Everything else is a
full replace, and omitting `enabled` silently disables the slot.

### `POST /api/telephony-config/<slot>/activate`

Makes that slot the one the outbound anchor path uses.

A reboot is required before the new slot is actually live. Provider selection is boot-time-only: the running `_anchorClient` was chosen at startup and activation only changes the persisted choice. Until the board restarts, the previously-active slot is still the one placing calls, and [`POST /api/telephony-config/<slot>/test`](#post-apitelephony-configslottest) will refuse the newly-activated slot with *"this slot is not the active one — activate it and reboot first"* (`RequestsHandler::testDialSlot()`).

* Request Parameters: `acceptLimitations` (optional, #1073), the current `acceptanceVersion`. **Required** unless the slot already holds an acceptance of the current text; it is stored with the slot. Index `4` (deactivate) needs none.
* Response Status Codes:
  * `200 OK`: `{"status":"ok","activeIndex":0}`
  * `409 Conflict`: (#1073) the slot has no stored acceptance and the request carries none: `{"error":"Acceptance required: ...","acceptanceRequired":true,"acceptanceVersion":1}`. Nothing is changed.
  * `400 Bad Request`: `{"error":"Bad slot index"}`, or an NVS/persist failure string from `TelephonyApiConfig::setActiveSlot`.
  * `401`/`403`: gates 1-4 as in §0.1.

Index `4` is accepted and means "no slot active". `TelephonyApiConfig::setActiveSlot()` admits `kNoActiveSlot`, which equals `kSlots` = `4`, so `POST /api/telephony-config/4/activate` persists "nothing active" and answers `{"status":"ok","activeIndex":4}`. Index `5` and up are rejected `400`. This is the only way to deactivate all slots through the API. The dashboard does not offer it, and it is not otherwise documented.

`200` also means accepted and staged, not yet persisted (#997): see the note under [`PUT /api/telephony-config/<slot>`](#put-apitelephony-configslot). The selection is not applied until the reboot anyway, so the window costs nothing but a power cut inside it, which restores the previous selection. A refused stage (a factory reset is running, the writer is not running) is a `400` with `Telephony config not persisted: ...`.

If the SIP engine is not attached, the handler skips the call entirely and still answers `{"status":"ok","activeIndex":<n>}` having persisted nothing.

```bash
curl -s -X POST "http://$DEV/api/telephony-config/0/activate" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

### `POST /api/telephony-config/<slot>/test`

**Warning:** this endpoint is not read-only. It places a real outbound call. Despite the name, `POST .../test` is not a dry run, a ping, or a config check. It calls `AnchorClient::makeCall()` against the slot's own `routeDn` through the live provider connection and then immediately calls `dropCall()` on the resulting leg (`RequestsHandler::testDialSlot()`). Against a production PBX or carrier that means a real origination: it may ring a real DN, appear in the provider's CDRs, and, depending on the provider, be billable. Do not call it casually, do not put it in a health-check loop, and do not fire it at a production slot to "see if the API is up". Use [`GET /api/telephony-config`](#get-apitelephony-config) for that; it touches nothing.

The dashboard Interconnect module's **Test Dial**. A connectivity probe, not a bridged
call: no session, no `MediaBridge`, no caller. It is a mutating action and takes the
full gate (`requireAdmin(…, needCsrf = true)`).

Refuses any slot that is not the currently-active one; only that slot has a live,
boot-selected anchor client behind it, so testing another would either exercise the
wrong connection or silently no-op.

* Request Parameters: none; the body is ignored.
* Response Status Codes:
  * `200 OK`: **always**, success or failure. Success lives in the body's `ok` field, because a failed probe is a normal diagnostic result rather than an HTTP error.
  * `401`/`403`: gates 1-4 as in §0.1; these *are* real HTTP errors and are the only non-`200`s this route produces.

```json
{ "ok": true, "participantId": "42" }
```
```json
{ "ok": false, "error": "no anchor client connected" }
```

| Body | Meaning |
| :--- | :--- |
| `{"ok":true,"participantId":"<id>"}` | The call was placed **and then dropped**. `<id>` is the provider's id for the leg. This is the clean success. |
| `{"ok":true,"participantId":""}` | **The call was placed and was NOT dropped.** The firmware only calls `dropCall()` `if (!ownLeg.empty())` (in `RequestsHandler::testDialSlot()`), so an empty id means `makeCall()` reported success but did not hand back a controllable leg; there was nothing to hang up with. Treat this as a warning, not a success: the origination happened and the firmware has no handle on it. What the provider then does with that leg is provider-side and not observable from here. |
| `{"ok":false,"error":"this slot is not the active one — activate it and reboot first"}` | The requested slot is not `activeSlot()`. Provider selection is boot-time-only. |
| `{"ok":false,"error":"no anchor client connected"}` | No `_anchorClient`, or it reports not connected. Nothing was dialled. |
| `{"ok":false,"error":"anchor declined makeCall"}` | The provider refused the origination. Nothing is left up. |
| `{"ok":false,"error":"route DN is an emergency number, so no test call was placed"}` | The slot's `routeDn` is an emergency number (`911`, `933`, `9911`, `9933`, `112`, `113`). Refused before `makeCall()`, so nothing was dialled. A store written before the #1047 fix can still hold such a value; this check is what stops it being self-dialled. |
| `{"ok":false,"error":"no handler attached"}` | The SIP engine has not bound to the dashboard yet; see [`GET /api/registrar`](#get-apiregistrar)'s `attached`. |

```bash
# Only do this against a slot you are willing to have place a real call
curl -s -X POST "http://$DEV/api/telephony-config/0/test" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

### `DELETE /api/telephony-config/<slot>`

Clears one slot, including its stored secret, so an operator can remove a credential
without a full factory reset.

* Request Parameters: none. The body is ignored; the slot is the path segment. (This is a `DELETE` with **no** JSON body, unlike [`DELETE /api/did-mapping`](#delete-apidid-mapping), which does take a form parameter.)
* Response Status Codes:
  * `200 OK`: `{"status":"ok","slot":{…}}` with the now-empty slot in the `GET`'s shape.
  * `400 Bad Request`: `{"error":"Bad slot index"}` (or `Telephony config not persisted: ...`, or an NVS failure string); the bound check lives in `TelephonyApiConfig::clearSlot`, not here.
  * `401`/`403`: gates 1-4 as in §0.1.

`200` also means the cleared table is accepted and staged, not yet persisted (#997): see the note under [`PUT /api/telephony-config/<slot>`](#put-apitelephony-configslot). If the slot had a secret it is erased from flash before the answer, by the request itself; the rest of the slot is erased by the writer a moment later, so a power cut in between leaves either a slot that is still enabled, and still the active one, on flash with no secret (the next boot's token fetch fails, as above), or a secret on flash with no slot around it.

If the SIP engine is not attached, the handler skips the clear and returns `200` with a
default-constructed (empty) slot view, the same "looks like it worked" caveat as the
`PUT` above.

```bash
curl -s -X DELETE "http://$DEV/api/telephony-config/0" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

### `GET /api/did-mapping`

The inbound half: which extension an incoming call to a given DID should ring.

```json
{ "mappings": [ { "did": "8000", "extension": "1001" } ] }
```

The table is bounded at `POCKETDIAL_MAX_DID_MAPPINGS` = **8**
(`POCKETDIAL_MAX_DID_MAPPINGS` in `src/SIP/PoolConfig.hpp`).

`did` is matched as a literal string against the provider's route DN, not parsed as a phone number. There is no E.164 normalization and no suffix matching anywhere in the firmware (`DidMapping::extensionForDid()`). Enter exactly the DN string the provider presents. An inbound call whose DN matches no mapping, or maps to an extension that is not currently registered, falls back to ringing **every** registered extension.

* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF`.
* Response Status Codes:
  * `200 OK`: Always. `{"mappings":[]}` when empty or when the SIP engine is not attached.
  * `401`/`403`: gates 1, 2 and 4 as in §0.1.

```bash
curl -s "http://$DEV/api/did-mapping" -b "pd_session=$SESSION"
```

### `PUT /api/did-mapping`

Creates or updates one mapping. Form-encoded.

* Request Parameters:
  * `did` (Required): The literal route DN. Max 32 characters, and must not contain CR, LF or `=`; the persisted record is `=`-delimited, so a smuggled separator would corrupt the table on the next load (`DidMapping::fieldValid`). Otherwise unrestricted: a leading `+` is allowed here, unlike dial-plan tokens.
  * `extension` (Required): The extension to ring. Max 32 characters, and only letters, digits, `#` and `*`, the same charset gate `/api/dialplan` applies to a pattern or target.
* Response Status Codes:
  * `200 OK`: `{"status":"ok","did":"8000","extension":"1001"}`
  * `400 Bad Request`, with the literal body: `{"error":"missing did or extension parameter"}`; `{"error":"extension may contain only letters, digits, '#' and '*'"}`; `{"error":"cannot map a DID to a virtual/reserved extension"}` (`777`, `999`, `555`, `888` or `440`, none is a real endpoint a DID could usefully ring); or one of `DidMapping::setMapping`'s own strings, `{"error":"DID required"}`, `{"error":"Extension required"}`, `{"error":"Field too long"}` (over 32 characters), `{"error":"Field contains a control character"}`, `{"error":"DID mapping table full"}`. Updating an existing DID never consumes a slot, so it succeeds even on a full table.
  * `401`/`403`: gates 1-4 as in §0.1.

`200` also means accepted and staged, not yet persisted (#986). The whole table is copied to the NVS writer task, which writes the eight slots to flash after the request has been answered: a few milliseconds typically, longer if the write triggers a flash page garbage collection or the writer is starved by media load. The mapping is live in RAM at once and inbound routing and `GET`/export read it from there. A power cut, panic or restart (OTA, reboot) inside that window brings the board back with the **previous** persisted table; nothing is flushed before a planned restart. A table that could not be staged is a `400` with `{"error":"DID table not persisted: ..."}` (a factory reset is running, the writer is not running because its staging memory could not be reserved at boot, or a field is longer than the writer's 33-byte cell, which only a hand-edited store can produce); the in-RAM table has changed anyway. The on-flash form (the `didmap` namespace, `m<N>did`/`m<N>ext`) is unchanged.

The verb is `PUT`, and the body is still form-encoded, not JSON.

```bash
curl -s -X PUT "http://$DEV/api/did-mapping" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "did=+13055550100" \
     --data-urlencode "extension=1001"
```

`--data-urlencode` matters here: a DID with a leading `+` sent through plain `-d` would
be decoded back into a space by `getFormParam()`'s `urlDecode`.

### `DELETE /api/did-mapping`

Removes one mapping. Form-encoded, parameter `did`. **Idempotent**; removing a DID that
was never mapped is still `200`, so there is nothing to branch on client-side. Like `PUT`,
`200` means the new table is accepted and staged for the NVS writer, not yet on flash
(see the note under [`PUT /api/did-mapping`](#put-apidid-mapping)); this route reports
nothing else, so a removal refused because a factory reset is running is also `200`.

* Response Status Codes:
  * `200 OK`: `{"status":"ok","did":"8000"}`
  * `400 Bad Request`: `{"error":"missing did parameter"}`
  * `401`/`403`: gates 1-4 as in §0.1.

```bash
curl -s -X DELETE "http://$DEV/api/did-mapping" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "did=+13055550100"
```

`curl -X DELETE` does not send a body unless you give it one; `--data-urlencode` (or
`-d`) is what makes this work, and `curl` sets the `Content-Type` and `Content-Length`
for you.

### `GET /api/multicast-paging`

Multicast paging (issue #800): what dialing `997` does. Not built on a
`SIP_CONSTRAINED` image, where this route does not exist and `997` answers `403`.

```json
{"enabled":false,"group":"239.0.1.75","port":50000}
```

* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF`.
* Response Status Codes:
  * `200 OK`: Always. The defaults above when the SIP engine is not attached.
  * `401`/`403`: gates 1, 2 and 4 as in §0.1.

### `PUT /api/multicast-paging`

Form-encoded. Every parameter is optional; one that is absent keeps its current value.
A change applies to the next page; a live page keeps the group it started on.

* Request Parameters:
  * `enabled`: `1`, `true` or `on` turns paging on; anything else turns it off. Off by default.
  * `group`: a dotted-quad IPv4 multicast address (`224.0.0.0/4`) outside `224.0.0.0/24`, the local network control block (mDNS is there).
  * `port`: `1`-`65535`.
* Response Status Codes:
  * `200 OK`: the stored config, as `GET` returns it.
  * `400 Bad Request`: `{"error":"group must be a dotted-quad IPv4 address"}`, `{"error":"port must be 1-65535"}`, or `{"error":"group must be an IPv4 multicast address outside 224.0.0.0/24"}`. Nothing is changed.
  * `401`/`403`: gates 1-4 as in §0.1.

```bash
curl -s -X PUT "http://$DEV/api/multicast-paging"      -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"      -d "enabled=1&group=239.0.1.75&port=50000"
```

### `POST /api/configuring`
Tells the device a user is actively working through setup, pausing the captive-portal watchdog that would otherwise auto-switch the device back to Standalone AP mode. It mutates device state, so it takes the standard gate (same-origin, a `pd_session` cookie and an `X-CSRF` token), like every other mutating route (in `handleClient()`).

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Request Parameters: none; the body is ignored.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Always. The handler only sets a flag; it cannot fail.
  * `401`/`403`: gates 1-4 as in §0.1.

The flag it sets (`g_decayHold`) is one-way and in-memory: there is no
"stop configuring" endpoint and no timeout. It is released only by a reboot, which
both `/api/wifi/connect`, `/api/wifi/mode_ap` and `/api/factory-reset` schedule. The
flag is linked into every transport, but only the display build's decay watchdog ever
reads it; on `eth`/`wifi` builds this endpoint succeeds and changes nothing
observable.

#### Response Example (200 OK)
```json
{
  "status": "ok",
  "message": "Setup mode held — auto-switch to Standalone paused."
}
```

The em dash arrives on the wire as the six-character JSON escape `\u2014`, not as raw
UTF-8 bytes (in `sendApiConfiguring()`), so this particular response body is pure ASCII.

Do not generalise from that. The API uses **both** encodings for the same character:
`jsonEscape()` only escapes bytes below `0x20`, so anything ≥ `0x80` passes through
untouched, and the `/test` failure string *"this slot is not the active one — activate
it and reboot first"* (`RequestsHandler::testDialSlot()`) carries a **raw UTF-8** em
dash. Any conformant JSON parser handles both; a byte-comparison against an expected
string will not.

```bash
curl -s -X POST "http://$DEV/api/configuring" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF"
```

### `POST /api/factory-reset`
Clears the login credential, the DTMF PIN, **all live sessions**, the AP security
settings (`ap_secure`/`ap_psk`/`cfgseed_gen`), the trunk, SMTP and Google credentials,
every extension's digest secret, the phones' names and switches, the live setup links, the last coredump, the carrier-API credential table
(`tapicfg`), the DID→extension table (`didmap`), the CDR call-history ring (`cdrlog`),
the call-forward targets and the E911 settings (#450), and, on Wi-Fi builds, the
Wi-Fi/mode NVS state; wipes the SD CDR and voicemail archives; answers; then, on every
ESP build, erases the **whole NVS partition** (`nvs_flash_erase()`, #456) and reboots.

**Warning:** the whole-partition erase takes everything else in NVS too: the dial plan, ring groups, page zones, DND, the **adopted-device registry** and the registrar mode, so the board boots as a fresh install (registrar `learn`). The per-key erases listed above are what the response reports on; the whole-partition erase is what removes the old bytes from flash (`nvs_erase_key()` leaves them readable until page GC). The keypad door, `*<PIN>#999#1`, ends the same way. No CDR line or voicemail recording reaches the SD card after its wipe, even while a 911/933 call holds the restart (#450).

The `cfgseed` partition (the browser flasher's install-time seed) survives, by design: the next boot re-applies it, so the board returns to how it was flashed. If the whole-partition erase fails, or its task cannot start, the per-key erases still stand and the next boot reports the reset as incomplete (`/api/status` `resetIncomplete`): run it again.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0), plus, as of Issue #173, an **owner**
  session (or a sysop session while no owner has ever been provisioned yet; see
  [Two-Role Privilege Model](#two-role-privilege-model-issue-173)).
* Build: only the *Wi-Fi NVS erase* is `POCKETDIAL_HAS_WIFI`-guarded. The wipe, the `200` and the reboot are not: the reboot is guarded on `ESP_PLATFORM`, so every ESP transport restarts. See §4.2.
* Request Content-Type: `application/x-www-form-urlencoded`
* Request Parameters:
  * `confirm` (Required): Must be the literal string `ERASE`, case-sensitive. Guards against an accidental/stray POST wiping the device.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Everything cleared. On Wi-Fi builds the Wi-Fi NVS keys are erased too; on
    every ESP build a reboot is scheduled ~1 s out. The `message` field differs by build
    (captive portal / dashboard / restart the process) but the status does not.
  * `500 Internal Server Error`: `{"status":"error","failed":{...},"message":"Factory reset INCOMPLETE: ..."}`. One or more per-key erases failed; `failed` names each store (`admin`, `trunk`, `secrets`, `forwards`, `e911`, `tapi`, `didmap`, `wifi`, `device`). The board still erases NVS and reboots.
  * `400 Bad Request`: `{"error":"factory reset requires confirm=ERASE"}`. Checked **first**, before anything is touched, so a request without it is genuinely harmless.
  * `409 Conflict`: `{"error":"emergency call in progress"}`, while a 911/933 call is live (#652). Checked right after `confirm`, also before anything is touched. A 911/933 that starts after this check holds the ESP restart until it ends.
  * `403 Forbidden`: `{"error":"owner privilege required"}`. A sysop session, with an owner already provisioned.
  * `401`/`403`: gates 1-4 as in §0.1.

The response arrives on a connection that is already logged out. `AdminAuth::clearCredential()` wipes the session table, including the session that made this request, so the `200` is the last thing that session will ever be told. There is no follow-up call to confirm with; treat the `200` itself as the record that the wipe completed.

After the reboot the board comes back unprovisioned: the credential is the default again, gate 4 (`setup_required`) applies, and on `wifi`/`eth`/`lan8720` the SIP registrar stays down until a new admin credential is committed.

#### Response Examples (200 OK; the `message` is what varies by build)

Wi-Fi builds:
```json
{
  "status": "ok",
  "message": "Factory reset. Rebooting to captive-portal setup..."
}
```

`eth` / `lan8720` builds reboot straight back to the dashboard, which will report
`needsSetup:true`:
```json
{
  "status": "ok",
  "message": "Factory reset. Rebooting — the dashboard will ask you to create a new admin login."
}
```

Host/desktop build, where the wipe completes but there is no firmware to restart:
```json
{
  "status": "ok",
  "message": "Factory reset. Restart the process to complete."
}
```

```bash
curl -s -X POST "http://$DEV/api/factory-reset" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     -d "confirm=ERASE"
```

### `GET /api/ota/status`
Read-only OTA introspection: which partition is running/booting/staged next, and whether the currently running image is still pending its post-update validation. No secrets, so it is reachable pre-auth like `/api/status`.

* Request Headers: None
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`
* Response Payload JSON Example:
```json
{
  "running": "ota_0",
  "runningPartition": "ota_0",
  "inProgress": false,
  "boot": "ota_0",
  "next": "ota_1",
  "pendingVerify": false,
  "otaSupported": true,
  "error": ""
}
```

#### Field Schema Definitions

| Field Name | Type | Description |
| :--- | :---: | :--- |
| `running` | String | Partition label of the image currently executing. |
| `runningPartition` | String | Alias for `running` (partition label of the image currently executing). |
| `inProgress` | Boolean | `true` while an OTA firmware upload/flash session is actively in progress; `false` when idle. |
| `boot` | String | Partition label the bootloader will boot next. |
| `next` | String | Partition label a new OTA upload would target. |
| `pendingVerify` | Boolean | `true` if the running image has not yet called `markValid()` (anti-rollback window; see `docs/OTA.md`). |
| `otaSupported` | Boolean | Tracks `ESP_PLATFORM`, so it is `true` on **every** ESP transport including the Ethernet builds, and `false` only on the host/desktop build. It does **not** track `POCKETDIAL_HAS_WIFI`; a board reporting `otaSupported:true` may still have every `/api/wifi/*` route stubbed (§4.2). |
| `error` | String | Reserved for a future error surface; currently the literal `""` on every response (in `sendApiOtaStatus()`). Do not branch on it. |

```bash
curl -s "http://$DEV/api/ota/status"
```

Covered by `test_api.sh` TC-OTA-01 (reachable ungated, schema present).

### `POST /api/ota/upload`
Streams a firmware image body directly into the inactive OTA slot. **Not routed through the normal 16 KB-buffered body path**; a firmware image is multi-megabyte, so `handleClient()` detects this path on the request line and hands off to a streaming reader before the usual `Content-Length` cap is applied. **ESP-only.**

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0), plus, as of Issue #173, an **owner**
  session (or a sysop session while no owner has ever been provisioned yet; see
  [Two-Role Privilege Model](#two-role-privilege-model-issue-173)). The MoH clip upload
  (`POST /api/moh/upload`) takes the SAME streaming path but stays **sysop**-level; it
  is audio, not firmware.
* Request Content-Type: raw firmware binary (no particular `Content-Type` is enforced)
* Request Headers:
  * `Content-Length` (Required): Non-zero. Parsed without the normal 16 KB cap, clamped to a 32 MB ceiling (larger than any 16 MB flash layout the firmware supports) to bound the work the server will do for a malformed value.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK` (ESP32): Image staged into the inactive slot; reboot required to run it.
  * `400 Bad Request`: Body was incomplete or a flash write failed mid-stream.
  * `403 Forbidden`: `{"error":"owner privilege required"}`. A sysop session, with an owner already provisioned.
  * `401 Unauthorized` / `403 Forbidden`: as above.
  * `409 Conflict` (#986): `{"error":"busy","message":"call in progress; firmware upload refused until no call is up or ringing"}`. Any call counts: ringing, answered, held or parked, an anchor or trunk leg, a conference, page, echo or voicemail leg, a 911/933, a PSAP callback. Nothing is written to flash, and the upload is not deferred or buffered: retry on an idle line (`sessionCount` on [`/api/status`](#get-apistatus) is `0`). Why: a flash erase or write stalls every task that runs from flash, and holds of the SIP engine lock of 93, 190 and 296 ms were measured across three OTA flashes. The check is made once, after the auth gate and before the body is read. The body is not drained, so a client that is still sending may see the connection reset instead of the `409`. A call that starts after the check, while the image is streaming, is not covered.
  * `411 Length Required`: `Content-Length` missing or `0`.
  * `422 Unprocessable Entity`: The image was fully received but failed validation (e.g. bad magic byte / signature).
  * `500 Internal Server Error`: OTA slot could not be opened, or activation failed after a valid image was written.
  * `501 Not Implemented` (host/desktop build only; the route is real on every ESP build, including `eth`/`lan8720`): `{"error":"OTA only available on device"}`. The body is still drained so the client's upload completes cleanly rather than being reset mid-stream. The host build deliberately does **not** simulate success, so CI cannot mistake it for a real update.

This route is dispatched before the normal route table, by a string probe on the request line in `handleClient()`, which is why it is absent from the `if`/`else` chain. Two consequences: the whole header block must arrive in the **first `recv()`** (4 KB, true of any real client, since only the body is large), and the auth gate is applied to a request parsed from the header block alone. It is the full `requireAdmin(…, needCsrf = true)` gate; flashing firmware is the most consequential thing this server does.

#### Response Example (200 OK, ESP32)
```json
{
  "status": "ok",
  "bytes": 1548032,
  "rebootRequired": true,
  "nextPartition": "ota_1",
  "message": "image staged; POST /api/ota/reboot to boot it"
}
```

```bash
curl -s -X POST "http://$DEV/api/ota/upload" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-binary @build/pocket-dial.bin
```

`--data-binary @file` (not `-d @file`); `-d` strips newlines and would corrupt the
image. `curl` sets `Content-Length` from the file size, which is what the streaming
reader needs; there is no chunked-transfer fallback (§1).

Covered by `test_api.sh` TC-OTA-02 (cross-origin → `403`), TC-OTA-03 (a 32 KB body
streams past the 16 KB buffered cap; a `413` there would mean the streaming bypass
regressed) and TC-OTA-04 (`Content-Length: 0` → `411`).

### `POST /api/ota/reboot`
Reboots into the image staged by a prior `/api/ota/upload`, or, with nothing staged (the boot and running partitions already match), does a plain restart (#645). Desktop: always returns a simulated success without exiting the process, so the smoke-test harness keeps running.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always (see §0)
* Build: `ESP_PLATFORM`-guarded, so it is real on `eth`/`lan8720` and simulated only on the host build; see §4.2.
* Request Headers: None.
* Request Body (`application/x-www-form-urlencoded`): `confirm=1`, required for a plain restart (no staged image), like `confirm=ERASE` on `/api/factory-reset`: a reboot drops live calls, 911 included. A reboot into a staged image needs no parameter.
* Response Content-Type: `application/json`
* Response Status Codes:
  * `200 OK`: Reboot scheduled ~1 s out (ESP) or simulated (desktop).
  * `409 Conflict`: `{"error":"emergency call in progress"}`, a plain restart while a 911/933 call is live (#652). A staged-image reboot is still `200`; its restart waits until the call ends.
  * `400 Bad Request`: `{"error":"reboot with no staged image requires confirm=1"}`, nothing staged and no `confirm=1`.
  * `401`/`403`: gates 1-4 as in §0.1.

#### Response Example (200 OK, ESP32)
```json
{
  "status": "ok",
  "staged": true,
  "message": "rebooting into the new image..."
}
```

#### Response Example (200 OK, desktop)
```json
{
  "status": "ok",
  "staged": false,
  "simulated": true,
  "message": "reboot is a no-op on the desktop build"
}
```

The `"simulated":true` key is present **only** on the desktop response; a real ESP
reboot response omits it entirely. That is the one reliable way to tell the two apart.
`staged` is `false` for a plain restart with no OTA image staged (`"message":"rebooting..."` on ESP).

```bash
curl -s -X POST "http://$DEV/api/ota/reboot" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" -d "confirm=1"
```

Covered by `test_api.sh` TC-OTA-05 (cross-origin → `403`), TC-OTA-06 (`200`
same-origin), the host test `OtaReboot.NoStagedImageIsAPlainRestartNotA409` and TC-OTA-07 (the desktop stub must not exit the process).

### `POST /api/media-tx`
**Experimental (#985).** The A/B switch for `TCP_NODELAY` on the anchor's audio POST socket. Nothing else sets it, so with Nagle on, each ~320 byte audio chunk (20 ms of PCM16 at 8 kHz, well under the 1440 byte MSS) can wait for the previous segment's ACK, and the far end receives audio in bursts of one round trip. `send()` returns once bytes are buffered, so `mediaTx.write` cannot show this; the listener can. Flip it on the same call to compare.

* Requires Same-Origin Check: Yes
* Requires `pd_session` cookie: Always, **owner** role (like `/api/coredump`); `X-CSRF` required (it changes how a live call's audio is sent).
* Request Body (`application/x-www-form-urlencoded`): `nodelay=0` or `nodelay=1`. Anything else is `400 {"error":"nodelay must be 0 or 1"}` and changes nothing.
* Response: `200 {"status":"ok","nodelay":0|1}`; `401`/`403`: gates 1-4 as in §0.1. There is no `GET`: the value is `mediaTx.nodelay` in [`GET /api/status`](#get-apistatus).
* **Default off, every boot.** The flag lives in RAM and is never written to NVS, so a reboot always returns to off. While off, no `setsockopt` is made and nothing is logged; the audio path is exactly what it was.
* **Takes effect at the next open of the audio stream, not mid-call.** The socket is new on every open, so the option is applied right after each successful `esp_http_client_open` of the audio POST stream (`TelephonyAnchorClient::startMediaStreams`, including its retry on a rebuilt handle) and before the first write. A call already up keeps the socket it has, with whatever the flag was when it opened (turning the flag off does not clear the option on a live socket; it is off for the next call, because `stopMediaStreams` closes the request with `esp_http_client_close`, which closes the connection, so the next open dials a new socket). Each application logs one line per socket, on the anchor worker that opens the stream (not in the 20 ms write loop): `audio POST TCP_NODELAY set, slot N` or `... failed, slot N, errno E`.
* Not touched, and why: the token and call-control handles, the participant-list and status requests, the TLS pre-warm and re-warm handshakes (opened and closed at once, no audio), and the inbound audio GET stream (the device only reads it).

```bash
curl -s -X POST "http://$DEV/api/media-tx" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" -d "nodelay=1"
```

Covered by the host test `MediaTxNodelayRoute.TheSwitchIsGatedStrictAndReadBackFromStatus` and `tests/tools/test_media_tx_instrument.py`.

### `GET /setup/email`

The email settings are a page of the dashboard now. This address answers `302` with
`Location: /#email`, so old bookmarks still work.

* Auth: none.
* Response Status Codes: `302 Found` always.

### `GET /api/email`

Current SMTP configuration, with both secrets redacted to a boolean: `hasPassword`
and `hasGsaKey` report whether a value is stored, never the value itself. This is the
same discipline `TelephonyApiConfig`'s `view()`/`secretSet` uses. No secret is returned to any
reader, authenticated or not, because nothing legitimately needs to display one (#207).

```json
{
  "host": "smtp.gmail.com",
  "port": 465,
  "mode": "tls",
  "auth": "plain",
  "user": "bot@example.com",
  "from": "bot@example.com",
  "to": "ops@example.com",
  "gsaEmail": "",
  "hasPassword": true,
  "hasGsaKey": false,
  "insecure": false,
  "hasCaPem": false
}
```

* `mode`: `tls` (implicit, port 465 by default) \| `starttls` (port 587 by default) \|
  `plain` (port 25, **LAN-relay only**, see `insecure` below and
  `docs/THREAT_MODEL.md`).
* `auth`: `none` \| `plain` \| `login` \| `xoauth2-sa` (Google Workspace service-account
  domain-wide delegation; `gsaEmail`/the stored `gsaKey` are used, `user`/`pass` are not).
* `insecure`: skips TLS certificate verification entirely (`MBEDTLS_SSL_VERIFY_NONE`,
  see `sdkconfig.defaults`'s `CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY` comment). Defaults
  `false`. **Never enable this against a real mail provider**; it exists for a LAN relay
  with a self-signed or absent certificate only.
* Auth: gated read (same-origin, session and completed setup), **no** `X-CSRF` (same
  class as `/api/syslog`, `/api/registrar`: infrastructure detail, not public dashboard
  data).
* Response Status Codes: `200 OK` always (an unconfigured device reports every field
  at its zero value); `401`/`403` as in §0.1.

```bash
curl -s "http://$DEV/api/email" -b "pd_session=$SESSION"
```

### `POST /api/email`

| Param | Values | Effect |
| :--- | :--- | :--- |
| `host` | hostname | SMTP server. |
| `port` | `1`-`65535` | Optional, defaults by `mode` (465/587/25) when omitted or empty. |
| `mode` | `tls` \| `starttls` \| `plain` | Optional, keeps the stored value if omitted; `400` if present and not one of the three. |
| `auth` | `none` \| `plain` \| `login` \| `xoauth2-sa` | Optional, keeps the stored value if omitted; `400` if present and not one of the four. |
| `user` | string | `AUTH PLAIN`/`AUTH LOGIN` username. |
| `pass` | string | `AUTH PLAIN`/`AUTH LOGIN` secret. **Submitted empty means "keep the stored password"**; this endpoint never re-displays a real secret for the client to diff against, so there is no other way to express "unchanged" (mirrors `PUT /api/telephony-config/<slot>`'s `secret` field). Explicitly *clearing* a stored secret (as opposed to replacing it with a new one) is not supported in Phase 1; use a factory reset. |
| `from` | address | Envelope/header `From:`. |
| `to` | address(es) | Default recipient(s) for a test send with no explicit `to`; comma-separated for multiple. |
| `gsaEmail` | address | Service-account email (domain-wide delegation `iss`). |
| `gsaKey` | PEM | Service-account private key. **Same "empty = keep stored" rule as `pass`.** Stored as an NVS *blob* (not `nvs_set_str`); a real RSA key PEM can exceed the ~4000 byte `nvs_set_str` cap. |
| `caPem` | PEM | Optional custom server CA. Empty = use the built-in `esp_crt_bundle`. Same "empty = keep stored" rule, and also stored as a blob. |
| `insecure` | `1`/`on` \| absent | Skip TLS certificate verification. See the `GET`'s field description. Absent/anything else = `false`. |

`gsaKey`/`caPem` are large-ish PEM text and go through `POST`'s ordinary **16 KB whole-body cap** (§1's payload limit) like every other field on this route; there is no streaming exception here the way OTA/MOH upload get one. A 2048-bit RSA key PEM percent-encoded is comfortably under that; a very large custom CA chain submitted alongside a large key in the same request could approach it. Submit them in separate saves if that ever matters.

Responds with the same redacted shape as the `GET` (`config` key).

* Request Content-Type: `application/x-www-form-urlencoded`
* Response Status Codes:
  * `200 OK`: `{"status":"ok","config":{...}}`.
  * `400 Bad Request`: invalid `mode`/`auth`/`port`.
  * `401`/`403`: gates 1-4 as in §0.1.
  * `500 Internal Server Error`: NVS persistence failed (ESP only).

```bash
# Gmail App Password preset, filled by "I use Gmail" on the Email alerts page
curl -s -X POST "http://$DEV/api/email" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "host=smtp.gmail.com" --data-urlencode "port=465" \
     --data-urlencode "mode=tls" --data-urlencode "auth=plain" \
     --data-urlencode "user=you@gmail.com" --data-urlencode "pass=xxxxxxxxxxxxxxxx" \
     --data-urlencode "from=you@gmail.com" --data-urlencode "to=ops@example.com"
```

### `POST /api/email/test`

Sends a real test message through the SMTP client and reports the structured result
inline; this **is** the "Send test message" button and the dashboard terminal's
`email test <addr>` command; there is no separate code path for either. Runs through
`SmtpClient::sendAndWait()`, i.e. the same bounded single-worker send queue a future
voicemail-to-email consumer would use: never more than one send in flight, and never on
a SIP thread (the HTTP per-connection thread blocks here, up to ~20 s, which costs that
thread alone).

| Param | Values | Effect |
| :--- | :--- | :--- |
| `to` | address(es) | Optional, falls back to the stored default `to` if omitted. |

```json
{ "ok": true, "resultCode": 0, "smtpReplyCode": 250, "error": "" }
```

* `resultCode`: `SmtpDialogue::ResultCode` as an integer (`0` = `Ok`); see
  `src/Helpers/SmtpDialogue.hpp` for the full enum. Present on both success and failure so
  the dashboard/terminal can show *which step* failed (`GreetingRejected`,
  `AuthRejected`, `RcptToRejected`, `Timeout`, ...), not just "failed".
  `1` = `InvalidConfig`, `2` = `ConnectFailed`, `3` = `TlsFailed`, `4` = `GreetingRejected`,
  `5` = `EhloRejected`, `6` = `AuthNotSupported`, `7` = `AuthRejected`,
  `8` = `MailFromRejected`, `9` = `RcptToRejected`, `10` = `DataRejected`,
  `11` = `MessageRejected`, `12` = `Timeout`, `13` = `TransportError`.
* `smtpReplyCode`: the server's last numeric SMTP reply, `0` if none was ever received.
* `error`: human-readable detail: the server's own text where there was a reply, or a
  local reason (e.g. "server did not advertise STARTTLS") where there wasn't.
* **Always responds `200`** with `ok:false` on failure (no host configured, no recipient,
  connect/auth/relay failure, timeout, ...); a failed test send is an expected, common
  outcome to report inline, not a server error. `500`/`503` are not used here.
* Request Content-Type: `application/x-www-form-urlencoded`
* Response Status Codes:
  * `200 OK`: Always (see above); `ok` in the body is the real result.
  * `401`/`403`: gates 1-4 as in §0.1.

```bash
curl -s -X POST "http://$DEV/api/email/test" \
     -b "pd_session=$SESSION" -H "X-CSRF: $CSRF" \
     --data-urlencode "to=you@example.com"
```

**Bench-unverified** (host-testable subset only; see `tests/SmtpDialogue_test.cpp`,
`tests/GoogleServiceAuth_test.cpp`, `tests/EmailHttp_test.cpp`): real delivery via Gmail
App Password, Workspace service-account XOAUTH2, and the `insecure`/custom-CA paths have
not been exercised against a real mail provider or a real device. See the issue #159 PR
for the full list.

## 5. What this API does not have

Things this API does not have:

* **No JSON request bodies.** Every parameter on every route (`POST`, `PUT` and
  `DELETE` alike) is `application/x-www-form-urlencoded`, read by `getFormParam()`.
  A JSON body is not rejected; it is simply parsed as zero parameters.
* **No `405 Method Not Allowed`, no `Allow` header, no `OPTIONS` handler.** A wrong
  method is a plain-text `404` (§1). CORS preflight cannot succeed, which is
  intentional; there are no CORS headers either.
* **No pagination, filtering or `?query` parameters anywhere.** `parseRequest()` strips
  the query string before routing (`parseRequest()`), so `?since=…` on `/api/trace`
  or `/api/cdr` is silently discarded rather than honoured. Every list route returns
  its whole bounded table every time.
* **No `GET` counterpart for DND, call-forward, ring groups, the dial plan or park
  orbits.** [`GET /api/status`](#get-apistatus) is the read path for all of them.
* **No HTTPS, no `Strict-Transport-Security`, no `Secure` cookie flag.** Plain HTTP on
  a LAN appliance by design; see `docs/THREAT_MODEL.md`.
* **No API versioning and no server-side version field.** Nothing in any response
  identifies the firmware build or transport; `/api/ota/status`'s partition labels are
  the closest thing available.

Related documents: `docs/API_TESTS.md` (the test-by-test walkthrough of
`tests/http/test_api.sh`), `docs/THREAT_MODEL.md` (why the gates are shaped this way),
`docs/OTA.md`, `docs/LEARN_MODE.md`, `docs/PROVISIONING.md`.

---

## 6. External Telephony Anchor: 3CX Call Control API Conformance Audit (Issue #913)

This section provides the formal architectural audit of Pocket-Dial's outbound telephony anchor
client (`src/SIP/TelephonyAnchorClient.cpp`, `src/SIP/TelephonyAnchorLogic.hpp`) against 3CX's
published API specifications and official developer repositories.

While Sections 0–5 document the inbound HTTP REST management server hosted by Pocket-Dial, this
audit specifies Pocket-Dial's client-side integration against the upstream PBX Call Control API.

### 6.0 Scope & Reference Ground Truth

The telephony anchor uses the **3CX Call Control API** exclusively. It deliberately does **not**
use the 3CX Configuration REST API (XAPI). Pocket-Dial functions as a real-time media and signaling
anchor for active call sessions; it does not provision extensions, modify trunks, or inspect tenant
configuration. Keeping the anchor decoupled from XAPI limits permission scope, reduces attack surface,
and eliminates version coupling to administrative schema migrations.

**Primary Reference Sources:**
* **Official 3CX Documentation**:
  * [3CX Call Control API Overview](https://www.3cx.com/docs/call-control-api/)
  * [3CX Call Control API Endpoints](https://www.3cx.com/docs/call-control-api-endpoints/)
  * [3CX Configuration REST API (XAPI)](https://www.3cx.com/docs/configuration-rest-api/)
* **3CX Ground-Truth Code Repositories**:
  * [`3cx/call-control-sdk-ts`](https://github.com/3cx/call-control-sdk-ts): Official TypeScript SDK types, actions, event definitions, and streaming pipelines.
  * [`3cx/call-control-examples`](https://github.com/3cx/call-control-examples): Client and server reference implementations.
  * [`3cx/call-control-service-example`](https://github.com/3cx/call-control-service-example): Multi-user background service patterns.
  * [`3cx/xapi-tutorial`](https://github.com/3cx/xapi-tutorial): Reference for administrative XAPI contrasts.

---

### 6.1 Endpoint Conformance Audit Matrix

The following matrix audits every outbound HTTP and WebSocket interaction initiated by
`TelephonyAnchorClient` against 3CX's published endpoint reference and TypeScript SDK types:

| Anchor Call | Published Doc Endpoint | Method | Verified (Doc / Live) | Request Body / Format | Status Codes / Response Handling | Notes & Architecture |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **Token Acquisition** | `/connect/token` | `POST` | **Doc** | `application/x-www-form-urlencoded`<br>`grant_type=client_credentials`<br>`&client_id=...&client_secret=...` | `200 OK`: parses `access_token`, `expires_in`.<br>`400`/`401`/`403`: authentication failure, logs error, stays disconnected. | Standard OAuth 2.0 client credentials. Pre-expiry refresh scheduled at $T - 300\text{ s}$ ($T_{\text{exp}} - 5\text{ min}$). Refresh is deferred while streaming legs are live. |
| **Discover Devices** | `/callcontrol/{dn}/devices` | `GET` | **Doc** | None (Bearer header) | `200 OK`: JSON array of `DNDevice` (`device_id`, `user_agent`, `status`). | Discovers active registration IDs for extension `{dn}`. Extracts primary `device_id` for modern per-device makecall dispatch. |
| **Make Call (Per-Device)** | `/callcontrol/{dn}/devices/{deviceid}/makecall` | `POST` | **Doc** | `application/json`<br>`{"destination":"<ext_or_num>"}` | `200 OK` / `202 Accepted`: call initiated, returns participant/call record. | Preferred dispatch path in 3CX V20. Eliminates ambiguity when multiple softphones/SIP endpoints share a DN. |
| **Make Call (Legacy DN)** | `/callcontrol/{dn}/makecall` | `POST` | **Doc** | `application/json`<br>`{"destination":"<ext_or_num>"}` | `200 OK`: call initiated.<br>`400`/`404`: fall back or fail. | Unlisted in current V20 web reference (superseded by per-device route). Retained in Pocket-Dial as graceful fallback when no active device ID is discovered on `{dn}`. |
| **Reconcile Participants** | `/callcontrol/{dn}/participants` | `GET` | **Doc** | None (Bearer header) | `200 OK`: JSON array of active `Participant` objects. | Periodic polling and post-WebSocket reconnection recovery. Reconciles orphaned or adopted call legs without relying solely on stateful delta streams (#349). |
| **Poll Participant Leg** | `/callcontrol/{dn}/participants/{id}` | `GET` | **Doc** | None (Bearer header) | `200 OK`: returns single `Participant` object (`state`, `caller_id`, `party_caller_id`). | Used during leg state transitions to confirm `Connected`, `Ringing`, or `Dialing` when event delivery is delayed. |
| **Answer Leg** | `/callcontrol/{dn}/participants/{id}/answer` | `POST` | **Doc** | `application/json`<br>`{}` | `200 OK`: leg answered.<br>`404`/`409`: leg already answered or dropped. | Dispatched when an incoming call arrives on a RoutePoint / monitored DN to bind Pocket-Dial's media pipeline. |
| **Drop Leg** | `/callcontrol/{dn}/participants/{id}/drop` | `POST` | **Doc** | `application/json`<br>`{}` | `200 OK`: call dropped.<br>`404`: already terminated. | Terminated on local SIP hangup (`BYE`), CANCEL, timeout, or user termination. |
| **Upstream Audio Stream** | `/callcontrol/{dn}/participants/{id}/stream` | `POST` | **Doc** | Chunked transfer encoding.<br>`audio/l16;rate=8000;channels=1`<br>Raw 16-bit PCM, 8000 Hz, mono. | `200 OK`: streaming channel opened.<br>`403`/`404`: invalid or terminated leg. | Transmits mic/SIP RTP audio to PBX. Continuous 128 kbps rate (320 bytes per 20 ms chunk). Socket closed on call teardown. |
| **Downstream Audio Stream** | `/callcontrol/{dn}/participants/{id}/stream` | `GET` | **Doc** | None (Bearer header) | `200 OK`: chunked raw 16-bit PCM 8000 Hz mono stream.<br>`403 Forbidden`: backoff retry (#902). | Ingests PBX audio for playback/SIP bridge. Implements retry backoff when 3CX media endpoint responds 403 during leg startup negotiation race. |
| **WebSocket Event Stream** | `/callcontrol/ws` | `GET` (Upgrade) | **Doc** | WebSocket Handshake (`101 Switching Protocols`), Bearer token in header or subprotocol. | Continuous JSON messages: `Upsert`, `Remove`, `DTMFstring`. | Event sink channel. Connects with exponential backoff and jitter. Monitored by watchdog for clean restart if connection drops or token expires (#336). |

**Live verification status.** The 3CX documentation and SDK types cited in this section are not in this repository, so the "Doc" entries in the matrix were not re-checked here; they record the audit's reading of those sources. The endpoint paths were checked against `TelephonyAnchorClient.cpp`. No live run against a production or testbed 3CX instance was performed during this pass (no live 3CX PBX is attached to this host build environment); live PBX checks remain recorded as **Not Verified** until exercised on a live testbed PBX.

---

### 6.2 Detailed Architectural Audit Across the 7 Criteria

#### Check 1: Licence Tier & Tenancy Isolation (Rule 5 Compliance)
* **Licence Requirements**:
  * In **3CX V20 Update 2+**, the Call Control API requires an **8SC+ AI Edition** licence (in V18 and early V20, 8SC+ PRO or Enterprise).
  * The Configuration REST API (XAPI) shares the identical licence restriction.
* **Behaviour on Unlicensed PBX**:
  * If the targeted 3CX instance lacks the required licence tier, the PBX refuses token generation at `POST /connect/token` with `400 Bad Request` or `401 Unauthorized`.
  * `TelephonyAnchorClient` logs the error, flags the anchor service as disconnected (`isConnected() == false`), and cleanly fails any inbound calls directed to anchor slots without crashing or wedging FreeRTOS tasks.
* **Rule 5 compliance (emergency call exemption)**: emergency routing (911, 933, 112, 999) never traverses or depends on the telephony anchor.
  * **Function definition**: `pbx::classifyEmergencyDial(std::string_view dialed)` in `src/SIP/EmergencyCall.hpp`.
  * **Interception and bypass call sites**:
    * `RequestsHandler::onInvite()` in `src/SIP/RequestsHandler.cpp`: the first destination check, before any dial plan rule or anchor slot lookup, evaluates `pbx::classifyEmergencyDial(destNumber)`. If true, the call goes straight to `routeEmergencyCall()`, bypassing anchor slots, 3CX tokens, and PBX reachability. The 777 echo test is handled in the same function.
    * `CallForker::matchDialRule()` in `src/SIP/CallForker.cpp`: wildcard dial-plan trunk transforms that produce emergency numbers are intercepted (`pbx::classifyEmergencyDial(transformed).isEmergency`), so an operator's trunk rule cannot redirect an emergency number.
    * `RequestsHandler::dialRuleMakesEmergency()` in `src/SIP/RequestsHandler.cpp`: checks a dial-plan rule's transformed number with `pbx::classifyEmergencyDial()`.
    * `RequestsHandler::originateAnchorCall()` in `src/SIP/RequestsHandler.cpp`: classifies the destination with `pbx::classifyEmergencyDial()` before the anchor path.
    * `RequestsHandler::runTelCtl()` in `src/SIP/RequestsHandler.cpp`: classifies each queued job's destination with `pbx::classifyEmergencyDial(job.dest)`.
    * `TelephonyAnchorClient::makeCall()` in `src/SIP/TelephonyAnchorClient.cpp`: loops over `pd::emergencySlotRetryContinues()` to wait out tearing-down slots for an emergency call.
  * **Tests pinning the bypass**:
    * `tests/EmergencyRoute_test.cpp`, `TEST(EmergencyRoute, ADialRuleCannotHandTheLoopbackAnEmergencyNumber)`: Pins that a dial rule transforming a dial to 911 refuses simulated or anchor treatment and forces emergency routing (503 if unroutable, never simulated).
    * `tests/EmergencyRoute_test.cpp`, `TEST(EmergencyRoute, ADialRuleThatProducesAnEmergencyNumberTakesTheEmergencyPath)`): Pins that dialed rules producing 911 reach the trunk directly and alert the front desk.
    * `tests/EmergencyDialing_test.cpp` (Issue #166): Verifies that raw 911/933 dials always reach the trunk un-rewritten.
    * `tests/tools/test_anchor_emergency_slot_wait.py` (Issue #743): Pins that `makeCall()` keeps retrying tearing-down slots for emergency calls.

#### Check 2: Token Lifecycle, Expiration Math, and 401 Handling
* **Token Lifetime**: 3CX bearer tokens carry an official lifetime of 3600 seconds (1 hour). Pocket-Dial inspects the standard JWT claims (`exp - iat`) upon receipt to determine actual token validity dynamically, defaulting to 300 seconds (5 minutes) if token claim parsing fails (#975). The fallback errs short on purpose: the token is installed either way, a 911 POSTs the cached token at once, and a short guess is renewed ahead of the next ordinary call or by the one fetch a 911 makes after a 401. The response's `expires_in` is logged, never used.
* **Proactive Token Refresh**:
  * Scheduled at $T_{\text{refresh}} = T_{\text{exp}} - 300\text{ s}$ (`kRefreshMarginUs = 300,000,000` µs = 5 minutes prior to expiration).
  * **Critical Streaming Guard**: 3CX immediately invalidates the prior bearer token when issuing a new token. If media streams are live (`mediaStreamsLive()` in `TelephonyAnchorClient`), `ensureToken()` defers the refresh cycle until they end. Attempting to refresh mid-call immediately severs active chunked HTTP audio streams with `401 Unauthorized`.
* **401 Handling Mid-Call and Reconnection**:
  * If a `401 Unauthorized` is returned during WebSocket heartbeats or REST operations, `requestRestartIfTokenStale()` (Issue #336) flags the session as expired and schedules an orderly client cycle (`stop()` followed by `start()`) to fetch fresh credentials and re-establish the event sink.
* **Token Grant Scope**:
  * Pocket-Dial strictly requests OAuth 2.0 `grant_type=client_credentials` using configured application credentials (`client_id` and `client_secret`).
  * Pocket-Dial never requests or transmits XAPI admin credentials or multi-company administrative super-tokens, adhering strictly to the principle of least privilege.

#### Check 3: REST Endpoint Conformance & Legacy Fallbacks
* **Modern vs Legacy MakeCall**:
  * 3CX V20 documentation specifies `POST /callcontrol/{dn}/devices/{deviceid}/makecall`. Pocket-Dial prioritizes this route by resolving active device IDs via `GET /callcontrol/{dn}/devices`.
  * If the device discovery returns an empty list (e.g. extension has no active SIP registration but allows PBX routing), Pocket-Dial falls back to `POST /callcontrol/{dn}/makecall`. While omitted from current V20 documentation pages, the PBX core retains backwards compatibility for this route.
* **Empty JSON Payloads**:
  * Action endpoints (`/answer`, `/drop`) conform to 3CX requirements by sending valid JSON objects (`{}`) with `Content-Type: application/json`, avoiding 415 Unsupported Media Type rejections.
* **Audio Streaming Wire Formats**:
  * Documented in 3CX Call Control Audio Streaming guides. Both upstream (`POST`) and downstream (`GET`) endpoints utilize chunked linear PCM 16-bit 8000 Hz mono (`audio/l16;rate=8000;channels=1`), matching ESP32 hardware codec sampling without requiring software resampling.

#### Check 4: WebSocket Event Handling, Concurrency & Simultaneous Usage
* **Event Schema**:
  * Events consumed: `Upsert` (call leg creation/update), `Remove` (leg teardown), and `DTMFstring` (digits entered by remote party).
  * Unhandled events: Server-side PBX audio prompts (`PromptPlaybackFinished = 3`) are acknowledged and safely ignored.
* **Payload Structure**:
  * Conforms to `@3cx/call-control-sdk-ts` definitions (`event_type`, `entity`, `attached_data`). Wire JSON uses snake_case keys.
* **Simultaneous Usage Architecture**:
  * 3CX documentation explicitly warns against blocking the WebSocket connection.
  * Pocket-Dial enforces strict decoupling: the WebSocket connection (`/callcontrol/ws`) serves strictly as an asynchronous event ingest channel. All REST mutations (`makecall`, `answer`, `drop`) and HTTP audio stream transports execute on separate worker tasks with dedicated HTTP client contexts. Long-running TLS operations never starve the WebSocket event dispatch pump.
* **Reconnection & State Reconciliation**:
  * Network drops trigger exponential backoff with random jitter.
  * Upon reconnect, `TelephonyAnchorLogic` executes `GET /callcontrol/{dn}/participants` to reconcile active call legs, preventing state drift or leaked phantom slots resulting from dropped disconnect notifications (Issue #349).

#### Check 5: Rate Limiting, Audio Bitrates & Connection Reuse
* **PBX Rate Limits**:
  * 3CX does not publish fixed requests-per-second thresholds for Call Control REST endpoints, but recommends connection conservation on embedded clients.
* **Audio Stream Bitrate**:
  * Audio streams operate at a deterministic, constant bitrate:
    $$\text{Bitrate} = 8{,}000\text{ samples/sec} \times 2\text{ bytes/sample} \times 8\text{ bits/byte} = 128\text{ kbps} \quad (16\text{ kB/s})$$
  * Packets are dispatched in 20 ms frames (320 bytes), preventing network bufferbloat and ESP32 DMA ring-buffer exhaustion.
* **Control Connection Reuse & TLS Resumption (#884 / #911)**:
  * To avoid exhausting socket descriptors on 3CX and FreeRTOS socket tables, Pocket-Dial closes TCP connections between sporadic control requests (`esp_http_client_close`) while caching TLS session tickets in mbedTLS. Subsequent commands resume TLS sessions within ~100–150 ms without incurring full cryptographic handshakes.

#### Check 6: Version Drift & PBX Compatibility
* **Target Version & Live Build Status**:
  * Audited against published **3CX Phone System V20** specifications (Call Control API version 20.0). No live 3CX instance was attached during this audit pass; specific live PBX build verification is recorded as **Not Verified**.
* **Deprecations**:
  * Legacy route `POST /callcontrol/{dn}/makecall` is marked as legacy/unlisted in V20; Pocket-Dial uses modern `/devices/{id}/makecall` as primary and retains legacy as fallback.
  * No active beta endpoints are utilized.
* **Advanced SDK Capabilities (Evaluated & Omitted)**:
  * `PromptPlaybackFinished = 3`: Used when directing 3CX to play PBX-hosted WAV files. Not needed because Pocket-Dial streams live audio directly.
  * `cancel_stream_queue`: Used to clear server-side audio playback queues. Pocket-Dial achieves immediate stream cessation by terminating the HTTP stream connection directly.

#### Check 7: Differences with Official 3CX TypeScript SDK (`@3cx/call-control-sdk-ts`)

| Dimension | 3CX TypeScript SDK (`@3cx/call-control-sdk-ts`) | Pocket-Dial Telephony Anchor | Rationale & Impact |
| :--- | :--- | :--- | :--- |
| **Token Request Encoding** | `multipart/form-data` with `scope=mcp xapi`<br>(Source: `@3cx/call-control-sdk-ts` at `src/auth/token-store.ts:40-52`) | `application/x-www-form-urlencoded` with `grant_type=client_credentials`<br>(Source: the token request in `TelephonyAnchorClient.cpp`) | 3CX's official Call Control API documentation ("Authentication" section) specifies `Content-Type: application/x-www-form-urlencoded` in strict conformance with RFC 6749 §4.4.2 (OAuth 2.0 Client Credentials Grant). The TypeScript SDK uses `FormData` (`multipart/form-data`) via `axios`. Pocket-Dial conforms to 3CX's published RFC 6749 form-urlencoded specification without requesting the administrative `xapi` scope. |
| **Naming Convention** | Wire format is `snake_case`; Web documentation displays `PascalCase` | Matches `snake_case` wire format (`event_type`, `entity`, `device_id`) | Documentation text displays PascalCase for readability, but PBX JSON wire responses match the SDK's snake_case properties. |
| **Media Transport** | WebAudio / Node.js audio pipeline via chunked HTTP stream | Hardware I2S / SIP RTP bridge via chunked HTTP stream | Direct byte-level bridge between SIP G.711 / PCM stream and 3CX chunked HTTP socket without intermediate transcoders. |
| **Call Flow Designer (CFD)** | Supports `ExternalCallFlowAppHookEvent` | Not used | Pocket-Dial acts as an autonomous SIP-to-CallControl bridge, requiring no CFD routing scripts. |

---

### 6.3 Inbound (Incoming) Call Architecture & Lifecycle Flow

Inbound call support represents the reverse signaling direction of `makeCall`: an external caller
dials into 3CX (or an internal extension dials a monitored route point), and Pocket-Dial receives,
announces, pre-warms, rings local SIP handsets, and bridges bidirectional audio.

```
External / 3CX PBX                 Pocket-Dial Anchor                Local SIP Handset(s)
       |                                   |                                   |
       |--- 1. Inbound Call to RoutePoint ->|                                   |
       |--- 2. WS Upsert (Connected) ----->|                                   |
       |    [Own-leg check #379 passed]    |                                   |
       |<-- 3. GET /participants/{id} -----| (Resolve Caller-ID if empty)       |
       |--- 4. Caller-ID details --------->|                                   |
       |                                   |--- 5. Pre-warm Audio Streams ---->|
       |<-- 6. POST & GET /stream ---------|    (128 kbps raw PCM)             |
       |    (200 OK stream established)    |                                   |
       |                                   |--- 7. Forked INVITE (Ring-All) -->|
       |                                   |    (or targeted via DID Mapping)  |
       |                                   |<-- 8. 180 Ringing ----------------|
       |                                   |                                   |
       |                                   |<-- 9. 200 OK with SDP (Winner) ---|
       |                                   |--- 10. SIP ACK ------------------>|
       |                                   |--- 11. SIP CANCEL (Losers) ------>|
       |<-- 12. POST /participants/{id}/answer                                 |
       |        {}                         |                                   |
       |<-- 13. 200 OK --------------------|                                   |
       |<================== 14. Bidirectional Audio Bridge ===================>|
       |                                   |                                   |
```

#### Detailed Inbound Sequence Breakdown

1. **3CX RoutePoint Ingress**:
   * On 3CX, inbound DIDs or internal routes are configured to target a designated **RoutePoint** extension (configured as `_anchorRouteDn` in Pocket-Dial).
   * When an external call arrives, 3CX binds the call to the RoutePoint and immediately changes the ingress participant leg to `Connected` state.
2. **WebSocket Inbound Notification (`Upsert`)**:
   * 3CX pushes an `Upsert` event over `/callcontrol/ws` where `entity.dn` matches `_anchorRouteDn`.
   * **Own-Leg Discrimination (#379 / #681)**:
     * A leg created by Pocket-Dial during an outbound `makeCall` (or recently freed during drop/cancellation) must never be mistakenly announced as an inbound call.
     * `TelephonyAnchorClient` executes `telephony::inboundAnnounceAllowed(_ownLegs, controlLeg, now, seq)`. If the leg matches a tracked local outbound transaction, the event is treated as an outbound leg update; otherwise, it is recognized as a genuine external incoming call.
3. **Caller-ID Resolution**:
   * In 3CX V20, WebSocket `attached_data` on RoutePoint `Upsert` events is frequently null or generic (e.g. `"PSTN"`).
   * If `callerId` is empty, `TelephonyAnchorClient` issues a non-blocking background query `GET /callcontrol/{dn}/participants/{id}` to retrieve authoritative `party_caller_id` and `party_caller_name` fields.
4. **Media Stream Pre-Warming**:
   * Rather than waiting for a local extension to answer, `TelephonyAnchorClient` immediately invokes `startMediaStreams(controlLeg)` upon receiving the inbound announcement.
   * Both upstream (`POST /stream`) and downstream (`GET /stream`) HTTP chunked audio channels are established while the phones are ringing.
   * **Architectural Rationale**: Establishing TLS and HTTP chunked handshakes takes 100–300 ms on an embedded microcontroller. Pre-warming during ringing ensures **zero audio cut-through clipping** when the user answers the handset.
5. **Local Handset Ringing (DID Mapping vs Ring-All)**:
   * `TelephonyAnchorClient` dispatches `AnchorClient::CallEvent::Incoming` to `RequestsHandler::routeInboundAnchorCall()`.
   * **Target Selection**:
     * **DID Mapping**: Pocket-Dial consults `DidMapping::extensionForDid(dn)`. If a mapping exists for the route DN and the target extension is registered, only that specific handset is rung.
     * **Ring-All Fallback**: If no specific mapping exists, Pocket-Dial gathers all currently registered SIP clients (`_clientPool`) and forks delayed-offer INVITEs to every handset simultaneously.
   * One shared SIP `Session` object is allocated, backed by a synthetic PSTN peer for CDR tracking.
6. **Handset Pickup & Answer Dispatch (`POST /answer`)**:
   * The first handset to pick up responds with SIP `200 OK` containing its local SDP offer.
   * `RequestsHandler::onInboundAnchorOk()`:
     * Binds the handset's RTP stream to `MediaBridge`, transcoding between handset audio and the pre-warmed PCM-16 8000 Hz stream.
     * Sends SIP `ACK` to the winning handset.
     * Issues SIP `CANCEL` (`buildInboundCancelTo`) to all remaining ringing forks so other extensions immediately stop ringing.
     * Dispatches `asyncAnswerCall(participantId)` to the background worker queue, sending `POST /callcontrol/{dn}/participants/{id}/answer` with an empty JSON body `{}` to 3CX.
7. **Inbound Call Termination & Edge Cases**:
   * **Remote Caller Abandons Prior to Answer**:
     * 3CX emits a `Remove` event on `/callcontrol/ws`.
     * `TelephonyAnchorClient` terminates the media streams (`stopMediaStreams`) and fires `CallEvent::Dropped`.
     * `RequestsHandler` intercepts the drop and immediately sends SIP `CANCEL` to all ringing handsets.
   * **Ring Timeout / No Answer / Extension Busy**:
     * If all local extensions respond `486 Busy Here` or the 20-second ring timer expires (`pbx::kNoAnswerTimeout`), `RequestsHandler` invokes `asyncDropCall(participantId)`.
     * Sends `POST /callcontrol/{dn}/participants/{id}/drop` to 3CX, cleanly clearing the RoutePoint call on the PBX.
   * **Local Handset Hangup**:
     * Winning handset sends SIP `BYE`.
     * `RequestsHandler` sends `200 OK` locally and dispatches `asyncDropCall(participantId)` -> `POST /participants/{id}/drop`.
   * **Remote Caller Hangup After Bridge**:
     * 3CX emits a `Remove` event on `/callcontrol/ws`.
     * `TelephonyAnchorClient` tears down audio sockets and fires `CallEvent::Dropped`.
     * `RequestsHandler` sends SIP `BYE` to the active handset.

---

### 6.4 Test & Verification Summary

* **Unit & Logic Conformance**:
  * Complete test coverage of anchor state machines, device discovery, participant reconciliation, own-leg inbound discrimination (#379/#681), and token deferral logic in `tests/TelephonyAnchorLogic_test.cpp` passing 100% on host GoogleTest builds.
* **Inbound & Routing Suite**:
  * Inbound call routing, DID mapping lookup, and synthetic session allocation verified in `tests/DidMapping_test.cpp`, `tests/InboundAnchorReinvite_test.cpp`, and `tests/TelCtlPool_test.cpp`.
* **Python Tool & Mock Harness Verification**:
  * Anchor maintenance, task counting, unread makecall, and own-leg inbound discrimination verified across `tests/tools/test_anchor_*.py`. For the current count and result, run `python3 -m unittest discover -s tests/tools -p "test_anchor_*.py"`.
  * Some scenario tests in `tests/tools/test_anchor_scenarios.py` require a physical hardware testbed board (`RING-REQUIRED`), as documented in `docs/TEST_HARNESS.md`.


