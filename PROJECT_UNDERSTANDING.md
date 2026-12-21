# WireGate maintainer guide

WireGate gives applications on a Linux host or an approved network a shared TCP SOCKS5 exit through a userspace WireGuard tunnel. An administrator uploads profiles, chooses a listener and client networks, monitors traffic, and can arrange automatic route changes and Telegram reports. Applications opt in through their proxy settings. The deployment shares host networking but contains no host route, DNS, interface or firewall setup. See `README.md`, `docker-compose.yml` and `app.py:479–510` (`proxy_config`).

**Staging override.** Compose automatically merges `docker-compose.override.yml`. The app uses `SocketServer` on `/run/wiregate/panel.sock` and the health check uses that socket. Caddy reads the shared socket volume, terminates TLS inside its bridge-networked container and publishes host TCP 18080 to container TCP 443. Host ports 80 and 443 remain unused. Keep the certificate volume and configure DNS validation before renewal. The base HTTP settings below describe deployments without this override.

**Check deployment overrides before launching.** Compose and the installer default to loopback port 18080. Existing environment files can override the address. A successful container health check says only that HTTP answers.

## Repository map and runtime boundaries

| Path | Responsibility |
|---|---|
| `app.py` | Python standard library entry point. Storage and authentication (37–321), parsing and workers (322–733), probes, archives and failover (734–1263), reports and scheduling (1264–1538), HTML, HTTP routes and server (1539–2389). |
| `monitoring.py` | Reusable `UsageStore`, `MeteredProxy`, Telegram HTTP clients, `Monitor` and `BackupScheduler`. Receives a database path or callbacks from the application. Policy for choosing profiles lives in `app.py`. |
| `panel.py` | Persian RTL page shell, navigation, login, dashboard, charts, forms, profile cards and usage views. Render functions receive data from `Handler.render_panel` and escape dynamic text. |
| `static/app.js`, `static/style.css` | Status refresh every 15 seconds, profile search and filtering, pending and confirmation states, password visibility, responsive navigation and reduced motion. No frontend build. |
| `Dockerfile`, `docker-compose.yml`, `install.sh` | Build the external worker, package the panel, define host networking and resource limits, bootstrap local state and wait for health. |
| `README.md`, `AGENTS.md` | Persian operator instructions and repository development guidance. `.dockerignore` excludes environment files, data, caches, Git and configuration files matching `*.conf`. `.gitignore` excludes environment files, data and Python caches. |
| `data/`, `.env` | Persistent private state and deployment overrides. Neither is source. The installer heredoc serves as the environment template. |

```text
browser -> Server / Handler -> SQLite + profile files -> start_worker
                                    ^                         |
Telegram API <-> telegram_poll -----+                 starts both layers
Monitor -> monitor_check / monitor_restart                    |
                                                              v
TCP client -> MeteredProxy -> 127.0.0.1:ephemeral -> wireproxy -> WG peer -> destination
                |                                       ^
                +-> UsageStore -> SQLite                +-- internal active probes

profile test -> temporary wireproxy on a separate loopback port -> WG peer
```

A **profile** is raw WireGuard text plus database metadata. A **role** identifies the primary, a numbered standby (`backup_N`), or no selection (`none`). A **panel backup** is a sensitive ZIP of code and state, separate from a standby profile. The **gateway** enforces client network policy and counts bytes. The external **worker** handles SOCKS credentials, destination resolution and the tunnel. A profile's **exit IP** is the address observed by ipify. Its **endpoint** is the WireGuard peer address. These can differ.

## Deployment and first boot

The supported setup in `README.md` and `install.sh` requires Linux, Docker Engine and the Compose plugin. From the repository root, for initial setup only:

```sh
chmod +x install.sh
./install.sh
```

The script checks Docker and Compose, creates `data/` with mode 0700 and uses the caller's UID/GID. When run as root it recursively assigns data to 10001:10001. It creates a mode-0600 `.env` only if absent. Without the initialization marker it generates or reuses `data/initial-admin-password`, builds and starts Compose, then polls `docker inspect` for `wiregate-stage` roughly once a second for up to 60 seconds. Save the initial password printed after success securely. On timeout it prints the last 50 log lines. The displayed URL uses the shell's port or its fallback because the script does not source existing `.env` overrides.

No environment variable is mandatory with defaults. A fresh database **does require** the password file. The installer supplies it. Effective defaults depend on the launch path (`app.py:37–46,1852–1866,2356–2389`, Compose service `wiregate`, installer heredoc).

| Setting | Python or image | Compose fallback | New installer file |
|---|---|---|---|
| `DATA_DIR` | `/data` | Fixed `/data`, mounted from `./data` | No override |
| `PANEL_BIND` | `127.0.0.1` | `127.0.0.1` | `127.0.0.1` |
| `PANEL_PORT` | 8080 | 18080 | 18080 |
| `PANEL_SECURE_COOKIE` | 0 | 0 | 0 |
| `PUID`, `PGID` | Image user 10001:10001 | 1000:1000 | IDs chosen above |

`main` accepts an IPv4 literal and port 1024–65535. The panel serves HTTP. For remote administration the README recommends HTTPS termination, restricted access and `PANEL_SECURE_COOKIE=1`. SOCKS authentication does not encrypt the client-to-gateway leg. Restrict network exposure independently. The README suggests VPN or SSH on untrusted networks and `socks5h` for proxy-side hostname resolution.

`Dockerfile` builds `github.com/windtf/wireproxy/cmd/wireproxy@v1.1.3` with Go 1.26 Alpine and CGO disabled. Python 3.13 slim Bookworm runs `python -u /app/app.py` with the binary on PATH. The three Python modules and static assets are copied from the repository. Static requests resolve relative to `app.py`. Compose overrides the image user, uses host ports directly despite image EXPOSE metadata, drops all capabilities, enables no-new-privileges, and uses a read-only root with writable data and 16 MiB temporary filesystem at `/tmp`. Limits are 128 PIDs and 512 MiB. Restart policy is `unless-stopped`.

### Startup, state and shutdown

1. `app.py:main` calls `recover_interrupted_restore` before `init_store`, constructs `UsageStore(DB)`, then calls `load_saved_worker` **before** binding HTTP. An enabled metadata row and existing selected file trigger parsing and launch without a connectivity test. A missing file or `none` returns silently. A caught launch/parsing exception clears the enabled bit.
2. `Server` binds, logs the panel address, calls `start_background_services` through `main`, and serves requests. The server limits concurrent handlers to 32, closes excess requests and sets a 10-second socket timeout (`app.py:2329–2389`). Scheduler and Telegram threads are daemons.
3. On leaving the serving loop, including KeyboardInterrupt, `main` closes the server, stops schedulers, signals Telegram and stops the gateway and child. No explicit SIGTERM handler appears here. Do not assume every container shutdown drains open relays.

### Persistence contract

`app.py:init_store` (111–207) creates tables inline in `panel.sqlite3`, inserts missing defaults and prunes old usage. There is no separate migration runner. `db` uses row objects, a ten-second SQLite timeout and `ClosingConnection`. `atomic_write` stages in the destination directory, flushes, fsyncs and replaces one file with default mode 0600. The database is chmodded 0600 after initialization.

| Table or file | Meaning and maintenance implications |
|---|---|
| `admins`, `.admin-initialized` | Singleton ID 1 holds salt and digest. First boot strips the seed, requires at least 20 characters, commits the hash, writes the marker and attempts seed removal. An existing admin causes marker repair and seed cleanup, without password reset. |
| `sessions`, `form_nonces`, `login_attempts` | Hashed session token with CSRF and expiry, hashed purpose-specific nonce with expiry, and per-source login window and block state. |
| `settings` | Text key/value map read by `settings()` and upserted by `save_settings`. Includes plaintext proxy credentials and optional Telegram token, shared test destination, selection and timers. |
| `config_meta` | Singleton display summary and global `enabled` flag. Can be seeded from a backup when no primary exists. Switching roles generally leaves the displayed endpoint unchanged. |
| `configurations`, `configuration_health` | Primary summary and latest test result, with legacy role constraints for primary and backup. Health stores connected, exit IP, UTC timestamp and up to 200 characters of detail. |
| `backup_profiles` | Autoincrement ID, summary and latest health together. `backup_profiles()` orders by ID, which also determines standby priority. |
| `daily_usage` | Composite key of UTC day and client IP, uploaded/downloaded bytes and completed relay count. |
| `wireguard.conf`, `wireguard-backup-N.conf`, `wireproxy.conf` | Raw primary, raw numbered profiles and generated internal worker configuration. All contain sensitive material. The generated file can remain after stop. |

Compatibility logic in `init_store` inserts missing primary metadata from `config_meta` when the primary file exists. With no numbered rows, a legacy `wireguard-backup.conf` and a matching `configurations` backup row become profile 1. The file is renamed and an old active value of `backup` becomes `backup_1`. `config_path` also maps the legacy name to number 1. File operations, SQL commits and worker replacement are separate operations. `WORKER_LOCK` is reentrant and protects worker transitions, with no global transaction for an entire HTTP or monitor workflow.

## Browser request lifecycle

`Handler.do_GET` (1716–1834) serves two allowlisted assets and public `/healthz` before admin checks. The latter returns HTTP 200 with a constant JSON success flag. Unauthenticated page requests redirect to `/login`. Authenticated pages include `/` for the dashboard, `/wireguard`, `/backup`, `/config/edit?role=primary` or a numbered role, `/usage` and `/settings`. Authenticated `/status` returns JSON with worker liveness, metadata presence, enabled flag, selected role, listener and gateway counts. The dashboard resolves the selected role from its own profile. The status endpoint returns 503 during lifecycle transitions. A stopped service may retain a selected profile. `LIVE_TESTS` stores the latest live Gemini result and known exit address in memory and resets on worker replacement.

- **Login.** GET creates a ten-minute nonce. POST consumes it. `authenticate` serializes the block check, salted scrypt comparison and attempt update. Five failed passwords within 900 seconds block that socket peer for 900 seconds. Success before the block clears prior failures. A reverse proxy can concentrate attempts under one IP. No username is checked.
- **Session.** The browser gets `wgpanel_session` with HttpOnly, SameSite Strict, path /, optional Secure and a fixed 12-hour lifetime. SQLite stores its SHA-256 hash and a separate session CSRF value. `session` checks expiry. Authenticated POSTs compare that CSRF value. Login alone uses the consumed nonce. Explicit cross-site Fetch Metadata is rejected. The defined `validate_origin` helper is unused. Logout deletes the session and expires the cookie.
- **Forms and responses.** `Handler.body/form` limit the full request to 96 KiB or 32 MiB for restore, parse URL-encoded or multipart input, and decode strict UTF-8 except ZIP bytes. Bad input can return 400, invalid nonce or CSRF 403, failed login 401. Many mutations redirect with 303 and a one-use, in-memory 30-second flash token. Some errors render HTML with 200. `send_bytes` sets no-store, frame and content security headers. `e` escapes dynamic HTML (`app.py:1539–1715,1835–1877`).

## Profile lifecycle and test semantics

### From text to a worker

`parse_wireguard` (`app.py:322–436`) accepts nonempty text up to 64 KiB in UTF-8. It accumulates section dictionaries, lowercases names and keys, ignores comments and strips whitespace-prefixed inline comments. Duplicate keys within a section, unknown sections or options, hooks, empty values and NULs fail validation. Output is an interface dictionary and an ordered peer list.

- Exactly one Interface requires PrivateKey and comma-separated Address entries accepted by `ip_interface`. Optional DNS entries must be IP literals. MTU is 576–9000.
- Each of one or more Peers requires PublicKey, Endpoint and AllowedIPs. Optional fields are PresharedKey and numeric PersistentKeepalive up to 65535. All key fields must decode from strict Base64 to 32 bytes. Endpoints accept an IP or restricted hostname and port 1–65535, including bracketed IPv6 syntax.
- `ip_network(strict=False)` normalizes host bits. `test_target_allowed` scans all peer networks for a same-family match to a literal test IP, taking O(number of networks) membership checks in the worst case. Display metadata uses only the first endpoint but joins all peers' networks. **AllowedIPs governs tunnel destinations.** The gateway's `proxy_allow_ips` governs client sources.
- `proxy_config` serializes accepted fields in fixed order, adds keepalive 25 only where absent, requests IPv4 resolution and adds authenticated Socks5 settings. Raw text remains available for editing. Uploads and edits reparse other profiles and compare private key strings to enforce distinct identities. This adds work proportional to the total stored profile text. A missing numbered file can break upload checks.

`start_worker` replaces the old process and gateway under the worker lock. `_launch_local` reserves an ephemeral IPv4 loopback port while writing the config, releases it for wireproxy, then waits up to three seconds for a TCP listener and checks process liveness. It makes up to three attempts with fresh allocations. The binary receives a port number, so the bind handoff is still non-atomic. `_terminate_process` escalates to kill after four seconds. A gateway bind failure stops the child. Worker changes interrupt connections.

### What each check proves

`socks_tunnel` (518–566) negotiates SOCKS5 username/password authentication, sends CONNECT using packed IPv4, IPv6 or an IDNA hostname and consumes the bound address in the response. It uses seven-second socket timeouts. `socks_connect` closes after CONNECT. Temporary probes write mode-0600 files under DATA, run `run_config_check` with `wireproxy -c … -n` and an eight-second timeout, spawn a separate worker, wait for listener readiness, test and attempt cleanup. Internal probes bypass the client ACL and usage meter.

| Path | Success criterion |
|---|---|
| Primary upload, `probe_config_details` for edits | SOCKS CONNECT to the selected TCP target, initially `1.1.1.1:443`. No application protocol check at that destination. |
| `_active_proxy_details` | Gateway thread and worker alive, then TCP target reachable through the worker's internal port. |
| `query_exit_ip` | Local `getaddrinfo` for `api.ipify.org`, then SOCKS to each candidate address, verified TLS, HTTP 200 and a parseable IP body. Failure is nonfatal for TCP health. |
| `test_gemini_tunnel`, `probe_gemini_details` | SOCKS hostname CONNECT to `gemini.google.com:443`, verified TLS and GET /. HTTP 200–399 in the first read passes, including redirects. No API key, content or account check. |

`run_gemini_test` routes panel POST `/config/test` and bot tests through a temporary worker even for the active role. Periodic monitoring normally uses the running worker. Both TCP and Gemini results overwrite the same latest health fields. Gemini preserves the last observed profile exit IP and may save a successful HTTP status line in the detail column named `error` (`app.py:734–859`).

### Mutations in `app.py:Handler.do_POST` → `submit_form` → `handle_action`

| Route and lines | Order of operations and failure behavior |
|---|---|
| `/check` | Authenticated POST to test the current live worker over TCP and Gemini. Both this and dashboard toggle forms send the expected role so a stale action can be rejected. |
| `/upload` 2204–2264 | Require .conf, nonempty name truncated to 48 characters, unique key, permitted test IP and valid port. Run temporary TCP test and optional exit lookup. Save raw primary, launch it, upsert both metadata rows, enable, persist shared test target and select primary. Save health and redirect. On launch failure restore or remove primary and attempt the previous enabled worker. Later SQL failures have no full rollback. |
| `/backup/upload` 2008–2062 | Validate .conf and key uniqueness, run temporary Gemini test, start an immediate SQLite transaction and check count below 50, insert metadata, use generated ID for file, record health. Clean up inserted row and file on error. No automatic activation or shared TCP target check. |
| `/config/edit` 1925–2007 | Check role, parse, require shared target in AllowedIPs and distinct key, validate name. Stop a running edited role before the temporary TCP test. Replace raw file and relaunch only if previously active. Update metadata and health. On error attempt old text and worker restoration. Existing primary enabled flag survives metadata conflict. |
| `/toggle` 2265–2306 | Operates on selected role, including a backup. Stop records disconnected health and disables while retaining selection. Start substitutes primary for none, launches, saves health and enables even if the returned TCP health is false. |
| `/backup/toggle` 2089–2120 | Start uses `_switch_role`, creates or enables singleton metadata and checks health again. Stopping the active backup switches to primary if present, otherwise stops, selects none and disables. There is no per-profile exclusion flag. |
| `/backup/delete` 2063–2088 | When active, choose first Gemini-passing replacement, primary first then other IDs. A failed switch aborts deletion. Without a replacement stop and select none, clearing the enabled bit. Attempt unlink and remove the profile row. |
| `/delete-config` 2307–2328 | Remove primary file, summary in configurations and health. Only when primary is selected does this also stop, remove generated file and singleton metadata, and select none. No immediate fallback search. |

## Client traffic and accounting

`monitoring.py:MeteredProxy.start` chooses an IPv4 or IPv6 threaded TCP server with 48 handler slots. Excess connections close. `allowed` maps IPv4-mapped IPv6 addresses for comparison, accepts loopback only for an empty list, otherwise scans same-family networks. An explicit list must itself cover desired loopback clients. Disallowed peers and failed upstream connects return before accounting.

For each admitted connection, open loopback upstream with a five-second timeout, register handler ID → client IP under a lock, and use `select` to relay up to 65,536 bytes per read in either direction. Count completed sends, half-close the opposite write side on EOF and end on inactivity (300 seconds), errors or exhaustion of both directions. The gateway forwards the entire SOCKS exchange, so handshake bytes and failed authentication after upstream connection can contribute to usage. WireGuard packet overhead is outside this counter.

`finally` removes the live entry and calls `UsageStore.record`. It increments a day/IP row by UPSERT and prunes days earlier than today minus 89 days. The **UTC close date gets the whole connection**. An abrupt exit can lose unflushed traffic. `MeteredProxy.status` groups open handlers by source IP. Users and unique IPs are the same metric, so NAT clients can share one identity.

`UsageStore.totals` clamps to 1–90 days. `Handler.do_GET:1816–1825` defaults to 7. `app.py:usage_by_ip` groups rows in a dictionary, retains daily detail and sorts by descending total bytes then IP. For R returned rows and U unique addresses, grouping and sorting cost O(R + U log U) expected time and O(R + U) memory after SQL retrieval. Zero totals produce zero shares. `format_bytes` scales by 1024.

## Settings and automatic recovery

`Handler.do_POST:2130–2203` validates and saves the following SQLite settings. These are panel values, independent of the HTTP listener environment.

| Keys | Defaults and checks |
|---|---|
| `proxy_bind`, `proxy_port` | Loopback IPv4 port 1080. Accept IP literals and ports 1024–65535. |
| `proxy_user`, `proxy_password` | Initial username wgproxy and generated password. Username allows 1–64 ASCII letters, digits, dot, underscore or hyphen. Password requires 16–64 non-whitespace characters. |
| `proxy_allow_ips` | IPv4 and IPv6 localhost host routes initially. Up to 64 comma-separated IPs or CIDRs in 2048 characters, normalized with non-strict network parsing. |
| `telegram_token`, `telegram_chat_id` | Initially empty. Both or neither, token format checked and chat ID numeric with optional minus. Blank token retains saved token. Clear checkbox removes both. |
| `monitor_enabled`, `check_interval_minutes`, `restart_interval_hours` | Initially on, 5 minutes (1–1440), 12 hours (1–720). |
| `backup_interval_days` | 2 days (1–30). Requires Telegram configuration, independent of monitoring. |

Saving rebuilds schedulers, clears alert memory and restarts an enabled profile even for a timer-only change. On error it tries to restore settings and worker, including rebuilding schedulers from restored intervals. Shared `test_ip`, `test_port` and `active_role` change via profile workflows.

### Failover decision

`restart_background_schedulers` (1490–1507) creates `monitoring.py:Monitor`. Its daemon uses monotonic deadlines starting one interval ahead, runs restart before check when both are due, and logs callback exception types without their messages. Checks run serially. Rebuilding timers resets deadlines. The following summarizes `app.py:monitor_check` (1156–1229).

```text
if monitoring off or singleton missing or disabled: return
read selected role, ordered backups and worker/gateway presence
test selected file via live Gemini if running, temporary Gemini otherwise
save result for an existing selected file
if running and passed:
    clear failures and signal recovery if needed
    if automatically selected backup: try verified return to primary
    return
increment failure count for this worker generation
if running and count < 2: return
if selected file exists:
    try switching to same role and retest live Gemini
    on success reset failures, signal recovery and return
for existing primary if different, then all other backup IDs in order:
    probe Gemini in isolation and save health
    if failed: continue
    try switching to candidate and retest live Gemini
    on success reset failures, notify Telegram, signal recovery and return
signal failure once and leave selection available for another check
```

`_switch_role` snapshots a running worker configuration and requires a successful live TCP probe. Automatic switches also require live Gemini success before committing the role. Failure triggers an attempt to restore the previous worker. An automatic move to a backup sets `auto_failback` in SQLite. Manual backup selection clears that flag. During a healthy automatic fallback, each cycle probes primary and attempts a verified return if it passes. Candidate search is sequential and takes O(number of profiles) network probes in the worst case.

`CHECK_LOCK` coalesces overlapping monitoring callbacks. `LIFECYCLE_LOCK` serializes authenticated actions and role transitions. Background probes run outside that lock and recheck scheduler identity and worker generation before applying results. Worker replacement resets `MONITOR_FAILURES`. `_alert_once` suppresses repeated states and initial healthy notifications.

`monitor_restart` skips a busy lifecycle lock and respects both monitoring and the persisted enabled flag. A failed scheduled restart requests a health check.

## Telegram and disaster recovery

### Optional Telegram Mini App

`mini_app_url` accepts a dedicated HTTPS origin on port 443 or 18080 in `TELEGRAM_WEBAPP_URL` when `PANEL_SECURE_COOKIE=1`. Serve the panel at the origin root through a trusted TLS reverse proxy. `mini_available` requires a bot token and positive private chat ID. `telegram_keyboard` attaches a `web_app` button to bot replies including `/panel`. The app uses the normal password, session and CSRF flow. No Telegram identity data grants access. The panel retains frame restrictions, so use a native Telegram client or an external browser. See [Telegram WebAppInfo](https://core.telegram.org/bots/api#webappinfo).

### Bot commands

`app.py:telegram_poll` (1418–1489) rereads settings, waits ten seconds when unconfigured, registers commands on token change and long-polls `getUpdates` with a 25-second server wait. `monitoring.py:telegram_api`, `telegram_updates` and `telegram_send_document` use direct HTTPS to Telegram, independent of the worker. Authorization compares the message or callback chat ID, with no individual sender check inside that chat. Treat membership as authorization to obtain the archive.

- `/start` and `/help` return help. `/status` reports worker uptime, live IPs, traffic and configurations. `/configs` lists profile health with Tehran time conversion where available. `/volume` and `/usage` rank today's and seven days' traffic. `telegram_volume` truncates long lists. `/test` tests selection and keyboard callbacks target individual profiles. `/backup` or its button sends a ZIP.
- The in-memory update offset advances after handling or ignoring an update. Exceptions log the type and wait two seconds, so an unsuccessful operation may repeat. `BackupScheduler` waits a full configured interval before each callback. Process or scheduler restarts postpone delivery.
- `send_panel_backup` serializes snapshots with profile changes. It archives the three Python modules, two static assets, the SQLite backup and registered WireGuard files. It verifies the ZIP with restore checks and reserves 96 KiB of the HTTP body limit for multipart overhead. It releases the lifecycle lock before Telegram upload. The unencrypted ZIP contains secrets. Unrelated files, generated worker settings and temporary files are excluded.

### Restore order and limits

1. Authenticated POST `/restore` from settings requires a .zip upload. `inspect_restore_archive` (916–981) checks size, at most 2,000 entries, 128 MiB total declared expansion, and at most 250-fold per-entry expansion. It rejects duplicate names, symlinks, unsafe path components and roots outside panel and data. Explicit trailing-slash directory entries also encounter the empty-component check.
2. Require `panel/app.py`, `panel/monitoring.py` and `data/panel.sqlite3`. Only the database and recognized raw WireGuard profiles are staged. SQLite integrity, core tables, admin record, profile count, active selection, file correspondence and distinct private keys are checked by `inspect_restore_archive` and `_validate_staged_data`. This is a partial schema check. Restore only trusted archives.
3. `restore_panel_data` excludes panel reads and mutations. If monitoring or Telegram work is busy, retry later. It stops scheduled tasks and the worker and retires the usage writer. Existing managed files are copied to `.restore-previous` before a ready marker is written. It installs the staged files, initializes storage, clears sessions and nonces, reloads the enabled worker and rebuilds schedules. It then removes the marker. Unrelated files remain untouched.
4. A replacement failure triggers rollback and service recovery. Startup also calls `recover_interrupted_restore` to replay a marked snapshot after process interruption. Allow disk space for staging, rollback and recovery copies. A separate protected offline backup is still important for storage failure or power loss. Check `[restore]` logs. Log back in with restored credentials.

## Operator checks and maintenance

The following commands come from `AGENTS.md`, `README.md` and `install.sh`. Use the deployment commands only in an intended environment.

```sh
python3 -m py_compile app.py monitoring.py panel.py
docker compose up -d --build
docker compose logs --tail=50
docker compose logs -f
docker compose restart
docker compose down
```

Compilation creates Python cache files and checks syntax only. Compose down retains bind-mounted data. For an offline copy, stop the service and protect the entire data directory. Compose probes HTTP GET `/healthz` at the configured panel address (loopback for a wildcard bind) on the configured panel port every 30 seconds with a two-second URL timeout, four-second command timeout, three retries and ten-second start period.

Run `python3 -B -m unittest -v` for the isolated lifecycle and authentication tests in `test_app.py`. For a future isolated validation, verify login and logout, a rejected malformed profile, valid primary CONNECT, a permitted and denied client, usage after closing a connection, and independent backup activation. Compare authenticated `/status` and saved health through two failed active checks, successful switching and a timer restart. Exercise restore only on disposable state and check that prior sessions expire.

| Symptom or change | First place to look |
|---|---|
| Startup fails or installer times out | Compare effective UID/GID and data ownership, marker versus database and seed presence, panel bind and port availability. See `init_store`, `main`, Compose healthcheck. A stale marker can prevent seed generation for a missing DB. |
| Login loop or 403 | Check cookie Secure versus HTTP, nonce freshness, session expiry, CSRF, cross-site header and source-IP block. `Handler.log_message` prints `[web]`, peer, method and path without query or response status. |
| Healthy panel, unreachable proxy | Compare running, enabled and active_role, check gateway bind, source CIDR and credentials, then test target routing, peer endpoint and Gemini separately. Child stdout and stderr go to DEVNULL. Look at form notices, saved health and `[monitor]` messages. |
| Missing exit IP or unexpected switch | Check the [exit-ip] logs for failed ipify queries. Inspect DNS, TLS, redirects and the shared TCP target. |
| Usage selector or bar fails | Inspect the GET form and native progress element in `panel.usage`. The CSP disallows inline handlers and styles. |
| Reports or ZIPs missing | Look for `[telegram]`, `[backup]`, `[monitor]` and `[restore]` exception types. Check paired bot settings, chat access, timer resets, data space and archive limits. Avoid printing tokens or configuration text. |
| Adding a profile field or role | Update `WG_ALLOWED`, parser, serializer, all three write paths, metadata migration, `config_path`, health writers, switch order, HTML, Telegram and restore validation together as applicable. |
| Changing metrics or schedules | Trace `MeteredProxy` → `UsageStore` → `usage_by_ip` → browser and Telegram. For timers follow SQLite defaults → settings form and validation → `restart_background_schedulers` → scheduler callbacks. |

## README differences and review scope

- Python defaults to port 8080. Compose and the installer default to 18080. All default to loopback. Login checks only the password digest.
- `editor_text` masks private and preshared keys in the authenticated editor. `resolve_editor_keys` restores unchanged placeholders from the saved profile before validation. Typing a new key replaces it.
- Automatic failback applies to monitor-selected backups. Manually selected healthy backups stay active.
- The README describes exit IP alongside health. `exit_ip_loop` refreshes the active worker address at launch and at the configured monitoring interval, with a one-minute retry on lookup failure. Worker generation checks discard stale results. Backup upload, edit and activation use different success criteria.

This is a static review of the three application modules including embedded schema, migration logic, forms and handlers, the JavaScript, CSS structure and responsive rules, build and deployment files, installer, ignore files, README and repository guidance. No separate schema files, migration scripts, dependency manifests or environment template were found. Private `.env`, runtime `data/`, caches and potentially sensitive `session.md` session history were excluded. No Git metadata was available. The external wireproxy implementation and container dependencies were outside the checkout.

The regression suite uses temporary SQLite and mocked workers. Local QA also used a loopback worker simulator. No live deployment was tested. Runtime behavior of the pinned binary and external services remains unverified.
