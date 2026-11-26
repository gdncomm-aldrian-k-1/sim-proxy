# sim-mock: per-simulator recording, rules and scripts

**Overview.** Covered by unit tests (`python3 -m unittest discover -s tests -t .`) and by the live check `tests/live/live_check.sh` (needs two booted simulators). A rule is a structured `endpoint` plus one optional `filter` string in mitmproxy filter syntax. The tiers are scripts, standalone rules and the global tier `data/global.json`. Each simulator has one manifest, `data/udid/<UDID>/manifest.json`, which is the single source of truth. Traffic goes to ONE transient log file per simulator, WITH request and response bodies (section 6b).

- Runs as: `mitmdump -s sim_proxy_front.py -s sim_proxy_recorder.py --set sim_proxy_data_root=./data` (Identity + Mock + `sim.*` commands first, then SessionLog, the simulator log writer). `README.md` has the options.
- Package `sim_proxy/`: `addons.py` (the only module importing mitmproxy), `engine.py`, `rules.py`, `scripts.py`, `violations.py`, `reports.py`, `library.py`, `request_view.py`, `responses.py`, `identification.py`, `recording.py`, `errors.py`, `runs.py` (run states, abandon), `session.py` (session store and the `SessionLog` addon), `commands.py` (the `SimCommands` addon; `commands.py` and `session.py` import mitmproxy leniently so the suite runs without it), `config_log.py` (the configuration log, stdlib only), `script_locks.py` (execution locks and the timeout task), `block_list_respect.py` and `log_location.py`. Engine entry: `Engine(data_root).decide(simulator_udid, RequestView)`, plus `watch_hits`, `abandon_script`, `mode_for`, `loaded_generation`, `load_errors`, `refusing_rule_for_host`.

## 1. Goal

Replace app-side mocking and trace reading with a simulator-wide proxy that needs no change in the app:

1. A tester arms mocks for a chosen simulator by writing its manifest (or with `sim.arm`); no app restart.
2. The tester reads the traffic of a chosen simulator from its log file, streaming or since a marker.
3. Several simulators run different scenarios in parallel through ONE mitmdump.
4. The mocks can answer an API once or many times, in an exact order.
5. Other mitmproxy tools (mitmweb) still see all traffic of the same process.

## 2. Requirement cross-check

| Requirement | Verdict |
|---|---|
| sim_proxy is an addon of one mitmproxy; mitmweb still sees everything | Holds. sim_proxy is an addon in the same process. A response set in the `request` hook still fires `responseheaders` and `response` (`mitmproxy/proxy/layers/http/__init__.py`, around lines 380-388 and 511), so mocked flows are seen by every other addon. Identity, mocking and logging are separate addons. |
| Traffic log must cover all traffic, not only mocked | Holds. The `SessionLog` addon (loaded last) writes every non-`off` flow, with bodies, to the simulator log. |
| Trace reader per UDID, streaming | Holds. The tester reads the simulator log file directly (append-only ndjson; section 6b). |
| Throttling / delay / hang / fail "like upstream" | Premise wrong: upstream mitmproxy has no throttle, delay or hang feature. It only offers `flow.kill()` and sleeping inside a hook. We build these. |
| Narrow a rule beyond its endpoint | One optional mitmproxy `filter` string (section 4). |
| New sequencing semantics (flow / loop) | Holds. The proxy still needs an internal cursor; only assertion counters live in the reader. |
| One structure for header + body of a mock | Upstream has no hand-editable equivalent: `map_local` serves a file body as 200; `server_replay` replays saved flows by request hash and pops them. We keep our own JSON. |
| Rule library reusable across UDIDs | Holds. Shared library + per-UDID manifest. |

Upstream facts checked in the source (`learn-repo/mitmproxy` at tag v12.3.1, the same version as the installed cask): built-in options are `map_local`, `map_remote`, `block_list`, `modify_headers`, `modify_body`, `server_replay*`; all are global (no per-client scoping) and none can express delay, hang or loops.

## 3. Decisions (from the interview)

- **Rule = endpoint + optional filter + mock response.**
- **Two layers.** Static rules are plain response mocking (always the same answer, no state, like any proxy server). **Script mode** is a separate layer ON TOP of them: an ordered progression where each hit moves a pointer forward.
- **Script** = ordered `steps[]`. A step is a **rule step** (one mock, inline or a library reference), a **set step** or a **loop step**. `flow` and `loop` are no longer script kinds: a loop is a step inside a script.
- **Progression.** Only a hit that matches what the pointer expects answers (with that mock) and advances the pointer. A hit to an endpoint that appears somewhere in the script but is not expected at the pointer is a **violation**: not mocked (goes to the real server, static rules are skipped for it too: the script owns that endpoint), pointer stays, and the exchange is recorded with `sim.violation`. Endpoints not in the script at all are ignored by the script (analytics never fail a script). The same endpoint may appear in several steps (an occurrence list); use a `passthrough` rule step as an ordering gate.
- **Set step** `{"set": {"rules": [{"rule": <ref|inline>, "times": n}, ...]}}`: once reached the app may call any rule of the set in any order, each up to its own `times` (default 1). The step is done when every rule is used up; a hit beyond a rule's `times` is a violation. Rules in one set must be unique (same endpoint AND same filter, also through references): otherwise a load error.
- **Loop step** `{"loop": {"times": n?, "steps": [rule or set steps]}}`: repeats the body `times` times, forever when `times` is omitted; no nested loops; set counts reset every pass.
- **Watch** = top-level `"watch": [<library ref | inline {name?, endpoint, filter?}>, ...]` of a script, next to `steps` (NOT a steps entry): "during this flow, API X may also be called at any time". Script mode only proxies and logs, no business logic: a watch never answers, advances, blocks or flags (no violation), the request flows on to the next layer, and an inline watch needs no `response`. While the script is listed and unfinished (mock mode) a matching request is tagged `sim.watched = [{script, rule}]`; the tester queries the log itself (per exchange, or after some time). Watch and steps are EXCLUSIVE: a watch whose endpoint (method, host, path; filter ignored) is also used by any step rule is a load error, and at runtime a request matching a step rule is never tagged. Duplicate watches (same endpoint and filter, or the same reference) = load error.
- **Filter in script mode.** Ownership (what counts as out of order), set counting and watch tagging use the rule's full match, endpoint AND filter, exactly as they used the old typed `match`: a request to a script's endpoint that does not satisfy a step's `filter` is not owned by that step. So the filter test is injected into the engine and evaluated in the decision, in the violation check and in watch tagging, all on the live flow; only the load-time watch/step exclusivity compares the endpoint alone.
- **Layering.** The manifest keeps `mode` off/observe/mock and may list both `scripts` and `rules`: scripts are tried first, then static rules, then passthrough. After the last step a script is finished: it owns nothing and counts no violations.
- The proxy only serves and annotates; the tester owns assertions and failures (it reads `sim.violation`).
- **Violations: exactly two kinds, each its own data** (`sim_proxy/violations.py`). `out_of_order`: a call to an endpoint the script owns while the pointer expected something else (carries `position`, `call`, `expected[]`). `set_count_exceeded`: a set rule called more often than its `times`, also after its set already completed, until the next step is answered (carries `position`, `call`, `rule`, `allowed`, `observed`). Loops are not judged by count: the same endpoint may legitimately sit in and out of a loop, so how many passes happen is undecidable; only the ORDER inside the loop body is enforced, and a different API called there is simply out of order. Missing calls are not a violation (an unfinished script is not over, a finished one has had every call).
- **Report.** When a script finishes (or is abandoned) the proxy appends a `kind: "report"` line to the simulator log (section 6b): `{script, udid, generation, status: "finished" | "abandoned", passed, startedAt, endedAt, finishedAt, answeredCalls, violationCounts, violations[]}`, name `<script>.g<generation>.<endedAtMs>` (`<script>` is the script name with characters outside `[A-Za-z0-9._-]` replaced by `-`). `answeredCalls` is a list of references `{seq, flowId, step, rule}` to the exchange lines of the same file, never copies of the calls. There are no `reports/*.json` files. A violation is logged in the run of every script that owns the endpoint and that no other script answered. A forever loop never finishes, so it writes no finished report; its violations are still in the exchange lines' `sim.violation`, and a run abandoned by re-arming writes an `abandoned` report. Still log-only: the report decides nothing, the tester reads it.
- Hit counters are not a sim_proxy feature: a reader derives counts from the simulator log.
- Rule storage: shared library + per-UDID manifest. Re-arming = writing the manifest (or `sim.arm`), or pointing a step at another rule file.
- Per-UDID modes: `off` / `observe` / `mock`.

## 4. Data model

### Rule (one JSON file, `library/rules/<name>.json`)

```jsonc
{
  "name": "cart page 2",
  "endpoint": { "method": "POST", "host": "api.example.com", "path": "/cart" },   // or "path_regex"
  "filter": "~u page=2 & ~hq \"X-Channel: ios\"",  // optional; mitmproxy filter syntax (flowfilter.parse), evaluated on the live flow
  "response": {
    "kind": "respond",                          // respond | passthrough | hang | drop | refuse
    "status": 200,
    "headers": { "Content-Type": "application/json" },
    "body": { "json": { "items": [] } },        // or { "text": "..." } or { "file": "x.json" }  (relative to library/bodies)
    "delay_ms": 800
  }
}
```

Keys: `name`, `endpoint`, optional `filter`, `response`. The `endpoint` stays structured because scripts compare it (ownership, set uniqueness, watch/step exclusivity) and labels and the converter use it. An invalid `filter` is a load error for that rule only, reported in the configuration log (`rule-load-failed`) and in `sim.status` `errors`. The filter is parsed at load through an injected factory (`flowfilter.parse` in the addon); a rule with a `filter` fails to load when no factory is supplied. `refuse` rules reject `filter`; the old `match` key is an unknown key.

Response kinds:

| kind | effect |
|---|---|
| `respond` | serve status, headers, body. A 4xx/5xx status is the "HTTP error" case. |
| `passthrough` | forward to the real server unchanged (after `delay_ms` if set). |
| `hang` | never answer. The hook is NOT cancelled when the client leaves, so it waits on an event set by `client_disconnected`, or until `max_hold_ms` (default 120000, at most 600000), then calls `flow.kill()`. |
| `drop` | `flow.kill()`: connection lost after the request was accepted. |
| `refuse` | fail the HTTPS CONNECT stage (`http_connect` hook). Host-level only: a per-endpoint refusal is impossible because the connection is already accepted by then. Only `endpoint.host` may be set, there is no `filter`, and it is valid only as a standalone rule, not as a script step. |

`delay_ms` applies to every kind. Bandwidth throttling is approximated as a delay of `body bytes / bytes per second` for mocked responses; true per-byte throttling of real traffic is out of scope for v1.

### Script (`library/scripts/<name>.json`)

```jsonc
{ "name": "checkout",
  "steps": [ { "rule": "rules/cart.json" },                       // rule step: a library reference ...
             { "endpoint": {...}, "response": {...} },             // ... or an inline rule
             { "set":  { "rules": [ { "rule": "rules/banner.json", "times": 2 },        // any order, each up to `times`
                                    { "rule": { "endpoint": {...}, "response": {...} } } ] } },
             { "loop": { "times": 3,                               // omit = forever
                         "steps": [ { "rule": "rules/poll-a.json" }, { "rule": "rules/poll-b.json" } ] } } ],
  "watch": [ { "name": "profile-seen", "endpoint": { "path": "/profile" } } ] }       // may be called any time; only tagged, never a step
```

### Manifest (`udid/<UDID>/manifest.json`)

```jsonc
{ "mode": "mock",                                 // off | observe | mock (required)
  "generation": 3,                                // bump to restart pointers when re-arming the same script
  "rules":    { "rules/profile-empty.json": { "enabled": true } },   // keyed by library reference, in order; enabled defaults to true
  "scripts":  { "scripts/home-retry.json": { "executionLock": "locks/home-retry.lock",   // required: relative to the data root
                                             "executionTimeoutMs": 120000 } } }         // optional: default SIM_SCRIPT_EXECUTION_TIMEOUT_MS
```

A UDID without a manifest defaults to `observe`. The manifest is the ONLY per-simulator state file: `applied.json` is retired. A legacy manifest (array-valued `scripts`/`rules`, or `sequences`/`disabled`) is invalid with a clear message and is never migrated by the code.

**Uniqueness per simulator.** No two rules with the same address may be applied to the same simulator: two standalone references in one manifest (the same reference twice included) whose rules have the same `signature` (the canonical endpoint AND the filter string: same method/host/path or `path_regex`, same filter) are a load error, because the first match would always win and the second could never answer. The later reference is reported as a load error in the configuration log (`rule-load-failed`) and in `sim.status` `errors` (`rules/b.json: duplicate rule: same endpoint and filter as rules/a.json (GET api.example.com/cart, filter '...')`) and is not active; the earlier one stays. A rule with `"enabled": false` still counts (otherwise enabling it later would break the manifest). The same endpoint with a DIFFERENT filter (or one with and one without a filter) is allowed: that is what filters are for. The same check applies inside `data/global.json` (references and inline rules). The tiers do not conflict with each other: a global rule may share an address with a standalone or script rule (the simulator's own rule answers first). The library itself may hold any number of rules with the same signature; only applying them to one simulator is checked. Scripts already reject a duplicate inside a set or a duplicate watch the same way.

`enabled` is optional and defaults to true. A rule with `"enabled": false` lives in the manifest's `rules` object and never in the shared library rule file, which other simulators use. It is still loaded (a load error is still reported), but `Engine.decide` and `refusing_rule_for_host` skip it, and being a standalone rule it takes no part in script ownership or violations. Scripts cannot be disabled. Edit the flag in the manifest; `sim.mode` keeps it.

Each script entry names the lock its run holds (`executionLock`, required, relative to the data root, no `..`, no leading `/`) and how long the run may hold it (`executionTimeoutMs`, optional, default `SIM_SCRIPT_EXECUTION_TIMEOUT_MS`, else 300000 ms). The proxy creates the lock when the run starts, removes it when the run finishes, adopts a fresh leftover at start and abandons a run (writing the abandoned report) when the lock outlives its timeout.

### Layout

```
data/library/{rules,scripts,bodies}/
data/udid/<UDID>/manifest.json
data/global.json                     global tier: {"rules": [<library reference or inline rule>]}, applied to every `mock` simulator after its own scripts and rules
data/logs/<UDID>/log.ndjson          the configuration log: arming, load errors and script-lock events (section 6e); proxy-global events in data/logs/proxy.ndjson
data/locks/<name>.lock               a running script's execution lock (section 6e)
<SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson     the simulator log (defaults: data/session/<UDID>/session.ndjson): transient, exchange lines WITH bodies and report lines; removed on proxy start, on an empty flow store and by `sim.session.clear` (section 6b)
```

## 5. Runtime semantics

Per request, in a mock-mode simulator:

0. mitmproxy's own options first. `allow_hosts` and `ignore_hosts` act in `NextLayer` before any addon, so sim_proxy never sees those connections. A request matched by mitmproxy's `block_list` is left alone: the `Mock` addon reads the live parsed `BlockList.items` (never a copy of its own) and answers nothing, so `BlockList` returns the configured status. Option `sim_proxy_respect_block_list` (default on) turns this off; there is no sim_proxy-side host allow or block list, so the proxy configuration cannot drift.
1. Scripts (manifest order): a hit matching an expectation of the pointer is served and the pointer advances; a hit to a script-owned endpoint that is not expected is a violation, `out_of_order` or `set_count_exceeded` (unmocked, recorded in the traffic annotation and in the script's run, nothing else answers it); the script's last answered step writes its report. Finished scripts are skipped.
2. Standalone rules (manifest order); the first match is served, no state. No two of them have the same endpoint and filter (section 4, uniqueness per simulator), so the order only matters between overlapping but different rules, for example one with a filter and one without.
3. Passthrough.

- The pointer expects one rule (rule step), the rules of a set that still have `times` left, or the current inner step of a loop. A script hit records `sim.rule`, `sim.script`, `sim.step` (top-level index) and, inside a loop, `sim.iteration` and `sim.inner`; a standalone hit records `sim.rule`. A violation records `sim.script`, `sim.step` and `sim.violation = {script, kind: "out_of_order", expected: ["GET /a", ...]}` or `{script, kind: "set_count_exceeded", rule, allowed, observed}`.
- Watches: `sim.watched` is computed before the decision and never changes it. Only scripts that are listed, not finished, in a `mock`-mode simulator watch. Watches are not owned endpoints, so a watched hit out of turn is never a violation; requests matching a step rule are not tagged (exclusive).
- The match and the pointer move happen with no `await` in between, so concurrent requests cannot advance a step twice.
- Pointers are kept in memory per (UDID, script). They reset when the script's JSON content or the manifest `generation` changes, or when a script is unlisted and listed again. Editing a rule file does NOT reset a cursor; it applies on the next hit.
- Files are re-read when their (`mtime_ns`, size) stamp changes. The Identity addon writes a `manifest-loaded {udid, generation, errors}` line to the configuration log from a background task (every 0.25 s) when the loaded arming changes, so a tester can confirm arming without waiting for traffic; script locks are reconciled about once a second.

## 6. Architecture

One mitmdump process, package `sim_proxy/`, three addon classes (Identity, Mock, SessionLog), two entry scripts (so the log writer runs after every other `-s` script and logs the response they leave):

```
simulator ─► system proxy ─► mitmdump ─► [Identity] ─► [Mock] ─► ...other -s scripts... ─► [SessionLog] ─► internet
                                             │           │                                     │
                                    tags UDID + mode   rules/scripts/faults          simulator log file
```

### Request lifecycle: how traffic is proxied

The simulator needs no per-device configuration: it follows the Mac's system proxy, so every simulator (and every other app on the Mac) connects to the same listen port. What happens to one request:

1. **Connect.** The app's `URLSession` opens a TCP connection to the proxy. For HTTPS it sends `CONNECT host:443` first.
2. **Attribution.** The first hook that needs it asks `SimProxyState.simulator_for` which simulator the connection belongs to (`lsof` on the client's source port, then up the process tree to `launchd_sim`; see the next section). The answer is cached for the life of the connection.
3. **Refuse (`http_connect`).** If a `refuse` rule of that simulator names the host, the CONNECT is killed here, after the rule's `delay_ms`. This is the only place a connection-level refusal is possible.
4. **Decrypt or tunnel (`tls_clienthello`).** A client that is not a simulator, or a simulator in `off` mode, is tunnelled as raw TCP (`data.ignore_connection`): no certificate is forged, nothing is mocked or logged, and the proxy sees only the CONNECT. With `sim_proxy_unknown_policy=block` everything is decrypted instead so step 6 can answer 403. Otherwise mitmproxy terminates TLS with its own CA, which the simulator was told to trust.
5. **Tag (`requestheaders`, falling back to `request`).** `Identity` writes `simulator_udid`, `sim_mode` and `sim_generation` (from that simulator's manifest) into `flow.metadata`, so built-in options and `~meta` filters can already see them.
6. **Decide (`request`, `Mock`, `mock` mode only).** If mitmproxy's own `block_list` matches and `sim_proxy_respect_block_list` is on, `Mock` stays out of the way. Otherwise the engine answers in the order of section 5: the simulator's scripts (pointer step or violation), its standalone rules, the global tier `data/global.json`, then passthrough. A rule hit sets `flow.response`, applying `delay_ms`, `hang` or `drop` first. A non-simulator client under `block` gets 403 here. `observe` mode skips this step.
7. **Upstream.** With no `flow.response`, mitmproxy sends the request to the real server and receives the real response. A mocked flow never reaches it but still fires `responseheaders` and `response`, so every other addon sees it.
8. **Log (`response`, or `error`).** `SessionLog` appends one `exchange` line, with bodies, to the simulator's log file (for every non-`off` flow, mocked or not); a finished or abandoned script also writes its `report` line right after.
9. **Return.** mitmproxy re-encrypts the response and sends it to the app over the same connection. `client_disconnected` drops the cached attribution and wakes any `hang` still waiting.

| Hook | Addon | Role |
|---|---|---|
| `tls_clienthello` | Identity | decrypt this connection, or tunnel it raw |
| `http_connect` | Identity | kill the CONNECT for a `refuse` rule |
| `requestheaders` | Identity, SessionLog | tag the flow; SessionLog resets its per-flow markers for replays |
| `request` | Identity (fallback tag, 403 for non-simulators under `block`), Mock | the decision |
| `response` / `error` | SessionLog | write the exchange (and report) line |
| `client_disconnected` | Identity | drop the cached attribution, wake `hang`s |

### Simulator attribution: what makes it per simulator

**One proxy, many simulators, and nothing in the simulators is configured per device.** Every simulator follows the Mac's system proxy and so connects to the same `127.0.0.1` port. The proxy tells them apart by asking the operating system who owns each connection. This is the one mechanism the whole per-simulator behaviour (manifest, rules, scripts, modes, logs) hangs on, and it lives in two places:

| Where | What it does |
|---|---|
| `sim_proxy/identification.py` | The lookup itself, in two steps. `find_client_process_id(client_port, proxy_port)` runs `lsof -nP -Fpn -iTCP:<client source port>` and returns the PID whose local port is the connection's source port and whose remote end is the proxy port. `find_simulator_udid(pid)` then walks the process tree upwards (`ps eww -o command= -p <pid>`, then `ps -o ppid=`, at most 12 hops, 3 s timeout per call) until a command line or environment contains the simulator's UDID: `SIMULATOR_UDID=<udid>` (apps started with `simctl launch`), `CoreSimulator/Devices/<udid>/` (the simulator's `launchd_sim`) or `SimDevice.<udid>` (`XPC_SERVICE_NAME`). No match means "not a simulator". |
| `sim_proxy/addons.py`, `SimProxyState.simulator_for(client)` | Runs that lookup off the event loop (`asyncio.to_thread`) once per client connection and caches the answer in `_simulator_by_connection[client.id]` (dropped in `client_disconnected`), so a connection costs about three short `lsof`/`ps` calls however many requests it carries. `Identity` then calls it from `tls_clienthello`, `http_connect` and `requestheaders`/`request` (`_tag`). |

Everything per simulator follows from the UDID that `_tag` writes into `flow.metadata["simulator_udid"]` (with `sim_mode` and `sim_generation` from that simulator's manifest):

- `Engine.decide(simulator_udid, ...)` picks that simulator's own scripts, standalone rules and run state (section 5); two simulators with different manifests get different answers from the same endpoint.
- `tls_clienthello` decrypts only connections that belong to a simulator whose mode is not `off`; everything else is tunnelled raw.
- `http_connect` applies a `refuse` rule only for the owning simulator.
- `SessionLog` writes the flow to `<SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson`.

Why walk the tree: the connecting process is often a system daemon (`nsurlsessiond`, WebKit networking) that has no `SIMULATOR_UDID` of its own but still sits under the right `launchd_sim`. Limits: it works only for clients on the same Mac (it needs `lsof` and `ps` to see the process), a connection is attributed once, and a process that cannot be traced to a simulator is handled by `sim_proxy_unknown_policy`.

- **Identity**: client source port to PID (`lsof`) to `launchd_sim` to UDID, then reads the manifest and sets `flow.metadata["simulator_udid"]` and the mode (in its `request` hook). In `off` mode, `tls_clienthello` tunnels the connection raw (not decrypted; mitmweb sees only CONNECT); plain HTTP in `off` mode is neither mocked nor recorded. The mode is read per request, but the TLS decision is made at connect time, so a switch from `off` only affects new connections.
- **Mock**: acts only in `mock` mode; precedence in section 5.
- **SessionLog** (`session.py`; replaces the old Recorder and its `traffic.ndjson`): needs both a `response` hook and an `error` hook (a killed or failed flow has no response). Appends one `exchange` line, WITH request and response bodies, to the simulator log for every non-`off` flow, mocked or not (section 6b has every field). It runs last only among the `-s` scripts: mitmproxy's own `modify_body` and interception edits in the `response` hook come after it.
- Non-simulator traffic follows the option `sim_proxy_unknown_policy`: `passthrough` (default, raw tunnel) or `block` (403; with `block` every TLS connection is decrypted).
- The proxy's own host configuration is the single source of truth. `allow_hosts`/`ignore_hosts` are applied by `NextLayer` before any addon (those connections never reach sim_proxy), and `Mock` never answers a request that mitmproxy's `block_list` matches: it reads the live parsed `BlockList.items` and leaves the request to the `BlockList` addon (`sim_proxy_respect_block_list`, default on). sim_proxy keeps no host allow or block list of its own.

### 6a. Runs, reports, the simulator log and the `sim.*` commands

**Runs.** A run is (UDID, script, generation) kept in memory; a proxy restart loses it and the cursor starts at step 1. `sim.run.status` derives one of four states: `running` (script listed, simulator in `mock` mode, last step not reached), `finished`, `abandoned` (ended early: `sim.run.abandon`, or `sim.arm` bumped the generation, or the script was dropped from the manifest; an abandoned script owns nothing, answers nothing and watches nothing) and `not-armed` (simulator not in `mock` mode, or script not listed). A manifest rewritten by hand with the same generation starts no new run.

**Reports.**

| | finished | abandoned |
|---|---|---|
| when | the last step was answered | the run was ended early |
| `kind: "report"` line in the simulator log | yes | yes (`status: "abandoned"`, `passed: false`: a reader that only checks `violations` must also check `status`) |
| `passed` | no violations | always `false` |
| extra fields | | `position` {step, iteration?, inner?}, `expectedNext` (endpoint labels) |

Name: `<script>.g<generation>.<endedAtMs>`. A violation carries the `flowId` of the offending call.

**The simulator log** is one transient ndjson file per simulator with the exchange lines (bodies included) and the report lines; section 6b is its final format. `SessionLog` must be loaded (it is in `sim_proxy_recorder.py`) for finished reports to reach the store; a finished script's report is queued while its last call is decided and written right after that call's exchange line (or after its `error`), an abandon writes at once. Replays: `SessionLog.requestheaders` resets its own marker and `sim_decision`, `sim_watched`, `sim_mock_served`, so a replay is decided and logged as a new exchange line (same `flowId`, higher `seq`, `isReplay: true`). Reads (`sim.traffic`) use an in-memory byte-offset index; the report lines are also kept in memory.

**Commands** (callable from the mitmproxy console, or over mitmweb `POST /commands/<name>` with a JSON `{"arguments": [...]}`; every argument is a string and `""` omits an optional one; every return is `json.dumps(...)`; a failure is `{"error": ...}`; `udid` must match `^[0-9A-Fa-f-]{36}$`):

| Command | Arguments | Behaviour |
|---|---|---|
| `sim.status` | `udid?` | `{simulators: [{udid, mode, generation, scripts, rules, ruleStates, errors, runs}], global}`; `generation`, `scripts`, `rules`, `ruleStates` and `errors` come from the engine's in-memory loaded arming (the manifest is the source of truth), `ruleStates` = `[{reference, name, enabled}]` in manifest order (`enabled: false` for a `"enabled": false` manifest entry) |
| `sim.simulators` | | manifests plus UDIDs seen this process |
| `sim.rule.list/read/write/delete`, `sim.script.list/read/write/delete` | `reference`, `json_text` | only `rules/...json` (rules) or `scripts/...json` (scripts) under the library, no absolute path or `..`; writes are validated (filter through `flowfilter.parse`, script steps and referenced rules) and atomic; delete is refused naming the manifests, `global.json` or scripts that reference it |
| `sim.arm` | `udid, manifest_json` | validates the keyed manifest and every reference, writes it atomically with generation + 1 (an input `generation` is ignored), abandons runs still `running` under the old arming; returns `{generation, manifest, errors, abandoned: [report names]}` |
| `sim.mode` | `udid, mode` | keeps generation and the rest of the manifest |
| `sim.global.read`, `sim.global.write` | `json_text` | read or replace `data/global.json` |
| `sim.traffic` | `udid, since_seq?, limit?` | the exchange lines only, LEAN (no headers, no bodies: `request` keeps `method` and `url`, `response` keeps `status`; bodies are in the file), default 50, max 500, returns `{lines, lastSeq}` |
| `sim.report.list`, `sim.report.read` | `udid, script?` / `udid, name` | the report lines, newest first |
| `sim.run.status`, `sim.run.abandon` | `udid, script` | `script` is the name or the library reference; `reportName` appears once the report line is written; abandoning a finished or abandoned run returns its report, a not-armed script is an error |
| `sim.session.clear` | | deletes the simulator log files and restarts `seq` at 1 |

Commands run on the proxy's event loop and never sleep or wait; a client waits by polling `sim.run.status`.

### 6b. The simulator log

Format. A reader implements itself from this section.

**Where.** One transient ndjson file per simulator, WITH request and response bodies:

```
<SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson
```

- `SIM_LOG_PARENT_DIR`: absolute directory. Default (unset or empty): `<data root>/session` (`data/session`, or `$SIM_PROXY_DATA_ROOT/session`). A relative value is a configuration error.
- `SIM_LOG_FILENAME`: file name WITHOUT extension (`.ndjson` is always appended), `[A-Za-z0-9._-]+`, not only dots. Default (unset or empty): `session`.
- Both come from the environment of the `mitmdump` process. Python resolves the path in ONE function (`sim_proxy/log_location.py`).
- `<UDID>` is the simulator UDID in the case the proxy saw it (upper case from CoreSimulator). The directory and the file are created by the first line written; the file has mode 0600 (bodies are in it).
- The manifest at `<data root>/udid/<UDID>/manifest.json` is the single source of truth. The configuration log is a SEPARATE file (`<data root>/logs/<UDID>/log.ndjson`, section 6e), not part of this one.

**Lifetime.** The file is deleted (and its `<UDID>` directory removed when it is empty) when the proxy (mitmweb) starts, when the mitmweb flow list is cleared (`view.clear`, any `sig_store_refresh` that leaves the flow store empty) and by the command `sim.session.clear`. `seq` then starts again at 1. It is never rotated. Under `mitmdump` (no flow list) only start and `sim.session.clear` delete it.

**Lines.** UTF-8, one JSON object per line, compact (no spaces), terminated by `\n`, append-only. Every line has `kind` (`"exchange"` | `"report"`) and `seq`. `seq` is ONE counter per UDID per proxy process, starting at 1, shared by both kinds, assigned when the line is written, so the file is always in ascending `seq` order with no gaps. Every line also has `schemaVersion`, an integer (1 today) that versions THIS line format (`SESSION_LOG_SCHEMA_VERSION` in `session.py`; key order `kind`, `schemaVersion`, `seq`). The format may grow inside one version (new optional fields, new kinds: readers ignore what they do not know); a reader that meets a HIGHER integer than it understands must fail with a clear "upgrade the reader" error, and a line without `schemaVersion` (a log written before the field existed) is tolerated.

**Concurrency.** The proxy writes each line with a single `write` of the whole line plus `\n` (nothing buffered, nothing to flush). A reader that tails the file may see a trailing partial line only while a write is in progress: ignore everything after the last `\n` and read it again next time. Never delete, truncate or write the file from the reader. When the file disappears, becomes shorter than the byte offset you have read, or a `seq` is lower than the last one you saw, the log was cleared: start again from offset 0 and treat what you hold as stale. Unknown `kind` values and unknown fields must be ignored (the format may grow).

#### `kind: "exchange"` (one per completed flow outcome)

One line is written for every flow of a simulator whose mode is not `off`: when its response is complete, or when it fails (`failure`). Mocked and passthrough flows alike. A replay (mitmproxy "replay") re-sends the same flow: it gives ANOTHER exchange line with the same `flowId`, a higher `seq` and `isReplay: true` (and is decided again: a new `sim` annotation). A flat record of the exchange, plus the proxy's own fields:

| Field | Type | Meaning |
|---|---|---|
| `kind` | `"exchange"` | |
| `schemaVersion` | integer | the line format version (above), 1 today |
| `seq` | integer | line counter (above) |
| `flowId` | string | the mitmproxy flow id; the same id mitmweb shows (`/flows/<flowId>`), `report.answeredCalls[].flowId` refers to it |
| `id` | string | always equal to `flowId` (kept so a reader can use either name) |
| `endpointKey` | string | `"<METHOD> <path>"`, the path WITHOUT the query string, as received (`GET /home`) |
| `startedAt` | number | epoch seconds, request start |
| `endedAt` | number, optional | epoch seconds, response complete or failure time; absent when unknown |
| `durationMs` | number, optional | `endedAt - startedAt` in milliseconds (1 decimal); present with `endedAt` |
| `request` | object | `{method, url, headers, bodyText, bodyTruncated}` |
| `response` | object, optional | `{status, headers, bodyText, bodyTruncated}`; absent when the flow failed before a response |
| `failure` | object, optional | `{kind: "killed" \| "clientDisconnected" \| "error", message}`; present when the flow errored (a mocked `kill` is `killed`; a client that gave up is `clientDisconnected`) |
| `isMockServed` | boolean | a mock rule (script step or standalone rule) answered, nothing went upstream |
| `isReplay` | boolean | this line is the replay of an earlier flow |
| `sim` | object | the simulator annotation (below) |

`request.url` is the full URL (host, path, query). `headers` is an object of name to value; repeated headers are joined with `", "`; the values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key` and `X-Auth-Token` (any case) are replaced by `"<redacted>"`. `bodyText` is the body after mitmproxy's content decoding (gzip, br, deflate), as UTF-8 text, cut at 256 KiB (`bodyTruncated: true`); it is `null` when the body is empty or is not valid UTF-8 (also when the cut splits a multibyte character). Binary bodies are therefore not in the file.

`sim` (the annotation, every key optional except `mode`):

| Key | Meaning |
|---|---|
| `mode` | `"observe"` \| `"mock"` (`off` flows are never logged) |
| `generation` | the manifest generation in force when the call was decided |
| `rule` | the rule that answered (script step, set entry or standalone rule) |
| `script`, `step` | the script and its top-level step index that answered or was violated |
| `iteration`, `inner` | position inside a `loop` step |
| `violation` | `{script, kind: "out_of_order", expected: ["GET /a", ...]}` or `{script, kind: "set_count_exceeded", rule, allowed, observed}`: this call broke a script (it was NOT mocked) |
| `watched` | `[{script, rule}]`: matched a `watch` rule of a script (tag only, upstream answered) |

#### `kind: "report"` (one per finished or abandoned script run)

| Field | Type | Meaning |
|---|---|---|
| `kind`, `schemaVersion`, `seq` | | as above |
| `name` | string | `<script>.g<generation>.<endedAtMs>` (the name `sim.report.read` takes) |
| `script` | string | script name |
| `udid` | string | the simulator |
| `generation` | integer | manifest generation of the run |
| `status` | `"finished"` \| `"abandoned"` | finished: the last step was answered; abandoned: ended early (`sim.run.abandon`, re-arm with a new generation, or the script dropped from the manifest) |
| `passed` | boolean | `status == "finished"` and no violations (an abandoned run never passed) |
| `startedAt` | number | epoch seconds of the first call the script answered or flagged |
| `endedAt` | number | epoch seconds the run ended |
| `finishedAt` | number | always equal to `endedAt` |
| `answeredCalls` | array | the calls the script answered, in order, as REFERENCES to exchange lines: `{seq, flowId, step, rule, iteration?, inner?}`; `seq` is the latest exchange line of that flow (null when none was written) |
| `violationCounts` | object | kind to count (`{"out_of_order": 1}`), `{}` when clean |
| `violations` | array | each `{kind, position, call, host, observedAt, flowId?, expected}` for `out_of_order`, or `{kind, position, call, host, observedAt, flowId?, rule, allowed, observed}` for `set_count_exceeded`; `position` is `{step, iteration?, inner?}` |
| `position` | object, abandoned only | where the pointer stood (`{step, iteration?, inner?}`) |
| `expectedNext` | array of strings, abandoned only | the endpoint labels the pointer would have answered next |

A finished script's report line is written right AFTER the exchange line of the call that finished it (so `answeredCalls[].seq` always points backwards); an abandon writes at once. The reader decides what a report means: an abandoned report has `passed: false`, a finished one is judged by `passed` and `violations`. `answeredCalls` was an integer count in the old `reports/*.json`; it is now an array (use its length).

**Replays and re-arming.** A new `generation` starts a new run: its report has the new generation; the old run, if unfinished, gets its own `abandoned` line at the re-arm. `endedAt`/`finishedAt` are epoch seconds like `startedAt`, so a reader can filter with `sinceEpochSeconds`.

**Reading it.** Python: `SessionStore.read_exchanges` (used by `sim.traffic`, which returns the exchange lines WITHOUT headers and bodies: `request` keeps `method` and `url`, `response` keeps `status`; bodies are in the file). Any other reader: open the file directly from disk, `JSON.parse` / `json.loads` each line, skip a trailing partial line, keep `kind == "exchange"` for the trace and `kind == "report"` for reports. No proxy API is needed.

### 6e. Configuration log and script execution locks

**Configuration log** (`sim_proxy/config_log.py`, standard library only). One NDJSON file per simulator, `<data root>/logs/<UDID>/log.ndjson`, and one proxy-global file `<data root>/logs/proxy.ndjson`.
Created on first write with mode 0600 and appended one line per event; writing never raises into the caller (a failure is logged).
Every line is one JSON object: required `time` (ISO 8601 UTC, `Z`), `level` (`info`|`warning`|`error`)
and `event`, optional `udid`, `reference`, `message`, `generation` and `errors` (`[{reference, message}]`). Events: `manifest-loaded`,
`manifest-invalid`, `rule-load-failed`, `script-load-failed`, `script-lock-created`, `script-lock-cleared`, `script-lock-timeout`,
`global-load-failed`. The Identity addon watches the loaded arming (every 0.25 s) and emits `manifest-loaded {udid, generation, errors}`
when it changes, then one line per load error; the manifest file says what was written, the log says what the running proxy actually loaded.

**Script execution locks** (`sim_proxy/script_locks.py`). Each manifest script entry names its lock (`executionLock`, relative to the data
root, required) and an optional timeout. When a run starts the proxy writes `<data root>/<executionLock>` (JSON `{udid, script,
generation, startedAt, timeoutMs}`, mode 0600) and removes it when the run finishes or is abandoned. A ~1 s background task reconciles:
a lock older than `executionTimeoutMs` (default `SIM_SCRIPT_EXECUTION_TIMEOUT_MS`, else 300000 ms) is cleared, the run is abandoned and
its abandoned report is written through `runs.py`/`reports.py`, with a `script-lock-timeout` line. At proxy start a stale lock is handled
the same way and a fresh one is adopted until it ages out.

## 7. Using it from a tester

- Arm a simulator by writing `data/udid/<UDID>/manifest.json` atomically (temp file + rename) or with `sim.arm` (validates, bumps `generation`, abandons runs of the old arming). Wait for the `manifest-loaded {udid, generation, errors}` line in the configuration log (section 6e) instead of polling.
- Read traffic from the simulator log file directly (section 6b), tailing it with the partial-line rules; keep a byte offset or the last `seq` as a marker.
- Ordering and count assertions ("call 1 was 500, call 2 was 200", "no call after the script finished") are reads of this stream; the reader owns them. The proxy only serves and annotates (`sim.violation`, `sim.watched`, report lines).
- Lifecycle: one owner starts and stops the proxy; per-test code never toggles the Mac system proxy.

## 8. Implementation

0. **Hook behaviour** on mitmproxy 12.3.1 was checked first: the `response` hook fires and metadata survives for a mocked flow; which error the client sees after `flow.kill()` from the `request` hook; failing a CONNECT; `hang` is cancelled when the client disconnects; `-s` load order.
1. **Pure engine (Python)**: rule, script pointer, stamp-based loader. No mitmproxy imports, unit-tested with `unittest`.
2. **Addons**: Identity, Mock, SessionLog (`addons.py`, `session.py`), two entry scripts, the manifest-loaded watcher and the script-lock task.
3. **Commands, runs and reports**: the `sim.*` commands, run tracking, finished and abandoned reports, the simulator log.
4. **Live verification**: `tests/live/live_check.sh` runs two booted simulators with different scripts (a `/home` 500-then-200 script, re-arm by `generation`) and checks the simulator log file.

### mitmproxy hook behaviour (12.3.1, checked with explicit `curl -x`)

- A response set in the `request` hook still fires `responseheaders` and `response`. `flow.metadata` set in the request hook survives to the `response` hook. Addons loaded later still get their `request` hook, with `flow.response` already set, and the recorder sees a header added by an addon loaded before it.
- `-s` scripts run their hooks in command-line order (front, then any other addon, then recorder).
- `flow.kill()` in the `request` hook: later addons' `request` hooks still run, then the `error` hook fires ("Connection killed."), and there is no `response` hook. Client: curl 52, empty reply.
- `http_connect` hook: `flow.kill()` gives curl 56 "Proxy CONNECT aborted"; setting a 502 response gives curl 56 "CONNECT tunnel failed, response 502". How an iOS `URLSession` reports either is untested.
- `await asyncio.sleep(1)` in the `request` hook delays the flow by 1 s, then it continues upstream.
- A hook awaiting `asyncio.sleep(20)` was NOT cancelled when the client gave up after 2 s. It ran to the end, then the flow errored with "Client disconnected." So a hang must be woken by `client_disconnected` or capped.

## 9. Assumptions to override if wrong

- A UDID without a manifest defaults to `observe`.
- Rule file edits take effect on the next hit and do not reset a cursor.
- `refuse` is host-level only; true bandwidth throttling is out of scope for v1.
- Rewriting a request and still forwarding it is not in v1.
- `sim_proxy_front.py` loads first and `sim_proxy_recorder.py` last among the `-s` scripts.
- An `endpoint` needs at least one of `host`, `path`, `path_regex` (no accidental catch-all); `path` and `path_regex` are mutually exclusive; `path_regex` is a full match; the path is compared without the query string, as received.
- Unknown keys anywhere in a rule, script or manifest are a load error (catches typos).
- A script is reset by a change of its own file's JSON content (whitespace-only edits do not count) or by a new manifest `generation`, and starts at step 1 when it is first listed.

## 10. Out of scope

Hit counters and assertion helpers inside sim_proxy; per-byte throttling of real traffic; endpoint-level connection refusal; partial rewriting of real responses.
