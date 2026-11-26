# sim-mock: per-simulator mocks through one central mitmproxy

One `mitmdump` on `127.0.0.1:8989` serves every booted iOS simulator. The addons in `sim_proxy/` work out which simulator each request
came from, answer from that simulator's own rules and scripts, and write one traffic log per simulator. The design is in `DESIGN.md`.

```
simulator app ─► macOS system proxy (127.0.0.1:8989) ─► mitmdump + sim_proxy addons ─► internet
                                                          │
   client source port ─lsof─► PID ─ps (walk up)─► launchd_sim ─► SimDevice UDID
                                                          │
                       data/udid/<UDID>/manifest.json ─► data/library/{rules,scripts,bodies}
```

## Prerequisites and pixi

The proxy itself needs only [mitmproxy](https://mitmproxy.org) (`brew install mitmproxy`, or the cask). The addons run inside mitmproxy's own Python and import only the standard library. [pixi](https://pixi.sh) manages the development environment for this project, which today is Python 3.12 for the unit tests (`pixi.toml`). mitmproxy is not part of it.

**Install pixi** (once per Mac):

```bash
brew install pixi                          # or: curl -fsSL https://pixi.sh/install.sh | sh
pixi --version                             # check it is on PATH (open a new shell after the script install)
```

**Use it in this project:**

```bash
pixi install                               # create .pixi/ with Python 3.12 from conda-forge, and write pixi.lock
pixi run test                              # the whole unit suite (same as python -m unittest discover -s tests -t .)
pixi run python -m unittest tests.test_engine   # one test module through the same environment
pixi shell                                 # a shell with the environment active (exit to leave)
pixi task list                             # the tasks defined in pixi.toml
```

* `.pixi/` is the local environment and is git-ignored; commit `pixi.lock` so everyone resolves the same versions.
* Platforms in `pixi.toml` are `osx-arm64` (macOS 15+) and `linux-64`; an Intel Mac needs `osx-64` added to `platforms`.
* To add a dependency: `pixi add <package>`; to add a task, put it under `[tasks]` in `pixi.toml`.
* pixi is optional: `python3 -m unittest discover -s tests -t .` works with any Python 3.9+.

## Run

```bash
mitmdump --listen-host 127.0.0.1 --listen-port 8989 \
  -s sim_proxy_front.py -s sim_proxy_recorder.py \
  --set sim_proxy_data_root=./data
```

`sim_proxy_front.py` (Identity + Mock + `sim.*` commands) loads first and `sim_proxy_recorder.py` (the log writer) last, so the log sees
the final response of every other `-s` script. Requires Python 3.9+ inside mitmproxy; the addons import only the standard library.

| Option | Default | Meaning |
| --- | --- | --- |
| `sim_proxy_data_root` | `./data` next to the code | directory with `library/`, `udid/`, `logs/`, `locks/` and the default log directory `session/` |
| `sim_proxy_unknown_policy` | `passthrough` | traffic that does not come from a simulator: `passthrough` (raw TCP tunnel, nothing decrypted) or `block` (403, TLS decrypted) |
| `sim_proxy_respect_block_list` | `true` | a request that mitmproxy's own `block_list` matches is left to that addon instead of being mocked |

## One-time setup per simulator and per Mac

```bash
# trust the mitmproxy root CA in ONE simulator's own trust store (undo: xcrun simctl keychain <udid> reset)
xcrun simctl keychain <udid> add-root-cert ~/.mitmproxy/mitmproxy-ca-cert.pem
# make simulators use the proxy (simulators follow the Mac's system proxy); undo with the `off` variants
networksetup -setwebproxy Wi-Fi 127.0.0.1 8989 && networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8989
networksetup -setwebproxystate Wi-Fi off && networksetup -setsecurewebproxystate Wi-Fi off
```

The CA is created by running mitmproxy once (`~/.mitmproxy`). Apps that pin certificates still reject it. Only simulator traffic is
decrypted: anything else that reaches the proxy is tunnelled raw, so the Mac needs no trusted CA.

## Data

```
data/library/rules/<name>.json      one rule: endpoint + optional mitmproxy filter + response
data/library/scripts/<name>.json    ordered steps (rule, set, loop) and an optional watch list
data/library/bodies/                body files referenced by rules
data/udid/<UDID>/manifest.json      the per-simulator arming: mode, generation, rules, scripts
data/global.json                    global tier, applied to every `mock` simulator after its own rules
data/logs/<UDID>/log.ndjson         configuration log (what was armed, load errors, script-lock events)
data/locks/<name>.lock              a running script's execution lock
```

Files are re-read when they change (no restart). Arm a simulator by writing its `manifest.json` (write a temp file and rename, so the
proxy never reads half a file); a UDID without a manifest is in `observe` mode. Formats: `DESIGN.md` section 4. Mocked responses carry
`X-Sim-Mock: <udid>:<rule name>`.

## The simulator log (SIM_LOG_PARENT_DIR, SIM_LOG_FILENAME)

One transient ndjson file per simulator, WITH request and response bodies and the script reports (lines `kind: "exchange"` and `kind: "report"`):

    <SIM_LOG_PARENT_DIR>/<UDID>/<SIM_LOG_FILENAME>.ndjson

| Env | Default (unset or empty) | Meaning |
| --- | --- | --- |
| `SIM_LOG_PARENT_DIR` | `<data root>/session` | ABSOLUTE parent directory (a relative path is refused) |
| `SIM_LOG_FILENAME` | `session` | file name without extension, `[A-Za-z0-9._-]+`; `.ndjson` is added |
| `SIM_SCRIPT_EXECUTION_TIMEOUT_MS` | `300000` | how long a script run may hold its lock before it is abandoned |

* Set them in the environment of the `mitmdump` process; the proxy resolves the path in one function (`sim_proxy/log_location.py`).
* Readers read the file directly from disk. The file (mode 0600, it holds bodies) is deleted when the proxy starts and by `sim.session.clear`; `seq` starts again at 1.
  Each line is one write, so a reader that tails the file only ever sees a partial last line while a write is in progress and ignores it.
* Every line kind and field: `DESIGN.md` section 6b.

## `sim.*` commands

The engine and library are exposed through mitmproxy's command registry (`sim.status`, `sim.arm`, `sim.mode`, `sim.rule.*`,
`sim.script.*`, `sim.global.*`, `sim.traffic`, `sim.report.*`, `sim.run.*`, `sim.session.clear`). They are listed by the mitmproxy
console and by mitmweb's `GET /commands`, if you run mitmweb instead of mitmdump. Reference: `DESIGN.md` section 6a.

## Tests

```bash
pixi run test                                   # unit tests, no mitmproxy needed (or: python3 -m unittest discover -s tests -t .)
bash tests/live/live_check.sh <udid> <udid>     # two booted simulators, real mitmdump, private port, no system proxy change
```
