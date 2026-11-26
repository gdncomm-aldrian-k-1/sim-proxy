#!/bin/bash
# Live check of sim_proxy with a real mitmdump and two BOOTED simulators. Not part of the unit tests.
# Uses explicit-proxy curl spawned inside each simulator on a private port, so the Mac's system proxy is never touched.
#   usage: live_check.sh <udid-one> <udid-two>
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIM_MOCK="$(cd "$HERE/../.." && pwd)"
SIMULATOR_ONE="${1:?udid one}"
SIMULATOR_TWO="${2:?udid two}"
PROXY_PORT=8995
UPSTREAM_PORT=8991
WORK="$(mktemp -d)"
DATA="$WORK/data"
# The simulator log (DESIGN.md "The simulator log"): one ndjson file per simulator, in a temp dir of this run; the proxy inherits both variables.
export SIM_LOG_PARENT_DIR="$WORK/logs"
export SIM_LOG_FILENAME=session
LOG_FILE_ONE="$SIM_LOG_PARENT_DIR/$SIMULATOR_ONE/$SIM_LOG_FILENAME.ndjson"
PROXY_URL="http://127.0.0.1:$PROXY_PORT"
UPSTREAM_URL="http://127.0.0.1:$UPSTREAM_PORT"
FAILURES=0

cleanup() {
  trap - EXIT
  [ -n "${MITM_PID:-}" ] && kill "$MITM_PID" 2>/dev/null
  [ -n "${UPSTREAM_PID:-}" ] && kill "$UPSTREAM_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK/www" "$DATA/library/rules" "$DATA/library/scripts" "$DATA/udid/$SIMULATOR_ONE" "$DATA/udid/$SIMULATOR_TWO"
printf 'UPSTREAM' > "$WORK/www/real"
python3 -I -m http.server "$UPSTREAM_PORT" --bind 127.0.0.1 --directory "$WORK/www" >/dev/null 2>&1 &
UPSTREAM_PID=$!

write_json() { cat > "$1"; }
write_json "$DATA/library/rules/home-500.json" <<'JSON'
{"name":"home-500","endpoint":{"method":"GET","path":"/home"},"response":{"status":500,"body":{"json":{"error":"first"}}}}
JSON
write_json "$DATA/library/rules/home-200.json" <<'JSON'
{"name":"home-200","endpoint":{"method":"GET","path":"/home"},"response":{"status":200,"body":{"json":{"ok":true}},"delay_ms":300}}
JSON
write_json "$DATA/library/rules/ping.json" <<'JSON'
{"name":"ping","endpoint":{"method":"GET","path":"/ping"},"filter":"~u \"ids=[^&]*b\"","response":{"status":200,"body":{"text":"PONG"}}}
JSON
write_json "$DATA/library/scripts/home.json" <<'JSON'
{"name":"home","steps":[{"rule":"rules/home-500.json"},{"rule":"rules/home-200.json"}]}
JSON
write_json "$DATA/library/scripts/poll.json" <<'JSON'
{"name":"poll","steps":[{"loop":{"steps":[
 {"endpoint":{"path":"/poll"},"response":{"status":200,"body":{"text":"A"}}},
 {"endpoint":{"path":"/poll"},"response":{"status":200,"body":{"text":"B"}}}]}}]}
JSON
write_json "$DATA/library/scripts/pay.json" <<'JSON'
{"name":"pay","steps":[
 {"endpoint":{"path":"/cart"},"response":{"status":200,"body":{"text":"CART"}}},
 {"set":{"rules":[
   {"rule":{"endpoint":{"path":"/pay"},"response":{"status":200,"body":{"text":"PAY"}}},"times":2},
   {"rule":{"endpoint":{"path":"/note"},"response":{"status":200,"body":{"text":"NOTE"}}}}]}}],
 "watch":[{"name":"real-seen","endpoint":{"path":"/real"}}]}
JSON
write_json "$DATA/library/rules/hang.json" <<'JSON'
{"name":"hang","endpoint":{"path":"/hang"},"response":{"kind":"hang","max_hold_ms":4000}}
JSON
write_json "$DATA/library/rules/drop.json" <<'JSON'
{"name":"drop","endpoint":{"path":"/drop"},"response":{"kind":"drop"}}
JSON
write_json "$DATA/library/rules/blocked.json" <<'JSON'
{"name":"blocked","endpoint":{"method":"GET","path":"/blocked"},"response":{"status":200,"body":{"text":"MOCKED-BLOCKED"}}}
JSON
arm() {  # arm <udid> <manifest json>
  printf '%s' "$2" > "$DATA/udid/$1/manifest.json.tmp" && mv "$DATA/udid/$1/manifest.json.tmp" "$DATA/udid/$1/manifest.json"
}
arm "$SIMULATOR_ONE" '{"mode":"mock","generation":1,"scripts":{"scripts/home.json":{"executionLock":"locks/home.lock"},"scripts/pay.json":{"executionLock":"locks/pay.lock"}},"rules":{"rules/ping.json":{"enabled":true},"rules/drop.json":{"enabled":true},"rules/hang.json":{"enabled":true},"rules/blocked.json":{"enabled":true}}}'
arm "$SIMULATOR_TWO" '{"mode":"mock","generation":1,"scripts":{"scripts/poll.json":{"executionLock":"locks/poll.lock"}}}'

( cd "$SIM_MOCK" && exec mitmdump --listen-host 127.0.0.1 --listen-port "$PROXY_PORT" \
    -s sim_proxy_front.py -s sim_proxy_recorder.py --set "sim_proxy_data_root=$DATA" \
    --set 'block_list=/~u blocked/451' >"$WORK/mitmdump.log" 2>&1 ) &
MITM_PID=$!
for _ in $(seq 1 50); do
  lsof -nP -iTCP:"$PROXY_PORT" -sTCP:LISTEN >/dev/null 2>&1 && break
  sleep 0.2
done
kill -0 "$MITM_PID" 2>/dev/null || { echo "mitmdump failed to start"; cat "$WORK/mitmdump.log"; exit 1; }

call() {  # call <udid> <path> -> "status:body" or "curl-exit-N"
  local output
  output="$(xcrun simctl spawn "$1" /usr/bin/curl -s --max-time "${3:-8}" -x "$PROXY_URL" -w ':%{http_code}' "$UPSTREAM_URL$2" 2>&1)"
  local code=$?
  if [ $code -ne 0 ]; then echo "curl-exit-$code"; else echo "$output"; fi
}
call_status() {  # call_status <udid> <path> -> only the HTTP status code
  xcrun simctl spawn "$1" /usr/bin/curl -s -o /dev/null --max-time 8 -x "$PROXY_URL" -w '%{http_code}' "$UPSTREAM_URL$2" 2>&1
}
expect() {  # expect <label> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "PASS  $1: $3"; else echo "FAIL  $1: expected '$2' got '$3'"; FAILURES=$((FAILURES + 1)); fi
}

# wait for the configuration log of both simulators (the proxy publishes manifest-loaded without any traffic)
for _ in $(seq 1 40); do [ -f "$DATA/logs/$SIMULATOR_ONE/log.ndjson" ] && [ -f "$DATA/logs/$SIMULATOR_TWO/log.ndjson" ] && break; sleep 0.25; done
expect "manifest-loaded generation (one)" "1" "$(python3 -I -c "import json,sys;print([line['generation'] for line in map(json.loads, open(sys.argv[1])) if line['event']=='manifest-loaded'][-1])" "$DATA/logs/$SIMULATOR_ONE/log.ndjson")"

expect "one /home #1 (script step 1)" '{"error":"first"}:500' "$(call "$SIMULATOR_ONE" /home)"
expect "one /home #2 (script step 2)" '{"ok":true}:200' "$(call "$SIMULATOR_ONE" /home)"
expect "one /home #3 (flow finished: passthrough)" "404" "$(call_status "$SIMULATOR_ONE" /home)"
expect "one /blocked (block_list wins over an armed mock rule)" "451" "$(call_status "$SIMULATOR_ONE" /blocked)"
expect "two /blocked (block_list, no rule there)" "451" "$(call_status "$SIMULATOR_TWO" /blocked)"
expect "two /poll #1 (loop)" "A:200" "$(call "$SIMULATOR_TWO" /poll)"
expect "two /poll #2 (loop)" "B:200" "$(call "$SIMULATOR_TWO" /poll)"
expect "two /poll #3 (loop wraps)" "A:200" "$(call "$SIMULATOR_TWO" /poll)"
expect "two /home (not armed there: passthrough)" "404" "$(call_status "$SIMULATOR_TWO" /home)"
expect "one /ping?ids=a,b,c (filter ~u contains b)" "PONG:200" "$(call "$SIMULATOR_ONE" '/ping?ids=a,b,c')"
expect "one /ping?ids=a,c (no b: passthrough)" "404" "$(call_status "$SIMULATOR_ONE" '/ping?ids=a,c')"
expect "one /pay before /cart (script violation: not mocked)" "404" "$(call_status "$SIMULATOR_ONE" /pay)"
expect "one /cart (script step 1)" "CART:200" "$(call "$SIMULATOR_ONE" /cart)"
expect "one /real while pay runs (watched: upstream still answers)" "UPSTREAM:200" "$(call "$SIMULATOR_ONE" /real)"
expect "one /note (set entry, any order)" "NOTE:200" "$(call "$SIMULATOR_ONE" /note)"
expect "one /note again (set entry used up: violation)" "404" "$(call_status "$SIMULATOR_ONE" /note)"
expect "one /pay #1 (set entry times 2)" "PAY:200" "$(call "$SIMULATOR_ONE" /pay)"
expect "one /pay #2 (set entry times 2, script done)" "PAY:200" "$(call "$SIMULATOR_ONE" /pay)"
expect "one /pay #3 (script finished: upstream)" "404" "$(call_status "$SIMULATOR_ONE" /pay)"
expect "one /real after pay finished (no longer watched)" "UPSTREAM:200" "$(call "$SIMULATOR_ONE" /real)"
expect "one /drop (kill: empty reply)" "curl-exit-52" "$(call "$SIMULATOR_ONE" /drop)"
hang_result="$(call "$SIMULATOR_ONE" /hang 2)"
expect "one /hang (client gives up after 2s)" "curl-exit-28" "$hang_result"

arm "$SIMULATOR_ONE" '{"mode":"observe","generation":1,"scripts":{"scripts/home.json":{"executionLock":"locks/home.lock"}},"rules":{"rules/ping.json":{"enabled":true}}}'
sleep 1
expect "one /ping in observe mode (not mocked)" "404" "$(call_status "$SIMULATOR_ONE" '/ping?ids=a,b')"
arm "$SIMULATOR_ONE" '{"mode":"mock","generation":2,"scripts":{"scripts/home.json":{"executionLock":"locks/home.lock"}},"rules":{"rules/ping.json":{"enabled":true}}}'
sleep 1
expect "one /home after re-arm with generation 2 (restarts)" '{"error":"first"}:500' "$(call "$SIMULATOR_ONE" /home)"

sleep 1
echo "---- exchange lines of simulator one (endpointKey status mocked sim)"
python3 -I - "$LOG_FILE_ONE" <<'PY' || FAILURES=$((FAILURES + 1))
import json, sys
violations = 0
watched_count = 0
bodies_missing = 0
for text in open(sys.argv[1]):
    line = json.loads(text)
    if line["kind"] != "exchange":
        continue
    status = line.get("response", {}).get("status", line.get("failure", {}).get("kind"))
    print(f"  {line['seq']:<3} {line['endpointKey']:<12} {status!s:<10} mocked={line['isMockServed']!s:<5} {line['sim']}")
    violations += 1 if "violation" in line["sim"] else 0
    watched_count += len(line["sim"].get("watched", []))
    if "response" in line and "bodyText" not in line["response"]:
        bodies_missing += 1
print(f"  script violations recorded: {violations}")
print(f"  watched tags recorded: {watched_count} (expected 1: /real while pay ran)")
if watched_count != 1 or bodies_missing:
    print("  FAIL watched tag count or a response without bodyText"); sys.exit(1)
PY
echo "---- report line of script pay (written to the same file when it finished)"
python3 -I - "$LOG_FILE_ONE" <<'PY' || FAILURES=$((FAILURES + 1))
import json, sys
lines = [json.loads(text) for text in open(sys.argv[1])]
reports = [line for line in lines if line["kind"] == "report" and line["script"] == "pay"]
if len(reports) != 1:
    print(f"  FAIL expected exactly one pay report line, found {len(reports)}"); sys.exit(1)
report = reports[0]
kinds = [violation["kind"] for violation in report["violations"]]
answered = [(call["seq"], call["flowId"]) for call in report["answeredCalls"]]
print(f"  passed={report['passed']} answeredCalls={len(answered)} kinds={kinds}")
exchange_flow_ids = {line["flowId"] for line in lines if line["kind"] == "exchange"}
if kinds != ["out_of_order", "set_count_exceeded"] or report["passed"] or len(answered) != 4 or any(flow_id not in exchange_flow_ids for _, flow_id in answered):
    print("  FAIL unexpected pay report line"); sys.exit(1)
PY
echo "---- simulator log files: $(find "$SIM_LOG_PARENT_DIR" -name '*.ndjson' | sed "s|$SIM_LOG_PARENT_DIR/||" | tr '\n' ' ')"
echo "---- configuration log of one:"; cat "$DATA/logs/$SIMULATOR_ONE/log.ndjson"
echo "failures: $FAILURES"
[ "$FAILURES" -eq 0 ]
