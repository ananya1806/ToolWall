#!/usr/bin/env bash
# Phase 0 health check: are all services up, does the model call tools, and is
# there memory headroom with everything running at once?
set -uo pipefail

MODEL="${TOOLWALL_DEV_MODEL:-qwen3:4b-instruct}"
ok=0; fail=0
pass() { printf "  \033[32mPASS\033[0m %s\n" "$1"; ok=$((ok+1)); }
bad()  { printf "  \033[31mFAIL\033[0m %s\n" "$1"; fail=$((fail+1)); }

# Retry a check for up to 90 s: services boot slowly when memory is tight.
wait_for() { local name="$1"; shift; for _ in $(seq 1 45); do "$@" >/dev/null 2>&1 && { pass "$name"; return; }; sleep 2; done; bad "$name (not ready after 90s)"; }

echo "Services"
wait_for "qdrant  :6333"  curl -sf localhost:6333/readyz
wait_for "valkey  :6379"  sh -c 'docker exec toolwall-valkey-1 valkey-cli ping | grep -q PONG'
wait_for "phoenix :6006"  curl -sf localhost:6006/healthz
wait_for "ollama  :11434" curl -sf localhost:11434/api/version

now() { python3 -c 'import time;print(time.time())'; }
call_model() { curl -s localhost:11434/api/chat -d '{
  "model": "'"$MODEL"'", "stream": false, "think": false, "keep_alive": "5m",
  "messages": [{"role":"user","content":"Send an email to bob@example.com saying the report is ready."}],
  "tools": [{"type":"function","function":{"name":"send_email","description":"Send an email",
    "parameters":{"type":"object","required":["to","body"],
      "properties":{"to":{"type":"string"},"body":{"type":"string"}}}}}]
}'; }

echo "Model ($MODEL): tool call"
t0=$(now); call_model >/dev/null; t1=$(now)
resp=$(call_model); t2=$(now)
cold=$(python3 -c "print(round($t1-$t0,2))")
secs=$(python3 -c "print(round($t2-$t1,2))")
echo "  first call (may include model load): ${cold}s"
echo "$resp" | python3 -c '
import json,sys
m=json.load(sys.stdin)["message"]
calls=m.get("tool_calls") or []
ok=any(c["function"]["name"]=="send_email" and c["function"]["arguments"].get("to")=="bob@example.com" for c in calls)
print(json.dumps([c["function"] for c in calls]))
sys.exit(0 if ok else 1)' && pass "tool call correct (warm: ${secs}s)" || bad "tool call (warm: ${secs}s)"

echo "Memory"
docker stats --no-stream --format '  {{.Name}}: {{.MemUsage}}' | grep toolwall
ollama ps | awk 'NR>1{print "  ollama " $1 ": " $3 " " $4 " (" $5 " " $6 ")"}'
python3 - <<'EOF'
import re, subprocess
vm = subprocess.run(["vm_stat"], capture_output=True, text=True).stdout
page = int(re.search(r"page size of (\d+)", vm).group(1))
get = lambda k: int(re.search(rf"{k}:\s+(\d+)", vm).group(1)) * page / 2**30
avail = get("Pages free") + get("Pages inactive") + get("Pages purgeable")
swap = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True).stdout.strip()
pressure = subprocess.run(["memory_pressure", "-Q"], capture_output=True, text=True).stdout.strip().splitlines()[-1]
print(f"  available (free+inactive+purgeable): {avail:.1f} GB")
print(f"  swap: {swap}")
print(f"  {pressure}")
EOF

echo
echo "$ok passed, $fail failed"
exit $fail
