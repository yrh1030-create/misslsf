#!/usr/bin/env bash
# Offline checks. Use only stub commands, never the user's cloud account.
set -euo pipefail
cd "$(dirname "$0")"
bash -n gcp-deploy.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export MISSLSF_PROJECT_ID=test-project LOG="$tmp/calls" PATH="$tmp:$PATH"
export INDEXES="$PWD/firestore.indexes.json"
cat >"$tmp/gcloud" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$LOG"
case "$*" in
  "firestore indexes composite list "*)
    python3 - <<'PY'
import json, os
items = json.load(open(os.environ["INDEXES"]))["indexes"]
for i in items:
    i["state"] = "READY"
    i["name"] = "collectionGroups/" + i["collectionGroup"] + "/indexes/i"
    i["fields"].append({"fieldPath":"__name__", "order":"ASCENDING"})
print(json.dumps(items if os.environ.get("EMPTY")!="yes" else []))
PY
    ;;
  "firestore indexes composite create "*) exit 1 ;;
  *) exit 2 ;;
esac
STUB
chmod +x "$tmp/gcloud"
bash gcp-deploy.sh fix-indexes
if grep -q 'composite create' "$LOG"; then exit 1; fi
if EMPTY=yes bash gcp-deploy.sh update; then exit 1; fi
grep -q 'composite create.*usage_buckets' "$LOG"
# Advance only the embedded Python clock, without waiting three minutes.
mkdir "$tmp/clock"
cat >"$tmp/clock/sitecustomize.py" <<'PY'
import time
clock = iter(range(0, 1000000, 200))
time.time = lambda: next(clock)
PY
sed -i 's/"READY"/"CREATING"/' "$tmp/gcloud"
if PYTHONPATH="$tmp/clock" bash gcp-deploy.sh update >"$tmp/timeout" 2>&1; then exit 1; fi
grep -q '等待超时' "$tmp/timeout"
for cmd in deploy uninstall; do
  if bash gcp-deploy.sh "$cmd" <<< NO; then exit 1; fi
done
if grep -v '^firestore indexes composite ' "$LOG"; then exit 1; fi
echo "Offline deployment checks passed"
