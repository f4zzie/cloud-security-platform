#!/bin/sh
# Runs the installed program with a new database in a temporary directory. A file .env in the
# project is not read. CSPM_BIN selects another installation.
set -eu
bin=${CSPM_BIN:-$(pwd)/.venv/bin}
port=${CSPM_PORT:-8142}
work=$(mktemp -d)
server=
trap 'test -z "$server" || kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"
mkdir data
export CSPM_ENVIRONMENT=development CSPM_LIVE_SCANS=false CSPM_PORT="$port" CSPM_DATABASE_URL="sqlite:///$work/data/cspm.db"
"$bin/cspm" migrate
"$bin/cspm" create-admin admin --generate >/dev/null
"$bin/cspm" seed-demo
"$bin/cspm" serve 2>server.log &
server=$!
for _ in $(seq 60); do
  if "$bin/python" -c "import urllib.request as u; u.urlopen('http://127.0.0.1:$port/api/v1/health', timeout=2)" 2>/dev/null; then
    echo "smoke test passed"
    exit 0
  fi
  kill -0 "$server" 2>/dev/null || break
  sleep 1
done
cat server.log
echo "the server did not answer" >&2
exit 1
