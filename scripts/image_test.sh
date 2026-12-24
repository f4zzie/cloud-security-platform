#!/bin/sh
# Starts the image with the restrictions of docker-compose.yml and checks them from the inside.
set -eu
image=$1
name=cloud-security-platform-image-test
docker run -d --rm --name "$name" --network none --read-only --tmpfs /tmp --tmpfs /app/data:uid=10001 \
  --cap-drop ALL --security-opt no-new-privileges:true --memory 2g --cpus 2 --pids-limit 200 \
  -e CSPM_SECRET_KEY="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" "$image" >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 60); do
  state=$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo gone)
  test "$state" = true || { echo "the container stopped" >&2; exit 1; }
  docker exec "$name" python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8102/api/v1/health', timeout=2)" 2>/dev/null && break
  sleep 1
done
docker exec -i "$name" python - <<'P'
import os, pathlib, urllib.request
assert os.getuid() == 10001, "runs as another user"
assert os.statvfs("/").f_flag & os.ST_RDONLY, "the root file system can be written"
assert not os.access("/app", os.W_OK), "may change its own files"
status = pathlib.Path("/proc/self/status").read_text()
assert "CapEff:\t0000000000000000" in status, "has capabilities"
page = urllib.request.urlopen("http://127.0.0.1:8102/", timeout=5).read()
assert b"<div id=\"root\"" in page, "the user interface is missing"
print("image test passed")
P
