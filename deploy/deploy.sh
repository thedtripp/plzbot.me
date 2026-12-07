#!/usr/bin/env bash
# Runs ON THE VM, from the repo, after the new code has been pulled (by the one-time
# ~/plzbot-deploy wrapper, see "Automatic deploys" in deploy/README.md). Rebuilds and restarts the
# app, waits for it to report healthy, and rolls back to the previous commit if any step fails.
# Safe to run by hand: PLZBOT_PREV_COMMIT=$(git rev-parse HEAD) git pull --ff-only && deploy/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."

NEW=$(git rev-parse HEAD)
PREV=${PLZBOT_PREV_COMMIT:-}

wait_healthy() {
  local i status
  for i in $(seq 1 36); do # up to ~3 minutes: the image's health check runs every 30 s
    status=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$(docker compose ps -q plzbot)" 2>/dev/null || echo none)
    [ "$status" = healthy ] && return 0
    sleep 5
  done
  return 1
}

# Puts the previous commit back after any failed step. Every step is checked, so a failed rollback
# step is reported instead of stopping the script halfway.
rollback() {
  if [ -z "$PREV" ] || [ "$PREV" = "$NEW" ]; then
    echo "!! no previous commit to roll back to"
    return
  fi
  echo "rolling back to ${PREV:0:7}"
  if git reset --hard "$PREV" && docker compose build plzbot && docker compose up -d && wait_healthy; then
    echo "rolled back: healthy"
  else
    echo "!! the rollback is not healthy either"
  fi
}

# This output is the GitHub Actions log, which is public: print a status line, never the app's logs.
fail() {
  echo "!! ${NEW:0:7}: $1"
  echo "!! The app's logs are not printed here. Read them on the VM: docker compose logs --tail 100 plzbot"
  rollback
  exit 1
}

echo "deploying ${NEW:0:7} (was ${PREV:0:7})"
docker compose build plzbot || fail "docker compose build failed"
docker compose up -d || fail "docker compose up -d failed"
wait_healthy || fail "did not become healthy"

docker image prune -f >/dev/null || true # drop superseded images so the small disk does not fill up
echo "deployed ${NEW:0:7}: healthy"
