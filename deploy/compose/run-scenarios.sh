#!/bin/sh
# Run SEAL-OT scenarios on both configurations, one container per layer.
# Usage: sh deploy/compose/run-scenarios.sh [S0 S1 ...]   (default: all v0.1.0 scenarios)
set -eu
cd "$(dirname "$0")"
SCENARIOS="${*:-S0 S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 S11}"
RESULTS_DIR="${RESULTS_DIR:-$(cd ../.. && pwd)/results}"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"
export RESULTS_DIR HOST_UID HOST_GID
mkdir -p "$RESULTS_DIR"

SEAL_OT_COMMIT="${SEAL_OT_COMMIT:-$(git -C ../.. rev-parse --short HEAD 2>/dev/null || echo unknown)}"
export SEAL_OT_COMMIT
docker compose build -q
for SCENARIO in $SCENARIOS; do
  for CONFIG in baseline hardened; do
    export SCENARIO CONFIG
    docker compose --profile baseline --profile hardened down -v --remove-orphans >/dev/null 2>&1 || true
    docker compose run --rm keys >/dev/null
    if ! docker compose --profile "$CONFIG" up --abort-on-container-exit --exit-code-from "collector-$CONFIG" \
        >"$RESULTS_DIR/$SCENARIO-$CONFIG.log" 2>&1; then
      echo "$SCENARIO $CONFIG: the run failed, see $RESULTS_DIR/$SCENARIO-$CONFIG.log" >&2
      exit 1
    fi
    docker compose run --rm evaluate
  done
done
docker compose --profile baseline --profile hardened down -v --remove-orphans >/dev/null 2>&1 || true
docker compose run --rm summary
