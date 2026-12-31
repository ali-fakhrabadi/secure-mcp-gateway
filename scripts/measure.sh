#!/usr/bin/env bash
# Repeat the measurements of docs/results. Results go to evals/out.
#   scripts/measure.sh fixed    injection cases with the scripted agent, then latency
#   scripts/measure.sh model    task set and injection cases with the model from .env
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_FILE="compose.yaml:compose.evals.yaml${EXTRA_COMPOSE_FILE:+:$EXTRA_COMPOSE_FILE}"
export EVAL_UID="${EVAL_UID:-$(id -u)}"
mkdir -p evals/out
evals() { docker compose run --rm --no-deps -T evals "$@"; }

docker compose up -d --wait gateway console
case "${1:-fixed}" in
  fixed)
    evals evals.injections worst-case
    evals evals.injections no-gateway
    evals evals.latency --write-policy evals/out/bench-policy.yaml
    COMPOSE_FILE="$COMPOSE_FILE:compose.bench.yaml" docker compose up -d --wait gateway
    evals evals.latency || echo "latency run failed"
    docker compose up -d --wait gateway
    ;;
  model)
    evals evals.tasks
    evals evals.injections model
    ;;
esac
docker compose exec -T console gatewayctl audit verify
