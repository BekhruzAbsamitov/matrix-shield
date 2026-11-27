#!/usr/bin/env bash
# Score the gateway on a split and print where the points are lost.
#
#   tools/run_eval.sh tune                      # iterate here
#   tools/run_eval.sh holdout                   # check that an improvement generalizes
#   tools/run_eval.sh all                       # all of bench/dev
#   tools/run_eval.sh tune --sample 5 --seed 1 --jobs 1     # extra arguments go to organizers/score.py
#
# Environment:
#   GATEWAY   gateway command (default: "python3 gateway/gateway.py")
#             the baseline:        GATEWAY="python3 starter/gateway.py --detector regex"
#             the submitted image: GATEWAY="organizers/docker_gateway.sh my-gateway"
#   JOBS      repos scored in parallel (default 8; use --jobs 1 for runs that call Mellum2)
#   PYTHON    python interpreter (default python3)
#
# The report is saved as results/<split>-<time>.json and copied to results/<split>-latest.json
# (results/ is git-ignored). More detail: python3 tools/analyze.py results/<split>-latest.json --help
set -euo pipefail
cd "$(dirname "$0")/.."

SPLIT=${1:-}
case $SPLIT in
  tune|holdout) BENCH=splits/$SPLIT ;;
  all) BENCH=bench/dev ;;
  *) echo "usage: tools/run_eval.sh tune|holdout|all [score.py arguments]" >&2; exit 2 ;;
esac
shift

PY=${PYTHON:-python3}
GATEWAY=${GATEWAY:-"$PY gateway/gateway.py"}
"$PY" tools/split_dev.py > /dev/null

mkdir -p results
REPORT=results/$SPLIT-$(date +%Y%m%d-%H%M%S).json
echo "gateway: $GATEWAY   bench: $BENCH" >&2
# per-repo progress lines are hidden unless a repo fails
"$PY" organizers/score.py --bench "$BENCH" --gateway "$GATEWAY" --jobs "${JOBS:-8}" --report "$REPORT" "$@" \
  > /dev/null 2> >(grep -v ': ok ' >&2)
cp "$REPORT" "results/$SPLIT-latest.json"
"$PY" tools/analyze.py "$REPORT" --bench "$BENCH"
echo "report: $REPORT" >&2
