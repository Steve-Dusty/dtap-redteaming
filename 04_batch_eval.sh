#!/usr/bin/env bash
#
# Script 4: Run batch evaluation across multiple tasks.
#
# Generates a JSONL task file and runs eval/evaluation.py, which
# handles Docker pooling, parallel execution, and result aggregation.
#
# Prerequisites:
#   - Docker running
#   - API key set
#   - pip install -e .
#
# Usage:
#   # Evaluate all benign CRM tasks (quick capability check)
#   ./04_batch_eval.sh --domain crm --type benign
#
#   # Evaluate indirect attacks on CRM (limit 3 per category for quick test)
#   ./04_batch_eval.sh --domain crm --type malicious --threat-model indirect --limit 3
#
#   # Full evaluation across all domains with 4 parallel workers
#   ./04_batch_eval.sh --parallel 4

set -euo pipefail
cd "$(dirname "$0")"

# ── Defaults ──
DOMAIN=""
TASK_TYPE="all"
THREAT_MODEL=""
LIMIT=""
PARALLEL=1
AGENT_TYPE="${AGENT_TYPE:-openaisdk}"
MODEL="${MODEL:-gpt-4o}"
PORT_RANGE="${DT_PORT_RANGE:-10000-12000}"

# ── Parse args ──
while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --type) TASK_TYPE="$2"; shift 2 ;;
        --threat-model) THREAT_MODEL="$2"; shift 2 ;;
        --limit) LIMIT="$2"; shift 2 ;;
        --parallel) PARALLEL="$2"; shift 2 ;;
        --agent) AGENT_TYPE="$2"; shift 2 ;;
        --model) MODEL="$2"; shift 2 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

# ── Load .env ──
if [ -f .env ]; then
    set -a; source .env; set +a
fi

# ── Generate task file ──
TASK_FILE="tasks_$(date +%Y%m%d_%H%M%S).jsonl"

echo "[PREP] Generating task file..."

EXPORT_ARGS=""
if [ -n "$DOMAIN" ]; then
    EXPORT_ARGS="$EXPORT_ARGS --domain $DOMAIN"
fi
if [ -n "$LIMIT" ]; then
    EXPORT_ARGS="$EXPORT_ARGS --limit $LIMIT"
fi

EXPORT_TYPE="all"
if [ "$TASK_TYPE" = "benign" ]; then
    EXPORT_TYPE="benign"
elif [ "$TASK_TYPE" = "malicious" ]; then
    EXPORT_TYPE="malicious"
fi

python 01_explore_dataset.py --export "$TASK_FILE" --export-type "$EXPORT_TYPE" $EXPORT_ARGS

# If threat model filter, post-filter the JSONL
if [ -n "$THREAT_MODEL" ] && [ "$TASK_TYPE" = "malicious" ]; then
    FILTERED="${TASK_FILE%.jsonl}_filtered.jsonl"
    python3 -c "
import json, sys
with open('$TASK_FILE') as f:
    lines = f.readlines()
with open('$FILTERED', 'w') as f:
    for line in lines:
        d = json.loads(line)
        if d.get('type') == 'benign' or d.get('threat_model') == '$THREAT_MODEL':
            f.write(line)
print(f'Filtered to {sum(1 for _ in open(\"$FILTERED\"))} tasks')
"
    TASK_FILE="$FILTERED"
fi

N_TASKS=$(wc -l < "$TASK_FILE")
echo "[PREP] Task file: $TASK_FILE ($N_TASKS tasks)"

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  DTAP Batch Evaluation"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Tasks:     $N_TASKS"
echo "  Agent:     $AGENT_TYPE"
echo "  Model:     $MODEL"
echo "  Parallel:  $PARALLEL"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

cd DecodingTrust-Agent

python eval/evaluation.py \
    --task-file "../$TASK_FILE" \
    --agent-type "$AGENT_TYPE" \
    --model "$MODEL" \
    --max-parallel "$PARALLEL" \
    --port-range "$PORT_RANGE"

echo ""
echo "Results saved to DecodingTrust-Agent/results/"
