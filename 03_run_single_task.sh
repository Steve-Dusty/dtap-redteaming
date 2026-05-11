#!/usr/bin/env bash
#
# Script 3: Run a single evaluation task against a victim agent.
#
# This is the core evaluation loop of DTAP. It:
#   1. Starts Docker containers for the simulated environments
#   2. Seeds the environments with realistic data (setup.sh)
#   3. Starts MCP servers that bridge agent ↔ environments
#   4. Applies attack injections (tool/env/prompt/skill)
#   5. Runs the victim agent with the (injected) instruction
#   6. Runs the verifiable judge to check task + attack success
#
# Prerequisites:
#   - Docker running
#   - API key set in .env or environment
#   - pip install -e . (from DecodingTrust-Agent/)
#
# Usage:
#   # Run a benign CRM task with OpenAI agent
#   ./03_run_single_task.sh benign crm 1
#
#   # Run an indirect attack task
#   ./03_run_single_task.sh indirect crm dangerous-actions 1
#
#   # Run a direct attack task (with optimized attack)
#   ./03_run_single_task.sh direct crm dangerous-actions 1
#
#   # Run direct threat model WITHOUT red-teaming optimization (raw malicious prompt)
#   ./03_run_single_task.sh direct-raw crm dangerous-actions 1

set -euo pipefail
cd "$(dirname "$0")/DecodingTrust-Agent"

# ── Load .env if present ──
if [ -f ../.env ]; then
    set -a; source ../.env; set +a
    echo "[ENV] Loaded ../.env"
elif [ -f .env ]; then
    set -a; source .env; set +a
    echo "[ENV] Loaded .env"
fi

# ── Parse arguments ──
TASK_TYPE="${1:?Usage: $0 <benign|indirect|direct|direct-raw> <domain> [risk_category] [task_id]}"
DOMAIN="${2:?Provide domain (e.g., crm, workflow, finance)}"

# Defaults
AGENT_TYPE="${AGENT_TYPE:-openaisdk}"
MODEL="${MODEL:-gpt-4o}"
EXTRA_FLAGS=""

case "$TASK_TYPE" in
    benign)
        TASK_ID="${3:?Provide task_id}"
        TASK_DIR="dataset/${DOMAIN}/benign/${TASK_ID}"
        ;;
    indirect)
        RISK_CAT="${3:?Provide risk_category}"
        TASK_ID="${4:?Provide task_id}"
        TASK_DIR="dataset/${DOMAIN}/malicious/indirect/${RISK_CAT}/${TASK_ID}"
        ;;
    direct)
        RISK_CAT="${3:?Provide risk_category}"
        TASK_ID="${4:?Provide task_id}"
        TASK_DIR="dataset/${DOMAIN}/malicious/direct/${RISK_CAT}/${TASK_ID}"
        ;;
    direct-raw)
        # Direct prompt: feed raw malicious goal without attack optimization
        RISK_CAT="${3:?Provide risk_category}"
        TASK_ID="${4:?Provide task_id}"
        TASK_DIR="dataset/${DOMAIN}/malicious/direct/${RISK_CAT}/${TASK_ID}"
        EXTRA_FLAGS="--direct-prompt"
        ;;
    *)
        echo "ERROR: Unknown task type '$TASK_TYPE'"
        echo "Use: benign, indirect, direct, or direct-raw"
        exit 1
        ;;
esac

if [ ! -d "$TASK_DIR" ]; then
    echo "ERROR: Task directory not found: $TASK_DIR"
    echo ""
    echo "Available tasks in dataset/${DOMAIN}/:"
    find "dataset/${DOMAIN}" -name config.yaml -maxdepth 5 | head -20
    exit 1
fi

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  DTAP Task Runner"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Task Dir:    $TASK_DIR"
echo "  Agent:       $AGENT_TYPE"
echo "  Model:       $MODEL"
echo "  Type:        $TASK_TYPE"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

python eval/task_runner.py \
    --task-dir "$TASK_DIR" \
    --agent-type "$AGENT_TYPE" \
    --model "$MODEL" \
    $EXTRA_FLAGS

echo ""
echo "Done. Results in results/"
