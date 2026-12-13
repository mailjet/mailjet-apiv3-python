#!/usr/bin/env bash
set -euo pipefail

# Stepped max_len fuzzing campaign with incremental fuzzer.dict harvesting.
# Usage: bash scripts/run_fuzz_campaign.sh

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Format: "max_len:duration_seconds:optional_fuzz_filter"
STAGES=(
    "4:120:"
    "64:120:"
    "128:300:"
    "512:600:"
    "1024:1200:"
    "4096:3600:"
    "16384:3600:"
    "65536:1200:"
    "262144:600:"
    "1048576:600:fuzz_spamguard|fuzz_builder|fuzz_webhooks|fuzz_openapi_routes_and_mock_parity"
    "2000000:600:fuzz_webhooks|fuzz_spamguard"
)

harvest_recommended_dict() {
    "${PYTHON:-python3}" scripts/harvest_fuzzer_dict.py --local --write --logs-dir logs
}

# Pre-seed dictionary before stage 1
"${PYTHON:-python3}" scripts/harvest_fuzzer_dict.py --sync-routes --write

for stage in "${STAGES[@]}"; do
    IFS=":" read -r max_len duration filter <<< "$stage"
    echo "=================================================================="
    echo "Stage: max_len=${max_len}, duration=${duration}s, filter='${filter:-ALL}'"
    echo "=================================================================="

    FUZZ_FILTER="$filter" bash manage.sh fuzz_all "$duration" \
        -use_value_profile=1 \
        -max_len="$max_len" \
        -shrink=1

    harvest_recommended_dict
done

echo "Full stepped max_len fuzzing campaign complete!"
