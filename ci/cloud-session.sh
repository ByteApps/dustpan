#!/usr/bin/env bash
# Runs when a Claude session starts (.claude/settings.json). Only a cloud session
# is set up; on anybody's own computer this does nothing.
[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0
cd "$(dirname "$0")/.." || exit 0
log=/tmp/dustpan-setup.log
if ci/cloud-setup.sh --simulator > "$log" 2>&1; then
  [ -z "${CLAUDE_ENV_FILE:-}" ] || echo "export COLDCARD_FIRMWARE=$PWD/.coldcard-sim" >> "$CLAUDE_ENV_FILE"
  echo "Dustpan's tools are installed. Run the suites that your change affects: python3 tests/run_all.py --only <suites>"
else
  echo "Setting up Dustpan's tools failed; see $log. Its last lines:"; tail -n 5 "$log"
fi
exit 0
