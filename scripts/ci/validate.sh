#!/usr/bin/env bash
# Check the inputs of the GitHub Action before anything runs.
# Usage: validate.sh <fail-on> <fail-on-new> <baseline> <baseline-dir>
fail_on="${1:-}"; fail_on_new="${2:-}"; baseline="${3:-}"; baseline_dir="${4:-}"
bad=0
for pair in "fail-on=$fail_on" "fail-on-new=$fail_on_new"; do
  case "${pair#*=}" in dangerous|review|never) ;; *) echo "::error::${pair%%=*} must be dangerous, review or never (got \"${pair#*=}\")" >&2; bad=1 ;; esac
done
if [ -n "$baseline" ] && [ -n "$baseline_dir" ]; then echo "::error::Set either baseline or baseline-dir, not both" >&2; bad=1; fi
if [ "$fail_on_new" != "never" ] && [ -z "$baseline" ] && [ -z "$baseline_dir" ]; then echo "::error::fail-on-new needs a baseline or baseline-dir; without one it would never fail" >&2; bad=1; fi
exit $bad
