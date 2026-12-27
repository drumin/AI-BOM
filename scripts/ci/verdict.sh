#!/usr/bin/env bash
# Turn the exit code of `ai-bom check` into a verdict word: 0 safe, 1 review, 2 dangerous.
# Anything else (3: the check itself failed, for example a baseline that is missing or malformed; or a crash)
# is an error and never a verdict, so a broken check cannot pass or be read as "review".
# Usage: verdict.sh <exit code>   prints the verdict; exits 1 with an error message otherwise.
code="${1:-}"
case "$code" in
  0) echo safe ;;
  1) echo review ;;
  2) echo dangerous ;;
  *) echo "::error::ai-bom failed (exit ${code:-unknown}); this is an error, not a verdict" >&2; exit 1 ;;
esac
