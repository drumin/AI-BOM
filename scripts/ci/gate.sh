#!/usr/bin/env bash
# Decide whether a job fails for a verdict.
# Usage: gate.sh <name of the input> <verdict: safe|review|dangerous> <fail-on: dangerous|review|never>
# Exit 0 = pass, 1 = fail, 2 = bad arguments (a typo in the input must never silently mean "never fail").
name="${1:-}"; verdict="${2:-}"; fail_on="${3:-}"
case "$fail_on" in dangerous|review|never) ;; *) echo "::error::$name must be dangerous, review or never (got \"$fail_on\")" >&2; exit 2 ;; esac
case "$verdict" in safe|review|dangerous) ;; *) echo "::error::AI-BOM gave no usable verdict (\"$verdict\")" >&2; exit 2 ;; esac
if [ "$fail_on" = "review" ] && [ "$verdict" != "safe" ]; then echo "::error::AI-BOM: the verdict is $verdict"; exit 1; fi
if [ "$fail_on" = "dangerous" ] && [ "$verdict" = "dangerous" ]; then echo "::error::AI-BOM: the verdict is dangerous"; exit 1; fi
echo "AI-BOM: verdict $verdict ($name: $fail_on)"
