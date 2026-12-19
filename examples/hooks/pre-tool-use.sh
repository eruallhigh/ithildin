#!/usr/bin/env sh
# Generic PreToolUse hook wrapper forwarding tool payload JSON on stdin to ithildin.
# Pass --strict to block WARN decisions in addition to BLOCK decisions.
exec ithildin hook pre-tool-use "$@"
