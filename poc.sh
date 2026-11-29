#!/usr/bin/env bash
# poc.sh was renamed to vulnflow.sh. This shim keeps old timers, cron entries and shell
# history working; it will be removed in a later release.
echo "warning: poc.sh is now vulnflow.sh; use ./vulnflow.sh (and rerun './vulnflow.sh schedule install' if you use the timers)" >&2
exec "$(dirname "$0")/vulnflow.sh" "$@"
