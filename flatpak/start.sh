#!/bin/sh
bundled=$(dirname "$(readlink -f "$0")")
installed=/var/lib/culvert
if ! command -v pkexec >/dev/null; then
    echo '{"event": "problem", "code": "pkexec-missing", "detail": ""}'
    exit 1
fi
if [ "$(cat "$bundled/version")" != "$(cat $installed/version 2>/dev/null)" ]; then
    echo '{"event": "state", "state": "SET_UP", "detail": "", "address": ""}'
    pkexec /bin/sh "$bundled/set-up.sh" </dev/null || exit
fi
exec pkexec $installed/culvert-helper
