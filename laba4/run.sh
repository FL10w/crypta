#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
if [[ ! -x build/laba4 ]] || [[ -n "$(find src include ../lab2/include ../lab2/src/algorithms -type f -newer build/laba4 -print -quit)" ]]; then
    ./build.sh demo
fi
exec ./build/laba4 "$@"
