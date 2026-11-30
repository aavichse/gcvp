#!/bin/sh
set -eu
bin_dir=${1:-bin}
version=${2:-0.1.0-dev}
[ "$("$bin_dir/gvpd" --version)" = "gvpd $version" ]
[ "$("$bin_dir/gvpctl" --version)" = "gvpctl $version" ]
"$bin_dir/gvpd" --help >/dev/null 2>&1
"$bin_dir/gvpctl" --help >/dev/null 2>&1
"$bin_dir/gvpd" | grep -q 'scaffold'
if "$bin_dir/gvpctl" not-a-command >/dev/null 2>&1; then
    echo 'Unexpected success for unsupported CLI command' >&2
    exit 1
fi
printf '%s\n' 'Smoke tests passed.'
