#!/usr/bin/env bash
# chrono is unmaintained (RUSTSEC-2026-0543); only sea-orm's default features may still pull it in.
set -euo pipefail

allowed='^(sea-orm|sea-query|sqlx-core|sqlx-mysql|sqlx-postgres|sqlx-sqlite)$'
stderr=$(mktemp)
trap 'rm -f "$stderr"' EXIT

dependents() {
    local out
    if ! out=$(cargo tree --locked --workspace --target all --invert chrono --depth 1 \
        --prefix none --format '{p}' "$@" 2>"$stderr"); then
        grep -q 'did not match any packages' "$stderr" && return 0
        cat "$stderr" >&2
        return 1
    fi
    awk 'NR > 1 && NF && $1 !~ /^\[/ { print $1 }' <<<"$out" | sort -u
}

all_features=$(dependents --all-features)
default_build=$(dependents)
unexpected=$(grep -Ev "$allowed" <<<"$all_features" || true)

echo "chrono dependents with --all-features: $(tr '\n' ' ' <<<"$all_features")"
status=0
if [ -n "$unexpected" ]; then
    printf 'chrono is compiled through crates other than the sea-orm stack:\n%s\n' "$unexpected" >&2
    status=1
fi
if [ -n "$default_build" ]; then
    printf 'The default build compiles chrono through:\n%s\n' "$default_build" >&2
    status=1
fi
exit "$status"
