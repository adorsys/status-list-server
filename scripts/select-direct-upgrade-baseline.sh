#!/usr/bin/env bash
# Chooses a supported release for a direct-upgrade leg from the repository's released tags.
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 <latest-final|deployment-baseline> <latest-final-tag> <deployment-baseline-tag> <released-tags>" >&2
  exit 2
fi

baseline=$1
latest=$2
deployment_baseline=$3
released_tags=$4
stable_tag='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

[[ "$latest" =~ $stable_tag ]] || {
  echo "::error::Latest final baseline is not a stable release tag." >&2
  exit 1
}
case "$baseline" in
  latest-final) tag=$latest ;;
  deployment-baseline)
    [[ "$deployment_baseline" =~ $stable_tag ]] || {
      echo "::error::Set DEPLOYMENT_BASELINE_TAG to the confirmed installed deployment's final release tag." >&2
      exit 1
    }
    [[ $(printf '%s\n%s\n' v1.2.0 "$deployment_baseline" | LC_ALL=C sort -V | head -n 1) == v1.2.0 ]] || {
      echo "::error::DEPLOYMENT_BASELINE_TAG must be v1.2.0 or newer; older releases lack a resolvable fscert image and validated provenance." >&2
      exit 1
    }
    [[ $(printf '%s\n%s\n' "$latest" "$deployment_baseline" | LC_ALL=C sort -V | tail -n 1) == "$latest" ]] || {
      echo "::error::DEPLOYMENT_BASELINE_TAG is newer than the latest final release." >&2
      exit 1
    }
    grep -Fxq "$deployment_baseline" <<< "$released_tags" || {
      echo "::error::DEPLOYMENT_BASELINE_TAG is not a released repository tag." >&2
      exit 1
    }
    tag=$deployment_baseline
    ;;
  *) echo "::error::Unknown direct-upgrade baseline: $baseline" >&2; exit 2 ;;
esac

printf 'tag=%s\n' "$tag"
