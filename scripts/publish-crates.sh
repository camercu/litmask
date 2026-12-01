#!/usr/bin/env bash
# scripts/publish-crates.sh <tag> — publish the workspace at <tag> to
# crates.io.
#
# Run from a checkout of the tag, on a cargo with `cargo publish
# --workspace` (1.90 or later). Skips each crate crates.io already has at
# that version, so a release run that failed partway can be retried. Needs
# CARGO_REGISTRY_TOKEN.
#
# Uploads without building (`--no-verify`): building runs dependency code,
# which could read the token. On a fresh release the workflow builds this
# exact workspace with `cargo publish --workspace --dry-run` before the tag
# is pushed. A tag published by hand gets no build check unless whoever cut
# it ran that dry run.
set -euo pipefail

tag="${1:?usage: publish-crates.sh <tag>}"
version="${tag#v}"

# Published members as "name version"; `"publish": []` is publish = false.
members=$(cargo metadata --no-deps --format-version 1 --locked \
    | jq -r '.packages[] | select(.publish == null or (.publish | length) > 0)
        | "\(.name) \(.version)"')
if [ -z "$members" ]; then
    echo "publish-crates: the workspace publishes no crate" >&2
    exit 1
fi

exclude=()
while read -r name manifest_version; do
    if [ "$manifest_version" != "$version" ]; then
        echo "publish-crates: ${name} is at ${manifest_version}, not ${version}; check out ${tag}" >&2
        exit 1
    fi
    # `--registry` makes cargo ask crates.io. Without it, cargo answers
    # from this workspace, which always has the version. Exit 0 means
    # published; anything else, an unreachable registry included, falls
    # through to the upload, which then fails loudly if the version exists
    # after all.
    if cargo info --registry crates-io "${name}@${version}" >/dev/null 2>&1; then
        echo "publish-crates: ${name} ${version} is already on crates.io"
        exclude+=(--exclude "$name")
    fi
done <<<"$members"

if [ "${#exclude[@]}" -eq "$((2 * $(wc -l <<<"$members")))" ]; then
    exit 0
fi
cargo publish --workspace --locked --no-verify "${exclude[@]}"
