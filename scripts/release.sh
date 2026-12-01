#!/usr/bin/env bash
# scripts/release.sh — run by `just release`; the justfile comment above
# the recipe says what it does.
set -euo pipefail

workspace_version() {
    sed -nE '/^\[workspace\.package\]/,/^\[/ s/^version = "(.*)"/\1/p' Cargo.toml
}

# Published workspace members, one "name<TAB>dir" per line, dir relative
# to the workspace root. cargo metadata says `"publish": []` for a member
# with `publish = false`.
published_members() {
    cargo metadata --no-deps --format-version 1 --locked \
        | jq -r '.workspace_root as $root | .packages[]
            | select(.publish == null or (.publish | length) > 0)
            | [.name, (.manifest_path | ltrimstr($root + "/") | rtrimstr("/Cargo.toml"))]
            | @tsv'
}

# The normal and build dependency tree of the published crates: what a
# consumer compiles. Dev-dependencies are left out.
consumer_tree() {
    local args=()
    while IFS=$'\t' read -r name _; do args+=(-p "$name"); done < <(published_members)
    cargo tree --locked -e normal,build --prefix none "${args[@]}" | sort -u
}

version=$(workspace_version)
last_tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)
if [ "$last_tag" != "v${version}" ]; then
    echo "release: last tag '${last_tag:-none}' does not match Cargo.toml version ${version}" >&2
    echo "  hint: tag the commit that set this version as v${version}" >&2
    exit 1
fi
# A tag on HEAD itself, such as one set by hand, leaves nothing to
# release. cog would read an empty range as the tagged commit alone.
if [ -z "$(git rev-list "${last_tag}..HEAD")" ]; then
    echo "release: no commits since ${last_tag}"
    exit 0
fi

# Release only when a published crate changed. Each list goes into a
# variable first, so a failing cargo command stops the recipe instead of
# leaving an empty list that matches nothing. A packaged path that is a
# symlink counts as the file it points to, and the readme as the file the
# manifest names, which may sit outside the crate. Files cargo generates
# for the package (such as Cargo.toml.orig) do not exist here and are
# skipped. Cargo.lock is judged separately below.
root=$(pwd -P)
members=$(published_members)
# The root manifest's [workspace.package] and [workspace.dependencies]
# reach every published crate's normalized manifest.
packaged=(Cargo.toml)
while IFS=$'\t' read -r name dir; do
    list=$(cargo package --list --locked --allow-dirty --quiet -p "$name")
    readme=$(sed -nE '/^\[package\]/,/^\[/ s/^readme = "(.*)"/\1/p' "$dir/Cargo.toml")
    while IFS= read -r f; do
        [ "$f" != Cargo.lock ] || continue
        path="$dir/$f"
        if [ ! -e "$path" ] && [ -n "$readme" ] && [ "$f" = "$(basename "$readme")" ]; then
            path="$dir/$readme"
        fi
        [ -e "$path" ] || continue
        # Resolve symlinks and `..`; git takes the path relative to the root.
        real="$(cd "$(dirname "$path")" && pwd -P)/$(basename "$path")"
        if [ -L "$real" ]; then
            target=$(readlink "$real")
            case $target in /*) real=$target ;; *) real="$(cd "$(dirname "$real")/$(dirname "$target")" && pwd -P)/$(basename "$target")" ;; esac
        fi
        packaged+=("${real#"$root"/}")
    done <<<"$list"
done <<<"$members"

# Test seams: `just test-release` points these at stand-ins, because a
# real lockfile edit needs the network.
lockfile=${RELEASE_LOCKFILE:-Cargo.lock}
tree_cmd=${RELEASE_TREE_CMD:-consumer_tree}

due=0
if ! git diff --quiet "$last_tag" HEAD -- "${packaged[@]}"; then
    due=1
elif ! git diff --quiet "$last_tag" HEAD -- "$lockfile"; then
    # A lockfile change reaches consumers only through the dependency tree
    # they compile, so a dev-dependency bump releases nothing.
    head_tree=$($tree_cmd)
    old=$(mktemp -d)
    trap 'git worktree remove --force "$old" >/dev/null 2>&1 || true; rm -rf "$old"' EXIT
    git worktree add -q --detach "$old" "$last_tag"
    old_tree=$(cd "$old" && $tree_cmd)
    if [ "$head_tree" != "$old_tree" ]; then due=1; fi
fi
if [ "$due" -eq 0 ]; then
    echo "release: no published crate changed since ${last_tag}"
    exit 0
fi

# Ask cog which commits are breaking, so the bump and the commit check
# share one parser: cog accepts `Fix!:`, which a hand-written pattern
# missed. Its changelog marks each breaking commit, omitted types
# included. Read it into a variable first: `cog changelog | grep -q`
# under pipefail fails when grep exits early and cog dies of SIGPIPE.
notes=$(cog changelog "${last_tag}..HEAD")
if [ "${version%%.*}" = "0" ] && grep -qF '>BREAKING<' <<<"$notes"; then
    cog bump --minor
else
    cog bump --auto
fi
