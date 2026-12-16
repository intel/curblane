#!/usr/bin/env bash
# Copyright (C) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0
#
# Makes a branch that is the base ref with the files in a manifest removed, in one commit of its own.
#
#   scripts/make-stripped-branch.sh <manifest> <new-branch> [base-ref]
#   scripts/make-stripped-branch.sh scripts/strip/no-pii.txt release/no-pii v0.2.0
#
# base-ref defaults to HEAD. The working tree is left on the new branch. Nothing is pushed.
# Run it again on a newer base to get a fresh branch; do not rebase the old one.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    sed -n '4,10p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi
manifest=$1
branch=$2
base=${3:-HEAD}

cd "$(git rev-parse --show-toplevel)"
[ -f "$manifest" ] || { echo "no such manifest: $manifest" >&2; exit 1; }
git rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "unknown base ref: $base" >&2; exit 1; }
if git rev-parse --verify --quiet "refs/heads/$branch" >/dev/null; then
    echo "branch $branch already exists; delete it or pick another name" >&2
    exit 1
fi
if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "the working tree has uncommitted changes to tracked files; commit or stash them first" >&2
    exit 1
fi

# read the manifest and check every line against the base, before anything is changed
base_index=$(mktemp)
trap 'rm -f -- "$base_index"' EXIT
GIT_INDEX_FILE="$base_index" git read-tree "$base"
specs=()
while IFS= read -r line || [ -n "$line" ]; do
    line=${line%$'\r'}
    case $line in ''|'#'*) continue ;; esac
    if [ -z "${line//[[:space:]]/}" ]; then continue; fi
    if ! tracked=$(GIT_INDEX_FILE="$base_index" git ls-files -- "$line"); then
        echo "unable to resolve manifest pathspec: $line" >&2
        exit 1
    fi
    if [ -z "$tracked" ]; then
        echo "manifest line matches nothing in $base: $line" >&2
        exit 1
    fi
    specs+=("$line")
done < "$manifest"
[ ${#specs[@]} -gt 0 ] || { echo "the manifest lists no paths" >&2; exit 1; }

git switch --quiet --create "$branch" "$base"
git rm --quiet -r -- "${specs[@]}"

short=$(git rev-parse --short "$base")
git commit --quiet -F - <<MSG
strip: remove the files listed in $(basename "$manifest")

Made by scripts/make-stripped-branch.sh from $short. ${#specs[@]} paths removed,
nothing else changed. The branch is rebuilt from a newer base, not rebased.
MSG

echo "created $branch from $base: $(git diff --shortstat HEAD~1 HEAD)"
