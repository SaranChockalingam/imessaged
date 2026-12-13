#!/usr/bin/env bash
# Fetch rustpush at the pinned commit into third_party/rustpush and apply
# patches/. Safe to re-run. The Docker build runs this; run it by hand only
# for a local (non-Docker) build.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/third_party/rustpush"
RUSTPUSH_URL="https://github.com/OpenBubbles/rustpush.git"
RUSTPUSH_COMMIT="b3c96c23e1aae78d1229ebaccb12027624f1eaff"

# rustpush lists some submodules with git@github.com: URLs; use https instead.
GIT=(git -c "url.https://github.com/.insteadOf=git@github.com:" -c advice.detachedHead=false)

# Every submodule except `open-absinthe`: upstream ships a stub there, and
# vendor/open-absinthe replaces it (see patches/rustpush.patch).
SUBMODULES=(
    third_party/apple-private-apis
    third_party/rtc
    third_party/rustls
    third_party/rustls-platform-verifier
    third_party/quinn
)

note() { echo "bootstrap: $*"; }

if [[ ! -d "$DEST/.git" ]]; then
    note "cloning rustpush"
    mkdir -p "$DEST"
    "${GIT[@]}" -C "$DEST" init -q
    "${GIT[@]}" -C "$DEST" remote add origin "$RUSTPUSH_URL"
fi

if [[ "$(git -C "$DEST" rev-parse HEAD 2>/dev/null || true)" != "$RUSTPUSH_COMMIT" ]]; then
    note "fetching $RUSTPUSH_COMMIT"
    "${GIT[@]}" -C "$DEST" fetch -q --depth 1 origin "$RUSTPUSH_COMMIT"
    # A patched tree from an older pin would block the checkout.
    "${GIT[@]}" -C "$DEST" checkout -q -f FETCH_HEAD
fi

note "initialising submodules"
"${GIT[@]}" -C "$DEST" submodule update -q --init --recursive --depth 1 -- "${SUBMODULES[@]}"

for patch in "$ROOT"/patches/*.patch; do
    [[ -e "$patch" ]] || continue
    name="$(basename "$patch")"
    if git -C "$DEST" apply --check --reverse "$patch" 2>/dev/null; then
        note "$name: already applied"
    elif git -C "$DEST" apply --check "$patch" 2>/dev/null; then
        git -C "$DEST" apply --whitespace=nowarn "$patch"
        note "$name: applied"
    else
        git -C "$DEST" apply --check "$patch" || true
        echo "bootstrap: ERROR: $name does not apply to rustpush at $RUSTPUSH_COMMIT" >&2
        exit 1
    fi
done

note "done ($(git -C "$DEST" rev-parse --short HEAD))"
