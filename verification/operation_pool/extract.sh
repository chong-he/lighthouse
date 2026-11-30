#!/usr/bin/env bash
#
# Regenerate the Lean translation:
#
#   Rust --Charon--> LLBC --Aeneas--> StateProcessing/{Types,Funs}.lean
#
# The functions extracted:
#
#   verify_exit_validator_checks, verify_exit_pending_balance,
#   verify_proposer_is_slashable
#
# Uses the `aeneas` and `charon` binaries of the Aeneas release that the Lean library is pinned to
# in `lakefile.toml`, and downloads them to `../deps` when they are not there. Run `lake build`
# once before this script: it reads the release from Lake's checkout of Aeneas.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

# The release is a tag on the commit that Lake checked out
RELEASE="$(git -C "$HERE/.lake/packages/aeneas" tag --points-at HEAD | sort | tail -n 1)"
AENEAS_DIR="${AENEAS_DIR:-$HERE/../deps/aeneas-$RELEASE}"

if [[ ! -x "$AENEAS_DIR/aeneas" ]]; then
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64) PLATFORM=linux-x86_64 ;;
        Linux-aarch64) PLATFORM=linux-aarch64 ;;
        Darwin-arm64) PLATFORM=macos-aarch64 ;;
        *) echo "No Aeneas release for $(uname -s)-$(uname -m)." >&2; exit 1 ;;
    esac
    echo "Downloading Aeneas $RELEASE ($PLATFORM) to $AENEAS_DIR"
    mkdir -p "$AENEAS_DIR"
    curl -fL "https://github.com/AeneasVerif/aeneas/releases/download/$RELEASE/aeneas-$PLATFORM.tar.gz" \
        | tar -xz -C "$AENEAS_DIR"
fi

mkdir -p "$HERE/.lake"

# Run Charon on the crate in directory $1, writing LLBC to $2. The remaining arguments select
# what to extract.
#
# Charon builds the dependencies with its own pinned nightly, so it gets its own target directory.
#
# `--sysroot default`: Charon's default (Miri) sysroot is not needed, because no standard library
# body is translated.
#
# `--opaque crate`: everything in the crate stays opaque except what `--include` adds back, and
# nothing generic over `EthSpec` is reachable from the entry points.
#
# Feature unification across the workspace: the crate does not build on its own, because
# `eth2_network_config` uses `enr` items behind features that only other workspace members
# enable. Unifying features as a whole-workspace build does avoids that. Charon runs a nightly
# cargo, so the unstable flag is available.
run_charon() {
    local crate_dir="$1" llbc="$2"
    shift 2
    (
        cd "$REPO/$crate_dir"
        CARGO_TARGET_DIR="${CHARON_TARGET_DIR:-$REPO/target/charon}" \
        CARGO_RESOLVER_FEATURE_UNIFICATION=workspace \
            "$AENEAS_DIR/charon" cargo \
            --preset=aeneas \
            --sysroot default \
            --opaque crate \
            "$@" \
            --dest-file "$llbc" \
            -- --lib -Zfeature-unification
    )
}

# Run Aeneas on the LLBC file $1, writing the Lean files to directory $2.
#
# `-loops-to-rec`: translate loops to recursive functions, the form the proofs unfold.
# `-use-lean-modules false`: plain files, so the hand-written external models can import them.
run_aeneas() {
    local llbc="$1" dest="$2"
    "$AENEAS_DIR/aeneas" -backend lean "$llbc" \
        -dest "$dest" \
        -split-files \
        -loops-to-rec \
        -filter-trait-methods \
        -use-lean-modules false \
        -no-progress-bar
}

VERIFY_EXIT='crate::per_block_processing::verify_exit'
VERIFY_PROPOSER_SLASHING='crate::per_block_processing::verify_proposer_slashing'
run_charon consensus/state_processing "$HERE/.lake/state_processing.llbc" \
    --start-from "$VERIFY_EXIT::verify_exit_validator_checks" \
    --start-from "$VERIFY_EXIT::verify_exit_pending_balance" \
    --start-from "$VERIFY_PROPOSER_SLASHING::verify_proposer_is_slashable" \
    --include "$VERIFY_EXIT" \
    --include "$VERIFY_PROPOSER_SLASHING" \
    --include 'crate::per_block_processing::errors' \
    --include 'types::validator::validator' \
    --include 'types::core::slot_epoch' \
    --opaque 'types::state::beacon_state::BeaconStateError' \
    --opaque 'crate::per_block_processing::signature_sets::Error' \
    --opaque 'crate::consensus_context::ContextError' \
    --opaque 'ssz_types::Error' \
    --opaque 'ssz::BitfieldError'
run_aeneas "$HERE/.lake/state_processing.llbc" "$HERE/StateProcessing"
