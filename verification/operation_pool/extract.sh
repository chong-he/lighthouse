#!/usr/bin/env bash
#
# Regenerate the Lean translation.
#
#   Rust --Charon--> LLBC --Aeneas--> StateProcessing/{Types,Funs}.lean
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

# 1. What to extract.
#
# `--start-from`: the functions to translate. `--include`: what they use that is translated too.
# The rest of the crate stays opaque, and nothing generic over `EthSpec` is reachable from the
# three functions. `--opaque`: types that the included code names and that stay opaque.
VERIFY_EXIT='crate::per_block_processing::verify_exit'
VERIFY_PROPOSER_SLASHING='crate::per_block_processing::verify_proposer_slashing'
SELECTION=(
    --start-from "$VERIFY_EXIT::verify_exit_validator_checks"
    --start-from "$VERIFY_EXIT::verify_exit_pending_balance"
    --start-from "$VERIFY_PROPOSER_SLASHING::verify_proposer_is_slashable"
    --include "$VERIFY_EXIT"
    --include "$VERIFY_PROPOSER_SLASHING"
    --include 'crate::per_block_processing::errors'
    --include 'types::validator::validator'
    --include 'types::core::slot_epoch'
    --opaque 'types::state::beacon_state::BeaconStateError'
    --opaque 'crate::per_block_processing::signature_sets::Error'
    --opaque 'crate::consensus_context::ContextError'
    --opaque 'ssz_types::Error'
    --opaque 'ssz::BitfieldError'
)

# 2. The `aeneas` and `charon` binaries, downloaded to `../deps` when they are not there.
#
# They are those of the Aeneas release that `lakefile.toml` names for the Lean library.
RELEASE="$(sed -n 's/^rev = "\(nightly-[^"]*\)"$/\1/p' "$HERE/lakefile.toml")"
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

# 3. Charon: Rust to LLBC.
#
# Charon builds with its own Rust nightly, so it gets its own target directory. The crate does
# not build on its own, because a dependency uses items behind features that only other members
# of the workspace enable: the two feature-unification settings make Cargo resolve features as a
# build of the whole workspace does. `--sysroot default`: no standard library body is translated.
LLBC="$HERE/.lake/state_processing.llbc"
mkdir -p "$HERE/.lake"
(
    cd "$REPO/consensus/state_processing"
    CARGO_TARGET_DIR="${CHARON_TARGET_DIR:-$REPO/target/charon}" \
    CARGO_RESOLVER_FEATURE_UNIFICATION=workspace \
        "$AENEAS_DIR/charon" cargo \
        --preset=aeneas \
        --sysroot default \
        --opaque crate \
        "${SELECTION[@]}" \
        --dest-file "$LLBC" \
        -- --lib -Zfeature-unification
)

# 4. Aeneas: LLBC to Lean.
#
# `-loops-to-rec`: loops become recursive functions, the form proofs unfold.
# `-use-lean-modules false`: plain files, so the hand-written `TypesExternal.lean` can import them.
"$AENEAS_DIR/aeneas" -backend lean "$LLBC" \
    -dest "$HERE/StateProcessing" \
    -split-files \
    -loops-to-rec \
    -filter-trait-methods \
    -use-lean-modules false \
    -no-progress-bar
