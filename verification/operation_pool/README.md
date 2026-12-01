# The `verify_exit` and `verify_proposer_slashing` cores: proved in Lean

Machine-checked statements, in Lean 4, of what three functions of `state_processing` compute.
The Rust is translated to Lean by [Charon](https://github.com/AeneasVerif/charon) and
[Aeneas](https://github.com/AeneasVerif/aeneas), and the theorems are about the translation.

This is the first part of a larger proof, that the slashings and voluntary exits the operation
pool packs into a block are valid. The directory is named for that proof.

## What is proved

| Rust function | Theorem | Statement |
|---|---|---|
| `verify_exit_validator_checks` | `verify_exit_validator_checks_eq` | `Ok`, or the error of the first check that fails: `ValidatorUnknown`, `NotActive`, `AlreadyExited`, `FutureEpoch`, an arithmetic overflow, `TooYoungToExit` |
| `verify_exit_pending_balance` | `verify_exit_pending_balance_eq` | `Ok` when no pending balance was computed or it is zero, and `PendingWithdrawalInQueue` otherwise |
| `verify_proposer_is_slashable` | `verify_proposer_is_slashable_eq` | `ProposerUnknown` when there is no proposer record, `Ok` when the record is slashable, and `ProposerNotSlashable` otherwise |

Each theorem is an equation: the function, on any input, returns this value. So none of the
three can panic, and the theorem fixes the error it returns and the order of its checks, not
only when it returns `Ok`.

The conditions are comparisons of natural numbers. The sum
`activation_epoch + shard_committee_period` does not wrap: the function returns an arithmetic
error when it would overflow.

## The Rust that is extracted

`verify_exit` and `verify_proposer_slashing` read `BeaconState<E>`, and Aeneas does not translate
code that is generic over `EthSpec`. The checks they make on the validator's record moved to the
three functions above, which take the record and the values they compare it with. `verify_exit`
and `verify_proposer_slashing` call them, in the order the checks ran before, so they accept and
reject what they did before.

`Validator::is_active_at`, `Validator::is_slashable_at` and `Epoch::safe_add` are extracted with
the functions that call them.

## What is trusted

- Charon, Aeneas and the Lean kernel.
- The opaque external types of `ExternalTypes.lean` and `StateProcessing/TypesExternal.lean`:
  public key bytes, and the payloads of error variants that the extracted functions never build.
  Each is an uninterpreted type, and nothing is assumed about it.

The theorems say nothing yet about `verify_exit` or `verify_proposer_slashing` themselves, which
are not extracted. That they pass the state's values to the three functions is read from the
Rust.

## Layout

```
ExternalTypes.lean            opaque types that extracted crates share
StateProcessing/
  Types.lean                  generated: the Rust types
  Funs.lean                   generated: the Rust functions
  TypesExternal.lean          hand-written: opaque external types
  VerifyExit.lean             proof: the `verify_exit` cores
  VerifyProposerSlashing.lean proof: the `verify_proposer_slashing` core
extract.sh                    regenerates the generated files
```

## Checking the proofs

```sh
lake exe cache get   # first time only: downloads the prebuilt Mathlib
lake build           # checks the generated code and the proofs
```

Nothing has to be installed by hand besides Lean ([elan](https://github.com/leanprover/elan)).
`lakefile.toml` pins the Lean library of
[Aeneas](https://github.com/AeneasVerif/aeneas) to a release, and Lake fetches it. Aeneas
publishes a prebuilt copy of the library for Linux (x86_64, aarch64) and macOS (aarch64), which
Lake downloads; elsewhere it compiles the library on the first build.

To check one file, `lake env lean StateProcessing/VerifyExit.lean` takes a few seconds once its
imports are built.

## Regenerating the Lean from the Rust

```sh
./extract.sh         # Rust -> LLBC -> StateProcessing/{Types,Funs}.lean
```

This is needed after a change to the extracted Rust, and not to check the proofs. The script
uses the `aeneas` and `charon` binaries of the Aeneas release that `lakefile.toml` names, and
downloads them to `../deps`, which Git ignores, when they are not there.

## Moving to another Aeneas

Aeneas has no stable releases: one nightly build is pinned. The `rev` of the `aeneas`
requirement in `lakefile.toml` is the one place the version is set. It is the name of a release,
such as `nightly-2026.11.23-2e3d448`, and `lake-manifest.json` records the commit behind it.

```sh
# 1. set `rev` in lakefile.toml to the name of another release
lake update aeneas   # 2. rewrites lake-manifest.json and checks that release out
./extract.sh         # 3. fetches the binaries of that release and regenerates the Lean
lake build           # 4. shows what the new translation breaks in the proofs
```

`lean-toolchain` has to name the version of Lean that release is on.

`extract.sh` also writes `StateProcessing/TypesExternal_Template.lean`, which lists the external
types that `TypesExternal.lean` has to provide. Git ignores it.

Change one of the three Rust functions, run `./extract.sh`, and `lake build` fails until the
theorems are true of the new code. A change that is not followed by `./extract.sh` is not seen.
