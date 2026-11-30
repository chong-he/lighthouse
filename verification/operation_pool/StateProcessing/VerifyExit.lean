import StateProcessing.Funs

/-!
# The `verify_exit` cores

`verify_exit` in `consensus/state_processing/src/per_block_processing/verify_exit.rs` delegates
its checks to two functions that are free of `EthSpec`. This file states what each one computes.

* `verify_exit_validator_checks` runs the checks on the validator's record, in order, and returns
  the error of the first one that fails.
* `verify_exit_pending_balance` returns an error when a pending balance was computed and is not
  zero.

Each theorem gives the value the function returns for every input, so neither can panic.
-/

open Aeneas Aeneas.Std Result

namespace state_processing

open types.core.slot_epoch (Epoch)
open types.validator.validator (Validator)
open types.exit.voluntary_exit (VoluntaryExit)
open per_block_processing.verify_exit
open per_block_processing.errors

/-! ## Comparisons on `Epoch`

`Epoch` is a `u64`. Its derived comparisons are extracted from Rust; these lemmas read them as
statements about natural numbers. -/

theorem epoch_partial_cmp (a b : Epoch) :
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch.partial_cmp a b =
      ok (some (compare a.val b.val)) := by
  simp [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch.partial_cmp,
    types.core.slot_epoch.Epoch.Insts.CoreCmpOrd.cmp]

/-- `a <= b` on epochs. -/
theorem epoch_le (a b : Epoch) :
    core.cmp.PartialOrd.le.trait_default
      types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch a b = ok (decide (a.val ≤ b.val)) := by
  simp only [core.cmp.PartialOrd.le.trait_default, core.cmp.PartialOrd.le.default,
    core.cmp.PartialOrd.le_body, epoch_partial_cmp, bind_tc_ok, ok.injEq]
  rw [Bool.eq_iff_iff]
  simp [Nat.compare_eq_lt]
  omega

/-- `a < b` on epochs. -/
theorem epoch_lt (a b : Epoch) :
    core.cmp.PartialOrd.lt.trait_default
      types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch a b = ok (decide (a.val < b.val)) := by
  simp only [core.cmp.PartialOrd.lt.trait_default, core.cmp.PartialOrd.lt.default,
    core.cmp.PartialOrd.lt_body, epoch_partial_cmp, bind_tc_ok, ok.injEq]
  rw [Bool.eq_iff_iff]
  simp [Nat.compare_eq_lt]

/-- `a >= b` on epochs. -/
theorem epoch_ge (a b : Epoch) :
    core.cmp.PartialOrd.ge.trait_default
      types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch a b = ok (decide (b.val ≤ a.val)) := by
  simp only [core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default,
    core.cmp.PartialOrd.ge_body, epoch_partial_cmp, bind_tc_ok, ok.injEq]
  rw [Bool.eq_iff_iff]
  simp [Nat.compare_eq_gt]
  omega

/-- `a == b` on epochs. -/
theorem epoch_eq (a b : Epoch) :
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq a b = ok (decide (a = b)) := by
  simp [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq]

/-- `Validator::is_active_at`: `activation_epoch <= epoch < exit_epoch`. -/
theorem is_active_at_eq (v : Validator) (epoch : Epoch) :
    types.validator.validator.Validator.is_active_at v epoch =
      ok (decide (v.activation_epoch.val ≤ epoch.val ∧ epoch.val < v.exit_epoch.val)) := by
  simp only [types.validator.validator.Validator.is_active_at, epoch_le, epoch_lt]
  by_cases h : v.activation_epoch.val ≤ epoch.val <;> simp [h]

/-! ## The validator-record checks -/

/-- A theorem to formally verify the function `verify_exit_validator_checks`.
It output the exact value the function returns, `Ok` or error, for every input.
It never panics. -/
theorem verify_exit_validator_checks_eq (validator : Option Validator) (exit : VoluntaryExit)
    (currentEpoch farFutureEpoch : Epoch) (shardCommitteePeriod : U64) :
    verify_exit_validator_checks validator exit currentEpoch farFutureEpoch
        shardCommitteePeriod = ok
      -- whether a validator is supplied
      (match validator with
      -- no validator is supplied, returns error
      | none => .Err (.Invalid (.ValidatorUnknown exit.validator_index))
      | some v =>
        -- check that the validator is active
        -- if the validator is not active at the current epoch, returns error
        -- this corresponds to the function `is_active_at` in Rust
        if ¬(v.activation_epoch.val ≤ currentEpoch.val ∧
            currentEpoch.val < v.exit_epoch.val) then
          .Err (.Invalid (.NotActive exit.validator_index))
        -- check that the validator has not initiated an exit
        else if v.exit_epoch ≠ farFutureEpoch then
          .Err (.Invalid (.AlreadyExited exit.validator_index))
        -- check that the current epoch >= exit epoch
        else if currentEpoch.val < exit.epoch.val then
          .Err (.Invalid (.FutureEpoch currentEpoch exit.epoch))
        else
          -- check that activation_epoch + shard_committee_period does not overflow
          match U64.checked_add v.activation_epoch shardCommitteePeriod with
          | none => .Err (.ArithError .Overflow)
          -- check the earliest epoch the validator can exit
          | some earliest =>
            if earliest.val ≤ currentEpoch.val then .Ok ()
            else .Err (.Invalid (.TooYoungToExit currentEpoch earliest))) := by
  cases validator with
  | none => simp [verify_exit_validator_checks, error, BlockOperationError.invalid]
  | some v =>
    simp only [verify_exit_validator_checks, is_active_at_eq, epoch_eq, epoch_ge]
    by_cases hact : v.activation_epoch.val ≤ currentEpoch.val ∧ currentEpoch.val < v.exit_epoch.val
    swap
    · simp [hact, BlockOperationError.invalid]
    by_cases hfar : v.exit_epoch = farFutureEpoch
    swap
    · simp [hact, hfar, BlockOperationError.invalid]
    -- `simp` rewrites the exit epoch to the far-future epoch, so restate activity in that form.
    have hlt : currentEpoch.val < farFutureEpoch.val := hfar ▸ hact.2
    by_cases hfut : exit.epoch.val ≤ currentEpoch.val
    swap
    · have hfuture : currentEpoch.val < exit.epoch.val := by omega
      simp [hact, hlt, hfar, hfut, hfuture, BlockOperationError.invalid]
    have hreached : ¬ currentEpoch.val < exit.epoch.val := by omega
    cases hadd : U64.checked_add v.activation_epoch shardCommitteePeriod with
    | none =>
      -- The sum overflows: `safe_add` fails, and `?` turns that into an `ArithError`.
      simp [hact, hlt, hfar, hfut, hreached, hadd,
        types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_add, lift,
        core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual,
        BlockOperationError.Insts.CoreConvertFromArithError.from]
    | some earliest =>
      by_cases hold : earliest.val ≤ currentEpoch.val <;>
      simp [hact, hlt, hfar, hfut, hreached, hadd, hold,
        types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_add, lift,
        P.Insts.CoreOpsFunctionFnOnceTupleU64Epoch.call_once, types.core.slot_epoch.Epoch.new,
        core.result.Result.Insts.CoreOpsTry.branch, BlockOperationError.invalid]

/-! ## The pending-balance check -/

/-- The value `verify_exit_pending_balance` returns, for every input. It never panics.
* if no pending balance is supplied, or the pending balance is 0, returns Ok()
* if the pending balance that is not 0, returns error `PendingWithdrawalInQueue`. -/
theorem verify_exit_pending_balance_eq (validatorIndex : U64) (pending : Option U64) :
    verify_exit_pending_balance validatorIndex pending = ok
      (match pending with
      | none => .Ok ()
      | some p =>
        if p = 0#u64 then .Ok ()
        else .Err (.Invalid (.PendingWithdrawalInQueue validatorIndex))) := by
  cases pending with
  | none => simp [verify_exit_pending_balance]
  | some p =>
    by_cases hp : p = 0#u64 <;> simp [verify_exit_pending_balance, hp, BlockOperationError.invalid]

end state_processing
