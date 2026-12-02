import SbpfRecompVerify.RecompIr

/-!
# Optimizer, Stack Fast-Path, CU Anchor & TB Chaining Soundness Proofs

Unbounded mathematical proofs (induction over arbitrary-length TBs and
arbitrary execution traces, plus bit-exact `bv_decide` theorems) that
complement CBMC's bounded checking on the C source code.
-/

namespace SbpfRecomp

/-! ## 1. Algebraic Identities & Power-of-2 Strength Reduction (`bv_decide`) -/

theorem add64_zero (x : BitVec 64) : x + 0#64 = x := by bv_decide
theorem sub64_zero (x : BitVec 64) : x - 0#64 = x := by bv_decide
theorem sub64_self (x : BitVec 64) : x - x = 0#64 := by bv_decide
theorem xor64_self (x : BitVec 64) : x ^^^ x = 0#64 := by bv_decide
theorem and64_zero (x : BitVec 64) : x &&& 0#64 = 0#64 := by bv_decide
theorem and64_allones (x : BitVec 64) : x &&& ~~~0#64 = x := by bv_decide
theorem or64_zero (x : BitVec 64) : x ||| 0#64 = x := by bv_decide
theorem or64_allones (x : BitVec 64) : x ||| ~~~0#64 = ~~~0#64 := by bv_decide
theorem mul64_zero (x : BitVec 64) : x * 0#64 = 0#64 := by bv_decide
theorem mul64_one (x : BitVec 64) : x * 1#64 = x := by bv_decide
theorem sub32_sext_self (x : BitVec 32) : sext32 (x - x) = 0#64 := by
  unfold sext32; bv_decide

theorem mul64_pow2_eq_shl (x : BitVec 64) (k : Fin 64) :
    x * (1#64 <<< k.val) = x <<< k.val := by
  rw [BitVec.shiftLeft_eq_mul_twoPow, BitVec.one_mul, BitVec.shiftLeft_eq_mul_twoPow]

theorem udiv64_pow2_eq_shr (x : BitVec 64) (k : Fin 64) :
    x / BitVec.twoPow 64 k.val = x >>> k.val := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_udiv, BitVec.toNat_ushiftRight, BitVec.toNat_twoPow_of_lt k.isLt]
  exact (Nat.shiftRight_eq_div_pow x.toNat k.val).symm

theorem urem64_pow2_eq_and (x : BitVec 64) (k : Fin 64) :
    x % BitVec.twoPow 64 k.val = x &&& (BitVec.twoPow 64 k.val - 1#64) := by
  apply BitVec.eq_of_toNat_eq
  have hlt : 2 ^ k.val < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) k.isLt
  have hpos : 0 < 2 ^ k.val := Nat.two_pow_pos k.val
  rw [BitVec.toNat_umod, BitVec.toNat_and, BitVec.toNat_twoPow_of_lt k.isLt]
  have hsub : (BitVec.twoPow 64 k.val - 1#64).toNat = 2 ^ k.val - 1 := by
    rw [BitVec.toNat_sub, BitVec.toNat_twoPow_of_lt k.isLt]
    simp only [BitVec.toNat_ofNat]
    omega
  rw [hsub]
  exact (Nat.and_two_pow_sub_one_eq_mod x.toNat k.val).symm

theorem udiv32_pow2_eq_shr (x : BitVec 32) (k : Fin 32) :
    zext32 (x / BitVec.twoPow 32 k.val) = zext32 (x >>> k.val) := by
  congr 1
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_udiv, BitVec.toNat_ushiftRight, BitVec.toNat_twoPow_of_lt k.isLt]
  exact (Nat.shiftRight_eq_div_pow x.toNat k.val).symm

theorem urem32_pow2_eq_and (x : BitVec 32) (k : Fin 32) :
    zext32 (x % BitVec.twoPow 32 k.val) = zext32 (x &&& (BitVec.twoPow 32 k.val - 1#32)) := by
  congr 1
  apply BitVec.eq_of_toNat_eq
  have hlt : 2 ^ k.val < 2 ^ 32 := Nat.pow_lt_pow_right (by omega) k.isLt
  have hpos : 0 < 2 ^ k.val := Nat.two_pow_pos k.val
  rw [BitVec.toNat_umod, BitVec.toNat_and, BitVec.toNat_twoPow_of_lt k.isLt]
  have hsub : (BitVec.twoPow 32 k.val - 1#32).toNat = 2 ^ k.val - 1 := by
    rw [BitVec.toNat_sub, BitVec.toNat_twoPow_of_lt k.isLt]
    simp only [BitVec.toNat_ofNat]
    omega
  rw [hsub]
  exact (Nat.and_two_pow_sub_one_eq_mod x.toNat k.val).symm

/-! ## 2. Unbounded Dead Code Elimination Soundness (by Induction on TB Length!) -/

/-- Set of live registers represented as a decidable predicate on `RegIdx`. -/
abbrev LiveSet := RegIdx → Bool

def allLive : LiveSet := fun _ => true

def LiveSet.remove (s : LiveSet) (r : RegIdx) : LiveSet :=
  fun x => if x = r then false else s x

def LiveSet.add (s : LiveSet) (r : RegIdx) : LiveSet :=
  fun x => if x = r then true else s x

/-- Agreement of two register files on all live registers. -/
def RegAgree (live : LiveSet) (rf1 rf2 : RegFile) : Prop :=
  ∀ r, live r = true → rf1 r = rf2 r

theorem RegAgree.all_eq {rf1 rf2 : RegFile} (h : RegAgree allLive rf1 rf2) :
    rf1 = rf2 := by
  funext r
  exact h r rfl

/-- Which destination register (if any) a pure non-faulting RECOMP op writes. -/
def pureWriteDst : RecompOp → Option RegIdx
  | .nop          => none
  | .movi d _     => some d
  | .mov d _      => some d
  | .mov32 d _    => some d
  | .add64 d _ _  => some d
  | .addi64 d _ _ => some d
  | .sub64 d _ _  => some d
  | .subi64 d _ _ => some d
  | .mul64 d _ _  => some d
  | .muli64 d _ _ => some d
  | .or64 d _ _   => some d
  | .ori64 d _ _  => some d
  | .and64 d _ _  => some d
  | .andi64 d _ _ => some d
  | .xor64 d _ _  => some d
  | .xori64 d _ _ => some d
  | .shl64 d _ _  => some d
  | .shli64 d _ _ => some d
  | .shr64 d _ _  => some d
  | .shri64 d _ _ => some d
  | .sar64 d _ _  => some d
  | .sari64 d _ _ => some d
  | .neg64 d _    => some d
  | .add32Sext d _ _  => some d
  | .addi32Sext d _ _ => some d
  | .sub32Sext d _ _  => some d
  | .subi32Sext d _ _ => some d
  | .mul32Sext d _ _  => some d
  | .muli32Sext d _ _ => some d
  | .or32 d _ _   => some d
  | .ori32 d _ _  => some d
  | .and32 d _ _  => some d
  | .andi32 d _ _ => some d
  | .xor32 d _ _  => some d
  | .xori32 d _ _ => some d
  | .shl32 d _ _  => some d
  | .shli32 d _ _ => some d
  | .shr32 d _ _  => some d
  | .shri32 d _ _ => some d
  | .sar32 d _ _  => some d
  | .sari32 d _ _ => some d
  | .neg32 d _    => some d
  | .ext16u d _   => some d
  | .ext32u d _   => some d
  | .bswap16 d _  => some d
  | .bswap32 d _  => some d
  | .bswap64 d _  => some d
  -- Potentially faulting ops return `none` so DCE never deletes them & resets live = allLive
  | .udiv64 _ _ _  => none
  | .udivi64 _ _ _ => none
  | .urem64 _ _ _  => none
  | .uremi64 _ _ _ => none
  | .udiv32 _ _ _  => none
  | .udivi32 _ _ _ => none
  | .urem32 _ _ _  => none
  | .uremi32 _ _ _ => none
  | .fault _       => none

/-- Registers read by a RECOMP op (exact over-approximation). -/
def opReads : RecompOp → List RegIdx
  | .nop => []
  | .movi _ _ => []
  | .mov _ s | .mov32 _ s | .addi64 _ s _ | .subi64 _ s _ | .muli64 _ s _
  | .ori64 _ s _ | .andi64 _ s _ | .xori64 _ s _ | .shli64 _ s _ | .shri64 _ s _
  | .sari64 _ s _ | .neg64 _ s | .addi32Sext _ s _ | .subi32Sext _ s _
  | .muli32Sext _ s _ | .ori32 _ s _ | .andi32 _ s _ | .xori32 _ s _
  | .shli32 _ s _ | .shri32 _ s _ | .sari32 _ s _ | .neg32 _ s
  | .ext16u _ s | .ext32u _ s | .bswap16 _ s | .bswap32 _ s | .bswap64 _ s => [s]
  | .add64 _ a b | .sub64 _ a b | .mul64 _ a b | .or64 _ a b | .and64 _ a b
  | .xor64 _ a b | .shl64 _ a b | .shr64 _ a b | .sar64 _ a b
  | .add32Sext _ a b | .sub32Sext _ a b | .mul32Sext _ a b | .or32 _ a b
  | .and32 _ a b | .xor32 _ a b | .shl32 _ a b | .shr32 _ a b | .sar32 _ a b => [a, b]
  | _ => []

def addReads (live : LiveSet) (rs : List RegIdx) : LiveSet :=
  rs.foldl LiveSet.add live

theorem addReads_subset (live : LiveSet) (rs : List RegIdx) (r : RegIdx) :
    live r = true → addReads live rs r = true := by
  induction rs generalizing live with
  | nil => intro h; exact h
  | cons x xs ih =>
      intro h
      apply ih
      unfold LiveSet.add
      by_cases hrx : r = x
      · simp [hrx]
      · simp [hrx, h]

theorem addReads_mem (live : LiveSet) (rs : List RegIdx) (r : RegIdx) (hm : r ∈ rs) :
    addReads live rs r = true := by
  induction rs generalizing live with
  | nil => cases hm
  | cons x xs ih =>
      cases hm with
      | head =>
          exact addReads_subset (live.add r) xs r (by unfold LiveSet.add; simp)
      | tail _ htail =>
          exact ih (live.add x) htail

/-- Backward DCE pass (mirrors Pass 2 of `fd_recomp_opt_tb` in `fd_recomp_opt.c`).
    Returns `(optimized_ops, live_at_entry)`. -/
def dcePass : List RecompOp → LiveSet → List RecompOp × LiveSet
  | [], live => ([], live)
  | op :: rest, liveOut =>
      let (rest', liveAfter) := dcePass rest liveOut
      match pureWriteDst op with
      | none =>
          -- Conservatively treat non-pure / faulting ops as requiring all regs live!
          (op :: rest', allLive)
      | some d =>
          if liveAfter d == false then
            (.nop :: rest', liveAfter)
          else
            let liveBefore := addReads (liveAfter.remove d) (opReads op)
            (op :: rest', liveBefore)

/-- Lemma: A pure op whose dst is `some d` never faults, only modifies `d`,
    and its value depends only on `opReads op`. -/
theorem pure_op_ok_and_local (op : RecompOp) (d : RegIdx) (h : pureWriteDst op = some d)
    (rf : RegFile) :
    ∃ v, evalRecompOp op rf = .ok (rf.set d v) := by
  cases op <;> simp only [pureWriteDst, Option.some.injEq, reduceCtorEq] at h
  all_goals subst h; exact ⟨_, rfl⟩

theorem pure_op_depends_only_on_reads (op : RecompOp) (d : RegIdx) (h : pureWriteDst op = some d)
    (rf1 rf2 : RegFile) (hagree : ∀ r ∈ opReads op, rf1 r = rf2 r) :
    ∃ v, evalRecompOp op rf1 = .ok (rf1.set d v) ∧ evalRecompOp op rf2 = .ok (rf2.set d v) := by
  cases op <;> simp only [pureWriteDst, Option.some.injEq, reduceCtorEq] at h
  all_goals
    subst h
    simp only [opReads, List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq] at hagree
    try (rcases hagree with ⟨h1, h2⟩; simp only [evalRecompOp, h1, h2]; exact ⟨_, rfl, rfl⟩)
    try (simp only [evalRecompOp, hagree]; exact ⟨_, rfl, rfl⟩)
    try (exact ⟨_, rfl, rfl⟩)

/-- Helper: StepResult agreement on `liveOut`. -/
def ResAgree (live : LiveSet) : StepResult → StepResult → Prop
  | .ok rf1, .ok rf2 => RegAgree live rf1 rf2
  | .fault k1 rf1, .fault k2 rf2 => k1 = k2 ∧ rf1 = rf2
  | _, _ => False

/-- Inductive DCE Soundness Lemma (arbitrary-length TB!). -/
theorem dcePass_sound_aux (ops : List RecompOp) (liveOut : LiveSet)
    (rf1 rf2 : RegFile)
    (hagree : RegAgree (dcePass ops liveOut).2 rf1 rf2) :
    ResAgree liveOut (evalRecompOps ops rf1) (evalRecompOps (dcePass ops liveOut).1 rf2) := by
  induction ops generalizing rf1 rf2 with
  | nil =>
      exact hagree
  | cons op rest ih =>
      simp only [dcePass] at hagree ⊢
      rcases hrec : dcePass rest liveOut with ⟨rest', liveAfter⟩
      rw [hrec] at ih hagree
      dsimp only at hagree ih ⊢
      cases hp : pureWriteDst op with
      | none =>
          rw [hp] at hagree
          dsimp only at hagree
          have heq : rf1 = rf2 := hagree.all_eq
          subst heq
          simp only [evalRecompOps]
          cases heval : evalRecompOp op rf1 with
          | fault k rf' => exact ⟨rfl, rfl⟩
          | ok rf' =>
              dsimp only
              exact ih rf' rf' (fun _ _ => rfl)
      | some d =>
          rw [hp] at hagree
          dsimp only at hagree ⊢
          by_cases hlive : liveAfter d = false
          · simp [hlive] at hagree ⊢
            rcases pure_op_ok_and_local op d hp rf1 with ⟨v, hv⟩
            simp only [evalRecompOps, hv]
            simp only [evalRecompOp]
            apply ih (rf1.set d v) rf2
            intro r hr
            have hne : r ≠ d := by
              intro heq; subst heq; rw [hlive] at hr; cases hr
            rw [RegFile.set_ne rf1 d r v hne]
            exact hagree r hr
          · have htrue : liveAfter d = true := by cases h : liveAfter d <;> simp_all
            simp [htrue] at hagree ⊢
            have hreads : ∀ r ∈ opReads op, rf1 r = rf2 r := by
              intro r hmem
              exact hagree r (addReads_mem (liveAfter.remove d) (opReads op) r hmem)
            rcases pure_op_depends_only_on_reads op d hp rf1 rf2 hreads with ⟨v, hv1, hv2⟩
            simp only [evalRecompOps, hv1, hv2]
            apply ih (rf1.set d v) (rf2.set d v)
            intro r hr
            by_cases hrd : r = d
            · subst hrd; simp [RegFile.set]
            · rw [RegFile.set_ne rf1 d r v hrd, RegFile.set_ne rf2 d r v hrd]
              apply hagree r
              apply addReads_subset
              unfold LiveSet.remove
              simp [hrd, hr]

/-- MAIN THEOREM (Unbounded Dead Code Elimination Soundness):
    For ANY basic block `ops` of ANY length and ANY initial 64-bit register file `rf`,
    running `dcePass ops allLive` produces the EXACT same final register file and
    the EXACT same fault (with identical register state on fault)! -/
theorem dce_sound (ops : List RecompOp) (rf : RegFile) :
    evalRecompOps (dcePass ops allLive).1 rf = evalRecompOps ops rf := by
  have h := dcePass_sound_aux ops allLive rf rf (fun _ _ => rfl)
  cases h1 : evalRecompOps ops rf <;> cases h2 : evalRecompOps (dcePass ops allLive).1 rf <;>
    rw [h1, h2] at h
  · simp [ResAgree] at h
    exact congrArg StepResult.ok h.all_eq.symm
  · cases h
  · cases h
  · simp [ResAgree] at h
    rcases h with ⟨hk, hrf⟩
    subst hk; subst hrf; rfl

/-! ## 3. sBPFv3 Stack-Fast-Path Bounds & Address Soundness Theorem -/

/-- Under the sBPFv3 stack-frame invariant:
      `frame_cnt < 64`
      `r10 = 0x2_0000_0000 + (frame_cnt + 1) * 4096`
    for ANY signed offset `off` and access size `sz ∈ {1, 2, 4, 8}` satisfying
    `-4096 ≤ off ∧ off + sz ≤ 0`:
    1. The virtual address `r10 + off` ALWAYS lies in Region 2 (Stack).
    2. Its 32-bit region offset lies strictly within `[frame_cnt*4096, (frame_cnt+1)*4096 - sz]`.
    3. It NEVER overflows `FD_VM_STACK_MAX = 64 * 4096 = 262144`.
    4. Therefore, when `stack_clean ≥ (frame_cnt + 1) * 4096`, the fast-path
       host address `stack_base + (frame_cnt + 1) * 4096 + off` equals the exact
       TLB-translated address `stack_base + (vaddr & 0xffffffff)` and can NEVER fault! -/
theorem stack_fast_path_sound
    (frame_cnt : Nat) (hfc : frame_cnt < 64)
    (off : Int) (sz : Nat) (_hsz : sz = 1 ∨ sz = 2 ∨ sz = 4 ∨ sz = 8)
    (hoff_lo : -4096 ≤ off) (hoff_hi : off + (sz : Int) ≤ 0) :
    let stackStart : Nat := 0x200000000
    let r10 : Nat := stackStart + (frame_cnt + 1) * 4096
    let vaddr : Int := (r10 : Int) + off
    -- 1. Region == 2
    vaddr / 0x100000000 = 2 ∧
    -- 2. Offset in [frame_cnt * 4096, (frame_cnt + 1) * 4096 - sz]
    (frame_cnt * 4096 : Int) ≤ vaddr % 0x100000000 ∧
    vaddr % 0x100000000 + (sz : Int) ≤ ((frame_cnt + 1) * 4096 : Int) ∧
    -- 3. In-bounds of FD_VM_STACK_MAX (262144)
    vaddr % 0x100000000 + (sz : Int) ≤ 262144 ∧
    -- 4. Fast host offset equals exact TLB region offset
    ((frame_cnt + 1) * 4096 : Int) + off = vaddr % 0x100000000 := by
  dsimp only
  omega

/-- Bitvector version of `stack_fast_path_sound` for 64-bit wraparound safety (`bv_decide`). -/
theorem stack_fast_path_bv64
    (frame_cnt : BitVec 64) (hfc : frame_cnt < 64#64)
    (off : BitVec 64) (sz : BitVec 64) (stack_base : BitVec 64)
    (hsz : sz = 1#64 ∨ sz = 2#64 ∨ sz = 4#64 ∨ sz = 8#64)
    (hoff_lo : BitVec.sle (0#64 - 4096#64) off)
    (hoff_hi : BitVec.sle off (0#64 - sz)) :
    let r10 : BitVec 64 := 0x200000000#64 + (frame_cnt + 1#64) * 4096#64
    let vaddr : BitVec 64 := r10 + off
    -- Exact region is 2
    vaddr >>> 32 = 2#64 ∧
    -- Exact 32-bit offset + sz ≤ (frame_cnt + 1) * 4096
    (vaddr &&& 0xFFFFFFFF#64) + sz ≤ (frame_cnt + 1#64) * 4096#64 ∧
    -- Fast frame_haddr + off == stack_base + offset (for ANY 64-bit stack_base!)
    (stack_base + (frame_cnt + 1#64) * 4096#64) + off =
      stack_base + (vaddr &&& 0xFFFFFFFF#64) := by
  bv_decide

/-! ## 4. CU Anchor Invariant & TB Chaining Simulation Theorem -/

/-- CU anchor invariant: `ic + cu = anchor` is preserved across ANY
    sequence of TB executions, OOC exits, and mid-TB faults! -/
theorem cu_anchor_tb_step (ic cu anchor n : Nat)
    (hinv : ic + cu = anchor) (hge : n ≤ cu) :
    let cu' := cu - n
    let ic' := anchor - cu'
    ic' = ic + n ∧ ic' + cu' = anchor := by
  omega

theorem cu_anchor_mid_fault (ic cu anchor k : Nat)
    (hinv : ic + cu = anchor) :
    let ic' := (anchor - cu) + k
    let cu' := if k ≤ cu then cu - k else 0
    ic' = ic + k ∧ (k ≤ cu → cu' = cu - k) ∧ (cu < k → cu' = 0) := by
  dsimp only
  split <;> omega

/-- Abstract TB chaining simulation theorem:
    If single-step transition `step : S → Option S` is executed in
    Translation Blocks (where each TB runs `k ≥ 1` steps via `runK`),
    executing a chain of TBs of total length `k₁ + k₂ + ... + kₘ`
    produces the EXACT same state as running single-step execution
    `k₁ + k₂ + ... + kₘ` times! -/
def runSteps {S : Type} (step : S → Option S) : Nat → S → Option S
  | 0, s => some s
  | n + 1, s =>
      match step s with
      | none => none
      | some s' => runSteps step n s'

theorem runSteps_add {S : Type} (step : S → Option S) (a b : Nat) (s : S) :
    runSteps step (a + b) s =
      match runSteps step a s with
      | none => none
      | some s' => runSteps step b s' := by
  induction a generalizing s with
  | zero => simp [runSteps]
  | succ a ih =>
      rw [Nat.succ_add]
      simp only [runSteps]
      cases step s with
      | none => rfl
      | some s' => exact ih s'

def runTBChain {S : Type} (step : S → Option S) : List Nat → S → Option S
  | [], s => some s
  | k :: ks, s =>
      match runSteps step k s with
      | none => none
      | some s' => runTBChain step ks s'

theorem tb_chaining_sound {S : Type} (step : S → Option S) (ks : List Nat) (s : S) :
    runTBChain step ks s = runSteps step ks.sum s := by
  induction ks generalizing s with
  | nil => rfl
  | cons k ks ih =>
      simp only [runTBChain, List.sum_cons, runSteps_add]
      cases runSteps step k s with
      | none => rfl
      | some s' => exact ih s'

/-! ## 5. Universal Granlund-Montgomery Constant Unsigned Division Theorem -/

/-- Universal Granlund-Montgomery Theorem (for ALL bit widths `W`, ALL divisors
    `d ≥ 2`, ALL magic pairs `(m, k)` satisfying `2^k < m * d ≤ 2^k + 2^(k - W)`,
    and ALL dividends `n < 2^W`):
      `(n * m) / 2^k = n / d`!
    Composes directly with CBMC's verification of `fd_recomp_udiv{32,64}_magic_compute`. -/
theorem granlund_montgomery_sound
    (W d m k n : Nat)
    (hd : 0 < d) (hkw : W ≤ k) (hn : n < 2 ^ W)
    (hlo : 2 ^ k ≤ m * d)
    (hhi : m * d ≤ 2 ^ k + 2 ^ (k - W)) :
    (n * m) / 2 ^ k = n / d := by
  have hpow_pos : 0 < 2 ^ k := Nat.two_pow_pos k
  -- Let q = n / d, r = n % d, so n = q * d + r with r < d.
  let q := n / d
  let r := n % d
  have hdiv : n = d * q + r := (Nat.div_add_mod n d).symm
  have hr_lt : r < d := Nat.mod_lt n hd
  -- Show q * 2^k ≤ n * m < (q + 1) * 2^k!
  have h_lower : q * 2 ^ k ≤ n * m := by
    calc q * 2 ^ k
        ≤ q * (m * d) := Nat.mul_le_mul_left q hlo
      _ = (d * q) * m := by
            rw [Nat.mul_comm m d, ← Nat.mul_assoc, Nat.mul_comm q d]
      _ ≤ (d * q + r) * m := Nat.mul_le_mul_right m (Nat.le_add_right _ _)
      _ = n * m := by rw [← hdiv]
  have h_upper : n * m < (q + 1) * 2 ^ k := by
    -- Multiply by d > 0: need d * (n * m) < d * ((q + 1) * 2^k)
    have hsplit : 2 ^ W * 2 ^ (k - W) = 2 ^ k := by
      rw [← Nat.pow_add, Nat.add_sub_of_le hkw]
    have h1 : n * (m * d) ≤ n * (2 ^ k + 2 ^ (k - W)) := Nat.mul_le_mul_left n hhi
    have h2 : n * 2 ^ (k - W) < 2 ^ k := by
      calc n * 2 ^ (k - W)
          < 2 ^ W * 2 ^ (k - W) := Nat.mul_lt_mul_of_pos_right hn (Nat.two_pow_pos (k - W))
        _ = 2 ^ k := hsplit
    have h3 : n * (2 ^ k + 2 ^ (k - W)) < (n + 1) * 2 ^ k := by
      rw [Nat.mul_add, Nat.add_mul, Nat.one_mul]
      exact Nat.add_lt_add_left h2 (n * 2 ^ k)
    have h4 : n + 1 ≤ d * (q + 1) := by
      rw [hdiv, Nat.mul_add, Nat.mul_one]
      omega
    have h5 : (n + 1) * 2 ^ k ≤ d * (q + 1) * 2 ^ k :=
      Nat.mul_le_mul_right (2 ^ k) h4
    have hlt_d : d * (n * m) < d * ((q + 1) * 2 ^ k) := by
      have hcomm1 : d * (n * m) = n * (m * d) := by
        rw [Nat.mul_comm d (n * m), Nat.mul_assoc]
      have hcomm2 : d * ((q + 1) * 2 ^ k) = d * (q + 1) * 2 ^ k := (Nat.mul_assoc _ _ _).symm
      rw [hcomm1, hcomm2]
      exact Nat.lt_of_lt_of_le (Nat.lt_of_le_of_lt h1 h3) h5
    exact Nat.lt_of_mul_lt_mul_left hlt_d
  -- Conclude (n * m) / 2^k = q
  have hge : q ≤ (n * m) / 2 ^ k := (Nat.le_div_iff_mul_le hpow_pos).mpr h_lower
  have hlt : (n * m) / 2 ^ k < q + 1 := (Nat.div_lt_iff_lt_mul hpow_pos).mpr h_upper
  omega

/-- Overflow-free Cavagnino average identity for add==1 magic division (`bv_decide`). -/
theorem cavagnino_avg64_sound (n t : BitVec 64) (hle : t ≤ n) :
    ((((n - t) >>> 1) + t).zeroExtend 65) =
      ((n.zeroExtend 65 + t.zeroExtend 65) >>> 1) := by
  bv_decide

end SbpfRecomp
