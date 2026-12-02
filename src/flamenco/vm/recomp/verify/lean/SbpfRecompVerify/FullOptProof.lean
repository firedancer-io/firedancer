import SbpfRecompVerify.FullSemantics
import SbpfRecompVerify.OptProof

/-!
# Complete Unbounded Optimizer Soundness Proof (Pass 1 + Pass 2 over Full RECOMP IR)

Formally verifies the complete 2-pass optimizer mirroring `src/flamenco/vm/recomp/fd_recomp_opt.c`
for **arbitrary-length** Translation Blocks (`ops : List FullRecompOp`):

- **Pass 1 (Forward Abstract Interpretation)**:
  Tracks `(constVal, copyOf, r10Off, isU32, r10Clean)` across all 11 guest registers:
  - Copy propagation on source operands
  - Constant propagation & constant folding (including div-by-zero folding to `faultOp`)
  - Register-to-immediate operand weakening
  - Algebraic identities (`x+0`, `x-0`, `x-x`, `x*0`, `x*1`, `x/1`, `x%1`, `x|0`, `x&0`, `x&-1`, `x^0`, `x^x`, shifts by 0)
  - Power-of-2 strength reduction (`MULI -> SHLI`, `UDIVI -> SHRI`, `UREMI -> ANDI`)
  - `isU32` tracking & redundant `EXT32U` / `MOV32` elimination
  - Derived `r10 + delta` pointer tracking & `STACK_FAST` promotion for `LD` / `ST` / `STI`
  - Constant `BRCOND` folding to `GOTO_TB`
  - Exact `killReg` invalidation (including clearing all `r10Off` when `r10` is written)
- **Pass 2 (Backward Fault-Preserving Dead-Code Elimination)**:
  Liveness analysis over full RECOMP IR (pure ops, memory ops, and terminators), eliminating
  dead pure register writes while preserving every fault, memory store, and terminator.

Master theorem `full_opt_tb_sound`:
  `evalFullRecompTB prog syscalls (optFullTB tb) st = evalFullRecompTB prog syscalls tb st`
for ANY TB of ANY length and ANY initial `VMState` with canonical stack coherence.
-/

namespace SbpfRecomp

/-! ### Pass 1: Abstract State & Soundness Invariant -/

/-- Forward abstract state tracked by Pass 1 of `fd_recomp_opt_tb`. -/
structure AbsState where
  constVal : RegIdx → Option (BitVec 64)
  copyOf   : RegIdx → Option RegIdx
  r10Off   : RegIdx → Option Int
  isU32    : RegIdx → Bool
  r10Clean : Bool

def AbsState.init (allowStackFast : Bool) : AbsState :=
  { constVal := fun _ => none
    copyOf   := fun _ => none
    r10Off   := fun r => if allowStackFast && r.val == 10 then some 0 else none
    isU32    := fun _ => false
    r10Clean := allowStackFast }

/-- Concrete soundness invariant tying `AbsState` to the concrete `VMState`. -/
def AbsState.Sound (a : AbsState) (st : VMState) : Prop :=
  (∀ r v,   a.constVal r = some v → st.rf r = v) ∧
  (∀ r src, a.copyOf r = some src → st.rf r = st.rf src) ∧
  (∀ r off, a.r10Off r = some off →
      a.r10Clean = true ∧ st.rf r = st.rf ⟨10, by omega⟩ + BitVec.ofInt 64 off) ∧
  (∀ r,     a.isU32 r = true → zext32 ((st.rf r).truncate 32) = st.rf r) ∧
  (a.r10Clean = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem)

theorem AbsState.init_sound (allowStackFast : Bool) (st : VMState)
    (hcoh : allowStackFast = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem) :
    (AbsState.init allowStackFast).Sound st := by
  refine ⟨(fun _ _ h => by cases h),
          (fun _ _ h => by cases h),
          (fun r off h => ?_),
          (fun _ h => by cases h),
          hcoh⟩
  unfold AbsState.init at h
  dsimp only [] at h
  by_cases hc : (allowStackFast && r.val == 10) = true
  · simp only [hc, ↓reduceIte, Option.some.injEq] at h
    simp only [Bool.and_eq_true, beq_iff_eq] at hc
    subst h
    have hr : r = ⟨10, by omega⟩ := Fin.ext hc.2
    rw [hr]
    exact ⟨hc.1, by simp⟩
  · simp [hc] at h

/-- Resolve copy chains (1 step, matching `fd_recomp_opt.c`). -/
def AbsState.resolveCopy (a : AbsState) (r : RegIdx) : RegIdx :=
  match a.copyOf r with
  | some src => src
  | none     => r

theorem AbsState.resolveCopy_eq {a : AbsState} {st : VMState} (hs : a.Sound st) (r : RegIdx) :
    st.rf (a.resolveCopy r) = st.rf r := by
  unfold AbsState.resolveCopy
  cases hc : a.copyOf r with
  | none     => rfl
  | some src => exact (hs.2.1 r src hc).symm

/-- Invalidate all abstract facts referencing register `d` before/after writing `d`
    (mirrors `kill_reg` in `fd_recomp_opt.c`). -/
def AbsState.killReg (a : AbsState) (d : RegIdx) : AbsState :=
  let r10c := if d.val == 10 then false else a.r10Clean
  { constVal := fun r => if r == d then none else a.constVal r
    copyOf   := fun r =>
      if r == d then none
      else match a.copyOf r with
           | some src => if src == d then none else some src
           | none     => none
    r10Off   := fun r =>
      if !r10c || r == d then none else a.r10Off r
    isU32    := fun r => if r == d then false else a.isU32 r
    r10Clean := r10c }

theorem AbsState.killReg_sound {a : AbsState} {st : VMState} (hs : a.Sound st)
    (d : RegIdx) (v : BitVec 64) :
    (a.killReg d).Sound { st with rf := st.rf.set d v } := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · -- constVal
    intro r cv h
    unfold AbsState.killReg at h; dsimp only [] at h
    by_cases hrd : r = d
    · simp [hrd] at h
    · have hne : (r == d) = false := beq_false_of_ne hrd
      simp only [hne, Bool.false_eq_true, ↓reduceIte] at h
      dsimp only []
      rw [RegFile.set_ne st.rf d r v hrd]
      exact hs.1 r cv h
  · -- copyOf
    intro r src h
    unfold AbsState.killReg at h; dsimp only [] at h
    by_cases hrd : r = d
    · simp [hrd] at h
    · have hne : (r == d) = false := beq_false_of_ne hrd
      simp only [hne, Bool.false_eq_true, ↓reduceIte] at h
      cases hcp : a.copyOf r with
      | none => simp [hcp] at h
      | some s0 =>
          rw [hcp] at h
          by_cases hsd : s0 = d
          · simp [hsd] at h
          · have hsne : (s0 == d) = false := beq_false_of_ne hsd
            simp only [hsne, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
            subst h
            dsimp only []
            rw [RegFile.set_ne st.rf d r v hrd, RegFile.set_ne st.rf d s0 v hsd]
            exact hs.2.1 r s0 hcp
  · -- r10Off
    intro r off h
    unfold AbsState.killReg at h; dsimp only [] at h
    by_cases hkill : (! (if d.val == 10 then false else a.r10Clean) || (r == d)) = true
    · simp only [hkill, ↓reduceIte] at h; cases h
    · simp only [hkill, Bool.false_eq_true, ↓reduceIte] at h
      have hrd : r ≠ d := by
        intro heq; subst heq; simp at hkill
      have hd10 : d.val ≠ 10 := by
        intro heq; simp [heq] at hkill
      have hr10_ne : (⟨10, by omega⟩ : RegIdx) ≠ d := by
        intro heq; exact hd10 (by rw [← heq])
      have ⟨hrc, heq⟩ := hs.2.2.1 r off h
      refine ⟨by unfold AbsState.killReg; simp [hd10, hrc], ?_⟩
      dsimp only []
      rw [RegFile.set_ne st.rf d r v hrd, RegFile.set_ne st.rf d ⟨10, by omega⟩ v hr10_ne]
      exact heq
  · -- isU32
    intro r h
    unfold AbsState.killReg at h; dsimp only [] at h
    by_cases hrd : r = d
    · simp [hrd] at h
    · have hne : (r == d) = false := beq_false_of_ne hrd
      simp only [hne, Bool.false_eq_true, ↓reduceIte] at h
      dsimp only []
      rw [RegFile.set_ne st.rf d r v hrd]
      exact hs.2.2.2.1 r h
  · -- r10Clean -> StackCoherent
    intro hrc
    unfold AbsState.killReg at hrc; dsimp only [] at hrc
    by_cases hd10 : d.val = 10
    · simp [hd10] at hrc
    · simp only [beq_false_of_ne hd10, Bool.false_eq_true, ↓reduceIte] at hrc
      have hr10_ne : (⟨10, by omega⟩ : RegIdx) ≠ d := fun heq => hd10 (by rw [← heq])
      dsimp only []
      rw [RegFile.set_ne st.rf d ⟨10, by omega⟩ v hr10_ne]
      exact hs.2.2.2.2 hrc

/-- Record a known constant value for `d` after `killReg d`. -/
def AbsState.setConst (a : AbsState) (d : RegIdx) (v : BitVec 64) : AbsState :=
  let a1 := a.killReg d
  { a1 with
    constVal := fun r => if r == d then some v else a1.constVal r
    isU32    := fun r => if r == d then (v >>> 32 == 0#64) else a1.isU32 r }

private theorem u32_of_shr32_zero (v : BitVec 64) (h : (v >>> 32 == 0#64) = true) :
    zext32 (v.truncate 32) = v := by
  unfold zext32
  revert h
  bv_decide

theorem AbsState.setConst_sound {a : AbsState} {st : VMState} (hs : a.Sound st)
    (d : RegIdx) (v : BitVec 64) :
    (a.setConst d v).Sound { st with rf := st.rf.set d v } := by
  have hk := a.killReg_sound hs d v
  refine ⟨?_, hk.2.1, hk.2.2.1, ?_, hk.2.2.2.2⟩
  · intro r cv h
    unfold AbsState.setConst at h; dsimp only [] at h
    by_cases hrd : r = d
    · subst hrd; simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at h
      subst h; exact RegFile.set_eq st.rf r v
    · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
      exact hk.1 r cv h
  · intro r h
    unfold AbsState.setConst at h; dsimp only [] at h
    by_cases hrd : r = d
    · subst hrd; simp only [beq_self_eq_true, ↓reduceIte] at h
      dsimp only []
      rw [RegFile.set_eq st.rf r v]
      exact u32_of_shr32_zero v h
    · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
      exact hk.2.2.2.1 r h

/-- Record `d` as a copy of `src` (inheriting `constVal`, `r10Off`, `isU32` from `src`). -/
def AbsState.setCopy (a : AbsState) (d src : RegIdx) : AbsState :=
  if d == src then a
  else
    let a1 := a.killReg d
    let r10o := if a1.r10Clean then a.r10Off src else none
    { a1 with
      constVal := fun r => if r == d then a.constVal src else a1.constVal r
      copyOf   := fun r => if r == d then some src else a1.copyOf r
      r10Off   := fun r => if r == d then r10o else a1.r10Off r
      isU32    := fun r => if r == d then a.isU32 src else a1.isU32 r }

theorem AbsState.setCopy_sound {a : AbsState} {st : VMState} (hs : a.Sound st)
    (d src : RegIdx) :
    (a.setCopy d src).Sound { st with rf := st.rf.set d (st.rf src) } := by
  unfold AbsState.setCopy
  by_cases hds : d = src
  · subst hds
    simp only [beq_self_eq_true, ↓reduceIte]
    have hrf : st.rf.set d (st.rf d) = st.rf := by
      funext r; unfold RegFile.set; by_cases h : r = d <;> simp [h]
    rw [hrf]
    exact hs
  · simp only [beq_false_of_ne hds, Bool.false_eq_true, ↓reduceIte]
    have hk := a.killReg_sound hs d (st.rf src)
    refine ⟨?_, ?_, ?_, ?_, hk.2.2.2.2⟩
    · intro r cv h; dsimp only [] at h
      by_cases hrd : r = d
      · subst hrd; simp only [beq_self_eq_true, ↓reduceIte] at h
        dsimp only []; rw [RegFile.set_eq]; exact hs.1 src cv h
      · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
        exact hk.1 r cv h
    · intro r s0 h; dsimp only [] at h
      by_cases hrd : r = d
      · subst hrd; simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at h
        subst h; dsimp only []
        rw [RegFile.set_eq, RegFile.set_ne st.rf r src _ (Ne.symm hds)]
      · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
        exact hk.2.1 r s0 h
    · intro r off h; dsimp only [] at h
      by_cases hrd : r = d
      · subst hrd; simp only [beq_self_eq_true, ↓reduceIte] at h
        by_cases hrc : (a.killReg r).r10Clean = true
        · simp only [hrc, ↓reduceIte] at h
          have hd10 : r.val ≠ 10 := by
            intro h10; simp [AbsState.killReg, h10] at hrc
          have hr10_ne : (⟨10, by omega⟩ : RegIdx) ≠ r := fun heq => hd10 (by rw [← heq])
          have ⟨_, heq⟩ := hs.2.2.1 src off h
          refine ⟨hrc, ?_⟩
          dsimp only []
          rw [RegFile.set_eq, RegFile.set_ne st.rf r ⟨10, by omega⟩ _ hr10_ne]
          exact heq
        · simp [hrc] at h
      · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
        exact hk.2.2.1 r off h
    · intro r h; dsimp only [] at h
      by_cases hrd : r = d
      · subst hrd; simp only [beq_self_eq_true, ↓reduceIte] at h
        dsimp only []; rw [RegFile.set_eq]; exact hs.2.2.2.1 src h
      · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
        exact hk.2.2.2.1 r h

/-- Record `d` as an `r10 + off` derived pointer (when `r10` remains clean). -/
def AbsState.setR10Off (a : AbsState) (d : RegIdx) (off : Int) : AbsState :=
  let a1 := a.killReg d
  if a1.r10Clean then
    { a1 with r10Off := fun r => if r == d then some off else a1.r10Off r }
  else a1

theorem AbsState.setR10Off_sound {a : AbsState} {st : VMState} (hs : a.Sound st)
    (d : RegIdx) (off : Int) (v : BitVec 64)
    (hv : (a.killReg d).r10Clean = true → v = st.rf ⟨10, by omega⟩ + BitVec.ofInt 64 off) :
    (a.setR10Off d off).Sound { st with rf := st.rf.set d v } := by
  have hk := a.killReg_sound hs d v
  unfold AbsState.setR10Off
  by_cases hrc : (a.killReg d).r10Clean = true
  · simp only [hrc, ↓reduceIte]
    refine ⟨hk.1, hk.2.1, ?_, hk.2.2.2.1, fun _ => hk.2.2.2.2 hrc⟩
    intro r o h; dsimp only [] at h
    by_cases hrd : r = d
    · subst hrd; simp only [beq_self_eq_true, ↓reduceIte, Option.some.injEq] at h
      subst h
      have hd10 : r.val ≠ 10 := by intro h10; simp [AbsState.killReg, h10] at hrc
      have hr10_ne : (⟨10, by omega⟩ : RegIdx) ≠ r := fun heq => hd10 (by rw [← heq])
      refine ⟨rfl, ?_⟩
      dsimp only []
      rw [RegFile.set_eq, RegFile.set_ne st.rf r ⟨10, by omega⟩ _ hr10_ne]
      exact hv hrc
    · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
      exact ⟨rfl, (hk.2.2.1 r o h).2⟩
  · simp only [hrc, Bool.false_eq_true, ↓reduceIte]
    exact hk

/-- Mark `d` as zero-extended 32-bit (`isU32 d = true`) after `killReg d`. -/
def AbsState.setU32 (a : AbsState) (d : RegIdx) : AbsState :=
  let a1 := a.killReg d
  { a1 with isU32 := fun r => if r == d then true else a1.isU32 r }

theorem AbsState.setU32_sound {a : AbsState} {st : VMState} (hs : a.Sound st)
    (d : RegIdx) (v : BitVec 64) (hu : zext32 (v.truncate 32) = v) :
    (a.setU32 d).Sound { st with rf := st.rf.set d v } := by
  have hk := a.killReg_sound hs d v
  refine ⟨hk.1, hk.2.1, hk.2.2.1, ?_, hk.2.2.2.2⟩
  intro r h; unfold AbsState.setU32 at h; dsimp only [] at h
  by_cases hrd : r = d
  · subst hrd; dsimp only []; rw [RegFile.set_eq]; exact hu
  · simp only [beq_false_of_ne hrd, Bool.false_eq_true, ↓reduceIte] at h
    exact hk.2.2.2.1 r h

/-! ### Bitvector Helper Lemmas for Pass 1 Rewrites -/

private theorem zext32_idemp (x : BitVec 32) : zext32 ((zext32 x).truncate 32) = zext32 x := by
  unfold zext32; bv_decide

private theorem zext16_is_u32 (x : BitVec 16) : zext32 ((zext16 x).truncate 32) = zext16 x := by
  unfold zext32 zext16; bv_decide

private theorem bswap16_is_u32 (x : BitVec 16) : zext32 ((bswap16 x).truncate 32) = bswap16 x := by
  unfold bswap16 zext32 zext16; bv_decide

private theorem bswap32_is_u32 (x : BitVec 32) : zext32 ((bswap32 x).truncate 32) = bswap32 x := by
  unfold bswap32 zext32; bv_decide

private theorem sar32_is_u32 (x sh : BitVec 32) : zext32 ((sar32 x sh).truncate 32) = sar32 x sh := by
  unfold sar32; exact zext32_idemp _

/-- Power-of-2 test returning exact exponent `k < 64` when `v = 1 <<< k`. -/
def pow2Log64 (v : BitVec 64) : Option (Fin 64) :=
  if v == 0#64 || (v &&& (v - 1#64)) != 0#64 then none
  else
    let rec go : Nat → Option (Fin 64)
      | 0     => none
      | k + 1 =>
          if h : k < 64 then
            if v == (1#64 <<< k) then some ⟨k, h⟩ else go k
          else go k
    go 64

private theorem pow2Log64_go_sound (v : BitVec 64) (n : Nat) (k : Fin 64)
    (h : pow2Log64.go v n = some k) :
    v = 1#64 <<< k.val := by
  induction n with
  | zero => simp [pow2Log64.go] at h
  | succ m ih =>
      unfold pow2Log64.go at h
      split at h
      · split at h
        · rename_i heq
          cases h
          exact eq_of_beq heq
        · exact ih h
      · exact ih h

theorem pow2Log64_sound {v : BitVec 64} {k : Fin 64} (h : pow2Log64 v = some k) :
    v = 1#64 <<< k.val := by
  unfold pow2Log64 at h
  split at h
  · cases h
  · exact pow2Log64_go_sound v 64 k h

/-- Power-of-2 test for 32-bit constants returning exact exponent `k < 32`. -/
def pow2Log32 (v : BitVec 32) : Option (Fin 32) :=
  if v == 0#32 || (v &&& (v - 1#32)) != 0#32 then none
  else
    let rec go : Nat → Option (Fin 32)
      | 0     => none
      | k + 1 =>
          if h : k < 32 then
            if v == (1#32 <<< k) then some ⟨k, h⟩ else go k
          else go k
    go 32

private theorem pow2Log32_go_sound (v : BitVec 32) (n : Nat) (k : Fin 32)
    (h : pow2Log32.go v n = some k) :
    v = 1#32 <<< k.val := by
  induction n with
  | zero => simp [pow2Log32.go] at h
  | succ m ih =>
      unfold pow2Log32.go at h
      split at h
      · split at h
        · rename_i heq
          cases h
          exact eq_of_beq heq
        · exact ih h
      · exact ih h

theorem pow2Log32_sound {v : BitVec 32} {k : Fin 32} (h : pow2Log32 v = some k) :
    v = 1#32 <<< k.val := by
  unfold pow2Log32 at h
  split at h
  · cases h
  · exact pow2Log32_go_sound v 32 k h

private theorem pow2_ne_zero64 (k : Fin 64) : (1#64 <<< k.val) ≠ 0#64 := by
  have hk : k.val < 64 := k.isLt
  intro h
  have h1 := congrArg BitVec.toNat h
  simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat] at h1
  have hpow : 1 * 2 ^ k.val < 2 ^ 64 := by
    rw [Nat.one_mul]; exact Nat.pow_lt_pow_right (by omega) hk
  have : (1 <<< k.val) % 2 ^ 64 = 2 ^ k.val := by
    rw [Nat.shiftLeft_eq, Nat.one_mul]; exact Nat.mod_eq_of_lt (by rw [← Nat.one_mul (2 ^ k.val)]; exact hpow)
  rw [this] at h1
  exact (Nat.pos_iff_ne_zero.mp (Nat.two_pow_pos k.val)) h1

private theorem pow2_ne_zero32 (k : Fin 32) : (1#32 <<< k.val) ≠ 0#32 := by
  have hk : k.val < 32 := k.isLt
  intro h
  have h1 := congrArg BitVec.toNat h
  simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat] at h1
  have hpow : 1 * 2 ^ k.val < 2 ^ 32 := by
    rw [Nat.one_mul]; exact Nat.pow_lt_pow_right (by omega) hk
  have : (1 <<< k.val) % 2 ^ 32 = 2 ^ k.val := by
    rw [Nat.shiftLeft_eq, Nat.one_mul]; exact Nat.mod_eq_of_lt (by rw [← Nat.one_mul (2 ^ k.val)]; exact hpow)
  rw [this] at h1
  exact (Nat.pos_iff_ne_zero.mp (Nat.two_pow_pos k.val)) h1

/-! ### Pass 1: Pure Op Optimizer (Copy/Const Prop, Identities, Strength Reduction, `r10Off`, `isU32`) -/

/-- Optimize a single pure `RecompOp` under abstract state `a`, returning `(op', a')`.
    Mirrors Pass 1 of `fd_recomp_opt_tb` in `src/flamenco/vm/recomp/fd_recomp_opt.c`. -/
def optPass1Pure (a : AbsState) (op : RecompOp) : RecompOp × AbsState :=
  match op with
  | .nop => (.nop, a)
  | .movi d imm => (.movi d imm, a.setConst d imm)
  | .mov d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v => (.movi d v, a.setConst d v)
      | none   =>
          if d == s then (.nop, a)
          else (.mov d s, a.setCopy d s)
  | .mov32 d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := zext32 (v.truncate 32)
          (.movi d res, a.setConst d res)
      | none =>
          if a.isU32 s then
            if d == s then (.nop, a)
            else (.mov d s, a.setCopy d s)
          else (.mov32 d s, a.setU32 d)
  | .ext32u d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := zext32 (v.truncate 32)
          (.movi d res, a.setConst d res)
      | none =>
          if a.isU32 s then
            if d == s then (.nop, a)
            else (.mov d s, a.setCopy d s)
          else (.ext32u d s, a.setU32 d)
  | .ext16u d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := zext16 (v.truncate 16)
          (.movi d res, a.setConst d res)
      | none => (.ext16u d s, a.setU32 d)
  | .bswap16 d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := bswap16 (v.truncate 16)
          (.movi d res, a.setConst d res)
      | none => (.bswap16 d s, a.setU32 d)
  | .bswap32 d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := bswap32 (v.truncate 32)
          (.movi d res, a.setConst d res)
      | none => (.bswap32 d s, a.setU32 d)
  | .bswap64 d s0 =>
      let s := a.resolveCopy s0
      match a.constVal s with
      | some v =>
          let res := bswap64 v
          (.movi d res, a.setConst d res)
      | none => (.bswap64 d s, a.killReg d)
  | .add64 d s0 s1 =>
      let x := a.resolveCopy s0
      let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx + vy), a.setConst d (vx + vy))
      | none, some vy =>
          if vy == 0#64 then
            if d == x then (.nop, a) else (.mov d x, a.setCopy d x)
          else
            match a.r10Off x with
            | some off => (.addi64 d x vy, a.setR10Off d (off + vy.toInt))
            | none     => (.addi64 d x vy, a.killReg d)
      | some vx, none =>
          if vx == 0#64 then
            if d == y then (.nop, a) else (.mov d y, a.setCopy d y)
          else
            match a.r10Off y with
            | some off => (.addi64 d y vx, a.setR10Off d (off + vx.toInt))
            | none     => (.addi64 d y vx, a.killReg d)
      | none, none => (.add64 d x y, a.killReg d)
  | .addi64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx + imm), a.setConst d (vx + imm))
      | none =>
          if imm == 0#64 then
            if d == x then (.nop, a) else (.mov d x, a.setCopy d x)
          else
            match a.r10Off x with
            | some off => (.addi64 d x imm, a.setR10Off d (off + imm.toInt))
            | none     => (.addi64 d x imm, a.killReg d)
  | .sub64 d s0 s1 =>
      let x := a.resolveCopy s0
      let y := a.resolveCopy s1
      if x == y then (.movi d 0#64, a.setConst d 0#64)
      else match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx - vy), a.setConst d (vx - vy))
      | none, some vy =>
          if vy == 0#64 then
            if d == x then (.nop, a) else (.mov d x, a.setCopy d x)
          else
            match a.r10Off x with
            | some off => (.subi64 d x vy, a.setR10Off d (off - vy.toInt))
            | none     => (.subi64 d x vy, a.killReg d)
      | _, _ => (.sub64 d x y, a.killReg d)
  | .subi64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx - imm), a.setConst d (vx - imm))
      | none =>
          if imm == 0#64 then
            if d == x then (.nop, a) else (.mov d x, a.setCopy d x)
          else
            match a.r10Off x with
            | some off => (.subi64 d x imm, a.setR10Off d (off - imm.toInt))
            | none     => (.subi64 d x imm, a.killReg d)
  | .mul64 d s0 s1 =>
      let x := a.resolveCopy s0
      let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx * vy), a.setConst d (vx * vy))
      | none, some vy =>
          if vy == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if vy == 1#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else match pow2Log64 vy with
               | some k => (.shli64 d x (BitVec.ofNat 64 k.val), a.killReg d)
               | none   => (.muli64 d x vy, a.killReg d)
      | some vx, none =>
          if vx == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if vx == 1#64 then (if d == y then (.nop, a) else (.mov d y, a.setCopy d y))
          else match pow2Log64 vx with
               | some k => (.shli64 d y (BitVec.ofNat 64 k.val), a.killReg d)
               | none   => (.muli64 d y vx, a.killReg d)
      | none, none => (.mul64 d x y, a.killReg d)
  | .muli64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx * imm), a.setConst d (vx * imm))
      | none =>
          if imm == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if imm == 1#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else match pow2Log64 imm with
               | some k => (.shli64 d x (BitVec.ofNat 64 k.val), a.killReg d)
               | none   => (.muli64 d x imm, a.killReg d)
  | .udiv64 d s0 s1 =>
      let x := a.resolveCopy s0
      let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | _, some 0#64 => (.fault .divZero, a)
      | some vx, some vy => (.movi d (vx / vy), a.setConst d (vx / vy))
      | none, some vy =>
          if vy == 1#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else match pow2Log64 vy with
               | some k => (.shri64 d x (BitVec.ofNat 64 k.val), a.killReg d)
               | none   => (.udivi64 d x vy, a.killReg d)
      | _, none => (.udiv64 d x y, a.killReg d)
  | .udivi64 d s0 imm =>
      let x := a.resolveCopy s0
      if imm == 0#64 then (.fault .divZero, a)
      else match a.constVal x with
      | some vx => (.movi d (vx / imm), a.setConst d (vx / imm))
      | none =>
          if imm == 1#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else match pow2Log64 imm with
               | some k => (.shri64 d x (BitVec.ofNat 64 k.val), a.killReg d)
               | none   => (.udivi64 d x imm, a.killReg d)
  | .urem64 d s0 s1 =>
      let x := a.resolveCopy s0
      let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | _, some 0#64 => (.fault .divZero, a)
      | some vx, some vy => (.movi d (vx % vy), a.setConst d (vx % vy))
      | none, some vy =>
          if vy == 1#64 then (.movi d 0#64, a.setConst d 0#64)
          else match pow2Log64 vy with
               | some _ => (.andi64 d x (vy - 1#64), a.killReg d)
               | none   => (.uremi64 d x vy, a.killReg d)
      | _, none => (.urem64 d x y, a.killReg d)
  | .uremi64 d s0 imm =>
      let x := a.resolveCopy s0
      if imm == 0#64 then (.fault .divZero, a)
      else match a.constVal x with
      | some vx => (.movi d (vx % imm), a.setConst d (vx % imm))
      | none =>
          if imm == 1#64 then (.movi d 0#64, a.setConst d 0#64)
          else match pow2Log64 imm with
               | some _ => (.andi64 d x (imm - 1#64), a.killReg d)
               | none   => (.uremi64 d x imm, a.killReg d)
  | .or64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      if x == y then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
      else match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx ||| vy), a.setConst d (vx ||| vy))
      | none, some vy =>
          if vy == 0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else if vy == ~~~0#64 then (.movi d (~~~0#64), a.setConst d (~~~0#64))
          else (.ori64 d x vy, a.killReg d)
      | some vx, none =>
          if vx == 0#64 then (if d == y then (.nop, a) else (.mov d y, a.setCopy d y))
          else if vx == ~~~0#64 then (.movi d (~~~0#64), a.setConst d (~~~0#64))
          else (.ori64 d y vx, a.killReg d)
      | none, none => (.or64 d x y, a.killReg d)
  | .ori64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx ||| imm), a.setConst d (vx ||| imm))
      | none =>
          if imm == 0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else if imm == ~~~0#64 then (.movi d (~~~0#64), a.setConst d (~~~0#64))
          else (.ori64 d x imm, a.killReg d)
  | .and64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      if x == y then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
      else match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx &&& vy), a.setConst d (vx &&& vy))
      | none, some vy =>
          if vy == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if vy == ~~~0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.andi64 d x vy, a.killReg d)
      | some vx, none =>
          if vx == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if vx == ~~~0#64 then (if d == y then (.nop, a) else (.mov d y, a.setCopy d y))
          else (.andi64 d y vx, a.killReg d)
      | none, none => (.and64 d x y, a.killReg d)
  | .andi64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx &&& imm), a.setConst d (vx &&& imm))
      | none =>
          if imm == 0#64 then (.movi d 0#64, a.setConst d 0#64)
          else if imm == ~~~0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.andi64 d x imm, a.killReg d)
  | .xor64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      if x == y then (.movi d 0#64, a.setConst d 0#64)
      else match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx ^^^ vy), a.setConst d (vx ^^^ vy))
      | none, some vy =>
          if vy == 0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.xori64 d x vy, a.killReg d)
      | some vx, none =>
          if vx == 0#64 then (if d == y then (.nop, a) else (.mov d y, a.setCopy d y))
          else (.xori64 d y vx, a.killReg d)
      | none, none => (.xor64 d x y, a.killReg d)
  | .xori64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx ^^^ imm), a.setConst d (vx ^^^ imm))
      | none =>
          if imm == 0#64 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.xori64 d x imm, a.killReg d)
  | .shl64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx <<< (vy.toNat % 64)), a.setConst d (vx <<< (vy.toNat % 64)))
      | none, some vy =>
          if vy.toNat % 64 == 0 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.shli64 d x vy, a.killReg d)
      | _, none => (.shl64 d x y, a.killReg d)
  | .shli64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx <<< (imm.toNat % 64)), a.setConst d (vx <<< (imm.toNat % 64)))
      | none =>
          if imm.toNat % 64 == 0 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.shli64 d x imm, a.killReg d)
  | .shr64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (vx >>> (vy.toNat % 64)), a.setConst d (vx >>> (vy.toNat % 64)))
      | none, some vy =>
          if vy.toNat % 64 == 0 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.shri64 d x vy, a.killReg d)
      | _, none => (.shr64 d x y, a.killReg d)
  | .shri64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (vx >>> (imm.toNat % 64)), a.setConst d (vx >>> (imm.toNat % 64)))
      | none =>
          if imm.toNat % 64 == 0 then (if d == x then (.nop, a) else (.mov d x, a.setCopy d x))
          else (.shri64 d x imm, a.killReg d)
  | .sar64 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy => (.movi d (sar64 vx vy), a.setConst d (sar64 vx vy))
      | none, some vy => (.sari64 d x vy, a.killReg d)
      | _, none => (.sar64 d x y, a.killReg d)
  | .sari64 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (sar64 vx imm), a.setConst d (sar64 vx imm))
      | none    => (.sari64 d x imm, a.killReg d)
  | .neg64 d s0 =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx => (.movi d (0#64 - vx), a.setConst d (0#64 - vx))
      | none    => (.neg64 d x, a.killReg d)
  -- 32-bit sign-extending ops
  | .add32Sext d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := sext32 (vx.truncate 32 + vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.addi32Sext d x (vy.truncate 32), a.killReg d)
      | some vx, none => (.addi32Sext d y (vx.truncate 32), a.killReg d)
      | none, none    => (.add32Sext d x y, a.killReg d)
  | .addi32Sext d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := sext32 (vx.truncate 32 + imm)
          (.movi d r, a.setConst d r)
      | none => (.addi32Sext d x imm, a.killReg d)
  | .sub32Sext d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      if x == y then (.movi d 0#64, a.setConst d 0#64)
      else match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := sext32 (vx.truncate 32 - vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.subi32Sext d x (vy.truncate 32), a.killReg d)
      | _, _ => (.sub32Sext d x y, a.killReg d)
  | .subi32Sext d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := sext32 (vx.truncate 32 - imm)
          (.movi d r, a.setConst d r)
      | none => (.subi32Sext d x imm, a.killReg d)
  | .mul32Sext d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := sext32 (vx.truncate 32 * vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.muli32Sext d x (vy.truncate 32), a.killReg d)
      | some vx, none => (.muli32Sext d y (vx.truncate 32), a.killReg d)
      | none, none    => (.mul32Sext d x y, a.killReg d)
  | .muli32Sext d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := sext32 (vx.truncate 32 * imm)
          (.movi d r, a.setConst d r)
      | none => (.muli32Sext d x imm, a.killReg d)
  -- 32-bit zero-extending ops (all set isU32!)
  | .udiv32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | _, some vy =>
          let bv := vy.truncate 32
          if bv == 0#32 then (.fault .divZero, a)
          else match a.constVal x with
          | some vx =>
              let r := zext32 (vx.truncate 32 / bv)
              (.movi d r, a.setConst d r)
          | none =>
              match pow2Log32 bv with
              | some k => (.shri32 d x (BitVec.ofNat 32 k.val), a.setU32 d)
              | none   => (.udivi32 d x bv, a.setU32 d)
      | _, none => (.udiv32 d x y, a.setU32 d)
  | .udivi32 d s0 imm =>
      let x := a.resolveCopy s0
      if imm == 0#32 then (.fault .divZero, a)
      else match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 / imm)
          (.movi d r, a.setConst d r)
      | none =>
          match pow2Log32 imm with
          | some k => (.shri32 d x (BitVec.ofNat 32 k.val), a.setU32 d)
          | none   => (.udivi32 d x imm, a.setU32 d)
  | .urem32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | _, some vy =>
          let bv := vy.truncate 32
          if bv == 0#32 then (.fault .divZero, a)
          else match a.constVal x with
          | some vx =>
              let r := zext32 (vx.truncate 32 % bv)
              (.movi d r, a.setConst d r)
          | none =>
              match pow2Log32 bv with
              | some _ => (.andi32 d x (bv - 1#32), a.setU32 d)
              | none   => (.uremi32 d x bv, a.setU32 d)
      | _, none => (.urem32 d x y, a.setU32 d)
  | .uremi32 d s0 imm =>
      let x := a.resolveCopy s0
      if imm == 0#32 then (.fault .divZero, a)
      else match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 % imm)
          (.movi d r, a.setConst d r)
      | none =>
          match pow2Log32 imm with
          | some _ => (.andi32 d x (imm - 1#32), a.setU32 d)
          | none   => (.uremi32 d x imm, a.setU32 d)
  | .or32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := zext32 (vx.truncate 32 ||| vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.ori32 d x (vy.truncate 32), a.setU32 d)
      | some vx, none => (.ori32 d y (vx.truncate 32), a.setU32 d)
      | none, none    => (.or32 d x y, a.setU32 d)
  | .ori32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 ||| imm)
          (.movi d r, a.setConst d r)
      | none => (.ori32 d x imm, a.setU32 d)
  | .and32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := zext32 (vx.truncate 32 &&& vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.andi32 d x (vy.truncate 32), a.setU32 d)
      | some vx, none => (.andi32 d y (vx.truncate 32), a.setU32 d)
      | none, none    => (.and32 d x y, a.setU32 d)
  | .andi32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 &&& imm)
          (.movi d r, a.setConst d r)
      | none => (.andi32 d x imm, a.setU32 d)
  | .xor32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      if x == y then (.movi d 0#64, a.setConst d 0#64)
      else match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := zext32 (vx.truncate 32 ^^^ vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.xori32 d x (vy.truncate 32), a.setU32 d)
      | some vx, none => (.xori32 d y (vx.truncate 32), a.setU32 d)
      | none, none    => (.xor32 d x y, a.setU32 d)
  | .xori32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 ^^^ imm)
          (.movi d r, a.setConst d r)
      | none => (.xori32 d x imm, a.setU32 d)
  | .shl32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := zext32 (vx.truncate 32 <<< ((vy.truncate 32).toNat % 32))
          (.movi d r, a.setConst d r)
      | none, some vy => (.shli32 d x (vy.truncate 32), a.setU32 d)
      | _, none => (.shl32 d x y, a.setU32 d)
  | .shli32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 <<< (imm.toNat % 32))
          (.movi d r, a.setConst d r)
      | none => (.shli32 d x imm, a.setU32 d)
  | .shr32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := zext32 (vx.truncate 32 >>> ((vy.truncate 32).toNat % 32))
          (.movi d r, a.setConst d r)
      | none, some vy => (.shri32 d x (vy.truncate 32), a.setU32 d)
      | _, none => (.shr32 d x y, a.setU32 d)
  | .shri32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (vx.truncate 32 >>> (imm.toNat % 32))
          (.movi d r, a.setConst d r)
      | none => (.shri32 d x imm, a.setU32 d)
  | .sar32 d s0 s1 =>
      let x := a.resolveCopy s0; let y := a.resolveCopy s1
      match a.constVal x, a.constVal y with
      | some vx, some vy =>
          let r := sar32 (vx.truncate 32) (vy.truncate 32)
          (.movi d r, a.setConst d r)
      | none, some vy => (.sari32 d x (vy.truncate 32), a.setU32 d)
      | _, none => (.sar32 d x y, a.setU32 d)
  | .sari32 d s0 imm =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := sar32 (vx.truncate 32) imm
          (.movi d r, a.setConst d r)
      | none => (.sari32 d x imm, a.setU32 d)
  | .neg32 d s0 =>
      let x := a.resolveCopy s0
      match a.constVal x with
      | some vx =>
          let r := zext32 (0#32 - vx.truncate 32)
          (.movi d r, a.setConst d r)
      | none => (.neg32 d x, a.setU32 d)
  | .fault k => (.fault k, a)

/-! ### Pass 1: Pure Op Soundness Theorem (ALL 51 Pure Opcodes!) -/

private theorem bv_ofInt_add (a b : Int) :
    BitVec.ofInt 64 (a + b) = BitVec.ofInt 64 a + BitVec.ofInt 64 b :=
  BitVec.ofInt_add a b

private theorem bv_ofInt_sub (a b : Int) :
    BitVec.ofInt 64 (a - b) = BitVec.ofInt 64 a - BitVec.ofInt 64 b := by
  rw [Int.sub_eq_add_neg, bv_ofInt_add, BitVec.ofInt_neg, BitVec.sub_eq_add_neg]

private theorem pow2_twoPow64 (k : Fin 64) : (1#64 <<< k.val) = BitVec.twoPow 64 k.val := by
  rw [BitVec.shiftLeft_eq_mul_twoPow, BitVec.one_mul]

private theorem pow2_twoPow32 (k : Fin 32) : (1#32 <<< k.val) = BitVec.twoPow 32 k.val := by
  rw [BitVec.shiftLeft_eq_mul_twoPow, BitVec.one_mul]

private theorem mod_ofNat64 (k : Fin 64) : (BitVec.ofNat 64 k.val).toNat % 64 = k.val := by
  have h1 : k.val < 64 := k.isLt
  have h2 : k.val < 2 ^ 64 := by omega
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h2, Nat.mod_eq_of_lt h1]

private theorem mod_ofNat32 (k : Fin 32) : (BitVec.ofNat 32 k.val).toNat % 32 = k.val := by
  have h1 : k.val < 32 := k.isLt
  have h2 : k.val < 2 ^ 32 := by omega
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h2, Nat.mod_eq_of_lt h1]

private theorem bv_ofInt_toInt (x : BitVec 64) : BitVec.ofInt 64 x.toInt = x :=
  BitVec.ofInt_toInt

private theorem udiv64_one (x : BitVec 64) : x / 1#64 = x := by bv_decide
private theorem urem64_one (x : BitVec 64) : x % 1#64 = 0#64 := by bv_decide
private theorem or64_self (x : BitVec 64) : (x ||| x) = x := by bv_decide
private theorem and64_self (x : BitVec 64) : (x &&& x) = x := by bv_decide
private theorem shl64_zero (x : BitVec 64) : x <<< 0 = x := by bv_decide
private theorem shr64_zero (x : BitVec 64) : x >>> 0 = x := by bv_decide
private theorem xor32_self (x : BitVec 32) : zext32 (x ^^^ x) = 0#64 := by unfold zext32; bv_decide

theorem optPass1Pure_sound (a : AbsState) (op : RecompOp) (st : VMState) (hs : a.Sound st) :
    let (op', a') := optPass1Pure a op
    evalRecompOp op' st.rf = evalRecompOp op st.rf ∧
    (∀ rf', evalRecompOp op st.rf = .ok rf' → a'.Sound { st with rf := rf' }) := by
  cases op with
  | nop => exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact hs⟩
  | movi d imm =>
      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d imm⟩
  | mov d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d v⟩
      | none =>
          by_cases hdx : d = a.resolveCopy s0
          · simp only [hdx, beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
            have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
              funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
            exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
          · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
  | mov32 d s0 | ext32u d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hu : a.isU32 (a.resolveCopy s0) = true
          · simp only [hu, ↓reduceIte]
            have hu_eq : zext32 ((st.rf s0).truncate 32) = st.rf (a.resolveCopy s0) := by
              rw [← hx]; exact hs.2.2.2.1 _ hu
            by_cases hdx : d = a.resolveCopy s0
            · simp only [hdx, beq_self_eq_true, ↓reduceIte, evalRecompOp, hu_eq]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hu_eq]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · simp only [hu, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | ext16u d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext16_is_u32 _)⟩
  | bswap16 d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (bswap16_is_u32 _)⟩
  | bswap32 d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (bswap32_is_u32 _)⟩
  | bswap64 d s0 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hc : a.constVal (a.resolveCopy s0) with
      | some v =>
          have hv : st.rf s0 = v := by rw [← hx]; exact hs.1 _ _ hc
          simp only [evalRecompOp, hv]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | add64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              simp only [evalRecompOp, hvx, hvy]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
          | none =>
              by_cases hz : vx = 0#64
              · subst hz
                simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.zero_add]
                by_cases hdy : d = a.resolveCopy s1
                · subst hdy; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hy]
                  have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
                    funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
                  exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                · simp only [beq_false_of_ne hdy, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hy]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
              · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
                cases hr : a.r10Off (a.resolveCopy s1) with
                | some off =>
                    have hsum : st.rf s0 + st.rf s1 = st.rf (a.resolveCopy s1) + vx := by
                      rw [hvx, hy, BitVec.add_comm]
                    simp only [evalRecompOp, hsum]
                    refine ⟨by first | rfl | trivial, fun rf' h => by
                      cases h
                      apply a.setR10Off_sound hs d (off + vx.toInt)
                      intro _
                      rw [(hs.2.2.1 _ _ hr).2, bv_ofInt_add, bv_ofInt_toInt, BitVec.add_assoc]⟩
                | none =>
                    have hsum : st.rf s0 + st.rf s1 = st.rf (a.resolveCopy s1) + vx := by
                      rw [hvx, hy, BitVec.add_comm]
                    simp only [evalRecompOp, hsum]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      | none =>
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              by_cases hz : vy = 0#64
              · subst hz
                simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, add64_zero]
                by_cases hdx : d = a.resolveCopy s0
                · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                  have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                    funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                  exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
              · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
                cases hr : a.r10Off (a.resolveCopy s0) with
                | some off =>
                    simp only [evalRecompOp, hx, hvy]
                    refine ⟨by first | rfl | trivial, fun rf' h => by
                      cases h
                      apply a.setR10Off_sound hs d (off + vy.toInt)
                      intro _
                      rw [← hx, (hs.2.2.1 _ _ hr).2, bv_ofInt_add, bv_ofInt_toInt, BitVec.add_assoc]⟩
                | none =>
                    simp only [evalRecompOp, hx, hvy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
          | none =>
              simp only [evalRecompOp, hx, hy]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | addi64 d s0 imm =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz
            simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, add64_zero]
            by_cases hdx : d = a.resolveCopy s0
            · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
            cases hr : a.r10Off (a.resolveCopy s0) with
            | some off =>
                simp only [evalRecompOp, hx]
                refine ⟨by first | rfl | trivial, fun rf' h => by
                  cases h
                  apply a.setR10Off_sound hs d (off + imm.toInt)
                  intro _
                  rw [← hx, (hs.2.2.1 _ _ hr).2, bv_ofInt_add, bv_ofInt_toInt, BitVec.add_assoc]⟩
            | none =>
                simp only [evalRecompOp, hx]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | sub64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte, evalRecompOp]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        rw [heq, sub64_self]
        exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                simp only [evalRecompOp, hvx, hvy]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                simp only [evalRecompOp, hx, hy]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        | none =>
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                by_cases hz : vy = 0#64
                · subst hz
                  simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, sub64_zero]
                  by_cases hdx : d = a.resolveCopy s0
                  · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                    have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
                  cases hr : a.r10Off (a.resolveCopy s0) with
                  | some off =>
                      simp only [evalRecompOp, hx, hvy]
                      refine ⟨by first | rfl | trivial, fun rf' h => by
                        cases h
                        apply a.setR10Off_sound hs d (off - vy.toInt)
                        intro _
                        rw [← hx, (hs.2.2.1 _ _ hr).2, bv_ofInt_sub, bv_ofInt_toInt]
                        bv_decide⟩
                  | none =>
                      simp only [evalRecompOp, hx, hvy]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
            | none =>
                simp only [evalRecompOp, hx, hy]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | subi64 d s0 imm =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz
            simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, sub64_zero]
            by_cases hdx : d = a.resolveCopy s0
            · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
            cases hr : a.r10Off (a.resolveCopy s0) with
            | some off =>
                simp only [evalRecompOp, hx]
                refine ⟨by first | rfl | trivial, fun rf' h => by
                  cases h
                  apply a.setR10Off_sound hs d (off - imm.toInt)
                  intro _
                  rw [← hx, (hs.2.2.1 _ _ hr).2, bv_ofInt_sub, bv_ofInt_toInt]
                  bv_decide⟩
            | none =>
                simp only [evalRecompOp, hx]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | mul64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              simp only [evalRecompOp, hvx, hvy]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
          | none =>
              by_cases hz : vx = 0#64
              · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.zero_mul]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
              · by_cases h1 : vx = 1#64
                · subst h1; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.one_mul]
                  by_cases hdy : d = a.resolveCopy s1
                  · subst hdy; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hy]
                    have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdy, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
                · simp only [beq_false_of_ne hz, beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
                  cases hp : pow2Log64 vx with
                  | some k =>
                      have hpk := pow2Log64_sound hp
                      have hmod := mod_ofNat64 k
                      simp only [evalRecompOp, hvx, hy, hpk, hmod, BitVec.mul_comm (1#64 <<< k.val), mul64_pow2_eq_shl _ k]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
                  | none =>
                      simp only [evalRecompOp, hvx, hy, BitVec.mul_comm vx]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      | none =>
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              by_cases hz : vy = 0#64
              · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, mul64_zero]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
              · by_cases h1 : vy = 1#64
                · subst h1; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvy, mul64_one]
                  by_cases hdx : d = a.resolveCopy s0
                  · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                    have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                · simp only [beq_false_of_ne hz, beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
                  cases hp : pow2Log64 vy with
                  | some k =>
                      have hpk := pow2Log64_sound hp
                      have hmod := mod_ofNat64 k
                      simp only [evalRecompOp, hvy, hx, hpk, hmod, mul64_pow2_eq_shl _ k]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
                  | none =>
                      simp only [evalRecompOp, hvy, hx]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
          | none =>
              simp only [evalRecompOp, hx, hy]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | muli64 d s0 imm =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, mul64_zero]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
          · by_cases h1 : imm = 1#64
            · subst h1; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, mul64_one]
              by_cases hdx : d = a.resolveCopy s0
              · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                  funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
              · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
            · simp only [beq_false_of_ne hz, beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
              cases hp : pow2Log64 imm with
              | some k =>
                  have hpk := pow2Log64_sound hp
                  have hmod := mod_ofNat64 k
                  simp only [evalRecompOp, hx, hpk, hmod, mul64_pow2_eq_shl _ k]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
              | none =>
                  simp only [evalRecompOp, hx]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | udiv64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcy : a.constVal (a.resolveCopy s1) with
      | none =>
          cases a.constVal (a.resolveCopy s0) <;>
            (simp only [evalRecompOp, hx, hy];
             refine ⟨by first | rfl | trivial, fun rf' h => ?_⟩;
             split at h; · cases h
             · cases h; exact a.killReg_sound hs d _)
      | some vy =>
          have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
          by_cases hz : vy = 0#64
          · subst hz
            cases a.constVal (a.resolveCopy s0) <;>
              (simp only [evalRecompOp, hvy, beq_self_eq_true, ↓reduceIte]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩)
          · have hnz : (vy == 0#64) = false := beq_false_of_ne hz
            cases hcx : a.constVal (a.resolveCopy s0) with
            | some vx =>
                have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
                cases vy with
                | ofFin f =>
                    cases hf : f.val with
                    | zero => exact absurd (by apply BitVec.eq_of_toNat_eq; exact hf) hz
                    | succ m =>
                        simp only [evalRecompOp, hvx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                        exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                cases vy with
                | ofFin f =>
                    cases f with
                    | mk val isLt =>
                        cases val with
                        | zero => exact absurd (by apply BitVec.eq_of_toNat_eq; rfl) hz
                        | succ m =>
                            by_cases h1 : BitVec.ofFin ⟨m + 1, isLt⟩ = 1#64
                            · have h1b : (BitVec.ofFin ⟨m + 1, isLt⟩ == 1#64) = true := by rw [h1]; rfl
                              simp only [h1b, ↓reduceIte]
                              by_cases hdx : d = a.resolveCopy s0
                              · subst hdx
                                simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, hnz, Bool.false_eq_true, ← hx]
                                simp only [h1, udiv64_one]
                                have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                                  funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                                exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                              · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvy, hnz, hx]
                                simp only [h1, udiv64_one]
                                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                            · simp only [beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
                              cases hp : pow2Log64 (BitVec.ofFin ⟨m + 1, isLt⟩) with
                              | some k =>
                                  have hpk := pow2Log64_sound hp
                                  have hmod := mod_ofNat64 k
                                  simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                                  simp only [hpk, pow2_twoPow64, hmod, udiv64_pow2_eq_shr _ k]
                                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
                              | none =>
                                  simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | udivi64 d s0 imm =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      by_cases hz : imm = 0#64
      · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      · have hnz : (imm == 0#64) = false := beq_false_of_ne hz
        simp only [hnz, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            simp only [evalRecompOp, hvx, hnz, Bool.false_eq_true, ↓reduceIte]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
        | none =>
            by_cases h1 : imm = 1#64
            · subst h1; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hnz, Bool.false_eq_true, udiv64_one]
              by_cases hdx : d = a.resolveCopy s0
              · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                  funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
              · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
            · simp only [beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
              cases hp : pow2Log64 imm with
              | some k =>
                  have hpk := pow2Log64_sound hp
                  have hmod := mod_ofNat64 k
                  simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                  simp only [hpk, pow2_twoPow64, hmod, udiv64_pow2_eq_shr _ k]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
              | none =>
                  simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | urem64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcy : a.constVal (a.resolveCopy s1) with
      | none =>
          cases a.constVal (a.resolveCopy s0) <;>
            (simp only [evalRecompOp, hx, hy];
             refine ⟨by first | rfl | trivial, fun rf' h => ?_⟩;
             split at h; · cases h
             · cases h; exact a.killReg_sound hs d _)
      | some vy =>
          have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
          by_cases hz : vy = 0#64
          · subst hz
            cases a.constVal (a.resolveCopy s0) <;>
              (simp only [evalRecompOp, hvy, beq_self_eq_true, ↓reduceIte]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩)
          · have hnz : (vy == 0#64) = false := beq_false_of_ne hz
            cases hcx : a.constVal (a.resolveCopy s0) with
            | some vx =>
                have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
                cases vy with
                | ofFin f =>
                    cases hf : f.val with
                    | zero => exact absurd (by apply BitVec.eq_of_toNat_eq; exact hf) hz
                    | succ m =>
                        simp only [evalRecompOp, hvx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                        exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                cases vy with
                | ofFin f =>
                    cases hf : f.val with
                    | zero => exact absurd (by apply BitVec.eq_of_toNat_eq; exact hf) hz
                    | succ m =>
                        by_cases h1 : BitVec.ofFin f = 1#64
                        · simp only [h1, beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, hnz, Bool.false_eq_true, urem64_one]
                          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
                        · simp only [beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
                          cases hp : pow2Log64 (BitVec.ofFin f) with
                          | some k =>
                              have hpk := pow2Log64_sound hp
                              simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                              simp only [hpk, pow2_twoPow64, urem64_pow2_eq_and _ k]
                              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
                          | none =>
                              simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | uremi64 d s0 imm =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0
      by_cases hz : imm = 0#64
      · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      · have hnz : (imm == 0#64) = false := beq_false_of_ne hz
        simp only [hnz, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            simp only [evalRecompOp, hvx, hnz, Bool.false_eq_true, ↓reduceIte]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
        | none =>
            by_cases h1 : imm = 1#64
            · subst h1; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hnz, Bool.false_eq_true, urem64_one]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
            · simp only [beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
              cases hp : pow2Log64 imm with
              | some k =>
                  have hpk := pow2Log64_sound hp
                  simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                  simp only [hpk, pow2_twoPow64, urem64_pow2_eq_and _ k]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
              | none =>
                  simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | or64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        by_cases hdx : d = a.resolveCopy s1
        · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, heq, or64_self, ← hy]
          have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
            funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
          exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
        · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, heq, or64_self, hy]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                by_cases hz : vx = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.zero_or]
                  by_cases hdy : d = a.resolveCopy s1
                  · subst hdy; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hy]
                    have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdy, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
                · by_cases hall : vx = ~~~0#64
                  · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.or_comm (~~~0#64), or64_allones]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
                  · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, hy, BitVec.or_comm vx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        | none =>
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                by_cases hz : vy = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, or64_zero]
                  by_cases hdx : d = a.resolveCopy s0
                  · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                    have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                · by_cases hall : vy = ~~~0#64
                  · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvy, or64_allones]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
                  · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx, hvy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
            | none =>
                simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | ori64 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, or64_zero]
            by_cases hdx : d = a.resolveCopy s0
            · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · by_cases hall : imm = ~~~0#64
            · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, or64_allones]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | and64 d s0 s1 =>
      dsimp only [optPass1Pure]
      have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        by_cases hdx : d = a.resolveCopy s1
        · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, heq, and64_self, ← hy]
          have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
            funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
          exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
        · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, heq, and64_self, hy]
          exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                by_cases hz : vx = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.zero_and]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
                · by_cases hall : vx = ~~~0#64
                  · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.and_comm (~~~0#64), and64_allones]
                    by_cases hdy : d = a.resolveCopy s1
                    · subst hdy; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hy]
                      have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
                        funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
                      exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                    · simp only [beq_false_of_ne hdy, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hy]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
                  · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, hy, BitVec.and_comm vx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        | none =>
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                by_cases hz : vy = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, and64_zero]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
                · by_cases hall : vy = ~~~0#64
                  · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvy, and64_allones]
                    by_cases hdx : d = a.resolveCopy s0
                    · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                      have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                        funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                      exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                    · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                      exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                  · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx, hvy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
            | none =>
                simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | andi64 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, and64_zero]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
          · by_cases hall : imm = ~~~0#64
            · subst hall; simp only [beq_false_of_ne hz, beq_self_eq_true, Bool.false_eq_true, ↓reduceIte, evalRecompOp, and64_allones]
              by_cases hdx : d = a.resolveCopy s0
              · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                  funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
              · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
            · simp only [beq_false_of_ne hz, beq_false_of_ne hall, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | xor64 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte, evalRecompOp]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        rw [heq, xor64_self]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                by_cases hz : vx = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvx, BitVec.zero_xor]
                  by_cases hdy : d = a.resolveCopy s1
                  · subst hdy; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hy]
                    have hrf : st.rf.set (a.resolveCopy s1) (st.rf (a.resolveCopy s1)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s1 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdy, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hy]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hy]; exact a.setCopy_sound hs d (a.resolveCopy s1)⟩
                · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hvx, hy, BitVec.xor_comm vx]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        | none =>
            cases hcy : a.constVal (a.resolveCopy s1) with
            | some vy =>
                have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                by_cases hz : vy = 0#64
                · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, BitVec.xor_zero]
                  by_cases hdx : d = a.resolveCopy s0
                  · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                    have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                      funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                    exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                  · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
                · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx, hvy]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
            | none =>
                simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | xori64 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm = 0#64
          · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, BitVec.xor_zero]
            by_cases hdx : d = a.resolveCopy s0
            · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | shl64 d s0 s1 | shr64 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
          | none =>
              simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      | none =>
          cases hcy : a.constVal (a.resolveCopy s1) with
          | some vy =>
              have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
              by_cases hz : vy.toNat % 64 = 0
              · simp only [hz, beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy, shl64_zero, shr64_zero]
                by_cases hdx : d = a.resolveCopy s0
                · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
                  have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                    funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
                  exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
                · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
                  exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
              · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx, hvy]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
          | none =>
              simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | shli64 d s0 imm | shri64 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          by_cases hz : imm.toNat % 64 = 0
          · simp only [hz, beq_self_eq_true, ↓reduceIte, evalRecompOp, shl64_zero, shr64_zero]
            by_cases hdx : d = a.resolveCopy s0
            · subst hdx; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp, ← hx]
              have hrf : st.rf.set (a.resolveCopy s0) (st.rf (a.resolveCopy s0)) = st.rf := by
                funext r; unfold RegFile.set; by_cases h : r = a.resolveCopy s0 <;> simp [h]
              exact ⟨by rw [hrf], fun rf' h => by cases h; rw [hrf]; exact hs⟩
            · simp only [beq_false_of_ne hdx, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
              exact ⟨by first | rfl | trivial, fun rf' h => by cases h; rw [← hx]; exact a.setCopy_sound hs d (a.resolveCopy s0)⟩
          · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte, evalRecompOp, hx]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | sar64 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1) <;>
        first
        | (have hvx := hs.1 _ _ hcx; rw [hx] at hvx; have hvy := hs.1 _ _ hcy; rw [hy] at hvy;
           simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩)
        | (have hvy := hs.1 _ _ hcy; rw [hy] at hvy;
           simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩)
        | (simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩)
  | sari64 d s0 imm | neg64 d s0 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | add32Sext d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        simp only [evalRecompOp, hvx, hy, BitVec.add_comm]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | addi32Sext d s0 imm | subi32Sext d s0 imm | muli32Sext d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
  | sub32Sext d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte, evalRecompOp]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        rw [heq, sub32_sext_self]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
        · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        · have hvy := hy.symm.trans (hs.1 _ _ hcy)
          simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
        · have hvx := hx.symm.trans (hs.1 _ _ hcx)
          have hvy := hy.symm.trans (hs.1 _ _ hcy)
          simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | mul32Sext d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        simp only [evalRecompOp, hvx, hy, BitVec.mul_comm]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.killReg_sound hs d _⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | udiv32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcy : a.constVal (a.resolveCopy s1) with
      | none =>
          simp only [evalRecompOp, hx, hy]
          refine ⟨by first | rfl | trivial, fun rf' h => ?_⟩
          split at h; · cases h
          · cases h; exact a.setU32_sound hs d _ (zext32_idemp _)
      | some vy =>
          have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
          by_cases hz : vy.truncate 32 = 0#32
          · simp only [hz, beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy]
            exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
          · have hnz : (vy.truncate 32 == 0#32) = false := beq_false_of_ne hz
            simp only [hnz, Bool.false_eq_true, ↓reduceIte]
            cases hcx : a.constVal (a.resolveCopy s0) with
            | some vx =>
                have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
                simp only [evalRecompOp, hvx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                cases hp : pow2Log32 (vy.truncate 32) with
                | some k =>
                    have hpk := pow2Log32_sound hp
                    have hmod := mod_ofNat32 k
                    simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                    simp only [hpk, pow2_twoPow32, hmod, udiv32_pow2_eq_shr _ k]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
                | none =>
                    simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | udivi32 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      by_cases hz : imm = 0#32
      · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      · have hnz : (imm == 0#32) = false := beq_false_of_ne hz
        simp only [hnz, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            simp only [evalRecompOp, hvx, hnz, Bool.false_eq_true, ↓reduceIte]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
        | none =>
            cases hp : pow2Log32 imm with
            | some k =>
                have hpk := pow2Log32_sound hp
                have hmod := mod_ofNat32 k
                simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                simp only [hpk, pow2_twoPow32, hmod, udiv32_pow2_eq_shr _ k]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
            | none =>
                simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | urem32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcy : a.constVal (a.resolveCopy s1) with
      | none =>
          simp only [evalRecompOp, hx, hy]
          refine ⟨by first | rfl | trivial, fun rf' h => ?_⟩
          split at h; · cases h
          · cases h; exact a.setU32_sound hs d _ (zext32_idemp _)
      | some vy =>
          have hvy : st.rf s1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
          by_cases hz : vy.truncate 32 = 0#32
          · simp only [hz, beq_self_eq_true, ↓reduceIte, evalRecompOp, hvy]
            exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
          · have hnz : (vy.truncate 32 == 0#32) = false := beq_false_of_ne hz
            simp only [hnz, Bool.false_eq_true, ↓reduceIte]
            cases hcx : a.constVal (a.resolveCopy s0) with
            | some vx =>
                have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
                simp only [evalRecompOp, hvx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
            | none =>
                cases hp : pow2Log32 (vy.truncate 32) with
                | some k =>
                    have hpk := pow2Log32_sound hp
                    simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                    simp only [hpk, pow2_twoPow32, urem32_pow2_eq_and _ k]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
                | none =>
                    simp only [evalRecompOp, hx, hvy, hnz, Bool.false_eq_true, ↓reduceIte]
                    exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | uremi32 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      by_cases hz : imm = 0#32
      · subst hz; simp only [beq_self_eq_true, ↓reduceIte, evalRecompOp]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      · have hnz : (imm == 0#32) = false := beq_false_of_ne hz
        simp only [hnz, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) with
        | some vx =>
            have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
            simp only [evalRecompOp, hvx, hnz, Bool.false_eq_true, ↓reduceIte]
            exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
        | none =>
            cases hp : pow2Log32 imm with
            | some k =>
                have hpk := pow2Log32_sound hp
                simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                simp only [hpk, pow2_twoPow32, urem32_pow2_eq_and _ k]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
            | none =>
                simp only [evalRecompOp, hx, hnz, Bool.false_eq_true, ↓reduceIte]
                exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | or32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        simp only [evalRecompOp, hvx, hy, BitVec.or_comm]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | and32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        simp only [evalRecompOp, hvx, hy, BitVec.and_comm]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | xor32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      by_cases hxy : a.resolveCopy s0 = a.resolveCopy s1
      · simp only [hxy, beq_self_eq_true, ↓reduceIte, evalRecompOp]
        have heq : st.rf s0 = st.rf s1 := by rw [← hx, ← hy, hxy]
        rw [heq, xor32_self]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d 0#64⟩
      · simp only [beq_false_of_ne hxy, Bool.false_eq_true, ↓reduceIte]
        cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
        · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
        · have hvy := hy.symm.trans (hs.1 _ _ hcy)
          simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
        · have hvx := hx.symm.trans (hs.1 _ _ hcx)
          simp only [evalRecompOp, hvx, hy, BitVec.xor_comm]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
        · have hvx := hx.symm.trans (hs.1 _ _ hcx)
          have hvy := hy.symm.trans (hs.1 _ _ hcy)
          simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | ori32 d s0 imm | andi32 d s0 imm | xori32 d s0 imm
  | shli32 d s0 imm | shri32 d s0 imm | neg32 d s0 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
  | sari32 d s0 imm =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0
      cases hcx : a.constVal (a.resolveCopy s0) with
      | some vx =>
          have hvx : st.rf s0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
          simp only [evalRecompOp, hvx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
      | none =>
          simp only [evalRecompOp, hx]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (sar32_is_u32 _ _)⟩
  | shl32 d s0 s1 | shr32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (zext32_idemp _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | sar32 d s0 s1 =>
      dsimp only [optPass1Pure]; have hx := a.resolveCopy_eq hs s0; have hy := a.resolveCopy_eq hs s1
      cases hcx : a.constVal (a.resolveCopy s0) <;> cases hcy : a.constVal (a.resolveCopy s1)
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (sar32_is_u32 _ _)⟩
      · have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (sar32_is_u32 _ _)⟩
      · simp only [evalRecompOp, hx, hy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setU32_sound hs d _ (sar32_is_u32 _ _)⟩
      · have hvx := hx.symm.trans (hs.1 _ _ hcx)
        have hvy := hy.symm.trans (hs.1 _ _ hcy)
        simp only [evalRecompOp, hvx, hvy]; exact ⟨by first | rfl | trivial, fun rf' h => by cases h; exact a.setConst_sound hs d _⟩
  | fault k =>
      exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩

/-! ### Pass 1: Full Op Optimizer (Pure + MEM `STACK_FAST` Promotion + Constant `BRCOND` Folding) -/

/-- Optimize a single `FullRecompOp` under abstract state `a`. -/
def optPass1Op (a : AbsState) (op : FullRecompOp) : FullRecompOp × AbsState :=
  match op with
  | .pureOp pop insnIdx pc =>
      let (pop', a') := optPass1Pure a pop
      (.pureOp pop' insnIdx pc, a')
  | .ld dst base off sz sf insnIdx pc =>
      let b := a.resolveCopy base
      let a' := match sz with
        | .b1 | .b2 | .b4 => a.setU32 dst
        | .b8             => a.killReg dst
      if sf then
        (.ld dst b off sz true insnIdx pc, a')
      else
        match a.r10Off b with
        | some delta =>
            let newOff := delta + off
            if (-4096 ≤ newOff) && (newOff + sz.bytesI32 ≤ 0) then
              (.ld dst ⟨10, by omega⟩ newOff sz true insnIdx pc, a')
            else
              (.ld dst b off sz false insnIdx pc, a')
        | none =>
            (.ld dst b off sz false insnIdx pc, a')
  | .st base src off sz sf insnIdx pc =>
      let b := a.resolveCopy base
      let s := a.resolveCopy src
      if sf then
        match a.constVal s with
        | some v => (.sti b off v sz true insnIdx pc, a)
        | none   => (.st b s off sz true insnIdx pc, a)
      else
        let (b', off', sf') := match a.r10Off b with
          | some delta =>
              let newOff := delta + off
              if (-4096 ≤ newOff) && (newOff + sz.bytesI32 ≤ 0) then
                (⟨10, by omega⟩, newOff, true)
              else (b, off, false)
          | none => (b, off, false)
        match a.constVal s with
        | some v => (.sti b' off' v sz sf' insnIdx pc, a)
        | none   => (.st b' s off' sz sf' insnIdx pc, a)
  | .sti base off imm sz sf insnIdx pc =>
      let b := a.resolveCopy base
      if sf then
        (.sti b off imm sz true insnIdx pc, a)
      else
        match a.r10Off b with
        | some delta =>
            let newOff := delta + off
            if (-4096 ≤ newOff) && (newOff + sz.bytesI32 ≤ 0) then
              (.sti ⟨10, by omega⟩ newOff imm sz true insnIdx pc, a)
            else
              (.sti b off imm sz false insnIdx pc, a)
        | none =>
            (.sti b off imm sz false insnIdx pc, a)
  | .brcond cond is32 isImm src0 src1 imm fallPc takePc termPc icCnt =>
      let x := a.resolveCopy src0
      let y := a.resolveCopy src1
      if isImm then
        match a.constVal x with
        | some vx =>
            let taken := if is32 then evalCond32 cond vx imm else evalCond64 cond vx imm
            (.gotoTb (if taken then takePc else fallPc) termPc icCnt, a)
        | none =>
            (.brcond cond is32 true x y imm fallPc takePc termPc icCnt, a)
      else
        match a.constVal x, a.constVal y with
        | some vx, some vy =>
            let taken := if is32 then evalCond32 cond vx vy else evalCond64 cond vx vy
            (.gotoTb (if taken then takePc else fallPc) termPc icCnt, a)
        | none, some vy =>
            (.brcond cond is32 true x y vy fallPc takePc termPc icCnt, a)
        | _, _ =>
            (.brcond cond is32 false x y imm fallPc takePc termPc icCnt, a)
  | .callReg src0 mode callPc icCnt =>
      let s := match mode with
        | .v3PrePush => a.resolveCopy src0
        | _          => src0
      (.callReg s mode callPc icCnt, a)
  | other => (other, a)

private theorem readBytes_is_u32 (ram : ByteMem) (addr : BitVec 64) (sz : MemSz)
    (hsz : sz = .b1 ∨ sz = .b2 ∨ sz = .b4) :
    zext32 ((readBytes ram addr sz).truncate 32) = readBytes ram addr sz := by
  rcases hsz with rfl | rfl | rfl <;> unfold readBytes zext32 <;> bv_decide

theorem optPass1Op_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (a : AbsState) (op : FullRecompOp) (st : VMState) (hs : a.Sound st) :
    let (op', a') := optPass1Op a op
    evalFullRecompOp prog syscalls op' st = evalFullRecompOp prog syscalls op st ∧
    (∀ st', evalFullRecompOp prog syscalls op st = .ok st' → a'.Sound st') := by
  cases op with
  | pureOp pop insnIdx pc =>
      dsimp only [optPass1Op]
      have hp := optPass1Pure_sound a pop st hs
      cases hpp : optPass1Pure a pop with
      | mk pop' a' =>
      rw [hpp] at hp
      dsimp only [] at hp ⊢
      obtain ⟨hev, hst⟩ := hp
      refine ⟨by dsimp only [evalFullRecompOp]; rw [hev], ?_⟩
      intro st' h
      simp only [evalFullRecompOp] at h
      cases hpe : evalRecompOp pop st.rf with
      | fault k rf' => rw [hpe] at h; cases h
      | ok rf' =>
          rw [hpe] at h; cases h
          exact hst rf' hpe
  | ld dst base off sz sf insnIdx pc =>
      dsimp only [optPass1Op]
      have hb := a.resolveCopy_eq hs base
      have ha_ok : ∀ (v : BitVec 64),
          (sz = .b1 ∨ sz = .b2 ∨ sz = .b4 → zext32 (v.truncate 32) = v) →
          (match sz with | .b1 | .b2 | .b4 => a.setU32 dst | .b8 => a.killReg dst).Sound
            { st with rf := st.rf.set dst v } := by
        intro v hu
        cases sz with
        | b1 => exact a.setU32_sound hs dst v (hu (Or.inl rfl))
        | b2 => exact a.setU32_sound hs dst v (hu (Or.inr (Or.inl rfl)))
        | b4 => exact a.setU32_sound hs dst v (hu (Or.inr (Or.inr rfl)))
        | b8 => exact a.killReg_sound hs dst v
      cases sf with
      | true =>
          simp only [↓reduceIte, evalFullRecompOp]
          refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
          cases h
          exact ha_ok _ (fun hsz => readBytes_is_u32 st.mem.ram _ sz hsz)
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hr : a.r10Off (a.resolveCopy base) with
          | none =>
              simp only [evalFullRecompOp, hb]
              refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
              simp only [MemState.mmuLoad] at h
              cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz false with
              | none => rw [htr] at h; cases h
              | some ha =>
                  rw [htr] at h; simp only [Option.map_some] at h; cases h
                  exact ha_ok _ (fun hsz => readBytes_is_u32 st.mem.ram ha sz hsz)
          | some delta =>
              by_cases hbd : ((-4096 ≤ delta + off) && (delta + off + sz.bytesI32 ≤ 0)) = true
              · simp only [hbd, ↓reduceIte, evalFullRecompOp]
                simp only [Bool.and_eq_true, decide_eq_true_eq] at hbd
                have ⟨hrc, hbase⟩ := hs.2.2.1 _ _ hr
                have haddr : st.rf base + BitVec.ofInt 64 off =
                             st.rf ⟨10, by omega⟩ + BitVec.ofInt 64 (delta + off) := by
                  rw [← hb, hbase, bv_ofInt_add, BitVec.add_assoc]
                have htr := hs.2.2.2.2 hrc (delta + off) sz false hbd.1 hbd.2
                simp only [MemState.mmuLoad, MemState.stackLoad, haddr, htr, Option.map_some]
                refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                cases h
                exact ha_ok _ (fun hsz => readBytes_is_u32 st.mem.ram _ sz hsz)
              · simp only [hbd, Bool.false_eq_true, ↓reduceIte, evalFullRecompOp, hb]
                refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                simp only [MemState.mmuLoad] at h
                cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz false with
                | none => rw [htr] at h; cases h
                | some ha =>
                    rw [htr] at h; simp only [Option.map_some] at h; cases h
                    exact ha_ok _ (fun hsz => readBytes_is_u32 st.mem.ram ha sz hsz)
  | st base src off sz sf insnIdx pc =>
      dsimp only [optPass1Op]
      have hb := a.resolveCopy_eq hs base
      have hsrc := a.resolveCopy_eq hs src
      have ha_ram : ∀ (ram' : ByteMem), a.Sound { st with mem := { st.mem with ram := ram' } } := by
        intro ram'
        exact ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1, fun hrc => (hs.2.2.2.2 hrc).write_ram⟩
      cases sf with
      | true =>
          simp only [↓reduceIte]
          cases hcs : a.constVal (a.resolveCopy src) with
          | some v =>
              have hv : st.rf src = v := by rw [← hsrc]; exact hs.1 _ _ hcs
              simp only [evalFullRecompOp, hv]
              exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
          | none =>
              simp only [evalFullRecompOp, hsrc]
              exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hr : a.r10Off (a.resolveCopy base) with
          | none =>
              cases hcs : a.constVal (a.resolveCopy src) with
              | some v =>
                  have hv : st.rf src = v := by rw [← hsrc]; exact hs.1 _ _ hcs
                  simp only [evalFullRecompOp, hb, hv]
                  refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                  simp only [MemState.mmuStore] at h
                  cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
                  | none => rw [htr] at h; cases h
                  | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
              | none =>
                  simp only [evalFullRecompOp, hb, hsrc]
                  refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                  simp only [MemState.mmuStore] at h
                  cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
                  | none => rw [htr] at h; cases h
                  | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
          | some delta =>
              by_cases hbd : ((-4096 ≤ delta + off) && (delta + off + sz.bytesI32 ≤ 0)) = true
              · simp only [hbd, ↓reduceIte]
                simp only [Bool.and_eq_true, decide_eq_true_eq] at hbd
                have ⟨hrc, hbase⟩ := hs.2.2.1 _ _ hr
                have haddr : st.rf base + BitVec.ofInt 64 off =
                             st.rf ⟨10, by omega⟩ + BitVec.ofInt 64 (delta + off) := by
                  rw [← hb, hbase, bv_ofInt_add, BitVec.add_assoc]
                have htr := hs.2.2.2.2 hrc (delta + off) sz true hbd.1 hbd.2
                cases hcs : a.constVal (a.resolveCopy src) with
                | some v =>
                    have hv : st.rf src = v := by rw [← hsrc]; exact hs.1 _ _ hcs
                    simp only [evalFullRecompOp, MemState.mmuStore, MemState.stackStore, haddr, htr, hv, Option.map_some]
                    exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
                | none =>
                    simp only [evalFullRecompOp, MemState.mmuStore, MemState.stackStore, haddr, htr, hsrc, Option.map_some]
                    exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
              · simp only [hbd, Bool.false_eq_true, ↓reduceIte]
                cases hcs : a.constVal (a.resolveCopy src) with
                | some v =>
                    have hv : st.rf src = v := by rw [← hsrc]; exact hs.1 _ _ hcs
                    simp only [evalFullRecompOp, hb, hv]
                    refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                    simp only [MemState.mmuStore] at h
                    cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
                    | none => rw [htr] at h; cases h
                    | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
                | none =>
                    simp only [evalFullRecompOp, hb, hsrc]
                    refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                    simp only [MemState.mmuStore] at h
                    cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
                    | none => rw [htr] at h; cases h
                    | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
  | sti base off imm sz sf insnIdx pc =>
      dsimp only [optPass1Op]
      have hb := a.resolveCopy_eq hs base
      have ha_ram : ∀ (ram' : ByteMem), a.Sound { st with mem := { st.mem with ram := ram' } } := by
        intro ram'
        exact ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1, fun hrc => (hs.2.2.2.2 hrc).write_ram⟩
      cases sf with
      | true =>
          simp only [↓reduceIte, evalFullRecompOp]
          exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hr : a.r10Off (a.resolveCopy base) with
          | none =>
              simp only [evalFullRecompOp, hb]
              refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
              simp only [MemState.mmuStore] at h
              cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
              | none => rw [htr] at h; cases h
              | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
          | some delta =>
              by_cases hbd : ((-4096 ≤ delta + off) && (delta + off + sz.bytesI32 ≤ 0)) = true
              · simp only [hbd, ↓reduceIte, evalFullRecompOp]
                simp only [Bool.and_eq_true, decide_eq_true_eq] at hbd
                have ⟨hrc, hbase⟩ := hs.2.2.1 _ _ hr
                have haddr : st.rf base + BitVec.ofInt 64 off =
                             st.rf ⟨10, by omega⟩ + BitVec.ofInt 64 (delta + off) := by
                  rw [← hb, hbase, bv_ofInt_add, BitVec.add_assoc]
                have htr := hs.2.2.2.2 hrc (delta + off) sz true hbd.1 hbd.2
                simp only [MemState.mmuStore, MemState.stackStore, haddr, htr, Option.map_some]
                exact ⟨by first | rfl | trivial, fun st' h => by cases h; exact ha_ram _⟩
              · simp only [hbd, Bool.false_eq_true, ↓reduceIte, evalFullRecompOp, hb]
                refine ⟨by first | rfl | trivial, fun st' h => ?_⟩
                simp only [MemState.mmuStore] at h
                cases htr : st.mem.mmuTranslate (st.rf base + BitVec.ofInt 64 off) sz true with
                | none => rw [htr] at h; cases h
                | some ha => rw [htr] at h; simp only [Option.map_some] at h; cases h; exact ha_ram _
  | brcond cond is32 isImm src0 src1 imm fallPc takePc termPc icCnt =>
      dsimp only [optPass1Op]
      have hx := a.resolveCopy_eq hs src0; have hy := a.resolveCopy_eq hs src1
      cases isImm with
      | true =>
          simp only [↓reduceIte]
          cases hcx : a.constVal (a.resolveCopy src0) with
          | some vx =>
              have hvx : st.rf src0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
              simp only [evalFullRecompOp, billBranch]
              by_cases hcu : icCnt > st.cu
              · simp [hcu]
              · simp only [hcu, ↓reduceIte, hvx]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
          | none =>
              simp only [evalFullRecompOp, billBranch]
              by_cases hcu : icCnt > st.cu
              · simp [hcu]
              · simp only [hcu, ↓reduceIte, hx]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases hcx : a.constVal (a.resolveCopy src0) with
          | some vx =>
              have hvx : st.rf src0 = vx := by rw [← hx]; exact hs.1 _ _ hcx
              cases hcy : a.constVal (a.resolveCopy src1) with
              | some vy =>
                  have hvy : st.rf src1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                  simp only [evalFullRecompOp, billBranch]
                  by_cases hcu : icCnt > st.cu
                  · simp [hcu]
                  · simp only [hcu, ↓reduceIte, hvx, hvy]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
              | none =>
                  simp only [evalFullRecompOp, billBranch]
                  by_cases hcu : icCnt > st.cu
                  · simp [hcu]
                  · simp only [hcu, ↓reduceIte, hx, hy]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
          | none =>
              cases hcy : a.constVal (a.resolveCopy src1) with
              | some vy =>
                  have hvy : st.rf src1 = vy := by rw [← hy]; exact hs.1 _ _ hcy
                  simp only [evalFullRecompOp, billBranch]
                  by_cases hcu : icCnt > st.cu
                  · simp [hcu]
                  · simp only [hcu, ↓reduceIte, hx, hvy]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
              | none =>
                  simp only [evalFullRecompOp, billBranch]
                  by_cases hcu : icCnt > st.cu
                  · simp [hcu]
                  · simp only [hcu, ↓reduceIte, hx, hy]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
  | callReg src0 mode callPc icCnt =>
      dsimp only [optPass1Op]
      cases mode with
      | v3PrePush =>
          have hx := a.resolveCopy_eq hs src0
          simp only [evalFullRecompOp, billBranch]
          by_cases hcu : icCnt > st.cu
          · simp [hcu]
          · simp only [hcu, ↓reduceIte, hx]; exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      | v0PostPush     => exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
      | v0PostPushZero => exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩
  | gotoTb _ _ _ | callLocal _ _ _ | callSyscall _ _ _ _ | exit _ _ | faultOp _ _ _ | faultBr _ _ _ =>
      exact ⟨by first | rfl | trivial, fun _ h => by cases h⟩

/-- Pass 1 over an arbitrary-length list of `FullRecompOp`s. -/
def optPass1Ops (a : AbsState) : List FullRecompOp → List FullRecompOp
  | [] => []
  | op :: rest =>
      let (op', a') := optPass1Op a op
      op' :: optPass1Ops a' rest

theorem optPass1Ops_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (a : AbsState) (ops : List FullRecompOp) (st : VMState) (hs : a.Sound st) :
    evalFullRecompOps prog syscalls (optPass1Ops a ops) st =
      evalFullRecompOps prog syscalls ops st := by
  induction ops generalizing a st with
  | nil => rfl
  | cons op rest ih =>
      simp only [optPass1Ops, evalFullRecompOps]
      have h1 := optPass1Op_sound prog syscalls a op st hs
      dsimp only [] at h1
      obtain ⟨hev, hst⟩ := h1
      rw [hev]
      cases hcur : evalFullRecompOp prog syscalls op st with
      | error out => rfl
      | ok st'    => exact ih (optPass1Op a op).2 st' (hst st' hcur)

/-! ### Pass 2: Backward Fault-Preserving DCE over Full RECOMP IR -/

/-- State agreement on all live registers + identical memory/shadow/cu/ic. -/
def StateAgree (live : LiveSet) (s1 s2 : VMState) : Prop :=
  RegAgree live s1.rf s2.rf ∧
  s1.mem = s2.mem ∧ s1.shadow = s2.shadow ∧ s1.frameCnt = s2.frameCnt ∧
  s1.cu = s2.cu ∧ s1.ic = s2.ic

private theorem stateAgree_all_eq {s1 s2 : VMState} (h : StateAgree allLive s1 s2) : s1 = s2 := by
  obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := h
  have hrfeq := RegAgree.all_eq hrf
  cases s1; cases s2; simp only at hrfeq hmem hsh hfc hcu hic
  subst hrfeq hmem hsh hfc hcu hic; rfl

/-- Backward fault-preserving DCE over `List FullRecompOp` (mirrors Pass 2 of `fd_recomp_opt_tb`
    in `src/flamenco/vm/recomp/fd_recomp_opt.c:1007-1032` 1-to-1):
    - Drops dead pure register writes and dead `STACK_FAST` loads.
    - On any potentially-faulting op or terminator (`op_can_fault_precise`), sets `live = allLive`
      so exact architectural register state is preserved on every fault and TB exit! -/
def fullDcePass : List FullRecompOp → LiveSet → List FullRecompOp × LiveSet
  | [], liveOut => ([], liveOut)
  | op :: rest, liveOut =>
      let (rest', liveAfter) := fullDcePass rest liveOut
      match op with
      | .pureOp pop _ _ =>
          match pureWriteDst pop with
          | some d =>
              if liveAfter d then
                (op :: rest', addReads (liveAfter.remove d) (opReads pop))
              else
                (rest', liveAfter)
          | none =>
              match pop with
              | .nop => (rest', liveAfter)
              | _    => (op :: rest', allLive)
      | .ld dst _ _ _ true _ _ =>
          if liveAfter dst then
            (op :: rest', liveAfter.remove dst)
          else
            (rest', liveAfter)
      | .st _ src _ _ true _ _ =>
          (op :: rest', addReads liveAfter [src])
      | .sti _ _ _ _ true _ _ =>
          (op :: rest', liveAfter)
      | _ =>
          (op :: rest', allLive)

theorem fullDcePass_sound_aux (prog : SbpfProg) (syscalls : SyscallOracle)
    (ops : List FullRecompOp) (liveOut : LiveSet) :
    let (ops', liveIn) := fullDcePass ops liveOut
    ∀ s1 s2, StateAgree liveIn s1 s2 →
      match evalFullRecompOps prog syscalls ops' s1, evalFullRecompOps prog syscalls ops s2 with
      | .ok s1', .ok s2'       => StateAgree liveOut s1' s2'
      | .error o1, .error o2   => o1 = o2
      | _, _                   => False := by
  induction ops generalizing liveOut with
  | nil =>
      intro s1 s2 hagr
      exact hagr
  | cons op rest ih =>
      simp only [fullDcePass]
      have hrest := ih liveOut
      cases hres : fullDcePass rest liveOut with
      | mk rest' liveAfter =>
      rw [hres] at hrest
      dsimp only [] at hrest ⊢
      cases op with
      | pureOp pop insnIdx pc =>
          dsimp only []
          cases hpd : pureWriteDst pop with
          | none =>
              dsimp only []
              by_cases hnop : pop = .nop
              · subst hnop
                dsimp only []
                intro s1 s2 hagr
                simpa only [evalFullRecompOps, evalFullRecompOp, evalRecompOp] using hrest s1 s2 hagr
              · have hne : ∀ (p : RecompOp), p ≠ .nop →
                    (match p with | .nop => (rest', liveAfter) | _ => (.pureOp p insnIdx pc :: rest', allLive)) =
                    (.pureOp p insnIdx pc :: rest', allLive) := fun p hp => by
                  cases p <;> first | exact absurd rfl hp | rfl
                rw [hne pop hnop]
                dsimp only []
                intro s1 s2 hagr
                have heq : s1 = s2 := stateAgree_all_eq hagr
                subst heq
                simp only [evalFullRecompOps]
                cases evalFullRecompOp prog syscalls (.pureOp pop insnIdx pc) s1 with
                | error out => rfl
                | ok st'    => exact hrest st' st' ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩
          | some d =>
              dsimp only []
              by_cases hlive : liveAfter d = true
              · simp only [hlive, ↓reduceIte]
                intro s1 s2 hagr
                obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
                have hread : ∀ r, r ∈ opReads pop → s1.rf r = s2.rf r := fun r hm =>
                  hrf r (addReads_mem (liveAfter.remove d) (opReads pop) r hm)
                obtain ⟨v, he1, he2⟩ := pure_op_depends_only_on_reads pop d hpd s1.rf s2.rf hread
                simp only [evalFullRecompOps, evalFullRecompOp, he1, he2]
                refine hrest _ _ ⟨fun r hr => ?_, hmem, hsh, hfc, hcu, hic⟩
                dsimp only []
                by_cases hrd : r = d
                · subst hrd; simp [RegFile.set_eq]
                · rw [RegFile.set_ne _ d r _ hrd, RegFile.set_ne _ d r _ hrd]
                  exact hrf r (addReads_subset (liveAfter.remove d) (opReads pop) r
                    (by unfold LiveSet.remove; simp [hrd, hr]))
              · simp only [hlive, Bool.false_eq_true, ↓reduceIte]
                intro s1 s2 hagr
                obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
                obtain ⟨v2, he2⟩ := pure_op_ok_and_local pop d hpd s2.rf
                simp only [evalFullRecompOps, evalFullRecompOp, he2]
                refine hrest s1 _ ⟨fun r hr => ?_, hmem, hsh, hfc, hcu, hic⟩
                dsimp only []
                have hrd : r ≠ d := by
                  intro heq; subst heq; exact hlive hr
                rw [RegFile.set_ne _ d r _ hrd]
                exact hrf r hr
      | ld dst base off sz sf insnIdx pc =>
          cases sf with
          | false =>
              intro s1 s2 hagr
              have heq : s1 = s2 := stateAgree_all_eq hagr
              subst heq
              simp only [evalFullRecompOps]
              cases evalFullRecompOp prog syscalls _ s1 with
              | error out => rfl
              | ok st'    => exact hrest st' st' ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩
          | true =>
              by_cases hlive : liveAfter dst = true
              · simp only [hlive, ↓reduceIte]
                intro s1 s2 hagr
                obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
                simp only [evalFullRecompOps, evalFullRecompOp, ↓reduceIte, hmem]
                refine hrest _ _ ⟨fun r hr => ?_, rfl, hsh, hfc, hcu, hic⟩
                dsimp only []
                by_cases hrd : r = dst
                · subst hrd; simp [RegFile.set_eq]
                · rw [RegFile.set_ne _ dst r _ hrd, RegFile.set_ne _ dst r _ hrd]
                  exact hrf r (by unfold LiveSet.remove; simp [hrd, hr])
              · simp only [hlive, Bool.false_eq_true, ↓reduceIte]
                intro s1 s2 hagr
                obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
                simp only [evalFullRecompOps, evalFullRecompOp, ↓reduceIte]
                refine hrest s1 _ ⟨fun r hr => ?_, hmem, hsh, hfc, hcu, hic⟩
                dsimp only []
                have hrd : r ≠ dst := fun heq => by subst heq; exact hlive hr
                rw [RegFile.set_ne _ dst r _ hrd]
                exact hrf r hr
      | st base src off sz sf insnIdx pc =>
          cases sf with
          | false =>
              intro s1 s2 hagr
              have heq : s1 = s2 := stateAgree_all_eq hagr
              subst heq
              simp only [evalFullRecompOps]
              cases evalFullRecompOp prog syscalls _ s1 with
              | error out => rfl
              | ok st'    => exact hrest st' st' ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩
          | true =>
              intro s1 s2 hagr
              obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
              have hsrc : s1.rf src = s2.rf src := hrf src (addReads_mem liveAfter [src] src (by simp))
              simp only [evalFullRecompOps, evalFullRecompOp, ↓reduceIte, hmem, hsrc]
              exact hrest _ _ ⟨fun r hr => hrf r (addReads_subset liveAfter [src] r hr), rfl, hsh, hfc, hcu, hic⟩
      | sti base off imm sz sf insnIdx pc =>
          cases sf with
          | false =>
              intro s1 s2 hagr
              have heq : s1 = s2 := stateAgree_all_eq hagr
              subst heq
              simp only [evalFullRecompOps]
              cases evalFullRecompOp prog syscalls _ s1 with
              | error out => rfl
              | ok st'    => exact hrest st' st' ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩
          | true =>
              intro s1 s2 hagr
              obtain ⟨hrf, hmem, hsh, hfc, hcu, hic⟩ := hagr
              simp only [evalFullRecompOps, evalFullRecompOp, ↓reduceIte, hmem]
              exact hrest _ _ ⟨hrf, rfl, hsh, hfc, hcu, hic⟩
      | gotoTb _ _ _ | brcond _ _ _ _ _ _ _ _ _ _ | callLocal _ _ _ | callSyscall _ _ _ _
      | callReg _ _ _ _ | exit _ _ | faultOp _ _ _ | faultBr _ _ _ =>
          intro s1 s2 hagr
          have heq : s1 = s2 := stateAgree_all_eq hagr
          subst heq
          simp only [evalFullRecompOps]
          cases evalFullRecompOp prog syscalls _ s1 with
          | error out => rfl
          | ok st'    => exact hrest st' st' ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem fullDcePass_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (ops : List FullRecompOp) (st : VMState) :
    evalFullRecompOps prog syscalls (fullDcePass ops allLive).1 st =
      evalFullRecompOps prog syscalls ops st := by
  have h := fullDcePass_sound_aux prog syscalls ops allLive st st
    ⟨fun _ _ => rfl, rfl, rfl, rfl, rfl, rfl⟩
  cases h1 : evalFullRecompOps prog syscalls (fullDcePass ops allLive).1 st <;>
  cases h2 : evalFullRecompOps prog syscalls ops st <;>
  rw [h1, h2] at h
  · exact congrArg Except.error h
  · exact False.elim h
  · exact False.elim h
  · exact congrArg Except.ok (stateAgree_all_eq h)

/-! ### Complete 2-Pass TB Optimizer & Master Unbounded Soundness Theorem -/

/-- Complete 2-pass optimizer (Pass 1 forward abstract interpretation + Pass 2 backward DCE). -/
def optFullTB (tb : FullRecompTB) : FullRecompTB :=
  let ops1 := optPass1Ops (AbsState.init tb.allowStackFast) tb.ops
  let ops2 := (fullDcePass ops1 allLive).1
  { tb with ops := ops2 }

/-- **Master Unbounded Optimizer Soundness Theorem**:
    For ANY Translation Block `tb` of ANY length and ANY initial `VMState` satisfying
    canonical stack coherence when `tb.allowStackFast` is enabled, running the full 2-pass
    optimizer (`optFullTB`) preserves the EXACT `VMOutcome` (all 11 registers, RAM,
    shadow frames, CU, IC, next PC, halt/fault status). -/
theorem full_opt_tb_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (tb : FullRecompTB) (st : VMState)
    (hcoh : tb.allowStackFast = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem) :
    evalFullRecompTB prog syscalls (optFullTB tb) st =
      evalFullRecompTB prog syscalls tb st := by
  unfold evalFullRecompTB optFullTB
  dsimp only []
  rw [fullDcePass_sound]
  rw [optPass1Ops_sound prog syscalls (AbsState.init tb.allowStackFast) tb.ops st
      (AbsState.init_sound tb.allowStackFast st hcoh)]

end SbpfRecomp
