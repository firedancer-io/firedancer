/-
  LlvmBridgeProof.lean — Machine-Checked Refinement from ACTUAL Clang-21 LLVM IR
  of `fd_recomp_*.c` / `.h` to the Verified Lean 4 Specifications (`SbpfRecompVerify`).

  ZERO `sorry`, ZERO custom `axiom`.

  Bridges the ACTUAL Clang-compiled LLVM IR (`LlvmIrExtracted.lean`, auto-generated
  from `llvm_extract_harness.c` which `#include`s the real production C files verbatim)
  directly into our Lean 4 theorems:
    1. Core IR & Arithmetic Primitives (`fd_recomp_ir.h`, `fd_recomp_idiv.h`, `fd_recomp_frontend.c`):
       - `fd_recomp_sext32`, `fd_recomp_sar32`, `fd_recomp_sar64`
       - `fd_recomp_bswap16`, `fd_recomp_bswap32`, `fd_recomp_bswap64`
       - `fd_recomp_eval_cond` (all 11 conditions × 32/64-bit × all 2^64 × 2^64 inputs)
       - `fd_recomp_udiv32_magic_apply`, `fd_recomp_udiv64_magic_apply` (+ composition with
         `emit_udiv64_magic_add1_sound` proving Clang's LLVM IR computes exact `n / d`!)
       - `recomp_sat_add_i64`
    2. Cache Bijectivity & Program Keys (`fd_recomp_ir.h` / `fd_recomp.c`):
       - `fd_recomp_mix64_bijective` -> `llvm_mix64_bijective`, `llvm_mix64_nonzero`
       - `fd_recomp_prog_sig_rev`, `fd_recomp_prog_sig_from_hash`
       - `llvm_prog_key_rev_injective`, `llvm_prog_key_rev_disjoint_content`, `llvm_prog_key_rev_nonzero`
    3. IR Metadata & x86_64 Mapping (`fd_recomp_ir.h`, `fd_recomp_x86.c`, `fd_recomp_x86.h`):
       - `recomp_cond_to_x86_cc` (all 11 conditions)
       - `fits_i8`, `fits_i32_u64`, `fd_recomp_x86_reg_map` (reading `@fd_recomp_x86_reg_map`)
       - `fd_recomp_x86_patch_rel32` range check
       - `fd_recomp_op_writes_dst`, `fd_recomp_op_can_fault`, `fd_recomp_op_is_terminator` invariants
    4. ALL 15 ACTUAL C x86_64 Byte-Buffer Emitters (`fd_recomp_x86.c`):
       Proves BYTE-FOR-BYTE EQUALITY between the raw bytes written by Clang's LLVM IR
       (`store i8`) and our proven Lean `encodeInsn`/`encodeInsns`, across ALL 16 GPRs
       and ALL 2^32 / 2^64 immediates & displacements:
       - `x86_mov_rr64`, `x86_mov_rr32`, `x86_mov_ri64`
       - `x86_alu_rr`, `x86_alu_ri32`, `x86_alu_ri64`
       - `x86_shift_ri`, `x86_shift_cl`, `x86_neg_r`, `x86_bswap`, `x86_rol16_i`
       - `x86_lea_disp` (incl. RSP/R12 SIB & RBP/R13 disp8)
       - `x86_st8` (incl. forced REX for SPL/BPL/SIL/DIL)
       - `x86_ld64`, `x86_st64`
    5. End-to-End Clang LLVM-IR -> x86_64 Architectural Execution Corollaries:
       Composes `llvm_emit_*_refines` directly with `X86Isa.execBytes_encodeInsns` to prove
       that executing the raw bytes emitted by Clang's LLVM IR on our Intel SDM x86_64
       machine updates GPRs & RAM identically to the mathematical specification!
-/

import SbpfRecompVerify.LlvmSsa
import SbpfRecompVerify.LlvmIrExtracted
import SbpfRecompVerify.CacheAndEndToEnd

namespace SbpfRecomp.Llvm

open SbpfRecomp

private def brCondCode : BrCond → BitVec 8
  | .eq   => 0#8
  | .gt   => 1#8
  | .ge   => 2#8
  | .jset => 3#8
  | .ne   => 4#8
  | .sgt  => 5#8
  | .sge  => 6#8
  | .lt   => 7#8
  | .le   => 8#8
  | .slt  => 9#8
  | .sle  => 10#8

private def x86ccCode : X86CC → BitVec 8
  | .b  => 0x82#8
  | .ae => 0x83#8
  | .e  => 0x84#8
  | .ne => 0x85#8
  | .be => 0x86#8
  | .a  => 0x87#8
  | .l  => 0x8C#8
  | .ge => 0x8D#8
  | .le => 0x8E#8
  | .g  => 0x8F#8

/-- Helper: extract byte slice `[0..n)` from Clang's emitted `LlvmByteBuf`. -/
def runLlvmEmit (res : BitVec 32 × LlvmByteBuf) : List (BitVec 8) :=
  llvmReadBytes res.2 res.1.toNat

private theorem bv_ofNat_add {w : Nat} (a b : Nat) :
    BitVec.ofNat w a + BitVec.ofNat w b = BitVec.ofNat w (a + b) :=
  (BitVec.ofNat_add a b).symm

private theorem bv_zext_ofNat_32_64 (a : Nat) :
    BitVec.zeroExtend 64 (BitVec.ofNat 32 a) = BitVec.ofNat 64 (a % 2 ^ 32) := by
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth, BitVec.toNat_ofNat]

private theorem llvmStoreByte_apply (buf : LlvmByteBuf) (off i : BitVec 64) (v : BitVec 8) :
    llvmStoreByte buf off v i = if i == off then v else buf i := rfl

private theorem emitRex_true (reg idx rm : X86Reg) (force : Bool) :
    emitRex true reg idx rm force =
      [0x48#8 ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                  (if idx.getMsbD 0 then 2#8 else 0#8) |||
                  (if rm.getMsbD 0 then 1#8 else 0#8)] := by
  unfold emitRex
  have h : (force || ((0x40#8 ||| 8#8 ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
             (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8)) = true := by
    cases force <;> bv_decide
  simp only [h, ↓reduceIte, List.cons.injEq, and_true]
  bv_decide

private theorem emitRex_false_some (reg rm : X86Reg) (force : Bool)
    (h : (force || reg.getMsbD 0 || rm.getMsbD 0) = true) :
    emitRex false reg 0#4 rm force =
      [0x40#8 ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                  (if rm.getMsbD 0 then 1#8 else 0#8)] := by
  unfold emitRex
  have h1 : (force || ((0x40#8 ||| 0#8 ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
              (if (0#4 : X86Reg).getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8)) = true := by
    cases force <;> bv_decide
  simp only [h1, ↓reduceIte, List.cons.injEq, and_true]
  bv_decide

private theorem emitRex_false_none (reg rm : X86Reg) (force : Bool)
    (h : (force || reg.getMsbD 0 || rm.getMsbD 0) = false) :
    emitRex false reg 0#4 rm force = [] := by
  unfold emitRex
  have h1 : (force || ((0x40#8 ||| 0#8 ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
              (if (0#4 : X86Reg).getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8)) = false := by
    cases force <;> bv_decide
  simp only [h1, Bool.false_eq_true, ↓reduceIte]

private theorem aluExt_mask7 (e : AluExt) : (e.toCode &&& 7#8) = e.toCode := by
  cases e <;> decide

private theorem shiftExt_mask7 (e : ShiftExt) : (e.toCode &&& 7#8) = e.toCode := by
  cases e <;> decide

private theorem encodeInsns_nil : encodeInsns [] = [] := rfl
private theorem encodeInsns_cons (i : X86Insn) (is : List X86Insn) :
    encodeInsns (i :: is) = encodeInsn i ++ encodeInsns is := rfl

/-- Unfold LLVM SSA primitives + x86 encoder cleanly (including inside `Decidable` instances). -/
local syntax "unfold_llvm" : tactic
local macro_rules
  | `(tactic| unfold_llvm) =>
    `(tactic| (
      try simp only [encodeInsns_cons, encodeInsns_nil, List.append_nil]
      dsimp only [
        runLlvmEmit, llvmAdd, llvmSub, llvmMul, llvmAnd, llvmOr, llvmXor,
        llvmShl, llvmLshr, llvmAshr, llvmZext, llvmSext, llvmTrunc,
        llvmIcmpEq, llvmIcmpNe, llvmIcmpUgt, llvmIcmpUge, llvmIcmpUlt, llvmIcmpUle,
        llvmIcmpSgt, llvmIcmpSge, llvmIcmpSlt, llvmIcmpSle, llvmUmax, llvmUmin,
        llvmSelect, llvmLoadConstByte,
        encodeInsn, emitModrmRR, emitModrmRRCode,
        encodeModrmMem, encodeModrmSib, leBytes16, leBytes32, leBytes64, X86_REG_TMP1, X86_R15]
      try simp +decide only [encodeInsns_cons, encodeInsns_nil, List.append_nil, ↓reduceIte]
      try dsimp only [encodeInsn, emitModrmRR, emitModrmRRCode, encodeModrmMem, encodeModrmSib,
                      leBytes16, leBytes32, leBytes64, X86_REG_TMP1, X86_R15]))

/-- Evaluate concrete index arithmetic, `llvmStoreByte`, `llvmReadBytes`, and list structure along the taken path. -/
local syntax "eval_llvm" : tactic
local macro_rules
  | `(tactic| eval_llvm) =>
    `(tactic| simp +decide only [
        encodeInsns_cons, encodeInsns_nil, encodeInsn, emitModrmRR, emitModrmRRCode,
        leBytes16, leBytes32, leBytes64, X86_REG_TMP1, X86_R15,
        emitRex_true, aluExt_mask7, shiftExt_mask7,
        bv_ofNat_add, bv_zext_ofNat_32_64, BitVec.toNat_ofNat,
        Nat.reduceAdd, Nat.reduceMod, Nat.reducePow,
        llvmReadBytes, llvmStoreByte_apply,
        List.foldr, List.nil_append, List.cons_append, List.append_nil,
        List.cons.injEq, and_true, Bool.true_or, Bool.false_or, Bool.or_true,
        Bool.or_false, Bool.true_and, Bool.false_and, Bool.and_true, Bool.and_false,
        Bool.false_eq_true, Bool.true_eq_false, ↓reduceIte])

/-- Close a conjunction of BitVec byte equalities with `bv_decide`. -/
local syntax "bv_bytes" : tactic
local macro_rules
  | `(tactic| bv_bytes) =>
    `(tactic| repeat' (first | rfl | (constructor; bv_decide) | bv_decide))

/-! ### 1. Core IR & Arithmetic Primitives Refinement (Clang LLVM IR == Lean Spec) -/

theorem llvm_sext32_refines (x : BitVec 32) :
    llvm_wrap_sext32 x = sext32 x := by
  unfold llvm_wrap_sext32 sext32 llvmZext llvmOr llvmIcmpSlt llvmSelect
  bv_decide

theorem llvm_sar32_refines (a s : BitVec 32) :
    llvm_wrap_sar32 a s = BitVec.sshiftRight a (s.toNat % 32) := by
  have hs : (s &&& 31#32).toNat = s.toNat % 32 := by
    have h1 : (s &&& 31#32) = (s % 32#32) := by bv_decide
    rw [h1, BitVec.toNat_umod]; rfl
  rw [← hs]
  have hshift : BitVec.sshiftRight a (s &&& 31#32).toNat = a.sshiftRight' (s &&& 31#32) := rfl
  rw [hshift]
  unfold llvm_wrap_sar32 llvmAnd llvmIcmpEq llvmLshr llvmSub llvmShl llvmIcmpSlt llvmSelect llvmOr
  bv_decide

theorem llvm_sar64_refines (a : BitVec 64) (s : BitVec 32) :
    llvm_wrap_sar64 a s = BitVec.sshiftRight a (s.toNat % 64) := by
  have hs : ((s &&& 63#32).zeroExtend 64).toNat = s.toNat % 64 := by
    have h1 : (s &&& 63#32) = (s % 64#32) := by bv_decide
    rw [BitVec.toNat_setWidth, h1, BitVec.toNat_umod]
    have hlt : s.toNat % 64 < 2 ^ 64 := by omega
    simpa using Nat.mod_eq_of_lt hlt
  rw [← hs]
  have hshift : BitVec.sshiftRight a ((s &&& 63#32).zeroExtend 64).toNat =
      a.sshiftRight' ((s &&& 63#32).zeroExtend 64) := rfl
  rw [hshift]
  unfold llvm_wrap_sar64 llvmAnd llvmIcmpEq llvmZext llvmLshr llvmSub llvmShl llvmIcmpSlt llvmSelect llvmOr
  bv_decide

theorem llvm_bswap16_refines (x : BitVec 16) :
    (llvm_wrap_bswap16 x).zeroExtend 64 = bswap16 x := by
  unfold llvm_wrap_bswap16 llvmBswap16 bswap16 zext16
  bv_decide

theorem llvm_bswap32_refines (x : BitVec 32) :
    (llvm_wrap_bswap32 x).zeroExtend 64 = bswap32 x := by
  unfold llvm_wrap_bswap32 llvmBswap32 bswap32 zext32
  bv_decide

theorem llvm_bswap64_refines (x : BitVec 64) :
    llvm_wrap_bswap64 x = bswap64 x := by
  unfold llvm_wrap_bswap64 llvmBswap64 bswap64 bswap32 zext32
  bv_decide

/-- **Clang LLVM IR Refinement of `fd_recomp_eval_cond` (64-bit, ALL 11 conditions)**. -/
theorem llvm_eval_cond64_refines (c : BrCond) (a b : BitVec 64) :
    (llvm_wrap_eval_cond (brCondCode c) a b != 0#32) = evalCond64 c a b := by
  cases c <;> (
    unfold llvm_wrap_eval_cond brCondCode evalCond64
    dsimp only [llvmAnd, llvmIcmpEq, llvmIcmpNe, llvmIcmpUgt, llvmIcmpUge, llvmIcmpUlt, llvmIcmpUle,
                llvmIcmpSgt, llvmIcmpSge, llvmIcmpSlt, llvmIcmpSle, llvmTrunc, llvmZext, llvmSelect]
    bv_decide)

/-- **Clang LLVM IR Refinement of `fd_recomp_eval_cond` (32-bit JMP32, ALL 11 conditions)**. -/
theorem llvm_eval_cond32_refines (c : BrCond) (a b : BitVec 64) :
    (llvm_wrap_eval_cond (brCondCode c ||| 0x10#8) a b != 0#32) = evalCond32 c a b := by
  cases c <;> (
    unfold llvm_wrap_eval_cond brCondCode evalCond32
    dsimp only [llvmAnd, llvmIcmpEq, llvmIcmpNe, llvmIcmpUgt, llvmIcmpUge, llvmIcmpUlt, llvmIcmpUle,
                llvmIcmpSgt, llvmIcmpSge, llvmIcmpSlt, llvmIcmpSle, llvmTrunc, llvmZext, llvmSelect]
    bv_decide)

/-- **Clang LLVM IR Refinement of `fd_recomp_udiv32_magic_apply` (`fd_recomp_idiv.h`)**. -/
theorem llvm_udiv32_apply_refines (n mul : BitVec 32) (sh add : BitVec 8) (hsh : sh.toNat < 32) :
    llvm_wrap_udiv32_apply n mul sh add =
      let t : BitVec 32 := ((n.zeroExtend 64 * mul.zeroExtend 64) >>> 32).truncate 32
      let q : BitVec 32 := if add != 0#8 then (((n - t) >>> 1) + t) else t
      q >>> sh.toNat := by
  have hsh32 : (sh.zeroExtend 32).toNat = sh.toNat := by
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
  have hsh_eq : ∀ x : BitVec 32, x >>> sh.toNat = x >>> (sh.zeroExtend 32) := by
    intro x; rw [← hsh32]; rfl
  simp only [hsh_eq]
  unfold llvm_wrap_udiv32_apply
  dsimp only [llvmZext, llvmMul, llvmLshr, llvmTrunc, llvmIcmpEq, llvmSub, llvmSelect, llvmAdd]
  have hcomm : mul.zeroExtend 64 * n.zeroExtend 64 = n.zeroExtend 64 * mul.zeroExtend 64 :=
    BitVec.mul_comm _ _
  have h32 : (n.zeroExtend 64 * mul.zeroExtend 64) >>> 32#64 =
             (n.zeroExtend 64 * mul.zeroExtend 64) >>> 32 := rfl
  rw [hcomm, h32]
  generalize ((n.zeroExtend 64 * mul.zeroExtend 64) >>> 32).truncate 32 = t
  bv_decide

/-- **Clang LLVM IR Refinement of `fd_recomp_udiv64_magic_apply` (`fd_recomp_idiv.h`)**. -/
theorem llvm_udiv64_apply_refines (n mul : BitVec 64) (sh add : BitVec 8) (hsh : sh.toNat < 64) :
    llvm_wrap_udiv64_apply n mul sh add =
      let t : BitVec 64 := ((n.zeroExtend 128 * mul.zeroExtend 128) >>> 64).truncate 64
      let q : BitVec 64 := if add != 0#8 then (((n - t) >>> 1) + t) else t
      q >>> sh.toNat := by
  have hsh64 : (sh.zeroExtend 64).toNat = sh.toNat := by
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
  have hsh_eq : ∀ x : BitVec 64, x >>> sh.toNat = x >>> (sh.zeroExtend 64) := by
    intro x; rw [← hsh64]; rfl
  simp only [hsh_eq]
  unfold llvm_wrap_udiv64_apply
  dsimp only [llvmZext, llvmMul, llvmLshr, llvmTrunc, llvmIcmpEq, llvmSub, llvmSelect, llvmAdd]
  have hcomm : mul.zeroExtend 128 * n.zeroExtend 128 = n.zeroExtend 128 * mul.zeroExtend 128 :=
    BitVec.mul_comm _ _
  have h64 : (n.zeroExtend 128 * mul.zeroExtend 128) >>> 64#128 =
             (n.zeroExtend 128 * mul.zeroExtend 128) >>> 64 := rfl
  rw [hcomm, h64]
  generalize ((n.zeroExtend 128 * mul.zeroExtend 128) >>> 64).truncate 64 = t
  bv_decide

/-- **End-to-End Composition on Clang's LLVM IR of `fd_recomp_udiv64_magic_apply` (Add-1 Cavagnino)**. -/
theorem llvm_udiv64_magic_add1_exact (n d mul : BitVec 64) (sh : BitVec 8)
    (hsh : sh.toNat < 64) (hd : 0 < d.toNat)
    (hlo : 2 ^ (64 + sh.toNat + 1) ≤ (mul.toNat + 2 ^ 64) * d.toNat)
    (hhi : (mul.toNat + 2 ^ 64) * d.toNat ≤ 2 ^ (64 + sh.toNat + 1) + 2 ^ (sh.toNat + 1)) :
    llvm_wrap_udiv64_apply n mul sh 1#8 = n / d := by
  rw [llvm_udiv64_apply_refines n mul sh 1#8 hsh]
  exact emit_udiv64_magic_add1_sound n d mul sh.toNat hsh hd hlo hhi

private theorem bmod_pow64_id (x : Int)
    (hlo : -9223372036854775808 ≤ x) (hhi : x ≤ 9223372036854775807) :
    Int.bmod x (2 ^ 64) = x := by
  have h2 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := by decide
  exact Int.bmod_eq_of_le_mul_two (by omega) (by omega)

/-- **Clang LLVM IR Refinement of `recomp_sat_add_i64` (`fd_recomp_frontend.c`)**. -/
theorem llvm_sat_add_i64_refines (a b : BitVec 64) :
    (llvm_wrap_sat_add_i64 a b).toInt = satAddI64 a.toInt b.toInt := by
  have hspec : llvm_wrap_sat_add_i64 a b =
      if BitVec.slt 0#64 b && BitVec.slt (0x7FFFFFFFFFFFFFFF#64 - b) a then 0x7FFFFFFFFFFFFFFF#64
      else if BitVec.slt b 0#64 && BitVec.slt a (0x8000000000000000#64 - b) then 0x8000000000000000#64
      else a + b := by
    unfold llvm_wrap_sat_add_i64
    dsimp only [llvmIcmpSgt, llvmIcmpSlt, llvmSub, llvmSelect, llvmAdd]
    bv_decide
  rw [hspec]
  unfold satAddI64
  have hc_hi : ((2 ^ 63 - 1 : Int)) = 9223372036854775807 := by decide
  have hc_lo : ((-(2 ^ 63) : Int)) = -9223372036854775808 := by decide
  rw [hc_hi, hc_lo]
  have ha := a.toInt_lt; have ha2 := a.le_toInt
  have hb := b.toInt_lt; have hb2 := b.le_toInt
  by_cases hpos : 0 < b.toInt
  · have hbp : BitVec.slt 0#64 b = true := by rw [BitVec.slt_iff_toInt_lt]; simpa using hpos
    have hbn : BitVec.slt b 0#64 = false := by
      cases h : BitVec.slt b 0#64 with
      | false => rfl
      | true => rw [BitVec.slt_iff_toInt_lt] at h; simp at h; omega
    have hsub_int : (0x7FFFFFFFFFFFFFFF#64 - b).toInt = 9223372036854775807 - b.toInt := by
      rw [BitVec.toInt_sub]
      have hmax : (0x7FFFFFFFFFFFFFFF#64).toInt = 9223372036854775807 := by decide
      rw [hmax]
      exact bmod_pow64_id (9223372036854775807 - b.toInt) (by omega) (by omega)
    by_cases hov : a.toInt + b.toInt > 9223372036854775807
    · have hgt : BitVec.slt (0x7FFFFFFFFFFFFFFF#64 - b) a = true := by
        rw [BitVec.slt_iff_toInt_lt, hsub_int]; omega
      simp [hbp, hgt, hov]
    · have hngt : BitVec.slt (0x7FFFFFFFFFFFFFFF#64 - b) a = false := by
        cases h : BitVec.slt (0x7FFFFFFFFFFFFFFF#64 - b) a with
        | false => rfl
        | true => rw [BitVec.slt_iff_toInt_lt, hsub_int] at h; omega
      have hnotlo : ¬(a.toInt + b.toInt < -9223372036854775808) := by omega
      simp only [hbp, hngt, hbn, Bool.true_and, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hov, hnotlo]
      rw [BitVec.toInt_add]
      exact bmod_pow64_id (a.toInt + b.toInt) (by omega) (by omega)
  · have hbp : BitVec.slt 0#64 b = false := by
      cases h : BitVec.slt 0#64 b with
      | false => rfl
      | true => rw [BitVec.slt_iff_toInt_lt] at h; simp at h; omega
    by_cases hneg : b.toInt < 0
    · have hbn : BitVec.slt b 0#64 = true := by rw [BitVec.slt_iff_toInt_lt]; simpa using hneg
      have hsub_int : (0x8000000000000000#64 - b).toInt = -9223372036854775808 - b.toInt := by
        rw [BitVec.toInt_sub]
        have hmin : (0x8000000000000000#64).toInt = -9223372036854775808 := by decide
        rw [hmin]
        exact bmod_pow64_id (-9223372036854775808 - b.toInt) (by omega) (by omega)
      have hnothi : ¬(a.toInt + b.toInt > 9223372036854775807) := by omega
      by_cases huv : a.toInt + b.toInt < -9223372036854775808
      · have hlt : BitVec.slt a (0x8000000000000000#64 - b) = true := by
          rw [BitVec.slt_iff_toInt_lt, hsub_int]; omega
        simp [hbp, hbn, hlt, hnothi, huv]
      · have hnlt : BitVec.slt a (0x8000000000000000#64 - b) = false := by
          cases h : BitVec.slt a (0x8000000000000000#64 - b) with
          | false => rfl
          | true => rw [BitVec.slt_iff_toInt_lt, hsub_int] at h; omega
        simp only [hbp, hbn, hnlt, Bool.false_and, Bool.true_and, Bool.false_eq_true, ↓reduceIte, hnothi, huv]
        rw [BitVec.toInt_add]
        exact bmod_pow64_id (a.toInt + b.toInt) (by omega) (by omega)
    · have hb0 : b.toInt = 0 := by omega
      have hbn : BitVec.slt b 0#64 = false := by
        cases h : BitVec.slt b 0#64 with
        | false => rfl
        | true => rw [BitVec.slt_iff_toInt_lt] at h; simp at h; omega
      have hnothi : ¬(a.toInt + b.toInt > 9223372036854775807) := by omega
      have hnotlo : ¬(a.toInt + b.toInt < -9223372036854775808) := by omega
      simp only [hbp, hbn, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hnothi, hnotlo]
      rw [BitVec.toInt_add]
      exact bmod_pow64_id (a.toInt + b.toInt) (by omega) (by omega)

/-! ### 2. Cache Bijectivity & Program Keys Directly on Clang LLVM IR -/

theorem llvm_mix64_refines (x : BitVec 64) :
    llvm_wrap_mix64 x = recompMix64 x := by
  unfold llvm_wrap_mix64 recompMix64 MIX64_M1 MIX64_M2
  dsimp only [llvmLshr, llvmXor, llvmMul]
  have h1 : (x >>> 30#64) ^^^ x = x ^^^ (x >>> 30) := by bv_decide
  rw [h1]
  have hm1 : (13787848793156543929#64 : BitVec 64) = 0xBF58476D1CE4E5B9#64 := by decide
  have hm2 : (10723151780598845931#64 : BitVec 64) = 0x94D049BB133111EB#64 := by decide
  rw [hm1, hm2]
  generalize (x ^^^ (x >>> 30)) * 0xBF58476D1CE4E5B9#64 = y
  have h2 : (y >>> 27#64) ^^^ y = y ^^^ (y >>> 27) := by bv_decide
  rw [h2]
  generalize (y ^^^ (y >>> 27)) * 0x94D049BB133111EB#64 = z
  bv_decide

/-- **DIRECT C-TO-LEAN BIJECTIVITY**: Clang's ACTUAL compiled LLVM IR of
    `fd_recomp_mix64_bijective` is mathematically bijective on all 2^64 inputs! -/
theorem llvm_mix64_bijective : Function.Injective llvm_wrap_mix64 ∧ Function.Surjective llvm_wrap_mix64 := by
  have heq : llvm_wrap_mix64 = recompMix64 := funext llvm_mix64_refines
  rw [heq]; exact recompMix64_bijective

theorem llvm_mix64_nonzero (x : BitVec 64) (hx : x ≠ 0#64) : llvm_wrap_mix64 x ≠ 0#64 := by
  rw [llvm_mix64_refines]; exact recompMix64_nonzero x hx

theorem llvm_prog_sig_rev_refines (r : BitVec 62) (a : Bool) :
    llvm_wrap_prog_sig_rev (r.zeroExtend 64) (if a then 1#32 else 0#32) = progSigRev r a := by
  cases a <;> (
    unfold llvm_wrap_prog_sig_rev progSigRev
    dsimp only [llvmIcmpEq, llvmIcmpNe, llvmSelect, llvmAnd, llvmOr]
    bv_decide)

theorem llvm_prog_sig_from_hash_refines (h : BitVec 62) (a : Bool) :
    llvm_wrap_prog_sig_from_hash (h.zeroExtend 64) (if a then 1#32 else 0#32) = progSigContent h a := by
  cases a <;> (
    unfold llvm_wrap_prog_sig_from_hash progSigContent
    dsimp only [llvmAnd, llvmUmax, llvmIcmpEq, llvmIcmpNe, llvmSelect, llvmOr]
    bv_decide)

/-- **DIRECT C-TO-LEAN PROGRAM KEY INJECTIVITY & DISJOINTNESS**. -/
theorem llvm_prog_key_rev_injective (r1 r2 : BitVec 62) (a1 a2 : Bool)
    (heq : llvm_wrap_mix64 (llvm_wrap_prog_sig_rev (r1.zeroExtend 64) (if a1 then 1#32 else 0#32)) =
           llvm_wrap_mix64 (llvm_wrap_prog_sig_rev (r2.zeroExtend 64) (if a2 then 1#32 else 0#32))) :
    r1 = r2 ∧ a1 = a2 := by
  rw [llvm_mix64_refines, llvm_mix64_refines, llvm_prog_sig_rev_refines, llvm_prog_sig_rev_refines] at heq
  exact progKeyRev_injective r1 r2 a1 a2 heq

theorem llvm_prog_key_rev_nonzero (r : BitVec 62) (a : Bool) :
    llvm_wrap_mix64 (llvm_wrap_prog_sig_rev (r.zeroExtend 64) (if a then 1#32 else 0#32)) ≠ 0#64 := by
  rw [llvm_mix64_refines, llvm_prog_sig_rev_refines]
  exact progKeyRev_nonzero r a

theorem llvm_prog_key_rev_disjoint_content (r h : BitVec 62) (a1 a2 : Bool) :
    llvm_wrap_mix64 (llvm_wrap_prog_sig_rev (r.zeroExtend 64) (if a1 then 1#32 else 0#32)) ≠
    llvm_wrap_mix64 (llvm_wrap_prog_sig_from_hash (h.zeroExtend 64) (if a2 then 1#32 else 0#32)) := by
  rw [llvm_mix64_refines, llvm_mix64_refines, llvm_prog_sig_rev_refines, llvm_prog_sig_from_hash_refines]
  exact progKeyRev_disjoint_content r h a1 a2

/-! ### 3. IR Metadata & x86_64 Mapping Refinement (Clang LLVM IR == Lean Spec) -/

theorem llvm_cond_to_x86_cc_refines (c : BrCond) :
    llvm_wrap_cond_to_x86_cc (brCondCode c) = x86ccCode (recompCondToX86CC c) := by
  cases c <;> decide

theorem llvm_fits_i8_refines (d : BitVec 32) :
    (llvm_wrap_fits_i8 (d.signExtend 64) != 0#32) = fitsI8 d := by
  unfold llvm_wrap_fits_i8 fitsI8
  dsimp only [llvmAdd, llvmIcmpUlt, llvmZext]
  bv_decide

theorem llvm_fits_i32_refines (v : BitVec 64) :
    (llvm_wrap_fits_i32_u64 v != 0#32) = fitsI32 v := by
  unfold llvm_wrap_fits_i32_u64 fitsI32 sext32
  dsimp only [llvmAdd, llvmIcmpUlt, llvmZext]
  bv_decide

theorem llvm_guest_reg_map_refines (r : RegIdx) :
    llvm_wrap_guest_reg_map (BitVec.ofNat 8 r.val) = (guestRegMap r).zeroExtend 8 := by
  rcases r with ⟨val, hlt⟩
  match val, hlt with
  | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _
  | 6, _ | 7, _ | 8, _ | 9, _ | 10, _ => rfl

theorem llvm_patch_rel32_check_refines (site target : BitVec 64) :
    (llvm_wrap_patch_rel32_check site target == 0#32) = fitsI32 (target - (site + 4#64)) := by
  unfold llvm_wrap_patch_rel32_check fitsI32 sext32
  dsimp only [llvmSub, llvmAdd, llvmIcmpUlt, llvmSext]
  bv_decide

/-- **Clang LLVM IR Metadata Invariants (`fd_recomp_ir.h`)**:
    For ALL 256 possible 8-bit opcodes:
    1. Every terminator op is marked `!writes_dst` (terminators never overwrite a guest reg).
    2. Every terminator other than `BRCOND` (58) and `GOTO_TB` (59) — i.e., `CALL_LOCAL`,
       `CALL_SYSCALL`, `CALL_REG`, `EXIT`, `FAULT`, `FAULT_BR` — is marked `can_fault`! -/
theorem llvm_op_terminator_metadata_invariants (op : BitVec 8) :
    llvm_wrap_op_is_terminator op != 0#32 →
      llvm_wrap_op_writes_dst op == 0#32 ∧
      (op ≠ 58#8 → op ≠ 59#8 → llvm_wrap_op_can_fault op != 0#32) := by
  unfold llvm_wrap_op_is_terminator llvm_wrap_op_can_fault llvm_wrap_op_writes_dst
  dsimp only [llvmAdd, llvmIcmpUlt, llvmZext]
  bv_decide

/-! ### 4. ALL 15 ACTUAL C x86_64 Byte-Buffer Emitters Refinement (`fd_recomp_x86.c` LLVM IR == `encodeInsn`) -/

/-- **1/15: `x86_mov_rr64`** (`fd_recomp_x86.c`) == `encodeInsns (emitMovRR64 dst src)`
    for ALL 16 × 16 x86_64 GPR pairs! -/
theorem llvm_emit_mov_rr64_refines (buf : LlvmByteBuf) (dst src : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_mov_rr64 buf 16#32 (dst.zeroExtend 8) (src.zeroExtend 8)) =
      encodeInsns (emitMovRR64 dst src) := by
  by_cases h : dst = src
  · subst h
    have h1 : (dst.zeroExtend 8 == dst.zeroExtend 8) = true := beq_self_eq_true _
    have h2 : (dst == dst) = true := beq_self_eq_true _
    unfold llvm_wrap_emit_mov_rr64 emitMovRR64
    unfold_llvm; simp only [h1, h2]; eval_llvm
  · have hne : (dst.zeroExtend 8 == src.zeroExtend 8) = false := by
      cases heq : (dst.zeroExtend 8 == src.zeroExtend 8) with
      | false => rfl
      | true => exact absurd (by have := beq_iff_eq.mp heq; bv_decide) h
    have hne4 : (dst == src) = false := beq_false_of_ne h
    unfold llvm_wrap_emit_mov_rr64 emitMovRR64
    unfold_llvm; simp only [hne, hne4]; eval_llvm; bv_bytes

/-- **2/15: `x86_mov_rr32`** (`fd_recomp_x86.c`) == `encodeInsns (emitMovRR32 dst src)`
    for ALL 16 × 16 x86_64 GPR pairs! -/
theorem llvm_emit_mov_rr32_refines (buf : LlvmByteBuf) (dst src : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_mov_rr32 buf 16#32 (dst.zeroExtend 8) (src.zeroExtend 8)) =
      encodeInsns (emitMovRR32 dst src) := by
  by_cases hrex : (false || src.getMsbD 0 || dst.getMsbD 0) = true
  · have hc : (((src.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (dst.zeroExtend 8 >>> 3#8 &&& 1#8)) == 0#8) = false := by
      bv_decide
    unfold llvm_wrap_emit_mov_rr32 emitMovRR32
    unfold_llvm; rw [emitRex_false_some src dst false hrex]; simp only [hc]; eval_llvm; bv_bytes
  · have hrexF : (false || src.getMsbD 0 || dst.getMsbD 0) = false := by
      cases h : (false || src.getMsbD 0 || dst.getMsbD 0) <;> simp_all
    have hc : (((src.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (dst.zeroExtend 8 >>> 3#8 &&& 1#8)) == 0#8) = true := by
      bv_decide
    unfold llvm_wrap_emit_mov_rr32 emitMovRR32
    unfold_llvm; rw [emitRex_false_none src dst false hrexF]; simp only [hc]; eval_llvm; bv_bytes

/-- **3/15: `x86_mov_ri64`** (`fd_recomp_x86.c`) == `encodeInsns (emitMovRI64 dst imm)`
    for ALL 16 x86_64 GPRs and ALL 2^64 64-bit immediates! -/
theorem llvm_emit_mov_ri64_refines (buf : LlvmByteBuf) (dst : X86Reg) (imm : BitVec 64) :
    runLlvmEmit (llvm_wrap_emit_mov_ri64 buf 16#32 (dst.zeroExtend 8) imm) =
      encodeInsns (emitMovRI64 dst imm) := by
  by_cases h0 : imm = 0#64
  · subst h0
    by_cases hhi : (false || dst.getMsbD 0 || dst.getMsbD 0) = true
    · have hc : (((dst.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (dst.zeroExtend 8 >>> 3#8 &&& 1#8)) == 0#8) = false := by bv_decide
      unfold llvm_wrap_emit_mov_ri64 emitMovRI64
      unfold_llvm; rw [emitRex_false_some dst dst false hhi]; simp only [hc]; eval_llvm; bv_bytes
    · have hhiF : (false || dst.getMsbD 0 || dst.getMsbD 0) = false := by
        cases h : (false || dst.getMsbD 0 || dst.getMsbD 0) <;> simp_all
      have hc : (((dst.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (dst.zeroExtend 8 >>> 3#8 &&& 1#8)) == 0#8) = true := by bv_decide
      unfold llvm_wrap_emit_mov_ri64 emitMovRI64
      unfold_llvm; rw [emitRex_false_none dst dst false hhiF]; simp only [hc]; eval_llvm; bv_bytes
  · have h0b : (imm == 0#64) = false := beq_false_of_ne h0
    by_cases hu32 : imm ≤ 0xFFFFFFFF#64
    · have hc_u32 : imm < 4294967296#64 := by bv_decide
      by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
      · have hc : ((dst.zeroExtend 8 >>> 3#8 &&& 1#8) == 0#8) = false := by bv_decide
        unfold llvm_wrap_emit_mov_ri64 emitMovRI64
        unfold_llvm; simp only [h0b, hu32, hc_u32, hc, ↓reduceIte]
        eval_llvm; rw [emitRex_false_some 0#4 dst false hhi]; eval_llvm; bv_bytes
      · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
          cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
        have hc : ((dst.zeroExtend 8 >>> 3#8 &&& 1#8) == 0#8) = true := by bv_decide
        unfold llvm_wrap_emit_mov_ri64 emitMovRI64
        unfold_llvm; simp only [h0b, hu32, hc_u32, hc, ↓reduceIte]
        eval_llvm; rw [emitRex_false_none 0#4 dst false hhiF]; eval_llvm; bv_bytes
    · have hc_u32 : ¬(imm < 4294967296#64) := fun hlt => hu32 (by bv_decide)
      by_cases hi32 : fitsI32 imm = true
      · have hc_i32 : ¬(imm + 18446744071562067968#64 < 18446744069414584320#64) := by
          unfold fitsI32 sext32 at hi32; bv_decide
        unfold llvm_wrap_emit_mov_ri64 emitMovRI64
        unfold_llvm; simp only [h0b, hu32, hi32, hc_u32, hc_i32]; eval_llvm; bv_bytes
      · have hi32F : fitsI32 imm = false := by cases h : fitsI32 imm <;> simp_all
        have hc_i32 : imm + 18446744071562067968#64 < 18446744069414584320#64 := by
          unfold fitsI32 sext32 at hi32F; bv_decide
        unfold llvm_wrap_emit_mov_ri64 emitMovRI64
        unfold_llvm; simp only [h0b, hu32, hi32F, hc_u32, hc_i32]; eval_llvm; bv_bytes

/-- **4/15: `x86_neg_r`** (`fd_recomp_x86.c`) == `encodeInsn (.negR w64 r)`
    for ALL `w64 ∈ {false, true}` and ALL 16 x86_64 GPRs! -/
theorem llvm_emit_neg_r_refines (buf : LlvmByteBuf) (w64 : Bool) (r : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_neg_r buf 16#32 (if w64 then 1#32 else 0#32) (r.zeroExtend 8)) =
      encodeInsn (.negR w64 r) := by
  cases w64 with
  | true =>
      have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
      unfold llvm_wrap_emit_neg_r
      unfold_llvm; simp only [hc]; eval_llvm; bv_bytes
  | false =>
      by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = true
      · have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_neg_r
        unfold_llvm; rw [emitRex_false_some 0#4 r false hhi]; simp only [hc]; eval_llvm; bv_bytes
      · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = false := by
          cases h : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) <;> simp_all
        have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
        unfold llvm_wrap_emit_neg_r
        unfold_llvm; rw [emitRex_false_none 0#4 r false hhiF]; simp only [hc]; eval_llvm; bv_bytes

/-- **5/15: `x86_bswap`** (`fd_recomp_x86.c`) == `encodeInsn (.bswap w64 r)`
    for ALL `w64 ∈ {false, true}` and ALL 16 x86_64 GPRs! -/
theorem llvm_emit_bswap_refines (buf : LlvmByteBuf) (w64 : Bool) (r : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_bswap buf 16#32 (if w64 then 1#32 else 0#32) (r.zeroExtend 8)) =
      encodeInsn (.bswap w64 r) := by
  cases w64 with
  | true =>
      have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
      unfold llvm_wrap_emit_bswap
      unfold_llvm; simp only [hc]; eval_llvm; bv_bytes
  | false =>
      by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = true
      · have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_bswap
        unfold_llvm; rw [emitRex_false_some 0#4 r false hhi]; simp only [hc]; eval_llvm; bv_bytes
      · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = false := by
          cases h : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) <;> simp_all
        have hc : (((r.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
        unfold llvm_wrap_emit_bswap
        unfold_llvm; rw [emitRex_false_none 0#4 r false hhiF]; simp only [hc]; eval_llvm; bv_bytes

/-- **6/15: `x86_rol16_i`** (`fd_recomp_x86.c`) == `encodeInsn (.rol16I r cnt)`
    for ALL 16 x86_64 GPRs and ALL 256 rotate counts! -/
theorem llvm_emit_rol16_refines (buf : LlvmByteBuf) (r : X86Reg) (cnt : BitVec 8) :
    runLlvmEmit (llvm_wrap_emit_rol16 buf 16#32 (r.zeroExtend 8) cnt) =
      encodeInsn (.rol16I r cnt) := by
  by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = true
  · have hc : ((r.zeroExtend 8 >>> 3#8 &&& 1#8) == 0#8) = false := by bv_decide
    unfold llvm_wrap_emit_rol16
    unfold_llvm; rw [emitRex_false_some 0#4 r false hhi]; simp only [hc]; eval_llvm; bv_bytes
  · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) = false := by
      cases h : (false || (0#4 : X86Reg).getMsbD 0 || r.getMsbD 0) <;> simp_all
    have hc : ((r.zeroExtend 8 >>> 3#8 &&& 1#8) == 0#8) = true := by bv_decide
    unfold llvm_wrap_emit_rol16
    unfold_llvm; rw [emitRex_false_none 0#4 r false hhiF]; simp only [hc]; eval_llvm; bv_bytes

/-- **7/15: `x86_alu_rr`** (`fd_recomp_x86.c`) == `encodeInsn (.aluRR w64 ext dst src)`
    for ALL `w64`, ALL 6 `AluExt`, and ALL 16 × 16 x86_64 GPR pairs! -/
theorem llvm_emit_alu_rr_refines (buf : LlvmByteBuf) (w64 : Bool) (ext : AluExt) (dst src : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_alu_rr buf 16#32 (if w64 then 1#32 else 0#32) ext.toCode (dst.zeroExtend 8) (src.zeroExtend 8)) =
      encodeInsn (.aluRR w64 ext dst src) := by
  cases w64 with
  | true =>
      have hc : ((((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) ||| (src.zeroExtend 8 >>> 1#8 &&& 4#8)) == 64#8) = false := by bv_decide
      unfold llvm_wrap_emit_alu_rr; unfold_llvm; simp only [hc]; eval_llvm; bv_bytes
  | false =>
      by_cases hrex : (false || src.getMsbD 0 || dst.getMsbD 0) = true
      · have hc : ((((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) ||| (src.zeroExtend 8 >>> 1#8 &&& 4#8)) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_alu_rr; unfold_llvm; rw [emitRex_false_some src dst false hrex]; simp only [hc]; eval_llvm; bv_bytes
      · have hrexF : (false || src.getMsbD 0 || dst.getMsbD 0) = false := by
          cases h : (false || src.getMsbD 0 || dst.getMsbD 0) <;> simp_all
        have hc : ((((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) ||| (src.zeroExtend 8 >>> 1#8 &&& 4#8)) == 64#8) = true := by bv_decide
        unfold llvm_wrap_emit_alu_rr; unfold_llvm; rw [emitRex_false_none src dst false hrexF]; simp only [hc]; eval_llvm; bv_bytes

/-- **8/15: `x86_alu_ri32`** (`fd_recomp_x86.c`) == `encodeInsns (emitAluRI32 w64 ext dst imm)`
    for ALL `w64`, ALL 6 `AluExt`, ALL 16 GPRs, and ALL 2^32 immediates! -/
theorem llvm_emit_alu_ri32_refines (buf : LlvmByteBuf) (w64 : Bool) (ext : AluExt) (dst : X86Reg) (imm : BitVec 32) :
    runLlvmEmit (llvm_wrap_emit_alu_ri32 buf 16#32 (if w64 then 1#32 else 0#32) ext.toCode (dst.zeroExtend 8) imm) =
      encodeInsns (emitAluRI32 w64 ext dst imm) := by
  by_cases hi8 : fitsI8 imm = true
  · have hnf8 : ¬(imm.signExtend 64 + 18446744073709551488#64 < 18446744073709551360#64) := by
      unfold fitsI8 at hi8; bv_decide
    cases w64 with
    | true =>
        have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_alu_ri32 emitAluRI32
        unfold_llvm; simp only [hi8, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, ↓reduceIte]; eval_llvm; bv_bytes
    | false =>
        by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
        · have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
          unfold llvm_wrap_emit_alu_ri32 emitAluRI32
          unfold_llvm; simp only [hi8, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_some 0#4 dst false hhi, ↓reduceIte]
          eval_llvm; bv_bytes
        · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
            cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
          have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
          unfold llvm_wrap_emit_alu_ri32 emitAluRI32
          unfold_llvm; simp only [hi8, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_none 0#4 dst false hhiF, ↓reduceIte]
          eval_llvm; bv_bytes
  · have hi8F : fitsI8 imm = false := by cases h : fitsI8 imm <;> simp_all
    have hnf8 : imm.signExtend 64 + 18446744073709551488#64 < 18446744073709551360#64 := by
      unfold fitsI8 at hi8F; bv_decide
    cases w64 with
    | true =>
        have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_alu_ri32 emitAluRI32
        unfold_llvm; simp only [hi8F, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, leBytes32, Bool.false_eq_true, ↓reduceIte]; eval_llvm; bv_bytes
    | false =>
        by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
        · have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
          unfold llvm_wrap_emit_alu_ri32 emitAluRI32
          unfold_llvm; simp only [hi8F, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, leBytes32, emitRex_false_some 0#4 dst false hhi, Bool.false_eq_true, ↓reduceIte]
          eval_llvm; bv_bytes
        · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
            cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
          have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
          unfold llvm_wrap_emit_alu_ri32 emitAluRI32
          unfold_llvm; simp only [hi8F, hc, hnf8, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, leBytes32, emitRex_false_none 0#4 dst false hhiF, Bool.false_eq_true, ↓reduceIte]
          eval_llvm; bv_bytes

set_option maxHeartbeats 800000 in
/-- **9/15: `x86_alu_ri64`** (`fd_recomp_x86.c`) == `encodeInsns (emitAluRI64 ext dst imm)`
    for ALL 6 `AluExt`, ALL 16 GPRs, and ALL 2^64 immediates! -/
theorem llvm_emit_alu_ri64_refines (buf : LlvmByteBuf) (ext : AluExt) (dst : X86Reg) (imm : BitVec 64) :
    runLlvmEmit (llvm_wrap_emit_alu_ri64 buf 16#32 ext.toCode (dst.zeroExtend 8) imm) =
      encodeInsns (emitAluRI64 ext dst imm) := by
  by_cases hi32 : fitsI32 imm = true
  · have hni32 : ¬(imm + 18446744071562067968#64 < 18446744069414584320#64) := by
      unfold fitsI32 sext32 at hi32; bv_decide
    by_cases hi8 : fitsI8 (imm.truncate 32) = true
    · have hnf8 : ¬(BitVec.sshiftRight (imm <<< 32#64) (32#64).toNat + 18446744073709551488#64 < 18446744073709551360#64) := by
        unfold fitsI8 at hi8
        have : BitVec.sshiftRight (imm <<< 32#64) (32#64).toNat = (imm <<< 32#64).sshiftRight' 32#64 := rfl
        rw [this]; bv_decide
      unfold llvm_wrap_emit_alu_ri64 emitAluRI64 emitAluRI32
      dsimp only [llvmAdd, llvmIcmpUlt, llvmShl, llvmAshr]
      simp only [hi32, hi8, hni32, hnf8, ↓reduceIte]
      unfold_llvm; eval_llvm; bv_bytes
    · have hi8F : fitsI8 (imm.truncate 32) = false := by cases h : fitsI8 (imm.truncate 32) <;> simp_all
      have hnf8 : BitVec.sshiftRight (imm <<< 32#64) (32#64).toNat + 18446744073709551488#64 < 18446744073709551360#64 := by
        unfold fitsI8 at hi8F
        have : BitVec.sshiftRight (imm <<< 32#64) (32#64).toNat = (imm <<< 32#64).sshiftRight' 32#64 := rfl
        rw [this]; bv_decide
      unfold llvm_wrap_emit_alu_ri64 emitAluRI64 emitAluRI32
      dsimp only [llvmAdd, llvmIcmpUlt, llvmShl, llvmAshr]
      simp only [hi32, hi8F, hni32, hnf8, Bool.false_eq_true, ↓reduceIte]
      unfold_llvm; eval_llvm; bv_bytes
  · have hi32F : fitsI32 imm = false := by cases h : fitsI32 imm <;> simp_all
    have hni32 : imm + 18446744071562067968#64 < 18446744069414584320#64 := by
      unfold fitsI32 sext32 at hi32F; bv_decide
    have hnz : (imm == 0#64) = false := by
      unfold fitsI32 sext32 at hi32F; bv_decide
    by_cases hu32 : imm ≤ 0xFFFFFFFF#64
    · have hc_u32 : imm < 4294967296#64 := by bv_decide
      have hrex15 : emitRex false 0#4 0#4 15#4 false = [0x41#8] := by decide
      unfold llvm_wrap_emit_alu_ri64 emitAluRI64 emitMovRI64
      dsimp only [llvmAdd, llvmIcmpUlt, llvmIcmpEq]
      simp only [hi32F, hnz, hu32, hni32, hc_u32, List.cons_append, List.nil_append, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, Bool.false_eq_true, ↓reduceIte]
      unfold_llvm; simp only [hrex15]; eval_llvm; bv_bytes
    · have hc_u32 : ¬(imm < 4294967296#64) := fun hlt => hu32 (by bv_decide)
      unfold llvm_wrap_emit_alu_ri64 emitAluRI64 emitMovRI64
      dsimp only [llvmAdd, llvmIcmpUlt, llvmIcmpEq]
      simp only [hi32F, hnz, hu32, hni32, hc_u32, List.cons_append, List.nil_append, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, Bool.false_eq_true, ↓reduceIte]
      unfold_llvm; eval_llvm; bv_bytes

/-- **10/15: `x86_shift_ri`** (`fd_recomp_x86.c`) == `encodeInsns (emitShiftRI w64 ext dst cnt)`
    for ALL `w64`, ALL 3 `ShiftExt`, ALL 16 GPRs, and ALL 256 shift counts! -/
theorem llvm_emit_shift_ri_refines (buf : LlvmByteBuf) (w64 : Bool) (ext : ShiftExt) (dst : X86Reg) (cnt : BitVec 8) :
    runLlvmEmit (llvm_wrap_emit_shift_ri buf 16#32 (if w64 then 1#32 else 0#32) ext.toCode (dst.zeroExtend 8) cnt) =
      encodeInsns (emitShiftRI w64 ext dst cnt) := by
  by_cases h1 : cnt = 1#8
  · subst h1
    cases w64 with
    | true =>
        have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm; simp only [hc]; eval_llvm; bv_bytes
    | false =>
        by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
        · have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
          unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm
          simp only [hc, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_some 0#4 dst false hhi, ↓reduceIte]
          eval_llvm; bv_bytes
        · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
            cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
          have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
          unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm
          simp only [hc, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_none 0#4 dst false hhiF, ↓reduceIte]
          eval_llvm; bv_bytes
  · have h1b : (cnt == 1#8) = false := beq_false_of_ne h1
    cases w64 with
    | true =>
        have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm
        simp only [hc, h1b, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, Bool.false_eq_true, ↓reduceIte]
        eval_llvm; bv_bytes
    | false =>
        by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
        · have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
          unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm
          simp only [hc, h1b, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_some 0#4 dst false hhi, Bool.false_eq_true, ↓reduceIte]
          eval_llvm; bv_bytes
        · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
            cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
          have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
          unfold llvm_wrap_emit_shift_ri emitShiftRI; unfold_llvm
          simp only [hc, h1b, encodeInsns_cons, encodeInsns_nil, List.append_nil, encodeInsn, emitModrmRRCode, emitRex_false_none 0#4 dst false hhiF, Bool.false_eq_true, ↓reduceIte]
          eval_llvm; bv_bytes

/-- **11/15: `x86_shift_cl`** (`fd_recomp_x86.c`) == `encodeInsn (.shiftCL w64 ext dst)`
    for ALL `w64`, ALL 3 `ShiftExt`, and ALL 16 x86_64 GPRs! -/
theorem llvm_emit_shift_cl_refines (buf : LlvmByteBuf) (w64 : Bool) (ext : ShiftExt) (dst : X86Reg) :
    runLlvmEmit (llvm_wrap_emit_shift_cl buf 16#32 (if w64 then 1#32 else 0#32) ext.toCode (dst.zeroExtend 8)) =
      encodeInsn (.shiftCL w64 ext dst) := by
  cases w64 with
  | true =>
      have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 72#8) == 64#8) = false := by bv_decide
      unfold llvm_wrap_emit_shift_cl; unfold_llvm; simp only [hc]; eval_llvm; bv_bytes
  | false =>
      by_cases hhi : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = true
      · have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = false := by bv_decide
        unfold llvm_wrap_emit_shift_cl; unfold_llvm; rw [emitRex_false_some 0#4 dst false hhi]; simp only [hc]; eval_llvm; bv_bytes
      · have hhiF : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) = false := by
          cases h : (false || (0#4 : X86Reg).getMsbD 0 || dst.getMsbD 0) <;> simp_all
        have hc : (((dst.zeroExtend 8 >>> 3#8 &&& 1#8) ||| 64#8) == 64#8) = true := by bv_decide
        unfold llvm_wrap_emit_shift_cl; unfold_llvm; rw [emitRex_false_none 0#4 dst false hhiF]; simp only [hc]; eval_llvm; bv_bytes

/-- Reusable tactic for ModRM+SIB+disp memory-operand emitters (`lea_disp`, `ld64`, `st64`, `st8`),
    discharging all 6 `(mod ∈ {0,1,2}) × (sib ∈ {false,true})` branches automatically! -/
local macro "prove_mem_modrm" base:ident disp:ident : tactic =>
  `(tactic| (
    by_cases hmod0 : ($disp == 0#32 && (BitVec.zeroExtend 8 $base &&& 7#8) != 5#8) = true
    · have hd0 : $disp = 0#32 := beq_iff_eq.mp ((Bool.and_eq_true _ _ |>.mp hmod0).1)
      have hb5 : ((BitVec.zeroExtend 8 $base &&& 7#8) != 5#8) = true := (Bool.and_eq_true _ _ |>.mp hmod0).2
      subst hd0
      by_cases hsib : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = true
      · simp only [hb5, hsib]; eval_llvm; bv_bytes
      · have hsibF : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = false := by
          cases h : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) <;> simp_all
        simp only [hb5, hsibF]; eval_llvm; bv_bytes
    · have hmod0F : ($disp == 0#32 && (BitVec.zeroExtend 8 $base &&& 7#8) != 5#8) = false := by
        cases h : ($disp == 0#32 && (BitVec.zeroExtend 8 $base &&& 7#8) != 5#8) <;> simp_all
      have hmod0_llvm : ((if $disp == 0#32 then 1#1 else 0#1) &&& (if (BitVec.zeroExtend 8 $base &&& 7#8) != 5#8 then 1#1 else 0#1)) = 0#1 := by
        bv_decide
      by_cases hi8 : fitsI8 $disp = true
      · have hnf8 : ¬(BitVec.signExtend 64 $disp + 18446744073709551488#64 < 18446744073709551360#64) := by
          unfold fitsI8 at hi8; bv_decide
        by_cases hsib : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = true
        · simp only [hmod0F, hmod0_llvm, hi8, hnf8, hsib]; eval_llvm; bv_bytes
        · have hsibF : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = false := by
            cases h : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) <;> simp_all
          simp only [hmod0F, hmod0_llvm, hi8, hnf8, hsibF]; eval_llvm; bv_bytes
      · have hi8F : fitsI8 $disp = false := by cases h : fitsI8 $disp <;> simp_all
        have hnf8 : BitVec.signExtend 64 $disp + 18446744073709551488#64 < 18446744073709551360#64 := by
          unfold fitsI8 at hi8F; bv_decide
        by_cases hsib : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = true
        · simp only [hmod0F, hmod0_llvm, hi8F, hnf8, hsib]; eval_llvm; bv_bytes
        · have hsibF : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) = false := by
            cases h : ((BitVec.zeroExtend 8 $base &&& 7#8) == 4#8) <;> simp_all
          simp only [hmod0F, hmod0_llvm, hi8F, hnf8, hsibF]; eval_llvm; bv_bytes))

/-- **12/15: `x86_lea_disp`** (`fd_recomp_x86.c`) == `encodeInsn (.leaDisp dst base disp)`
    for ALL 16 × 16 x86_64 GPR pairs (incl. RSP/R12 SIB & RBP/R13 disp8) and ALL 2^32 displacements! -/
theorem llvm_emit_lea_disp_refines (buf : LlvmByteBuf) (dst base : X86Reg) (disp : BitVec 32) :
    runLlvmEmit (llvm_wrap_emit_lea_disp buf 16#32 (dst.zeroExtend 8) (base.zeroExtend 8) disp) =
      encodeInsn (.leaDisp dst base disp) := by
  unfold llvm_wrap_emit_lea_disp
  unfold_llvm
  prove_mem_modrm base disp

/-- **13/15: `x86_st8`** (`fd_recomp_x86.c`) == `encodeInsn (.stMem .b1 base disp src)`
    for ALL 16 × 16 x86_64 GPR pairs (proving forced REX on SPL/BPL/SIL/DIL, RSP/R12 SIB,
    RBP/R13 disp8) AND ALL 2^32 displacements! -/
theorem llvm_emit_st8_refines (buf : LlvmByteBuf) (base src : X86Reg) (disp : BitVec 32) :
    runLlvmEmit (llvm_wrap_emit_st8 buf 16#32 (base.zeroExtend 8) disp (src.zeroExtend 8)) =
      encodeInsn (.stMem .b1 base disp src) := by
  by_cases hrex : (decide (src ≥ 4#4) || src.getMsbD 0 || base.getMsbD 0) = true
  · have hc_llvm : (if (if 3#8 < src.zeroExtend 8 then 1#1 else 0#1) == 1#1 then 1#1
                    else if ((src.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (base.zeroExtend 8 >>> 3#8 &&& 1#8)) != 0#8 then 1#1 else 0#1) = 1#1 := by
      bv_decide
    unfold llvm_wrap_emit_st8
    unfold_llvm; rw [emitRex_false_some src base (decide (src ≥ 4#4)) hrex]; simp only [hc_llvm]
    prove_mem_modrm base disp
  · have hrexF : (decide (src ≥ 4#4) || src.getMsbD 0 || base.getMsbD 0) = false := by
      cases h : (decide (src ≥ 4#4) || src.getMsbD 0 || base.getMsbD 0) <;> simp_all
    have hc_llvm : (if (if 3#8 < src.zeroExtend 8 then 1#1 else 0#1) == 1#1 then 1#1
                    else if ((src.zeroExtend 8 >>> 1#8 &&& 4#8) ||| (base.zeroExtend 8 >>> 3#8 &&& 1#8)) != 0#8 then 1#1 else 0#1) = 0#1 := by
      bv_decide
    unfold llvm_wrap_emit_st8
    unfold_llvm; rw [emitRex_false_none src base (decide (src ≥ 4#4)) hrexF]; simp only [hc_llvm]
    prove_mem_modrm base disp

/-- **14/15: `x86_ld64`** (`fd_recomp_x86.c`) == `encodeInsn (.ldMem .b8 dst base disp)`
    for ALL 16 × 16 x86_64 GPR pairs and ALL 2^32 displacements! -/
theorem llvm_emit_ld64_refines (buf : LlvmByteBuf) (dst base : X86Reg) (disp : BitVec 32) :
    runLlvmEmit (llvm_wrap_emit_ld64 buf 16#32 (dst.zeroExtend 8) (base.zeroExtend 8) disp) =
      encodeInsn (.ldMem .b8 dst base disp) := by
  unfold llvm_wrap_emit_ld64
  unfold_llvm
  prove_mem_modrm base disp

/-- **15/15: `x86_st64`** (`fd_recomp_x86.c`) == `encodeInsn (.stMem .b8 base disp src)`
    for ALL 16 × 16 x86_64 GPR pairs and ALL 2^32 displacements! -/
theorem llvm_emit_st64_refines (buf : LlvmByteBuf) (base src : X86Reg) (disp : BitVec 32) :
    runLlvmEmit (llvm_wrap_emit_st64 buf 16#32 (base.zeroExtend 8) disp (src.zeroExtend 8)) =
      encodeInsn (.stMem .b8 base disp src) := by
  unfold llvm_wrap_emit_st64
  unfold_llvm
  prove_mem_modrm base disp

/-! ### 5. End-to-End Clang LLVM-IR -> x86_64 Architectural Execution Corollaries -/

private theorem execBytes_single_insn (i : X86Insn) (hwf : i.WellFormed) (st : X86State) :
    execBytes (encodeInsn i) st = execInsn i st := by
  have h := execBytes_encodeInsns [i] (by intro j hj; simp at hj; subst hj; exact hwf) st
  simp only [encodeInsns, List.foldr, List.append_nil, execInsns] at h
  rw [h]
  cases execInsn i st <;> rfl

/-- **END-TO-END C->LLVM->BYTES->x86_64 EXECUTION (`x86_mov_ri64`)**:
    Executing the RAW BYTES emitted by Clang's ACTUAL LLVM IR of `x86_mov_ri64`
    on our Intel SDM x86_64 machine loads `imm` into `dst` and leaves all other
    GPRs and RAM untouched! -/
theorem llvm_c_mov_ri64_exec_sound (buf : LlvmByteBuf) (dst : X86Reg) (imm : BitVec 64) (st : X86State) :
    ∃ st', execBytes (runLlvmEmit (llvm_wrap_emit_mov_ri64 buf 16#32 (dst.zeroExtend 8) imm)) st = some st' ∧
           st'.gpr dst = imm ∧ OnlyModifies [dst] st st' := by
  have hwf : ∀ i ∈ emitMovRI64 dst imm, i.WellFormed := by
    intro i hi; unfold emitMovRI64 at hi
    split at hi <;> (try split at hi) <;> (try split at hi) <;>
      (simp only [List.mem_singleton] at hi; subst hi; trivial)
  rw [llvm_emit_mov_ri64_refines, execBytes_encodeInsns _ hwf]
  unfold emitMovRI64
  by_cases h0 : imm = 0#64
  · subst h0
    refine ⟨_, by simp [execInsns, execInsn, evalAlu32]; rfl, ?_, ?_⟩
    · simp [X86State.setReg32, X86State.setReg, zext32]
    · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ dst from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    by_cases hu : imm ≤ 0xFFFFFFFF#64
    · simp only [hu, ↓reduceIte]
      refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp only [X86State.setReg32, X86State.setReg, beq_self_eq_true, ↓reduceIte, zext32]; bv_decide
      · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ dst from fun heq => hr (by simp [heq])], rfl⟩
    · simp only [hu, ↓reduceIte]
      by_cases hi : fitsI32 imm
      · simp only [hi, ↓reduceIte]
        refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp only [X86State.setReg, beq_self_eq_true, ↓reduceIte]
          unfold fitsI32 at hi; exact beq_iff_eq.mp hi
        · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ dst from fun heq => hr (by simp [heq])], rfl⟩
      · simp only [hi, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ dst from fun heq => hr (by simp [heq])], rfl⟩

/-- **END-TO-END C->LLVM->BYTES->x86_64 EXECUTION (`x86_lea_disp`)**:
    Executing the RAW BYTES emitted by Clang's ACTUAL LLVM IR of `x86_lea_disp`
    computes `st.gpr base + sext32 disp` into `dst` (for ALL 16×16 GPRs incl. RSP/R12/RBP/R13)! -/
theorem llvm_c_lea_disp_exec_sound (buf : LlvmByteBuf) (dst base : X86Reg) (disp : BitVec 32) (st : X86State) :
    execBytes (runLlvmEmit (llvm_wrap_emit_lea_disp buf 16#32 (dst.zeroExtend 8) (base.zeroExtend 8) disp)) st =
      execInsn (.leaDisp dst base disp) st := by
  rw [llvm_emit_lea_disp_refines]
  exact execBytes_single_insn (.leaDisp dst base disp) trivial st

/-- **END-TO-END C->LLVM->BYTES->x86_64 EXECUTION (`x86_st8`)**:
    Executing the RAW BYTES emitted by Clang's ACTUAL LLVM IR of `x86_st8`
    (with forced REX on SPL/BPL/SIL/DIL + SIB on RSP/R12 + disp8 on RBP/R13)
    stores the exact low byte of `src` to `st.gpr base + sext32 disp`! -/
theorem llvm_c_st8_exec_sound (buf : LlvmByteBuf) (base src : X86Reg) (disp : BitVec 32) (st : X86State) :
    execBytes (runLlvmEmit (llvm_wrap_emit_st8 buf 16#32 (base.zeroExtend 8) disp (src.zeroExtend 8))) st =
      execInsn (.stMem .b1 base disp src) st := by
  rw [llvm_emit_st8_refines]
  exact execBytes_single_insn (.stMem .b1 base disp src) trivial st

/-- **END-TO-END C->LLVM->BYTES->x86_64 EXECUTION (`x86_ld64` & `x86_st64`)**:
    Executing the RAW BYTES emitted by Clang's ACTUAL LLVM IR of `x86_ld64` / `x86_st64`
    matches Intel SDM 64-bit load/store semantics verbatim! -/
theorem llvm_c_ld64_exec_sound (buf : LlvmByteBuf) (dst base : X86Reg) (disp : BitVec 32) (st : X86State) :
    execBytes (runLlvmEmit (llvm_wrap_emit_ld64 buf 16#32 (dst.zeroExtend 8) (base.zeroExtend 8) disp)) st =
      execInsn (.ldMem .b8 dst base disp) st := by
  rw [llvm_emit_ld64_refines]
  exact execBytes_single_insn (.ldMem .b8 dst base disp) trivial st

theorem llvm_c_st64_exec_sound (buf : LlvmByteBuf) (base src : X86Reg) (disp : BitVec 32) (st : X86State) :
    execBytes (runLlvmEmit (llvm_wrap_emit_st64 buf 16#32 (base.zeroExtend 8) disp (src.zeroExtend 8))) st =
      execInsn (.stMem .b8 base disp src) st := by
  rw [llvm_emit_st64_refines]
  exact execBytes_single_insn (.stMem .b8 base disp src) trivial st

end SbpfRecomp.Llvm
