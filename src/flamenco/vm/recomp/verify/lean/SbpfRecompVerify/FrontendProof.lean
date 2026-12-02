import SbpfRecompVerify.RecompIr

/-!
# Frontend Translation Soundness (sBPFv3 → RECOMP IR)

Proves `frontend_alu_sound`: for EVERY sBPFv3 ALU / LDDW / END instruction
and EVERY 64-bit register file, translating to RECOMP IR and evaluating in RECOMP IR
produces the EXACT same result (register file or fault) as sBPFv3 semantics.
-/

namespace SbpfRecomp

/-- Mirrors `fd_recomp_translate_tb` in `fd_recomp_frontend.c`. -/
def translateAlu (ins : SbpfAluInsn) : RecompOp :=
  match ins with
  | .add32Imm d imm  => .addi32Sext d d imm
  | .add32Reg d s    => .add32Sext d d s
  | .sub32Imm d imm  => .subi32Sext d d imm
  | .sub32Reg d s    => .sub32Sext d d s
  | .mul32Imm d imm  => .muli32Sext d d imm
  | .mul32Reg d s    => .mul32Sext d d s
  | .div32Imm d imm  => if imm == 0#32 then .fault .divZero else .udivi32 d d imm
  | .div32Reg d s    => .udiv32 d d s
  | .mod32Imm d imm  => if imm == 0#32 then .fault .divZero else .uremi32 d d imm
  | .mod32Reg d s    => .urem32 d d s
  | .or32Imm  d imm  => .ori32 d d imm
  | .or32Reg  d s    => .or32 d d s
  | .and32Imm d imm  => .andi32 d d imm
  | .and32Reg d s    => .and32 d d s
  | .xor32Imm d imm  => .xori32 d d imm
  | .xor32Reg d s    => .xor32 d d s
  | .lsh32Imm d imm  => .shli32 d d (imm &&& 31#32)
  | .lsh32Reg d s    => .shl32 d d s
  | .rsh32Imm d imm  => .shri32 d d (imm &&& 31#32)
  | .rsh32Reg d s    => .shr32 d d s
  | .arsh32Imm d imm => .sari32 d d (imm &&& 31#32)
  | .arsh32Reg d s   => .sar32 d d s
  | .neg32 d         => .neg32 d d
  | .mov32Imm d imm  => .movi d (zext32 imm)
  | .mov32Reg d s    => .mov32 d s
  | .endLe d imm =>
      if imm == 16#32 then .ext16u d d
      else if imm == 32#32 then .ext32u d d
      else if imm == 64#32 then .nop
      else .fault .invalidInsn
  | .endBe d imm =>
      if imm == 16#32 then .bswap16 d d
      else if imm == 32#32 then .bswap32 d d
      else if imm == 64#32 then .bswap64 d d
      else .fault .invalidInsn
  | .add64Imm d imm  => .addi64 d d (sext32 imm)
  | .add64Reg d s    => .add64 d d s
  | .sub64Imm d imm  => .subi64 d d (sext32 imm)
  | .sub64Reg d s    => .sub64 d d s
  | .mul64Imm d imm  => .muli64 d d (sext32 imm)
  | .mul64Reg d s    => .mul64 d d s
  | .div64Imm d imm  =>
      let b := sext32 imm
      if b == 0#64 then .fault .divZero else .udivi64 d d b
  | .div64Reg d s    => .udiv64 d d s
  | .mod64Imm d imm  =>
      let b := sext32 imm
      if b == 0#64 then .fault .divZero else .uremi64 d d b
  | .mod64Reg d s    => .urem64 d d s
  | .or64Imm  d imm  => .ori64 d d (sext32 imm)
  | .or64Reg  d s    => .or64 d d s
  | .and64Imm d imm  => .andi64 d d (sext32 imm)
  | .and64Reg d s    => .and64 d d s
  | .xor64Imm d imm  => .xori64 d d (sext32 imm)
  | .xor64Reg d s    => .xor64 d d s
  | .lsh64Imm d imm  => .shli64 d d (zext32 (imm &&& 63#32))
  | .lsh64Reg d s    => .shl64 d d s
  | .rsh64Imm d imm  => .shri64 d d (zext32 (imm &&& 63#32))
  | .rsh64Reg d s    => .shr64 d d s
  | .arsh64Imm d imm => .sari64 d d (zext32 (imm &&& 63#32))
  | .arsh64Reg d s   => .sar64 d d s
  | .neg64 d         => .neg64 d d
  | .mov64Imm d imm  => .movi d (sext32 imm)
  | .mov64Reg d s    => .mov d s
  | .lddw d lo hi    => .movi d (zext32 lo ||| (zext32 hi <<< 32))

private theorem and31_mod32 (imm : BitVec 32) :
    (imm &&& 31#32).toNat % 32 = imm.toNat % 32 := by
  have h : (imm &&& 31#32).toNat = imm.toNat % 32 := by
    rw [BitVec.toNat_and]
    change imm.toNat &&& (2^5 - 1) = imm.toNat % 2^5
    exact Nat.and_two_pow_sub_one_eq_mod imm.toNat 5
  omega

private theorem and63_mod64 (imm : BitVec 32) :
    (zext32 (imm &&& 63#32)).toNat % 64 = imm.toNat % 64 := by
  have h1 : zext32 (imm &&& 63#32) = zext32 imm &&& 63#64 := by
    unfold zext32; bv_decide
  have h2 : (zext32 imm &&& 63#64).toNat = (zext32 imm).toNat % 64 := by
    rw [BitVec.toNat_and]
    change (zext32 imm).toNat &&& (2^6 - 1) = (zext32 imm).toNat % 2^6
    exact Nat.and_two_pow_sub_one_eq_mod (zext32 imm).toNat 6
  have h3 : (zext32 imm).toNat = imm.toNat := by
    have := imm.isLt
    simp [zext32]; omega
  rw [h1, h2, h3]
  omega

private theorem zext32_mod64 (imm : BitVec 32) :
    (zext32 imm).toNat % 64 = imm.toNat % 64 := by
  simp [zext32]

/-- Main Frontend Soundness Theorem:
    Translating ANY sBPFv3 ALU/LDDW/END instruction to RECOMP IR is
    100% semantically equivalent to executing it in sBPFv3. -/
theorem frontend_alu_sound (ins : SbpfAluInsn) (rf : RegFile) :
    evalRecompOp (translateAlu ins) rf = evalSbpfAlu ins rf := by
  cases ins with
  | div32Imm d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split <;> simp [evalRecompOp, *]
  | mod32Imm d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split <;> simp [evalRecompOp, *]
  | div64Imm d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split <;> simp [evalRecompOp, *]
  | mod64Imm d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split <;> simp [evalRecompOp, *]
  | endLe d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split
      · rfl
      · split
        · rfl
        · split <;> rfl
  | endBe d imm =>
      simp only [translateAlu, evalSbpfAlu]
      split
      · rfl
      · split
        · rfl
        · split <;> rfl
  | lsh32Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, and31_mod32]
  | rsh32Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, and31_mod32]
  | arsh32Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, sar32, and31_mod32]
  | lsh64Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, and63_mod64]
  | rsh64Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, and63_mod64]
  | arsh64Imm d imm =>
      simp only [translateAlu, evalRecompOp, evalSbpfAlu, sar64, and63_mod64]
      rw [zext32_mod64]
  | _ => rfl

end SbpfRecomp
