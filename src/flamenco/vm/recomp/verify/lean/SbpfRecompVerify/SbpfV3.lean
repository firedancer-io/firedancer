import Std.Tactic.BVDecide

/-!
# Formal Semantics of sBPFv3 (SIMD-0178, SIMD-0189, SIMD-0377)

Matches `src/flamenco/vm/fd_vm_interp_core.c` and
`src/flamenco/vm/fd_vm_interp_jump_table.c` for `FD_SBPF_V3`.
-/

namespace SbpfRecomp

/-- Guest register index (0..10). -/
abbrev RegIdx := Fin 11

/-- Guest register file: maps r0..r10 to 64-bit bitvectors. -/
abbrev RegFile := RegIdx → BitVec 64

/-- Functional register update. -/
def RegFile.set (rf : RegFile) (d : RegIdx) (v : BitVec 64) : RegFile :=
  fun r => if r = d then v else rf r

theorem RegFile.set_eq (rf : RegFile) (d : RegIdx) (v : BitVec 64) :
    (rf.set d v) d = v := by
  simp [RegFile.set]

theorem RegFile.set_ne (rf : RegFile) (d r : RegIdx) (v : BitVec 64) (h : r ≠ d) :
    (rf.set d v) r = rf r := by
  simp [RegFile.set, h]

/-- Sign-extend a 32-bit bitvector to 64 bits. -/
def sext32 (x : BitVec 32) : BitVec 64 := x.signExtend 64

/-- Zero-extend a 32-bit bitvector to 64 bits. -/
def zext32 (x : BitVec 32) : BitVec 64 := x.zeroExtend 64

/-- Zero-extend a 16-bit bitvector to 64 bits. -/
def zext16 (x : BitVec 16) : BitVec 64 := x.zeroExtend 64

/-- Byte-swap 16-bit value (zero-extended to 64 bits). -/
def bswap16 (x : BitVec 16) : BitVec 64 :=
  zext16 ((x <<< 8) ||| (x >>> 8))

/-- Byte-swap 32-bit value (zero-extended to 64 bits). -/
def bswap32 (x : BitVec 32) : BitVec 64 :=
  let b0 := (x &&& 0x000000FF#32) <<< 24
  let b1 := (x &&& 0x0000FF00#32) <<< 8
  let b2 := (x &&& 0x00FF0000#32) >>> 8
  let b3 := (x &&& 0xFF000000#32) >>> 24
  zext32 (b0 ||| b1 ||| b2 ||| b3)

/-- Byte-swap 64-bit value. -/
def bswap64 (x : BitVec 64) : BitVec 64 :=
  let lo := bswap32 (x.truncate 32)
  let hi := bswap32 ((x >>> 32).truncate 32)
  (lo <<< 32) ||| hi

/-- 32-bit arithmetic right shift, masked mod 32, zero-extended to 64 bits (sBPFv3). -/
def sar32 (x : BitVec 32) (sh : BitVec 32) : BitVec 64 :=
  zext32 (BitVec.sshiftRight x (sh.toNat % 32))

/-- 64-bit arithmetic right shift, masked mod 64 (sBPFv3). -/
def sar64 (x : BitVec 64) (sh : BitVec 64) : BitVec 64 :=
  BitVec.sshiftRight x (sh.toNat % 64)

/-- Fault kinds. -/
inductive FaultKind where
  | divZero
  | invalidInsn
  | unsupInsn
  | execOverrun
  | callDepth
  | callOutsideText
  | exceededCu
  | accessViolation
  | syscallErr
  deriving DecidableEq, Repr

/-- Execution outcome of a single step or block. -/
inductive StepResult where
  | ok (rf : RegFile)
  | fault (k : FaultKind) (rf : RegFile)

/-- Branch condition codes. -/
inductive BrCond where
  | eq | gt | ge | jset | ne | sgt | sge | lt | le | slt | sle
  deriving DecidableEq, Repr

/-- Evaluate sBPFv3 64-bit branch condition. -/
def evalCond64 (c : BrCond) (a b : BitVec 64) : Bool :=
  match c with
  | .eq   => a == b
  | .gt   => b < a
  | .ge   => b ≤ a
  | .jset => (a &&& b) != 0#64
  | .ne   => a != b
  | .sgt  => BitVec.slt b a
  | .sge  => BitVec.sle b a
  | .lt   => a < b
  | .le   => a ≤ b
  | .slt  => BitVec.slt a b
  | .sle  => BitVec.sle a b

/-- Evaluate sBPFv3 32-bit branch condition (SIMD-0377 JMP32). -/
def evalCond32 (c : BrCond) (a b : BitVec 64) : Bool :=
  let a32 := a.truncate 32
  let b32 := b.truncate 32
  match c with
  | .eq   => a32 == b32
  | .gt   => b32 < a32
  | .ge   => b32 ≤ a32
  | .jset => (a32 &&& b32) != 0#32
  | .ne   => a32 != b32
  | .sgt  => BitVec.slt b32 a32
  | .sge  => BitVec.sle b32 a32
  | .lt   => a32 < b32
  | .le   => a32 ≤ b32
  | .slt  => BitVec.slt a32 b32
  | .sle  => BitVec.sle a32 b32

/-- Decoded sBPFv3 ALU / LDDW / END instruction. -/
inductive SbpfAluInsn where
  -- ALU32
  | add32Imm  (dst : RegIdx) (imm : BitVec 32)
  | add32Reg  (dst src : RegIdx)
  | sub32Imm  (dst : RegIdx) (imm : BitVec 32)
  | sub32Reg  (dst src : RegIdx)
  | mul32Imm  (dst : RegIdx) (imm : BitVec 32)
  | mul32Reg  (dst src : RegIdx)
  | div32Imm  (dst : RegIdx) (imm : BitVec 32)
  | div32Reg  (dst src : RegIdx)
  | mod32Imm  (dst : RegIdx) (imm : BitVec 32)
  | mod32Reg  (dst src : RegIdx)
  | or32Imm   (dst : RegIdx) (imm : BitVec 32)
  | or32Reg   (dst src : RegIdx)
  | and32Imm  (dst : RegIdx) (imm : BitVec 32)
  | and32Reg  (dst src : RegIdx)
  | xor32Imm  (dst : RegIdx) (imm : BitVec 32)
  | xor32Reg  (dst src : RegIdx)
  | lsh32Imm  (dst : RegIdx) (imm : BitVec 32)
  | lsh32Reg  (dst src : RegIdx)
  | rsh32Imm  (dst : RegIdx) (imm : BitVec 32)
  | rsh32Reg  (dst src : RegIdx)
  | arsh32Imm (dst : RegIdx) (imm : BitVec 32)
  | arsh32Reg (dst src : RegIdx)
  | neg32     (dst : RegIdx)
  | mov32Imm  (dst : RegIdx) (imm : BitVec 32)
  | mov32Reg  (dst src : RegIdx)
  | endLe     (dst : RegIdx) (imm : BitVec 32)
  | endBe     (dst : RegIdx) (imm : BitVec 32)
  -- ALU64 & LDDW
  | add64Imm  (dst : RegIdx) (imm : BitVec 32)
  | add64Reg  (dst src : RegIdx)
  | sub64Imm  (dst : RegIdx) (imm : BitVec 32)
  | sub64Reg  (dst src : RegIdx)
  | mul64Imm  (dst : RegIdx) (imm : BitVec 32)
  | mul64Reg  (dst src : RegIdx)
  | div64Imm  (dst : RegIdx) (imm : BitVec 32)
  | div64Reg  (dst src : RegIdx)
  | mod64Imm  (dst : RegIdx) (imm : BitVec 32)
  | mod64Reg  (dst src : RegIdx)
  | or64Imm   (dst : RegIdx) (imm : BitVec 32)
  | or64Reg   (dst src : RegIdx)
  | and64Imm  (dst : RegIdx) (imm : BitVec 32)
  | and64Reg  (dst src : RegIdx)
  | xor64Imm  (dst : RegIdx) (imm : BitVec 32)
  | xor64Reg  (dst src : RegIdx)
  | lsh64Imm  (dst : RegIdx) (imm : BitVec 32)
  | lsh64Reg  (dst src : RegIdx)
  | rsh64Imm  (dst : RegIdx) (imm : BitVec 32)
  | rsh64Reg  (dst src : RegIdx)
  | arsh64Imm (dst : RegIdx) (imm : BitVec 32)
  | arsh64Reg (dst src : RegIdx)
  | neg64     (dst : RegIdx)
  | mov64Imm  (dst : RegIdx) (imm : BitVec 32)
  | mov64Reg  (dst src : RegIdx)
  | lddw      (dst : RegIdx) (lo hi : BitVec 32)

/-- Reference sBPFv3 operational semantics for ALU/LDDW/END instructions. -/
def evalSbpfAlu (ins : SbpfAluInsn) (rf : RegFile) : StepResult :=
  match ins with
  | .add32Imm d imm => .ok (rf.set d (sext32 ((rf d).truncate 32 + imm)))
  | .add32Reg d s   => .ok (rf.set d (sext32 ((rf d).truncate 32 + (rf s).truncate 32)))
  | .sub32Imm d imm => .ok (rf.set d (sext32 ((rf d).truncate 32 - imm)))
  | .sub32Reg d s   => .ok (rf.set d (sext32 ((rf d).truncate 32 - (rf s).truncate 32)))
  | .mul32Imm d imm => .ok (rf.set d (sext32 ((rf d).truncate 32 * imm)))
  | .mul32Reg d s   => .ok (rf.set d (sext32 ((rf d).truncate 32 * (rf s).truncate 32)))
  | .div32Imm d imm =>
      if imm == 0#32 then .fault .divZero rf
      else .ok (rf.set d (zext32 ((rf d).truncate 32 / imm)))
  | .div32Reg d s =>
      let b := (rf s).truncate 32
      if b == 0#32 then .fault .divZero rf
      else .ok (rf.set d (zext32 ((rf d).truncate 32 / b)))
  | .mod32Imm d imm =>
      if imm == 0#32 then .fault .divZero rf
      else .ok (rf.set d (zext32 ((rf d).truncate 32 % imm)))
  | .mod32Reg d s =>
      let b := (rf s).truncate 32
      if b == 0#32 then .fault .divZero rf
      else .ok (rf.set d (zext32 ((rf d).truncate 32 % b)))
  | .or32Imm  d imm => .ok (rf.set d (zext32 ((rf d).truncate 32 ||| imm)))
  | .or32Reg  d s   => .ok (rf.set d (zext32 ((rf d).truncate 32 ||| (rf s).truncate 32)))
  | .and32Imm d imm => .ok (rf.set d (zext32 ((rf d).truncate 32 &&& imm)))
  | .and32Reg d s   => .ok (rf.set d (zext32 ((rf d).truncate 32 &&& (rf s).truncate 32)))
  | .xor32Imm d imm => .ok (rf.set d (zext32 ((rf d).truncate 32 ^^^ imm)))
  | .xor32Reg d s   => .ok (rf.set d (zext32 ((rf d).truncate 32 ^^^ (rf s).truncate 32)))
  | .lsh32Imm d imm => .ok (rf.set d (zext32 ((rf d).truncate 32 <<< (imm.toNat % 32))))
  | .lsh32Reg d s   => .ok (rf.set d (zext32 ((rf d).truncate 32 <<< (((rf s).truncate 32).toNat % 32))))
  | .rsh32Imm d imm => .ok (rf.set d (zext32 ((rf d).truncate 32 >>> (imm.toNat % 32))))
  | .rsh32Reg d s   => .ok (rf.set d (zext32 ((rf d).truncate 32 >>> (((rf s).truncate 32).toNat % 32))))
  | .arsh32Imm d imm => .ok (rf.set d (sar32 ((rf d).truncate 32) imm))
  | .arsh32Reg d s   => .ok (rf.set d (sar32 ((rf d).truncate 32) ((rf s).truncate 32)))
  | .neg32 d         => .ok (rf.set d (zext32 (0#32 - (rf d).truncate 32)))
  | .mov32Imm d imm  => .ok (rf.set d (zext32 imm))
  | .mov32Reg d s    => .ok (rf.set d (zext32 ((rf s).truncate 32)))
  | .endLe d imm =>
      if imm == 16#32 then .ok (rf.set d (zext16 ((rf d).truncate 16)))
      else if imm == 32#32 then .ok (rf.set d (zext32 ((rf d).truncate 32)))
      else if imm == 64#32 then .ok rf
      else .fault .invalidInsn rf
  | .endBe d imm =>
      if imm == 16#32 then .ok (rf.set d (bswap16 ((rf d).truncate 16)))
      else if imm == 32#32 then .ok (rf.set d (bswap32 ((rf d).truncate 32)))
      else if imm == 64#32 then .ok (rf.set d (bswap64 (rf d)))
      else .fault .invalidInsn rf
  -- ALU64
  | .add64Imm d imm => .ok (rf.set d (rf d + sext32 imm))
  | .add64Reg d s   => .ok (rf.set d (rf d + rf s))
  | .sub64Imm d imm => .ok (rf.set d (rf d - sext32 imm))
  | .sub64Reg d s   => .ok (rf.set d (rf d - rf s))
  | .mul64Imm d imm => .ok (rf.set d (rf d * sext32 imm))
  | .mul64Reg d s   => .ok (rf.set d (rf d * rf s))
  | .div64Imm d imm =>
      let b := sext32 imm
      if b == 0#64 then .fault .divZero rf
      else .ok (rf.set d (rf d / b))
  | .div64Reg d s =>
      if rf s == 0#64 then .fault .divZero rf
      else .ok (rf.set d (rf d / rf s))
  | .mod64Imm d imm =>
      let b := sext32 imm
      if b == 0#64 then .fault .divZero rf
      else .ok (rf.set d (rf d % b))
  | .mod64Reg d s =>
      if rf s == 0#64 then .fault .divZero rf
      else .ok (rf.set d (rf d % rf s))
  | .or64Imm  d imm => .ok (rf.set d (rf d ||| sext32 imm))
  | .or64Reg  d s   => .ok (rf.set d (rf d ||| rf s))
  | .and64Imm d imm => .ok (rf.set d (rf d &&& sext32 imm))
  | .and64Reg d s   => .ok (rf.set d (rf d &&& rf s))
  | .xor64Imm d imm => .ok (rf.set d (rf d ^^^ sext32 imm))
  | .xor64Reg d s   => .ok (rf.set d (rf d ^^^ rf s))
  | .lsh64Imm d imm => .ok (rf.set d (rf d <<< (imm.toNat % 64)))
  | .lsh64Reg d s   => .ok (rf.set d (rf d <<< ((rf s).toNat % 64)))
  | .rsh64Imm d imm => .ok (rf.set d (rf d >>> (imm.toNat % 64)))
  | .rsh64Reg d s   => .ok (rf.set d (rf d >>> ((rf s).toNat % 64)))
  | .arsh64Imm d imm => .ok (rf.set d (sar64 (rf d) (zext32 imm)))
  | .arsh64Reg d s   => .ok (rf.set d (sar64 (rf d) (rf s)))
  | .neg64 d         => .ok (rf.set d (0#64 - rf d))
  | .mov64Imm d imm  => .ok (rf.set d (sext32 imm))
  | .mov64Reg d s    => .ok (rf.set d (rf s))
  | .lddw d lo hi    => .ok (rf.set d (zext32 lo ||| (zext32 hi <<< 32)))

end SbpfRecomp
