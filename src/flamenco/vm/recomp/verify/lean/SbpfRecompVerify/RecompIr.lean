import SbpfRecompVerify.SbpfV3

/-!
# Formal Semantics of our Tiny RECOMP IR

Matches `src/flamenco/vm/recomp/fd_recomp_ir.h` 1-to-1.
-/

namespace SbpfRecomp

/-- Tiny RECOMP IR operations (mirrors `fd_recomp_op_t`). -/
inductive RecompOp where
  | nop
  | movi       (dst : RegIdx) (imm : BitVec 64)
  | mov        (dst src0 : RegIdx)
  | mov32      (dst src0 : RegIdx)
  | add64      (dst src0 src1 : RegIdx)
  | addi64     (dst src0 : RegIdx) (imm : BitVec 64)
  | sub64      (dst src0 src1 : RegIdx)
  | subi64     (dst src0 : RegIdx) (imm : BitVec 64)
  | mul64      (dst src0 src1 : RegIdx)
  | muli64     (dst src0 : RegIdx) (imm : BitVec 64)
  | udiv64     (dst src0 src1 : RegIdx)
  | udivi64    (dst src0 : RegIdx) (imm : BitVec 64)
  | urem64     (dst src0 src1 : RegIdx)
  | uremi64    (dst src0 : RegIdx) (imm : BitVec 64)
  | or64       (dst src0 src1 : RegIdx)
  | ori64      (dst src0 : RegIdx) (imm : BitVec 64)
  | and64      (dst src0 src1 : RegIdx)
  | andi64     (dst src0 : RegIdx) (imm : BitVec 64)
  | xor64      (dst src0 src1 : RegIdx)
  | xori64     (dst src0 : RegIdx) (imm : BitVec 64)
  | shl64      (dst src0 src1 : RegIdx)
  | shli64     (dst src0 : RegIdx) (imm : BitVec 64)
  | shr64      (dst src0 src1 : RegIdx)
  | shri64     (dst src0 : RegIdx) (imm : BitVec 64)
  | sar64      (dst src0 src1 : RegIdx)
  | sari64     (dst src0 : RegIdx) (imm : BitVec 64)
  | neg64      (dst src0 : RegIdx)
  | add32Sext  (dst src0 src1 : RegIdx)
  | addi32Sext (dst src0 : RegIdx) (imm : BitVec 32)
  | sub32Sext  (dst src0 src1 : RegIdx)
  | subi32Sext (dst src0 : RegIdx) (imm : BitVec 32)
  | mul32Sext  (dst src0 src1 : RegIdx)
  | muli32Sext (dst src0 : RegIdx) (imm : BitVec 32)
  | udiv32     (dst src0 src1 : RegIdx)
  | udivi32    (dst src0 : RegIdx) (imm : BitVec 32)
  | urem32     (dst src0 src1 : RegIdx)
  | uremi32    (dst src0 : RegIdx) (imm : BitVec 32)
  | or32       (dst src0 src1 : RegIdx)
  | ori32      (dst src0 : RegIdx) (imm : BitVec 32)
  | and32      (dst src0 src1 : RegIdx)
  | andi32     (dst src0 : RegIdx) (imm : BitVec 32)
  | xor32      (dst src0 src1 : RegIdx)
  | xori32     (dst src0 : RegIdx) (imm : BitVec 32)
  | shl32      (dst src0 src1 : RegIdx)
  | shli32     (dst src0 : RegIdx) (imm : BitVec 32)
  | shr32      (dst src0 src1 : RegIdx)
  | shri32     (dst src0 : RegIdx) (imm : BitVec 32)
  | sar32      (dst src0 src1 : RegIdx)
  | sari32     (dst src0 : RegIdx) (imm : BitVec 32)
  | neg32      (dst src0 : RegIdx)
  | ext16u     (dst src0 : RegIdx)
  | ext32u     (dst src0 : RegIdx)
  | bswap16    (dst src0 : RegIdx)
  | bswap32    (dst src0 : RegIdx)
  | bswap64    (dst src0 : RegIdx)
  | fault      (k : FaultKind)

/-- Operational semantics of a single RECOMP IR op. -/
def evalRecompOp (op : RecompOp) (rf : RegFile) : StepResult :=
  match op with
  | .nop          => .ok rf
  | .movi d imm   => .ok (rf.set d imm)
  | .mov  d s     => .ok (rf.set d (rf s))
  | .mov32 d s    => .ok (rf.set d (zext32 ((rf s).truncate 32)))
  | .add64 d a b  => .ok (rf.set d (rf a + rf b))
  | .addi64 d a i => .ok (rf.set d (rf a + i))
  | .sub64 d a b  => .ok (rf.set d (rf a - rf b))
  | .subi64 d a i => .ok (rf.set d (rf a - i))
  | .mul64 d a b  => .ok (rf.set d (rf a * rf b))
  | .muli64 d a i => .ok (rf.set d (rf a * i))
  | .udiv64 d a b =>
      if rf b == 0#64 then .fault .divZero rf else .ok (rf.set d (rf a / rf b))
  | .udivi64 d a i =>
      if i == 0#64 then .fault .divZero rf else .ok (rf.set d (rf a / i))
  | .urem64 d a b =>
      if rf b == 0#64 then .fault .divZero rf else .ok (rf.set d (rf a % rf b))
  | .uremi64 d a i =>
      if i == 0#64 then .fault .divZero rf else .ok (rf.set d (rf a % i))
  | .or64 d a b   => .ok (rf.set d (rf a ||| rf b))
  | .ori64 d a i  => .ok (rf.set d (rf a ||| i))
  | .and64 d a b  => .ok (rf.set d (rf a &&& rf b))
  | .andi64 d a i => .ok (rf.set d (rf a &&& i))
  | .xor64 d a b  => .ok (rf.set d (rf a ^^^ rf b))
  | .xori64 d a i => .ok (rf.set d (rf a ^^^ i))
  | .shl64 d a b  => .ok (rf.set d (rf a <<< ((rf b).toNat % 64)))
  | .shli64 d a i => .ok (rf.set d (rf a <<< (i.toNat % 64)))
  | .shr64 d a b  => .ok (rf.set d (rf a >>> ((rf b).toNat % 64)))
  | .shri64 d a i => .ok (rf.set d (rf a >>> (i.toNat % 64)))
  | .sar64 d a b  => .ok (rf.set d (sar64 (rf a) (rf b)))
  | .sari64 d a i => .ok (rf.set d (sar64 (rf a) i))
  | .neg64 d a    => .ok (rf.set d (0#64 - rf a))
  | .add32Sext d a b  => .ok (rf.set d (sext32 ((rf a).truncate 32 + (rf b).truncate 32)))
  | .addi32Sext d a i => .ok (rf.set d (sext32 ((rf a).truncate 32 + i)))
  | .sub32Sext d a b  => .ok (rf.set d (sext32 ((rf a).truncate 32 - (rf b).truncate 32)))
  | .subi32Sext d a i => .ok (rf.set d (sext32 ((rf a).truncate 32 - i)))
  | .mul32Sext d a b  => .ok (rf.set d (sext32 ((rf a).truncate 32 * (rf b).truncate 32)))
  | .muli32Sext d a i => .ok (rf.set d (sext32 ((rf a).truncate 32 * i)))
  | .udiv32 d a b =>
      let bv := (rf b).truncate 32
      if bv == 0#32 then .fault .divZero rf else .ok (rf.set d (zext32 ((rf a).truncate 32 / bv)))
  | .udivi32 d a i =>
      if i == 0#32 then .fault .divZero rf else .ok (rf.set d (zext32 ((rf a).truncate 32 / i)))
  | .urem32 d a b =>
      let bv := (rf b).truncate 32
      if bv == 0#32 then .fault .divZero rf else .ok (rf.set d (zext32 ((rf a).truncate 32 % bv)))
  | .uremi32 d a i =>
      if i == 0#32 then .fault .divZero rf else .ok (rf.set d (zext32 ((rf a).truncate 32 % i)))
  | .or32 d a b   => .ok (rf.set d (zext32 ((rf a).truncate 32 ||| (rf b).truncate 32)))
  | .ori32 d a i  => .ok (rf.set d (zext32 ((rf a).truncate 32 ||| i)))
  | .and32 d a b  => .ok (rf.set d (zext32 ((rf a).truncate 32 &&& (rf b).truncate 32)))
  | .andi32 d a i => .ok (rf.set d (zext32 ((rf a).truncate 32 &&& i)))
  | .xor32 d a b  => .ok (rf.set d (zext32 ((rf a).truncate 32 ^^^ (rf b).truncate 32)))
  | .xori32 d a i => .ok (rf.set d (zext32 ((rf a).truncate 32 ^^^ i)))
  | .shl32 d a b  => .ok (rf.set d (zext32 ((rf a).truncate 32 <<< (((rf b).truncate 32).toNat % 32))))
  | .shli32 d a i => .ok (rf.set d (zext32 ((rf a).truncate 32 <<< (i.toNat % 32))))
  | .shr32 d a b  => .ok (rf.set d (zext32 ((rf a).truncate 32 >>> (((rf b).truncate 32).toNat % 32))))
  | .shri32 d a i => .ok (rf.set d (zext32 ((rf a).truncate 32 >>> (i.toNat % 32))))
  | .sar32 d a b  => .ok (rf.set d (sar32 ((rf a).truncate 32) ((rf b).truncate 32)))
  | .sari32 d a i => .ok (rf.set d (sar32 ((rf a).truncate 32) i))
  | .neg32 d a    => .ok (rf.set d (zext32 (0#32 - (rf a).truncate 32)))
  | .ext16u d a   => .ok (rf.set d (zext16 ((rf a).truncate 16)))
  | .ext32u d a   => .ok (rf.set d (zext32 ((rf a).truncate 32)))
  | .bswap16 d a  => .ok (rf.set d (bswap16 ((rf a).truncate 16)))
  | .bswap32 d a  => .ok (rf.set d (bswap32 ((rf a).truncate 32)))
  | .bswap64 d a  => .ok (rf.set d (bswap64 (rf a)))
  | .fault k      => .fault k rf

/-- Execute a list of RECOMP IR ops sequentially (stopping on first fault). -/
def evalRecompOps : List RecompOp → RegFile → StepResult
  | [], rf => .ok rf
  | op :: rest, rf =>
      match evalRecompOp op rf with
      | .ok rf' => evalRecompOps rest rf'
      | .fault k rf' => .fault k rf'

theorem evalRecompOps_append (xs ys : List RecompOp) (rf : RegFile) :
    evalRecompOps (xs ++ ys) rf =
      match evalRecompOps xs rf with
      | .ok rf' => evalRecompOps ys rf'
      | .fault k rf' => .fault k rf' := by
  induction xs generalizing rf with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.cons_append, evalRecompOps]
      cases evalRecompOp x rf with
      | ok rf' => exact ih rf'
      | fault k rf' => rfl

end SbpfRecomp
