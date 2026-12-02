/-
  LlvmSsa.lean — Independent LLVM-IR SSA & Byte-Buffer Semantics in Lean 4

  Provides the exact architectural semantics of LLVM IR SSA instructions
  (LLVM Language Reference Manual) used by Clang-21 when compiling the real C
  files (`fd_recomp_ir.h`, `fd_recomp_idiv.h`, `fd_recomp_x86.h`,
  `fd_recomp_frontend.c`, `fd_recomp_x86.c`).

  Every primitive matches the LLVM LangRef bitvector semantics directly, plus
  a pure functional byte buffer (`LlvmByteBuf`) modeling `store i8/i16/i32/i64`
  into the x86_64 code emission buffer `buf[0..cap)`.
-/

namespace SbpfRecomp.Llvm

/-! ### 1. LLVM SSA Integer Operations -/

@[inline] def llvmAdd  {w : Nat} (a b : BitVec w) : BitVec w := a + b
@[inline] def llvmSub  {w : Nat} (a b : BitVec w) : BitVec w := a - b
@[inline] def llvmMul  {w : Nat} (a b : BitVec w) : BitVec w := a * b
@[inline] def llvmUdiv {w : Nat} (a b : BitVec w) : BitVec w := a / b
@[inline] def llvmUrem {w : Nat} (a b : BitVec w) : BitVec w := a % b
@[inline] def llvmAnd  {w : Nat} (a b : BitVec w) : BitVec w := a &&& b
@[inline] def llvmOr   {w : Nat} (a b : BitVec w) : BitVec w := a ||| b
@[inline] def llvmXor  {w : Nat} (a b : BitVec w) : BitVec w := a ^^^ b
@[inline] def llvmShl  {w : Nat} (a b : BitVec w) : BitVec w := a <<< b
@[inline] def llvmLshr {w : Nat} (a b : BitVec w) : BitVec w := a >>> b
@[inline] def llvmAshr {w : Nat} (a b : BitVec w) : BitVec w := BitVec.sshiftRight a b.toNat

/-! ### 2. LLVM Casts -/

@[inline] def llvmZext  {w1 : Nat} (w2 : Nat) (a : BitVec w1) : BitVec w2 := a.zeroExtend w2
@[inline] def llvmSext  {w1 : Nat} (w2 : Nat) (a : BitVec w1) : BitVec w2 := a.signExtend w2
@[inline] def llvmTrunc {w1 : Nat} (w2 : Nat) (a : BitVec w1) : BitVec w2 := a.truncate w2

/-! ### 3. LLVM `icmp` & `select` -/

@[inline] def llvmIcmpEq  {w : Nat} (a b : BitVec w) : BitVec 1 := if a == b then 1#1 else 0#1
@[inline] def llvmIcmpNe  {w : Nat} (a b : BitVec w) : BitVec 1 := if a != b then 1#1 else 0#1
@[inline] def llvmIcmpUgt {w : Nat} (a b : BitVec w) : BitVec 1 := if b < a then 1#1 else 0#1
@[inline] def llvmIcmpUge {w : Nat} (a b : BitVec w) : BitVec 1 := if b ≤ a then 1#1 else 0#1
@[inline] def llvmIcmpUlt {w : Nat} (a b : BitVec w) : BitVec 1 := if a < b then 1#1 else 0#1
@[inline] def llvmIcmpUle {w : Nat} (a b : BitVec w) : BitVec 1 := if a ≤ b then 1#1 else 0#1
@[inline] def llvmIcmpSgt {w : Nat} (a b : BitVec w) : BitVec 1 := if BitVec.slt b a then 1#1 else 0#1
@[inline] def llvmIcmpSge {w : Nat} (a b : BitVec w) : BitVec 1 := if BitVec.sle b a then 1#1 else 0#1
@[inline] def llvmIcmpSlt {w : Nat} (a b : BitVec w) : BitVec 1 := if BitVec.slt a b then 1#1 else 0#1
@[inline] def llvmIcmpSle {w : Nat} (a b : BitVec w) : BitVec 1 := if BitVec.sle a b then 1#1 else 0#1

@[inline] def llvmUmax {w : Nat} (a b : BitVec w) : BitVec w := if a < b then b else a
@[inline] def llvmUmin {w : Nat} (a b : BitVec w) : BitVec w := if a < b then a else b

@[inline] def llvmSelect {α : Type} (c : BitVec 1) (t f : α) : α :=
  if c == 1#1 then t else f

/-! ### 4. LLVM Intrinsics (`llvm.bswap.*`, `llvm.fshl.*`, `llvm.fshr.*`, `llvm.sadd.sat.*`) -/

@[inline] def llvmBswap16 (x : BitVec 16) : BitVec 16 :=
  (x <<< 8) ||| (x >>> 8)

@[inline] def llvmBswap32 (x : BitVec 32) : BitVec 32 :=
  ((x &&& 0x000000FF#32) <<< 24) |||
  ((x &&& 0x0000FF00#32) <<<  8) |||
  ((x &&& 0x00FF0000#32) >>>  8) |||
  ((x &&& 0xFF000000#32) >>> 24)

@[inline] def llvmBswap64 (x : BitVec 64) : BitVec 64 :=
  ((x &&& 0x00000000000000FF#64) <<< 56) |||
  ((x &&& 0x000000000000FF00#64) <<< 40) |||
  ((x &&& 0x0000000000FF0000#64) <<< 24) |||
  ((x &&& 0x00000000FF000000#64) <<<  8) |||
  ((x &&& 0x000000FF00000000#64) >>>  8) |||
  ((x &&& 0x0000FF0000000000#64) >>> 24) |||
  ((x &&& 0x00FF000000000000#64) >>> 40) |||
  ((x &&& 0xFF00000000000000#64) >>> 56)

@[inline] def llvmFshl16 (a b s : BitVec 16) : BitVec 16 :=
  let sh := s.toNat % 16
  if sh == 0 then a else (a <<< sh) ||| (b >>> (16 - sh))

@[inline] def llvmFshr16 (a b s : BitVec 16) : BitVec 16 :=
  let sh := s.toNat % 16
  if sh == 0 then b else (a <<< (16 - sh)) ||| (b >>> sh)

@[inline] def llvmSaddSat64 (a b : BitVec 64) : BitVec 64 :=
  let sum : Int := a.toInt + b.toInt
  if sum > 9223372036854775807 then 0x7FFFFFFFFFFFFFFF#64
  else if sum < -9223372036854775808 then 0x8000000000000000#64
  else a + b

/-! ### 5. Constant Global Byte Tables & Linear Output Byte Buffer (`buf[0..cap)`) -/

/-- Read a byte from a constant LLVM global array (e.g. `@fd_recomp_x86_reg_map`). -/
def llvmLoadConstByte (tbl : List (BitVec 8)) (idx : BitVec 64) : BitVec 8 :=
  match tbl[idx.toNat]? with
  | some b => b
  | none   => 0#8

/-- Functional byte buffer representing `uint8_t * buf` in `fd_recomp_emit_t`. -/
abbrev LlvmByteBuf := BitVec 64 → BitVec 8

@[inline] def llvmStoreByte (buf : LlvmByteBuf) (off : BitVec 64) (v : BitVec 8) : LlvmByteBuf :=
  fun i => if i == off then v else buf i

@[inline] def llvmStoreU16 (buf : LlvmByteBuf) (off : BitVec 64) (v : BitVec 16) : LlvmByteBuf :=
  let b0 := llvmStoreByte buf off (v.truncate 8)
  llvmStoreByte b0 (off + 1#64) ((v >>> 8).truncate 8)

@[inline] def llvmStoreU32 (buf : LlvmByteBuf) (off : BitVec 64) (v : BitVec 32) : LlvmByteBuf :=
  let b0 := llvmStoreByte buf off (v.truncate 8)
  let b1 := llvmStoreByte b0 (off + 1#64) ((v >>> 8).truncate 8)
  let b2 := llvmStoreByte b1 (off + 2#64) ((v >>> 16).truncate 8)
  llvmStoreByte b2 (off + 3#64) ((v >>> 24).truncate 8)

@[inline] def llvmStoreU64 (buf : LlvmByteBuf) (off : BitVec 64) (v : BitVec 64) : LlvmByteBuf :=
  let b0 := llvmStoreU32 buf off (v.truncate 32)
  llvmStoreU32 b0 (off + 4#64) ((v >>> 32).truncate 32)

/-- Extract the first `n` bytes from an `LlvmByteBuf` as a `List (BitVec 8)`. -/
def llvmReadBytes (buf : LlvmByteBuf) : Nat → List (BitVec 8)
  | 0     => []
  | n + 1 => llvmReadBytes buf n ++ [buf (BitVec.ofNat 64 n)]

theorem llvmReadBytes_succ (buf : LlvmByteBuf) (n : Nat) :
    llvmReadBytes buf (n + 1) = llvmReadBytes buf n ++ [buf (BitVec.ofNat 64 n)] := rfl

end SbpfRecomp.Llvm
