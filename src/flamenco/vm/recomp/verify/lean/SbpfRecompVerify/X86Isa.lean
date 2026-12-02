import Std.Tactic.BVDecide
import SbpfRecompVerify.FullSemantics
import SbpfRecompVerify.X86Encoding

/-!
# Complete x86_64 Binary ISA Model (Encoder, Decoder & Operational Semantics)

Models the exact subset of the x86_64 ISA emitted by `src/flamenco/vm/recomp/fd_recomp_x86.c`,
at the raw **byte level**:
- Full 16-GPR state + architectural RFLAGS (`ZF, CF, SF, OF`) + shared little-endian `ByteMem` + `RIP`
- Fixed sBPF-to-x86_64 register assignment (`guestRegMap`, matching `fd_recomp_x86.h`) with proven
  injectivity and disjointness from reserved registers (`RSP, RBP/CU, R12/VM, RDI/TMP0, R15/TMP1`)
- Byte-level instruction encoder (`encodeInsn`) mirroring `fd_recomp_x86.c` 1-to-1
- Independent architectural x86_64 byte decoder (`decodeInsn`)
- Binary roundtrip theorem (`decodeInsn_encodeInsn_append`) and byte-stream execution (`execBytes`)
-/

namespace SbpfRecomp

/-! ### 1. x86_64 Register Constants & Fixed Guest Mapping -/

def X86_RAX : X86Reg := 0#4
def X86_RCX : X86Reg := 1#4
def X86_RDX : X86Reg := 2#4
def X86_RBX : X86Reg := 3#4
def X86_RSP : X86Reg := 4#4
def X86_RBP : X86Reg := 5#4
def X86_RSI : X86Reg := 6#4
def X86_RDI : X86Reg := 7#4
def X86_R8  : X86Reg := 8#4
def X86_R9  : X86Reg := 9#4
def X86_R10 : X86Reg := 10#4
def X86_R11 : X86Reg := 11#4
def X86_R12 : X86Reg := 12#4
def X86_R13 : X86Reg := 13#4
def X86_R14 : X86Reg := 14#4
def X86_R15 : X86Reg := 15#4

def X86_REG_VM   : X86Reg := X86_R12
def X86_REG_CU   : X86Reg := X86_RBP
def X86_REG_TMP0 : X86Reg := X86_RDI
def X86_REG_TMP1 : X86Reg := X86_R15

/-- Fixed sBPF `r0..r10` -> x86_64 GPR assignment (`fd_recomp_x86_reg_map` in `fd_recomp_x86.h`). -/
def guestRegMap (r : RegIdx) : X86Reg :=
  match r.val with
  | 0  => X86_RAX
  | 1  => X86_RSI
  | 2  => X86_RDX
  | 3  => X86_RCX
  | 4  => X86_R8
  | 5  => X86_R9
  | 6  => X86_R10
  | 7  => X86_R11
  | 8  => X86_RBX
  | 9  => X86_R13
  | _  => X86_R14

theorem guestRegMap_injective : ∀ r1 r2 : RegIdx, guestRegMap r1 = guestRegMap r2 → r1 = r2 := by
  decide

theorem guestRegMap_ne_rsp (r : RegIdx) : guestRegMap r ≠ X86_RSP := by
  revert r; decide

theorem guestRegMap_ne_vm (r : RegIdx) : guestRegMap r ≠ X86_REG_VM := by
  revert r; decide

theorem guestRegMap_ne_cu (r : RegIdx) : guestRegMap r ≠ X86_REG_CU := by
  revert r; decide

theorem guestRegMap_ne_tmp0 (r : RegIdx) : guestRegMap r ≠ X86_REG_TMP0 := by
  revert r; decide

theorem guestRegMap_ne_tmp1 (r : RegIdx) : guestRegMap r ≠ X86_REG_TMP1 := by
  revert r; decide

/-! ### 2. Architectural x86_64 RFLAGS & Machine State -/

structure X86Flags where
  zf : Bool
  cf : Bool
  sf : Bool
  of : Bool
  deriving DecidableEq, Repr

/-- Standard Intel SDM flags for 64-bit `SUB` / `CMP` (`a - b`). -/
def flagsSub64 (a b : BitVec 64) : X86Flags :=
  let res := a - b
  { zf := res == 0#64
    cf := a < b
    sf := res.msb
    of := (a.msb != b.msb) && (res.msb != a.msb) }

/-- Standard Intel SDM flags for 32-bit `SUB` / `CMP` (`a - b`). -/
def flagsSub32 (a b : BitVec 32) : X86Flags :=
  let res := a - b
  { zf := res == 0#32
    cf := a < b
    sf := res.msb
    of := (a.msb != b.msb) && (res.msb != a.msb) }

/-- Standard Intel SDM flags for 64-bit `AND` / `TEST` (`a & b`). -/
def flagsTest64 (a b : BitVec 64) : X86Flags :=
  let res := a &&& b
  { zf := res == 0#64
    cf := false
    sf := res.msb
    of := false }

/-- Standard Intel SDM flags for 32-bit `AND` / `TEST` (`a & b`). -/
def flagsTest32 (a b : BitVec 32) : X86Flags :=
  let res := a &&& b
  { zf := res == 0#32
    cf := false
    sf := res.msb
    of := false }

/-- Standard Intel SDM flags for 64-bit `ADD` (`a + b`). -/
def flagsAdd64 (a b : BitVec 64) : X86Flags :=
  let res := a + b
  { zf := res == 0#64
    cf := res < a
    sf := res.msb
    of := (a.msb == b.msb) && (res.msb != a.msb) }

/-- Standard Intel SDM flags for 32-bit `ADD` (`a + b`). -/
def flagsAdd32 (a b : BitVec 32) : X86Flags :=
  let res := a + b
  { zf := res == 0#32
    cf := res < a
    sf := res.msb
    of := (a.msb == b.msb) && (res.msb != a.msb) }

inductive X86CC where
  | b  | ae | e  | ne | be | a  | l  | ge | le | g
  deriving DecidableEq, Repr

def X86CC.toByte : X86CC → BitVec 8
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

def X86CC.ofByte : BitVec 8 → Option X86CC
  | 0x82#8 => some .b
  | 0x83#8 => some .ae
  | 0x84#8 => some .e
  | 0x85#8 => some .ne
  | 0x86#8 => some .be
  | 0x87#8 => some .a
  | 0x8C#8 => some .l
  | 0x8D#8 => some .ge
  | 0x8E#8 => some .le
  | 0x8F#8 => some .g
  | _      => none

theorem X86CC.ofByte_toByte (cc : X86CC) : X86CC.ofByte cc.toByte = some cc := by
  cases cc <;> rfl

/-- Exact Intel SDM condition code evaluation against `X86Flags`. -/
def evalX86CC (cc : X86CC) (f : X86Flags) : Bool :=
  match cc with
  | .b  => f.cf
  | .ae => !f.cf
  | .e  => f.zf
  | .ne => !f.zf
  | .be => f.cf || f.zf
  | .a  => !f.cf && !f.zf
  | .l  => f.sf != f.of
  | .ge => f.sf == f.of
  | .le => f.zf || (f.sf != f.of)
  | .g  => !f.zf && (f.sf == f.of)

/-- Concrete x86_64 machine state.
    `ram` is shared directly with `FullSemantics.ByteMem`! -/
structure X86State where
  gpr   : X86Reg → BitVec 64
  flags : X86Flags
  ram   : ByteMem
  rip   : BitVec 64

def X86State.setReg (s : X86State) (r : X86Reg) (v : BitVec 64) : X86State :=
  { s with gpr := fun x => if x == r then v else s.gpr x }

/-- Writing a 32-bit GPR on x86_64 automatically zero-extends bits 32..63. -/
def X86State.setReg32 (s : X86State) (r : X86Reg) (v : BitVec 32) : X86State :=
  s.setReg r (zext32 v)

theorem X86State.setReg_eq (s : X86State) (r : X86Reg) (v : BitVec 64) :
    (s.setReg r v).gpr r = v := by
  simp [X86State.setReg]

theorem X86State.setReg_ne (s : X86State) (r x : X86Reg) (v : BitVec 64) (h : x ≠ r) :
    (s.setReg r v).gpr x = s.gpr x := by
  simp [X86State.setReg, h]

theorem X86State.setReg32_eq (s : X86State) (r : X86Reg) (v : BitVec 32) :
    (s.setReg32 r v).gpr r = zext32 v := by
  simp [X86State.setReg32, X86State.setReg]

theorem X86State.setReg32_ne (s : X86State) (r x : X86Reg) (v : BitVec 32) (h : x ≠ r) :
    (s.setReg32 r v).gpr x = s.gpr x := by
  simp [X86State.setReg32, X86State.setReg, h]

/-! ### 3. Structured x86_64 Instructions & Byte-Level Encoder -/

inductive AluExt where
  | add | or | and | sub | xor | cmp
  deriving DecidableEq, Repr

def AluExt.toCode : AluExt → BitVec 8
  | .add => 0#8
  | .or  => 1#8
  | .and => 4#8
  | .sub => 5#8
  | .xor => 6#8
  | .cmp => 7#8

def AluExt.ofCode : BitVec 8 → Option AluExt
  | 0#8 => some .add
  | 1#8 => some .or
  | 4#8 => some .and
  | 5#8 => some .sub
  | 6#8 => some .xor
  | 7#8 => some .cmp
  | _   => none

theorem AluExt.ofCode_toCode (e : AluExt) : AluExt.ofCode e.toCode = some e := by
  cases e <;> rfl

inductive ShiftExt where
  | shl | shr | sar
  deriving DecidableEq, Repr

def ShiftExt.toCode : ShiftExt → BitVec 8
  | .shl => 4#8
  | .shr => 5#8
  | .sar => 7#8

def ShiftExt.ofCode : BitVec 8 → Option ShiftExt
  | 4#8 => some .shl
  | 5#8 => some .shr
  | 7#8 => some .sar
  | _   => none

theorem ShiftExt.ofCode_toCode (e : ShiftExt) : ShiftExt.ofCode e.toCode = some e := by
  cases e <;> rfl

/-- Complete instruction set emitted by `fd_recomp_x86.c`. -/
inductive X86Insn where
  | movRR    (w64 : Bool) (dst src : X86Reg)
  | movsxd   (dst src : X86Reg)
  | movzx16  (dst src : X86Reg)
  | movRI32  (dst : X86Reg) (imm : BitVec 32)
  | movRI64S (dst : X86Reg) (imm : BitVec 32)  -- `mov r64, signext(imm32)` (0xC7 /0)
  | movRI64  (dst : X86Reg) (imm : BitVec 64)  -- `movabs r64, imm64` (REX.W 0xB8+r)
  | aluRR    (w64 : Bool) (ext : AluExt) (dst src : X86Reg)
  | aluRI8   (w64 : Bool) (ext : AluExt) (dst : X86Reg) (imm : BitVec 8)
  | aluRI32  (w64 : Bool) (ext : AluExt) (dst : X86Reg) (imm : BitVec 32)
  | testRR   (w64 : Bool) (a b : X86Reg)
  | testRI32 (w64 : Bool) (a : X86Reg) (imm : BitVec 32)
  | imulRR   (w64 : Bool) (dst src : X86Reg)
  | imulRRI8 (w64 : Bool) (dst src : X86Reg) (imm : BitVec 8)
  | imulRRI32 (w64 : Bool) (dst src : X86Reg) (imm : BitVec 32)
  | mulR     (w64 : Bool) (src : X86Reg)
  | divR     (w64 : Bool) (src : X86Reg)
  | negR     (w64 : Bool) (r : X86Reg)
  | shiftR1  (w64 : Bool) (ext : ShiftExt) (dst : X86Reg)
  | shiftRI  (w64 : Bool) (ext : ShiftExt) (dst : X86Reg) (cnt : BitVec 8)
  | shiftCL  (w64 : Bool) (ext : ShiftExt) (dst : X86Reg)
  | rol16I   (dst : X86Reg) (cnt : BitVec 8)
  | bswap    (w64 : Bool) (dst : X86Reg)
  | leaDisp  (dst base : X86Reg) (disp : BitVec 32)
  | leaSib   (dst base idx : X86Reg) (scale : BitVec 2) (disp : BitVec 32)
  | ldMem    (sz : MemSz) (dst base : X86Reg) (disp : BitVec 32)
  | stMem    (sz : MemSz) (base : X86Reg) (disp : BitVec 32) (src : X86Reg)
  | stImm    (sz : MemSz) (base : X86Reg) (disp : BitVec 32) (imm : BitVec 32)
  | jccRel32 (cc : X86CC) (rel : BitVec 32)
  | jmpRel32 (rel : BitVec 32)
  deriving DecidableEq, Repr

/-! #### Low-level byte encoding helpers (exact mirror of `fd_recomp_x86.c:8-120`) -/

def leBytes16 (v : BitVec 16) : List (BitVec 8) :=
  [v.truncate 8, (v >>> 8).truncate 8]

def leBytes32 (v : BitVec 32) : List (BitVec 8) :=
  [ v.truncate 8, (v >>> 8).truncate 8, (v >>> 16).truncate 8, (v >>> 24).truncate 8 ]

def leBytes64 (v : BitVec 64) : List (BitVec 8) :=
  leBytes32 (v.truncate 32) ++ leBytes32 ((v >>> 32).truncate 32)

def emitRex (w : Bool) (reg idx rm : X86Reg) (force : Bool := false) : List (BitVec 8) :=
  let r : BitVec 8 := if reg.getMsbD 0 then 4#8 else 0#8
  let x : BitVec 8 := if idx.getMsbD 0 then 2#8 else 0#8
  let b : BitVec 8 := if rm.getMsbD  0 then 1#8 else 0#8
  let wb : BitVec 8 := if w then 8#8 else 0#8
  let rex : BitVec 8 := 0x40#8 ||| wb ||| r ||| x ||| b
  if force || rex != 0x40#8 then [rex] else []

def emitModrmRR (reg rm : X86Reg) : BitVec 8 :=
  0xC0#8 ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((rm.zeroExtend 8) &&& 7#8)

def emitModrmRRCode (code : BitVec 8) (rm : X86Reg) : BitVec 8 :=
  0xC0#8 ||| ((code &&& 7#8) <<< 3) ||| ((rm.zeroExtend 8) &&& 7#8)

def encodeModrmSib (reg base idx : X86Reg) (scale : BitVec 2) (disp : BitVec 32) : List (BitVec 8) :=
  let baseLo : BitVec 8 := (base.zeroExtend 8) &&& 7#8
  let idxLo  : BitVec 8 := (idx.zeroExtend 8) &&& 7#8
  let regLo  : BitVec 8 := (reg.zeroExtend 8) &&& 7#8
  let sc     : BitVec 8 := scale.zeroExtend 8
  let mod : BitVec 8 :=
    if disp == 0#32 && baseLo != 5#8 then 0#8
    else if fitsI8 disp then 1#8
    else 2#8
  let modrm : BitVec 8 := (mod <<< 6) ||| (regLo <<< 3) ||| 4#8
  let sib   : BitVec 8 := (sc <<< 6) ||| (idxLo <<< 3) ||| baseLo
  let dispBytes : List (BitVec 8) :=
    if mod == 1#8 then [disp.truncate 8]
    else if mod == 2#8 then leBytes32 disp
    else []
  [modrm, sib] ++ dispBytes

/-- Exact byte-level x86_64 encoder mirroring `fd_recomp_x86.c`. -/
def encodeInsn : X86Insn → List (BitVec 8)
  | .movRR w64 dst src =>
      emitRex w64 src 0#4 dst ++ [0x89#8, emitModrmRR src dst]
  | .movsxd dst src =>
      emitRex true dst 0#4 src ++ [0x63#8, emitModrmRR dst src]
  | .movzx16 dst src =>
      emitRex false dst 0#4 src ++ [0x0F#8, 0xB7#8, emitModrmRR dst src]
  | .movRI32 dst imm =>
      emitRex false 0#4 0#4 dst ++ [0xB8#8 ||| ((dst.zeroExtend 8) &&& 7#8)] ++ leBytes32 imm
  | .movRI64S dst imm =>
      emitRex true 0#4 0#4 dst ++ [0xC7#8, emitModrmRRCode 0#8 dst] ++ leBytes32 imm
  | .movRI64 dst imm =>
      emitRex true 0#4 0#4 dst ++ [0xB8#8 ||| ((dst.zeroExtend 8) &&& 7#8)] ++ leBytes64 imm
  | .aluRR w64 ext dst src =>
      emitRex w64 src 0#4 dst ++ [(ext.toCode <<< 3) ||| 0x01#8, emitModrmRR src dst]
  | .aluRI8 w64 ext dst imm =>
      emitRex w64 0#4 0#4 dst ++ [0x83#8, emitModrmRRCode ext.toCode dst, imm]
  | .aluRI32 w64 ext dst imm =>
      emitRex w64 0#4 0#4 dst ++ [0x81#8, emitModrmRRCode ext.toCode dst] ++ leBytes32 imm
  | .testRR w64 a b =>
      emitRex w64 b 0#4 a ++ [0x85#8, emitModrmRR b a]
  | .testRI32 w64 a imm =>
      emitRex w64 0#4 0#4 a ++ [0xF7#8, emitModrmRRCode 0#8 a] ++ leBytes32 imm
  | .imulRR w64 dst src =>
      emitRex w64 dst 0#4 src ++ [0x0F#8, 0xAF#8, emitModrmRR dst src]
  | .imulRRI8 w64 dst src imm =>
      emitRex w64 dst 0#4 src ++ [0x6B#8, emitModrmRR dst src, imm]
  | .imulRRI32 w64 dst src imm =>
      emitRex w64 dst 0#4 src ++ [0x69#8, emitModrmRR dst src] ++ leBytes32 imm
  | .mulR w64 src =>
      emitRex w64 0#4 0#4 src ++ [0xF7#8, emitModrmRRCode 4#8 src]
  | .divR w64 src =>
      emitRex w64 0#4 0#4 src ++ [0xF7#8, emitModrmRRCode 6#8 src]
  | .negR w64 r =>
      emitRex w64 0#4 0#4 r ++ [0xF7#8, emitModrmRRCode 3#8 r]
  | .shiftR1 w64 ext dst =>
      emitRex w64 0#4 0#4 dst ++ [0xD1#8, emitModrmRRCode ext.toCode dst]
  | .shiftRI w64 ext dst cnt =>
      emitRex w64 0#4 0#4 dst ++ [0xC1#8, emitModrmRRCode ext.toCode dst, cnt]
  | .shiftCL w64 ext dst =>
      emitRex w64 0#4 0#4 dst ++ [0xD3#8, emitModrmRRCode ext.toCode dst]
  | .rol16I dst cnt =>
      [0x66#8] ++ emitRex false 0#4 0#4 dst ++ [0xC1#8, emitModrmRRCode 0#8 dst, cnt]
  | .bswap w64 dst =>
      emitRex w64 0#4 0#4 dst ++ [0x0F#8, 0xC8#8 ||| ((dst.zeroExtend 8) &&& 7#8)]
  | .leaDisp dst base disp =>
      emitRex true dst 0#4 base ++ [0x8D#8] ++ encodeModrmMem dst base disp
  | .leaSib dst base idx scale disp =>
      emitRex true dst idx base ++ [0x8D#8] ++ encodeModrmSib dst base idx scale disp
  | .ldMem .b1 dst base disp =>
      emitRex false dst 0#4 base ++ [0x0F#8, 0xB6#8] ++ encodeModrmMem dst base disp
  | .ldMem .b2 dst base disp =>
      emitRex false dst 0#4 base ++ [0x0F#8, 0xB7#8] ++ encodeModrmMem dst base disp
  | .ldMem .b4 dst base disp =>
      emitRex false dst 0#4 base ++ [0x8B#8] ++ encodeModrmMem dst base disp
  | .ldMem .b8 dst base disp =>
      emitRex true dst 0#4 base ++ [0x8B#8] ++ encodeModrmMem dst base disp
  | .stMem .b1 base disp src =>
      emitRex false src 0#4 base (src ≥ 4#4) ++ [0x88#8] ++ encodeModrmMem src base disp
  | .stMem .b2 base disp src =>
      [0x66#8] ++ emitRex false src 0#4 base ++ [0x89#8] ++ encodeModrmMem src base disp
  | .stMem .b4 base disp src =>
      emitRex false src 0#4 base ++ [0x89#8] ++ encodeModrmMem src base disp
  | .stMem .b8 base disp src =>
      emitRex true src 0#4 base ++ [0x89#8] ++ encodeModrmMem src base disp
  | .stImm .b1 base disp imm =>
      emitRex false 0#4 0#4 base ++ [0xC6#8] ++ encodeModrmMem 0#4 base disp ++ [imm.truncate 8]
  | .stImm .b2 base disp imm =>
      [0x66#8] ++ emitRex false 0#4 0#4 base ++ [0xC7#8] ++ encodeModrmMem 0#4 base disp ++ leBytes16 (imm.truncate 16)
  | .stImm .b4 base disp imm =>
      emitRex false 0#4 0#4 base ++ [0xC7#8] ++ encodeModrmMem 0#4 base disp ++ leBytes32 imm
  | .stImm .b8 base disp imm =>
      emitRex true 0#4 0#4 base ++ [0xC7#8] ++ encodeModrmMem 0#4 base disp ++ leBytes32 imm
  | .jccRel32 cc rel =>
      [0x0F#8, cc.toByte] ++ leBytes32 rel
  | .jmpRel32 rel =>
      [0xE9#8] ++ leBytes32 rel

def encodeInsns (is : List X86Insn) : List (BitVec 8) :=
  is.foldr (fun i acc => encodeInsn i ++ acc) []

theorem encodeInsns_nil : encodeInsns [] = [] := rfl
theorem encodeInsns_cons (i : X86Insn) (is : List X86Insn) :
    encodeInsns (i :: is) = encodeInsn i ++ encodeInsns is := rfl
theorem encodeInsns_append (a b : List X86Insn) :
    encodeInsns (a ++ b) = encodeInsns a ++ encodeInsns b := by
  induction a with
  | nil => rfl
  | cons x xs ih => simp [encodeInsns_cons, ih, List.append_assoc]

/-! ### 4. Independent Architectural x86_64 Byte Decoder -/

private def takeU16 : List (BitVec 8) → Option (BitVec 16 × List (BitVec 8))
  | b0 :: b1 :: rest =>
      some (b0.zeroExtend 16 ||| (b1.zeroExtend 16 <<< 8), rest)
  | _ => none

private def takeU32 : List (BitVec 8) → Option (BitVec 32 × List (BitVec 8))
  | b0 :: b1 :: b2 :: b3 :: rest =>
      some (b0.zeroExtend 32 ||| (b1.zeroExtend 32 <<< 8) |||
            (b2.zeroExtend 32 <<< 16) ||| (b3.zeroExtend 32 <<< 24), rest)
  | _ => none

private def takeU64 : List (BitVec 8) → Option (BitVec 64 × List (BitVec 8))
  | bs =>
      match takeU32 bs with
      | some (lo, rest1) =>
          match takeU32 rest1 with
          | some (hi, rest2) => some (lo.zeroExtend 64 ||| (hi.zeroExtend 64 <<< 32), rest2)
          | none => none
      | none => none

private def decodeModrmMemStream (rexR rexB : Bool) :
    List (BitVec 8) → Option (X86Reg × X86Reg × BitVec 32 × List (BitVec 8))
  | modrm :: rest =>
      let mod := modrm >>> 6
      let regLo := (modrm >>> 3) &&& 7#8
      let rmLo  := modrm &&& 7#8
      if mod == 3#8 then none
      else if mod == 0#8 && rmLo == 5#8 then none
      else
        let (ok, rest') :=
          if rmLo == 4#8 then
            match rest with
            | sib :: tl => (sib == 0x24#8, tl)
            | [] => (false, [])
          else (true, rest)
        if !ok then none
        else
          let reg  : X86Reg := (if rexR then 8#4 else 0#4) ||| regLo.truncate 4
          let base : X86Reg := (if rexB then 8#4 else 0#4) ||| rmLo.truncate 4
          if mod == 0#8 then some (reg, base, 0#32, rest')
          else if mod == 1#8 then
            match rest' with
            | d8 :: tl => some (reg, base, d8.signExtend 32, tl)
            | _ => none
          else if mod == 2#8 then
            match takeU32 rest' with
            | some (d32, tl) => some (reg, base, d32, tl)
            | none => none
          else none
  | [] => none

private def decodeModrmSibStream (rexR rexX rexB : Bool) :
    List (BitVec 8) → Option (X86Reg × X86Reg × X86Reg × BitVec 2 × BitVec 32 × List (BitVec 8))
  | modrm :: sib :: rest =>
      let mod := modrm >>> 6
      let regLo := (modrm >>> 3) &&& 7#8
      let rmLo  := modrm &&& 7#8
      if mod == 3#8 || rmLo != 4#8 then none
      else
        let scale : BitVec 2 := (sib >>> 6).truncate 2
        let idxLo := (sib >>> 3) &&& 7#8
        let baseLo := sib &&& 7#8
        if mod == 0#8 && baseLo == 5#8 then none
        else
          let reg  : X86Reg := (if rexR then 8#4 else 0#4) ||| regLo.truncate 4
          let idx  : X86Reg := (if rexX then 8#4 else 0#4) ||| idxLo.truncate 4
          let base : X86Reg := (if rexB then 8#4 else 0#4) ||| baseLo.truncate 4
          if mod == 0#8 then some (reg, base, idx, scale, 0#32, rest)
          else if mod == 1#8 then
            match rest with
            | d8 :: tl => some (reg, base, idx, scale, d8.signExtend 32, tl)
            | _ => none
          else if mod == 2#8 then
            match takeU32 rest with
            | some (d32, tl) => some (reg, base, idx, scale, d32, tl)
            | none => none
          else none
  | _ => none

private def regFromModrm (rexR rexB : Bool) (modrm : BitVec 8) : Option (X86Reg × X86Reg) :=
  if modrm >>> 6 != 3#8 then none
  else
    let reg : X86Reg := (if rexR then 8#4 else 0#4) ||| ((modrm >>> 3) &&& 7#8).truncate 4
    let rm  : X86Reg := (if rexB then 8#4 else 0#4) ||| (modrm &&& 7#8).truncate 4
    some (reg, rm)

private def extFromModrm (rexB : Bool) (modrm : BitVec 8) : Option (BitVec 8 × X86Reg) :=
  if modrm >>> 6 != 3#8 then none
  else
    let ext := (modrm >>> 3) &&& 7#8
    let rm  : X86Reg := (if rexB then 8#4 else 0#4) ||| (modrm &&& 7#8).truncate 4
    some (ext, rm)

/-- Independent architectural x86_64 byte-stream decoder for all instructions
    emitted by `fd_recomp_x86.c`. Rejects malformed encodings (invalid REX, `st8`
    for `r4..r7` without REX, RIP-relative `[rbp/r13+0]`, etc.). -/
def decodeInsn (bs : List (BitVec 8)) : Option (X86Insn × List (BitVec 8)) :=
  -- Optional 0x66 operand-size prefix
  let (has66, bs1) :=
    match bs with
    | 0x66#8 :: tl => (true, tl)
    | _            => (false, bs)
  -- Optional REX prefix (0x40..0x4F)
  let (hasRex, rexW, rexR, rexX, rexB, bs2) :=
    match bs1 with
    | b :: tl =>
        if (b &&& 0xF0#8) == 0x40#8 then
          (true, (b &&& 8#8) != 0#8, (b &&& 4#8) != 0#8, (b &&& 2#8) != 0#8, (b &&& 1#8) != 0#8, tl)
        else (false, false, false, false, false, bs1)
    | [] => (false, false, false, false, false, [])
  match bs2 with
  | 0x0F#8 :: op2 :: rest =>
      if has66 then none
      else if op2 == 0xB7#8 then
        match rest with
        | modrm :: tl =>
            if modrm >>> 6 == 3#8 then
              match regFromModrm rexR rexB modrm with
              | some (dst, src) => if rexW then none else some (.movzx16 dst src, tl)
              | none => none
            else if rexW then none
            else
              match decodeModrmMemStream rexR rexB rest with
              | some (dst, base, disp, tl) => some (.ldMem .b2 dst base disp, tl)
              | none => none
        | [] => none
      else if op2 == 0xB6#8 then
        if rexW then none
        else
          match decodeModrmMemStream rexR rexB rest with
          | some (dst, base, disp, tl) => some (.ldMem .b1 dst base disp, tl)
          | none => none
      else if op2 == 0xAF#8 then
        match rest with
        | modrm :: tl =>
            match regFromModrm rexR rexB modrm with
            | some (dst, src) => some (.imulRR rexW dst src, tl)
            | none => none
        | [] => none
      else if (op2 &&& 0xF8#8) == 0xC8#8 then
        let dst : X86Reg := (if rexB then 8#4 else 0#4) ||| (op2 &&& 7#8).truncate 4
        some (.bswap rexW dst, rest)
      else
        match X86CC.ofByte op2 with
        | some cc =>
            if hasRex then none
            else
              match takeU32 rest with
              | some (rel, tl) => some (.jccRel32 cc rel, tl)
              | none => none
        | none => none
  | 0xE9#8 :: rest =>
      if has66 || hasRex then none
      else
        match takeU32 rest with
        | some (rel, tl) => some (.jmpRel32 rel, tl)
        | none => none
  | 0x89#8 :: rest =>
      match rest with
      | modrm :: tl =>
          if modrm >>> 6 == 3#8 then
            if has66 then none
            else
              match regFromModrm rexR rexB modrm with
              | some (src, dst) => some (.movRR rexW dst src, tl)
              | none => none
          else
            match decodeModrmMemStream rexR rexB rest with
            | some (src, base, disp, tl) =>
                if has66 && !rexW then some (.stMem .b2 base disp src, tl)
                else if !has66 && !rexW then some (.stMem .b4 base disp src, tl)
                else if !has66 && rexW then some (.stMem .b8 base disp src, tl)
                else none
            | none => none
      | [] => none
  | 0x88#8 :: rest =>
      if has66 || rexW then none
      else
        match decodeModrmMemStream rexR rexB rest with
        | some (src, base, disp, tl) =>
            -- Critical x86_64 rule: without REX, src in 4..7 means ah/ch/dh/bh, NOT spl/bpl/sil/dil!
            if !hasRex && src ≥ 4#4 then none
            else some (.stMem .b1 base disp src, tl)
        | none => none
  | 0x8B#8 :: rest =>
      if has66 then none
      else
        match decodeModrmMemStream rexR rexB rest with
        | some (dst, base, disp, tl) =>
            some (.ldMem (if rexW then .b8 else .b4) dst base disp, tl)
        | none => none
  | 0x8D#8 :: rest =>
      if has66 || !rexW then none
      else
        match rest with
        | modrm :: _ =>
            if (modrm &&& 7#8) == 4#8 then
              match decodeModrmSibStream rexR rexX rexB rest with
              | some (dst, base, idx, sc, disp, tl) =>
                  if sc == 0#2 && idx == 4#4 then some (.leaDisp dst base disp, tl)
                  else some (.leaSib dst base idx sc disp, tl)
              | none => none
            else
              match decodeModrmMemStream rexR rexB rest with
              | some (dst, base, disp, tl) => some (.leaDisp dst base disp, tl)
              | none => none
        | [] => none
  | 0x63#8 :: modrm :: rest =>
      if has66 || !rexW then none
      else
        match regFromModrm rexR rexB modrm with
        | some (dst, src) => some (.movsxd dst src, rest)
        | none => none
  | 0xC6#8 :: rest =>
      if has66 || rexW then none
      else
        match decodeModrmMemStream false rexB rest with
        | some (0#4, base, disp, imm :: tl) => some (.stImm .b1 base disp (imm.zeroExtend 32), tl)
        | _ => none
  | 0xC7#8 :: rest =>
      match rest with
      | modrm :: tl =>
          if modrm >>> 6 == 3#8 then
            if has66 || !rexW then none
            else
              match extFromModrm rexB modrm, takeU32 tl with
              | some (0#8, dst), some (imm, tl') => some (.movRI64S dst imm, tl')
              | _, _ => none
          else
            match decodeModrmMemStream false rexB rest with
            | some (0#4, base, disp, tl') =>
                if has66 && !rexW then
                  match takeU16 tl' with
                  | some (imm16, tl'') => some (.stImm .b2 base disp (imm16.zeroExtend 32), tl'')
                  | none => none
                else if !has66 then
                  match takeU32 tl' with
                  | some (imm32, tl'') => some (.stImm (if rexW then .b8 else .b4) base disp imm32, tl'')
                  | none => none
                else none
            | _ => none
      | [] => none
  | 0x83#8 :: modrm :: imm :: rest =>
      if has66 then none
      else
        match extFromModrm rexB modrm with
        | some (code, dst) =>
            match AluExt.ofCode code with
            | some ext => some (.aluRI8 rexW ext dst imm, rest)
            | none => none
        | none => none
  | 0x81#8 :: modrm :: rest =>
      if has66 then none
      else
        match extFromModrm rexB modrm, takeU32 rest with
        | some (code, dst), some (imm, tl) =>
            match AluExt.ofCode code with
            | some ext => some (.aluRI32 rexW ext dst imm, tl)
            | none => none
        | _, _ => none
  | 0x85#8 :: modrm :: rest =>
      if has66 then none
      else
        match regFromModrm rexR rexB modrm with
        | some (b, a) => some (.testRR rexW a b, rest)
        | none => none
  | 0xF7#8 :: modrm :: rest =>
      if has66 then none
      else
        match extFromModrm rexB modrm with
        | some (0#8, a) =>
            match takeU32 rest with
            | some (imm, tl) => some (.testRI32 rexW a imm, tl)
            | none => none
        | some (3#8, r) => some (.negR rexW r, rest)
        | some (4#8, s) => some (.mulR rexW s, rest)
        | some (6#8, s) => some (.divR rexW s, rest)
        | _ => none
  | 0x6B#8 :: modrm :: imm :: rest =>
      if has66 then none
      else
        match regFromModrm rexR rexB modrm with
        | some (dst, src) => some (.imulRRI8 rexW dst src imm, rest)
        | none => none
  | 0x69#8 :: modrm :: rest =>
      if has66 then none
      else
        match regFromModrm rexR rexB modrm, takeU32 rest with
        | some (dst, src), some (imm, tl) => some (.imulRRI32 rexW dst src imm, tl)
        | _, _ => none
  | 0xD1#8 :: modrm :: rest =>
      if has66 then none
      else
        match extFromModrm rexB modrm with
        | some (code, dst) =>
            match ShiftExt.ofCode code with
            | some ext => some (.shiftR1 rexW ext dst, rest)
            | none => none
        | none => none
  | 0xC1#8 :: modrm :: cnt :: rest =>
      match extFromModrm rexB modrm with
      | some (0#8, dst) =>
          if has66 && !rexW then some (.rol16I dst cnt, rest) else none
      | some (code, dst) =>
          if has66 then none
          else
            match ShiftExt.ofCode code with
            | some ext => some (.shiftRI rexW ext dst cnt, rest)
            | none => none
      | none => none
  | 0xD3#8 :: modrm :: rest =>
      if has66 then none
      else
        match extFromModrm rexB modrm with
        | some (code, dst) =>
            match ShiftExt.ofCode code with
            | some ext => some (.shiftCL rexW ext dst, rest)
            | none => none
        | none => none
  | op :: rest =>
      if has66 then none
      else if (op &&& 0xF8#8) == 0xB8#8 then
        let dst : X86Reg := (if rexB then 8#4 else 0#4) ||| (op &&& 7#8).truncate 4
        if rexW then
          match takeU64 rest with
          | some (imm, tl) => some (.movRI64 dst imm, tl)
          | none => none
        else
          match takeU32 rest with
          | some (imm, tl) => some (.movRI32 dst imm, tl)
          | none => none
      else if (op &&& 0xC7#8) == 0x01#8 then
        match AluExt.ofCode ((op >>> 3) &&& 7#8), rest with
        | some ext, modrm :: tl =>
            match regFromModrm rexR rexB modrm with
            | some (src, dst) => some (.aluRR rexW ext dst src, tl)
            | none => none
        | _, _ => none
      else none
  | [] => none

/-! ### 5. Exact Architectural x86_64 Operational Semantics -/

def evalAlu64 (ext : AluExt) (a b : BitVec 64) : BitVec 64 × X86Flags :=
  match ext with
  | .add => (a + b, flagsAdd64 a b)
  | .or  => (a ||| b, { zf := (a ||| b) == 0#64, cf := false, sf := (a ||| b).msb, of := false })
  | .and => (a &&& b, flagsTest64 a b)
  | .sub => (a - b, flagsSub64 a b)
  | .xor => (a ^^^ b, { zf := (a ^^^ b) == 0#64, cf := false, sf := (a ^^^ b).msb, of := false })
  | .cmp => (a, flagsSub64 a b)

def evalAlu32 (ext : AluExt) (a b : BitVec 32) : BitVec 32 × X86Flags :=
  match ext with
  | .add => (a + b, flagsAdd32 a b)
  | .or  => (a ||| b, { zf := (a ||| b) == 0#32, cf := false, sf := (a ||| b).msb, of := false })
  | .and => (a &&& b, flagsTest32 a b)
  | .sub => (a - b, flagsSub32 a b)
  | .xor => (a ^^^ b, { zf := (a ^^^ b) == 0#32, cf := false, sf := (a ^^^ b).msb, of := false })
  | .cmp => (a, flagsSub32 a b)

def evalShift64 (ext : ShiftExt) (a : BitVec 64) (cnt : Nat) : BitVec 64 :=
  let c := cnt % 64
  match ext with
  | .shl => a <<< c
  | .shr => a >>> c
  | .sar => a.sshiftRight c

def evalShift32 (ext : ShiftExt) (a : BitVec 32) (cnt : Nat) : BitVec 32 :=
  let c := cnt % 32
  match ext with
  | .shl => a <<< c
  | .shr => a >>> c
  | .sar => a.sshiftRight c

/-- Architectural single-instruction execution (`none` = hardware `#DE` fault on `div` by 0
    or quotient overflow). -/
def execInsn (i : X86Insn) (st : X86State) : Option X86State :=
  let nextRip := st.rip + BitVec.ofNat 64 (encodeInsn i).length
  let st' := { st with rip := nextRip }
  match i with
  | .movRR true dst src =>
      some (st'.setReg dst (st.gpr src))
  | .movRR false dst src =>
      some (st'.setReg32 dst ((st.gpr src).truncate 32))
  | .movsxd dst src =>
      some (st'.setReg dst (sext32 ((st.gpr src).truncate 32)))
  | .movzx16 dst src =>
      some (st'.setReg dst (zext16 ((st.gpr src).truncate 16)))
  | .movRI32 dst imm =>
      some (st'.setReg32 dst imm)
  | .movRI64S dst imm =>
      some (st'.setReg dst (sext32 imm))
  | .movRI64 dst imm =>
      some (st'.setReg dst imm)
  | .aluRR true ext dst src =>
      let (res, fl) := evalAlu64 ext (st.gpr dst) (st.gpr src)
      let st1 := if ext == .cmp then st' else st'.setReg dst res
      some { st1 with flags := fl }
  | .aluRR false ext dst src =>
      let (res, fl) := evalAlu32 ext ((st.gpr dst).truncate 32) ((st.gpr src).truncate 32)
      let st1 := if ext == .cmp then st' else st'.setReg32 dst res
      some { st1 with flags := fl }
  | .aluRI8 true ext dst imm =>
      let (res, fl) := evalAlu64 ext (st.gpr dst) (imm.signExtend 64)
      let st1 := if ext == .cmp then st' else st'.setReg dst res
      some { st1 with flags := fl }
  | .aluRI8 false ext dst imm =>
      let (res, fl) := evalAlu32 ext ((st.gpr dst).truncate 32) (imm.signExtend 32)
      let st1 := if ext == .cmp then st' else st'.setReg32 dst res
      some { st1 with flags := fl }
  | .aluRI32 true ext dst imm =>
      let (res, fl) := evalAlu64 ext (st.gpr dst) (sext32 imm)
      let st1 := if ext == .cmp then st' else st'.setReg dst res
      some { st1 with flags := fl }
  | .aluRI32 false ext dst imm =>
      let (res, fl) := evalAlu32 ext ((st.gpr dst).truncate 32) imm
      let st1 := if ext == .cmp then st' else st'.setReg32 dst res
      some { st1 with flags := fl }
  | .testRR true a b =>
      some { st' with flags := flagsTest64 (st.gpr a) (st.gpr b) }
  | .testRR false a b =>
      some { st' with flags := flagsTest32 ((st.gpr a).truncate 32) ((st.gpr b).truncate 32) }
  | .testRI32 true a imm =>
      some { st' with flags := flagsTest64 (st.gpr a) (sext32 imm) }
  | .testRI32 false a imm =>
      some { st' with flags := flagsTest32 ((st.gpr a).truncate 32) imm }
  | .imulRR true dst src =>
      some (st'.setReg dst (st.gpr dst * st.gpr src))
  | .imulRR false dst src =>
      some (st'.setReg32 dst ((st.gpr dst).truncate 32 * (st.gpr src).truncate 32))
  | .imulRRI8 true dst src imm =>
      some (st'.setReg dst (st.gpr src * imm.signExtend 64))
  | .imulRRI8 false dst src imm =>
      some (st'.setReg32 dst ((st.gpr src).truncate 32 * imm.signExtend 32))
  | .imulRRI32 true dst src imm =>
      some (st'.setReg dst (st.gpr src * sext32 imm))
  | .imulRRI32 false dst src imm =>
      some (st'.setReg32 dst ((st.gpr src).truncate 32 * imm))
  | .mulR true src =>
      let prod : BitVec 128 := (st.gpr X86_RAX).zeroExtend 128 * (st.gpr src).zeroExtend 128
      let lo : BitVec 64 := prod.truncate 64
      let hi : BitVec 64 := (prod >>> 64).truncate 64
      some ((st'.setReg X86_RAX lo).setReg X86_RDX hi)
  | .mulR false src =>
      let prod : BitVec 64 := ((st.gpr X86_RAX).truncate 32).zeroExtend 64 *
                              ((st.gpr src).truncate 32).zeroExtend 64
      let lo : BitVec 32 := prod.truncate 32
      let hi : BitVec 32 := (prod >>> 32).truncate 32
      some ((st'.setReg32 X86_RAX lo).setReg32 X86_RDX hi)
  | .divR true src =>
      let d := st.gpr src
      if d == 0#64 then none
      else
        let dividend : Nat := (st.gpr X86_RDX).toNat * 2 ^ 64 + (st.gpr X86_RAX).toNat
        let q := dividend / d.toNat
        let r := dividend % d.toNat
        if q ≥ 2 ^ 64 then none
        else some ((st'.setReg X86_RAX (BitVec.ofNat 64 q)).setReg X86_RDX (BitVec.ofNat 64 r))
  | .divR false src =>
      let d := (st.gpr src).truncate 32
      if d == 0#32 then none
      else
        let dividend : Nat := ((st.gpr X86_RDX).truncate 32).toNat * 2 ^ 32 +
                              ((st.gpr X86_RAX).truncate 32).toNat
        let q := dividend / d.toNat
        let r := dividend % d.toNat
        if q ≥ 2 ^ 32 then none
        else some ((st'.setReg32 X86_RAX (BitVec.ofNat 32 q)).setReg32 X86_RDX (BitVec.ofNat 32 r))
  | .negR true r =>
      let v := st.gpr r
      some { st'.setReg r (0#64 - v) with flags := flagsSub64 0#64 v }
  | .negR false r =>
      let v := (st.gpr r).truncate 32
      some { st'.setReg32 r (0#32 - v) with flags := flagsSub32 0#32 v }
  | .shiftR1 true ext dst =>
      some (st'.setReg dst (evalShift64 ext (st.gpr dst) 1))
  | .shiftR1 false ext dst =>
      some (st'.setReg32 dst (evalShift32 ext ((st.gpr dst).truncate 32) 1))
  | .shiftRI true ext dst cnt =>
      some (st'.setReg dst (evalShift64 ext (st.gpr dst) cnt.toNat))
  | .shiftRI false ext dst cnt =>
      some (st'.setReg32 dst (evalShift32 ext ((st.gpr dst).truncate 32) cnt.toNat))
  | .shiftCL true ext dst =>
      some (st'.setReg dst (evalShift64 ext (st.gpr dst) ((st.gpr X86_RCX).truncate 8).toNat))
  | .shiftCL false ext dst =>
      some (st'.setReg32 dst (evalShift32 ext ((st.gpr dst).truncate 32) ((st.gpr X86_RCX).truncate 8).toNat))
  | .rol16I dst cnt =>
      let c := cnt.toNat % 16
      let v := st.gpr dst
      let lo : BitVec 16 := v.truncate 16
      let rot : BitVec 16 := (lo <<< c) ||| (lo >>> (16 - c))
      some (st'.setReg dst ((v &&& ~~~0xFFFF#64) ||| rot.zeroExtend 64))
  | .bswap true dst =>
      some (st'.setReg dst (bswap64 (st.gpr dst)))
  | .bswap false dst =>
      some (st'.setReg32 dst ((bswap32 ((st.gpr dst).truncate 32)).truncate 32))
  | .leaDisp dst base disp =>
      some (st'.setReg dst (st.gpr base + sext32 disp))
  | .leaSib dst base idx scale disp =>
      some (st'.setReg dst (st.gpr base + (st.gpr idx <<< scale.toNat) + sext32 disp))
  | .ldMem sz dst base disp =>
      let addr := st.gpr base + sext32 disp
      some (st'.setReg dst (readBytes st.ram addr sz))
  | .stMem sz base disp src =>
      let addr := st.gpr base + sext32 disp
      some { st' with ram := writeBytes st.ram addr sz (st.gpr src) }
  | .stImm sz base disp imm =>
      let addr := st.gpr base + sext32 disp
      let v : BitVec 64 :=
        match sz with
        | .b1 => (imm.truncate 8).zeroExtend 64
        | .b2 => (imm.truncate 16).zeroExtend 64
        | .b4 => imm.zeroExtend 64
        | .b8 => sext32 imm
      some { st' with ram := writeBytes st.ram addr sz v }
  | .jccRel32 cc rel =>
      if evalX86CC cc st.flags then
        some { st' with rip := nextRip + sext32 rel }
      else
        some st'
  | .jmpRel32 rel =>
      some { st' with rip := nextRip + sext32 rel }

def execInsns : List X86Insn → X86State → Option X86State
  | [], st => some st
  | i :: is, st =>
      match execInsn i st with
      | some st' => execInsns is st'
      | none     => none

theorem execInsns_nil (st : X86State) : execInsns [] st = some st := rfl
theorem execInsns_cons (i : X86Insn) (is : List X86Insn) (st : X86State) :
    execInsns (i :: is) st = (execInsn i st >>= execInsns is) := by
  simp only [execInsns]
  cases execInsn i st <;> rfl

theorem execInsns_append (a b : List X86Insn) (st : X86State) :
    execInsns (a ++ b) st = (execInsns a st >>= execInsns b) := by
  induction a generalizing st with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.cons_append, execInsns]
      cases execInsn x st with
      | none => rfl
      | some st' => exact ih st'

/-- Decode and execute a raw x86_64 machine-code byte stream (bounded by fuel = length). -/
def execBytesFuel : Nat → List (BitVec 8) → X86State → Option X86State
  | _, [], st => some st
  | 0, _ :: _, _ => none
  | fuel + 1, bs, st =>
      match decodeInsn bs with
      | some (i, rest) =>
          match execInsn i st with
          | some st' => execBytesFuel fuel rest st'
          | none     => none
      | none => none

def execBytes (bs : List (BitVec 8)) (st : X86State) : Option X86State :=
  execBytesFuel bs.length bs st

/-! ### 6. Binary Encoder/Decoder Roundtrip Proofs -/

private theorem takeU16_leBytes16 (v : BitVec 16) (rest : List (BitVec 8)) :
    takeU16 (leBytes16 v ++ rest) = some (v, rest) := by
  simp only [leBytes16, List.cons_append, List.nil_append, takeU16, Option.some.injEq, Prod.mk.injEq, and_true]
  bv_decide

private theorem takeU32_leBytes32 (v : BitVec 32) (rest : List (BitVec 8)) :
    takeU32 (leBytes32 v ++ rest) = some (v, rest) := by
  simp only [leBytes32, List.cons_append, List.nil_append, takeU32, Option.some.injEq, Prod.mk.injEq, and_true]
  bv_decide

private theorem takeU64_leBytes64 (v : BitVec 64) (rest : List (BitVec 8)) :
    takeU64 (leBytes64 v ++ rest) = some (v, rest) := by
  simp only [leBytes64, List.append_assoc, takeU64, takeU32_leBytes32, Option.some.injEq, Prod.mk.injEq, and_true]
  bv_decide

private theorem regFromModrm_emit (reg rm : X86Reg) :
    regFromModrm (reg.getMsbD 0) (rm.getMsbD 0) (emitModrmRR reg rm) = some (reg, rm) := by
  unfold regFromModrm emitModrmRR
  have h1 : (0xC0#8 ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((rm.zeroExtend 8) &&& 7#8)) >>> 6 = 3#8 := by
    bv_decide
  simp only [h1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
  constructor <;> bv_decide

private theorem extFromModrm_emit (code : BitVec 8) (rm : X86Reg) (hc : code ≤ 7#8) :
    extFromModrm (rm.getMsbD 0) (emitModrmRRCode code rm) = some (code, rm) := by
  unfold extFromModrm emitModrmRRCode
  have h1 : (0xC0#8 ||| ((code &&& 7#8) <<< 3) ||| ((rm.zeroExtend 8) &&& 7#8)) >>> 6 = 3#8 := by
    bv_decide
  simp only [h1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Option.some.injEq, Prod.mk.injEq]
  constructor <;> bv_decide

private theorem decodeModrmMemStream_encode (reg base : X86Reg) (disp : BitVec 32) (rest : List (BitVec 8)) :
    decodeModrmMemStream (reg.getMsbD 0) (base.getMsbD 0) (encodeModrmMem reg base disp ++ rest) =
      some (reg, base, disp, rest) := by
  unfold encodeModrmMem
  by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
  · have hdisp0 : disp = 0#32 := by simp only [Bool.and_eq_true, beq_iff_eq] at h0; exact h0.1
    have hne5 : ((base.zeroExtend 8) &&& 7#8) ≠ 5#8 := by simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at h0; exact h0.2
    simp only [h0, ↓reduceIte, beq_iff_eq]
    have hmod0 :
        (if (0#8 = 1#8) then [disp.truncate 8]
         else if (0#8 = 2#8) then
           [disp.truncate 8, (disp >>> 8).truncate 8, (disp >>> 16).truncate 8, (disp >>> 24).truncate 8]
         else []) = [] := by simp
    rw [hmod0, List.append_nil, hdisp0]
    have hm1 : ((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 6 = 0#8 := by bv_decide
    have hm2 : ((((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
    have hm3 : (((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) &&& 7#8) = ((base.zeroExtend 8) &&& 7#8) := by bv_decide
    have h5 : (((base.zeroExtend 8) &&& 7#8) == 5#8) = false := beq_false_of_ne hne5
    have hreg : (if reg.getMsbD 0 then 8#4 else 0#4) ||| (((reg.zeroExtend 8) &&& 7#8).truncate 4) = reg := by bv_decide
    have hbase : (if base.getMsbD 0 then 8#4 else 0#4) ||| (((base.zeroExtend 8) &&& 7#8).truncate 4) = base := by bv_decide
    simp only [List.cons_append, List.nil_append, decodeModrmMemStream, hm1, hm2, hm3, h5, Bool.and_false]
    by_cases h4 : ((base.zeroExtend 8) &&& 7#8) = 4#8
    · simp [h4]; constructor <;> bv_decide
    · simp [beq_false_of_ne h4]; constructor <;> bv_decide
  · by_cases h1 : fitsI8 disp = true
    · have hsext : (disp.truncate 8).signExtend 32 = disp := by simpa [fitsI8, beq_iff_eq] using h1
      simp only [h0, h1, Bool.false_eq_true, ↓reduceIte]
      have hm1 : ((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 6 = 1#8 := by bv_decide
      have hm2 : ((((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
      have hm3 : (((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) &&& 7#8) = ((base.zeroExtend 8) &&& 7#8) := by bv_decide
      simp only [List.append_assoc, List.cons_append, List.nil_append, decodeModrmMemStream, hm1, hm2, hm3]
      by_cases h4 : ((base.zeroExtend 8) &&& 7#8) = 4#8
      · simp [h4, hsext]; constructor <;> bv_decide
      · simp [beq_false_of_ne h4, hsext]; constructor <;> bv_decide
    · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte]
      have hm1 : ((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 6 = 2#8 := by bv_decide
      have hm2 : ((((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
      have hm3 : (((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) &&& 7#8) = ((base.zeroExtend 8) &&& 7#8) := by bv_decide
      have htake : takeU32 (disp.truncate 8 :: (disp >>> 8).truncate 8 :: (disp >>> 16).truncate 8 :: (disp >>> 24).truncate 8 :: rest) = some (disp, rest) := by
        simpa [leBytes32] using takeU32_leBytes32 disp rest
      simp only [List.append_assoc, List.cons_append, List.nil_append, decodeModrmMemStream, hm1, hm2, hm3]
      by_cases h4 : ((base.zeroExtend 8) &&& 7#8) = 4#8
      · simp [h4, htake]; constructor <;> bv_decide
      · simp [beq_false_of_ne h4, htake]; constructor <;> bv_decide

/-- Precondition for valid `X86Insn` emitted by `fd_recomp_x86.c` (namely `leaSib` never uses `RSP` as index). -/
def X86Insn.WellFormed : X86Insn → Prop
  | .leaSib _ _ idx _ _ => idx ≠ X86_RSP
  | .stImm .b1 _ _ imm  => (imm.truncate 8).zeroExtend 32 = imm
  | .stImm .b2 _ _ imm  => (imm.truncate 16).zeroExtend 32 = imm
  | _                   => True

private theorem decodeModrmSibStream_encode (reg base idx : X86Reg) (scale : BitVec 2) (disp : BitVec 32)
    (rest : List (BitVec 8)) :
    decodeModrmSibStream (reg.getMsbD 0) (idx.getMsbD 0) (base.getMsbD 0)
      (encodeModrmSib reg base idx scale disp ++ rest) =
      some (reg, base, idx, scale, disp, rest) := by
  unfold encodeModrmSib
  dsimp only []
  have hsc : (((scale.zeroExtend 8 <<< 6) ||| (((idx.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 6).truncate 2 = scale := by bv_decide
  have hsidx : ((((scale.zeroExtend 8 <<< 6) ||| (((idx.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) >>> 3) &&& 7#8) = ((idx.zeroExtend 8) &&& 7#8) := by bv_decide
  have hsbase : (((scale.zeroExtend 8 <<< 6) ||| (((idx.zeroExtend 8) &&& 7#8) <<< 3) ||| ((base.zeroExtend 8) &&& 7#8)) &&& 7#8) = ((base.zeroExtend 8) &&& 7#8) := by bv_decide
  by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
  · have hdisp0 : disp = 0#32 := by simp only [Bool.and_eq_true, beq_iff_eq] at h0; exact h0.1
    have hne5 : ((base.zeroExtend 8) &&& 7#8) ≠ 5#8 := by simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at h0; exact h0.2
    have h5 : (((base.zeroExtend 8) &&& 7#8) == 5#8) = false := beq_false_of_ne hne5
    have hm1 : ((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 6 = 0#8 := by bv_decide
    have hm2 : ((((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
    have hm3 : (((0#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) &&& 7#8) = 4#8 := by bv_decide
    simp only [h0, ↓reduceIte]
    rw [hdisp0]
    simp only [List.cons_append, List.nil_append, decodeModrmSibStream, hm1, hm2, hm3, hsc, hsidx, hsbase, h5, Bool.and_false]
    simp
    exact ⟨by bv_decide, by bv_decide, by bv_decide⟩
  · by_cases h1 : fitsI8 disp = true
    · have hsext : (disp.truncate 8).signExtend 32 = disp := by simpa [fitsI8, beq_iff_eq] using h1
      have hm1 : ((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 6 = 1#8 := by bv_decide
      have hm2 : ((((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
      have hm3 : (((1#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) &&& 7#8) = 4#8 := by bv_decide
      simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append, List.nil_append]
      simp only [decodeModrmSibStream, hm1, hm2, hm3, hsc, hsidx, hsbase]
      simp [hsext]
      exact ⟨by bv_decide, by bv_decide, by bv_decide⟩
    · have hm1 : ((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 6 = 2#8 := by bv_decide
      have hm2 : ((((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) >>> 3) &&& 7#8) = ((reg.zeroExtend 8) &&& 7#8) := by bv_decide
      have hm3 : (((2#8 <<< 6) ||| (((reg.zeroExtend 8) &&& 7#8) <<< 3) ||| 4#8) &&& 7#8) = 4#8 := by bv_decide
      have htake := takeU32_leBytes32 disp rest
      simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append, List.nil_append]
      simp only [decodeModrmSibStream, hm1, hm2, hm3, hsc, hsidx, hsbase]
      simp [htake]
      exact ⟨by bv_decide, by bv_decide, by bv_decide⟩

private theorem rex_bits (w : Bool) (reg idx rm : X86Reg) :
    let rex : BitVec 8 := 0x40#8 ||| (if w then 8#8 else 0#8) |||
                          (if reg.getMsbD 0 then 4#8 else 0#8) |||
                          (if idx.getMsbD 0 then 2#8 else 0#8) |||
                          (if rm.getMsbD 0 then 1#8 else 0#8)
    (rex &&& 0xF0#8) = 0x40#8 ∧
    ((rex &&& 8#8) != 0#8) = w ∧
    ((rex &&& 4#8) != 0#8) = reg.getMsbD 0 ∧
    ((rex &&& 2#8) != 0#8) = idx.getMsbD 0 ∧
    ((rex &&& 1#8) != 0#8) = rm.getMsbD 0 ∧
    rex ≠ 0x66#8 := by
  cases w <;> bv_decide

private theorem rex_eq_40_implies (w : Bool) (reg idx rm : X86Reg)
    (h : (0x40#8 ||| (if w then 8#8 else 0#8) |||
          (if reg.getMsbD 0 then 4#8 else 0#8) |||
          (if idx.getMsbD 0 then 2#8 else 0#8) |||
          (if rm.getMsbD 0 then 1#8 else 0#8)) = 0x40#8) :
    w = false ∧ reg.getMsbD 0 = false ∧ idx.getMsbD 0 = false ∧ rm.getMsbD 0 = false := by
  cases w <;> (revert h; bv_decide)

/-- Helper: parsing optional REX prefix after `emitRex` recovers `(w, reg.msb, idx.msb, rm.msb)`
    whenever the first opcode byte is not `0x66` and not in `0x40..0x4F`. -/
private theorem parse_emitRex (w : Bool) (reg idx rm : X86Reg) (force : Bool)
    (op : BitVec 8) (rest : List (BitVec 8))
    (hop66 : op ≠ 0x66#8) (hopRex : (op &&& 0xF0#8) ≠ 0x40#8) :
    let bs := emitRex w reg idx rm force ++ op :: rest
    (match bs with | 0x66#8 :: tl => (true, tl) | _ => (false, bs)) = (false, bs) ∧
    (match bs with
     | b :: tl =>
         if (b &&& 0xF0#8) == 0x40#8 then
           (true, (b &&& 8#8) != 0#8, (b &&& 4#8) != 0#8, (b &&& 2#8) != 0#8, (b &&& 1#8) != 0#8, tl)
         else (false, false, false, false, false, bs)
     | [] => (false, false, false, false, false, [])) =
      (force || (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                 (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8,
       w, reg.getMsbD 0, idx.getMsbD 0, rm.getMsbD 0, op :: rest) := by
  unfold emitRex
  have hrb := rex_bits w reg idx rm
  by_cases hf : (force || (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                 (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8) = true
  · simp only [hf, ↓reduceIte, List.cons_append, List.nil_append]
    constructor
    · split
      · rename_i heq; injection heq with h66; exact absurd h66 hrb.2.2.2.2.2
      · rfl
    · simp only [hrb.1, beq_self_eq_true, ↓reduceIte, hrb.2.1, hrb.2.2.1, hrb.2.2.2.1, hrb.2.2.2.2.1]
  · simp only [hf, Bool.false_eq_true, ↓reduceIte, List.nil_append]
    have h40 : (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) = 0x40#8 := by
      simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or, Decidable.not_not] at hf
      exact hf.2
    have hzero := rex_eq_40_implies w reg idx rm h40
    constructor
    · split
      · rename_i heq; injection heq with h66; exact absurd h66 hop66
      · rfl
    · simp only [beq_false_of_ne hopRex, Bool.false_eq_true, ↓reduceIte,
                 hzero.1, hzero.2.1, hzero.2.2.1, hzero.2.2.2]

private theorem parse_emitRex_after66 (w : Bool) (reg idx rm : X86Reg) (force : Bool)
    (op : BitVec 8) (rest : List (BitVec 8))
    (hopRex : (op &&& 0xF0#8) ≠ 0x40#8) :
    let bs := emitRex w reg idx rm force ++ op :: rest
    (match bs with
     | b :: tl =>
         if (b &&& 0xF0#8) == 0x40#8 then
           (true, (b &&& 8#8) != 0#8, (b &&& 4#8) != 0#8, (b &&& 2#8) != 0#8, (b &&& 1#8) != 0#8, tl)
         else (false, false, false, false, false, bs)
     | [] => (false, false, false, false, false, [])) =
      (force || (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                 (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8,
       w, reg.getMsbD 0, idx.getMsbD 0, rm.getMsbD 0, op :: rest) := by
  unfold emitRex
  have hrb := rex_bits w reg idx rm
  by_cases hf : (force || (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                 (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) != 0x40#8) = true
  · simp only [hf, ↓reduceIte, List.cons_append, List.nil_append,
               hrb.1, beq_self_eq_true, hrb.2.1, hrb.2.2.1, hrb.2.2.2.1, hrb.2.2.2.2.1]
  · simp only [hf, Bool.false_eq_true, ↓reduceIte, List.nil_append]
    have h40 : (0x40#8 ||| (if w then 8#8 else 0#8) ||| (if reg.getMsbD 0 then 4#8 else 0#8) |||
                (if idx.getMsbD 0 then 2#8 else 0#8) ||| (if rm.getMsbD 0 then 1#8 else 0#8)) = 0x40#8 := by
      simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or, Decidable.not_not] at hf
      exact hf.2
    have hzero := rex_eq_40_implies w reg idx rm h40
    simp only [beq_false_of_ne hopRex, Bool.false_eq_true, ↓reduceIte,
               hzero.1, hzero.2.1, hzero.2.2.1, hzero.2.2.2]

private theorem modrm_mem_not_reg (reg base : X86Reg) (disp : BitVec 32) :
    match encodeModrmMem reg base disp with
    | modrm :: _ => modrm >>> 6 ≠ 3#8
    | [] => False := by
  unfold encodeModrmMem
  by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
  · simp only [h0, ↓reduceIte, List.cons_append]; bv_decide
  · by_cases h1 : fitsI8 disp = true
    · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide
    · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide

private theorem bv4_cases {P : BitVec 4 → Prop}
    (h0 : P 0#4) (h1 : P 1#4) (h2 : P 2#4) (h3 : P 3#4)
    (h4 : P 4#4) (h5 : P 5#4) (h6 : P 6#4) (h7 : P 7#4)
    (h8 : P 8#4) (h9 : P 9#4) (h10 : P 10#4) (h11 : P 11#4)
    (h12 : P 12#4) (h13 : P 13#4) (h14 : P 14#4) (h15 : P 15#4) :
    ∀ x : BitVec 4, P x := by
  intro ⟨⟨v, hv⟩⟩
  match v, hv with
  | 0, _ => exact h0 | 1, _ => exact h1 | 2, _ => exact h2 | 3, _ => exact h3
  | 4, _ => exact h4 | 5, _ => exact h5 | 6, _ => exact h6 | 7, _ => exact h7
  | 8, _ => exact h8 | 9, _ => exact h9 | 10, _ => exact h10 | 11, _ => exact h11
  | 12, _ => exact h12 | 13, _ => exact h13 | 14, _ => exact h14 | 15, _ => exact h15
  | _ + 16, hv => omega

private theorem decode_movRI32_rt (dst : X86Reg) (imm : BitVec 32) (rest : List (BitVec 8)) :
    decodeInsn (encodeInsn (.movRI32 dst imm) ++ rest) = some (.movRI32 dst imm, rest) := by
  revert dst
  refine bv4_cases ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ <;>
    (unfold encodeInsn decodeInsn emitRex; simp [takeU32_leBytes32])

private theorem decode_movRI64_rt (dst : X86Reg) (imm : BitVec 64) (rest : List (BitVec 8)) :
    decodeInsn (encodeInsn (.movRI64 dst imm) ++ rest) = some (.movRI64 dst imm, rest) := by
  revert dst
  refine bv4_cases ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ <;>
    (unfold encodeInsn decodeInsn emitRex; simp [takeU64_leBytes64])

private theorem decode_bswap_rt (w64 : Bool) (dst : X86Reg) (rest : List (BitVec 8)) :
    decodeInsn (encodeInsn (.bswap w64 dst) ++ rest) = some (.bswap w64 dst, rest) := by
  revert dst
  refine bv4_cases ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ ?_ <;>
    (cases w64 <;> unfold encodeInsn decodeInsn emitRex <;> simp)

set_option maxHeartbeats 800000 in
/-- MASTER x86_64 BINARY ROUNDTRIP THEOREM:
    For EVERY well-formed x86_64 instruction `i` emitted by `fd_recomp_x86.c` and ANY trailing
    machine-code bytes `rest`, the independent architectural decoder `decodeInsn` parses
    `encodeInsn i ++ rest` back to the EXACT instruction `i` and trailing `rest`! -/
theorem decodeInsn_encodeInsn_append (i : X86Insn) (hwf : i.WellFormed) (rest : List (BitVec 8)) :
    decodeInsn (encodeInsn i ++ rest) = some (i, rest) := by
  cases i with
  | movRR w64 dst src =>
      unfold encodeInsn decodeInsn
      rw [List.append_assoc, List.cons_append, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 src 0#4 dst false 0x89#8 (emitModrmRR src dst :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hm : emitModrmRR src dst >>> 6 = 3#8 := by unfold emitModrmRR; bv_decide
      simp [hm, regFromModrm_emit]
  | movsxd dst src =>
      unfold encodeInsn decodeInsn
      rw [List.append_assoc, List.cons_append, List.cons_append, List.nil_append]
      have hp := parse_emitRex true dst 0#4 src false 0x63#8 (emitModrmRR dst src :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [regFromModrm_emit]
  | movzx16 dst src =>
      unfold encodeInsn decodeInsn
      rw [List.append_assoc, List.cons_append, List.cons_append, List.cons_append, List.nil_append]
      have hp := parse_emitRex false dst 0#4 src false 0x0F#8 (0xB7#8 :: emitModrmRR dst src :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hm : emitModrmRR dst src >>> 6 = 3#8 := by unfold emitModrmRR; bv_decide
      simp [hm, regFromModrm_emit]
  | movRI32 dst imm => exact decode_movRI32_rt dst imm rest
  | movRI64S dst imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex true 0#4 0#4 dst false 0xC7#8 (emitModrmRRCode 0#8 dst :: (leBytes32 imm ++ rest)) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hm : emitModrmRRCode 0#8 dst >>> 6 = 3#8 := by unfold emitModrmRRCode; bv_decide
      simp [hm, extFromModrm_emit 0#8 dst (by decide), takeU32_leBytes32]
  | movRI64 dst imm => exact decode_movRI64_rt dst imm rest
  | aluRR w64 ext dst src =>
      cases ext with
      | add =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((0#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
      | or =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((1#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
      | and =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((4#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
      | sub =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((5#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
      | xor =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((6#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
      | cmp =>
          unfold encodeInsn decodeInsn AluExt.toCode
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex w64 src 0#4 dst false ((7#8 <<< 3) ||| 0x01#8) (emitModrmRR src dst :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]; simp [AluExt.ofCode, regFromModrm_emit]
  | aluRI8 w64 ext dst imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 dst false 0x83#8 (emitModrmRRCode ext.toCode dst :: imm :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hc : ext.toCode ≤ 7#8 := by cases ext <;> decide
      simp [extFromModrm_emit _ dst hc, AluExt.ofCode_toCode]
  | aluRI32 w64 ext dst imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 dst false 0x81#8 (emitModrmRRCode ext.toCode dst :: (leBytes32 imm ++ rest)) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hc : ext.toCode ≤ 7#8 := by cases ext <;> decide
      simp [extFromModrm_emit _ dst hc, AluExt.ofCode_toCode, takeU32_leBytes32]
  | testRR w64 a b =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 b 0#4 a false 0x85#8 (emitModrmRR b a :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [regFromModrm_emit]
  | testRI32 w64 a imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 a false 0xF7#8 (emitModrmRRCode 0#8 a :: (leBytes32 imm ++ rest)) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [extFromModrm_emit 0#8 a (by decide), takeU32_leBytes32]
  | imulRR w64 dst src =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 dst 0#4 src false 0x0F#8 (0xAF#8 :: emitModrmRR dst src :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [regFromModrm_emit]
  | imulRRI8 w64 dst src imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 dst 0#4 src false 0x6B#8 (emitModrmRR dst src :: imm :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [regFromModrm_emit]
  | imulRRI32 w64 dst src imm =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 dst 0#4 src false 0x69#8 (emitModrmRR dst src :: (leBytes32 imm ++ rest)) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [regFromModrm_emit, takeU32_leBytes32]
  | mulR w64 src =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 src false 0xF7#8 (emitModrmRRCode 4#8 src :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [extFromModrm_emit 4#8 src (by decide)]
  | divR w64 src =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 src false 0xF7#8 (emitModrmRRCode 6#8 src :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [extFromModrm_emit 6#8 src (by decide)]
  | negR w64 r =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 r false 0xF7#8 (emitModrmRRCode 3#8 r :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      simp [extFromModrm_emit 3#8 r (by decide)]
  | shiftR1 w64 ext dst =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 dst false 0xD1#8 (emitModrmRRCode ext.toCode dst :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hc : ext.toCode ≤ 7#8 := by cases ext <;> decide
      simp [extFromModrm_emit _ dst hc, ShiftExt.ofCode_toCode]
  | shiftRI w64 ext dst cnt =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 dst false 0xC1#8 (emitModrmRRCode ext.toCode dst :: cnt :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hc : ext.toCode ≤ 7#8 := by cases ext <;> decide
      have hne0 : ext.toCode ≠ 0#8 := by cases ext <;> decide
      simp [extFromModrm_emit _ dst hc, hne0, ShiftExt.ofCode_toCode]
  | shiftCL w64 ext dst =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex w64 0#4 0#4 dst false 0xD3#8 (emitModrmRRCode ext.toCode dst :: rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hc : ext.toCode ≤ 7#8 := by cases ext <;> decide
      simp [extFromModrm_emit _ dst hc, ShiftExt.ofCode_toCode]
  | rol16I dst cnt =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex_after66 false 0#4 0#4 dst false 0xC1#8 (emitModrmRRCode 0#8 dst :: cnt :: rest) (by decide)
      simp only [hp]
      simp [extFromModrm_emit 0#8 dst (by decide)]
  | bswap w64 dst => exact decode_bswap_rt w64 dst rest
  | leaDisp dst base disp =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex true dst 0#4 base false 0x8D#8 (encodeModrmMem dst base disp ++ rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hdm := decodeModrmMemStream_encode dst base disp rest
      by_cases h4 : ((base.zeroExtend 8) &&& 7#8) = 4#8
      · -- base is RSP or R12 -> SIB byte 0x24 -> decodes as scale=0, idx=4 -> leaDisp!
        have heq : encodeModrmMem dst base disp = encodeModrmSib dst base 4#4 0#2 disp := by
          unfold encodeModrmMem encodeModrmSib leBytes32
          simp only [h4, beq_self_eq_true, ↓reduceIte]
          by_cases h0 : (disp == 0#32 && (4#8 != 5#8)) = true
          · simp [h0]
          · by_cases h1 : fitsI8 disp = true
            · simp [h0, h1]
            · simp [h0, h1]
        rw [heq]
        have hsib := decodeModrmSibStream_encode dst base 4#4 0#2 disp rest
        have hidx0 : (4#4 : X86Reg).getMsbD 0 = false := by decide
        have hzero : (0#4 : X86Reg).getMsbD 0 = false := by decide
        rw [hidx0] at hsib
        rw [hzero]
        have hm4 : match encodeModrmSib dst base 4#4 0#2 disp ++ rest with
          | modrm :: _ => (modrm &&& 7#8) = 4#8
          | [] => False := by
          unfold encodeModrmSib
          by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
          · simp only [h0, ↓reduceIte, List.cons_append]; bv_decide
          · by_cases h1 : fitsI8 disp = true
            · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide
            · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide
        cases hmem : encodeModrmSib dst base 4#4 0#2 disp ++ rest with
        | nil => rw [hmem] at hm4; exact False.elim hm4
        | cons modrm tl =>
            rw [hmem] at hm4 hsib
            simp [hm4, hsib]
      · -- base is not RSP/R12 -> rmLo != 4 -> decodeModrmMemStream!
        have hmne4 : match encodeModrmMem dst base disp ++ rest with
          | modrm :: _ => (modrm &&& 7#8) ≠ 4#8
          | [] => False := by
          unfold encodeModrmMem
          by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
          · simp only [h0, ↓reduceIte, List.append_assoc, List.cons_append]
            intro heq; apply h4; revert heq; bv_decide
          · by_cases h1 : fitsI8 disp = true
            · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.append_assoc, List.cons_append]
              intro heq; apply h4; revert heq; bv_decide
            · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.append_assoc, List.cons_append]
              intro heq; apply h4; revert heq; bv_decide
        cases hmem : encodeModrmMem dst base disp ++ rest with
        | nil => rw [hmem] at hmne4; exact False.elim hmne4
        | cons modrm tl =>
            rw [hmem] at hmne4 hdm
            simp [beq_false_of_ne hmne4, hdm]
  | leaSib dst base idx scale disp =>
      unfold encodeInsn decodeInsn
      simp only [List.append_assoc, List.cons_append, List.nil_append]
      have hp := parse_emitRex true dst idx base false 0x8D#8 (encodeModrmSib dst base idx scale disp ++ rest) (by decide) (by decide)
      simp only [hp.1, hp.2]
      have hsib := decodeModrmSibStream_encode dst base idx scale disp rest
      have hne4 : idx ≠ 4#4 := hwf
      have hm4 : match encodeModrmSib dst base idx scale disp ++ rest with
        | modrm :: _ => (modrm &&& 7#8) = 4#8
        | [] => False := by
        unfold encodeModrmSib
        by_cases h0 : (disp == 0#32 && ((base.zeroExtend 8) &&& 7#8) != 5#8) = true
        · simp only [h0, ↓reduceIte, List.cons_append]; bv_decide
        · by_cases h1 : fitsI8 disp = true
          · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide
          · simp only [h0, h1, Bool.false_eq_true, ↓reduceIte, List.cons_append]; bv_decide
      cases hmem : encodeModrmSib dst base idx scale disp ++ rest with
      | nil => rw [hmem] at hm4; exact False.elim hm4
      | cons modrm tl =>
          rw [hmem] at hm4 hsib
          simp [hm4, hsib, beq_false_of_ne hne4]
  | ldMem sz dst base disp =>
      cases sz with
      | b1 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false dst 0#4 base false 0x0F#8 (0xB6#8 :: (encodeModrmMem dst base disp ++ rest)) (by decide) (by decide)
          simp only [hp.1, hp.2]
          simp [decodeModrmMemStream_encode]
      | b2 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false dst 0#4 base false 0x0F#8 (0xB7#8 :: (encodeModrmMem dst base disp ++ rest)) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode dst base disp rest
          have hnr := modrm_mem_not_reg dst base disp
          cases hmem : encodeModrmMem dst base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm]
      | b4 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false dst 0#4 base false 0x8B#8 (encodeModrmMem dst base disp ++ rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          simp [decodeModrmMemStream_encode]
      | b8 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex true dst 0#4 base false 0x8B#8 (encodeModrmMem dst base disp ++ rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          simp [decodeModrmMemStream_encode]
  | stMem sz base disp src =>
      cases sz with
      | b1 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false src 0#4 base (decide (src ≥ 4#4)) 0x88#8 (encodeModrmMem src base disp ++ rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode src base disp rest
          simp only [hdm]
          by_cases hge : src ≥ 4#4
          · simp [hge]
          · simp [hge]
      | b2 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex_after66 false src 0#4 base false 0x89#8 (encodeModrmMem src base disp ++ rest) (by decide)
          simp only [hp]
          have hdm := decodeModrmMemStream_encode src base disp rest
          have hnr := modrm_mem_not_reg src base disp
          cases hmem : encodeModrmMem src base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm]
      | b4 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false src 0#4 base false 0x89#8 (encodeModrmMem src base disp ++ rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode src base disp rest
          have hnr := modrm_mem_not_reg src base disp
          cases hmem : encodeModrmMem src base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm]
      | b8 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex true src 0#4 base false 0x89#8 (encodeModrmMem src base disp ++ rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode src base disp rest
          have hnr := modrm_mem_not_reg src base disp
          cases hmem : encodeModrmMem src base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm]
  | stImm sz base disp imm =>
      cases sz with
      | b1 =>
          unfold X86Insn.WellFormed at hwf
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false 0#4 0#4 base false 0xC6#8 (encodeModrmMem 0#4 base disp ++ imm.truncate 8 :: rest) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode 0#4 base disp (imm.truncate 8 :: rest)
          have h0 : (0#4 : X86Reg).getMsbD 0 = false := by decide
          rw [h0] at hdm
          simp only [hdm, hwf]
          rfl
      | b2 =>
          unfold X86Insn.WellFormed at hwf
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex_after66 false 0#4 0#4 base false 0xC7#8 (encodeModrmMem 0#4 base disp ++ (leBytes16 (imm.truncate 16) ++ rest)) (by decide)
          simp only [hp]
          have hdm := decodeModrmMemStream_encode 0#4 base disp (leBytes16 (imm.truncate 16) ++ rest)
          have h0 : (0#4 : X86Reg).getMsbD 0 = false := by decide
          rw [h0] at hdm
          have hnr := modrm_mem_not_reg 0#4 base disp
          cases hmem : encodeModrmMem 0#4 base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp only [beq_false_of_ne hnr, Bool.false_eq_true, ↓reduceIte, hdm, takeU16_leBytes16, hwf]
              rfl
      | b4 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex false 0#4 0#4 base false 0xC7#8 (encodeModrmMem 0#4 base disp ++ (leBytes32 imm ++ rest)) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode 0#4 base disp (leBytes32 imm ++ rest)
          have h0 : (0#4 : X86Reg).getMsbD 0 = false := by decide
          rw [h0] at hdm
          have hnr := modrm_mem_not_reg 0#4 base disp
          cases hmem : encodeModrmMem 0#4 base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm, takeU32_leBytes32]
      | b8 =>
          unfold encodeInsn decodeInsn
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          have hp := parse_emitRex true 0#4 0#4 base false 0xC7#8 (encodeModrmMem 0#4 base disp ++ (leBytes32 imm ++ rest)) (by decide) (by decide)
          simp only [hp.1, hp.2]
          have hdm := decodeModrmMemStream_encode 0#4 base disp (leBytes32 imm ++ rest)
          have h0 : (0#4 : X86Reg).getMsbD 0 = false := by decide
          rw [h0] at hdm
          have hnr := modrm_mem_not_reg 0#4 base disp
          cases hmem : encodeModrmMem 0#4 base disp with
          | nil => rw [hmem] at hnr; exact False.elim hnr
          | cons modrm tl =>
              rw [hmem] at hnr hdm
              simp only [List.cons_append] at hdm ⊢
              simp [beq_false_of_ne hnr, hdm, takeU32_leBytes32]
  | jccRel32 cc rel =>
      unfold encodeInsn decodeInsn
      simp only [List.cons_append, List.nil_append]
      cases cc <;> simp [X86CC.toByte, X86CC.ofByte, takeU32_leBytes32]
  | jmpRel32 rel =>
      unfold encodeInsn decodeInsn
      simp only [List.cons_append, List.nil_append]
      simp [takeU32_leBytes32]

private theorem encodeInsn_length_pos (i : X86Insn) : 0 < (encodeInsn i).length := by
  cases i with
  | ldMem sz _ _ _ | stMem sz _ _ _ | stImm sz _ _ _ =>
      cases sz <;> simp [encodeInsn] <;> omega
  | _ => simp [encodeInsn] <;> omega

/-- BYTE-STREAM EXECUTION THEOREM:
    Executing the raw encoded machine-code bytes `encodeInsns is` via the independent
    architectural x86_64 decoder `decodeInsn` is 100% identical to executing `execInsns is`! -/
theorem execBytes_encodeInsns (is : List X86Insn) (hwf : ∀ i ∈ is, i.WellFormed) (st : X86State) :
    execBytes (encodeInsns is) st = execInsns is st := by
  unfold execBytes
  suffices ∀ fuel, (encodeInsns is).length ≤ fuel →
      execBytesFuel fuel (encodeInsns is) st = execInsns is st from
    this _ (Nat.le_refl _)
  induction is generalizing st with
  | nil =>
      intro fuel _
      cases fuel <;> rfl
  | cons i rest ih =>
      intro fuel hlen
      simp only [encodeInsns_cons] at hlen ⊢
      have hpos : 0 < (encodeInsn i).length := encodeInsn_length_pos i
      have hlen_app : (encodeInsn i ++ encodeInsns rest).length =
          (encodeInsn i).length + (encodeInsns rest).length := List.length_append
      cases fuel with
      | zero => rw [hlen_app] at hlen; omega
      | succ f =>
          cases hne : encodeInsn i ++ encodeInsns rest with
          | nil =>
              have hlen0 := congrArg List.length hne
              simp only [List.length_nil] at hlen0
              rw [hlen_app] at hlen0; omega
          | cons b bs =>
              simp only [execBytesFuel]
              rw [← hne, decodeInsn_encodeInsn_append i (hwf i (by simp)) (encodeInsns rest)]
              simp only [execInsns]
              cases execInsn i st with
              | none => rfl
              | some st' =>
                  have hrest_le : (encodeInsns rest).length ≤ f := by
                    rw [hlen_app] at hlen; omega
                  exact ih (fun x hx => hwf x (by simp [hx])) st' f hrest_le

end SbpfRecomp
