#!/usr/bin/env python3
"""
extract_llvm_ir.py — Reproducible Clang LLVM-IR -> Lean 4 extractor for SbpfRecompVerify.

Compiles llvm_extract_harness.c (which #includes the ACTUAL production C files:
  fd_recomp_ir.h, fd_recomp_idiv.h, fd_recomp_x86.h,
  fd_recomp_frontend.c, fd_recomp_x86.c)
with Clang (-O1 -fno-jump-tables -fno-vectorize -fno-slp-vectorize -mllvm -inline-threshold=10000 -S -emit-llvm)
and lifts every @wrap_* LLVM-IR function directly into strongly-typed Lean 4
definitions calling SbpfRecomp.Llvm primitives (SbpfRecompVerify/LlvmSsa.lean).

Usage:
  python3 extract_llvm_ir.py          # regenerate SbpfRecompVerify/LlvmIrExtracted.lean
  python3 extract_llvm_ir.py --check  # fail non-zero if LlvmIrExtracted.lean is out of sync with C!
"""

import os
import re
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT  = os.path.abspath(os.path.join(SCRIPT_DIR, "../../../../../.."))
HARNESS_C  = os.path.join(SCRIPT_DIR, "llvm_extract_harness.c")
OUT_LEAN   = os.path.join(SCRIPT_DIR, "SbpfRecompVerify", "LlvmIrExtracted.lean")

CLANG_CMD = [
    "clang",
    f"-I{REPO_ROOT}",
    "-O1",
    "-fno-jump-tables",
    "-fno-vectorize",
    "-fno-slp-vectorize",
    "-mllvm", "-inline-threshold=10000",
    "-S", "-emit-llvm",
    HARNESS_C,
]

BINOP_MAP = {
    "add": "llvmAdd", "sub": "llvmSub", "mul": "llvmMul",
    "udiv": "llvmUdiv", "urem": "llvmUrem",
    "and": "llvmAnd", "or": "llvmOr", "xor": "llvmXor",
    "shl": "llvmShl", "lshr": "llvmLshr", "ashr": "llvmAshr",
}

ICMP_MAP = {
    "eq": "llvmIcmpEq", "ne": "llvmIcmpNe",
    "ugt": "llvmIcmpUgt", "uge": "llvmIcmpUge",
    "ult": "llvmIcmpUlt", "ule": "llvmIcmpUle",
    "sgt": "llvmIcmpSgt", "sge": "llvmIcmpSge",
    "slt": "llvmIcmpSlt", "sle": "llvmIcmpSle",
}


def decode_llvm_c_bytes(s: str):
    """Decode LLVM c"..." constant byte string into list of ints [0..255]."""
    assert s.startswith('c"') and s.endswith('"')
    inner = s[2:-1]
    out = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\":
            out.append(int(inner[i + 1 : i + 3], 16))
            i += 3
        else:
            out.append(ord(inner[i]))
            i += 1
    return out


def parse_const_globals(ll_text: str):
    globals_map = {}
    for m in re.finditer(
        r'^@([\w.$]+)\s*=.*constant\s+\[(\d+)\s*x\s*i8\]\s*(c"[^"]*"|\[[^\]]*\])',
        ll_text,
        re.M,
    ):
        gname, cnt_s, init_s = m.group(1), m.group(2), m.group(3)
        if init_s.startswith('c"'):
            bs = decode_llvm_c_bytes(init_s)
        else:
            bs = [int(x) & 0xFF for x in re.findall(r"i8\s+(-?\d+)", init_s)]
        assert len(bs) == int(cnt_s), f"Global @{gname} length mismatch"
        globals_map[gname] = bs
    return globals_map


def lean_var(v: str) -> str:
    return "v_" + re.sub(r"[^A-Za-z0-9_]", "_", v.lstrip("%"))


def bv_lit(val_s: str, width: int) -> str:
    val_s = val_s.strip()
    if val_s == "true":
        return "1#1"
    if val_s == "false":
        return "0#1"
    if val_s in ("undef", "poison"):
        return f"0#{width}"
    n = int(val_s) & ((1 << width) - 1)
    return f"{n}#{width}"


def parse_type_width(ty: str) -> int:
    m = re.fullmatch(r"i(\d+)", ty.strip())
    if not m:
        raise ValueError(f"Unsupported integer type: {ty!r}")
    return int(m.group(1))


def operand_to_lean(op: str, width: int, env_vars: set):
    op = op.strip()
    if op.startswith("%"):
        lv = lean_var(op)
        env_vars.add(lv)
        return lv
    return bv_lit(op, width)


def strip_metadata(line: str) -> str:
    # Remove trailing !tbaa / !dbg / !range metadata and ; comments
    line = line.split(";")[0].strip()
    line = re.sub(r",\s*![\w.]+\s+!\d+", "", line)
    return line.strip()


def parse_function(name: str, ret_ty: str, params_str: str, body: str):
    ret_w = parse_type_width(ret_ty)
    params = []
    has_buf = False
    for idx, p in enumerate(params_str.split(",")):
        p = p.strip()
        if not p:
            continue
        toks = p.split()
        ty = toks[0]
        pname = toks[-1]
        assert pname.startswith("%"), f"Expected %param in {p!r}"
        if ty == "ptr":
            assert idx == 0, f"Only param 0 may be output byte-buffer ptr in {name}"
            has_buf = True
            params.append(("ptr", lean_var(pname), 64))
        else:
            params.append(("int", lean_var(pname), parse_type_width(ty)))

    entry_lbl = str(len(params))
    blocks = {}
    cur_lbl = entry_lbl
    blocks[cur_lbl] = {"phis": [], "insns": [], "term": None}

    lines = body.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        i += 1
        if not raw or raw.startswith(";"):
            continue
        mlbl = re.match(r"^([\w.-]+):(?:\s*;.*)?$", raw)
        if mlbl:
            cur_lbl = mlbl.group(1)
            blocks[cur_lbl] = {"phis": [], "insns": [], "term": None}
            continue
        clean = strip_metadata(raw)
        if not clean:
            continue
        # Multi-line switch statement
        if clean.startswith("switch "):
            sw_lines = [clean]
            while not sw_lines[-1].endswith("]"):
                nxt = strip_metadata(lines[i].strip())
                i += 1
                if nxt:
                    sw_lines.append(nxt)
            blocks[cur_lbl]["term"] = ("switch", "\n".join(sw_lines))
            continue
        if clean.startswith("br ") or clean.startswith("ret "):
            blocks[cur_lbl]["term"] = (clean.split()[0], clean)
            continue
        if "= phi " in clean:
            blocks[cur_lbl]["phis"].append(clean)
        else:
            blocks[cur_lbl]["insns"].append(clean)

    return {
        "name": name,
        "ret_w": ret_w,
        "params": params,
        "has_buf": has_buf,
        "entry_lbl": entry_lbl,
        "blocks": blocks,
    }


def parse_term_succs(term):
    kind, txt = term
    if kind == "ret":
        return []
    if kind == "br":
        return re.findall(r"label\s+%([\w.-]+)", txt)
    if kind == "switch":
        return list(dict.fromkeys(re.findall(r"label\s+%([\w.-]+)", txt)))
    raise ValueError(f"Unknown terminator: {term}")


def topo_sort_blocks(fn):
    entry = fn["entry_lbl"]
    blocks = fn["blocks"]
    visited = set()
    post = []

    def dfs(u, stack):
        if u in stack:
            raise ValueError(f"Cycle detected in {fn['name']} at block %{u}")
        if u in visited:
            return
        visited.add(u)
        stack.add(u)
        for v in parse_term_succs(blocks[u]["term"]):
            dfs(v, stack)
        stack.remove(u)
        post.append(u)

    dfs(entry, set())
    return post  # reverse-topological order (leaves first, entry last!)


def emit_lean_function(fn, globals_map) -> str:
    name = fn["name"]
    ret_w = fn["ret_w"]
    has_buf = fn["has_buf"]
    blocks = fn["blocks"]
    rev_topo = topo_sort_blocks(fn)

    # Track pointer definitions across the function:
    #   ptr_kind[v] = ("buf", offset_expr, used_vars)  OR  ("global", gname, idx_expr, used_vars)
    ptr_info = {}
    if has_buf:
        buf_param_v = fn["params"][0][1]
        ptr_info[buf_param_v] = ("buf", "0#64", set())

    # First pass: parse every block's phis, insns, term into structured IR + var types
    var_types = {}
    for pkind, pv, pw in fn["params"]:
        if pkind == "int":
            var_types[pv] = f"BitVec {pw}"

    parsed_blocks = {}
    for lbl in reversed(rev_topo):  # topological order so ptr_info propagates
        b = blocks[lbl]
        phis = []
        for pl in b["phis"]:
            m = re.match(r"^(%[\w.-]+)\s*=\s*phi\s+(i\d+)\s+(.*)$", pl)
            if not m:
                raise ValueError(f"Cannot parse phi in {name}: {pl}")
            dst = lean_var(m.group(1))
            w = parse_type_width(m.group(2))
            var_types[dst] = f"BitVec {w}"
            incomings = {}
            for im in re.finditer(r"\[\s*([^,\]]+),\s*%([\w.-]+)\s*\]", m.group(3)):
                incomings[im.group(2)] = im.group(1).strip()
            phis.append((dst, w, incomings))

        stmts = []
        used = set()
        defined = {dst for dst, _, _ in phis}

        for il in b["insns"]:
            # 1. Binary integer ops
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*(add|sub|mul|udiv|urem|and|or|xor|shl|lshr|ashr)"
                r"(?:\s+(?:nuw|nsw|exact|disjoint))*\s+(i\d+)\s+([^,]+),\s*(.+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                op = BINOP_MAP[m.group(2)]
                w = parse_type_width(m.group(3))
                a = operand_to_lean(m.group(4), w, used)
                b_op = operand_to_lean(m.group(5), w, used)
                var_types[dst] = f"BitVec {w}"
                defined.add(dst)
                stmts.append(("let", dst, f"BitVec {w}", f"{op} {a} {b_op}", il))
                continue

            # 2. Casts: zext / sext / trunc
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*(zext|sext|trunc)(?:\s+(?:nneg|nuw|nsw))*\s+(i\d+)\s+(\S+)\s+to\s+(i\d+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                ckind = m.group(2)
                w1 = parse_type_width(m.group(3))
                a = operand_to_lean(m.group(4), w1, used)
                w2 = parse_type_width(m.group(5))
                fn_c = {"zext": "llvmZext", "sext": "llvmSext", "trunc": "llvmTrunc"}[ckind]
                var_types[dst] = f"BitVec {w2}"
                defined.add(dst)
                stmts.append(("let", dst, f"BitVec {w2}", f"{fn_c} {w2} {a}", il))
                continue

            # 3. icmp
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*icmp\s+(eq|ne|ugt|uge|ult|ule|sgt|sge|slt|sle)\s+(i\d+)\s+([^,]+),\s*(.+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                pred = ICMP_MAP[m.group(2)]
                w = parse_type_width(m.group(3))
                a = operand_to_lean(m.group(4), w, used)
                b_op = operand_to_lean(m.group(5), w, used)
                var_types[dst] = "BitVec 1"
                defined.add(dst)
                stmts.append(("let", dst, "BitVec 1", f"{pred} {a} {b_op}", il))
                continue

            # 4. select
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*select\s+i1\s+([^,]+),\s*(i\d+)\s+([^,]+),\s*i\d+\s+(.+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                c = operand_to_lean(m.group(2), 1, used)
                w = parse_type_width(m.group(3))
                t = operand_to_lean(m.group(4), w, used)
                f = operand_to_lean(m.group(5), w, used)
                var_types[dst] = f"BitVec {w}"
                defined.add(dst)
                stmts.append(("let", dst, f"BitVec {w}", f"llvmSelect {c} {t} {f}", il))
                continue

            # 5. LLVM intrinsic calls
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*(?:tail\s+)?call\s+(?:noundef\s+)?(?:zeroext\s+)?(?:signext\s+)?(i\d+)\s+@([\w.$]+)\(([^)]*)\)",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                w = parse_type_width(m.group(2))
                callee = m.group(3)
                args_s = [a.strip() for a in m.group(4).split(",") if a.strip()]
                if callee in ("llvm.bswap.i16", "llvm.bswap.i32", "llvm.bswap.i64"):
                    aw = parse_type_width(args_s[0].split()[0])
                    av = operand_to_lean(args_s[0].split()[-1], aw, used)
                    expr = f"llvmBswap{aw} {av}"
                elif callee == "llvm.umax.i64":
                    a0 = operand_to_lean(args_s[0].split()[-1], 64, used)
                    a1 = operand_to_lean(args_s[1].split()[-1], 64, used)
                    expr = f"llvmUmax {a0} {a1}"
                elif callee == "llvm.umin.i64":
                    a0 = operand_to_lean(args_s[0].split()[-1], 64, used)
                    a1 = operand_to_lean(args_s[1].split()[-1], 64, used)
                    expr = f"llvmUmin {a0} {a1}"
                else:
                    raise ValueError(f"Unsupported call @{callee} in {name}: {il}")
                var_types[dst] = f"BitVec {w}"
                defined.add(dst)
                stmts.append(("let", dst, f"BitVec {w}", expr, il))
                continue

            # 6. getelementptr into byte buffer OR constant global table
            m = re.match(
                r"^(%[\w.-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+i8,\s*ptr\s+(%[\w.-]+),\s*i64\s+(.+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                base_v = lean_var(m.group(2))
                assert base_v in ptr_info and ptr_info[base_v][0] == "buf", f"Unknown GEP base {base_v} in {name}"
                base_off, base_used = ptr_info[base_v][1], set(ptr_info[base_v][2])
                idx_used = set()
                idx_e = operand_to_lean(m.group(3), 64, idx_used)
                off_e = idx_e if base_off == "0#64" else f"({base_off} + {idx_e})"
                ptr_info[dst] = ("buf", off_e, base_used | idx_used)
                continue

            m = re.match(
                r"^(%[\w.-]+)\s*=\s*getelementptr(?:\s+(?:inbounds|nuw|nusw))*\s+\[\d+\s*x\s*i8\],\s*ptr\s+@([\w.$]+),\s*i64\s+0,\s*i64\s+(.+)$",
                il,
            )
            if m:
                dst = lean_var(m.group(1))
                gname = m.group(2)
                idx_used = set()
                idx_e = operand_to_lean(m.group(3), 64, idx_used)
                ptr_info[dst] = ("global", gname, idx_e, idx_used)
                continue

            # 7. load i8 from constant global table
            m = re.match(r"^(%[\w.-]+)\s*=\s*load\s+i8,\s*ptr\s+(%[\w.-]+)", il)
            if m:
                dst = lean_var(m.group(1))
                pv = lean_var(m.group(2))
                assert pv in ptr_info and ptr_info[pv][0] == "global", f"Unsupported load ptr {pv} in {name}: {il}"
                _, gname, idx_e, idx_used = ptr_info[pv]
                used |= idx_used
                var_types[dst] = "BitVec 8"
                defined.add(dst)
                g_lean = "llvm_global_" + re.sub(r"[^A-Za-z0-9_]", "_", gname)
                stmts.append(("let", dst, "BitVec 8", f"llvmLoadConstByte {g_lean} {idx_e}", il))
                continue

            # 8. store i8/i16/i32/i64 into output byte buffer
            m = re.match(r"^store\s+(i\d+)\s+([^,]+),\s*ptr\s+(%[\w.-]+)", il)
            if m:
                w = parse_type_width(m.group(1))
                val_e = operand_to_lean(m.group(2), w, used)
                pv = lean_var(m.group(3))
                assert pv in ptr_info and ptr_info[pv][0] == "buf", f"Unsupported store ptr {pv} in {name}: {il}"
                _, off_e, off_used = ptr_info[pv]
                used |= off_used
                sfn = {8: "llvmStoreByte", 16: "llvmStoreU16", 32: "llvmStoreU32", 64: "llvmStoreU64"}[w]
                stmts.append(("store", sfn, off_e, val_e, il))
                continue

            raise ValueError(f"Unsupported LLVM instruction in {name} (block %{lbl}): {il}")

        # Parse terminator uses
        tkind, ttxt = b["term"]
        if tkind == "ret":
            m = re.match(r"^ret\s+(i\d+)\s+(.+)$", ttxt)
            assert m, f"Cannot parse ret: {ttxt}"
            rv = operand_to_lean(m.group(2), ret_w, used)
            term_parsed = ("ret", rv)
        elif tkind == "br":
            m1 = re.match(r"^br\s+label\s+%([\w.-]+)$", ttxt)
            m2 = re.match(r"^br\s+i1\s+([^,]+),\s*label\s+%([\w.-]+),\s*label\s+%([\w.-]+)$", ttxt)
            if m1:
                term_parsed = ("br_uncond", m1.group(1))
            elif m2:
                cond = operand_to_lean(m2.group(1), 1, used)
                term_parsed = ("br_cond", cond, m2.group(2), m2.group(3))
            else:
                raise ValueError(f"Cannot parse br: {ttxt}")
        elif tkind == "switch":
            m0 = re.match(r"^switch\s+(i\d+)\s+([^,]+),\s*label\s+%([\w.-]+)\s*\[", ttxt)
            assert m0, f"Cannot parse switch: {ttxt}"
            sw_w = parse_type_width(m0.group(1))
            sw_v = operand_to_lean(m0.group(2), sw_w, used)
            sw_def = m0.group(3)
            cases = [(bv_lit(cm.group(1), sw_w), cm.group(2)) for cm in re.finditer(r"i\d+\s+(-?\d+),\s*label\s+%([\w.-]+)", ttxt)]
            term_parsed = ("switch", sw_w, sw_v, sw_def, cases)
        else:
            raise ValueError(f"Unknown terminator: {b['term']}")

        parsed_blocks[lbl] = {
            "phis": phis,
            "stmts": stmts,
            "term": term_parsed,
            "used": used,
            "defined": defined,
        }

    # Compute exact live-in (free) non-phi variables for each block in reverse-topological order
    free_in = {}
    for lbl in rev_topo:
        pb = parsed_blocks[lbl]
        phi_names = {d for d, _, _ in pb["phis"]}
        succs = parse_term_succs(blocks[lbl]["term"])
        need = set(pb["used"])
        for sl in succs:
            # Add successor's free vars AND incoming phi values from this block
            need |= free_in[sl]
            for _, pw, inc in parsed_blocks[sl]["phis"]:
                assert lbl in inc, f"Missing phi incoming %{lbl} in block %{sl} of {name}"
                op = inc[lbl]
                if op.startswith("%"):
                    need.add(lean_var(op))
        free_in[lbl] = need - pb["defined"] - phi_names

    # Build call helper for jumping from block `from_lbl` to block `to_lbl`
    def make_jump(from_lbl, to_lbl):
        to_pb = parsed_blocks[to_lbl]
        args = []
        if has_buf:
            args.append("buf")
        for fv in sorted(free_in[to_lbl]):
            args.append(fv)
        for _, pw, inc in to_pb["phis"]:
            dummy = set()
            args.append(operand_to_lean(inc[from_lbl], pw, dummy))
        if not args:
            return f"bb_{re.sub(r'[^A-Za-z0-9_]', '_', to_lbl)}"
        return f"bb_{re.sub(r'[^A-Za-z0-9_]', '_', to_lbl)} " + " ".join(args)

    # Emit Lean function!
    sig_params = []
    if has_buf:
        sig_params.append("(buf : LlvmByteBuf)")
    for pkind, pv, pw in fn["params"]:
        if pkind == "int":
            sig_params.append(f"({pv} : BitVec {pw})")
    ret_type = f"BitVec {ret_w} × LlvmByteBuf" if has_buf else f"BitVec {ret_w}"

    out = []
    out.append(f"/-- Extracted directly from Clang LLVM IR of `@{name}` (`llvm_extract_harness.c`). -/")
    out.append(f"def llvm_{name} {' '.join(sig_params)} : {ret_type} :=")

    # Emit each non-entry block in reverse-topological order as a `let bb_X ... :=`
    for lbl in rev_topo:
        pb = parsed_blocks[lbl]
        is_entry = (lbl == fn["entry_lbl"])
        indent = "  " if is_entry else "    "
        if not is_entry:
            bname = "bb_" + re.sub(r"[^A-Za-z0-9_]", "_", lbl)
            bparams = []
            if has_buf:
                bparams.append("(buf : LlvmByteBuf)")
            for fv in sorted(free_in[lbl]):
                bparams.append(f"({fv} : {var_types[fv]})")
            for pdst, pw, _ in pb["phis"]:
                bparams.append(f"({pdst} : BitVec {pw})")
            p_str = (" " + " ".join(bparams)) if bparams else ""
            out.append(f"  let {bname}{p_str} : {ret_type} :=")
        for st in pb["stmts"]:
            if st[0] == "let":
                _, dst, ty, expr, il = st
                out.append(f"{indent}let {dst} : {ty} := {expr}")
            elif st[0] == "store":
                _, sfn, off_e, val_e, il = st
                out.append(f"{indent}let buf : LlvmByteBuf := {sfn} buf {off_e} {val_e}")
        t = pb["term"]
        if t[0] == "ret":
            rv = t[1]
            out.append(f"{indent}({rv}, buf)" if has_buf else f"{indent}{rv}")
        elif t[0] == "br_uncond":
            out.append(f"{indent}{make_jump(lbl, t[1])}")
        elif t[0] == "br_cond":
            _, cond, t_lbl, f_lbl = t
            out.append(f"{indent}if {cond} == 1#1 then {make_jump(lbl, t_lbl)} else {make_jump(lbl, f_lbl)}")
        elif t[0] == "switch":
            _, sw_w, sw_v, sw_def, cases = t
            cur = make_jump(lbl, sw_def)
            for lit, clbl in reversed(cases):
                cur = f"(if {sw_v} == {lit} then {make_jump(lbl, clbl)} else {cur})"
            out.append(f"{indent}{cur}")
    out.append("")
    return "\n".join(out)


def generate_lean() -> str:
    with tempfile.NamedTemporaryFile(suffix=".ll", delete=False) as tf:
        ll_path = tf.name
    try:
        subprocess.run(CLANG_CMD + ["-o", ll_path], check=True)
        ll_text = open(ll_path, "r", encoding="utf-8").read()
    finally:
        if os.path.exists(ll_path):
            os.unlink(ll_path)

    clang_ver = subprocess.check_output(["clang", "--version"]).decode().splitlines()[0].strip()
    globals_map = parse_const_globals(ll_text)

    # Strip Clang-21 parenthesized parameter/return attributes (captures(...), range(...)) on define headers
    ll_clean = re.sub(r"\b(?:captures|range|align|dereferenceable)\([^)]*\)", "", ll_text)

    fns = []
    for m in re.finditer(
        r"^define\s+[^\n]*?(i\d+)\s+@(wrap_\w+)\(([^)]*)\)[^{]*\{(.*?)^\}",
        ll_clean,
        re.M | re.S,
    ):
        ret_ty, name, params_str, body = m.group(1), m.group(2), m.group(3), m.group(4)
        fns.append(parse_function(name, ret_ty, params_str, body))

    if not fns:
        raise RuntimeError("No @wrap_* functions found in Clang LLVM IR!")

    lines = [
        "/-",
        "  LlvmIrExtracted.lean — AUTO-GENERATED from ACTUAL C code via Clang LLVM IR.",
        "  DO NOT EDIT MANUALLY! Regenerate or drift-check with:",
        "    python3 src/flamenco/vm/recomp/verify/lean/extract_llvm_ir.py [--check]",
        f"  Compiler: {clang_ver}",
        "  Sources:  fd_recomp_ir.h, fd_recomp_idiv.h, fd_recomp_x86.h,",
        "            fd_recomp_frontend.c, fd_recomp_x86.c (via llvm_extract_harness.c)",
        "-/",
        "",
        "import SbpfRecompVerify.LlvmSsa",
        "",
        "namespace SbpfRecomp.Llvm",
        "",
        "/-! ### Extracted Constant Global Byte Tables -/",
        "",
    ]

    for gname, bs in sorted(globals_map.items()):
        g_lean = "llvm_global_" + re.sub(r"[^A-Za-z0-9_]", "_", gname)
        items = ", ".join(f"{b}#8" for b in bs)
        lines.append(f"def {g_lean} : List (BitVec 8) := [{items}]")
    lines.append("")
    lines.append("/-! ### Extracted Clang LLVM-IR Functions -/")
    lines.append("")

    for fn in fns:
        lines.append(emit_lean_function(fn, globals_map))

    lines.append("end SbpfRecomp.Llvm")
    lines.append("")
    return "\n".join(lines)


def main():
    check_mode = "--check" in sys.argv[1:]
    content = generate_lean()
    if check_mode:
        if not os.path.exists(OUT_LEAN):
            print(f"DRIFT CHECK FAILED: {OUT_LEAN} does not exist!", file=sys.stderr)
            sys.exit(1)
        existing = open(OUT_LEAN, "r", encoding="utf-8").read()
        if existing != content:
            print(
                f"DRIFT CHECK FAILED: {OUT_LEAN} is out of sync with actual C code!\n"
                f"Re-run: python3 {os.path.relpath(os.path.abspath(__file__), REPO_ROOT)}",
                file=sys.stderr,
            )
            sys.exit(1)
        print("OK: LlvmIrExtracted.lean matches live Clang LLVM IR byte-for-byte!")
    else:
        with open(OUT_LEAN, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"Wrote {OUT_LEAN} ({len(content.splitlines())} lines)")


if __name__ == "__main__":
    main()
