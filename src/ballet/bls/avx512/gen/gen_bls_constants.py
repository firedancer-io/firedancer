#!/usr/bin/env python3

from __future__ import annotations

from math import gcd, prod
from pathlib import Path


# BLS12-381 is the member of the BLS12 family selected by this seed. The
# subgroup order and base-field modulus are the standard BLS polynomials
#   r(x) = x^4 - x^2 + 1
#   p(x) = (x-1)^2 r(x)/3 + x.
BLS_X = -0xD201000000010000
GROUP_ORDER = BLS_X**4 - BLS_X**2 + 1
P = (BLS_X - 1) ** 2 * GROUP_ORDER // 3 + BLS_X

R = 1 << 52
MASK52 = R - 1
PRECISION = 64

# These are the IntRNS4 bases selected for BLS12-381.
# Regeneration would require a pretty expensive prime-search, so we'll vendor.
M1_MOD = [
    1125899906842615,
    1125899906842609,
    1125899906842591,
    1125899906842559,
    1125899906842553,
    1125899906842549,
    1125899906842541,
    1125899906842511,
]
M2_MOD = [
    1125899906842623,
    1125899906842621,
    1125899906842619,
    1125899906842613,
    1125899906842607,
    1125899906842603,
    1125899906842597,
    1125899906842589,
]


def ceil_div(a: int, b: int) -> int:
    return (a + b - 1) // b


def icrt_factors(moduli: list[int]) -> list[int]:
    modulus = prod(moduli)
    out = []
    for m in moduli:
        rest = modulus // m
        out.append((rest * pow(rest, -1, m)) % modulus)
    return out


def crt(residues: list[int], moduli: list[int]) -> int:
    modulus = prod(moduli)
    return sum(r * f for r, f in zip(residues, icrt_factors(moduli))) % modulus


def small_factor(moduli: list[int]) -> int:
    modulus = prod(moduli)
    return crt([modulus // m for m in moduli], moduli)


def fp2_mul(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    """Multiply in Fp[u]/(u^2+1)."""
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def fp2_pow(a: tuple[int, int], n: int) -> tuple[int, int]:
    result = (1, 0)
    while n:
        if n & 1:
            result = fp2_mul(result, a)
        a = fp2_mul(a, a)
        n >>= 1
    return result


def field_fraction(numerator: int, denominator: int = 1) -> int:
    """Return numerator/denominator in Fp."""
    return numerator * pow(denominator, -1, P) % P


def is_prime64(n: int) -> bool:
    """Deterministic Miller-Rabin primality test for n < 2^64."""
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while not d & 1:
        d >>= 1
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        x = pow(a % n, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def factor64(n: int) -> list[int]:
    """Factor a small RNS modulus with deterministic Pollard rho."""
    if n == 1:
        return []
    if is_prime64(n):
        return [n]
    if n % 2 == 0:
        divisor = 2
    else:
        divisor = n
        c = 1
        while divisor == n:
            x = y = 2
            divisor = 1
            while divisor == 1:
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                divisor = gcd(abs(x - y), n)
            c += 1
    return factor64(divisor) + factor64(n // divisor)


def sqrt_mod_prime(n: int, p: int) -> int:
    """Tonelli-Shanks square root; return the smaller of the two roots."""
    assert pow(n, (p - 1) // 2, p) == 1
    q, s = p - 1, 0
    while not q & 1:
        q >>= 1
        s += 1
    if s == 1:
        root = pow(n, (p + 1) // 4, p)
    else:
        z = 2
        while pow(z, (p - 1) // 2, p) != p - 1:
            z += 1
        c, root, t, m = pow(z, q, p), pow(n, (q + 1) // 2, p), pow(n, q, p), s
        while t != 1:
            i, squared = 1, t * t % p
            while squared != 1:
                squared = squared * squared % p
                i += 1
            b = pow(c, 1 << (m - i - 1), p)
            root, t, c, m = root * b % p, t * b * b % p, b * b % p, i
    return min(root, p - root)


def sqrt_mod_odd_squarefree(n: int, modulus: int) -> int:
    """Choose square root modulo an odd square-free integer.

    Select the smaller Tonelli-Shanks root in every prime factor, combine those
    choices with CRT, then select the smaller of that root and its negation.
    """
    factors = sorted(factor64(modulus))
    assert prod(factors) == modulus and len(set(factors)) == len(factors)
    root = crt([sqrt_mod_prime(n % p, p) for p in factors], factors)
    return min(root, modulus - root)


def derive_qr_premult() -> int:
    """Derive the canonical square root that makes the M1->M2 map cyclic."""
    m1 = prod(M1_MOD)
    m1_opt = small_factor(M1_MOD)
    initial_r1 = pow(-P, -1, m1) * pow(R, -1, m1) % m1
    square = initial_r1 * pow(m1_opt, -1, m1) % m1
    # There are 2^8 roots modulo the composite M1.  The basis construction
    # canonically selected the smaller root in every prime lane.
    return crt([sqrt_mod_odd_squarefree(square % m, m) for m in M1_MOD], M1_MOD)


QR_PREMULT = derive_qr_premult()


def derive_field_constants() -> dict[str, int]:
    """Construct canonical Fp constants from the BLS tower and RFC 9380."""
    xi = (1, 1)  # v^3 = xi = u+1 and w^2 = v, hence w^6 = xi

    # The coefficient of w^e under the p^n Frobenius is xi^(e*(p^n-1)/6).
    coeff = lambda n, e: fp2_pow(xi, e * (P**n - 1) // 6)
    c11, c12, c13 = coeff(1, 1), coeff(1, 2), coeff(1, 3)
    c14, c15 = coeff(1, 4), coeff(1, 5)
    c21, c22, c25 = coeff(2, 1), coeff(2, 2), coeff(2, 5)
    c31 = coeff(3, 1)

    q = P * P
    sqrt_ratio_z = (-2 % P, -1 % P)  # RFC 9380 suite parameter Z=-(2+u)
    sqrt_ratio_c2 = (q - 1) // 8
    sqrt_ratio_c7 = fp2_pow(sqrt_ratio_z, (sqrt_ratio_c2 + 1) // 2)

    constants = {
        "one_third": field_fraction(1, 3),
        "neg_two_thirds": field_fraction(-2, 3),
        "frob1_2": c12[1],
        "frob1_3": c14[0],
        "frob1_4": -c14[0] % P,
        "frob1_5": c11[0],
        "frob1_6": c11[1],
        "frob1_7": c13[0],
        "frob1_8": -c13[0] % P,
        "frob1_9": c15[0],
        "frob1_10": c15[1],
        "frob2_1": c22[0],
        "frob2_2": c12[1],
        "frob2_3": c21[0],
        "frob2_5": c25[0],
        "frob3_2": c31[0],
        "frob3_3": c31[1],
        "sswu_c7_re": sqrt_ratio_c7[0],
        "sswu_c7_im": sqrt_ratio_c7[1],
        # beta is the nontrivial cube root arising in v^p
        # beta^2 is used in the Scott G1 subgroup test
        "g1_beta": c12[1],
        "g1_beta2": c12[1] ** 2 % P,
        # E': y^2=x^3+240u*x+1012(1+u), with Z=-(2+u).
        "c240": 240,
        "c1012": 1012,
        "sswu_zxa_im": -480 % P,
    }

    # RFC 9380 Appendix E.3's 3-isogeny E' -> E2.
    isogeny_rationals = {
        "iso_xn0": (304, 9),
        "iso_xn1_im": (-8, 3),
        "iso_xn2_re": (4, 3),
        "iso_xn2_im": (-4, 3),
        "iso_xn3_re": (1, 9),
        "iso_xd0_im": (-72, 1),
        "iso_xd1_re": (12, 1),
        "iso_xd1_im": (-12, 1),
        "iso_yn0": (752, 27),
        "iso_yn1_im": (88, 9),
        "iso_yn2_re": (-2, 3),
        "iso_yn2_im": (2, 3),
        "iso_yn3_re": (-1, 27),
        "iso_yd0": (-432, 1),
        "iso_yd1_im": (-216, 1),
        "iso_yd2_re": (18, 1),
        "iso_yd2_im": (-18, 1),
    }
    constants.update(
        {
            name: field_fraction(num, den)
            for name, (num, den) in isogeny_rationals.items()
        }
    )

    # The G1 generator x-coordinate is already given.
    g1_x = int(
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
        16,
    )
    g1_y = pow((g1_x**3 + 4) % P, (P + 1) // 4, P)
    neg_g1_y = max(g1_y, P - g1_y)
    constants.update(
        {
            "neg_g1_x": g1_x,
            "neg_g1_y": neg_g1_y,
            "neg_g1_3x": 3 * g1_x % P,
            "neg_g1_minus_2y": -2 * neg_g1_y % P,
        }
    )
    return constants


FIELD_CONSTANTS = derive_field_constants()
NEG_G1_X = FIELD_CONSTANTS["neg_g1_x"]
NEG_G1_Y = FIELD_CONSTANTS["neg_g1_y"]


def matrix(
    moduli_in: list[int],
    moduli_out: list[int],
    premult: int,
    postmult: int,
    *,
    target: int | None = None,
    input_bits: int = 52,
    input_digits: int = 1,
    output_bits: int = 52,
    output_digits: int = 1,
    floor_quotient: bool = False,
) -> tuple[list[list[int]], list[int], list[int]]:
    """Derive Appendix A's fixed-point CRNS map.

    A row holds (((ICRT_i*premult) mod B)*postmult) mod n_j.  ``sqe``
    estimates the CRT quotient k and ``correction`` contributes k*(-B).
    """
    modulus_in = prod(moduli_in)
    modulus_out = prod(moduli_out)
    if target is None:
        target = modulus_out
    rows: list[list[int]] = []
    sqe: list[int] = []
    for digit in range(input_digits):
        for factor in icrt_factors(moduli_in):
            shifted = (premult * (1 << (input_bits * digit)) * factor) % modulus_in
            transformed = ((shifted % target) * postmult) % modulus_out
            row = []
            for m in moduli_out:
                residue = transformed % m
                row.extend(
                    (residue >> (output_bits * j)) & ((1 << output_bits) - 1)
                    for j in range(output_digits)
                )
            rows.append(row)
            num = shifted << PRECISION
            sqe.append(
                num // modulus_in if floor_quotient else ceil_div(num, modulus_in)
            )
    correction_value = (((-modulus_in) % target) * postmult) % modulus_out
    correction = []
    for m in moduli_out:
        residue = correction_value % m
        correction.extend(
            (residue >> (output_bits * j)) & ((1 << output_bits) - 1)
            for j in range(output_digits)
        )
    return rows, correction, sqe


def exact_rns(
    value: int, total_rotation: int, *, wide: bool = False
) -> tuple[list[int], list[int]]:
    """Encode a value in the rotated RNS Montgomery representation."""
    m1 = prod(M1_MOD)
    m12 = m1 * prod(M2_MOD)
    redundance = value // P
    encoded = (value * m1) % P
    if wide:
        encoded = (encoded * m1) % P
    encoded += redundance * P
    encoded = (encoded * total_rotation) % m12
    if wide:
        encoded = (encoded * total_rotation) % m12
    return ([encoded % m for m in M1_MOD], [encoded % m for m in M2_MOD])


def wide_zero_offset(
    total_rotation: int, element_bound: int = 128, rns_bound: int = 2048
) -> tuple[list[int], list[int], list[int], list[int]]:
    """A large zero modulo p, shaped for borrow-free signed IFMA sums."""
    desired = 40 * 40 * rns_bound * P * P
    desired_m1, desired_m2 = exact_rns(desired, total_rotation, wide=True)
    high1, low1, high2, low2 = [], [], [], []
    minimum_low = R * element_bound
    for mod, residue, highs, lows in (
        (M1_MOD, desired_m1, high1, low1),
        (M2_MOD, desired_m2, high2, low2),
    ):
        for m, rns in zip(mod, residue):
            value = element_bound * m * m
            low = (value & MASK52) + rns + m * element_bound
            while low < minimum_low:
                low += m
            lows.append(low)
            highs.append(value >> 52)
    return high1, low1, high2, low2


def c_u64(value: int) -> str:
    return f"{value}UL"


def emit_array(name: str, values: list[int], align: bool = True) -> str:
    prefix = (
        "static ulong const __attribute__((aligned(64)))"
        if align
        else "static ulong const"
    )
    body = ", ".join(c_u64(v) for v in values)
    return f"{prefix} {name}[8] = {{ {body} }};"


def emit_fp(name: str, m1: list[int], m2: list[int]) -> str:
    lanes1 = ", ".join(c_u64(v) for v in m1)
    lanes2 = ", ".join(c_u64(v) for v in m2)
    return (
        f"static fd_bls_fp_t const {name} = {{\n"
        f"  .m1 = {{ {lanes1} }},\n"
        f"  .m2 = {{ {lanes2} }}\n"
        f"}};"
    )


def emit_limbs(name: str, value: int) -> str:
    limbs = [(value >> (64 * i)) & ((1 << 64) - 1) for i in range(6)]
    body = ", ".join(c_u64(v) for v in limbs)
    return f"static ulong const {name}[6] = {{ {body} }};"


def emit_khi_table(name: str, shift: list[int]) -> str:
    assert max(shift) < (1 << 50) and 3 * max(shift) < R
    assert sum(2 * m * q for m, q in zip(M2_MOD, matrix_r2_sqe())) >> 64 < (4 << 52)
    rows = [[k * v for v in shift] for k in range(4)]
    body = ",\n  ".join("{ " + ", ".join(c_u64(v) for v in row) + " }" for row in rows)
    return (
        f"static ulong const __attribute__((aligned(64))) {name}[4][8] = {{\n"
        f"  {body}\n}};"
    )


def matrix_r2_sqe() -> list[int]:
    m1 = prod(M1_MOD)
    r2_pre = m1 * pow(R, -1, prod(M2_MOD))
    r2_post = R * R * QR_PREMULT
    return matrix(M2_MOD, M1_MOD, r2_pre, r2_post)[2]


def emit_matrix(name: str, rows: list[list[int]]) -> str:
    body = ",\n  ".join("{ " + ", ".join(c_u64(v) for v in row) + " }" for row in rows)
    return (
        f"static ulong const __attribute__((aligned(64))) {name}[8][8] = {{\n"
        f"  {body}\n}};"
    )


def generate() -> str:
    m1 = prod(M1_MOD)
    m2 = prod(M2_MOD)
    m12 = m1 * m2
    inv_factor = pow(m1, -1, m2)
    m1_opt = small_factor(M1_MOD)

    initial_r1 = (pow(-P, -1, m1) * pow(R, -1, m1)) % m1
    assert pow(QR_PREMULT, 2, m1) == (initial_r1 * pow(m1_opt, -1, m1)) % m1

    r1_post = P * inv_factor * inv_factor * R * R
    r2_pre = m1 * pow(R, -1, m2)
    r2_post = R * R * QR_PREMULT
    convert_to_pre = m1
    convert_to_post = inv_factor * R * R
    convert_from_pre = m1 * pow(R, -1, m2)
    convert_from_post = pow(m1, -1, P)

    r1, r1_corr, r1_sqe = matrix(M1_MOD, M2_MOD, m1_opt, r1_post)
    r2, r2_corr, r2_sqe = matrix(M2_MOD, M1_MOD, r2_pre, r2_post)
    r2_corr_shift = [(x * R) % m for x, m in zip(r2_corr, M1_MOD)]

    # N->M expansion maps with an extra small output scale folded in.
    # The CRT reconstruction is linear, so scaling every row and both
    # corrections by c (mod each M lane) yields c*X directly, letting the
    # cyclotomic square apply its 3x/6x post-scale without delaying the
    # N->M stage behind an extra normalize.
    def scaled(rows, c):
        return [[(v * c) % m for v, m in zip(row, M1_MOD)] for row in rows]

    def scaled_vec(vec, c):
        return [(v * c) % m for v, m in zip(vec, M1_MOD)]

    to, to_corr, to_sqe = matrix(
        [P],
        M2_MOD,
        convert_to_pre,
        convert_to_post,
        input_bits=50,
        input_digits=8,
        floor_quotient=True,
    )
    from_, from_corr, from_sqe = matrix(
        M2_MOD,
        [P],
        convert_from_pre,
        convert_from_post,
        output_bits=52,
        output_digits=8,
    )

    to_mont_pre = convert_to_pre * pow(2, -384, P) % P
    to_mont, to_mont_corr, to_mont_sqe = matrix(
        [P],
        M2_MOD,
        to_mont_pre,
        convert_to_post,
        input_bits=50,
        input_digits=8,
        floor_quotient=True,
    )

    # Diagonal/cyclic form used by the no-k r1 kernel.
    r1_perm = [[r1[(lane - step) % 8][lane] for lane in range(8)] for step in range(8)]

    icrt1 = m2 * pow(m2, -1, m1)
    icrt2 = m1 * pow(m1, -1, m2)
    rotation_factor = (QR_PREMULT * icrt1 + inv_factor * icrt2) % m12
    total_rotation = (R * rotation_factor) % m12
    total_inv_rotation = pow(total_rotation, -1, m12)
    assert (total_rotation * total_inv_rotation) % m12 == 1

    one1, one2 = exact_rns(1, total_rotation)
    field_modulus1, field_modulus2 = exact_rns(P, total_rotation)
    modulus1, modulus2 = exact_rns(40 * P, total_rotation)
    off_h1, off_l1, off_h2, off_l2 = wide_zero_offset(total_rotation)

    sections = [
        "/* Generated by gen_bls_constants.py.  Do not edit. */",
        "#ifndef HEADER_fd_src_ballet_bls_avx512_fd_bls_constants_h",
        "#define HEADER_fd_src_ballet_bls_avx512_fd_bls_constants_h",
        "/* M1 and M2 are the two 8x50-bit RNS bases; R=2^52 is the\n"
        "   independent Montgomery radix used inside each IFMA lane. */",
        emit_array("fd_bls_m1", M1_MOD),
        emit_array("fd_bls_m2", M2_MOD),
        "/* m_i=2^50-t_i supports one-fold pseudo-Mersenne normalization;\n"
        "   mont_i=m_i^-1 mod R supports elementwise Montgomery reduction. */",
        emit_array("fd_bls_m1_t", [(1 << 50) - m for m in M1_MOD]),
        emit_array("fd_bls_m2_t", [(1 << 50) - m for m in M2_MOD]),
        emit_array("fd_bls_m1_mont", [pow(m, -1, R) for m in M1_MOD]),
        emit_array("fd_bls_m2_mont", [pow(m, -1, R) for m in M2_MOD]),
        "/* Algorithm 2's M1->M2 quotient map and M2->M1 expansion map.\n"
        "   correction and sqe encode Appendix A's k*(-base) term. */",
        emit_matrix("fd_bls_r1_perm", r1_perm),
        "/* The same M1->M2 map in row form (row i = source residue i), for\n"
        "   broadcast-operand evaluation. */",
        emit_matrix("fd_bls_r1_mat", r1),
        emit_matrix("fd_bls_r2_mat", r2),
        emit_array("fd_bls_r2_correction", r2_corr),
        emit_array("fd_bls_r2_correction_shift", r2_corr_shift),
        emit_array("fd_bls_r2_sqe", r2_sqe),
        "/* k_hi*correction_shift for k_hi=floor(k/2^52) in [0,4).  Inputs are\n"
        "   normalized residues (< 2^51) and sqe < 2^64, so k < 2^54; with\n"
        "   correction_shift < 2^50 every product is below 2^52, i.e. it has no\n"
        "   high IFMA digit and is added as a plain lane sum. */",
        emit_khi_table("fd_bls_r2_khi", r2_corr_shift),
        emit_khi_table("fd_bls_r2_khi3", scaled_vec(r2_corr_shift, 3)),
        emit_khi_table("fd_bls_r2_khi6", scaled_vec(r2_corr_shift, 6)),
        "/* r2 maps scaled by 3 and by 6 (cyclotomic squaring post-scales). */",
        emit_matrix("fd_bls_r2_mat3", scaled(r2, 3)),
        emit_array("fd_bls_r2_correction3", scaled_vec(r2_corr, 3)),
        emit_matrix("fd_bls_r2_mat6", scaled(r2, 6)),
        emit_array("fd_bls_r2_correction6", scaled_vec(r2_corr, 6)),
        "/* Appendix F radix<->rotated-RNS change-of-base tables. */",
        emit_matrix("fd_bls_to_mat", to),
        emit_array("fd_bls_to_correction", to_corr),
        emit_array("fd_bls_to_sqe", to_sqe),
        "/* Fused blst-Montgomery entry (premult scaled by 2^-384). */",
        emit_matrix("fd_bls_to_mont_mat", to_mont),
        emit_array("fd_bls_to_mont_correction", to_mont_corr),
        emit_array("fd_bls_to_mont_sqe", to_mont_sqe),
        emit_matrix("fd_bls_from_mat", from_),
        emit_array("fd_bls_from_correction", from_corr),
        emit_array("fd_bls_from_sqe", from_sqe),
        "/* Encodings of 1, p (zero in Fp), and the redundant bound 40p. */",
        emit_fp("fd_bls_one", one1, one2),
        emit_fp("fd_bls_field_modulus", field_modulus1, field_modulus2),
        emit_fp("fd_bls_modulus", modulus1, modulus2),
        emit_limbs("fd_bls_neg_g1_x_normal", NEG_G1_X),
        emit_limbs("fd_bls_neg_g1_y_normal", NEG_G1_Y),
        "/* Positive multiple of p^2 used to offset signed lazy products. */",
        emit_array("fd_bls_wide_offset_m1_hi", off_h1),
        emit_array("fd_bls_wide_offset_m1_lo", off_l1),
        emit_array("fd_bls_wide_offset_m2_hi", off_h2),
        emit_array("fd_bls_wide_offset_m2_lo", off_l2),
        "/* Canonical field constants encoded in the same rotated RNS form. */",
    ]
    for name, value in FIELD_CONSTANTS.items():
        assert 0 <= value < P
        c1, c2 = exact_rns(value, total_rotation)
        sections.append(emit_fp(f"fd_bls_{name}", c1, c2))

    # The redundant integer E behind a value is recovered from canonical
    # residues, E == k*p (mod M1*M2) for k in [-40,40] is exactly the old
    # 40p-window zero test.
    # entry order 0,1,-1,2,-2,... puts the small-|k| representatives first.
    order = [0]
    for k in range(1, 41):
        order += [k, -k]
    zero1, zero2 = [], []
    for k in order:
        e = (k * P) % m12
        enc = (e * total_rotation) % m12
        zero1.append([enc % m for m in M1_MOD])
        zero2.append([enc % m for m in M2_MOD])
    lane0 = [z[0] for z in zero1]
    assert len(set(lane0)) == len(lane0)  # lane 0 identifies k uniquely
    assert zero1[0] == [0] * 8 and zero2[0] == [0] * 8
    pad = (-len(lane0)) % 8
    lane0_padded = lane0 + [(1 << 64) - 1] * pad  # never equal to a canonical residue
    sections.append(
        "/* Exact zero test: canonical residues of k*p for k = 0,1,-1,...,40,-40\n"
        "   (lane-0 index table plus full M/N rows).  The old 40p-window\n"
        "   comparison accepted exactly these representatives. */"
    )
    sections.append(f"#define FD_BLS_ZERO_CNT ({len(order)})")
    body = ",\n  ".join(
        "{ " + ", ".join(c_u64(v) for v in lane0_padded[8 * i : 8 * i + 8]) + " }"
        for i in range(len(lane0_padded) // 8)
    )
    sections.append(
        f"static ulong const __attribute__((aligned(64))) fd_bls_zero_lane0[{len(lane0_padded)//8}][8] = {{\n  {body}\n}};"
    )
    for name, rows in (("fd_bls_zero_m1", zero1), ("fd_bls_zero_m2", zero2)):
        body = ",\n  ".join(
            "{ " + ", ".join(c_u64(v) for v in row) + " }" for row in rows
        )
        sections.append(
            f"static ulong const __attribute__((aligned(64))) {name}[{len(rows)}][8] = {{\n  {body}\n}};"
        )

    q = P * P
    zsswu = (-2 % P, -1 % P)
    c2 = (q - 1) // 8
    frob33 = FIELD_CONSTANTS["frob3_3"]
    assert fp2_pow(zsswu, c2) == (frob33, frob33)
    assert fp2_pow(zsswu, (c2 + 1) // 2) == (
        FIELD_CONSTANTS["sswu_c7_re"],
        FIELD_CONSTANTS["sswu_c7_im"],
    )
    assert (q - 9) // 16 == ((P - 11) // 16) * P + 11 * ((P - 11) // 16) + 7
    gb = FIELD_CONSTANTS["g1_beta"]
    assert pow(gb, 3, P) == 1 and gb != 1
    assert FIELD_CONSTANTS["g1_beta2"] == gb * gb % P
    assert (NEG_G1_Y * NEG_G1_Y - NEG_G1_X**3 - 4) % P == 0
    sections.append("#endif")
    # r1 correction/SQE are deliberately unused by the MatrixNoK kernel.
    assert len(r1_corr) == 8 and len(r1_sqe) == 8
    return "\n\n".join(sections) + "\n"


if __name__ == "__main__":
    output = Path(__file__).parent.parent / "fd_bls_constants.h"
    output.write_text(generate())
    print(output)
