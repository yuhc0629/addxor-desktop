"""
Core byte-level data recovery / known-plaintext transform engine.
Faithfully reconstructed from 穷举.exe (CryptClass / Qt6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Basic helpers & hex parsing
# ---------------------------------------------------------------------------

def parse_hex_bytes(hex_str: str) -> bytes:
    """Parse a hex string like Qt's QByteArray::fromHex (ignores non-hex chars)."""
    cleaned = "".join(ch for ch in hex_str if ch in "0123456789abcdefABCDEF")
    if len(cleaned) % 2 == 1:
        cleaned = "0" + cleaned
    return bytes.fromhex(cleaned) if cleaned else b""


def align_pair(cipher: bytes, plain: bytes) -> Tuple[bytes, bytes]:
    """Truncate the longer byte sequence to match the shorter one (matches 0x3e580)."""
    n = min(len(cipher), len(plain))
    return cipher[:n], plain[:n]


def fmt_bytes_spaced(data: bytes) -> str:
    """Format bytes as 'AA BB CC ' (matches original Qt formatting)."""
    return "".join(f"{b:02X} " for b in data)


def fmt_bytes_compact(data: bytes) -> str:
    """Format bytes as 'AABBCC'."""
    return data.hex().upper()


def fmt_u16_spaced(vals: Sequence[int]) -> str:
    return "".join(f"{v:04X} " for v in vals)


def fmt_u32_spaced(vals: Sequence[int]) -> str:
    return "".join(f"{v:08X} " for v in vals)


# ---------------------------------------------------------------------------
# Primitive byte/word operations (exact semantics from binary)
# ---------------------------------------------------------------------------

def calc_add(cipher: bytes, plain: bytes) -> Tuple[bytes, List[int], List[int]]:
    """
    Compute key k such that (cipher + k) == plain (mod 2^w), little-endian for 16/32-bit.
    Matches 0x3dac0.
    """
    n = min(len(cipher), len(plain))
    add8 = bytes((plain[i] - cipher[i]) & 0xFF for i in range(n))

    add16: List[int] = []
    if n > 0 and n % 2 == 0:
        for i in range(0, n, 2):
            c_val = cipher[i] | (cipher[i + 1] << 8)
            p_val = plain[i] | (plain[i + 1] << 8)
            add16.append((p_val - c_val) & 0xFFFF)

    add32: List[int] = []
    if n >= 4 and n % 4 == 0:
        for i in range(0, n, 4):
            c_val = (
                cipher[i]
                | (cipher[i + 1] << 8)
                | (cipher[i + 2] << 16)
                | (cipher[i + 3] << 24)
            )
            p_val = (
                plain[i]
                | (plain[i + 1] << 8)
                | (plain[i + 2] << 16)
                | (plain[i + 3] << 24)
            )
            add32.append((p_val - c_val) & 0xFFFFFFFF)

    return add8, add16, add32


def calc_sub(cipher: bytes, plain: bytes) -> Tuple[bytes, List[int], List[int]]:
    """
    Compute key k such that (cipher - k) == plain (mod 2^w), little-endian for 16/32-bit.
    Matches 0x3f1a0.
    """
    n = min(len(cipher), len(plain))
    sub8 = bytes((cipher[i] - plain[i]) & 0xFF for i in range(n))

    sub16: List[int] = []
    if n > 0 and n % 2 == 0:
        for i in range(0, n, 2):
            c_val = cipher[i] | (cipher[i + 1] << 8)
            p_val = plain[i] | (plain[i + 1] << 8)
            sub16.append((c_val - p_val) & 0xFFFF)

    sub32: List[int] = []
    if n >= 4 and n % 4 == 0:
        for i in range(0, n, 4):
            c_val = (
                cipher[i]
                | (cipher[i + 1] << 8)
                | (cipher[i + 2] << 16)
                | (cipher[i + 3] << 24)
            )
            p_val = (
                plain[i]
                | (plain[i + 1] << 8)
                | (plain[i + 2] << 16)
                | (plain[i + 3] << 24)
            )
            sub32.append((c_val - p_val) & 0xFFFFFFFF)

    return sub8, sub16, sub32


def calc_xor(cipher: bytes, plain: bytes) -> bytes:
    """Byte-wise XOR: cipher ^ plain."""
    n = min(len(cipher), len(plain))
    return bytes(cipher[i] ^ plain[i] for i in range(n))


def left_move_all(data: bytes) -> List[bytes]:
    """
    Multi-byte bitstream left shift by 1..7 bits (carry from byte[i+1] MSB -> byte[i] LSB).
    Matches 0x3de30.
    """
    n = len(data)
    if n == 0:
        return [b"" for _ in range(7)]
    buf = bytearray(data)
    results: List[bytes] = []
    for _ in range(7):
        for i in range(n):
            v = (buf[i] << 1) & 0xFF
            if i + 1 < n and buf[i + 1] >= 0x80:
                v |= 1
            buf[i] = v
        results.append(bytes(buf))
    return results


def right_move_all(data: bytes) -> List[bytes]:
    """
    Multi-byte bitstream right shift by 1..7 bits (carry from prev[i-1] LSB -> byte[i] MSB).
    Matches 0x3ebd0.
    """
    n = len(data)
    if n == 0:
        return [b"" for _ in range(7)]
    prev = bytearray(data)
    results: List[bytes] = []
    for _ in range(7):
        cur = bytearray(n)
        for i in range(n):
            v = prev[i] >> 1
            if i > 0 and (prev[i - 1] & 1):
                v |= 0x80
            cur[i] = v
        results.append(bytes(cur))
        prev = cur
    return results


def left_rotate_all(data: bytes) -> List[bytes]:
    """
    Progressive per-byte left bit rotation:
    In each round (1..7), byte[i] is rotated left (8-bit ROL) by ((i % 8) + 1) bits.
    Matches 0x3e1c0.
    """
    n = len(data)
    if n == 0:
        return [b"" for _ in range(7)]
    buf = bytearray(data)
    results: List[bytes] = []
    for _ in range(7):
        r = 1
        for i in range(n):
            if r > 8:
                r = 1
            val = buf[i] << r
            buf[i] = ((val >> 8) + (val & 0xFF)) & 0xFF
            r += 1
        results.append(bytes(buf))
    return results


def rot13(data: bytes) -> bytes:
    """ASCII letter ROT13 on raw bytes. Matches 0x3ef80."""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        if 0x41 <= b <= 0x4D or 0x61 <= b <= 0x6D:
            out[i] = b + 13
        elif 0x4E <= b <= 0x5A or 0x6E <= b <= 0x7A:
            out[i] = b - 13
        else:
            out[i] = b
    return bytes(out)


def reverse_bytes(data: bytes, chunk_size: int) -> bytes:
    """
    Reverse byte order within each block of `chunk_size` (2, 4, 8, 16, or 32).
    Matches 0x3e8a0: returns unchanged if len(data) is odd or < chunk_size;
    processes len(data) // chunk_size full blocks.
    """
    if chunk_size not in (2, 4, 8, 16, 32):
        return data
    n = len(data)
    if (n & 1) or n < chunk_size:
        return data
    out = bytearray()
    for i in range(0, (n // chunk_size) * chunk_size, chunk_size):
        out.extend(reversed(data[i : i + chunk_size]))
    return bytes(out)


def match_left_move(candidate: bytes, plain: bytes) -> bool:
    """Exact match or match ignoring the trailing byte (whose LSBs shifted in 0s)."""
    if len(candidate) != len(plain):
        return False
    if candidate == plain:
        return True
    return len(plain) > 1 and candidate[:-1] == plain[:-1]


def match_right_move(candidate: bytes, plain: bytes) -> bool:
    """Exact match or match ignoring the leading byte (whose MSBs shifted in 0s)."""
    if len(candidate) != len(plain):
        return False
    if candidate == plain:
        return True
    return len(plain) > 1 and candidate[1:] == plain[1:]


# ---------------------------------------------------------------------------
# AddSubXor solver + O(1) indexed accelerator for brute-force search
# ---------------------------------------------------------------------------

@dataclass
class AddSubXorEntry:
    k1: int
    k2: int
    decrypted: bytes


@dataclass
class AddSubXorResult:
    add_xor: List[AddSubXorEntry] = field(default_factory=list)  # ((c + k1) & 0xFF) ^ k2 == p
    xor_sub: List[AddSubXorEntry] = field(default_factory=list)  # ((c ^ k1) - k2) & 0xFF == p

    @property
    def matched(self) -> bool:
        return bool(self.add_xor or self.xor_sub)


def solve_add_sub_xor(cipher: bytes, plain: bytes) -> AddSubXorResult:
    """
    Reference implementation of 0x3d190:
    Finds all (k1, k2) in 0..255 such that:
      - add_xor: ((cipher[i] + k1) & 0xFF) ^ k2 == plain[i]
      - xor_sub: ((cipher[i] ^ k1) - k2) & 0xFF == plain[i]
    """
    res = AddSubXorResult()
    n = len(cipher)
    if n <= 1 or len(plain) != n:
        return res

    c_last = cipher[-1]
    p_last = plain[-1]

    # Pass 1: Xor k1 then Sub k2
    for k1 in range(256):
        k2 = ((c_last ^ k1) - p_last) & 0xFF
        ok = True
        for i in range(n - 1):
            if (((cipher[i] ^ k1) - k2) & 0xFF) != plain[i]:
                ok = False
                break
        if ok:
            dec = bytes(((b ^ k1) - k2) & 0xFF for b in cipher)
            res.xor_sub.append(AddSubXorEntry(k1, k2, dec))

    # Pass 2: Add k1 then Xor k2
    for k1 in range(256):
        k2 = ((c_last + k1) & 0xFF) ^ p_last
        ok = True
        for i in range(n - 1):
            if (((cipher[i] + k1) & 0xFF) ^ k2) != plain[i]:
                ok = False
                break
        if ok:
            dec = bytes(((b + k1) & 0xFF) ^ k2 for b in cipher)
            res.add_xor.append(AddSubXorEntry(k1, k2, dec))

    return res


class FastAddSubXorIndex:
    """
    Algebraically equivalent O(1)-lookup index for solve_add_sub_xor against a fixed `plain`.

    Precomputation takes 2 * 65536 steps (~5ms) once per search:
      - Add-then-Xor: ((s[0]+k1)&FF) ^ ((s[-1]+k1)&FF) == plain[0] ^ plain[-1]
      - Xor-then-Sub: ((s[0]^k1) - (s[-1]^k1))&FF == (plain[0] - plain[-1])&FF
    """

    def __init__(self, plain: bytes) -> None:
        self.plain = plain
        self.n = len(plain)
        self._add_xor_tbl: List[List[int]] = [[] for _ in range(65536)]
        self._xor_sub_tbl: List[List[int]] = [[] for _ in range(65536)]
        if self.n <= 1:
            return

        p0 = plain[0]
        p_last = plain[-1]
        target_xor = p0 ^ p_last
        target_diff = (p0 - p_last) & 0xFF

        add_tbl = self._add_xor_tbl
        xor_tbl = self._xor_sub_tbl

        for k1 in range(256):
            for x in range(256):
                # Add-then-Xor: x = (s0 + k1)&FF, y = x ^ target_xor = (slast + k1)&FF
                s0 = (x - k1) & 0xFF
                sl = ((x ^ target_xor) - k1) & 0xFF
                add_tbl[(s0 << 8) | sl].append(k1)

                # Xor-then-Sub: y = slast ^ k1, x2 = (y + target_diff)&FF = s0 ^ k1
                y = x
                s0_b = ((y + target_diff) & 0xFF) ^ k1
                sl_b = y ^ k1
                xor_tbl[(s0_b << 8) | sl_b].append(k1)

    def solve(self, cipher: bytes) -> AddSubXorResult:
        res = AddSubXorResult()
        n = self.n
        if n <= 1 or len(cipher) != n:
            return res

        key = (cipher[0] << 8) | cipher[-1]
        cands_ax = self._add_xor_tbl[key]
        cands_xs = self._xor_sub_tbl[key]
        if not cands_ax and not cands_xs:
            return res

        plain = self.plain
        c_last = cipher[-1]
        p_last = plain[-1]

        if cands_ax:
            for k1 in cands_ax:
                k2 = ((c_last + k1) & 0xFF) ^ p_last
                ok = True
                for i in range(1, n - 1):
                    if (((cipher[i] + k1) & 0xFF) ^ k2) != plain[i]:
                        ok = False
                        break
                if ok:
                    dec = bytes(((b + k1) & 0xFF) ^ k2 for b in cipher)
                    res.add_xor.append(AddSubXorEntry(k1, k2, dec))

        if cands_xs:
            for k1 in cands_xs:
                k2 = ((c_last ^ k1) - p_last) & 0xFF
                ok = True
                for i in range(1, n - 1):
                    if (((cipher[i] ^ k1) - k2) & 0xFF) != plain[i]:
                        ok = False
                        break
                if ok:
                    dec = bytes(((b ^ k1) - k2) & 0xFF for b in cipher)
                    res.xor_sub.append(AddSubXorEntry(k1, k2, dec))

        return res


# ---------------------------------------------------------------------------
# Generic UI-agnostic tree node representation (6 columns matching ResultTree)
# ---------------------------------------------------------------------------

@dataclass
class TreeNode:
    cols: Tuple[str, str, str, str, str, str]
    children: List["TreeNode"] = field(default_factory=list)
    expanded: bool = False

    @staticmethod
    def make(
        c0: str = "",
        c1: str = "",
        c2: str = "",
        c3: str = "",
        c4: str = "",
        c5: str = "",
        *,
        expanded: bool = False,
    ) -> "TreeNode":
        return TreeNode((c0, c1, c2, c3, c4, c5), expanded=expanded)


def _add_sub_xor_children(asx: AddSubXorResult) -> List[TreeNode]:
    nodes: List[TreeNode] = []
    for e in asx.add_xor:
        nodes.append(
            TreeNode.make(
                f"Add: 0x{e.k1:02X}",
                f"Xor: 0x{e.k2:02X}",
                "",
                "",
                "",
                fmt_bytes_compact(e.decrypted),
            )
        )
    for e in asx.xor_sub:
        nodes.append(
            TreeNode.make(
                f"Xor: 0x{e.k1:02X}",
                f"Sub: 0x{e.k2:02X}",
                "",
                "",
                "",
                fmt_bytes_compact(e.decrypted),
            )
        )
    return nodes


def _add_sub_xor_node(asx: AddSubXorResult) -> Optional[TreeNode]:
    if not asx.matched:
        return None
    node = TreeNode.make("AddSubXor")
    node.children.extend(_add_sub_xor_children(asx))
    return node


# ---------------------------------------------------------------------------
# Normal Decrypt ("正常解密" — matches 0x19eb0..0x24000)
# ---------------------------------------------------------------------------

def _run_shift_rot_asx_suite(
    cipher: bytes,
    plain: bytes,
    *,
    include_rot_then_shift: bool = True,
) -> List[TreeNode]:
    """
    Shared core analysis suite used in Pass 1 (Direct), Pass 2 (First Rot13), and Pass 3 (Last Rot13).
    """
    nodes: List[TreeNode] = []
    if not cipher or not plain:
        return nodes

    lm_c = left_move_all(cipher)
    rm_c = right_move_all(cipher)
    lr_c = left_rotate_all(cipher)

    # 1. Direct AddSubXor
    asx_direct = solve_add_sub_xor(cipher, plain)
    asx_node = _add_sub_xor_node(asx_direct)
    if asx_node is not None:
        nodes.append(asx_node)

    # 2. 解移位左旋 (Shift + LeftRotate combinations)
    shift_rot_children: List[TreeNode] = []

    # 2a. LeftMove -> LeftRotate
    for i, s_lm in enumerate(lm_c, start=1):
        for j, s_lr in enumerate(left_rotate_all(s_lm), start=1):
            if match_left_move(s_lr, plain):
                shift_rot_children.append(
                    TreeNode.make(
                        f"左移: {i}",
                        f"左旋: {j}",
                        "",
                        "",
                        "",
                        fmt_bytes_compact(s_lr),
                    )
                )

    # 2b. RightMove -> LeftRotate
    for i, s_rm in enumerate(rm_c, start=1):
        for j, s_lr in enumerate(left_rotate_all(s_rm), start=1):
            if match_right_move(s_lr, plain):
                shift_rot_children.append(
                    TreeNode.make(
                        f"右移: {i}",
                        f"左旋: {j}",
                        "",
                        "",
                        "",
                        fmt_bytes_compact(s_lr),
                    )
                )

    # 2c. LeftRotate -> LeftMove & LeftRotate -> RightMove
    if include_rot_then_shift:
        for i, s_lr in enumerate(lr_c, start=1):
            for j, s_lm in enumerate(left_move_all(s_lr), start=1):
                if match_left_move(s_lm, plain):
                    shift_rot_children.append(
                        TreeNode.make(
                            f"左旋: {i}次",
                            f"左移: {j}次",
                            "",
                            "",
                            "",
                            fmt_bytes_compact(s_lm),
                        )
                    )
            for j, s_rm in enumerate(right_move_all(s_lr), start=1):
                if match_right_move(s_rm, plain):
                    shift_rot_children.append(
                        TreeNode.make(
                            f"左旋: {i}次",
                            f"右移: {j}次",
                            "",
                            "",
                            "",
                            fmt_bytes_compact(s_rm),
                        )
                    )

    if shift_rot_children:
        sr_root = TreeNode.make("解移位左旋")
        sr_root.children.extend(shift_rot_children)
        nodes.append(sr_root)

    # 3. LeftMoveAddSubXor (LeftMove cipher -> AddSubXor -> plain; also tolerates trailing byte)
    lm_asx_children: List[TreeNode] = []
    for i, s_lm in enumerate(lm_c, start=1):
        asx = solve_add_sub_xor(s_lm, plain)
        if not asx.matched and len(plain) > 2:
            asx = solve_add_sub_xor(s_lm[:-1], plain[:-1])
        if asx.matched:
            step = TreeNode.make(f"左移:  {i}")
            step.children.append(_add_sub_xor_node(asx))  # type: ignore[arg-type]
            lm_asx_children.append(step)
    if lm_asx_children:
        root = TreeNode.make("LeftMoveAddSubXor")
        root.children.extend(lm_asx_children)
        nodes.append(root)

    # 4. RightMoveAddSubXor (RightMove cipher -> AddSubXor -> plain; also tolerates leading byte)
    rm_asx_children: List[TreeNode] = []
    for i, s_rm in enumerate(rm_c, start=1):
        asx = solve_add_sub_xor(s_rm, plain)
        if not asx.matched and len(plain) > 2:
            asx = solve_add_sub_xor(s_rm[1:], plain[1:])
        if asx.matched:
            step = TreeNode.make(f"右移:  {i}")
            step.children.append(_add_sub_xor_node(asx))  # type: ignore[arg-type]
            rm_asx_children.append(step)
    if rm_asx_children:
        root = TreeNode.make("RightMoveAddSubXor")
        root.children.extend(rm_asx_children)
        nodes.append(root)

    # 5. AddSubXor LeftMove (AddSubXor cipher -> RightMove i == plain, solved via LeftMove(plain, i))
    lm_p = left_move_all(plain)
    asx_lm_children: List[TreeNode] = []
    for i, p_lm in enumerate(lm_p, start=1):
        asx = solve_add_sub_xor(cipher, p_lm)
        if not asx.matched and len(plain) > 2:
            asx = solve_add_sub_xor(cipher[:-1], p_lm[:-1])
        if asx.matched:
            step = _add_sub_xor_node(asx)
            assert step is not None
            step.children.append(TreeNode.make(f"右移:  {i}"))
            asx_lm_children.append(step)
    if asx_lm_children:
        root = TreeNode.make("AddSubXor LeftMove")
        root.children.extend(asx_lm_children)
        nodes.append(root)

    # 6. AddSubXor RightMove (AddSubXor cipher -> LeftMove i == plain, solved via RightMove(plain, i))
    rm_p = right_move_all(plain)
    asx_rm_children: List[TreeNode] = []
    for i, p_rm in enumerate(rm_p, start=1):
        asx = solve_add_sub_xor(cipher, p_rm)
        if not asx.matched and len(plain) > 2:
            asx = solve_add_sub_xor(cipher[1:], p_rm[1:])
        if asx.matched:
            step = _add_sub_xor_node(asx)
            assert step is not None
            step.children.append(TreeNode.make(f"左移:  {i}"))
            asx_rm_children.append(step)
    if asx_rm_children:
        root = TreeNode.make("AddSubXor RightMove")
        root.children.extend(asx_rm_children)
        nodes.append(root)

    # 7. 左旋加减异或 (LeftRotate cipher -> AddSubXor -> plain)
    lr_asx_children: List[TreeNode] = []
    for i, s_lr in enumerate(lr_c, start=1):
        asx = solve_add_sub_xor(s_lr, plain)
        if asx.matched:
            step = TreeNode.make(f"左旋: {i}次")
            step.children.append(_add_sub_xor_node(asx))  # type: ignore[arg-type]
            lr_asx_children.append(step)
    if lr_asx_children:
        root = TreeNode.make("左旋加减异或")
        root.children.extend(lr_asx_children)
        nodes.append(root)

    # 8. 加减异或左旋 (AddSubXor cipher -> LeftRotate k -> plain, inverse of LeftRotate(k) is LeftRotate(8-k))
    lr_p = left_rotate_all(plain)
    asx_lr_children: List[TreeNode] = []
    for k in range(1, 8):
        inv_p = lr_p[7 - k]  # 8 - k rounds (1-based index 8-k => list index 7-k)
        asx = solve_add_sub_xor(cipher, inv_p)
        if asx.matched:
            step = _add_sub_xor_node(asx)
            assert step is not None
            step.children.append(TreeNode.make(f"左旋: {k}次"))
            asx_lr_children.append(step)
    if asx_lr_children:
        root = TreeNode.make("加减异或左旋")
        root.children.extend(asx_lr_children)
        nodes.append(root)

    return nodes


def normal_decrypt(cipher_raw: bytes, plain_raw: bytes) -> List[TreeNode]:
    """
    Run '正常解密' (on_DecryptBtn_clicked).
    Returns top-level TreeNodes ready for display in ResultTree.
    """
    cipher, plain = align_pair(cipher_raw, plain_raw)
    if not cipher or not plain:
        return []

    top_nodes: List[TreeNode] = []

    # 1. Add (8 / 16 / 32 bits)
    add8, add16, add32 = calc_add(cipher, plain)
    add_root = TreeNode.make("Add", expanded=True)
    verify_add8 = bytes((cipher[i] + add8[i]) & 0xFF for i in range(len(cipher)))
    add_root.children.append(
        TreeNode.make("密 + 明 (8bits)", fmt_bytes_spaced(add8), "", "", "", fmt_bytes_spaced(verify_add8))
    )
    if add16:
        verify_add16 = [
            ((cipher[2 * i] | (cipher[2 * i + 1] << 8)) + add16[i]) & 0xFFFF
            for i in range(len(add16))
        ]
        add_root.children.append(
            TreeNode.make("密 + 明 (16bits)", fmt_u16_spaced(add16), "", "", "", fmt_u16_spaced(verify_add16))
        )
    if add32:
        verify_add32 = [
            (
                (cipher[4 * i] | (cipher[4 * i + 1] << 8) | (cipher[4 * i + 2] << 16) | (cipher[4 * i + 3] << 24))
                + add32[i]
            )
            & 0xFFFFFFFF
            for i in range(len(add32))
        ]
        add_root.children.append(
            TreeNode.make("密 + 明 (32bits)", fmt_u32_spaced(add32), "", "", "", fmt_u32_spaced(verify_add32))
        )
    top_nodes.append(add_root)

    # 2. Sub (8 / 16 / 32 bits)
    sub8, sub16, sub32 = calc_sub(cipher, plain)
    sub_root = TreeNode.make("Sub", expanded=True)
    verify_sub8 = bytes((cipher[i] - sub8[i]) & 0xFF for i in range(len(cipher)))
    sub_root.children.append(
        TreeNode.make("密 - 明 (8bits)", fmt_bytes_spaced(sub8), "", "", "", fmt_bytes_spaced(verify_sub8))
    )
    if sub16:
        verify_sub16 = [
            ((cipher[2 * i] | (cipher[2 * i + 1] << 8)) - sub16[i]) & 0xFFFF
            for i in range(len(sub16))
        ]
        sub_root.children.append(
            TreeNode.make("密 - 明 (16bits)", fmt_u16_spaced(sub16), "", "", "", fmt_u16_spaced(verify_sub16))
        )
    if sub32:
        verify_sub32 = [
            (
                (cipher[4 * i] | (cipher[4 * i + 1] << 8) | (cipher[4 * i + 2] << 16) | (cipher[4 * i + 3] << 24))
                - sub32[i]
            )
            & 0xFFFFFFFF
            for i in range(len(sub32))
        ]
        sub_root.children.append(
            TreeNode.make("密 - 明 (32bits)", fmt_u32_spaced(sub32), "", "", "", fmt_u32_spaced(verify_sub32))
        )
    top_nodes.append(sub_root)

    # 3. Xor
    xor8 = calc_xor(cipher, plain)
    xor_root = TreeNode.make("Xor", expanded=True)
    verify_xor = bytes(cipher[i] ^ xor8[i] for i in range(len(cipher)))
    xor_root.children.append(
        TreeNode.make("密 ^ 明", fmt_bytes_spaced(xor8), "", "", "", fmt_bytes_spaced(verify_xor))
    )
    top_nodes.append(xor_root)

    # 4. Direct shift/rotate/AddSubXor suite
    top_nodes.extend(_run_shift_rot_asx_suite(cipher, plain, include_rot_then_shift=True))

    # 5. Rot13 first (apply Rot13 to cipher)
    c_rot13 = rot13(cipher)
    rot13_children: List[TreeNode] = []
    if c_rot13 == plain:
        rot13_children.append(TreeNode.make("Rot13", "", "", "", "", fmt_bytes_compact(c_rot13)))
    rot13_children.extend(_run_shift_rot_asx_suite(c_rot13, plain, include_rot_then_shift=True))
    if rot13_children:
        r_root = TreeNode.make("Rot13")
        r_root.children.extend(rot13_children)
        top_nodes.append(r_root)

    # 6. Last Rot13 (apply Rot13 to plain — equivalent to Rot13 at the end)
    p_rot13 = rot13(plain)
    if p_rot13 != plain:  # Only meaningful if Rot13 actually changes plain
        last_r_children = _run_shift_rot_asx_suite(cipher, p_rot13, include_rot_then_shift=True)
        if last_r_children:
            lr_root = TreeNode.make("Last Rot13")
            lr_root.children.extend(last_r_children)
            top_nodes.append(lr_root)

    return top_nodes


# ---------------------------------------------------------------------------
# Brute-force Decrypt ("穷举解密" — matches 0x138f0 ADD & 0x33c40 XOR)
# ---------------------------------------------------------------------------

def _iter_reverses(data: bytes) -> List[Tuple[int, bytes]]:
    """Reverse block sizes 2, 4, 8 (matches 0x3fa02..0x3fcf3)."""
    n = len(data)
    if n < 2 or (n & 1):
        return []
    out: List[Tuple[int, bytes]] = []
    for sz in (2, 4, 8):
        if n >= sz:
            out.append((sz, reverse_bytes(data, sz)))
    return out


def bruteforce_decrypt(
    cipher_raw: bytes,
    plain_raw: bytes,
    mode: str = "add",
    cancel_check: Optional[Callable[[], bool]] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> List[TreeNode]:
    """
    Run '穷举解密' for either mode='add' (ADD穷举结果集) or mode='xor' (XOR穷举结果集).
    Explores the exact 78-chain transformation graph from the original binary,
    using FastAddSubXorIndex for O(1) AddSubXor checks.
    """
    cipher, plain = align_pair(cipher_raw, plain_raw)
    n = len(cipher)
    if n == 0:
        return []

    is_add = mode.lower() == "add"
    prefix_tag = "Add:" if is_add else "Xor:"
    asx_idx = FastAddSubXorIndex(plain)

    results: List[TreeNode] = []

    def emit_row(steps: Sequence[str], result_bytes: bytes, asx: Optional[AddSubXorResult] = None) -> None:
        # Columns: [step0, step1, step2, step3, step4, result_hex] (pad to 5 step cols + 1 desc/result col)
        c = list(steps[:5]) + [""] * (5 - min(len(steps), 5))
        if asx is not None:
            node = TreeNode.make(c[0], c[1], c[2], c[3], c[4], "AddSubXor")
            node.children.extend(_add_sub_xor_children(asx))
            results.append(node)
        else:
            results.append(TreeNode.make(c[0], c[1], c[2], c[3], c[4], fmt_bytes_compact(result_bytes)))

    def check_terminal_ops(state: bytes, steps: List[str], allow_rot13: bool = True, allow_rev: bool = True) -> None:
        """Check AddSubXor, Rot13, Reverse(2/4/8) as terminal steps."""
        asx = asx_idx.solve(state)
        if asx.matched:
            emit_row(steps, state, asx=asx)
        if allow_rot13:
            r13 = rot13(state)
            if r13 == plain:
                emit_row(steps + ["Rot13"], r13)
        if allow_rev:
            for sz, rev in _iter_reverses(state):
                if rev == plain:
                    emit_row(steps + [f"反向字节顺序: {sz}"], rev)

    def check_shift_after_rot(state: bytes, steps: List[str]) -> None:
        """After LeftRotate: try LeftMove / RightMove (and terminal AddSubXor)."""
        for j, s_lm in enumerate(left_move_all(state), start=1):
            st = steps + [f"左移: {j}"]
            if match_left_move(s_lm, plain):
                emit_row(st, s_lm)
            else:
                asx = asx_idx.solve(s_lm)
                if asx.matched:
                    emit_row(st, s_lm, asx=asx)
        for j, s_rm in enumerate(right_move_all(state), start=1):
            st = steps + [f"右移: {j}"]
            if match_right_move(s_rm, plain):
                emit_row(st, s_rm)
            else:
                asx = asx_idx.solve(s_rm)
                if asx.matched:
                    emit_row(st, s_rm, asx=asx)

    def check_rot_after_shift(state: bytes, steps: List[str], deep: bool = True) -> None:
        """After LeftMove/RightMove: try LeftRotate (+ optionally terminal ops & another shift)."""
        for j, s_lr in enumerate(left_rotate_all(state), start=1):
            st = steps + [f"左旋: {j}"]
            if s_lr == plain:
                emit_row(st, s_lr)
            else:
                if deep:
                    check_terminal_ops(s_lr, st)
                    check_shift_after_rot(s_lr, st)
                else:
                    asx = asx_idx.solve(s_lr)
                    if asx.matched:
                        emit_row(st, s_lr, asx=asx)

    for k in range(256):
        if cancel_check and cancel_check():
            break
        if progress_cb and (k & 7) == 0:
            progress_cb(k, 256)

        if is_add:
            s1 = bytes((b + k) & 0xFF for b in cipher)
        else:
            s1 = bytes(b ^ k for b in cipher)

        k_label = f"{prefix_tag} {k:02X}"

        # Depth 0: direct Add/Xor match
        if s1 == plain:
            emit_row([k_label], s1)
            continue

        # Depth 1: AddSubXor directly on s1
        asx1 = asx_idx.solve(s1)
        if asx1.matched:
            emit_row([k_label], s1, asx=asx1)

        # Branch A: LeftMove (1..7)
        for i, s_lm in enumerate(left_move_all(s1), start=1):
            st1 = [k_label, f"左移: {i}"]
            if match_left_move(s_lm, plain):
                emit_row(st1, s_lm)
            else:
                check_terminal_ops(s_lm, st1)
                check_rot_after_shift(s_lm, st1, deep=True)

        # Branch B: RightMove (1..7)
        for i, s_rm in enumerate(right_move_all(s1), start=1):
            st1 = [k_label, f"右移: {i}"]
            if match_right_move(s_rm, plain):
                emit_row(st1, s_rm)
            else:
                check_terminal_ops(s_rm, st1)
                check_rot_after_shift(s_rm, st1, deep=True)

        # Branch C: LeftRotate (1..7)
        for i, s_lr in enumerate(left_rotate_all(s1), start=1):
            st1 = [k_label, f"左旋: {i}"]
            if s_lr == plain:
                emit_row(st1, s_lr)
            else:
                check_terminal_ops(s_lr, st1)
                # LeftRotate -> LeftMove -> (terminal ops | LeftRotate -> AddSubXor)
                for j, s_lm in enumerate(left_move_all(s_lr), start=1):
                    st2 = st1 + [f"左移: {j}"]
                    if match_left_move(s_lm, plain):
                        emit_row(st2, s_lm)
                    else:
                        check_terminal_ops(s_lm, st2)
                        check_rot_after_shift(s_lm, st2, deep=False)
                # LeftRotate -> RightMove -> (terminal ops | LeftRotate -> AddSubXor)
                for j, s_rm in enumerate(right_move_all(s_lr), start=1):
                    st2 = st1 + [f"右移: {j}"]
                    if match_right_move(s_rm, plain):
                        emit_row(st2, s_rm)
                    else:
                        check_terminal_ops(s_rm, st2)
                        check_rot_after_shift(s_rm, st2, deep=False)

        # Branch D: ReverseBytes (2, 4, 8)
        for sz, s_rev in _iter_reverses(s1):
            st1 = [k_label, f"反向字节顺序: {sz}"]
            if s_rev == plain:
                emit_row(st1, s_rev)
            else:
                check_terminal_ops(s_rev, st1, allow_rev=False)
                for j, s_lm in enumerate(left_move_all(s_rev), start=1):
                    if match_left_move(s_lm, plain):
                        emit_row(st1 + [f"左移: {j}"], s_lm)
                for j, s_rm in enumerate(right_move_all(s_rev), start=1):
                    if match_right_move(s_rm, plain):
                        emit_row(st1 + [f"右移: {j}"], s_rm)
                for j, s_lr in enumerate(left_rotate_all(s_rev), start=1):
                    st2 = st1 + [f"左旋: {j}"]
                    if s_lr == plain:
                        emit_row(st2, s_lr)
                    else:
                        check_terminal_ops(s_lr, st2)
                        check_shift_after_rot(s_lr, st2)

        # Branch E: Rot13
        s_r13 = rot13(s1)
        st_r = [k_label, "Rot13"]
        if s_r13 == plain:
            emit_row(st_r, s_r13)
        elif s_r13 != s1:  # Prune no-op Rot13 when no ASCII letters changed
            check_terminal_ops(s_r13, st_r, allow_rot13=False)
            for j, s_lm in enumerate(left_move_all(s_r13), start=1):
                st2 = st_r + [f"左移: {j}"]
                if match_left_move(s_lm, plain):
                    emit_row(st2, s_lm)
                else:
                    check_terminal_ops(s_lm, st2)
                    check_rot_after_shift(s_lm, st2, deep=False)
            for j, s_rm in enumerate(right_move_all(s_r13), start=1):
                st2 = st_r + [f"右移: {j}"]
                if match_right_move(s_rm, plain):
                    emit_row(st2, s_rm)
                else:
                    check_terminal_ops(s_rm, st2)
                    check_rot_after_shift(s_rm, st2, deep=False)
            for j, s_lr in enumerate(left_rotate_all(s_r13), start=1):
                st2 = st_r + [f"左旋: {j}"]
                if s_lr == plain:
                    emit_row(st2, s_lr)
                else:
                    check_terminal_ops(s_lr, st2)
                    check_shift_after_rot(s_lr, st2)

    if progress_cb:
        progress_cb(256, 256)

    return results
