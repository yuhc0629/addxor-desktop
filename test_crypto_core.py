"""Unit tests & performance verification for crypto_core."""

import random
import time
import unittest

from crypto_core import (
    FastAddSubXorIndex,
    align_pair,
    bruteforce_decrypt,
    calc_add,
    calc_sub,
    calc_xor,
    left_move_all,
    left_rotate_all,
    match_left_move,
    match_right_move,
    normal_decrypt,
    parse_hex_bytes,
    reverse_bytes,
    right_move_all,
    rot13,
    solve_add_sub_xor,
)


class TestCryptoCore(unittest.TestCase):
    def test_parse_and_align(self):
        self.assertEqual(parse_hex_bytes("11223344"), bytes([0x11, 0x22, 0x33, 0x44]))
        self.assertEqual(parse_hex_bytes("abc"), bytes([0x0A, 0xBC]))
        c, p = align_pair(b"\x01\x02\x03\x04", b"\xAA\xBB")
        self.assertEqual((c, p), (b"\x01\x02", b"\xAA\xBB"))

    def test_add_sub_xor_widths(self):
        c = bytes.fromhex("11223344")
        p = bytes.fromhex("44332211")
        add8, add16, add32 = calc_add(c, p)
        self.assertEqual(bytes((c[i] + add8[i]) & 0xFF for i in range(4)), p)
        # 16-bit LE verification
        self.assertEqual(len(add16), 2)
        for i in range(2):
            cv = int.from_bytes(c[2 * i : 2 * i + 2], "little")
            pv = int.from_bytes(p[2 * i : 2 * i + 2], "little")
            self.assertEqual((cv + add16[i]) & 0xFFFF, pv)
        # 32-bit LE verification
        self.assertEqual(len(add32), 1)
        self.assertEqual(
            (int.from_bytes(c, "little") + add32[0]) & 0xFFFFFFFF,
            int.from_bytes(p, "little"),
        )

        sub8, sub16, sub32 = calc_sub(c, p)
        self.assertEqual(bytes((c[i] - sub8[i]) & 0xFF for i in range(4)), p)
        self.assertEqual(
            (int.from_bytes(c, "little") - sub32[0]) & 0xFFFFFFFF,
            int.from_bytes(p, "little"),
        )

        x = calc_xor(c, p)
        self.assertEqual(bytes(c[i] ^ x[i] for i in range(4)), p)

    def test_bitstream_shifts_and_boundary_match(self):
        # 0x81 0x80 << 1 => byte0 = (0x81<<1)&FF | 1 = 0x03, byte1 = 0x00
        lms = left_move_all(bytes([0x81, 0x80]))
        self.assertEqual(lms[0], bytes([0x03, 0x00]))
        self.assertTrue(match_left_move(lms[0], bytes([0x03, 0xFF])))

        # 0x01 0x02 >> 1 => byte0 = 0x00, byte1 = 0x81
        rms = right_move_all(bytes([0x01, 0x02]))
        self.assertEqual(rms[0], bytes([0x00, 0x81]))
        self.assertTrue(match_right_move(rms[0], bytes([0xFF, 0x81])))

    def test_left_rotate_period_8(self):
        data = bytes([0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x42])
        rounds = left_rotate_all(data)
        self.assertEqual(len(rounds), 7)
        # Applying 1 more round to round 7 must return the exact original bytes!
        round8 = left_rotate_all(rounds[6])[0]
        self.assertEqual(round8, data)

    def test_rot13_and_reverse_bytes(self):
        self.assertEqual(rot13(b"Hello, 123!"), b"Uryyb, 123!")
        self.assertEqual(rot13(rot13(b"Hello, 123!")), b"Hello, 123!")
        self.assertEqual(reverse_bytes(bytes.fromhex("11223344"), 2), bytes.fromhex("22114433"))
        self.assertEqual(reverse_bytes(bytes.fromhex("11223344"), 4), bytes.fromhex("44332211"))

    def test_fast_index_matches_reference(self):
        rng = random.Random(2026)
        for length in (2, 3, 4, 8):
            plain = bytes(rng.randrange(256) for _ in range(length))
            idx = FastAddSubXorIndex(plain)
            for _ in range(200):
                # Test both random and planted solutions
                if rng.random() < 0.3:
                    k1, k2 = rng.randrange(256), rng.randrange(256)
                    if rng.random() < 0.5:
                        cipher = bytes(((b ^ k2) - k1) & 0xFF for b in plain)
                    else:
                        cipher = bytes(((b + k2) & 0xFF) ^ k1 for b in plain)
                else:
                    cipher = bytes(rng.randrange(256) for _ in range(length))

                ref = solve_add_sub_xor(cipher, plain)
                fast = idx.solve(cipher)
                self.assertEqual(
                    sorted((e.k1, e.k2, e.decrypted) for e in ref.add_xor),
                    sorted((e.k1, e.k2, e.decrypted) for e in fast.add_xor),
                )
                self.assertEqual(
                    sorted((e.k1, e.k2, e.decrypted) for e in ref.xor_sub),
                    sorted((e.k1, e.k2, e.decrypted) for e in fast.xor_sub),
                )

    def test_normal_decrypt_planted_cases(self):
        # Case 1: default pair 11223344 -> 44332211
        nodes = normal_decrypt(bytes.fromhex("11223344"), bytes.fromhex("44332211"))
        titles = [n.cols[0] for n in nodes]
        self.assertIn("Add", titles)
        self.assertIn("Sub", titles)
        self.assertIn("Xor", titles)

        # Case 2: Add 0x15 then Xor 0x5A
        cipher = bytes.fromhex("10203040")
        plain = bytes(((b + 0x15) & 0xFF) ^ 0x5A for b in cipher)
        nodes = normal_decrypt(cipher, plain)
        asx_nodes = [n for n in nodes if n.cols[0] == "AddSubXor"]
        self.assertTrue(asx_nodes)
        found = any(
            ch.cols[0] == "Add: 0x15" and ch.cols[1] == "Xor: 0x5A"
            for ch in asx_nodes[0].children
        )
        self.assertTrue(found)

        # Case 3: LeftRotate 3 times then Xor 0xAA then Sub 0x07
        s_lr = left_rotate_all(cipher)[2]
        plain3 = bytes(((b ^ 0xAA) - 0x07) & 0xFF for b in s_lr)
        nodes3 = normal_decrypt(cipher, plain3)
        self.assertTrue(any(n.cols[0] == "左旋加减异或" for n in nodes3))

    def test_bruteforce_decrypt_finds_chained_transforms_and_is_fast(self):
        # Plant: cipher -> Add 0x37 -> Reverse(4) -> LeftRotate 2 -> plain
        cipher = bytes.fromhex("11223344")
        s1 = bytes((b + 0x37) & 0xFF for b in cipher)
        s2 = reverse_bytes(s1, 4)
        plain = left_rotate_all(s2)[1]

        t0 = time.perf_counter()
        add_res = bruteforce_decrypt(cipher, plain, mode="add")
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 5.0, f"Bruteforce too slow: {elapsed:.2f}s")
        found = any(
            r.cols[0] == "Add: 37"
            and r.cols[1] == "反向字节顺序: 4"
            and r.cols[2] == "左旋: 2"
            for r in add_res
        )
        self.assertTrue(found, f"Expected chain not found in {[r.cols for r in add_res[:10]]}")

        # Plant: cipher -> Xor 0xA5 -> LeftMove 3 -> plain
        s1_x = bytes(b ^ 0xA5 for b in cipher)
        plain_x = left_move_all(s1_x)[2]
        xor_res = bruteforce_decrypt(cipher, plain_x, mode="xor")
        found_x = any(
            r.cols[0] == "Xor: A5" and r.cols[1] == "左移: 3"
            for r in xor_res
        )
        self.assertTrue(found_x)


if __name__ == "__main__":
    unittest.main()
