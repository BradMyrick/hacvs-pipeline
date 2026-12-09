import json
import tempfile
import unittest
from pathlib import Path

import layout_diff as ld

# The type strings below are the ones Foundry 1.9.0 writes (see
# tests/fixtures/forge-1.9.0/storage-layout.json). An earlier fixture used a
# made-up format, which is how a parser that understood neither went unnoticed.
GAP = "t_array(t_uint256)49_storage"
GAP_48 = "t_array(t_uint256)48_storage"


def write(obj) -> Path:
    p = Path(tempfile.mkdtemp()) / "layout.json"
    p.write_text(json.dumps(obj))
    return p


def row(label, type_, slot):
    return {"contract": "Vault", "label": label, "type": type_, "offset": 0, "slot": str(slot)}


BASE = {"storage": [row("owner", "t_address", 0), row("totalShares", "t_uint256", 1),
                    row("__gap", GAP, 2)]}


def diff(base, cur) -> tuple[int, dict]:
    out = Path(tempfile.mkdtemp()) / "r.json"
    rc = ld.main(["--baseline", str(write(base)), "--current", str(write(cur)),
                  "--contract", "Vault", "--out", str(out)])
    return rc, json.loads(out.read_text())


class TestArrayLength(unittest.TestCase):
    def test_reads_what_foundry_writes(self):
        self.assertEqual(ld._array_length({}, {"type": "t_array(t_uint256)49_storage"}), 49)
        self.assertEqual(ld._array_length({}, {"type": "t_array(t_address)3_storage"}), 3)

    def test_a_nested_element_type_still_gives_the_length(self):
        nested = "t_array(t_contract(Share)5)12_storage"
        self.assertEqual(ld._array_length({}, {"type": nested}), 12)

    def test_anything_else_is_not_a_fixed_array(self):
        for t in ("t_array(t_uint256)dyn_storage", "t_uint256", "t_mapping(t_address,t_bool)", "t_mapping($t_address,$t_uint256)",
                  "uint256[49]", "", None):
            with self.subTest(type=t):
                self.assertIsNone(ld._array_length({}, {"type": t}))


class TestGap(unittest.TestCase):
    def test_a_gap_left_too_large_after_an_insertion_is_reported(self):
        cur = {"storage": [row("owner", "t_address", 0), row("totalShares", "t_uint256", 1),
                           row("newVar", "t_uint256", 2), row("__gap", GAP, 3)]}
        rc, report = diff(BASE, cur)
        self.assertEqual(rc, 2)
        self.assertTrue(report["gap_issues"], report)

    def test_a_gap_shrunk_by_the_insertion_is_clean(self):
        cur = {"storage": [row("owner", "t_address", 0), row("totalShares", "t_uint256", 1),
                           row("newVar", "t_uint256", 2), row("__gap", GAP_48, 3)]}
        rc, report = diff(BASE, cur)
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["gap_issues"], [])

    def test_an_append_after_the_gap_leaves_it_alone(self):
        cur = {"storage": BASE["storage"] + [row("newVar", "t_uint256", 51)]}
        rc, report = diff(BASE, cur)
        self.assertEqual(rc, 0, report)


class TestLayoutDiff(unittest.TestCase):
    def test_safe_append(self):
        cur = {"storage": BASE["storage"] + [
            {"contract": "Vault", "label": "newVar", "type": "t_uint256", "offset": 0, "slot": "51"}]}
        self.assertEqual(diff(BASE, cur)[0], 0)

    def test_slot_move_detected(self):
        cur = {"storage": [row("totalShares", "t_uint256", 0), row("owner", "t_address", 1),
                           row("__gap", GAP, 2)]}
        rc, report = diff(BASE, cur)
        self.assertEqual(rc, 2)
        self.assertTrue(any("slot moved" in c["issue"] for c in report["collisions"]))

    def test_insertion_before_existing_detected(self):
        cur = {"storage": [row("inserted", "t_uint256", 0)] + BASE["storage"]}
        self.assertEqual(diff(BASE, cur)[0], 2)

    def test_a_removed_variable_is_a_collision(self):
        cur = {"storage": [row("owner", "t_address", 0), row("__gap", GAP, 2)]}
        rc, report = diff(BASE, cur)
        self.assertEqual(rc, 2)
        self.assertTrue(any("removed" in c["issue"] for c in report["collisions"]))


if __name__ == "__main__":
    unittest.main()
