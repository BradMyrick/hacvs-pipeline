"""Suppression and exception entries: what makes one valid, and what makes a suppression
cover a finding. An entry is data; whether it is ratified is settled elsewhere."""
import unittest

from hacvsp import governance

COMMIT = "c" * 40


class Recorder:
    def __init__(self):
        self.checks = []
        self.details = {}

    def add(self, id, ok, detail="", blocking=True):
        self.checks.append((id, ok, detail))
        return ok

    def note(self, key, value):
        self.details[key] = value


DEPENDENCY = {"tool": "trivy", "finding_id": "CVE-2026-0001", "file": "package-lock.json",
              "commit": COMMIT, "justification": "not reachable", "reviewer": "brad",
              "package": "left-pad"}
CODE = {"tool": "slither", "finding_id": "reentrancy-eth", "file": "src/Vault.sol",
        "commit": COMMIT, "justification": "guarded", "reviewer": "brad", "line_range": "120-134"}


class Validity(unittest.TestCase):
    def test_a_specific_entry_is_valid(self):
        for entry in (DEPENDENCY, CODE):
            with self.subTest(entry=entry["tool"]):
                self.assertIsNone(governance._valid(entry, COMMIT))

    def test_each_of_these_makes_an_entry_invalid(self):
        for change, why in (
                ({"tool": "any"}, "would suppress every engine"),
                ({"tool": "*"}, "would suppress every engine"),
                ({"finding_id": ""}, "missing finding_id"),
                ({"file": ""}, "missing file"),
                ({"justification": " "}, "missing justification"),
                ({"reviewer": ""}, "missing reviewer"),
                ({"commit": "d" * 40}, "not the audited commit"),
                ({"line_range": "", "function": "", "package": ""}, "needs a line_range, a function or a package"),
        ):
            with self.subTest(change=change):
                problem = governance._valid(dict(CODE, **change), COMMIT)
                self.assertIsNotNone(problem)
                self.assertIn(why, problem)

    def test_a_code_finding_may_be_located_by_function(self):
        by_function = dict(CODE, line_range="", function="withdraw")
        self.assertIsNone(governance._valid(by_function, COMMIT))


ANALYSIS = {"tool": "mythril", "finding_id": "analysis-error", "file": "src/Vault.sol",
            "kind": "analysis", "commit": COMMIT, "justification": "cannot be compiled alone",
            "reviewer": "brad"}


class Exceptions(unittest.TestCase):
    def test_an_analysis_exception_is_about_a_file_and_needs_no_locator(self):
        self.assertIsNone(governance._valid_exception(ANALYSIS, COMMIT))

    def test_the_other_kinds_still_need_a_locator(self):
        for kind in ("coverage", "mutation"):
            with self.subTest(kind=kind):
                self.assertEqual(governance._valid_exception(dict(ANALYSIS, kind=kind), COMMIT),
                                 "needs a line_range, a function or a package")

    def test_an_analysis_exception_needs_every_field_a_suppression_needs(self):
        for change, why in (({"tool": "any"}, "would suppress every engine"),
                            ({"finding_id": ""}, "missing finding_id"),
                            ({"file": ""}, "missing file"),
                            ({"justification": " "}, "missing justification"),
                            ({"reviewer": ""}, "missing reviewer"),
                            ({"commit": "d" * 40}, repr("d" * 40))):
            with self.subTest(change=change):
                self.assertIn(why, governance._valid_exception(dict(ANALYSIS, **change), COMMIT))

    def test_an_unknown_kind_is_refused(self):
        waiver = dict(ANALYSIS, kind="waiver", line_range="1-2")
        self.assertIn("is not one of", governance._valid_exception(waiver, COMMIT))

    def test_an_entry_that_is_not_an_object_is_refused(self):
        self.assertEqual(governance._valid_exception(["x"], COMMIT), "entry is not an object")


class Covers(unittest.TestCase):
    def cve(self, **kw):
        kw.setdefault("package", "left-pad")
        return governance.covers(DEPENDENCY, tool="trivy", finding_id="CVE-2026-0001", **kw)

    def test_a_dependency_entry_needs_tool_finding_and_package(self):
        self.assertTrue(self.cve())
        self.assertFalse(governance.covers(DEPENDENCY, tool="npm-audit", finding_id="CVE-2026-0001",
                                           package="left-pad"))
        self.assertFalse(governance.covers(DEPENDENCY, tool="trivy", finding_id="CVE-2026-0002",
                                           package="left-pad"))
        self.assertFalse(self.cve(package="other-pad"))
        self.assertFalse(self.cve(package=None))
        self.assertFalse(self.cve(file="yarn.lock"))

    def test_a_line_range_entry_needs_an_overlapping_range(self):
        base = dict(tool="slither", finding_id="reentrancy-eth", line_range="120-134")

        def covers(**kw):
            return governance.covers(base, tool="slither", finding_id="reentrancy-eth", **kw)

        self.assertTrue(covers(line_range="125-130"))
        self.assertTrue(covers(line_range="134-140"))
        self.assertFalse(covers(line_range="135-140"))
        self.assertFalse(covers(line_range=None))
        self.assertFalse(covers(line_range="nonsense"))

    def test_a_function_entry_needs_that_function(self):
        base = dict(tool="event-audit", finding_id="missing-event", file="src/V.sol",
                    function="setFee")

        def covers(**kw):
            return governance.covers(base, tool="event-audit", finding_id="missing-event", **kw)

        self.assertTrue(covers(file="src/V.sol", function="setFee"))
        self.assertFalse(covers(file="src/V.sol", function="setCap"))
        self.assertFalse(covers(file="src/Other.sol", function="setFee"))

    def test_the_same_entry_does_not_cover_another_finding(self):
        self.assertFalse(governance.covers(CODE, tool="slither", finding_id="arbitrary-send-eth",
                                           line_range="120-134"))


if __name__ == "__main__":
    unittest.main()
