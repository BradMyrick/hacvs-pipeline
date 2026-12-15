import shutil
import json
import sys
import tempfile
import unittest
from pathlib import Path

import access_matrix as am


def fn_node(name, visibility, params=None, modifiers=(), mutability="nonpayable", body="{}"):
    return {
        "nodeType": "FunctionDefinition", "name": name, "visibility": visibility,
        "stateMutability": mutability,
        "parameters": {"parameters": [
            {"typeName": {"description": t}} for t in (params or [])
        ]},
        "modifiers": [
            {"modifierName": {"name": m}, "arguments": []} for m in modifiers
        ],
        "body": body,
    }


def contract_node(name, fns):
    return {"nodeType": "ContractDefinition", "name": name, "kind": "contract",
            "nodes": fns}


def fake_build_info(ast):
    import json, tempfile
    from pathlib import Path
    d = Path(tempfile.mkdtemp())
    (d / "bi.json").write_text(json.dumps(
        {"output": {"sources": {"src/X.sol": {"ast": {"nodes": ast}}}}}))
    return d


def _contract(build_info, name):
    """A contract's node in a parsed build-info from the fixture."""
    return next(node for node in build_info["output"]["sources"]["src/Counter.sol"]["ast"]["nodes"]
                if node.get("nodeType") == "ContractDefinition" and node.get("name") == name)


def real_build_info():
    """The AST solc 0.8.38 wrote for tests/fixtures/forge-1.9.0/sources/src/Counter.sol,
    with a test contract and an interface compiled beside it. See the README there."""
    d = Path(tempfile.mkdtemp())
    shutil.copy(ROOT / "tests" / "fixtures" / "forge-1.9.0" / "build-info.json", d / "bi.json")
    return d


ROOT = Path(__file__).resolve().parents[2]


class TestAccessMatrix(unittest.TestCase):
    def test_role_classification(self):
        rows = am.extract(fake_build_info([contract_node("Vault", [
            fn_node("setFee", "external", ["uint256"], ["onlyOwner"]),
            fn_node("sweep", "external", ["address", "uint256"], ["onlyRole", "nonReentrant"]),
            fn_node("deposit", "external", ["address", "uint256"]),
            fn_node("pause", "external", ["bool"], ["onlyEmergency", "whenNotPaused"]),
            fn_node("peek", "external", [], [], mutability="view"),
        ])]))
        by_fn = {r["function"]: r for r in rows}
        self.assertEqual(by_fn["setFee"]["allowed_roles"], ["OWNER"])
        self.assertEqual(by_fn["sweep"]["allowed_roles"], ["ROLE"])
        self.assertEqual(by_fn["deposit"]["allowed_roles"], ["PUBLIC"])
        self.assertTrue(by_fn["pause"]["is_pausable"])
        self.assertFalse(by_fn["peek"]["state_changing"])

    def test_harness_generation_revert_rows(self):
        rows = am.extract(fake_build_info([contract_node("Vault", [
            fn_node("setFee", "external", ["uint256"], ["onlyOwner"]),
            fn_node("deposit", "external", ["address", "uint256"]),
            fn_node("exotic", "external", ["uint256[2]"], ["onlyOwner"]),
        ])]))
        harness = am.generate_harness(rows, "Vault")
        self.assertIn("function test_matrix_Vault_setFee", harness)
        self.assertIn("vm.expectRevert();", harness)
        self.assertIn("matrix_Vault_exotic", harness)  # flagged as manual row

    def test_an_unwired_harness_names_what_is_missing(self):
        rows = am.extract(fake_build_info([contract_node("Vault", [
            fn_node("setFee", "external", ["uint256"], ["onlyOwner"])])]))
        harness = am.generate_harness(rows, None)
        self.assertIn("import {UNWIRED_TARGET_CONTRACT} from", harness)
        # The name of what is not wired yet is not a marker of deferred work.
        # Written apart here, so this line is not itself such a marker.
        self.assertNotIn("TO" + "DO", harness)
    def test_a_build_info_that_holds_no_ast_is_an_error_naming_the_file(self):
        """Without --build-info forge still writes a file into out/build-info/. It
        used to be skipped, and the matrix came out empty with no word."""
        d = Path(tempfile.mkdtemp())
        shutil.copy(ROOT / "tests" / "fixtures" / "forge-1.9.0" / "build-info-stub.json",
                    d / "stub.json")
        with self.assertRaises(ValueError) as caught:
            am.extract(d)
        self.assertIn("stub.json holds no AST", str(caught.exception))
        self.assertIn("without --build-info", str(caught.exception))

    def test_a_contract_two_files_define_differently_is_an_error(self):
        """A directory can hold a file from an older build. Merging both would
        put a stale contract in the matrix."""
        d = real_build_info()
        older = json.loads((d / "bi.json").read_text())
        counter = _contract(older, "Counter")
        # The same contract, defined differently: one function has another name.
        next(n for n in counter["nodes"] if n.get("nodeType") == "FunctionDefinition")["name"] = "renamed"
        (d / "old.json").write_text(json.dumps(older))
        with self.assertRaises(ValueError) as caught:
            am.extract(d)
        self.assertIn("Counter in src/Counter.sol is defined in both bi.json and old.json",
                      str(caught.exception))

    def test_a_contract_two_files_define_alike_is_listed_once(self):
        """forge writes one file per compile, so the same source can be there twice."""
        d = real_build_info()
        shutil.copy(d / "bi.json", d / "again.json")
        rows = am.extract(d)
        names = [(r["contract"], r["function"]) for r in rows]
        self.assertEqual(len(rows), len(set(names)))

    def test_a_build_info_that_does_not_parse_is_an_error_naming_the_file(self):
        d = real_build_info()
        (Path(d) / "broken.json").write_text("{not json")
        with self.assertRaises(ValueError) as caught:
            am.extract(Path(d))
        self.assertIn("broken.json", str(caught.exception))

    def test_every_guarded_row_gets_a_revert_test_and_open_rows_do_not(self):
        rows = am.extract(real_build_info())
        harness = am.generate_harness(rows, "Counter")
        for row in rows:
            name = am.row_test_name(row["contract"], row["function"])
            if not row["state_changing"]:
                self.assertNotIn(f"function {name}(", harness)
                continue
            body = harness.split(f"function {name}()")[1].split("}", 1)[0]
            self.assertEqual("vm.expectRevert();" in body, row["allowed_roles"] != ["PUBLIC"],
                             f"{name}: {row['allowed_roles']}")


class TestRealAstShapes(unittest.TestCase):
    """Two shapes a hand-written fixture got wrong. In the AST that build-info
    carries, a comparison is BinaryOperation (not BinaryExpression), and a
    contract's kind is contractKind (not kind). Code written against the wrong
    names finds no guard and no library, and says nothing."""

    def rows(self):
        return {r["function"]: r for r in am.extract(real_build_info())}

    def test_a_require_on_msg_sender_is_not_public(self):
        row = self.rows()["setNumber"]
        self.assertEqual(row["allowed_roles"], ["OWNER"])
        self.assertEqual(row["guards"], [{"kind": "comparison", "via": "sender",
                                          "operator": "==", "with": "owner", "role": "OWNER"}])

    def test_an_if_revert_on_msg_sender_is_not_public(self):
        self.assertEqual(self.rows()["setTotal"]["allowed_roles"], ["OWNER"])

    def test_a_role_check_that_takes_the_sender_is_not_public(self):
        row = self.rows()["adminOnly"]
        self.assertEqual(row["allowed_roles"], ["ROLE(ADMIN_ROLE)"])
        self.assertEqual([g["kind"] for g in row["guards"]], ["call"])

    def test_an_internal_check_function_is_followed(self):
        row = self.rows()["viaCheck"]
        self.assertEqual(row["allowed_roles"], ["OWNER"])
        self.assertEqual(row["guards"], [{"kind": "call", "name": "_checkOwner", "role": "OWNER"}])

    def test_a_modifier_is_judged_by_name_then_by_its_body(self):
        self.assertEqual(self.rows()["viaModifier"]["allowed_roles"], ["OPERATOR"])

    def test_a_tx_origin_guard_is_flagged(self):
        row = self.rows()["originGuarded"]
        self.assertEqual(row["allowed_roles"], ["OWNER"])
        self.assertTrue(row["uses_tx_origin"])

    def test_a_revert_of_a_custom_error_is_not_a_check(self):
        self.assertEqual([g["kind"] for g in self.rows()["setTotal"]["guards"]], ["comparison"])

    def test_what_is_really_public_stays_public(self):
        rows = self.rows()
        self.assertEqual(rows["open"]["allowed_roles"], ["PUBLIC"])
        self.assertTrue(rows["open"]["state_changing"])
        self.assertFalse(rows["viewy"]["state_changing"])

    def test_interfaces_and_libraries_are_not_entry_points(self):
        rows = am.extract(real_build_info())
        self.assertEqual(sorted({r["contract"] for r in rows}), ["Counter"])
        self.assertEqual(sorted({r["source"] for r in rows}), ["src/Counter.sol"])
        self.assertEqual(len(rows), 9)

    def test_the_minimal_shapes_by_name(self):
        comparison = {"nodeType": "BinaryOperation", "operator": "!=",
                      "leftExpression": {"nodeType": "MemberAccess", "memberName": "sender",
                                         "expression": {"nodeType": "Identifier", "name": "msg"}},
                      "rightExpression": {"nodeType": "Identifier", "name": "owner"}}
        self.assertEqual(am.is_sender(comparison["leftExpression"]), "sender")
        self.assertEqual(am.contract_kind({"contractKind": "library"}), "library")
        self.assertEqual(am.contract_kind({"kind": "interface"}), "interface")
        self.assertEqual(am.contract_kind({}), "contract")

    def test_a_test_name_is_the_same_wherever_the_test_lives(self):
        self.assertEqual(am.row_test_name("Vault", "setFee"), "test_matrix_Vault_setFee")
        self.assertEqual(am.row_test_name("Vault", "transfer[2]"), "test_matrix_Vault_transfer_2")


class TheHarnessCompiler(unittest.TestCase):
    """The solc pull request (D63, D65): with several compilers carried, a harness written
    for another compiler does not compile in the client's project. So the harness is written
    for the one the client's build used."""

    ROWS = am.extract(fake_build_info([contract_node("Vault", [
        fn_node("setFee", "external", ["uint256"], ["onlyOwner"])])]))

    def test_the_pragma_is_the_build_s_compiler_up_to_the_next_minor_line(self):
        self.assertEqual(am.harness_pragma("0.8.38"), "pragma solidity >=0.8.38 <0.9.0;")
        self.assertEqual(am.harness_pragma("0.8.39"), "pragma solidity >=0.8.39 <0.9.0;")
        self.assertEqual(am.harness_pragma("0.9.0"), "pragma solidity >=0.9.0 <0.10.0;")

    def test_the_harness_is_written_for_the_compiler_given_and_the_pin_s_default_without_one(self):
        self.assertIn("pragma solidity >=0.9.0 <0.10.0;", am.generate_harness(self.ROWS, "Vault", "0.9.0"))
        sys.path.insert(0, str(ROOT / "lib"))
        from hacvsp import spec
        default = spec.compilers()[0]["version"]
        self.assertIn(am.harness_pragma(default), am.generate_harness(self.ROWS, "Vault"))

    REAL = ROOT / "tests" / "fixtures" / "forge-1.9.0" / "build-info.json"

    def test_the_build_s_compiler_is_read_from_the_sealed_build_info(self):
        """The real build-info of one build by forge 1.9.0 and solc 0.8.38."""
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "build-info.json").write_bytes(self.REAL.read_bytes())
            self.assertEqual(am.build_compiler(Path(td)), "0.8.38")

    def test_a_sealed_build_by_two_compilers_is_refused_naming_both(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "a.json").write_bytes(self.REAL.read_bytes())
            (d / "b.json").write_text(self.REAL.read_text().replace(
                '"solcVersion":"0.8.38"', '"solcVersion":"0.9.0"'))
            self.assertNotEqual((d / "a.json").read_text(), (d / "b.json").read_text())
            with self.assertRaises(ValueError) as caught:
                am.build_compiler(d)
        self.assertIn("the sealed build-info names 2 compiler(s) (0.8.38, 0.9.0)", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
