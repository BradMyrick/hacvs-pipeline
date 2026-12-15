"""Every document under docs/ is one the pipeline names.

The owner, 2026-12-15, on what stays public: "if the pipeline uses it in any way it
stays." Checked that day. The fourteen runbooks are required by make verify.
docs/OPERATIONS is named by doctor's messages and by the scaffold's foundry.toml.
docs/DASHBOARD is named by the operator UI. The secrets policy and the interaction
points under docs/ were named by nothing and left the repository; their content is
the owner's, in HACVSP.md, which git ignores.

This test holds the rule for docs/. A document there that no file outside docs/ names
is not published.
"""
import unittest

import support  # puts lib/ on sys.path
from hacvsp import brand


class DocsAreUsedByThePipeline(unittest.TestCase):
    def test_every_doc_under_docs_is_named_outside_docs(self):
        known = brand.scanned_files()
        docs = [path for path in known if path.startswith("docs/") and path.endswith(".md")]
        self.assertTrue(docs, "docs/ holds no document")
        others = [(path, (brand.REPO_ROOT / path).read_text(encoding="utf-8", errors="replace"))
                  for path in known if not path.startswith("docs/")]
        for doc in docs:
            name = doc.rsplit("/", 1)[-1]
            namers = sorted(path for path, text in others if name in text)
            with self.subTest(doc=doc):
                self.assertTrue(namers, f"{doc} is named by no file outside docs/")


if __name__ == "__main__":
    unittest.main()
