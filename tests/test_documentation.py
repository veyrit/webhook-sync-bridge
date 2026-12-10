"""Check the published evidence index against the source and the test suite."""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = (ROOT / "README.md", ROOT / "docs/CLAIMS.md")
REFERENCE = re.compile(
    r"(?<![\w/.-])((?:webhook_bridge|scripts|tests|examples|docs)/[\w./-]+\.(?:py|md|json|svg))"
    r"(?:::(\w+(?:\.\w+)*))?"
)


class DocumentationTests(unittest.TestCase):
    def test_cited_paths_and_symbols(self):
        for doc in DOCS:
            for relative, symbol in REFERENCE.findall(doc.read_text("utf-8")):
                with self.subTest(document=doc.name, path=relative, symbol=symbol):
                    path = ROOT / relative
                    self.assertTrue(path.is_file(), relative)
                    if symbol:
                        node = ast.parse(path.read_text("utf-8"))
                        for part in symbol.split("."):
                            matches = [child for child in node.body if getattr(child, "name", None) == part]
                            self.assertEqual(len(matches), 1, f"{relative}::{symbol}")
                            node = matches[0]
                        self.assertIsInstance(node, (ast.FunctionDef, ast.ClassDef))
                        if relative.startswith("tests/"):
                            self.assertTrue(node.name.startswith("test_"))

    def test_claim_index_coverage(self):
        readme, ledger = [path.read_text("utf-8") for path in DOCS]
        sections = re.split(r"^## (.+)$", ledger, flags=re.MULTILINE)
        headings = set()
        for title, content in zip(sections[1::2], sections[2::2], strict=True):
            headings.add(title.lower().strip().replace(" ", "-"))
            refs = REFERENCE.findall(content)
            self.assertTrue(any(p.startswith(("webhook_bridge/", "scripts/")) and sym for p, sym in refs), title)
            self.assertTrue(any(p.startswith("tests/") and ".test_" in sym for p, sym in refs), title)
        cited = set(re.findall(r"\]\(docs/CLAIMS\.md#([a-z-]+)\)", readme))
        self.assertGreater(len(cited), 0)
        self.assertEqual(cited, headings)

    def test_local_markdown_links(self):
        for doc in DOCS:
            for target in re.findall(r"\]\(([^)]+)\)", doc.read_text("utf-8")):
                relative = target.split("#", 1)[0]
                if relative:
                    self.assertTrue((doc.parent / relative).is_file(), target)
