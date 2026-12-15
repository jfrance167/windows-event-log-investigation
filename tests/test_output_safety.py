"""Regression tests use only disposable copies of local fixtures."""

import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import windows_event_analyzer as app

ROOT = Path(__file__).resolve().parents[1]


class OutputSafetyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "tests")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.sources = [self.root / "events.jsonl"]
        self.sources[0].write_bytes((ROOT / "samples/lab_events.jsonl").read_bytes())
        self.args = ["analyze", str(self.sources[0])]
        self.original = [path.read_bytes() for path in self.sources]

    def invoke(self, dest):
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            return app.main([*self.args, "--output", str(dest)])

    def assert_preserved(self):
        self.assertEqual([path.read_bytes() for path in self.sources], self.original)

    def test_path_resolution_failures_return_usage_error(self):
        dest = self.root / "report.txt"
        with patch.object(Path, "expanduser", side_effect=RuntimeError("unknown home")):
            self.assertEqual(self.invoke(dest), 2)
        with patch.object(Path, "resolve", side_effect=OSError("path unavailable")):
            self.assertEqual(self.invoke(dest), 2)
        self.assertFalse(dest.exists())
        self.assert_preserved()

    def test_direct_and_parent_aliases(self):
        for source in self.sources:
            nested = source.parent / "nested"
            nested.mkdir(exist_ok=True)
            for dest in (source, nested / ".." / source.name):
                with self.subTest(dest=dest):
                    self.assertEqual(self.invoke(dest), 2)
                    self.assert_preserved()

    def test_existing_destination_with_matching_identity(self):
        dest = self.root / "existing.txt"
        dest.write_bytes(b"retained")
        with patch.object(os.path, "samestat", return_value=True):
            self.assertEqual(self.invoke(dest), 2)
        self.assertEqual(dest.read_bytes(), b"retained")
        self.assert_preserved()

    def test_hard_link_aliases(self):
        for idx, source in enumerate(self.sources):
            dest = self.root / f"alias-{idx}.txt"
            try:
                dest.hardlink_to(source)
            except PermissionError:
                if os.name != "nt":
                    raise
                self.skipTest("Hard links unavailable on this Windows host")
            self.assertEqual(self.invoke(dest), 2)
            self.assert_preserved()

    def test_symbolic_link(self):
        dest = self.root / "link.txt"
        try:
            dest.symlink_to(self.sources[0])
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable")
        self.assertEqual(self.invoke(dest), 2)
        self.assert_preserved()

    def test_separate_destination_and_invalid_parent(self):
        dest = self.root / "out" / "report.txt"
        self.assertEqual(self.invoke(dest), 0)
        self.assertTrue(dest.read_bytes())
        dest.write_bytes(b"stale" * 8192)
        self.assertEqual(self.invoke(dest), 0)
        self.assertNotIn(b"stale" * 100, dest.read_bytes())
        self.assertEqual(self.invoke(dest / "invalid"), 2)
        self.assert_preserved()
