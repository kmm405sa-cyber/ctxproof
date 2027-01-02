"""Tests for integrity-checked content-addressed verification caching."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ctxproof.cache import VerificationCache, compute_cache_key, default_cache_dir
from tests.helpers import GitRepo, invoke


class VerificationCacheTests(unittest.TestCase):
    def test_default_cache_dir_never_writes_inside_repo(self) -> None:
        with GitRepo({"src/a.py": "x = 1\n"}) as repo:
            cdir = default_cache_dir(repo.root)
            self.assertNotIn(str(repo.root.resolve()), str(cdir.resolve()))
            repo.write("src/a.py", "def f():\n    return 2\n")
            code1, out1, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code1, 0)
            self.assertFalse((repo.root / ".ctxproof" / "cache").exists())

            # Second run hits disk cache; --no-cache disables cache cleanly.
            code2, out2, _ = invoke(["-C", str(repo.root), "check", "--format", "json"])
            self.assertEqual(code2, 0)
            p2 = json.loads(out2)
            self.assertEqual(p2["analysis"]["cache"]["enabled"], True)
            self.assertGreaterEqual(p2["analysis"]["cache"]["hits"], 1)

            code3, out3, _ = invoke(["-C", str(repo.root), "check", "--no-cache", "--format", "json"])
            self.assertEqual(code3, 0)
            p3 = json.loads(out3)
            self.assertEqual(p3["analysis"]["cache"]["enabled"], False)
            self.assertEqual(p3["findings"], json.loads(out1)["findings"])

    def test_cache_invalidation_on_tampering_config_or_digest_change(self) -> None:
        key_a = compute_cache_key(
            analyzer_name="python_ast",
            analyzer_version="1",
            config_digest="cfg1",
            policy_digest="pol1",
            file_sha256="sha1",
        )
        key_b = compute_cache_key(
            analyzer_name="python_ast",
            analyzer_version="1",
            config_digest="cfg2",
            policy_digest="pol1",
            file_sha256="sha1",
        )
        self.assertNotEqual(key_a, key_b)

        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp) / "cache"
            c1 = VerificationCache(cdir, config_digest="cfg1", policy_digest="pol1")
            c1.put(
                analyzer_name="python_ast",
                analyzer_version="1",
                rel_path="src/a.py",
                file_sha256="sha1",
                value={"ok": True},
            )
            c1.save()

            c2 = VerificationCache(cdir, config_digest="cfg1", policy_digest="pol1")
            self.assertEqual(
                c2.get(analyzer_name="python_ast", analyzer_version="1", rel_path="src/a.py", file_sha256="sha1"),
                {"ok": True},
            )
            self.assertIsNone(
                c2.get(analyzer_name="python_ast", analyzer_version="1", rel_path="src/a.py", file_sha256="sha2")
            )

            # Tamper cache store on disk -> invalidated and ignored cleanly
            store = c2.store_path
            assert store is not None
            raw = json.loads(store.read_text(encoding="utf-8"))
            raw["entries"][next(iter(raw["entries"]))]["value"] = {"ok": False}
            store.write_text(json.dumps(raw), encoding="utf-8")

            c3 = VerificationCache(cdir, config_digest="cfg1", policy_digest="pol1")
            self.assertEqual(c3.invalidations, 1)
            self.assertIsNone(
                c3.get(analyzer_name="python_ast", analyzer_version="1", rel_path="src/a.py", file_sha256="sha1")
            )

            # Different policy digest invalidates cache store
            c4 = VerificationCache(cdir, config_digest="cfg1", policy_digest="pol-different")
            self.assertEqual(c4.invalidations, 1)


if __name__ == "__main__":
    unittest.main()
