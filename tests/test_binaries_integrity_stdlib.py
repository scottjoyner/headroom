"""Dependency-free regression guard for the fail-closed download integrity check.

``headroom.binaries.verify_download_bytes`` is the last line of defence for
installers that download and extract archives themselves (rtk, lean-ctx,
codebase-memory-mcp). It is deliberately fail-closed: a byte stream whose
digest disagrees with the shipped ``tools.json`` pin is refused before it is
ever unpacked.

This guard needs *no* pytest, *no* built Rust extension and *no* network: it
loads ``binaries.py`` by file path with a stubbed ``_subprocess`` (so
``headroom/__init__.py`` and the Rust ``_core`` module are never imported),
reads the real shipped registry, and exercises only in-memory bytes. It is
safe to run in a bare checkout, e.g. CI's detect-version job.

Environment:
    HEADROOM_REPO  override the repo root (useful when this file is staged
                   outside the checkout); otherwise walk up from __file__.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock


def _find_repo() -> Path:
    override = os.environ.get("HEADROOM_REPO")
    if override:
        return Path(override).resolve()
    here = Path(__file__).resolve()
    for parent in (here, *here.parents):
        if (parent / "headroom" / "tools.json").is_file():
            return parent
    raise RuntimeError("could not locate repo root containing headroom/tools.json")


def _load_binaries(repo: Path):
    """Load binaries.py in isolation, without importing the headroom package."""
    target = repo / "headroom" / "binaries.py"

    # Save/restore sys.modules so this guard never leaves a stub `headroom`
    # behind for other tests in the same process.
    saved = {k: sys.modules.get(k) for k in ("headroom", "headroom._subprocess")}
    added = [k for k, v in saved.items() if v is None]
    try:
        if saved["headroom"] is None:
            pkg = types.ModuleType("headroom")
            pkg.__path__ = [str(repo / "headroom")]
            sys.modules["headroom"] = pkg
        if saved["headroom._subprocess"] is None:
            sub = types.ModuleType("headroom._subprocess")
            # verify_download_bytes never calls run(); a no-op keeps the import
            # hermetic (no subprocess, no psutil, no ctypes).
            sub.run = lambda *args, **kwargs: None  # type: ignore[attr-defined]
            sys.modules["headroom._subprocess"] = sub

        spec = importlib.util.spec_from_file_location("_hr_binaries_under_test", target)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        # dataclass() looks up cls.__module__ in sys.modules, so register first.
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(spec.name, None)
        return module
    finally:
        for key in added:
            sys.modules.pop(key, None)
        for key, value in saved.items():
            if value is not None:
                sys.modules[key] = value


class VerifyDownloadBytesTests(unittest.TestCase):
    """Fail-closed boundary tests for the shipped sha256 pin."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.repo = _find_repo()
        cls.binaries = _load_binaries(cls.repo)
        with (cls.repo / "headroom" / "tools.json").open("r", encoding="utf-8") as fh:
            registry = json.load(fh)
        found = None
        for entry in registry.get("tools", {}).values():
            for asset in entry.get("assets", {}).values():
                pin = asset.get("sha256")
                url = asset.get("url")
                if isinstance(pin, str) and url:
                    found = (url, pin)
                    break
            if found:
                break
        if not found:
            raise RuntimeError("tools.json has no pinned asset to verify")
        cls.pinned_url, cls.pinned_sha = found
        cls.good_bytes = b"exact trusted archive bytes\x00\x01"
        assert hashlib.sha256(cls.good_bytes).hexdigest() != cls.pinned_sha

    def _verify(self, data: bytes) -> None:
        self.binaries.verify_download_bytes(data, url=self.pinned_url, name="test.bin")

    def test_shipped_registry_pin_is_discoverable(self) -> None:
        """The real tools.json pin resolves through sha256_for_url by URL."""
        self.assertEqual(self.binaries.sha256_for_url(self.pinned_url), self.pinned_sha)
        self.assertIsNone(self.binaries.sha256_for_url("https://example.invalid/no-pin"))

    def test_pinned_digest_accepts_exact_bytes(self) -> None:
        expected = hashlib.sha256(self.good_bytes).hexdigest()
        with mock.patch.object(self.binaries, "sha256_for_url", return_value=expected):
            self._verify(self.good_bytes)  # must not raise

    def test_tampered_bytes_are_refused(self) -> None:
        """Fail closed: a digest mismatch raises before extraction."""
        expected = hashlib.sha256(self.good_bytes).hexdigest()
        with mock.patch.object(self.binaries, "sha256_for_url", return_value=expected):
            with self.assertRaises(self.binaries.Sha256Mismatch):
                self._verify(self.good_bytes + b"tampered")

    def test_digest_comparison_is_case_insensitive(self) -> None:
        """Uppercase hex pins from the registry are accepted."""
        expected = hashlib.sha256(self.good_bytes).hexdigest().upper()
        with mock.patch.object(self.binaries, "sha256_for_url", return_value=expected):
            self._verify(self.good_bytes)

    def test_unpinned_url_falls_back_to_https_trust(self) -> None:
        """Off-registry URLs are logged, not rejected (documented behaviour)."""
        with mock.patch.object(self.binaries, "sha256_for_url", return_value=None):
            self._verify(self.good_bytes + b"unpinned")

    def test_allow_unverified_bypasses_even_tampered_bytes(self) -> None:
        """Explicit operator opt-out disables the integrity gate."""
        expected = hashlib.sha256(self.good_bytes).hexdigest()
        with mock.patch.dict(os.environ, {"HEADROOM_BINARIES_ALLOW_UNVERIFIED": "1"}):
            with mock.patch.object(self.binaries, "sha256_for_url", return_value=expected):
                self._verify(self.good_bytes + b"tampered")


if __name__ == "__main__":
    unittest.main(verbosity=2)
