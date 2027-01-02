"""Integrity-checked content-addressed cache for incremental verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path

from . import __version__
from .budgets import DEFAULT_BUDGET, ResourceLimitError, parse_json_bounded
from .paths import posix

CACHE_SCHEMA_VERSION = 1
DEFAULT_CACHE_DIR = ".ctxproof/cache"
_MAX_CACHE_BYTES = 2 * 1024 * 1024


def default_cache_dir(root: Path) -> Path:
    """Return an out-of-repo cache directory keyed by resolved repository path.

    Read-only verification must never create untracked files inside the
    inspected repository working tree.
    """

    override = (os.environ.get("CTXPROOF_CACHE_DIR") or "").strip()
    base = (
        Path(override).expanduser()
        if override
        else (
            Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "ctxproof" / "cache"
            if os.name == "nt"
            else Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ctxproof"
        )
    )
    repo_key = hashlib.sha256(os.path.normcase(os.path.realpath(root)).encode("utf-8")).hexdigest()[:16]
    return base / repo_key


def _canonical_json(payload: dict[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_cache_key(
    *,
    analyzer_name: str,
    analyzer_version: str,
    config_digest: str,
    policy_digest: str,
    file_sha256: str,
) -> str:
    """Compute a collision-resistant SHA-256 key binding code, rules, config, and policy."""

    raw = "\0".join(
        [
            __version__,
            analyzer_name,
            analyzer_version,
            config_digest,
            policy_digest,
            file_sha256,
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _entry_digest(entry: dict[str, object]) -> str:
    body = {k: v for k, v in entry.items() if k != "digest"}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


class VerificationCache:
    """Local content-addressed cache storing integrity-checked analyzer results."""

    def __init__(
        self,
        cache_dir: Path | None,
        *,
        enabled: bool = True,
        config_digest: str = "",
        policy_digest: str = "",
    ) -> None:
        self.cache_dir = cache_dir
        self.enabled = bool(enabled and cache_dir is not None)
        self.config_digest = config_digest
        self.policy_digest = policy_digest
        self.hits = 0
        self.misses = 0
        self.invalidations = 0
        self._entries: dict[str, dict[str, object]] = {}
        self._dirty = False
        if self.enabled:
            self._load()

    @property
    def store_path(self) -> Path | None:
        return (self.cache_dir / "incremental-v1.json") if self.cache_dir else None

    def _load(self) -> None:
        path = self.store_path
        if path is None or not path.is_file():
            return
        try:
            if path.stat().st_size > _MAX_CACHE_BYTES:
                self.invalidations += 1
                return
            data = parse_json_bounded(
                path.read_text(encoding="utf-8"),
                max_bytes=_MAX_CACHE_BYTES,
                max_depth=DEFAULT_BUDGET.max_json_depth,
                label="verification cache",
            )
        except (OSError, UnicodeDecodeError, ResourceLimitError):
            self.invalidations += 1
            return
        if not isinstance(data, dict) or data.get("schema") != CACHE_SCHEMA_VERSION:
            self.invalidations += 1
            return
        if (
            data.get("tool_version") != __version__
            or data.get("config_digest") != self.config_digest
            or data.get("policy_digest") != self.policy_digest
        ):
            self.invalidations += 1
            return
        stored_digest = data.get("digest")
        if not isinstance(stored_digest, str) or not hmac.compare_digest(
            stored_digest, _entry_digest(data)
        ):
            # Tampered/corrupted cache is ignored completely (never trusted).
            self.invalidations += 1
            return
        entries = data.get("entries")
        if isinstance(entries, dict):
            self._entries = {
                str(k): v
                for k, v in entries.items()
                if isinstance(k, str) and isinstance(v, dict)
            }

    def get(
        self,
        *,
        analyzer_name: str,
        analyzer_version: str,
        rel_path: str,
        file_sha256: str,
    ) -> dict[str, object] | None:
        if not self.enabled:
            self.misses += 1
            return None
        key = compute_cache_key(
            analyzer_name=analyzer_name,
            analyzer_version=analyzer_version,
            config_digest=self.config_digest,
            policy_digest=self.policy_digest,
            file_sha256=file_sha256,
        )
        composite = f"{posix(rel_path)}:{key}"
        entry = self._entries.get(composite)
        if not isinstance(entry, dict) or entry.get("key") != key:
            self.misses += 1
            return None
        self.hits += 1
        value = entry.get("value")
        return value if isinstance(value, dict) else None

    def put(
        self,
        *,
        analyzer_name: str,
        analyzer_version: str,
        rel_path: str,
        file_sha256: str,
        value: dict[str, object],
    ) -> None:
        if not self.enabled:
            return
        key = compute_cache_key(
            analyzer_name=analyzer_name,
            analyzer_version=analyzer_version,
            config_digest=self.config_digest,
            policy_digest=self.policy_digest,
            file_sha256=file_sha256,
        )
        composite = f"{posix(rel_path)}:{key}"
        self._entries[composite] = {"key": key, "value": value}
        self._dirty = True

    def save(self) -> None:
        if not self.enabled or not self._dirty or self.store_path is None:
            return
        # Cap total stored entries to avoid unbounded cache growth.
        keys = sorted(self._entries)[-2000:]
        payload: dict[str, object] = {
            "schema": CACHE_SCHEMA_VERSION,
            "tool_version": __version__,
            "config_digest": self.config_digest,
            "policy_digest": self.policy_digest,
            "entries": {k: self._entries[k] for k in keys},
        }
        payload["digest"] = _entry_digest(payload)
        encoded = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        if len(encoded.encode("utf-8")) > _MAX_CACHE_BYTES:
            return
        target = self.store_path
        tmp_name: str | None = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=target.name + ".", suffix=".tmp", dir=str(target.parent)
            )
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(encoded)
            os.replace(tmp_name, target)
            tmp_name = None
            self._dirty = False
        except OSError:
            pass
        finally:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def stats(self) -> dict[str, object]:
        return {
            "enabled": self.enabled,
            "hits": self.hits,
            "misses": self.misses,
            "invalidations": self.invalidations,
        }
