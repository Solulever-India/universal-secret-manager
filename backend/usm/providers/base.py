"""Vault provider interface. A bundle = one vault secret holding a JSON object of key -> string value."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
from abc import ABC, abstractmethod
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime

KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,200}$")
BUNDLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")        # also a valid GCP / AWS / Azure secret name

KEY_TIMES_MAX_VERSIONS = 50      # older versions are not read: keys unchanged that long show "on or before"
KEY_TIMES_CACHE_SIZE = 500       # bundles whose key times are kept in memory
READ_THREADS = 8
UNREADABLE = ("destroyed", "disabled")
_FP_KEY = secrets.token_bytes(32)  # per process: fingerprints tell whether a value changed without keeping the value
log = logging.getLogger("usm")


def _key_time(modified: tuple, created: tuple) -> dict:
    return {"modified": modified[0], "modified_exact": modified[1], "created": created[0], "created_exact": created[1]}


def _fingerprints(data: dict) -> dict[str, bytes]:
    return {k: hmac.new(_FP_KEY, v.encode(), hashlib.sha256).digest()[:16] for k, v in data.items()}


class ProviderError(Exception):
    """Shown to users as-is - must never contain a secret value."""


class RenameError(ProviderError):
    """A bundle rename stopped. state: 'unchanged' (only the old bundle exists) or 'both' (old and new exist)."""

    def __init__(self, msg: str, state: str):
        super().__init__(msg)
        self.state = state


@dataclass
class Bundle:
    name: str
    updated: datetime | None = None
    created: datetime | None = None


@dataclass
class Version:
    id: str
    created: datetime | None
    state: str            # enabled / disabled / destroyed
    keys: int | None = None


class VaultProvider(ABC):
    kind = "abstract"
    can_destroy_versions = False      # providers that can permanently delete a single old version set this
    can_delete_bundles = False        # providers that can delete a whole bundle set this
    can_create_bundles = False        # providers that can create a new bundle set this

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.bundle_filter = cfg.get("bundle_filter", "")   # e.g. "--": only bundles named <env>--<group>
        self._kt_cache: OrderedDict[str, dict] = OrderedDict()
        self._kt_lock = threading.Lock()

    # ---- what each vault implements -------------------------------------------------------------------------
    @abstractmethod
    def location(self) -> str:
        """Human label of the vault, e.g. 'GCP Secret Manager, project my-project'."""

    @abstractmethod
    def list_bundles(self) -> list[Bundle]: ...

    @abstractmethod
    def _read(self, bundle: str, version: str = "latest") -> tuple[dict, str]:
        """Return (json dict, version id). Internal only."""

    @abstractmethod
    def _write(self, bundle: str, data: dict) -> str:
        """Store `data` as the new current value of the bundle; return the new version id."""

    @abstractmethod
    def versions(self, bundle: str) -> list[Version]: ...

    def _destroy(self, bundle: str, version: str) -> None:
        raise ProviderError("this vault does not support deleting single versions")

    def _delete(self, bundle: str) -> None:
        raise ProviderError("this vault does not support deleting bundles")

    def _create(self, bundle: str, data: dict) -> str:
        raise ProviderError("this vault does not support creating bundles")

    # ---- whole-bundle delete / restore (callers check policy, back up first and audit) --------------------
    def backup_copy(self, bundle: str) -> tuple[dict, str]:
        """Current content, ONLY for the encrypted pre-delete backup. Never return it to a client."""
        self.check_bundle(bundle)
        return self._read(bundle)

    def delete_bundle(self, bundle: str) -> None:
        self.check_bundle(bundle)
        if not self.can_delete_bundles:
            raise ProviderError("this vault does not support deleting bundles")
        self._delete(bundle)

    def create_bundle(self, bundle: str, data: dict) -> str:
        """Create a bundle (new, or re-created from a backup). Refuses if a bundle with that name exists."""
        self.check_bundle(bundle)
        if not BUNDLE_RE.match(bundle):
            raise ProviderError("bundle name: letters, digits, _ and - only (max 255)")
        if not self.can_create_bundles:
            raise ProviderError("this vault does not support creating bundles")
        if any(b.name == bundle for b in self.list_bundles()):
            raise ProviderError(f"{bundle} already exists")
        return self._create(bundle, data)

    def rename_bundle(self, bundle: str, new_bundle: str, before_delete) -> tuple[dict, str, str]:
        """Vaults cannot rename: create new_bundle with the current content, read it back, run before_delete(data,
        version) (the encrypted backup), then delete the old bundle. Returns (data, old version, new version).
        Never leaves a silent half state: a failure raises RenameError saying which bundles exist."""
        self.check_bundle(bundle)
        self.check_bundle(new_bundle)
        if not (self.can_create_bundles and self.can_delete_bundles):
            raise ProviderError("this vault does not support creating and deleting bundles, so it cannot rename them")
        data, ver = self._read(bundle)
        new_ver = self.create_bundle(new_bundle, data)

        def undo(why: str) -> RenameError:
            try:
                self._delete(new_bundle)
            except Exception as e:  # noqa: BLE001 - SDK errors differ per vault; message never holds a value
                return RenameError(f"{why}; removing the new copy {new_bundle} also failed ({e if isinstance(e, ProviderError) else type(e).__name__}) "
                                   f"- both {bundle} and {new_bundle} exist now, {bundle} is unchanged: delete {new_bundle} by hand", "both")
            return RenameError(f"{why}; the new copy {new_bundle} was removed again - {bundle} is unchanged", "unchanged")

        try:
            copy, _ = self._read(new_bundle)
        except ProviderError as e:
            raise undo(f"could not read back {new_bundle} ({e})")
        if copy != data:
            raise undo(f"{new_bundle} did not read back the same keys and values")
        try:
            _, now = self._read(bundle)
        except ProviderError as e:
            raise undo(f"could not re-read {bundle} ({e})")
        if now != ver:
            raise undo(f"{bundle} changed meanwhile (now version {now}, copied {ver}) - retry")
        try:
            before_delete(data, ver)
        except Exception as e:  # noqa: BLE001 - e.g. the backup could not be stored: never delete without it
            log.exception("rename %s -> %s: step before delete failed", bundle, new_bundle)
            raise undo(f"the backup of {bundle} could not be stored ({type(e).__name__})")
        try:
            self._delete(bundle)
        except Exception as e:  # noqa: BLE001
            raise RenameError(f"created {new_bundle} (version {new_ver}) with the same keys, but deleting {bundle} failed "
                              f"({e if isinstance(e, ProviderError) else type(e).__name__}) - both bundles exist now: "
                              f"delete {bundle} once nothing reads it, or retry", "both")
        return data, ver, new_ver

    # ---- shared logic (same for every vault) ----------------------------------------------------------------
    def check_bundle(self, bundle: str) -> None:
        if self.bundle_filter and self.bundle_filter not in bundle:
            raise ProviderError(f"'{bundle}' is not a managed bundle")

    def list_keys(self, bundle: str) -> tuple[list[str], str]:
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        return sorted(data), ver

    def reveal(self, bundle: str, key: str) -> tuple[str, str]:
        """The ONLY method that returns a value. Callers must check permission and audit it."""
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        if key not in data:
            raise ProviderError(f"key '{key}' does not exist in {bundle}")
        return data[key], ver

    def set_key(self, bundle: str, key: str, value: str, *, must_exist: bool | None, expect_version: str | None) -> str:
        """expect_version: refuse if the bundle changed since the caller read it."""
        self.check_bundle(bundle)
        if not KEY_RE.match(key):
            raise ProviderError("key name: letters, digits, _ . - only (max 200)")
        if value == "":
            raise ProviderError("empty value - use 'Delete key' to remove a key")
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}, you opened {expect_version}) - reload and retry")
        if must_exist is True and key not in data:
            raise ProviderError(f"key '{key}' does not exist in {bundle}")
        if must_exist is False and key in data:
            raise ProviderError(f"key '{key}' already exists in {bundle} - use Update")
        if data.get(key) == value:
            raise ProviderError("the new value is the same as the current one - nothing changed")
        data[key] = value
        return self._write(bundle, data)

    def delete_key(self, bundle: str, key: str, *, expect_version: str | None) -> str:
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}) - reload and retry")
        if key not in data:
            raise ProviderError(f"key '{key}' does not exist in {bundle}")
        del data[key]
        return self._write(bundle, data)

    def rename_key(self, bundle: str, key: str, new_key: str, *, expect_version: str | None) -> str:
        """ONE new version where `key` is called `new_key`, same value."""
        self.check_bundle(bundle)
        if not KEY_RE.match(new_key):
            raise ProviderError("new key name: letters, digits, _ . - only (max 200)")
        if new_key == key:
            raise ProviderError("the new name is the same as the current one - nothing changed")
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}, you opened {expect_version}) - reload and retry")
        if key not in data:
            raise ProviderError(f"key '{key}' does not exist in {bundle}")
        if new_key in data:
            raise ProviderError(f"key '{new_key}' already exists in {bundle}")
        data[new_key] = data.pop(key)
        return self._write(bundle, data)

    # ---- key groups: keys named <group>__<name>; group "" = keys without a prefix ----------------------------
    def reveal_group(self, bundle: str, group: str) -> tuple[dict, str]:
        """Values of every key in one group. Callers must check permission and audit it."""
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        keys = group_keys(data, group)
        if not keys:
            raise ProviderError(f"{bundle} has no keys in group {group_label(group)}")
        return {k: data[k] for k in keys}, ver

    def set_group(self, bundle: str, group: str, values: dict, *, expect_version: str | None) -> tuple[str, list[str], list[str]]:
        """Add/update several keys of one group as ONE new version. Returns (version, added, changed)."""
        self.check_bundle(bundle)
        for k, v in values.items():
            if not KEY_RE.match(k) or not in_group(k, group):
                raise ProviderError(f"key '{k}' is not a valid key name in group {group_label(group)}")
            if not isinstance(v, str) or v == "":
                raise ProviderError(f"empty value for '{k}' - leave it out to keep the current value")
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}, you opened {expect_version}) - reload and retry")
        added = sorted(k for k in values if k not in data)
        changed = sorted(k for k in values if k in data and data[k] != values[k])
        if not added and not changed:
            raise ProviderError("nothing changed - every value is the same as the current one")
        data.update({k: values[k] for k in added + changed})
        return self._write(bundle, data), added, changed

    def delete_group(self, bundle: str, group: str, *, expect_version: str | None) -> tuple[str, list[str]]:
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}) - reload and retry")
        keys = group_keys(data, group)
        if not keys:
            raise ProviderError(f"{bundle} has no keys in group {group_label(group)}")
        for k in keys:
            del data[k]
        return self._write(bundle, data), keys

    def rename_group(self, bundle: str, group: str, new_group: str, *, expect_version: str | None) -> tuple[str, dict[str, str]]:
        """Every key <group>__x becomes <new_group>__x in ONE new version. Returns (version, {old: new})."""
        self.check_bundle(bundle)
        if not group:
            raise ProviderError("keys without a prefix are not a named group and cannot be renamed - rename the keys one by one")
        if not new_group:
            raise ProviderError("the new group name is empty")
        if new_group == group:
            raise ProviderError("the new name is the same as the current one - nothing changed")
        data, ver = self._read(bundle)
        if expect_version and ver != expect_version:
            raise ProviderError(f"bundle changed meanwhile (now version {ver}, you opened {expect_version}) - reload and retry")
        keys = group_keys(data, group)
        if not keys:
            raise ProviderError(f"{bundle} has no keys in group {group_label(group)}")
        moves = {k: new_group + k[len(group):] for k in keys}
        bad = [n for n in moves.values() if not KEY_RE.match(n) or not in_group(n, new_group)]
        if bad:
            raise ProviderError(f"group name '{new_group}' gives invalid key names: {', '.join(bad[:5])}")
        taken = sorted(n for n in moves.values() if n in data)
        if taken:
            raise ProviderError(f"{len(taken)} key{'s already exist' if len(taken) > 1 else ' already exists'} in {bundle}: "
                                + ", ".join(taken[:10]) + " - nothing was renamed")
        for old, new in moves.items():
            data[new] = data.pop(old)
        return self._write(bundle, data), moves

    def restore_version(self, bundle: str, version: str) -> str:
        """Make an old version current again (as a NEW version - history is never rewritten)."""
        self.check_bundle(bundle)
        data, _ = self._read(bundle, version)
        return self._write(bundle, data)

    def destroy_version(self, bundle: str, version: str) -> None:
        """Permanently delete one OLD version. The version workloads read now (latest) can never be deleted."""
        self.check_bundle(bundle)
        if not self.can_destroy_versions:
            raise ProviderError("this vault does not support deleting single versions")
        v = next((x for x in self.versions(bundle) if x.id == version), None)
        if v is None:
            raise ProviderError(f"version {version} of {bundle} not found")
        if v.state == "destroyed":
            raise ProviderError(f"version {version} is already deleted")
        _, current = self._read(bundle)             # resolved at the moment of the request, not from the page
        if version == current:
            raise ProviderError(f"version {version} is the current version that workloads read - it can never be deleted")
        self._destroy(bundle, version)

    # ---- last-modified times (names and times only, never values) --------------------------------------------
    def bundle_times(self) -> dict[str, datetime | None]:
        """When each bundle last changed (its newest version). Vaults whose bundle list has no time override this."""
        return {b.name: b.updated for b in self.list_bundles()}

    def key_times(self, bundle: str) -> tuple[str, dict[str, dict]]:
        """For each current key: when its value last changed ("modified") and when it was added ("created": newest
        version it appeared in after being absent). Found by comparing versions from newest to oldest. *_exact=False
        means "on or before": the walk hit an unreadable version or KEY_TIMES_MAX_VERSIONS.
        Values are compared as per-process HMAC fingerprints; only fingerprints and times are cached."""
        self.check_bundle(bundle)
        data, ver = self._read(bundle)
        now_fp = _fingerprints(data)
        vers = self.versions(bundle)                                  # newest first (every provider sorts so)
        idx = next((i for i, v in enumerate(vers) if v.id == ver), None)
        if idx is None:
            return ver, {k: _key_time((None, False), (None, False)) for k in data}
        cur = vers[idx]
        with self._kt_lock:
            hit = self._kt_cache.get(bundle)
        # a cache entry counts only for the same bundle incarnation: a deleted and re-created bundle restarts at version 1
        if hit and hit["version"] == ver and hit["ver_created"] == cur.created and hit["fp"] == now_fp:
            return ver, hit["times"]
        known = {hit["version"]: hit} if hit else {}

        cands, gap = [], False                          # readable older versions; gap = unreadable ones skipped before it
        for v in vers[idx + 1:]:
            if v.state in UNREADABLE:
                gap = True
                continue
            cands.append((v, gap))
            gap = False
        end_exact = not gap and len(cands) <= KEY_TIMES_MAX_VERSIONS
        cands = cands[:KEY_TIMES_MAX_VERSIONS]

        mod: dict[str, tuple] = {}
        crt: dict[str, tuple] = {}
        p_mod, p_crt = set(data), set(data)             # still unresolved; p_mod is always a subset of p_crt
        newer_time, skipped = cur.created, False
        for start in range(0, len(cands), READ_THREADS):
            chunk = cands[start:start + READ_THREADS]
            stop = next((j for j, (v, _) in enumerate(chunk)
                         if v.id in known and known[v.id]["ver_created"] == v.created), None)
            to_read = chunk if stop is None else chunk[:stop]
            for (v, g), fp in zip(to_read, self._read_fingerprints(bundle, [v.id for v, _ in to_read])):
                if fp is None:                          # unreadable after all: compare across it, mark inexact
                    skipped = True
                    continue
                at = (newer_time, not (g or skipped))
                skipped = False
                for k in [k for k in p_crt if k not in fp]:     # absent in the older version: added in the newer one
                    crt[k] = mod[k] = at
                    p_crt.discard(k)
                    p_mod.discard(k)
                for k in [k for k in p_mod if fp[k] != now_fp[k]]:
                    mod[k] = at                         # value changed in the newer version
                    p_mod.discard(k)
                newer_time = v.created
                if not p_crt:
                    break
            if p_crt and stop is not None:              # reached the version cached last time: reuse its result
                v, g = chunk[stop]
                old, at = known[v.id], (newer_time, not (g or skipped))
                for k in p_crt:
                    if k not in old["fp"]:
                        crt[k] = mod[k] = at
                        continue
                    crt[k] = old["created"][k]
                    if k in p_mod:
                        mod[k] = old["modified"][k] if old["fp"][k] == now_fp[k] else at
                p_crt, p_mod = set(), set()
            if not p_crt:
                break
        end = (newer_time, end_exact and not skipped)   # same key (and value) in the oldest version read
        for k in p_crt:
            crt[k] = end
        for k in p_mod:
            mod[k] = end

        times = {k: _key_time(mod[k], crt[k]) for k in data}
        with self._kt_lock:
            self._kt_cache[bundle] = {"version": ver, "ver_created": cur.created, "fp": now_fp,
                                      "modified": mod, "created": crt, "times": times}
            self._kt_cache.move_to_end(bundle)
            while len(self._kt_cache) > KEY_TIMES_CACHE_SIZE:
                self._kt_cache.popitem(last=False)
        return ver, times

    def _read_fingerprints(self, bundle: str, version_ids: list[str]) -> list[dict | None]:
        """Fingerprints of several versions, read in parallel. None = that version could not be read."""
        def one(vid: str) -> dict | None:
            try:
                return _fingerprints(self._read(bundle, vid)[0])
            except Exception as e:  # noqa: BLE001 - SDK errors differ per vault; message never holds a value
                log.warning("key times: %s version %s not readable: %s", bundle, vid, type(e).__name__)
                return None
        if not version_ids:
            return []
        with ThreadPoolExecutor(min(READ_THREADS, len(version_ids))) as ex:
            return list(ex.map(one, version_ids))

    def key_diff(self, bundle: str, version: str) -> tuple[list[str], list[str], list[str]]:
        """Keys (names only) added / removed / changed between `version` and its predecessor."""
        self.check_bundle(bundle)
        new, _ = self._read(bundle, version)
        vers = [v.id for v in self.versions(bundle) if v.state != "destroyed"]
        older = [v for v in vers if _num(v) < _num(version)]
        old = self._read(bundle, max(older, key=_num))[0] if older else {}
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        changed = sorted(k for k in set(new) & set(old) if new[k] != old[k])
        return added, removed, changed


def key_group(key: str) -> str:
    i = key.find("__")
    return key[:i] if i > 0 else ""


def in_group(key: str, group: str) -> bool:
    return key_group(key) == group and (not group or len(key) > len(group) + 2)


def group_keys(data: dict, group: str) -> list[str]:
    return sorted(k for k in data if in_group(k, group))


def group_label(group: str) -> str:
    return f"'{group}'" if group else "(no prefix)"


def _num(v: str) -> int:
    try:
        return int(v)
    except ValueError:
        return 0


def parse_bundle(raw: bytes | str, bundle: str) -> dict:
    try:
        data = json.loads(raw)
    except Exception:
        raise ProviderError(f"{bundle} is not a JSON bundle - manage it in the vault console")
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
        raise ProviderError(f"{bundle} is not a flat JSON object of strings - manage it in the vault console")
    return data
