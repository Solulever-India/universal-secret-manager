"""Vault provider interface. A bundle = one vault secret holding a JSON object of key -> string value."""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime

KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,200}$")
BUNDLE_RE = re.compile(r"^[A-Za-z0-9_-]{1,255}$")        # also a valid GCP / AWS / Azure secret name


class ProviderError(Exception):
    """Shown to users as-is - must never contain a secret value."""


@dataclass
class Bundle:
    name: str
    updated: datetime | None = None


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
