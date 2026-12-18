"""Bundle delete policy, kept free of config/DB so it can be unit-tested."""
from __future__ import annotations

import re

PROD_ENV = re.compile(r"(^|[-_])prod(uction)?$", re.I)


def is_prod_bundle(bundle: str) -> bool:
    return "--" in bundle and bool(PROD_ENV.search(bundle.split("--", 1)[0]))


def delete_refusal(mode: str | None, bundle: str, keys: int = 0) -> tuple[int, str] | None:
    """mode: 'full' (any bundle, backed up), 'empty' (only bundles with 0 keys) or None (off).
    Returns (http status, message) when the delete must be refused."""
    if mode not in ("full", "empty"):
        return 403, "deleting bundles is turned off for this vault"
    if is_prod_bundle(bundle):
        return 403, "bundles of a prod environment cannot be deleted here"
    if mode == "empty" and keys:
        return 409, f"{bundle} still has {keys} key{'s' if keys > 1 else ''} - delete them first; only empty bundles can be deleted in this vault"
    return None


def rename_role(bundle: str) -> str:
    """Role needed to rename keys or groups: admin in a prod environment, editor elsewhere."""
    return "admin" if is_prod_bundle(bundle) else "editor"


GROUP_PART = re.compile(r"^[A-Za-z0-9_]+(-[A-Za-z0-9_]+)*$")


def rename_off_reason(vault_cfg: dict, can_create: bool, can_delete: bool, has_backup_key: bool) -> str | None:
    """Why bundle rename is unavailable for a vault (config `allow_bundle_rename`, default off); None = available."""
    if not vault_cfg.get("allow_bundle_rename"):
        return "renaming bundles is turned off for this vault"
    if not (can_create and can_delete):
        return "this vault does not support creating and deleting bundles, so it cannot rename them"
    if not has_backup_key:
        return "renaming bundles needs the backup key (USM_BACKUP_KEY_FILE)"
    return None


def rename_refusal(off_reason: str | None, bundle: str, new_bundle: str) -> tuple[int, str] | None:
    """Rename = create the new bundle + delete the old one, so the delete rules apply: never a prod environment.
    The new name keeps the <env>--<group> shape and the same environment."""
    if off_reason:
        return 403, off_reason
    if is_prod_bundle(bundle) or is_prod_bundle(new_bundle):
        return 403, "bundles of a prod environment cannot be renamed here"
    if "--" not in bundle:
        return 400, f"{bundle} is not named <env>--<group> and cannot be renamed here"
    env = bundle.split("--", 1)[0]
    if not new_bundle.startswith(env + "--"):
        return 400, f"the new name must stay in environment {env}: {env}--<group>"
    if not GROUP_PART.match(new_bundle[len(env) + 2:]):
        return 400, "new group name: letters, digits, _ and single - only"
    if new_bundle == bundle:
        return 400, "the new name is the same as the current one"
    return None
