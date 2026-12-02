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
