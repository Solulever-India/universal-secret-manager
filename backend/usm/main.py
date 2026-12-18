"""Universal Secret Manager API. Secret values are write-only: never returned, logged or echoed."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import unicodedata

from cryptography.fernet import Fernet, InvalidToken

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from starlette.middleware.sessions import SessionMiddleware

from usm import config
from usm.db import DB, RANK, ROLES
from usm.providers import ProviderError, make_provider
from usm.providers.base import KEY_RE, RenameError
from usm.policy import delete_refusal, rename_off_reason, rename_refusal, rename_role

S = config.load()
db = DB(S.database_url)
db.bootstrap_admins(S.initial_admins)
VAULTS: dict = {}
VAULT_ERRORS: dict = {}            # a vault with bad credentials must not stop sign-in or the other vaults
for _v in S.vaults:
    try:
        VAULTS[_v["id"]] = (_v.get("label", _v["id"]), make_provider(_v))
    except Exception as e:  # noqa: BLE001 - shown to admins, never contains values
        VAULT_ERRORS[_v["id"]] = (_v.get("label", _v["id"]), f"vault not available: {e if isinstance(e, ProviderError) else type(e).__name__ + ': ' + str(e)}"[:300])

app = FastAPI(title="Universal Secret Manager", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=S.session_key, session_cookie="usm_session",
                   max_age=S.session_hours * 3600, same_site="lax", https_only=S.base_url.startswith("https://"))

oauth = OAuth()
if not S.dev_login:
    oauth.register("google", client_id=S.google_client_id, client_secret=S.google_client_secret,
                   server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
                   client_kwargs={"scope": "openid email profile"})


@app.middleware("http")
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
    return resp


def ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")


# ---- auth ----------------------------------------------------------------------------------------------------
class User:
    def __init__(self, email: str, role: str):
        self.email, self.role = email, role

    def can(self, role: str) -> bool:
        return RANK[self.role] >= RANK[role]


def session_user(request: Request) -> User:
    email = request.session.get("user")
    u = db.get_user(email) if email else None
    if not u or not u["active"]:            # role / deactivation take effect on the next request
        request.session.clear()
        raise HTTPException(401, "not signed in")
    return User(u["email"], u["role"])


def needs(role: str):
    def dep(request: Request, user: User = Depends(session_user)) -> User:
        if not user.can(role):
            raise HTTPException(403, f"needs role '{role}'")
        if request.method not in ("GET", "HEAD"):
            token = request.headers.get("x-csrf-token", "")
            if not hmac.compare_digest(request.session.get("csrf", ""), token):
                raise HTTPException(400, "invalid CSRF token - reload the page")
        return user
    return dep


def login_ok(email: str) -> bool:
    return any(email.endswith("@" + d) for d in S.allowed_domains)


def start_session(request: Request, email: str) -> None:
    request.session.clear()
    request.session.update(user=email, csrf=secrets.token_urlsafe(32))
    db.touch_login(email)
    db.audit(email, "login", True, client_ip=ip(request))


@app.get("/auth/login")
async def auth_login(request: Request):
    if S.dev_login:
        raise HTTPException(400, "dev login mode - use the dev form")
    hd = S.allowed_domains[0] if len(S.allowed_domains) == 1 else None
    return await oauth.google.authorize_redirect(request, f"{S.base_url}/auth/callback", prompt="select_account",
                                                 **({"hd": hd} if hd else {}))


@app.get("/auth/callback")
async def auth_callback(request: Request):
    try:
        info = (await oauth.google.authorize_access_token(request)).get("userinfo") or {}
    except OAuthError as e:
        db.audit("-", "login", False, client_ip=ip(request), reason=e.error)
        return RedirectResponse("/#/login?e=oauth", 303)
    email = (info.get("email") or "").lower()
    hd = (info.get("hd") or "").lower()
    u = db.get_user(email)
    if not (info.get("email_verified") and login_ok(email) and hd in S.allowed_domains and u and u["active"]):
        db.audit(email or "-", "login", False, client_ip=ip(request), reason="not allowed")
        return RedirectResponse("/#/login?e=denied", 303)
    start_session(request, email)
    return RedirectResponse("/", 303)


@app.post("/auth/dev")
async def auth_dev(request: Request, email: str = Form(...)):
    email = email.lower()
    u = db.get_user(email)
    if not (S.dev_login and login_ok(email) and u and u["active"]):
        raise HTTPException(403, "dev login not allowed")
    start_session(request, email)
    return {"ok": True}


@app.post("/auth/logout")
async def auth_logout(request: Request):
    email = request.session.get("user")
    request.session.clear()
    if email:
        db.audit(email, "logout", True, client_ip=ip(request))
    return {"ok": True}


log = logging.getLogger("usm")


def branding_public() -> dict:
    try:
        b = db.get_branding()
    except Exception:  # noqa: BLE001 - branding must never block sign-in
        log.exception("branding unavailable")
        return {"org_name": None, "logo": None}
    return {"org_name": b["org_name"], "logo": f"/api/branding/logo?v={b['logo_hash'][:12]}" if b["logo_hash"] else None}


@app.get("/api/me")
async def me(request: Request):
    base = {"instance": S.instance_name, "banner": S.banner, "dev_login": S.dev_login, "branding": branding_public()}
    try:
        u = session_user(request)
    except HTTPException:
        return {**base, "user": None}
    can_reveal = S.reveal_role != "none" and u.can(S.reveal_role)
    return {**base, "user": u.email, "role": u.role, "csrf": request.session["csrf"],
            "can_reveal": can_reveal, "reveal_seconds": S.reveal_seconds}


@app.get("/api/health")
async def health():
    return {"ok": db.ping()}


# ---- vaults --------------------------------------------------------------------------------------------------
def vault(vid: str):
    if vid in VAULT_ERRORS:
        raise HTTPException(503, VAULT_ERRORS[vid][1])
    if vid not in VAULTS:
        raise HTTPException(404, "unknown vault")
    return VAULTS[vid][1]


def provider_call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except ProviderError as e:
        raise HTTPException(409, str(e))


VAULT_CFG = {v["id"]: v for v in S.vaults}
FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(S.backup_key.encode()).digest())) if S.backup_key else None


def bundle_delete_mode(vid: str) -> str | None:
    """'full' = any non-prod bundle (encrypted backup first), 'empty' = only bundles with 0 keys, None = off."""
    if not (vid in VAULTS and VAULTS[vid][1].can_delete_bundles):
        return None
    if VAULT_CFG[vid].get("allow_bundle_delete") and FERNET:
        return "full"
    return "empty" if VAULT_CFG[vid].get("allow_empty_bundle_delete") else None


def bundle_create_role(vid: str) -> str | None:
    """Role needed to create bundles in this vault (config `bundle_create_role`); None = creating is off."""
    role = VAULT_CFG.get(vid, {}).get("bundle_create_role")
    return role if role in ROLES and vid in VAULTS and VAULTS[vid][1].can_create_bundles else None


def bundle_rename_off(vid: str) -> str | None:
    p = VAULTS[vid][1]
    return rename_off_reason(VAULT_CFG[vid], p.can_create_bundles, p.can_delete_bundles, FERNET is not None)


@app.get("/api/vaults")
async def list_vaults(user: User = Depends(needs("viewer"))):
    ok = [{"id": vid, "label": label, "location": p.location(), "kind": p.kind, "can_destroy_versions": p.can_destroy_versions,
           "can_delete_bundles": bundle_delete_mode(vid) == "full", "bundle_delete": bundle_delete_mode(vid),
           "create_role": bundle_create_role(vid), "can_rename_bundles": bundle_rename_off(vid) is None}
          for vid, (label, p) in VAULTS.items()]
    return ok + [{"id": vid, "label": label, "location": err, "kind": "error"} for vid, (label, err) in VAULT_ERRORS.items()]


@app.get("/api/vaults/{vid}/bundles")
async def list_bundles(vid: str, user: User = Depends(needs("viewer"))):
    return [{"name": b.name, "updated": b.updated, "created": b.created} for b in provider_call(vault(vid).list_bundles)]


@app.get("/api/vaults/{vid}/bundle-times")
def bundle_times(vid: str, user: User = Depends(needs("viewer"))):
    """{bundle: last change}. Plain def: runs in the threadpool, a slow vault does not block other requests."""
    return provider_call(vault(vid).bundle_times)


@app.post("/api/vaults/{vid}/bundles")
async def create_bundle(request: Request, vid: str, bundle: str = Form(...), key: str = Form(...), value: str = Form(""),
                        file: UploadFile | None = File(None), user: User = Depends(needs("viewer"))):
    """New bundle with its first key. Allowed only when the vault config sets bundle_create_role."""
    role = bundle_create_role(vid)
    if not role:
        raise HTTPException(403, "creating bundles is not enabled for this vault")
    if not user.can(role):
        raise HTTPException(403, f"needs role '{role}'")
    raw = await file.read() if file and file.filename else value.replace("\r\n", "\n").encode()
    if len(raw) > S.max_value_bytes:
        raise HTTPException(413, f"value too large (max {S.max_value_bytes // 1024} KB)")
    try:
        val = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "value must be UTF-8 text (base64-encode binary files first)")
    bundle, key = bundle.strip(), key.strip()
    if not KEY_RE.match(key):
        raise HTTPException(400, "key name: letters, digits, _ . - only (max 200)")
    if val == "":
        raise HTTPException(400, "the first key needs a value")
    try:
        new = vault(vid).create_bundle(bundle, {key: val})
    except ProviderError as e:
        db.audit(user.email, "create_bundle", False, vid, bundle, key, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "create_bundle", True, vid, bundle, key, None, new, client_ip=ip(request),
             source="file" if file and file.filename else "form")
    return {"bundle": bundle, "version": new}


@app.get("/api/vaults/{vid}/bundles/{bundle}")
async def get_bundle(vid: str, bundle: str, user: User = Depends(needs("viewer"))):
    keys, ver = provider_call(vault(vid).list_keys, bundle)
    return {"bundle": bundle, "version": ver, "keys": keys}


@app.get("/api/vaults/{vid}/bundles/{bundle}/key-times")
def key_times(vid: str, bundle: str, user: User = Depends(needs("viewer"))):
    """When each key was added (created) and its value last changed (modified), from the version history.
    *_exact=false: on or before that time."""
    ver, times = provider_call(vault(vid).key_times, bundle)
    return {"version": ver, "keys": times}


@app.put("/api/vaults/{vid}/bundles/{bundle}/keys/{key}")
async def set_key(request: Request, vid: str, bundle: str, key: str, mode: str = Form(...), value: str = Form(""),
                  file: UploadFile | None = File(None), expect_version: str = Form(""),
                  user: User = Depends(needs("editor"))):
    if mode not in ("create", "update"):
        raise HTTPException(400, "mode must be create or update")
    raw = await file.read() if file and file.filename else value.replace("\r\n", "\n").encode()
    if len(raw) > S.max_value_bytes:
        raise HTTPException(413, f"value too large (max {S.max_value_bytes // 1024} KB)")
    try:
        val = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "value must be UTF-8 text (base64-encode binary files first)")
    action = "update_key" if mode == "update" else "add_key"
    try:
        new = vault(vid).set_key(bundle, key, val, must_exist=mode == "update", expect_version=expect_version or None)
    except ProviderError as e:
        db.audit(user.email, action, False, vid, bundle, key, expect_version, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, action, True, vid, bundle, key, expect_version, new, client_ip=ip(request),
             source="file" if file and file.filename else "form")
    return {"version": new}


class Confirm(BaseModel):
    confirm: str
    expect_version: str = ""


class Reveal(BaseModel):
    reason: str


@app.post("/api/vaults/{vid}/bundles/{bundle}/keys/{key}/reveal")
async def reveal_key(request: Request, vid: str, bundle: str, key: str, body: Reveal,
                     user: User = Depends(session_user)):
    """Return ONE value. Only for reveal.role; needs a reason; always audited (never the value itself)."""
    if S.reveal_role == "none" or not user.can(S.reveal_role):
        raise HTTPException(403, "viewing secret values is not allowed for your role")
    if not hmac.compare_digest(request.session.get("csrf", ""), request.headers.get("x-csrf-token", "")):
        raise HTTPException(400, "invalid CSRF token - reload the page")
    reason = body.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "give a short reason (min 5 characters) - it goes into the audit log")
    try:
        value, ver = vault(vid).reveal(bundle, key)
    except ProviderError as e:
        db.audit(user.email, "reveal_key", False, vid, bundle, key, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "reveal_key", True, vid, bundle, key, ver, client_ip=ip(request), why=reason[:200])
    return JSONResponse({"value": value, "version": ver, "seconds": S.reveal_seconds},
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@app.post("/api/vaults/{vid}/bundles/{bundle}/keys/{key}/delete")
async def delete_key(request: Request, vid: str, bundle: str, key: str, body: Confirm,
                     user: User = Depends(needs("admin"))):        # deletes are admin-only
    if body.confirm != key:
        raise HTTPException(400, "type the exact key name to confirm")
    try:
        new = vault(vid).delete_key(bundle, key, expect_version=body.expect_version or None)
    except ProviderError as e:
        db.audit(user.email, "delete_key", False, vid, bundle, key, body.expect_version, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "delete_key", True, vid, bundle, key, body.expect_version, new, client_ip=ip(request))
    return {"version": new}


class RenameKey(BaseModel):
    new_key: str
    reason: str
    expect_version: str = ""


def check_reason(reason: str) -> str:
    reason = reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "give a short reason (min 5 characters) - it goes into the audit log")
    return reason


def check_rename_role(request: Request, user: User, action: str, vid: str, bundle: str, key: str | None = None, **detail) -> None:
    role = rename_role(bundle)
    if not user.can(role):
        db.audit(user.email, action, False, vid, bundle, key, client_ip=ip(request), reason=f"needs role '{role}' (prod environment)", **detail)
        raise HTTPException(403, f"needs role '{role}' to rename in a prod environment")


@app.post("/api/vaults/{vid}/bundles/{bundle}/keys/{key}/rename")
async def rename_key(request: Request, vid: str, bundle: str, key: str, body: RenameKey, user: User = Depends(needs("editor"))):
    new_key = body.new_key.strip()
    check_rename_role(request, user, "rename_key", vid, bundle, key, new_key=new_key)
    reason = check_reason(body.reason)
    try:
        new = vault(vid).rename_key(bundle, key, new_key, expect_version=body.expect_version or None)
    except ProviderError as e:
        db.audit(user.email, "rename_key", False, vid, bundle, key, body.expect_version, client_ip=ip(request),
                 new_key=new_key, why=reason[:200], reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "rename_key", True, vid, bundle, key, body.expect_version, new, client_ip=ip(request),
             new_key=new_key, why=reason[:200])
    return {"version": new, "key": new_key}


# ---- key groups (keys named <group>__<name>; group "" = keys without a prefix) -------------------------------
GROUP_RE = re.compile(r"^[A-Za-z0-9_.-]{0,200}$")


def check_group(group: str) -> str:
    if not GROUP_RE.match(group) or "__" in group or group.startswith("_"):
        raise HTTPException(400, "invalid group name")
    return group


class GroupReveal(BaseModel):
    group: str
    reason: str


class GroupUpdate(BaseModel):
    group: str
    values: dict[str, str]
    expect_version: str = ""


class GroupDelete(BaseModel):
    group: str
    confirm: str
    expect_version: str = ""


@app.post("/api/vaults/{vid}/bundles/{bundle}/group/reveal")
async def reveal_group(request: Request, vid: str, bundle: str, body: GroupReveal, user: User = Depends(session_user)):
    """Return every value of one group. Same rules as a single reveal; one audit entry listing the key names."""
    if S.reveal_role == "none" or not user.can(S.reveal_role):
        raise HTTPException(403, "viewing secret values is not allowed for your role")
    if not hmac.compare_digest(request.session.get("csrf", ""), request.headers.get("x-csrf-token", "")):
        raise HTTPException(400, "invalid CSRF token - reload the page")
    group, reason = check_group(body.group), body.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "give a short reason (min 5 characters) - it goes into the audit log")
    try:
        values, ver = vault(vid).reveal_group(bundle, group)
    except ProviderError as e:
        db.audit(user.email, "reveal_group", False, vid, bundle, client_ip=ip(request), group=group, reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "reveal_group", True, vid, bundle, None, ver, client_ip=ip(request), group=group,
             keys=sorted(values), why=reason[:200])
    return JSONResponse({"values": values, "version": ver, "seconds": S.reveal_seconds},
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


@app.post("/api/vaults/{vid}/bundles/{bundle}/group/update")
async def update_group(request: Request, vid: str, bundle: str, body: GroupUpdate, user: User = Depends(needs("editor"))):
    group = check_group(body.group)
    if not body.values:
        raise HTTPException(400, "nothing to save - fill at least one value")
    if len(body.values) > 500:
        raise HTTPException(400, "too many keys in one save (max 500)")
    values = {}
    for k, v in body.values.items():
        v = v.replace("\r\n", "\n")
        if len(v.encode()) > S.max_value_bytes:
            raise HTTPException(413, f"value of {k} too large (max {S.max_value_bytes // 1024} KB)")
        values[k] = v
    try:
        new, added, changed = vault(vid).set_group(bundle, group, values, expect_version=body.expect_version or None)
    except ProviderError as e:
        db.audit(user.email, "update_group", False, vid, bundle, None, body.expect_version, client_ip=ip(request),
                 group=group, reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "update_group", True, vid, bundle, None, body.expect_version, new, client_ip=ip(request),
             group=group, added=added, changed=changed)
    return {"version": new, "added": added, "changed": changed}


@app.post("/api/vaults/{vid}/bundles/{bundle}/group/delete")
async def delete_group(request: Request, vid: str, bundle: str, body: GroupDelete, user: User = Depends(needs("admin"))):
    group = check_group(body.group)
    if body.confirm != (group or bundle):
        raise HTTPException(400, "type the exact group name to confirm" if group else "type the bundle name to confirm")
    try:
        new, removed = vault(vid).delete_group(bundle, group, expect_version=body.expect_version or None)
    except ProviderError as e:
        db.audit(user.email, "delete_group", False, vid, bundle, None, body.expect_version, client_ip=ip(request),
                 group=group, reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "delete_group", True, vid, bundle, None, body.expect_version, new, client_ip=ip(request),
             group=group, removed=removed)
    return {"version": new, "removed": removed}


class GroupRename(BaseModel):
    group: str
    new_group: str
    reason: str
    expect_version: str = ""


@app.post("/api/vaults/{vid}/bundles/{bundle}/group/rename")
async def rename_group(request: Request, vid: str, bundle: str, body: GroupRename, user: User = Depends(needs("editor"))):
    group, new_group = check_group(body.group), check_group(body.new_group.strip())
    check_rename_role(request, user, "rename_group", vid, bundle, group=group, new_group=new_group)
    reason = check_reason(body.reason)
    try:
        new, moves = vault(vid).rename_group(bundle, group, new_group, expect_version=body.expect_version or None)
    except ProviderError as e:
        db.audit(user.email, "rename_group", False, vid, bundle, None, body.expect_version, client_ip=ip(request),
                 group=group, new_group=new_group, why=reason[:200], reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "rename_group", True, vid, bundle, None, body.expect_version, new, client_ip=ip(request),
             group=group, new_group=new_group, keys=moves, why=reason[:200])
    return {"version": new, "renamed": moves}


@app.get("/api/vaults/{vid}/bundles/{bundle}/versions")
async def versions(vid: str, bundle: str, user: User = Depends(needs("viewer"))):
    return [{"id": v.id, "created": v.created, "state": v.state} for v in provider_call(vault(vid).versions, bundle)]


@app.get("/api/vaults/{vid}/bundles/{bundle}/versions/{version}/diff")
async def version_diff(vid: str, bundle: str, version: str, user: User = Depends(needs("viewer"))):
    added, removed, changed = provider_call(vault(vid).key_diff, bundle, version)
    return {"added": added, "removed": removed, "changed": changed}


@app.post("/api/vaults/{vid}/bundles/{bundle}/versions/{version}/restore")
async def restore(request: Request, vid: str, bundle: str, version: str, body: Confirm,
                  user: User = Depends(needs("editor"))):
    if body.confirm != version:
        raise HTTPException(400, "type the version number to confirm")
    try:
        new = vault(vid).restore_version(bundle, version)
    except ProviderError as e:
        db.audit(user.email, "restore_version", False, vid, bundle, client_ip=ip(request), restored=version, reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "restore_version", True, vid, bundle, None, version, new, client_ip=ip(request))
    return {"version": new}


@app.post("/api/vaults/{vid}/bundles/{bundle}/versions/{version}/destroy")
async def destroy_version(request: Request, vid: str, bundle: str, version: str, body: Confirm,
                          user: User = Depends(needs("admin"))):
    """Permanently delete an OLD version. The current version and the bundle itself cannot be deleted."""
    if body.confirm != version:
        raise HTTPException(400, "type the version number to confirm")
    try:
        vault(vid).destroy_version(bundle, version)
    except ProviderError as e:
        db.audit(user.email, "delete_version", False, vid, bundle, None, version, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    db.audit(user.email, "delete_version", True, vid, bundle, None, version, client_ip=ip(request))
    return {"ok": True}


class DeleteBundle(BaseModel):
    confirm: str
    reason: str


@app.post("/api/vaults/{vid}/bundles/{bundle}/delete")
async def delete_bundle(request: Request, vid: str, bundle: str, body: DeleteBundle, user: User = Depends(needs("admin"))):
    """Delete a whole bundle. Policy: vault opted in, never a prod environment, typed name + reason,
    encrypted backup first ('full'), or only when it has no keys ('empty')."""
    p, mode = vault(vid), bundle_delete_mode(vid)
    if refused := delete_refusal(mode, bundle):
        raise HTTPException(*refused)
    if body.confirm != bundle:
        raise HTTPException(400, "type the exact bundle name to confirm")
    reason = body.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "give a short reason (min 5 characters) - it goes into the audit log")
    data, ver = provider_call(p.backup_copy, bundle)
    if refused := delete_refusal(mode, bundle, len(data)):
        raise HTTPException(*refused)
    backup_id = db.add_bundle_backup(vid, bundle, ver, len(data), FERNET.encrypt(json.dumps(data).encode()), user.email,
                                     reason[:500]) if data else None          # an empty bundle has nothing to restore
    try:
        p.delete_bundle(bundle)
    except ProviderError as e:
        if backup_id:
            db.set_backup_status(backup_id, "delete_failed")
        db.audit(user.email, "delete_bundle", False, vid, bundle, None, ver, client_ip=ip(request), reason=str(e))
        raise HTTPException(409, str(e))
    if backup_id:
        db.set_backup_status(backup_id, "deleted")
    db.audit(user.email, "delete_bundle", True, vid, bundle, None, ver, client_ip=ip(request), why=reason[:200],
             keys=len(data), backup_id=backup_id)
    return {"ok": True, "backup_id": backup_id}


class RenameBundle(BaseModel):
    new_bundle: str
    confirm: str
    reason: str


@app.post("/api/vaults/{vid}/bundles/{bundle}/rename")
async def rename_bundle(request: Request, vid: str, bundle: str, body: RenameBundle, user: User = Depends(needs("admin"))):
    """Vaults cannot rename: copy to the new name, check the copy, back up and delete the old bundle (same backup as
    delete, restorable from Settings). Same rules as delete: vault opted in (allow_bundle_rename), never prod."""
    p = vault(vid)
    new_bundle = body.new_bundle.strip()
    if refused := rename_refusal(bundle_rename_off(vid), bundle, new_bundle):
        raise HTTPException(*refused)
    if body.confirm != bundle:
        raise HTTPException(400, "type the exact current bundle name to confirm")
    reason = check_reason(body.reason)
    backup_id = None

    def backup(data: dict, ver: str) -> None:
        nonlocal backup_id
        if data:
            backup_id = db.add_bundle_backup(vid, bundle, ver, len(data), FERNET.encrypt(json.dumps(data).encode()),
                                             user.email, f"renamed to {new_bundle}: {reason}"[:500])
    try:
        data, ver, new_ver = p.rename_bundle(bundle, new_bundle, backup)
    except ProviderError as e:
        state = e.state if isinstance(e, RenameError) else "unchanged"
        if backup_id:
            db.set_backup_status(backup_id, "delete_failed")
        db.audit(user.email, "rename_bundle", False, vid, bundle, client_ip=ip(request), new_bundle=new_bundle,
                 state=state, why=reason[:200], reason=str(e))
        raise HTTPException(409, str(e))
    if backup_id:
        db.set_backup_status(backup_id, "deleted")
    db.audit(user.email, "rename_bundle", True, vid, bundle, None, ver, new_ver, client_ip=ip(request),
             new_bundle=new_bundle, keys=len(data), backup_id=backup_id, why=reason[:200])
    return {"bundle": new_bundle, "version": new_ver, "backup_id": backup_id}


ENV_RE = re.compile(r"^[A-Za-z0-9_]+(-[A-Za-z0-9_]+)*$")


@app.post("/api/vaults/{vid}/envs/{env}/delete")
async def delete_env(request: Request, vid: str, env: str, body: DeleteBundle, user: User = Depends(needs("admin"))):
    """Delete every bundle of an environment (<env>--*), only when ALL of them have no keys."""
    p, mode = vault(vid), bundle_delete_mode(vid)
    if not ENV_RE.match(env):
        raise HTTPException(400, "invalid environment name")
    if refused := delete_refusal(mode, f"{env}--x"):
        raise HTTPException(*refused)
    if body.confirm != env:
        raise HTTPException(400, "type the exact environment name to confirm")
    reason = body.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "give a short reason (min 5 characters) - it goes into the audit log")
    bundles = [b.name for b in provider_call(p.list_bundles) if b.name.startswith(env + "--")]
    if not bundles:
        raise HTTPException(404, f"no bundles in environment {env}")
    full = [(b, n) for b in bundles if (n := len(provider_call(p.list_keys, b)[0]))]
    if full:
        raise HTTPException(409, f"{len(full)} bundle{'s' if len(full) > 1 else ''} in {env} still "
                                 f"{'have' if len(full) > 1 else 'has'} keys: "
                                 + ", ".join(f"{b} ({n})" for b, n in full[:10])
                                 + " - only an environment whose bundles are all empty can be deleted")
    done = []
    for b in bundles:
        try:
            p.delete_bundle(b)
        except ProviderError as e:
            db.audit(user.email, "delete_env", False, vid, None, client_ip=ip(request), env=env, deleted=done, failed=b, reason=str(e))
            raise HTTPException(409, f"deleted {len(done)} of {len(bundles)} bundles, then {b} failed: {e}")
        db.audit(user.email, "delete_bundle", True, vid, b, client_ip=ip(request), why=reason[:200], keys=0, env_delete=env)
        done.append(b)
    db.audit(user.email, "delete_env", True, vid, None, client_ip=ip(request), env=env, bundles=done, why=reason[:200])
    return {"deleted": done}


@app.get("/api/deleted-bundles")
async def deleted_bundles(user: User = Depends(needs("admin"))):
    return db.list_deleted_bundles()


@app.post("/api/deleted-bundles/{backup_id}/restore")
async def restore_bundle(request: Request, backup_id: int, body: Confirm, user: User = Depends(needs("admin"))):
    row = db.get_bundle_backup(backup_id)
    if not row or row["status"] != "deleted":
        raise HTTPException(404, "no restorable backup with that id")
    if body.confirm != row["bundle"]:
        raise HTTPException(400, "type the exact bundle name to confirm")
    if not FERNET:
        raise HTTPException(409, "restore needs the backup key (USM_BACKUP_KEY_FILE)")
    try:
        data = json.loads(FERNET.decrypt(bytes(row["payload"])))
    except InvalidToken:
        raise HTTPException(409, "this backup was encrypted with a different backup key and cannot be read")
    p = vault(row["vault"])
    try:
        new = p.create_bundle(row["bundle"], data)
    except ProviderError as e:
        db.audit(user.email, "restore_bundle", False, row["vault"], row["bundle"], client_ip=ip(request), backup_id=backup_id, reason=str(e))
        raise HTTPException(409, str(e))
    db.set_backup_status(backup_id, "restored", user.email)
    db.audit(user.email, "restore_bundle", True, row["vault"], row["bundle"], None, None, new, client_ip=ip(request),
             backup_id=backup_id, keys=len(data))
    return {"version": new}


# ---- admin ---------------------------------------------------------------------------------------------------
@app.get("/api/audit")
async def audit(limit: int = 200, bundle: str | None = None, actor: str | None = None,
                user: User = Depends(needs("admin"))):
    return db.list_audit(limit, bundle, actor)


@app.get("/api/users")
async def users(user: User = Depends(needs("admin"))):
    return db.list_users()


class UserIn(BaseModel):
    email: str
    role: str
    active: bool = True


@app.put("/api/users")
async def put_user(request: Request, body: UserIn, user: User = Depends(needs("admin"))):
    email = body.email.strip().lower()
    if not login_ok(email):
        raise HTTPException(400, f"email must be in: {', '.join(S.allowed_domains)}")
    if body.role not in ROLES:
        raise HTTPException(400, f"role must be one of {', '.join(ROLES)}")
    cur = db.get_user(email)
    if cur and cur["role"] == "admin" and cur["active"] and (body.role != "admin" or not body.active) \
            and db.count_active_admins() <= 1:
        raise HTTPException(400, "cannot remove the last active admin")
    db.upsert_user(email, body.role, body.active, user.email)
    db.audit(user.email, "set_user", True, client_ip=ip(request), target=email, role=body.role, active=body.active)
    return {"ok": True}


LOGO_MAX = 256 * 1024
NAME_MAX = 80


def logo_type(data: bytes) -> str | None:
    """Detect the image type from its bytes. SVG is refused on purpose: it can carry script."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


@app.get("/api/branding/logo")
async def branding_logo():
    logo = db.get_logo()
    if not logo:
        raise HTTPException(404, "no logo set")
    return Response(logo[0], media_type=logo[1], headers={"Content-Disposition": "inline; filename=logo"})


@app.get("/api/settings/branding")
async def get_settings_branding(user: User = Depends(needs("admin"))):
    b = db.get_branding()
    return {**branding_public(), "updated_at": b["updated_at"], "updated_by": b["updated_by"]}


@app.put("/api/settings/branding")
async def put_settings_branding(request: Request, org_name: str = Form(""), remove_logo: bool = Form(False),
                                logo: UploadFile | None = File(None), user: User = Depends(needs("admin"))):
    name = "".join(ch for ch in unicodedata.normalize("NFC", org_name) if unicodedata.category(ch)[0] != "C").strip()
    if len(name) > NAME_MAX:
        raise HTTPException(400, f"organization name is too long (max {NAME_MAX} characters)")
    data, kind = None, None
    if logo and logo.filename:
        data = await logo.read(LOGO_MAX + 1)
        if len(data) > LOGO_MAX:
            raise HTTPException(413, f"logo is too large (max {LOGO_MAX // 1024} KB)")
        kind = logo_type(data)
        if not kind:
            raise HTTPException(400, "logo must be a PNG, JPEG or WebP image (SVG is not allowed)")
    keep = data is None and not remove_logo
    db.set_branding(name or None, data, kind, keep, user.email)
    db.audit(user.email, "set_branding", True, client_ip=ip(request), org_name=name or None,
             logo="kept" if keep else "removed" if data is None else f"{kind} {len(data)} bytes sha256:{hashlib.sha256(data).hexdigest()[:16]}")
    return branding_public()


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    return JSONResponse({"error": exc.detail}, exc.status_code)
