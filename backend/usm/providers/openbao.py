"""OpenBao / HashiCorp Vault KV v2 engine. One bundle = one KV v2 secret at <mount>/<bundle>."""
from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote

import httpx

from .base import READ_THREADS, Bundle, ProviderError, VaultProvider, Version, log, parse_bundle


def _ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _read_file(path: str, what: str) -> str:
    try:
        with open(path) as f:
            v = f.read().strip()
    except OSError:
        raise ProviderError(f"OpenBao {what} file {path} not found")
    if not v:
        raise ProviderError(f"OpenBao {what} file {path} is empty")
    return v


class OpenBaoKV(VaultProvider):
    kind = "openbao"
    can_destroy_versions = True
    can_delete_bundles = True
    can_create_bundles = True

    def __init__(self, cfg: dict, transport: httpx.BaseTransport | None = None):
        super().__init__(cfg)
        self.address = cfg["address"].rstrip("/")
        self.mount = cfg["mount"].strip("/")
        self.auth = cfg.get("auth", "approle")
        if self.auth not in ("approle", "token"):
            raise ProviderError("openbao auth must be 'approle' or 'token'")
        headers = {"X-Vault-Namespace": cfg["namespace"]} if cfg.get("namespace") else {}
        verify = cfg.get("ca_file") or True
        self.client = httpx.Client(base_url=self.address, headers=headers, verify=verify,
                                   timeout=float(cfg.get("timeout", 15)), transport=transport)
        self._token = ""
        self._token_expires = 0.0
        self._lock = threading.Lock()
        if self.auth == "token":
            self._token = _read_file(cfg["token_file"], "token")
            self._token_expires = float("inf")
        else:
            self._role_id = _read_file(cfg["role_id_file"], "role_id")
            self._secret_id = _read_file(cfg["secret_id_file"], "secret_id")
            self._approle_mount = cfg.get("approle_mount", "approle").strip("/")

    def location(self) -> str:
        return f"OpenBao {self.address}, KV v2 mount {self.mount}"

    # ---- HTTP ----------------------------------------------------------------------------------------------------
    def _login(self) -> None:
        try:
            r = self.client.post(f"/v1/auth/{self._approle_mount}/login",
                                 json={"role_id": self._role_id, "secret_id": self._secret_id})
        except httpx.HTTPError as e:
            raise ProviderError(f"OpenBao: cannot reach {self.address} ({type(e).__name__})")
        if r.status_code != 200:
            raise ProviderError(f"OpenBao: AppRole login failed (HTTP {r.status_code})")
        a = r.json()["auth"]
        self._token = a["client_token"]
        ttl = a.get("lease_duration") or 0
        self._token_expires = time.monotonic() + max(ttl - 60, 30) if ttl else float("inf")

    def _ensure_token(self, force: bool = False) -> str:
        with self._lock:
            if self.auth == "approle" and (force or not self._token or time.monotonic() >= self._token_expires):
                self._login()
            return self._token

    def _call(self, method: str, path: str, *, json_body: dict | None = None, params: dict | None = None,
              ok404: bool = False) -> dict | None:
        for attempt in (0, 1):
            token = self._ensure_token(force=attempt == 1)
            try:
                r = self.client.request(method, f"/v1/{path}", json=json_body, params=params,
                                        headers={"X-Vault-Token": token})
            except httpx.HTTPError as e:
                raise ProviderError(f"OpenBao: cannot reach {self.address} ({type(e).__name__})")
            if r.status_code == 403 and attempt == 0 and self.auth == "approle":
                continue
            if r.status_code == 404 and ok404:
                return None
            if r.status_code == 204:
                return {}
            if r.status_code >= 400:
                raise ProviderError(f"OpenBao: HTTP {r.status_code}: {self._err(r)}")
            return r.json() if r.content else {}
        raise ProviderError("OpenBao: permission denied - check the policy of the console's AppRole")

    @staticmethod
    def _err(r: httpx.Response) -> str:
        try:
            errs = r.json().get("errors") or []
        except ValueError:
            errs = []
        msg = "; ".join(str(e) for e in errs)[:200]
        return msg or r.reason_phrase

    def _q(self, bundle: str) -> str:
        return quote(bundle, safe="")

    # ---- bundles -------------------------------------------------------------------------------------------------
    def list_bundles(self) -> list[Bundle]:
        r = self._call("LIST", f"{self.mount}/metadata/", ok404=True)
        keys = (r or {}).get("data", {}).get("keys", []) if r else []
        out = [Bundle(name=k) for k in keys
               if not k.endswith("/") and (not self.bundle_filter or self.bundle_filter in k)]
        return sorted(out, key=lambda b: b.name)

    def _meta(self, bundle: str) -> dict:
        r = self._call("GET", f"{self.mount}/metadata/{self._q(bundle)}", ok404=True)
        if r is None:
            raise ProviderError(f"{bundle} not found")
        return r.get("data") or {}

    def bundle_times(self) -> dict:
        names = [b.name for b in self.list_bundles()]

        def updated(name: str):
            try:
                return _ts(self._meta(name).get("updated_time"))
            except ProviderError as e:
                log.warning("bundle times: %s: %s", name, e)
                return None
        if not names:
            return {}
        with ThreadPoolExecutor(min(READ_THREADS, len(names))) as ex:
            return dict(zip(names, ex.map(updated, names)))

    def _read(self, bundle: str, version: str = "latest") -> tuple[dict, str]:
        params = None if version == "latest" else {"version": version}
        r = self._call("GET", f"{self.mount}/data/{self._q(bundle)}", params=params, ok404=True)
        d = (r or {}).get("data") or {}
        if r is None or d.get("data") is None:
            raise ProviderError(f"{bundle} (version {version}) not found or deleted")
        return parse_bundle(json.dumps(d["data"]), bundle), str(d["metadata"]["version"])

    def _write(self, bundle: str, data: dict, cas: int | None = None) -> str:
        body: dict = {"data": dict(sorted(data.items()))}
        if cas is not None:
            body["options"] = {"cas": cas}
        r = self._call("POST", f"{self.mount}/data/{self._q(bundle)}", json_body=body)
        return str(r["data"]["version"])

    def versions(self, bundle: str) -> list[Version]:
        self.check_bundle(bundle)
        out = []
        for vid, v in (self._meta(bundle).get("versions") or {}).items():
            state = "destroyed" if v.get("destroyed") else ("disabled" if v.get("deletion_time") else "enabled")
            out.append(Version(id=str(vid), created=_ts(v.get("created_time")), state=state))
        return sorted(out, key=lambda v: int(v.id), reverse=True)

    def _destroy(self, bundle: str, version: str) -> None:
        self._call("POST", f"{self.mount}/destroy/{self._q(bundle)}", json_body={"versions": [int(version)]})

    def _delete(self, bundle: str) -> None:
        if self._call("DELETE", f"{self.mount}/metadata/{self._q(bundle)}", ok404=True) is None:
            raise ProviderError(f"{bundle} not found")

    def _create(self, bundle: str, data: dict) -> str:
        try:
            return self._write(bundle, data, cas=0)
        except ProviderError as e:
            if "check-and-set" in str(e):
                raise ProviderError(f"{bundle} already exists")
            raise
