import json

import httpx
import pytest

from usm.providers import ProviderError
from usm.providers.openbao import OpenBaoKV


class FakeBao:
    def __init__(self):
        self.store: dict[str, list[dict | None]] = {}
        self.logins = 0
        self.expire_next = False
        self.token = ""

    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/v1/auth/approle/login":
            body = json.loads(req.content)
            if body != {"role_id": "rid", "secret_id": "sid"}:
                return httpx.Response(400, json={"errors": ["invalid role or secret ID"]})
            self.logins += 1
            self.token = f"t{self.logins}"
            return httpx.Response(200, json={"auth": {"client_token": self.token, "lease_duration": 3600}})
        if req.headers.get("x-vault-token") != self.token or self.expire_next:
            self.expire_next = False
            return httpx.Response(403, json={"errors": ["permission denied"]})
        _, _, mount, op, *rest = path.split("/")
        name = "/".join(rest)
        assert mount == "kv"
        vers = self.store.get(name)
        if op == "metadata" and req.method == "LIST":
            return httpx.Response(200, json={"data": {"keys": sorted(self.store) + ["folder/"]}}) if self.store \
                else httpx.Response(404, json={"errors": []})
        if op == "metadata" and req.method == "GET":
            if vers is None:
                return httpx.Response(404, json={"errors": []})
            return httpx.Response(200, json={"data": {
                "updated_time": "2026-01-02T03:04:05.123456Z",
                "versions": {str(i + 1): {"created_time": "2026-01-01T00:00:00Z", "deletion_time": "",
                                          "destroyed": v is None} for i, v in enumerate(vers)}}})
        if op == "metadata" and req.method == "DELETE":
            self.store.pop(name, None)
            return httpx.Response(204)
        if op == "data" and req.method == "GET":
            if not vers:
                return httpx.Response(404, json={"errors": []})
            n = int(req.url.params.get("version", len(vers)))
            d = vers[n - 1] if 0 < n <= len(vers) else None
            if d is None:
                return httpx.Response(404, json={"data": {"data": None, "metadata": {"version": n}}})
            return httpx.Response(200, json={"data": {"data": d, "metadata": {"version": n}}})
        if op == "data" and req.method == "POST":
            body = json.loads(req.content)
            cas = body.get("options", {}).get("cas")
            if cas is not None and cas != len(vers or []):
                return httpx.Response(400, json={"errors": ["check-and-set parameter did not match the current version"]})
            self.store.setdefault(name, []).append(body["data"])
            return httpx.Response(200, json={"data": {"version": len(self.store[name])}})
        if op == "destroy" and req.method == "POST":
            for n in json.loads(req.content)["versions"]:
                vers[n - 1] = None
            return httpx.Response(204)
        return httpx.Response(405)


@pytest.fixture
def bao(tmp_path):
    (tmp_path / "rid").write_text("rid\n")
    (tmp_path / "sid").write_text("sid\n")
    fake = FakeBao()
    fake.store["stg--api"] = [{"app__A": "1", "app__B": "2"}]
    fake.store["other"] = [{"x": "y"}]
    v = OpenBaoKV({"address": "https://bao.test:8200", "mount": "kv", "bundle_filter": "--",
                   "role_id_file": str(tmp_path / "rid"), "secret_id_file": str(tmp_path / "sid")},
                  transport=httpx.MockTransport(fake.handler))
    return v, fake


def test_list_filters_and_skips_folders(bao):
    v, _ = bao
    assert [b.name for b in v.list_bundles()] == ["stg--api"]


def test_read_update_create_delete_key(bao):
    v, fake = bao
    assert v.list_keys("stg--api") == (["app__A", "app__B"], "1")
    assert v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version="1") == "2"
    assert v.set_key("stg--api", "app__C", "y", must_exist=False, expect_version="2") == "3"
    assert v.delete_key("stg--api", "app__B", expect_version="3") == "4"
    assert fake.store["stg--api"][-1] == {"app__A": "x", "app__C": "y"}
    with pytest.raises(ProviderError, match="changed meanwhile"):
        v.set_key("stg--api", "app__A", "z", must_exist=True, expect_version="1")


def test_versions_restore_destroy(bao):
    v, fake = bao
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version="1")
    assert [(x.id, x.state) for x in v.versions("stg--api")] == [("2", "enabled"), ("1", "enabled")]
    assert v.restore_version("stg--api", "1") == "3"
    assert fake.store["stg--api"][-1] == {"app__A": "1", "app__B": "2"}
    v.destroy_version("stg--api", "1")
    assert fake.store["stg--api"][0] is None
    assert [(x.id, x.state) for x in v.versions("stg--api")][-1] == ("1", "destroyed")


def test_create_and_delete_bundle(bao):
    v, fake = bao
    assert v.create_bundle("stg--new", {"k": "v"}) == "1"
    with pytest.raises(ProviderError, match="already exists"):
        v.create_bundle("stg--new", {"k": "v"})
    v.delete_bundle("stg--new")
    assert "stg--new" not in fake.store


def test_bundle_times(bao):
    v, _ = bao
    t = v.bundle_times()
    assert list(t) == ["stg--api"] and t["stg--api"].year == 2026


def test_relogin_on_403(bao):
    v, fake = bao
    v.list_keys("stg--api")
    fake.expire_next = True
    assert v.list_keys("stg--api")[0] == ["app__A", "app__B"]
    assert fake.logins == 2


def test_bad_creds_and_missing_files(tmp_path):
    (tmp_path / "rid").write_text("rid")
    (tmp_path / "sid").write_text("wrong")
    fake = FakeBao()
    v = OpenBaoKV({"address": "https://bao.test", "mount": "kv", "role_id_file": str(tmp_path / "rid"),
                   "secret_id_file": str(tmp_path / "sid")}, transport=httpx.MockTransport(fake.handler))
    with pytest.raises(ProviderError, match="login failed") as e:
        v.list_bundles()
    assert "wrong" not in str(e.value)
    with pytest.raises(ProviderError, match="not found"):
        OpenBaoKV({"address": "https://bao.test", "mount": "kv", "role_id_file": str(tmp_path / "nope"),
                   "secret_id_file": str(tmp_path / "sid")})


def test_errors_never_carry_values(bao):
    v, _ = bao
    with pytest.raises(ProviderError) as e:
        v.set_key("stg--api", "app__A", "1", must_exist=True, expect_version=None)
    assert "1" not in str(e.value).replace("stg--api", "")


def test_rename_key_group_and_bundle(bao):
    v, fake = bao
    assert v.rename_key("stg--api", "app__A", "app__Z", expect_version="1") == "2"
    assert fake.store["stg--api"][-1] == {"app__B": "2", "app__Z": "1"}
    assert v.rename_group("stg--api", "app", "svc", expect_version="2") == ("3", {"app__B": "svc__B", "app__Z": "svc__Z"})
    seen = []
    data, ver, new_ver = v.rename_bundle("stg--api", "stg--svc", lambda d, x: seen.append((d, x)))
    assert (data, ver, new_ver) == ({"svc__B": "2", "svc__Z": "1"}, "3", "1") and seen == [(data, "3")]
    assert "stg--api" not in fake.store and fake.store["stg--svc"] == [{"svc__B": "2", "svc__Z": "1"}]
