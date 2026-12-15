"""End-to-end API tests against a running stack with config/test.yaml (memory vault + dev login).
Run: USM_E2E_URL=http://frontend:8080 pytest tests/test_e2e_api.py"""
import os
import secrets

import httpx
import pytest

URL = os.environ.get("USM_E2E_URL")
pytestmark = pytest.mark.skipif(not URL, reason="USM_E2E_URL not set")
V = "/api/vaults/test"
SEEDED = ["seed-value-alpha-123", "seed-value-beta-456"]     # values seeded in config/test.yaml


def client(email=None):
    c = httpx.Client(base_url=URL, follow_redirects=False, timeout=15)
    if email:
        r = c.post("/auth/dev", data={"email": email})
        assert r.status_code == 200, r.text
        c.headers["x-csrf-token"] = c.get("/api/me").json()["csrf"]
    return c


def assert_no_values(text, values):
    for v in values:
        assert v not in text, "a secret value leaked into a response"


@pytest.fixture(scope="module")
def admin():
    return client("admin@example.com")


@pytest.fixture(scope="module")
def users(admin):
    for email, role in (("editor@example.com", "editor"), ("viewer@example.com", "viewer")):
        assert admin.put("/api/users", json={"email": email, "role": role, "active": True}).status_code == 200
    return client("editor@example.com"), client("viewer@example.com")


def test_health_and_anonymous():
    c = client()
    assert c.get("/api/health").json() == {"ok": True}
    me = c.get("/api/me").json()
    assert me["user"] is None and me["dev_login"] is True
    assert c.get(f"{V}/bundles").status_code == 401


def test_login_refused_for_unknown_or_foreign():
    c = client()
    assert c.post("/auth/dev", data={"email": "stranger@example.com"}).status_code == 403
    assert c.post("/auth/dev", data={"email": "admin@other.com"}).status_code == 403


def test_security_headers():
    c = client()
    r = c.get("/")
    for h in ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"):
        assert h in r.headers, h
    assert "no-store" in c.get("/api/me").headers.get("cache-control", "")


def test_browse_never_returns_values(admin):
    vaults = admin.get("/api/vaults").json()
    assert [v["id"] for v in vaults] == ["test"]
    bundles = admin.get(f"{V}/bundles").json()
    assert {b["name"] for b in bundles} >= {"stg--api", "stg--web"}
    r = admin.get(f"{V}/bundles/stg--api")
    assert r.json()["keys"] == ["api-secret__DB_PASSWORD", "api-secret__TOKEN"]
    assert_no_values(r.text, SEEDED)
    assert admin.get(f"{V}/bundles/not-managed").status_code == 409
    assert admin.get("/api/vaults/nope/bundles").status_code == 404


def test_last_modified_times(admin, users):
    viewer = users[1]
    times = viewer.get(f"{V}/bundle-times")
    assert times.status_code == 200 and times.json()["stg--api"]
    r = viewer.get(f"{V}/bundles/stg--api/key-times")
    assert r.status_code == 200
    body = r.json()
    assert set(body["keys"]) == {"api-secret__DB_PASSWORD", "api-secret__TOKEN"}
    assert all(k["modified"] and k["created"] and k["created"] <= k["modified"]
               and isinstance(k["modified_exact"], bool) and isinstance(k["created_exact"], bool) for k in body["keys"].values())
    assert all(b["created"] for b in viewer.get(f"{V}/bundles").json())
    assert_no_values(r.text + times.text, SEEDED)
    assert admin.get(f"{V}/bundles/not-managed/key-times").status_code == 409
    assert client().get(f"{V}/bundle-times").status_code == 401


def test_csrf_required(admin):
    c = client("admin@example.com")
    del c.headers["x-csrf-token"]
    r = c.put(f"{V}/bundles/stg--api/keys/api-secret__TOKEN", data={"mode": "update", "value": "x"})
    assert r.status_code == 400 and "CSRF" in r.json()["error"]


def test_viewer_is_read_only(users):
    _, viewer = users
    assert viewer.get(f"{V}/bundles/stg--api").status_code == 200
    assert viewer.put(f"{V}/bundles/stg--api/keys/api-secret__TOKEN", data={"mode": "update", "value": "x"}).status_code == 403
    assert viewer.get("/api/audit").status_code == 403
    assert viewer.get("/api/users").status_code == 403


def test_editor_write_paths(users, admin):
    editor, _ = users
    b = f"{V}/bundles/stg--web"
    ver = editor.get(b).json()["version"]
    new_val, add_val, file_val = (secrets.token_hex(16) for _ in range(3))

    r = editor.put(f"{b}/keys/web-secret__KEY", data={"mode": "update", "value": new_val, "expect_version": ver})
    assert r.status_code == 200, r.text
    v2 = r.json()["version"]
    assert_no_values(r.text, [new_val])

    stale = editor.put(f"{b}/keys/web-secret__KEY", data={"mode": "update", "value": "zz", "expect_version": ver})
    assert stale.status_code == 409 and "changed meanwhile" in stale.json()["error"]

    same = editor.put(f"{b}/keys/web-secret__KEY", data={"mode": "update", "value": new_val, "expect_version": v2})
    assert same.status_code == 409

    dup = editor.put(f"{b}/keys/web-secret__KEY", data={"mode": "create", "value": "x", "expect_version": v2})
    assert dup.status_code == 409

    missing = editor.put(f"{b}/keys/web-secret__NOPE", data={"mode": "update", "value": "x", "expect_version": v2})
    assert missing.status_code == 409

    bad = editor.put(f"{b}/keys/bad key!", data={"mode": "create", "value": "x"})
    assert bad.status_code in (404, 409)

    r = editor.put(f"{b}/keys/web-secret__NEW", data={"mode": "create", "value": add_val, "expect_version": v2})
    assert r.status_code == 200
    v3 = r.json()["version"]

    r = editor.put(f"{b}/keys/web-secret__CERT", data={"mode": "create", "expect_version": v3},
                   files={"file": ("cert.pem", f"-----BEGIN-----\n{file_val}\n-----END-----\n")})
    assert r.status_code == 200
    v4 = r.json()["version"]

    big = editor.put(f"{b}/keys/web-secret__BIG", data={"mode": "create", "value": "x" * 70000})
    assert big.status_code == 413

    assert editor.post(f"{b}/keys/web-secret__NEW/delete", json={"confirm": "web-secret__NEW", "expect_version": v4}).status_code == 403
    assert admin.post(f"{b}/keys/web-secret__NEW/delete", json={"confirm": "wrong", "expect_version": v4}).status_code == 400
    r = admin.post(f"{b}/keys/web-secret__NEW/delete", json={"confirm": "web-secret__NEW", "expect_version": v4})
    assert r.status_code == 200
    v5 = r.json()["version"]

    keys = editor.get(b).json()["keys"]
    assert "web-secret__CERT" in keys and "web-secret__NEW" not in keys

    diff = editor.get(f"{b}/versions/{v3}/diff").json()
    assert diff == {"added": ["web-secret__NEW"], "removed": [], "changed": []}

    assert editor.post(f"{b}/versions/{ver}/restore", json={"confirm": "x"}).status_code == 400
    r = editor.post(f"{b}/versions/{ver}/restore", json={"confirm": ver})
    assert r.status_code == 200 and int(r.json()["version"]) == int(v5) + 1
    assert editor.get(b).json()["keys"] == ["web-secret__KEY"]

    vers = editor.get(f"{b}/versions").text
    audit = admin.get("/api/audit?limit=100").text
    for text in (vers, audit):
        assert_no_values(text, [new_val, add_val, file_val] + SEEDED)
    assert '"action":"add_key"' in audit.replace(" ", "") and "web-secret__CERT" in audit


def test_reveal_rules(admin, users):
    editor, viewer = users
    k = f"{V}/bundles/stg--api/keys/api-secret__DB_PASSWORD/reveal"
    assert viewer.get("/api/me").json()["can_reveal"] is False
    assert editor.get("/api/me").json()["can_reveal"] is False                         # non-admins never see it
    assert admin.get("/api/me").json()["can_reveal"] is True
    assert viewer.post(k, json={"reason": "debugging login"}).status_code == 403
    assert editor.post(k, json={"reason": "debugging login"}).status_code == 403
    assert admin.post(k, json={"reason": "x"}).status_code == 400                       # reason required
    nocsrf = client("admin@example.com"); del nocsrf.headers["x-csrf-token"]
    assert nocsrf.post(k, json={"reason": "debugging login"}).status_code == 400
    r = admin.post(k, json={"reason": "debugging login"})
    assert r.status_code == 200 and r.json()["value"] == SEEDED[0]
    assert "no-store" in r.headers["cache-control"]
    assert admin.post(f"{V}/bundles/stg--api/keys/nope/reveal", json={"reason": "debugging"}).status_code == 409
    audit = admin.get("/api/audit?limit=20").text
    assert '"reveal_key"' in audit and "debugging login" in audit
    assert_no_values(audit, SEEDED)                                                       # value never audited


def test_key_groups(admin, users):
    editor, viewer = users
    g = f"{V}/bundles/stg--api/group"
    ver = lambda: admin.get(f"{V}/bundles/stg--api").json()["version"]           # noqa: E731
    vals = {"grp__A": "grp-value-a-111", "grp__B": "grp-value-b-222"}
    assert viewer.post(f"{g}/update", json={"group": "grp", "values": vals}).status_code == 403
    r = editor.post(f"{g}/update", json={"group": "grp", "values": vals, "expect_version": ver()})
    assert r.status_code == 200 and r.json()["added"] == ["grp__A", "grp__B"] and r.json()["changed"] == [], r.text
    assert editor.post(f"{g}/update", json={"group": "grp", "values": {"other__X": "1"}}).status_code == 409
    assert editor.post(f"{g}/update", json={"group": "grp", "values": {"grp__A": ""}}).status_code == 409
    assert editor.post(f"{g}/update", json={"group": "grp", "values": {}}).status_code == 400
    assert editor.post(f"{g}/update", json={"group": "a__b", "values": {"a__b__c": "1"}}).status_code == 400
    assert editor.post(f"{g}/update", json={"group": "grp", "values": vals}).status_code == 409          # nothing changed
    assert editor.post(f"{g}/update", json={"group": "grp", "values": {"grp__A": "n"}, "expect_version": "1"}).status_code == 409

    assert editor.post(f"{g}/reveal", json={"group": "grp", "reason": "check group"}).status_code == 403
    assert viewer.post(f"{g}/reveal", json={"group": "grp", "reason": "check group"}).status_code == 403
    assert admin.post(f"{g}/reveal", json={"group": "grp", "reason": "x"}).status_code == 400
    nocsrf = client("admin@example.com"); del nocsrf.headers["x-csrf-token"]
    assert nocsrf.post(f"{g}/reveal", json={"group": "grp", "reason": "check group"}).status_code == 400
    r = admin.post(f"{g}/reveal", json={"group": "grp", "reason": "check group"})
    assert r.status_code == 200 and r.json()["values"] == vals and "no-store" in r.headers["cache-control"]
    assert admin.post(f"{g}/reveal", json={"group": "nogroup", "reason": "check group"}).status_code == 409

    r = editor.post(f"{g}/update", json={"group": "grp", "values": {"grp__A": "grp-value-a-new", "grp__C": "grp-value-c-333"}})
    assert r.json()["changed"] == ["grp__A"] and r.json()["added"] == ["grp__C"], r.text
    assert editor.post(f"{g}/update", json={"group": "", "values": {"PLAIN": "plain-value-444"}}).status_code == 200
    assert editor.post(f"{g}/update", json={"group": "", "values": {"x__y": "1"}}).status_code == 409
    r = admin.post(f"{g}/reveal", json={"group": "", "reason": "check no prefix"})
    assert r.json()["values"] == {"PLAIN": "plain-value-444"}, r.text

    assert editor.post(f"{g}/delete", json={"group": "grp", "confirm": "grp"}).status_code == 403
    assert admin.post(f"{g}/delete", json={"group": "grp", "confirm": "gr"}).status_code == 400
    r = admin.post(f"{g}/delete", json={"group": "grp", "confirm": "grp", "expect_version": ver()})
    assert r.status_code == 200 and r.json()["removed"] == ["grp__A", "grp__B", "grp__C"], r.text
    assert admin.post(f"{g}/delete", json={"group": "", "confirm": ""}).status_code == 400
    assert admin.post(f"{g}/delete", json={"group": "", "confirm": "stg--api"}).json()["removed"] == ["PLAIN"]
    assert admin.post(f"{g}/delete", json={"group": "grp", "confirm": "grp"}).status_code == 409
    keys = admin.get(f"{V}/bundles/stg--api").json()["keys"]
    assert keys == ["api-secret__DB_PASSWORD", "api-secret__TOKEN"], keys

    audit = admin.get("/api/audit?limit=60").text
    for act in ("reveal_group", "update_group", "delete_group"):
        assert f'"{act}"' in audit, act
    assert "check group" in audit and "grp__C" in audit
    assert_no_values(audit, list(vals.values()) + ["grp-value-a-new", "grp-value-c-333", "plain-value-444"])


def test_create_bundle(admin, users):
    editor, viewer = users
    vaults = admin.get("/api/vaults").json()
    assert vaults[0]["create_role"] == "editor"
    new = lambda c, **d: c.post(f"{V}/bundles", data={"bundle": "tmp--created", "key": "app__K", "value": "created-value-555", **d})  # noqa: E731
    assert new(viewer).status_code == 403
    nocsrf = client("editor@example.com"); del nocsrf.headers["x-csrf-token"]
    assert new(nocsrf).status_code == 400
    assert new(editor, value="").status_code == 400
    assert new(editor, key="bad key!").status_code == 400
    assert new(editor, bundle="no-separator").status_code == 409                          # outside bundle_filter "--"
    assert new(editor, bundle="bad name--x!").status_code == 409
    r = new(editor)
    assert r.status_code == 200 and r.json() == {"bundle": "tmp--created", "version": "1"}, r.text
    assert new(editor).status_code == 409                                                   # already exists
    assert new(editor, bundle="stg--api").status_code == 409
    assert admin.get(f"{V}/bundles/tmp--created").json()["keys"] == ["app__K"]
    r = admin.post(f"{V}/bundles/tmp--created/keys/app__K/reveal", json={"reason": "check created"})
    assert r.json()["value"] == "created-value-555"
    audit = admin.get("/api/audit?limit=30").text
    assert '"create_bundle"' in audit
    assert_no_values(audit, ["created-value-555"])
    r = admin.post(f"{V}/bundles/tmp--created/delete", json={"confirm": "tmp--created", "reason": "cleanup after create test"})
    assert r.status_code == 200, r.text
    assert "tmp--created" not in [b["name"] for b in admin.get(f"{V}/bundles").json()]


def test_delete_empty_bundle_and_env(admin, users):
    editor, _ = users
    for b in ("envx--a", "envx--b"):
        assert editor.post(f"{V}/bundles", data={"bundle": b, "key": "K", "value": "v"}).status_code == 200
    d = lambda c, **j: c.post(f"{V}/envs/envx/delete", json={"confirm": "envx", "reason": "cleanup env", **j})  # noqa: E731
    assert d(editor).status_code == 403
    r = d(admin)
    assert r.status_code == 409 and "envx--a (1)" in r.json()["error"], r.text
    for b in ("envx--a", "envx--b"):
        assert admin.post(f"{V}/bundles/{b}/keys/K/delete", json={"confirm": "K"}).status_code == 200
    assert d(admin, confirm="env").status_code == 400
    assert d(admin, reason="x").status_code == 400
    assert admin.post(f"{V}/envs/prod/delete", json={"confirm": "prod", "reason": "never allowed"}).status_code == 403
    assert admin.post(f"{V}/envs/bad--env/delete", json={"confirm": "bad--env", "reason": "bad name"}).status_code == 400
    before = len(admin.get("/api/deleted-bundles").json())
    r = d(admin)
    assert r.status_code == 200 and r.json() == {"deleted": ["envx--a", "envx--b"]}, r.text
    assert not [b for b in admin.get(f"{V}/bundles").json() if b["name"].startswith("envx--")]
    assert len(admin.get("/api/deleted-bundles").json()) == before                 # empty bundles: no backup rows
    assert d(admin).status_code == 404
    assert '"delete_env"' in admin.get("/api/audit?limit=20").text


def test_version_delete_rules(admin, users):
    editor, viewer = users
    b = f"{V}/bundles/stg--api"
    assert admin.get("/api/vaults").json()[0]["can_destroy_versions"] is True
    cur = admin.get(b).json()["version"]
    new = admin.put(f"{b}/keys/api-secret__TOKEN", data={"mode": "update", "value": secrets.token_hex(8),
                                                         "expect_version": cur}).json()["version"]
    old = cur
    # current version can never be deleted, even by an admin with a correct confirmation
    r = admin.post(f"{b}/versions/{new}/destroy", json={"confirm": new})
    assert r.status_code == 409 and "current version" in r.json()["error"]
    # editors and viewers cannot delete versions at all
    assert editor.post(f"{b}/versions/{old}/destroy", json={"confirm": old}).status_code == 403
    assert viewer.post(f"{b}/versions/{old}/destroy", json={"confirm": old}).status_code == 403
    assert admin.post(f"{b}/versions/{old}/destroy", json={"confirm": "x"}).status_code == 400
    assert admin.post(f"{b}/versions/{old}/destroy", json={"confirm": old}).status_code == 200
    states = {v["id"]: v["state"] for v in admin.get(f"{b}/versions").json()}
    assert states[old] == "destroyed" and states[new] == "enabled"
    assert admin.post(f"{b}/versions/{old}/destroy", json={"confirm": old}).status_code == 409   # already deleted
    assert admin.post(f"{b}/versions/{old}/restore", json={"confirm": old}).status_code == 409   # cannot restore
    assert admin.get(b).json()["version"] == new                                                # current intact
    assert '"delete_version"' in admin.get("/api/audit?limit=20").text


def test_bundle_delete_only_via_guarded_endpoint(admin):
    b = f"{V}/bundles/stg--api"
    for method in ("DELETE", "POST", "PUT"):
        r = admin.request(method, b)
        assert r.status_code in (404, 405), (method, r.status_code)
    assert admin.post(f"{b}/destroy", json={"confirm": "stg--api"}).status_code in (404, 405)
    assert admin.post(f"{b}/delete", json={"confirm": "stg--api"}).status_code in (400, 422)   # reason required
    assert admin.get(b).status_code == 200


def test_admin_user_rules(admin, users):
    r = admin.put("/api/users", json={"email": "admin@example.com", "role": "editor", "active": True})
    assert r.status_code == 400 and "last active admin" in r.json()["error"]
    assert admin.put("/api/users", json={"email": "x@other.com", "role": "viewer"}).status_code == 400
    assert admin.put("/api/users", json={"email": "y@example.com", "role": "root"}).status_code == 400

    _, viewer = users
    assert admin.put("/api/users", json={"email": "viewer@example.com", "role": "viewer", "active": False}).status_code == 200
    assert viewer.get(f"{V}/bundles").status_code == 401                # deactivation is immediate
    assert client().post("/auth/dev", data={"email": "viewer@example.com"}).status_code == 403
    assert admin.put("/api/users", json={"email": "viewer@example.com", "role": "viewer", "active": True}).status_code == 200


def test_logout(admin):
    c = client("admin@example.com")
    assert c.post("/auth/logout").status_code == 200
    assert c.get(f"{V}/bundles").status_code == 401


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def test_branding(admin, users):
    editor, _ = users
    anon = client()
    assert editor.put("/api/settings/branding", data={"org_name": "x"}).status_code == 403
    assert anon.put("/api/settings/branding", data={"org_name": "x"}).status_code == 401
    no_csrf = client("admin@example.com"); del no_csrf.headers["x-csrf-token"]
    assert no_csrf.put("/api/settings/branding", data={"org_name": "x"}).status_code == 400

    r = admin.put("/api/settings/branding", data={"org_name": "  Acme\u0000 Corp  "}, files={"logo": ("l.png", PNG, "image/png")})
    assert r.status_code == 200, r.text
    me = anon.get("/api/me").json()["branding"]
    assert me["org_name"] == "Acme Corp" and me["logo"].startswith("/api/branding/logo?v=")
    logo = anon.get("/api/branding/logo")
    assert logo.status_code == 200 and logo.headers["content-type"] == "image/png" and logo.content == PNG

    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    assert admin.put("/api/settings/branding", data={"org_name": "Acme"}, files={"logo": ("l.png", svg, "image/png")}).status_code == 400
    big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (256 * 1024)
    assert admin.put("/api/settings/branding", data={"org_name": "Acme"}, files={"logo": ("l.png", big, "image/png")}).status_code == 413
    assert admin.put("/api/settings/branding", data={"org_name": "A" * 81}).status_code == 400
    assert anon.get("/api/branding/logo").content == PNG                 # rejected uploads changed nothing

    assert admin.put("/api/settings/branding", data={"org_name": "Acme 2"}).status_code == 200
    assert anon.get("/api/me").json()["branding"]["logo"], "saving the name only must keep the logo"
    assert admin.put("/api/settings/branding", data={"org_name": "", "remove_logo": "true"}).status_code == 200
    assert anon.get("/api/me").json()["branding"] == {"org_name": None, "logo": None}
    assert anon.get("/api/branding/logo").status_code == 404
    assert any(a["action"] == "set_branding" for a in admin.get("/api/audit?limit=20").json())


def test_bundle_delete_and_restore(admin, users):
    editor, _ = users
    body = {"confirm": "stg--web", "reason": "e2e test delete"}
    assert next(v for v in admin.get("/api/vaults").json() if v["id"] == "test")["can_delete_bundles"] is True
    assert editor.post(f"{V}/bundles/stg--web/delete", json=body).status_code == 403
    no_csrf = client("admin@example.com"); del no_csrf.headers["x-csrf-token"]
    assert no_csrf.post(f"{V}/bundles/stg--web/delete", json=body).status_code == 400
    assert admin.post(f"{V}/bundles/stg--web/delete", json={**body, "confirm": "stg--we"}).status_code == 400
    assert admin.post(f"{V}/bundles/stg--web/delete", json={**body, "reason": "x"}).status_code == 400
    r = admin.post(f"{V}/bundles/prod--api/delete", json={"confirm": "prod--api", "reason": "must be blocked"})
    assert r.status_code == 403 and "prod" in r.json()["error"]

    r = admin.post(f"{V}/bundles/stg--web/delete", json=body)
    assert r.status_code == 200, r.text
    assert "stg--web" not in {b["name"] for b in admin.get(f"{V}/bundles").json()}
    listing = admin.get("/api/deleted-bundles")
    assert_no_values(listing.text, ["seed-value-gamma-789"])
    row = next(d for d in listing.json() if d["bundle"] == "stg--web" and d["status"] == "deleted")
    assert row["key_count"] == 1 and row["reason"] == "e2e test delete" and "payload" not in row
    assert editor.get("/api/deleted-bundles").status_code == 403

    assert admin.post(f"/api/deleted-bundles/{row['id']}/restore", json={"confirm": "wrong"}).status_code == 400
    r = admin.post(f"/api/deleted-bundles/{row['id']}/restore", json={"confirm": "stg--web"})
    assert r.status_code == 200, r.text
    assert admin.get(f"{V}/bundles/stg--web").json()["keys"] == ["web-secret__KEY"]
    v = admin.post(f"{V}/bundles/stg--web/keys/web-secret__KEY/reveal", json={"reason": "check restored value"}).json()["value"]
    assert v == "seed-value-gamma-789"
    assert admin.post(f"/api/deleted-bundles/{row['id']}/restore", json={"confirm": "stg--web"}).status_code == 404
    actions = [a["action"] for a in admin.get("/api/audit?limit=30").json()]
    assert "delete_bundle" in actions and "restore_bundle" in actions
