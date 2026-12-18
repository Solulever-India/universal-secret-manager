from usm.policy import delete_refusal, is_prod_bundle, rename_off_reason, rename_refusal, rename_role


def test_prod_bundles():
    assert all(is_prod_bundle(b) for b in ("prod--api", "team-prod--x", "a_production--y", "PROD--z"))
    assert not any(is_prod_bundle(b) for b in ("stg--api", "prodx--a", "preprod2--b", "plain"))


def test_delete_refusal():
    assert delete_refusal(None, "stg--a")[0] == 403
    assert delete_refusal("weird", "stg--a")[0] == 403
    assert delete_refusal("full", "prod--a")[0] == 403
    assert delete_refusal("empty", "prod--a", 0)[0] == 403
    assert delete_refusal("full", "stg--a", 5) is None
    assert delete_refusal("empty", "stg--a", 0) is None
    code, msg = delete_refusal("empty", "stg--a", 2)
    assert code == 409 and "2 keys" in msg


def test_rename_off_reason():
    assert "turned off" in rename_off_reason({}, True, True, True)                       # default: off
    assert "turned off" in rename_off_reason({"allow_bundle_rename": False}, True, True, True)
    assert "creating and deleting" in rename_off_reason({"allow_bundle_rename": True}, True, False, True)
    assert "creating and deleting" in rename_off_reason({"allow_bundle_rename": True}, False, True, True)
    assert "backup key" in rename_off_reason({"allow_bundle_rename": True}, True, True, False)
    assert rename_off_reason({"allow_bundle_rename": True}, True, True, True) is None


def test_rename_refusal():
    assert rename_refusal("renaming bundles is turned off for this vault", "stg--a", "stg--b") == \
        (403, "renaming bundles is turned off for this vault")
    assert rename_refusal(None, "prod--a", "prod--b")[0] == 403
    assert rename_refusal(None, "x-production--a", "x-production--b")[0] == 403
    assert rename_refusal(None, "stg--a", "prod--a")[0] == 403
    assert rename_refusal(None, "stg--a", "qa--a")[0] == 400                               # no moving between envs
    assert rename_refusal(None, "stg--a", "stg-x--a")[0] == 400
    assert rename_refusal(None, "stg--a", "stga")[0] == 400
    for bad in ("stg--", "stg--a--b", "stg--a b", "stg--a.b", "stg---a", "stg--a-"):
        assert rename_refusal(None, "stg--a", bad)[0] == 400, bad
    assert rename_refusal(None, "plain", "plain2")[0] == 400
    assert rename_refusal(None, "stg--a", "stg--a")[0] == 400
    assert rename_refusal(None, "stg--a", "stg--b-c_1") is None


def test_rename_role():
    assert rename_role("prod--api") == rename_role("x-production--a") == "admin"
    assert rename_role("stg--api") == rename_role("prodx--a") == rename_role("plain") == "editor"
