from usm.policy import delete_refusal, is_prod_bundle


def test_prod_bundles():
    assert all(is_prod_bundle(b) for b in ("prod--api", "occl-prod--x", "a_production--y", "PROD--z"))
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
