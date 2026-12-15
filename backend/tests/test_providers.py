import pytest

from usm.providers import ProviderError, make_provider


@pytest.fixture
def v():
    return make_provider({"provider": "memory", "memory": {"bundle_filter": "--",
                                                          "seed": {"stg--api": {"app__A": "1", "app__B": "2"}}}})


def test_keys_never_values(v):
    keys, ver = v.list_keys("stg--api")
    assert keys == ["app__A", "app__B"] and ver == "1"


def test_update_create_delete(v):
    assert v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version="1") == "2"
    assert v.set_key("stg--api", "app__C", "y", must_exist=False, expect_version="2") == "3"
    with pytest.raises(ProviderError):
        v.set_key("stg--api", "app__C", "z", must_exist=False, expect_version=None)   # create existing
    with pytest.raises(ProviderError):
        v.set_key("stg--api", "app__Z", "z", must_exist=True, expect_version=None)    # update missing
    assert v.delete_key("stg--api", "app__B", expect_version="3") == "4"
    assert v.list_keys("stg--api")[0] == ["app__A", "app__C"]


def test_stale_version_refused(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version="1")
    with pytest.raises(ProviderError, match="changed meanwhile"):
        v.set_key("stg--api", "app__B", "y", must_exist=True, expect_version="1")


def test_same_value_and_empty_refused(v):
    with pytest.raises(ProviderError):
        v.set_key("stg--api", "app__A", "1", must_exist=True, expect_version=None)
    with pytest.raises(ProviderError):
        v.set_key("stg--api", "app__A", "", must_exist=True, expect_version=None)


def test_restore_and_diff(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)       # v2: A changed
    v.set_key("stg--api", "app__N", "n", must_exist=False, expect_version=None)      # v3: N added
    assert v.key_diff("stg--api", "3") == (["app__N"], [], [])
    assert v.key_diff("stg--api", "2") == ([], [], ["app__A"])
    assert v.restore_version("stg--api", "1") == "4"
    assert v.list_keys("stg--api")[0] == ["app__A", "app__B"]


def test_destroy_old_version_only(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)       # v2 = current
    with pytest.raises(ProviderError, match="current version"):
        v.destroy_version("stg--api", "2")
    v.destroy_version("stg--api", "1")
    assert [x.state for x in v.versions("stg--api")] == ["enabled", "destroyed"]
    with pytest.raises(ProviderError, match="already deleted"):
        v.destroy_version("stg--api", "1")
    with pytest.raises(ProviderError):
        v.restore_version("stg--api", "1")                                         # destroyed: unreadable
    with pytest.raises(ProviderError, match="not found"):
        v.destroy_version("stg--api", "9")
    assert v.list_keys("stg--api") == (["app__A", "app__B"], "2")                   # current untouched


def test_key_groups(v):
    from usm.providers.base import key_group
    assert [key_group(k) for k in ("app__A", "A", "__x", "a__b__c")] == ["app", "", "", "a"]
    new, added, changed = v.set_group("stg--api", "app", {"app__A": "9", "app__C": "3"}, expect_version="1")
    assert (new, added, changed) == ("2", ["app__C"], ["app__A"])
    assert v.reveal_group("stg--api", "app") == ({"app__A": "9", "app__B": "2", "app__C": "3"}, "2")
    with pytest.raises(ProviderError, match="not a valid key name"):
        v.set_group("stg--api", "app", {"apple__A": "1"}, expect_version=None)
    with pytest.raises(ProviderError, match="not a valid key name"):
        v.set_group("stg--api", "app", {"app__": "1"}, expect_version=None)
    with pytest.raises(ProviderError, match="changed meanwhile"):
        v.set_group("stg--api", "app", {"app__A": "1"}, expect_version="1")
    with pytest.raises(ProviderError, match="nothing changed"):
        v.set_group("stg--api", "app", {"app__A": "9"}, expect_version=None)
    with pytest.raises(ProviderError, match="no keys in group"):
        v.reveal_group("stg--api", "")
    assert v.delete_group("stg--api", "app", expect_version="2") == ("3", ["app__A", "app__B", "app__C"])
    assert v.list_keys("stg--api") == ([], "3")
    v.restore_version("stg--api", "2")
    assert v.list_keys("stg--api")[0] == ["app__A", "app__B", "app__C"]


def test_bundle_delete_and_recreate(v):
    data, ver = v.backup_copy("stg--api")
    assert (data, ver) == ({"app__A": "1", "app__B": "2"}, "1")
    v.delete_bundle("stg--api")
    assert v.list_bundles() == []
    with pytest.raises(ProviderError, match="not found"):
        v.delete_bundle("stg--api")
    assert v.create_bundle("stg--api", data) == "1"
    assert v.list_keys("stg--api") == (["app__A", "app__B"], "1")
    with pytest.raises(ProviderError, match="already exists"):
        v.create_bundle("stg--api", data)


def test_bundle_delete_refused_outside_filter_or_unsupported(v):
    with pytest.raises(ProviderError, match="not a managed bundle"):
        v.delete_bundle("plain-secret")
    with pytest.raises(ProviderError, match="not a managed bundle"):
        v.create_bundle("plain-secret", {"a": "b"})
    v.can_delete_bundles = False
    with pytest.raises(ProviderError, match="does not support"):
        v.delete_bundle("stg--api")
    assert v.list_keys("stg--api")[0] == ["app__A", "app__B"]


def test_unmanaged_bundle_refused(v):
    with pytest.raises(ProviderError):
        v.list_keys("not-managed")


def _created(v, bundle):
    return {x.id: x.created for x in v.versions(bundle)}


def kt(mod, crt, mod_exact=True, crt_exact=True):
    return {"modified": mod, "modified_exact": mod_exact, "created": crt, "created_exact": crt_exact}


def test_key_times_from_history(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)        # v2: A changed
    v.set_key("stg--api", "app__N", "n", must_exist=False, expect_version=None)       # v3: N added
    v.delete_key("stg--api", "app__N", expect_version=None)                           # v4: N removed
    v.set_key("stg--api", "app__N", "n", must_exist=False, expect_version=None)       # v5: N back, same value
    t = _created(v, "stg--api")
    ver, times = v.key_times("stg--api")
    assert ver == "5"
    assert times == {"app__A": kt(t["2"], t["1"]), "app__B": kt(t["1"], t["1"]), "app__N": kt(t["5"], t["5"])}
    assert "'x'" not in repr(times) and "'n'" not in repr(times)                      # names and times only


def test_key_times_cache_reads_only_new_versions(v, monkeypatch):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)        # v2
    v.key_times("stg--api")
    reads = []
    real = v._read
    monkeypatch.setattr(v, "_read", lambda b, version="latest": (reads.append(version), real(b, version))[1])
    v.key_times("stg--api")
    assert reads == ["latest"]                                                         # same version: cache hit
    v.set_key("stg--api", "app__B", "y", must_exist=True, expect_version=None)        # v3
    v.set_key("stg--api", "app__C", "c", must_exist=False, expect_version=None)       # v4
    reads.clear()
    ver, times = v.key_times("stg--api")
    t = _created(v, "stg--api")
    assert reads == ["latest", "3"]                                                    # v2 and older came from the cache
    assert times == {"app__A": kt(t["2"], t["1"]), "app__B": kt(t["3"], t["1"]), "app__C": kt(t["4"], t["4"])}


def test_key_times_destroyed_version_is_inexact(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)        # v2
    v.set_key("stg--api", "app__A", "z", must_exist=True, expect_version=None)        # v3
    v.destroy_version("stg--api", "1")
    t = _created(v, "stg--api")
    _, times = v.key_times("stg--api")
    assert times["app__A"] == kt(t["3"], t["2"], True, False)                          # created on or before v2
    assert times["app__B"] == kt(t["2"], t["2"], False, False)


def test_key_times_recreated_bundle_not_from_stale_cache(v):
    v.key_times("stg--api")
    v.delete_bundle("stg--api")
    v.create_bundle("stg--api", {"app__A": "1", "app__B": "2"})                        # same content, version 1 again
    t = _created(v, "stg--api")
    assert v.key_times("stg--api") == ("1", {"app__A": kt(t["1"], t["1"]), "app__B": kt(t["1"], t["1"])})


def test_key_times_walk_limit(v, monkeypatch):
    import usm.providers.base as base
    monkeypatch.setattr(base, "KEY_TIMES_MAX_VERSIONS", 2)
    for i in range(4):                                                                  # v2..v5 change only A
        v.set_key("stg--api", "app__A", f"x{i}", must_exist=True, expect_version=None)
    t = _created(v, "stg--api")
    _, times = v.key_times("stg--api")
    assert times == {"app__A": kt(t["5"], t["3"], True, False), "app__B": kt(t["3"], t["3"], False, False)}


def test_bundle_times_and_created(v):
    v.set_key("stg--api", "app__A", "x", must_exist=True, expect_version=None)
    t = _created(v, "stg--api")
    assert v.bundle_times() == {"stg--api": t["2"]}
    assert [(b.created, b.updated) for b in v.list_bundles()] == [(t["1"], t["2"])]
