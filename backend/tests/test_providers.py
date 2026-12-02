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
