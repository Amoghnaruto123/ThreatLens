from app.permissions import ALL_PERMISSIONS, ROLE_PERMISSIONS, has_permission


def test_admin_has_every_permission():
    assert ROLE_PERMISSIONS["administrator"] == ALL_PERMISSIONS


def test_executive_is_read_only():
    assert has_permission("executive", "dashboards.view")
    for denied in ("intel.search", "alerts.manage", "feeds.configure", "users.manage", "audit.view"):
        assert not has_permission("executive", denied)


def test_only_admin_manages_users():
    for role, perms in ROLE_PERMISSIONS.items():
        assert ("users.manage" in perms) == (role == "administrator")


def test_unknown_role_has_no_permissions():
    assert not has_permission("intruder", "dashboards.view")


def test_every_granted_permission_is_defined():
    for perms in ROLE_PERMISSIONS.values():
        assert perms <= ALL_PERMISSIONS
