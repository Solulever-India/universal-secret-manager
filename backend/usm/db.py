"""PostgreSQL access: users/roles and the append-only audit log. Schema lives in /init-migration (never created here).
The app connects as a role that can INSERT/SELECT the audit log but not UPDATE/DELETE it."""
from __future__ import annotations

import json

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

ROLES = ("viewer", "editor", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}


class DB:
    def __init__(self, url: str):
        self.pool = ConnectionPool(url, min_size=1, max_size=5, kwargs={"row_factory": dict_row}, open=True)

    def ping(self) -> bool:
        with self.pool.connection() as c:
            return c.execute("SELECT 1 AS ok").fetchone()["ok"] == 1

    # ---- users ----
    def get_user(self, email: str) -> dict | None:
        with self.pool.connection() as c:
            return c.execute("SELECT email, role, active FROM users WHERE email = %s", (email,)).fetchone()

    def touch_login(self, email: str) -> None:
        with self.pool.connection() as c:
            c.execute("UPDATE users SET last_login = now() WHERE email = %s", (email,))

    def list_users(self) -> list[dict]:
        with self.pool.connection() as c:
            return c.execute("SELECT email, role, active, created_at, created_by, last_login FROM users ORDER BY email").fetchall()

    def upsert_user(self, email: str, role: str, active: bool, by: str) -> None:
        if role not in ROLES:
            raise ValueError("role must be one of " + ", ".join(ROLES))
        with self.pool.connection() as c:
            c.execute("""INSERT INTO users (email, role, active, created_by) VALUES (%s, %s, %s, %s)
                         ON CONFLICT (email) DO UPDATE SET role = EXCLUDED.role, active = EXCLUDED.active""",
                      (email, role, active, by))

    def bootstrap_admins(self, emails: list[str]) -> None:
        """Make sure the configured initial admins exist (never downgrades or re-activates an existing user)."""
        with self.pool.connection() as c:
            for e in emails:
                c.execute("""INSERT INTO users (email, role, active, created_by) VALUES (%s, 'admin', true, 'config')
                             ON CONFLICT (email) DO NOTHING""", (e,))

    def count_active_admins(self) -> int:
        with self.pool.connection() as c:
            return c.execute("SELECT count(*) AS n FROM users WHERE role = 'admin' AND active").fetchone()["n"]

    # ---- branding ----
    def get_branding(self) -> dict:
        with self.pool.connection() as c:
            row = c.execute("""SELECT org_name, logo_type, md5(logo) AS logo_hash, updated_at, updated_by
                               FROM branding WHERE id = 1""").fetchone()
        return row or {"org_name": None, "logo_type": None, "logo_hash": None, "updated_at": None, "updated_by": None}

    def get_logo(self) -> tuple[bytes, str] | None:
        with self.pool.connection() as c:
            row = c.execute("SELECT logo, logo_type FROM branding WHERE id = 1 AND logo IS NOT NULL").fetchone()
        return (bytes(row["logo"]), row["logo_type"]) if row else None

    def set_branding(self, org_name: str | None, logo: bytes | None, logo_type: str | None, keep_logo: bool, by: str) -> None:
        with self.pool.connection() as c:
            c.execute("""INSERT INTO branding (id, org_name, logo, logo_type, updated_at, updated_by)
                         VALUES (1, %(n)s, %(l)s, %(t)s, now(), %(by)s)
                         ON CONFLICT (id) DO UPDATE SET org_name = EXCLUDED.org_name,
                           logo = CASE WHEN %(keep)s THEN branding.logo ELSE EXCLUDED.logo END,
                           logo_type = CASE WHEN %(keep)s THEN branding.logo_type ELSE EXCLUDED.logo_type END,
                           updated_at = now(), updated_by = EXCLUDED.updated_by""",
                      {"n": org_name, "l": logo, "t": logo_type, "keep": keep_logo, "by": by})

    # ---- deleted bundles (payload is encrypted by the caller, never plaintext) ----
    def add_bundle_backup(self, vault: str, bundle: str, version: str, key_count: int, payload: bytes, by: str, reason: str) -> int:
        with self.pool.connection() as c:
            return c.execute("""INSERT INTO deleted_bundles (vault, bundle, from_version, key_count, payload, deleted_by, reason)
                                VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                             (vault, bundle, version, key_count, payload, by, reason)).fetchone()["id"]

    def set_backup_status(self, backup_id: int, status: str, by: str | None = None) -> None:
        with self.pool.connection() as c:
            if status == "restored":
                c.execute("UPDATE deleted_bundles SET status = %s, restored_at = now(), restored_by = %s WHERE id = %s",
                          (status, by, backup_id))
            else:
                c.execute("UPDATE deleted_bundles SET status = %s WHERE id = %s", (status, backup_id))

    def list_deleted_bundles(self) -> list[dict]:
        with self.pool.connection() as c:
            return c.execute("""SELECT id, vault, bundle, from_version, key_count, status, reason, deleted_at, deleted_by,
                                       restored_at, restored_by
                                FROM deleted_bundles WHERE status IN ('deleted', 'restored') ORDER BY id DESC LIMIT 200""").fetchall()

    def get_bundle_backup(self, backup_id: int) -> dict | None:
        with self.pool.connection() as c:
            return c.execute("SELECT id, vault, bundle, status, payload FROM deleted_bundles WHERE id = %s", (backup_id,)).fetchone()

    # ---- audit ----
    def audit(self, actor: str, action: str, ok: bool, vault: str | None = None, bundle: str | None = None,
              key: str | None = None, from_version: str | None = None, to_version: str | None = None,
              client_ip: str | None = None, **detail) -> None:
        with self.pool.connection() as c:
            c.execute("""INSERT INTO audit_log (actor, action, ok, vault, bundle, key, from_version, to_version,
                                                client_ip, detail)
                         VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                      (actor, action, ok, vault, bundle, key, from_version, to_version, client_ip,
                       json.dumps(detail, default=str)))

    def list_audit(self, limit: int = 200, bundle: str | None = None, actor: str | None = None) -> list[dict]:
        q, args = "SELECT * FROM audit_log WHERE true", []
        if bundle:
            q += " AND bundle = %s"; args.append(bundle)
        if actor:
            q += " AND actor = %s"; args.append(actor)
        q += " ORDER BY id DESC LIMIT %s"; args.append(min(limit, 2000))
        with self.pool.connection() as c:
            return c.execute(q, args).fetchall()
