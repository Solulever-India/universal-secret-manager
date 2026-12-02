-- encrypted copy of a bundle's last version, taken before the bundle is deleted (for restore)
CREATE TABLE deleted_bundles (
    id           bigserial PRIMARY KEY,
    vault        text NOT NULL,
    bundle       text NOT NULL,
    from_version text,
    key_count    integer NOT NULL,
    payload      bytea NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'deleted', 'delete_failed', 'restored')),
    reason       text NOT NULL,
    deleted_at   timestamptz NOT NULL DEFAULT now(),
    deleted_by   text NOT NULL,
    restored_at  timestamptz,
    restored_by  text
);
CREATE INDEX deleted_bundles_status_idx ON deleted_bundles (status, deleted_at DESC);
GRANT SELECT, INSERT, UPDATE ON deleted_bundles TO usm_app;
GRANT USAGE ON SEQUENCE deleted_bundles_id_seq TO usm_app;
