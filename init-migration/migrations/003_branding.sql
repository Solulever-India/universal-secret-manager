-- organization branding shown on the login page (single row)
CREATE TABLE branding (
    id          smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    org_name    text CHECK (char_length(org_name) <= 80),
    logo        bytea CHECK (octet_length(logo) <= 262144),
    logo_type   text CHECK (logo_type IN ('image/png', 'image/jpeg', 'image/webp')),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text,
    CHECK ((logo IS NULL) = (logo_type IS NULL))
);
GRANT SELECT, INSERT, UPDATE ON branding TO usm_app;
