-- ProofLayer v0.7 Foundation, PostgreSQL 16+
-- This migration is reviewed source material. Application startup does not run it.

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'archived')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT,
    role TEXT NOT NULL DEFAULT 'member'
        CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS users_tenant_email_lower_uq
    ON users (tenant_id, lower(email));

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    user_id UUID NOT NULL,
    token_hash CHAR(64) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id),
    UNIQUE (tenant_id, token_hash)
);

CREATE TABLE IF NOT EXISTS contracts (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    contract_id TEXT NOT NULL,
    snapshot_json JSONB NOT NULL,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, contract_id)
);

CREATE TABLE IF NOT EXISTS events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    sequence BIGINT NOT NULL CHECK (sequence > 0),
    contract_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    payload_json JSONB NOT NULL,
    previous_hash CHAR(64) NOT NULL,
    hash CHAR(64) NOT NULL,
    UNIQUE (tenant_id, sequence),
    UNIQUE (tenant_id, hash),
    FOREIGN KEY (tenant_id, contract_id)
        REFERENCES contracts(tenant_id, contract_id)
        DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS events_tenant_contract_sequence_idx
    ON events (tenant_id, contract_id, sequence);

CREATE TABLE IF NOT EXISTS authority_revocations (
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    contract_id TEXT NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL,
    actor_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    cascade BOOLEAN NOT NULL,
    PRIMARY KEY (tenant_id, contract_id),
    FOREIGN KEY (tenant_id, contract_id)
        REFERENCES contracts(tenant_id, contract_id)
        DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE IF NOT EXISTS artifacts (
    object_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    object_key TEXT NOT NULL,
    storage_backend TEXT NOT NULL CHECK (storage_backend IN ('local', 's3')),
    content_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    checksum_sha256 CHAR(64) NOT NULL,
    storage_version TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, object_key, checksum_sha256)
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    job_type TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'leased', 'succeeded', 'failed', 'dead')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    idempotency_key TEXT,
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    leased_until TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS jobs_claim_idx
    ON jobs (tenant_id, status, available_at);

CREATE TABLE IF NOT EXISTS migration_imports (
    import_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    source_fingerprint CHAR(64) NOT NULL,
    source_format TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('planned', 'applied', 'failed')),
    counts_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, source_fingerprint)
);

-- RLS is a second barrier. The repository layer still includes tenant_id in
-- every query so a missing policy cannot silently broaden application access.
CREATE OR REPLACE FUNCTION prooflayer_current_tenant_id()
RETURNS UUID
LANGUAGE SQL
STABLE
AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '')::UUID
$$;

DO $$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'users', 'sessions', 'contracts', 'events', 'authority_revocations',
        'artifacts', 'jobs', 'migration_imports'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'DROP POLICY IF EXISTS %I_tenant_isolation ON %I',
            table_name, table_name
        );
        EXECUTE format(
            'CREATE POLICY %I_tenant_isolation ON %I USING (tenant_id = prooflayer_current_tenant_id()) WITH CHECK (tenant_id = prooflayer_current_tenant_id())',
            table_name, table_name
        );
    END LOOP;
END
$$;
