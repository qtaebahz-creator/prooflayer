-- ProofLayer Phase 5 reconstruction DRAFT, not an original historical migration.
-- DO NOT APPLY to existing databases. No automatic execution or live payments.
-- Independent PostgreSQL 16+ disposable fixture only AFTER human review.
-- Requires the reviewed 0001_foundation.sql tables and RLS tenant function.

CREATE TABLE billing_plans (
    code TEXT PRIMARY KEY CHECK (length(code) BETWEEN 1 AND 64 AND code ~ '^[A-Za-z0-9_-]+$'),
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('active', 'archived')),
    monthly_price_minor BIGINT NOT NULL CHECK (monthly_price_minor >= 0),
    currency CHAR(3) NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    trial_days INTEGER NOT NULL CHECK (trial_days >= 0),
    limits_json JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(limits_json) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tenant_subscriptions (
    subscription_id TEXT PRIMARY KEY CHECK (length(subscription_id) BETWEEN 1 AND 64),
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    plan_code TEXT NOT NULL REFERENCES billing_plans(code),
    status TEXT NOT NULL CHECK (status IN ('trialing', 'active', 'past_due', 'canceled', 'expired')),
    starts_at TIMESTAMPTZ NOT NULL,
    current_period_start TIMESTAMPTZ NOT NULL,
    current_period_end TIMESTAMPTZ NOT NULL,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE,
    is_current BOOLEAN NOT NULL DEFAULT TRUE,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (starts_at <= current_period_start AND current_period_start < current_period_end),
    UNIQUE (tenant_id, subscription_id)
);
CREATE UNIQUE INDEX tenant_subscriptions_single_current
    ON tenant_subscriptions(tenant_id) WHERE is_current = TRUE;
CREATE INDEX tenant_subscriptions_tenant_status_idx
    ON tenant_subscriptions(tenant_id, status);

CREATE TABLE billing_lifecycle_events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id),
    subscription_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 255),
    event_type TEXT NOT NULL CHECK (event_type IN ('renewed', 'canceled', 'past_due', 'expired')),
    request_digest CHAR(64) NOT NULL,
    actor_user_id UUID,
    event_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, subscription_id)
        REFERENCES tenant_subscriptions(tenant_id, subscription_id),
    FOREIGN KEY (tenant_id, actor_user_id) REFERENCES users(tenant_id, id),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX billing_lifecycle_events_subscription_idx
    ON billing_lifecycle_events(tenant_id, subscription_id, created_at);

-- Tenant-owned tables MUST be forced through RLS even for the table owner.
ALTER TABLE tenant_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_subscriptions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_subscriptions_tenant_isolation ON tenant_subscriptions
    USING (tenant_id = prooflayer_current_tenant_id())
    WITH CHECK (tenant_id = prooflayer_current_tenant_id());
ALTER TABLE billing_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE billing_lifecycle_events FORCE ROW LEVEL SECURITY;
CREATE POLICY billing_lifecycle_events_tenant_isolation ON billing_lifecycle_events
    USING (tenant_id = prooflayer_current_tenant_id())
    WITH CHECK (tenant_id = prooflayer_current_tenant_id());

-- billing_plans intentionally contains no user/tenant identifiers.
-- Role grants, bootstrap, payment reconciliation, and transition triggers
-- require a separate security review and are NOT part of this draft.
