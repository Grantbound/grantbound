-- Grantbound PostgreSQL upgrade migration (v0.6 -> v0.7 security hardening)
-- Safe and idempotent for existing PostgreSQL deployments.

-- 1. gb_receipts: widen seq to bigint and ensure confirmation column exists
alter table if exists gb_receipts alter column seq type bigint;
alter table if exists gb_receipts add column if not exists confirmation jsonb;

-- 2. gb_quotas: durable multi-replica rate-limit and budget-cap state
create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json jsonb not null,
  updated_at timestamptz not null default now()
);

-- 3. Indexes for delegation cascade revocation and confirmation replay hydration
create index if not exists gb_grants_parent
  on gb_delegation_grants (parent_grant_id) where parent_grant_id is not null;
create index if not exists gb_consumed_confirmations_consumed_at
  on gb_consumed_confirmations (consumed_at desc);
