-- Grantbound PostgreSQL upgrade migration (v0.5 -> v0.6 security hardening)
-- Safe and idempotent for existing PostgreSQL deployments.

-- 1. gb_policies: persist full ResourceRef (ids, version)
alter table if exists gb_policies add column if not exists resource_json jsonb;

-- 2. gb_delegation_grants: persist inherited provenance tags
alter table if exists gb_delegation_grants add column if not exists provenance_json jsonb;

-- 3. gb_receipts: add two-layer content_hash and enforce unique monotonic seq
alter table if exists gb_receipts add column if not exists content_hash text;
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;

-- 4. gb_consumed_confirmations: durable single-use tracking for approval JTIs and confirmation hashes
create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at timestamptz not null default now(),
  expires_at timestamptz
);
create index if not exists gb_consumed_confirmations_expires
  on gb_consumed_confirmations (expires_at);
