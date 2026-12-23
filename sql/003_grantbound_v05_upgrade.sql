-- Grantbound PostgreSQL upgrade migration (v0.3/v0.4 -> v0.5+)
-- Safe and idempotent for existing PostgreSQL deployments.

-- 1. gb_resources: add description and provenance_tags
alter table if exists gb_resources add column if not exists description text;
alter table if exists gb_resources add column if not exists provenance_tags jsonb;

-- 2. gb_policies: allow 'escalate' effect, add system and valid_during columns, drop wildcard-breaking FK if present
alter table if exists gb_policies drop constraint if exists gb_policies_effect_check;
alter table if exists gb_policies add constraint gb_policies_effect_check check (effect in ('allow', 'deny', 'escalate'));
alter table if exists gb_policies drop constraint if exists gb_policies_resource_id_fkey;
alter table if exists gb_policies add column if not exists system boolean not null default false;
alter table if exists gb_policies add column if not exists valid_during_starts_at timestamptz;
alter table if exists gb_policies add column if not exists valid_during_ends_at timestamptz;

-- 3. gb_delegation_grants: add multi-hop, subject JSON, and obligations columns, drop wildcard-breaking FK if present
alter table if exists gb_delegation_grants drop constraint if exists gb_delegation_grants_capability_id_fkey;
alter table if exists gb_delegation_grants add column if not exists from_subject_json jsonb;
alter table if exists gb_delegation_grants add column if not exists to_subject_json jsonb;
alter table if exists gb_delegation_grants add column if not exists obligations jsonb;
alter table if exists gb_delegation_grants add column if not exists parent_grant_id text;
alter table if exists gb_delegation_grants add column if not exists max_depth integer not null default 0;

-- 4. gb_prepared_actions: widen request_id from uuid to text and index input_hash
alter table if exists gb_prepared_actions drop constraint if exists gb_prepared_actions_capability_id_fkey;
alter table if exists gb_prepared_actions alter column request_id type text using request_id::text;
create index if not exists gb_prepared_input_hash on gb_prepared_actions (input_hash);

-- 5. gb_receipts: widen id/request_id to text, add v0.4/v0.5+ hash-chain, reversal, scrubbed, and provenance columns
alter table if exists gb_receipts drop constraint if exists gb_receipts_capability_id_fkey;
alter table if exists gb_receipts alter column id type text using id::text;
alter table if exists gb_receipts alter column request_id type text using request_id::text;
alter table if exists gb_receipts alter column input_hash drop not null;
alter table if exists gb_receipts add column if not exists on_behalf_of jsonb;
alter table if exists gb_receipts add column if not exists delegation_chain jsonb;
alter table if exists gb_receipts add column if not exists approved_by text;
alter table if exists gb_receipts add column if not exists provenance jsonb;
alter table if exists gb_receipts add column if not exists operation text;
alter table if exists gb_receipts add column if not exists resource_refs jsonb;
alter table if exists gb_receipts add column if not exists confirmation jsonb;
alter table if exists gb_receipts add column if not exists reversible_by text;
alter table if exists gb_receipts add column if not exists reversed_at timestamptz;
alter table if exists gb_receipts add column if not exists scrubbed boolean not null default false;
alter table if exists gb_receipts add column if not exists seq integer;
alter table if exists gb_receipts add column if not exists prev_hash text;
alter table if exists gb_receipts add column if not exists event_hash text;
alter table if exists gb_receipts add column if not exists signature text;
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;
