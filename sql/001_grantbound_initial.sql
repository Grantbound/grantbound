-- Grantbound PostgreSQL reference migration (v0.5.0)
-- The application must still provide authentication, handler registration,
-- transaction management, and policy-condition decoding.
create extension if not exists pgcrypto;

create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
  authenticated boolean not null default true,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists gb_resources (
  id text primary key,
  resource_type text not null check (resource_type in ('data', 'capability', 'workflow', 'view', 'agent')),
  version text not null,
  sensitivity text not null check (sensitivity in ('public', 'personal', 'confidential', 'restricted')),
  description text,
  schema_json jsonb not null,
  owner_subject_id text references gb_subjects(id),
  metadata jsonb not null default '{}'::jsonb,
  provenance_tags jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, version)
);

create table if not exists gb_capabilities (
  resource_id text primary key references gb_resources(id) on delete cascade,
  operation text not null,
  input_schema jsonb not null,
  output_schema jsonb not null,
  side_effects jsonb not null default '[]'::jsonb,
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);

create table if not exists gb_policies (
  id uuid primary key default gen_random_uuid(),
  policy_key text not null unique,
  effect text not null check (effect in ('allow', 'deny', 'escalate')),
  principal jsonb not null,
  operation jsonb not null,
  resource_id text not null,
  resource_json jsonb,
  scope jsonb,
  conditions jsonb not null default '[]'::jsonb,
  obligations jsonb not null default '[]'::jsonb,
  priority integer not null,
  system boolean not null default false,
  version text not null default '1',
  expires_at timestamptz,
  valid_during_starts_at timestamptz,
  valid_during_ends_at timestamptz,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists gb_policies_resource_priority
  on gb_policies (resource_id, priority desc) where active = true;

create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null references gb_subjects(id),
  to_subject_id text not null references gb_subjects(id),
  from_subject_json jsonb,
  to_subject_json jsonb,
  capability_id text not null,
  operations jsonb not null,
  scope jsonb,
  purpose text,
  obligations jsonb,
  provenance_json jsonb,
  issued_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  parent_grant_id text,
  max_depth integer not null default 0,
  metadata jsonb not null default '{}'::jsonb
);

create index if not exists gb_grants_recipient_expiry
  on gb_delegation_grants (to_subject_id, expires_at) where revoked_at is null;
create index if not exists gb_grants_parent
  on gb_delegation_grants (parent_grant_id) where parent_grant_id is not null;

create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null references gb_subjects(id),
  capability_id text not null,
  input_hash text not null,
  input_json jsonb not null,
  decision jsonb not null,
  policy_version text not null,
  prepared_at timestamptz not null default now(),
  expires_at timestamptz,
  consumed_at timestamptz
);

create index if not exists gb_prepared_expires
  on gb_prepared_actions (expires_at) where consumed_at is null;
create index if not exists gb_prepared_input_hash
  on gb_prepared_actions (input_hash);

create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at timestamptz not null default now(),
  expires_at timestamptz
);

create index if not exists gb_consumed_confirmations_expires
  on gb_consumed_confirmations (expires_at);
create index if not exists gb_consumed_confirmations_consumed_at
  on gb_consumed_confirmations (consumed_at desc);

create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
  actor_id text not null references gb_subjects(id),
  actor_type text not null,
  on_behalf_of jsonb,
  delegation_chain jsonb,
  approved_by text,
  provenance jsonb,
  capability_id text not null,
  operation text,
  resource_refs jsonb,
  input_hash text,
  decision jsonb not null,
  confirmation jsonb,
  result_summary jsonb,
  reversible_by text,
  reversed_at timestamptz,
  scrubbed boolean not null default false,
  seq bigint,
  prev_hash text,
  content_hash text,
  event_hash text,
  signature text,
  created_at timestamptz not null
);

create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
create index if not exists gb_receipts_request on gb_receipts(request_id);
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;

create table if not exists gb_policy_revisions (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);
insert into gb_policy_revisions(singleton, version) values (true, 0)
on conflict (singleton) do nothing;
insert into gb_subjects (id, subject_type, authenticated, attributes)
values ('anonymous', 'service', false, '{}'::jsonb)
on conflict (id) do nothing;
