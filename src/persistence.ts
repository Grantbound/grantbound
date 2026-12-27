import { DatabaseSync } from 'node:sqlite';
import {
  operationFromCapabilityId,
  subject,
  type Clock,
  type DelegationGrant,
  type Policy,
  type Receipt,
  type Resource,
  type Subject,
} from './runtime.js';

export interface SqlClient {
  query<T = unknown>(sql: string, values?: readonly unknown[]): Promise<{ rows: T[] }>;
  /** Optional pool checkout hook (e.g. `pg.Pool.connect`) so transactions stay pinned to one connection. */
  connect?(): Promise<SqlClient & { release(): void }>;
}

const clientTxQueues = new WeakMap<SqlClient, Promise<void>>();

async function withSerializedClient<T>(db: SqlClient, work: () => Promise<T>): Promise<T> {
  if (typeof db.connect === 'function') {
    return work();
  }
  const prev = clientTxQueues.get(db) ?? Promise.resolve();
  let releaseQueue!: () => void;
  const next = new Promise<void>(resolve => { releaseQueue = resolve; });
  const tail = prev.then(() => next, () => next);
  clientTxQueues.set(db, tail);
  await prev.catch(() => {});
  try {
    return await work();
  } finally {
    releaseQueue();
    if (clientTxQueues.get(db) === tail) clientTxQueues.delete(db);
  }
}

async function inSqlTransaction<T = void>(
  db: SqlClient,
  work: (tx: SqlClient) => Promise<T>,
  options?: { immediate?: boolean },
): Promise<T> {
  if (typeof db.connect === 'function') {
    const conn = await db.connect();
    try {
      await conn.query('begin');
      try {
        const result = await work(conn);
        await conn.query('commit');
        return result;
      } catch (error) {
        try { await conn.query('rollback'); } catch { /* keep the original failure */ }
        throw error;
      }
    } finally {
      conn.release();
    }
  }

  // Serialize transactions AND standalone queries on a single SqlClient (critical for SQLite & non-pooled clients)
  return withSerializedClient(db, async () => {
    await db.query(options?.immediate ? 'begin immediate' : 'begin');
    try {
      const result = await work(db);
      await db.query('commit');
      return result;
    } catch (error) {
      try { await db.query('rollback'); } catch { /* keep the original failure */ }
      throw error;
    }
  });
}

function subjectRowFromActor(actor: Receipt['actor']): { id: string; type: string; authenticated: boolean } {
  if (actor.type === 'anonymous' || actor.id === 'anonymous') {
    return { id: actor.id, type: 'service', authenticated: false };
  }
  return { id: actor.id, type: actor.type, authenticated: true };
}

const NAIVE_ISO_RE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?$/;

function toIsoTimestamp(value: unknown, field: string): string {
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) throw new Error(`GB_INVALID_TIMESTAMP:${field}`);
    return value.toISOString();
  }
  if (typeof value !== 'string') throw new Error(`GB_INVALID_TIMESTAMP:${field}`);
  const trimmed = value.trim();
  const normalized = NAIVE_ISO_RE.test(trimmed) ? `${trimmed.replace(' ', 'T')}Z` : trimmed;
  const ms = Date.parse(normalized);
  if (!Number.isFinite(ms)) throw new Error(`GB_INVALID_TIMESTAMP:${field}`);
  return new Date(ms).toISOString();
}

function parseStoredSubject(raw: unknown, fallbackId: string): Subject {
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.id === 'string' && typeof obj.type === 'string') {
      const attrs = obj.attributes && typeof obj.attributes === 'object' && !Array.isArray(obj.attributes)
        ? (obj.attributes as Record<string, unknown>)
        : {};
      return {
        id: obj.id,
        type: obj.type as Subject['type'],
        authenticated: typeof obj.authenticated === 'boolean' ? obj.authenticated : true,
        attributes: attrs,
      };
    }
  }
  return subject(fallbackId);
}

function parseResourceRef(raw: unknown, fallbackId: string): Policy['resource'] {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    let ids: string[] | undefined;
    if (Array.isArray(obj.ids)) {
      const filtered = obj.ids.filter((item): item is string => typeof item === 'string');
      if (filtered.length > 0) ids = filtered;
    }
    const id = typeof obj.id === 'string' && obj.id.length > 0
      ? obj.id
      : (ids ? '' : fallbackId);
    const out: Policy['resource'] = { id };
    if (typeof obj.version === 'string') out.version = obj.version;
    if (ids) out.ids = ids;
    return out;
  }
  return { id: fallbackId };
}

function resourceIdForColumn(ref: Policy['resource']): string {
  if (typeof ref.id === 'string' && ref.id.length > 0) return ref.id;
  if (Array.isArray(ref.ids) && ref.ids.length > 0 && typeof ref.ids[0] === 'string') return ref.ids[0];
  return '';
}

function serializeResourceRef(ref: Policy['resource']): string {
  const out: Record<string, unknown> = {};
  if (typeof ref.id === 'string' && ref.id.length > 0) out.id = ref.id;
  if (ref.version !== undefined) out.version = ref.version;
  if (Array.isArray(ref.ids) && ref.ids.length > 0) out.ids = ref.ids;
  return JSON.stringify(out);
}

export type QuotaCheck =
  | { kind: 'rate_limit'; key: string; maxCalls: number; windowMs: number }
  | { kind: 'budget_cap'; key: string; maxUnits: number; units: number; windowMs?: number };

export interface PersistenceOptions {
  clock?: Clock;
  /** When true, persist raw prepared action inputs in `gb_prepared_actions.input_json`. Default false (stores `{}` to avoid unredacted PII retention). */
  storeRawPreparedInput?: boolean;
}

export interface GrantboundPersistence {
  policyVersion(): Promise<string>;
  resources(): Promise<Resource[]>;
  saveResource?(resource: Resource): Promise<void>;
  deleteResource?(resourceId: string): Promise<void>;
  policies(): Promise<Policy[]>;
  savePolicy?(policy: Policy): Promise<void>;
  deletePolicy?(policyId: string): Promise<void>;
  appendReceipt(receipt: Receipt): Promise<void>;
  receipts(query?: { requestId?: string; actorId?: string; capability?: string; status?: Receipt['status']; limit?: number; offset?: number }): Promise<Receipt[]>;
  receiptById?(receiptId: string): Promise<Receipt | undefined>;
  latestReceiptHead?(): Promise<{ seq: number; eventHash: string } | undefined>;
  markReceiptReversed?(receiptId: string, reversedAt?: string): Promise<boolean | void>;
  unmarkReceiptReversed?(receiptId: string, expectedReversedAt?: string): Promise<void>;
  scrubReceiptsForResource(resourceId: string): Promise<number>;
  appendDelegation(grant: DelegationGrant): Promise<void>;
  delegations(subjectId?: string): Promise<DelegationGrant[]>;
  revokeGrant(grantId: string): Promise<void>;
  savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void>;
  preparedAction(requestId: string): Promise<{ requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string; consumedAt?: string } | undefined>;
  preparedActionByInputHash?(inputHash: string): Promise<{ requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string; consumedAt?: string } | undefined>;
  consumePreparedAction?(requestId: string): Promise<boolean | void>;
  consumeConfirmationToken?(tokenKey: string, kind: 'confirmation_hash' | 'approval_jti', expiresAt?: string): Promise<boolean>;
  isConfirmationTokenConsumed?(tokenKey: string): Promise<boolean>;
  consumedConfirmationTokens?(limit?: number, nowIso?: string): Promise<Array<{ tokenKey: string; kind: string; expiresAt?: string }>>;
  checkQuotas?(checks: readonly QuotaCheck[], nowMs?: number): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }>;
  consumeQuotas?(checks: readonly QuotaCheck[], nowMs?: number): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }>;
}

export const GRANTBOUND_POSTGRES_SCHEMA = /* sql */ `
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
create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at timestamptz not null default now(),
  expires_at timestamptz
);
create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json jsonb not null,
  updated_at timestamptz not null default now()
);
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
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc) where active = true;
create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null;
create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null;
create index if not exists gb_prepared_expires on gb_prepared_actions(expires_at) where consumed_at is null;
create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash);
create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
create table if not exists gb_policy_revisions (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);
insert into gb_policy_revisions(singleton, version) values(true, 0) on conflict(singleton) do nothing;
insert into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', false, '{}'::jsonb) on conflict (id) do nothing;
`;

function mapPostgresReceiptRow(row: any): Receipt {
  return {
    id: row.id,
    status: row.status,
    actor: { id: row.actor_id, type: row.actor_type },
    onBehalfOf: row.on_behalf_of ?? undefined,
    delegationChain: row.delegation_chain ?? undefined,
    approvedBy: row.approved_by ?? undefined,
    provenance: row.provenance ?? undefined,
    capability: row.capability_id,
    operation: row.operation ?? undefined,
    resourceRefs: row.resource_refs ?? undefined,
    inputHash: row.input_hash ?? undefined,
    decision: row.decision,
    confirmation: row.confirmation ?? undefined,
    resultSummary: row.result_summary ?? undefined,
    reversibleBy: row.reversible_by ?? undefined,
    reversedAt: row.reversed_at ? new Date(row.reversed_at).toISOString() : undefined,
    ...(row.scrubbed ? { scrubbed: true } : {}),
    seq: row.seq !== null && row.seq !== undefined ? Number(row.seq) : undefined,
    prevHash: row.prev_hash ?? undefined,
    contentHash: row.content_hash ?? undefined,
    eventHash: row.event_hash ?? undefined,
    signature: row.signature ?? undefined,
    createdAt: new Date(row.created_at).toISOString(),
  };
}

/** PostgreSQL read/write repository. Handler functions remain in application code. */
export class PostgresPersistence implements GrantboundPersistence {
  private readonly clock: Clock;
  private readonly storeRawPreparedInput: boolean;

  constructor(private readonly db: SqlClient, options: PersistenceOptions = {}) {
    this.clock = options.clock ?? (() => new Date());
    this.storeRawPreparedInput = options.storeRawPreparedInput ?? false;
  }

  private nowIso(): string {
    return this.clock().toISOString();
  }

  async policyVersion(): Promise<string> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ version: string }>('select version::text from gb_policy_revisions where singleton = true'),
    );
    return `policy-${result.rows[0]?.version ?? '0'}`;
  }

  async resources(): Promise<Resource[]> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>('select id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags from gb_resources where active = true order by id'),
    );
    return result.rows.map(row => ({
      id: row.id,
      type: row.resource_type,
      version: row.version,
      sensitivity: row.sensitivity,
      description: row.description ?? undefined,
      schema: row.schema_json,
      owner: row.owner_subject_id ?? undefined,
      metadata: row.metadata,
      provenanceTags: row.provenance_tags ?? undefined,
    }));
  }

  async saveResource(resource: Resource): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      if (resource.owner) {
        const ownerSub = subject(resource.owner);
        await tx.query(
          'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
          [ownerSub.id, ownerSub.type, ownerSub.authenticated, '{}'],
        );
      }
      await tx.query(
        `insert into gb_resources (id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags, active, updated_at)
         values ($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9::jsonb,true,$10)
         on conflict (id) do update set
           resource_type = excluded.resource_type,
           version = excluded.version,
           sensitivity = excluded.sensitivity,
           description = excluded.description,
           schema_json = excluded.schema_json,
           owner_subject_id = excluded.owner_subject_id,
           metadata = excluded.metadata,
           provenance_tags = excluded.provenance_tags,
           active = true,
           updated_at = excluded.updated_at`,
        [
          resource.id,
          resource.type,
          resource.version,
          resource.sensitivity,
          resource.description ?? null,
          JSON.stringify(resource.schema ?? {}),
          resource.owner ?? null,
          JSON.stringify(resource.metadata ?? {}),
          resource.provenanceTags ? JSON.stringify(resource.provenanceTags) : null,
          now,
        ],
      );
    });
  }

  async deleteResource(resourceId: string): Promise<void> {
    await withSerializedClient(this.db, () =>
      this.db.query('update gb_resources set active = false, updated_at = $1 where id = $2', [this.nowIso(), resourceId]),
    );
  }

  async policies(): Promise<Policy[]> {
    const now = this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = true and (expires_at is null or expires_at > $1) order by priority desc',
        [now],
      ),
    );
    return result.rows.map(row => ({
      id: row.policy_key,
      effect: row.effect,
      principal: row.principal,
      operation: row.operation,
      resource: parseResourceRef(row.resource_json, row.resource_id),
      scope: row.scope ?? undefined,
      conditions: row.conditions ?? [],
      obligations: row.obligations ?? [],
      priority: Number(row.priority),
      system: row.system ? true : undefined,
      expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : undefined,
      validDuring: (row.valid_during_starts_at || row.valid_during_ends_at)
        ? {
            startsAt: row.valid_during_starts_at ? new Date(row.valid_during_starts_at).toISOString() : undefined,
            endsAt: row.valid_during_ends_at ? new Date(row.valid_during_ends_at).toISOString() : undefined,
          }
        : undefined,
    }));
  }

  async savePolicy(policy: Policy): Promise<void> {
    if ((policy.conditions ?? []).some(c => typeof c === 'function')) {
      throw new Error('GB_UNSERIALIZABLE_POLICY_CONDITION: Function conditions cannot be persisted; use declarative conditions');
    }
    const expiresAt = policy.expiresAt ? toIsoTimestamp(policy.expiresAt, 'policy.expiresAt') : null;
    const startsAt = policy.validDuring?.startsAt ? toIsoTimestamp(policy.validDuring.startsAt, 'policy.validDuring.startsAt') : null;
    const endsAt = policy.validDuring?.endsAt ? toIsoTimestamp(policy.validDuring.endsAt, 'policy.validDuring.endsAt') : null;
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        `insert into gb_policies (policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at, active, updated_at)
         values ($1,$2,$3::jsonb,$4::jsonb,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14,true,$15)
         on conflict (policy_key) do update set
           effect = excluded.effect,
           principal = excluded.principal,
           operation = excluded.operation,
           resource_id = excluded.resource_id,
           resource_json = excluded.resource_json,
           scope = excluded.scope,
           conditions = excluded.conditions,
           obligations = excluded.obligations,
           priority = excluded.priority,
           system = excluded.system,
           expires_at = excluded.expires_at,
           valid_during_starts_at = excluded.valid_during_starts_at,
           valid_during_ends_at = excluded.valid_during_ends_at,
           active = true,
           updated_at = excluded.updated_at`,
        [
          policy.id,
          policy.effect,
          JSON.stringify(policy.principal),
          JSON.stringify(policy.operation),
          resourceIdForColumn(policy.resource),
          serializeResourceRef(policy.resource),
          policy.scope ? JSON.stringify(policy.scope) : null,
          JSON.stringify(policy.conditions ?? []),
          JSON.stringify(policy.obligations ?? []),
          policy.priority,
          Boolean(policy.system),
          expiresAt,
          startsAt,
          endsAt,
          now,
        ],
      );
      await tx.query('update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true', [now]);
    });
  }

  async deletePolicy(policyId: string): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      const updated = await tx.query<{ policy_key: string }>(
        'update gb_policies set active = false, updated_at = $1 where policy_key = $2 and active = true returning policy_key',
        [now, policyId],
      );
      if (updated.rows.length > 0) {
        await tx.query('update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true', [now]);
      }
    });
  }

  async appendReceipt(receipt: Receipt): Promise<void> {
    const actor = subjectRowFromActor(receipt.actor);
    const createdAt = toIsoTimestamp(receipt.createdAt, 'receipt.createdAt');
    const reversedAt = receipt.reversedAt ? toIsoTimestamp(receipt.reversedAt, 'receipt.reversedAt') : null;
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
        [actor.id, actor.type, actor.authenticated, '{}'],
      );
      await tx.query(
        'insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at) values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9::jsonb,$10,$11,$12::jsonb,$13,$14::jsonb,$15::jsonb,$16::jsonb,$17,$18,$19,$20,$21,$22,$23,$24,$25)',
        [
          receipt.id,
          receipt.decision.requestId,
          receipt.status,
          receipt.actor.id,
          receipt.actor.type,
          receipt.onBehalfOf !== undefined ? JSON.stringify(receipt.onBehalfOf) : null,
          receipt.delegationChain !== undefined ? JSON.stringify(receipt.delegationChain) : null,
          receipt.approvedBy ?? null,
          receipt.provenance !== undefined ? JSON.stringify(receipt.provenance) : null,
          receipt.capability,
          receipt.operation ?? null,
          receipt.resourceRefs !== undefined ? JSON.stringify(receipt.resourceRefs) : null,
          receipt.inputHash ?? null,
          JSON.stringify(receipt.decision),
          receipt.confirmation !== undefined ? JSON.stringify(receipt.confirmation) : null,
          receipt.resultSummary !== undefined ? JSON.stringify(receipt.resultSummary) : null,
          receipt.reversibleBy ?? null,
          reversedAt,
          Boolean(receipt.scrubbed),
          receipt.seq ?? null,
          receipt.prevHash ?? null,
          receipt.contentHash ?? null,
          receipt.eventHash ?? null,
          receipt.signature ?? null,
          createdAt,
        ],
      );
    });
  }

  async receipts(query: { requestId?: string; actorId?: string; capability?: string; status?: Receipt['status']; limit?: number; offset?: number } = {}): Promise<Receipt[]> {
    const limit = query.limit !== undefined && Number.isFinite(query.limit) ? Math.max(0, Math.floor(query.limit)) : null;
    const offset = query.offset !== undefined && Number.isFinite(query.offset) ? Math.max(0, Math.floor(query.offset)) : 0;
    const sql = limit !== null
      ? 'select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where ($1::text is null or actor_id = $1) and ($2::text is null or capability_id = $2) and ($3::text is null or status = $3) and ($4::text is null or request_id = $4) order by seq desc nulls last, created_at desc limit $5 offset $6'
      : 'select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where ($1::text is null or actor_id = $1) and ($2::text is null or capability_id = $2) and ($3::text is null or status = $3) and ($4::text is null or request_id = $4) order by seq desc nulls last, created_at desc offset $5';
    const params = limit !== null
      ? [query.actorId ?? null, query.capability ?? null, query.status ?? null, query.requestId ?? null, limit, offset]
      : [query.actorId ?? null, query.capability ?? null, query.status ?? null, query.requestId ?? null, offset];
    const result = await withSerializedClient(this.db, () => this.db.query<any>(sql, params));
    return result.rows.map(mapPostgresReceiptRow);
  }

  async receiptById(receiptId: string): Promise<Receipt | undefined> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where id = $1',
        [receiptId],
      ),
    );
    return result.rows[0] ? mapPostgresReceiptRow(result.rows[0]) : undefined;
  }

  async latestReceiptHead(): Promise<{ seq: number; eventHash: string } | undefined> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ seq: number | string; event_hash: string | null }>(
        'select seq, event_hash from gb_receipts where seq is not null order by seq desc limit 1',
      ),
    );
    const row = result.rows[0];
    if (!row || row.event_hash == null) return undefined;
    return { seq: Number(row.seq), eventHash: row.event_hash };
  }

  async markReceiptReversed(receiptId: string, reversedAt?: string): Promise<boolean> {
    const ts = reversedAt ? toIsoTimestamp(reversedAt, 'receipt.reversedAt') : this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ id: string }>(
        'update gb_receipts set reversed_at = $1 where id = $2 and reversed_at is null returning id',
        [ts, receiptId],
      ),
    );
    return result.rows.length > 0;
  }

  async unmarkReceiptReversed(receiptId: string, expectedReversedAt?: string): Promise<void> {
    if (expectedReversedAt) {
      const ts = toIsoTimestamp(expectedReversedAt, 'receipt.reversedAt');
      await withSerializedClient(this.db, () =>
        this.db.query('update gb_receipts set reversed_at = null where id = $1 and reversed_at = $2', [receiptId, ts]),
      );
      return;
    }
    await withSerializedClient(this.db, () =>
      this.db.query('update gb_receipts set reversed_at = null where id = $1', [receiptId]),
    );
  }

  async appendDelegation(grant: DelegationGrant): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      if (grant.parentGrantId) {
        const parentRow = await tx.query<{ revoked_at: unknown; expires_at: unknown }>(
          'select revoked_at, expires_at from gb_delegation_grants where id = $1 for share',
          [grant.parentGrantId],
        );
        const pRow = parentRow.rows[0];
        if (pRow && (pRow.revoked_at != null || toIsoTimestamp(pRow.expires_at, 'delegation.expires_at') <= now)) {
          throw new Error('GB_NOT_AUTHORIZED:INVALID_PARENT_GRANT');
        }
      }
      await tx.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
        [grant.from.id, grant.from.type, grant.from.authenticated, JSON.stringify(grant.from.attributes ?? {})],
      );
      await tx.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
        [grant.to.id, grant.to.type, grant.to.authenticated, JSON.stringify(grant.to.attributes ?? {})],
      );
      await tx.query(
        'insert into gb_delegation_grants (id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth) values ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7::jsonb,$8::jsonb,$9,$10::jsonb,$11::jsonb,$12,$13,$14)',
        [
          grant.id,
          grant.from.id,
          grant.to.id,
          JSON.stringify(grant.from),
          JSON.stringify(grant.to),
          grant.capability,
          JSON.stringify(grant.operations),
          grant.scope !== undefined ? JSON.stringify(grant.scope) : null,
          grant.purpose ?? null,
          grant.obligations !== undefined ? JSON.stringify(grant.obligations) : null,
          grant.provenance !== undefined ? JSON.stringify(grant.provenance) : null,
          toIsoTimestamp(grant.expiresAt, 'grant.expiresAt'),
          grant.parentGrantId ?? null,
          grant.maxDepth ?? 0,
        ],
      );
    });
  }

  async delegations(subjectId?: string): Promise<DelegationGrant[]> {
    const now = this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth from gb_delegation_grants where revoked_at is null and expires_at > $1 and ($2::text is null or to_subject_id = $2)',
        [now, subjectId ?? null],
      ),
    );
    return result.rows.map(row => ({
      id: row.id,
      from: parseStoredSubject(row.from_subject_json, row.from_subject_id),
      to: parseStoredSubject(row.to_subject_json, row.to_subject_id),
      capability: row.capability_id,
      operations: row.operations,
      scope: row.scope ?? undefined,
      purpose: row.purpose ?? undefined,
      obligations: row.obligations ?? undefined,
      provenance: Array.isArray(row.provenance_json) ? row.provenance_json : undefined,
      expiresAt: new Date(row.expires_at).toISOString(),
      parentGrantId: row.parent_grant_id ?? undefined,
      maxDepth: row.max_depth !== undefined && row.max_depth !== null ? Number(row.max_depth) : 0,
    }));
  }

  async revokeGrant(grantId: string): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      const updated = await tx.query<{ id: string }>(
        `with recursive descendants(id) as (
           select id from gb_delegation_grants where id = $2
           union
           select g.id from gb_delegation_grants g
           join descendants d on g.parent_grant_id = d.id
         )
         update gb_delegation_grants set revoked_at = $1
         where id in (select id from descendants) and revoked_at is null
         returning id`,
        [now, grantId],
      );
      if (updated.rows.length > 0) {
        await tx.query('update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true', [now]);
      }
    });
  }

  async savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void> {
    const expiresAt = action.expiresAt ? toIsoTimestamp(action.expiresAt, 'preparedAction.expiresAt') : null;
    const sub = subject(action.subjectId);
    const storedInput = this.storeRawPreparedInput ? JSON.stringify(action.input ?? {}) : '{}';
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing',
        [sub.id, sub.type, sub.authenticated, '{}'],
      );
      const inserted = await tx.query<{ request_id: string }>(
        'insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, prepared_at, expires_at) values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9) on conflict (request_id) do nothing returning request_id',
        [action.requestId, action.subjectId, action.capabilityId, action.inputHash, storedInput, JSON.stringify(action.decision), action.policyVersion, now, expiresAt],
      );
      if (inserted.rows.length === 0) {
        const existing = await tx.query<{ subject_id: string; capability_id: string; input_hash: string; policy_version: string; expires_at: unknown; consumed_at: unknown }>(
          'select subject_id, capability_id, input_hash, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = $1',
          [action.requestId],
        );
        const row = existing.rows[0];
        const existingExpMs = row?.expires_at ? Date.parse(new Date(row.expires_at as string | Date).toISOString()) : Number.POSITIVE_INFINITY;
        if (
          !row
          || row.input_hash !== action.inputHash
          || row.subject_id !== action.subjectId
          || row.capability_id !== action.capabilityId
          || row.policy_version !== action.policyVersion
          || row.consumed_at != null
          || existingExpMs <= this.clock().getTime()
        ) {
          throw new Error('GB_PREPARED_ACTION_CONFLICT:request_id already exists');
        }
      }
    });
  }

  async preparedAction(requestId: string) {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = $1',
        [requestId],
      ),
    );
    const row = result.rows[0];
    return row ? { requestId: row.request_id, subjectId: row.subject_id, capabilityId: row.capability_id, inputHash: row.input_hash, input: row.input_json, decision: row.decision, policyVersion: row.policy_version, expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : undefined, consumedAt: row.consumed_at ? new Date(row.consumed_at).toISOString() : undefined } : undefined;
  }

  async preparedActionByInputHash(inputHash: string) {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where input_hash = $1 order by prepared_at desc, request_id desc limit 1',
        [inputHash],
      ),
    );
    const row = result.rows[0];
    return row ? { requestId: row.request_id, subjectId: row.subject_id, capabilityId: row.capability_id, inputHash: row.input_hash, input: row.input_json, decision: row.decision, policyVersion: row.policy_version, expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : undefined, consumedAt: row.consumed_at ? new Date(row.consumed_at).toISOString() : undefined } : undefined;
  }

  async consumePreparedAction(requestId: string): Promise<boolean> {
    const now = this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ request_id: string }>(
        "update gb_prepared_actions set consumed_at = $1, input_json = '{}'::jsonb where request_id = $2 and consumed_at is null and (expires_at is null or expires_at > $1::timestamptz) returning request_id",
        [now, requestId],
      ),
    );
    return result.rows.length > 0;
  }

  async consumeConfirmationToken(tokenKey: string, kind: 'confirmation_hash' | 'approval_jti', expiresAt?: string): Promise<boolean> {
    const exp = expiresAt ? toIsoTimestamp(expiresAt, 'confirmation.expiresAt') : null;
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ token_key: string }>(
        'insert into gb_consumed_confirmations (token_key, kind, consumed_at, expires_at) values ($1, $2, $3, $4) on conflict (token_key) do nothing returning token_key',
        [tokenKey, kind, this.nowIso(), exp],
      ),
    );
    return result.rows.length > 0;
  }

  async isConfirmationTokenConsumed(tokenKey: string): Promise<boolean> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ token_key: string }>(
        'select token_key from gb_consumed_confirmations where token_key = $1',
        [tokenKey],
      ),
    );
    return result.rows.length > 0;
  }

  async consumedConfirmationTokens(limit = 4096, nowIso?: string): Promise<Array<{ tokenKey: string; kind: string; expiresAt?: string }>> {
    const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 4096;
    const result = await withSerializedClient(this.db, () =>
      nowIso !== undefined
        ? this.db.query<{ token_key: string; kind: string; expires_at: unknown }>(
            'select token_key, kind, expires_at from gb_consumed_confirmations where expires_at is null or expires_at > $1 order by consumed_at desc limit $2',
            [toIsoTimestamp(nowIso, 'confirmation.nowIso'), safeLimit],
          )
        : this.db.query<{ token_key: string; kind: string; expires_at: unknown }>(
            'select token_key, kind, expires_at from gb_consumed_confirmations order by consumed_at desc limit $1',
            [safeLimit],
          ),
    );
    return result.rows.map(r => ({
      tokenKey: r.token_key,
      kind: r.kind,
      ...(r.expires_at ? { expiresAt: toIsoTimestamp(r.expires_at, 'confirmation.expires_at') } : {}),
    }));
  }

  async checkQuotas(
    checks: readonly QuotaCheck[],
    nowMs = this.clock().getTime(),
  ): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }> {
    if (checks.length === 0) return { ok: true };
    return withSerializedClient(this.db, async () => {
      for (const check of checks) {
        const res = await this.db.query<{ state_json: any }>('select state_json from gb_quotas where quota_key = $1', [check.key]);
        const state = res.rows[0]?.state_json;
        if (check.kind === 'rate_limit') {
          const timestamps: number[] = Array.isArray(state?.timestamps) ? state.timestamps : [];
          const active = timestamps.filter(ts => typeof ts === 'number' && nowMs - ts < check.windowMs);
          if (active.length >= check.maxCalls) return { ok: false, reasonCode: 'RATE_LIMIT_EXCEEDED' };
        } else {
          const prevStart = typeof state?.windowStartMs === 'number' ? state.windowStartMs : nowMs;
          const prevSpent = typeof state?.spent === 'number' ? state.spent : 0;
          const expired = state && typeof check.windowMs === 'number' && check.windowMs > 0 && (nowMs - prevStart >= check.windowMs);
          const spent = !state || expired ? 0 : prevSpent;
          if (!Number.isSafeInteger(spent + check.units) || spent + check.units > check.maxUnits) {
            return { ok: false, reasonCode: 'BUDGET_EXCEEDED' };
          }
        }
      }
      return { ok: true };
    });
  }

  async consumeQuotas(
    checks: readonly QuotaCheck[],
    nowMs = this.clock().getTime(),
  ): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }> {
    if (checks.length === 0) return { ok: true };
    const nowIso = new Date(nowMs).toISOString();
    // Sort keys deterministically to prevent deadlocks across concurrent transactions
    const ordered = [...checks].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    return inSqlTransaction(this.db, async tx => {
      const pending = new Map<string, { kind: QuotaCheck['kind']; state: any }>();
      for (const check of ordered) {
        let state = pending.get(check.key)?.state;
        if (state === undefined) {
          const res = await tx.query<{ state_json: any }>('select state_json from gb_quotas where quota_key = $1 for update', [check.key]);
          state = res.rows[0]?.state_json;
        }
        if (check.kind === 'rate_limit') {
          const timestamps: number[] = Array.isArray(state?.timestamps) ? state.timestamps : [];
          const active = timestamps.filter(ts => typeof ts === 'number' && nowMs - ts < check.windowMs);
          if (active.length >= check.maxCalls) return { ok: false, reasonCode: 'RATE_LIMIT_EXCEEDED' };
          pending.set(check.key, { kind: 'rate_limit', state: { timestamps: [...active, nowMs] } });
        } else {
          const prevStart = typeof state?.windowStartMs === 'number' ? state.windowStartMs : nowMs;
          const prevSpent = typeof state?.spent === 'number' ? state.spent : 0;
          const expired = state && typeof check.windowMs === 'number' && check.windowMs > 0 && (nowMs - prevStart >= check.windowMs);
          const spent = !state || expired ? 0 : prevSpent;
          const windowStartMs = !state || expired ? nowMs : prevStart;
          if (!Number.isSafeInteger(spent + check.units) || spent + check.units > check.maxUnits) {
            return { ok: false, reasonCode: 'BUDGET_EXCEEDED' };
          }
          pending.set(check.key, { kind: 'budget_cap', state: { spent: spent + check.units, windowStartMs } });
        }
      }
      for (const [key, entry] of pending) {
        await tx.query(
          `insert into gb_quotas (quota_key, kind, state_json, updated_at)
           values ($1, $2, $3::jsonb, $4)
           on conflict (quota_key) do update set state_json = excluded.state_json, updated_at = excluded.updated_at`,
          [key, entry.kind, JSON.stringify(entry.state), nowIso],
        );
      }
      return { ok: true };
    });
  }

  async scrubReceiptsForResource(resourceId: string): Promise<number> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ id: string }>(
        `with scrubbed_prepared as (
           update gb_prepared_actions set input_json = '{}'::jsonb
           where capability_id = $1
              or (jsonb_typeof(input_json) = 'object' and (input_json->>'id' = $1 or input_json->>'resourceId' = $1))
         )
         update gb_receipts
         set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null, confirmation = null, scrubbed = true
         where capability_id = $1
            or (jsonb_typeof(resource_refs) = 'array' and exists (
              select 1 from jsonb_array_elements(resource_refs) elem where jsonb_typeof(elem) = 'object' and elem->>'id' = $1
            ))
         returning id`,
        [resourceId],
      ),
    );
    return result.rows.length;
  }
}

export function subjectFromRow(row: { id: string; subject_type: Subject['type']; authenticated: boolean; attributes: Record<string, unknown> }): Subject {
  return { id: row.id, type: row.subject_type, authenticated: row.authenticated, attributes: row.attributes };
}

/**
 * SQLite schema for Grantbound persistence. Mirrors GRANTBOUND_POSTGRES_SCHEMA but uses SQLite
 * types: TEXT/INTEGER, JSON stored as TEXT, ISO-8601 timestamps as TEXT. Apply it
 * once at open (statements are `create ... if not exists`, so it is idempotent).
 */
export const GRANTBOUND_SQLITE_SCHEMA = /* sql */ `
create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
  authenticated integer not null default 1,
  attributes text not null default '{}',
  created_at text not null default (datetime('now')),
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_resources (
  id text primary key,
  resource_type text not null check (resource_type in ('data', 'capability', 'workflow', 'view', 'agent')),
  version text not null,
  sensitivity text not null check (sensitivity in ('public', 'personal', 'confidential', 'restricted')),
  description text,
  schema_json text not null,
  owner_subject_id text,
  metadata text not null default '{}',
  provenance_tags text,
  active integer not null default 1,
  created_at text not null default (datetime('now')),
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_capabilities (
  resource_id text primary key,
  operation text not null,
  input_schema text not null,
  output_schema text not null,
  side_effects text not null default '[]',
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);
create table if not exists gb_policies (
  id text primary key,
  policy_key text not null unique,
  effect text not null check (effect in ('allow', 'deny', 'escalate')),
  principal text not null,
  operation text not null,
  resource_id text not null,
  resource_json text,
  scope text,
  conditions text not null default '[]',
  obligations text not null default '[]',
  priority integer not null,
  system integer not null default 0,
  expires_at text,
  valid_during_starts_at text,
  valid_during_ends_at text,
  active integer not null default 1,
  created_at text not null default (datetime('now')),
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null,
  capability_id text not null,
  input_hash text not null,
  input_json text not null,
  decision text not null,
  policy_version text not null,
  prepared_at text not null default (datetime('now')),
  expires_at text,
  consumed_at text
);
create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at text not null default (datetime('now')),
  expires_at text
);
create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json text not null,
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null,
  to_subject_id text not null,
  from_subject_json text,
  to_subject_json text,
  capability_id text not null,
  operations text not null,
  scope text,
  purpose text,
  obligations text,
  provenance_json text,
  expires_at text not null,
  revoked_at text,
  parent_grant_id text,
  max_depth integer not null default 0
);
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
  actor_id text not null references gb_subjects(id),
  actor_type text not null,
  on_behalf_of text,
  delegation_chain text,
  approved_by text,
  provenance text,
  capability_id text not null,
  operation text,
  resource_refs text,
  input_hash text,
  decision text not null,
  confirmation text,
  result_summary text,
  reversible_by text,
  reversed_at text,
  scrubbed integer not null default 0,
  seq integer,
  prev_hash text,
  content_hash text,
  event_hash text,
  signature text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
create index if not exists gb_receipts_request on gb_receipts(request_id);
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc) where active = 1;
create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null;
create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null;
create index if not exists gb_prepared_expires on gb_prepared_actions(expires_at) where consumed_at is null;
create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash);
create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
create table if not exists gb_policy_revisions (
  singleton integer primary key default 1 check (singleton = 1),
  version integer not null default 0,
  updated_at text not null default (datetime('now'))
);
insert or ignore into gb_policy_revisions(singleton, version) values(1, 0);
insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
`;

function parseJsonStrict(text: unknown, field: string): unknown {
  if (typeof text !== 'string') {
    if (text === null || text === undefined) throw new Error(`GB_CORRUPT_PERSISTENCE_JSON:${field}`);
    return text;
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`GB_CORRUPT_PERSISTENCE_JSON:${field}`);
  }
}

function parseOptionalJsonStrict(text: unknown, field: string): unknown {
  if (text === null || text === undefined) return undefined;
  const parsed = parseJsonStrict(text, field);
  return parsed === null ? undefined : parsed;
}

/**
 * Classify whether a SQLite statement returns rows by stripping SQL comments,
 * string/identifier literals, and parenthesized sub-expressions (CTE bodies).
 */
function stripSqliteTopLevelSql(sql: string): string {
  let out = '';
  let i = 0;
  let depth = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    // Line comment
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < sql.length && sql[i] !== '\n') i++;
      if (depth === 0) out += ' ';
      continue;
    }
    // Block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < sql.length && !(sql[i] === '*' && sql[i + 1] === '/')) i++;
      i += 2;
      if (depth === 0) out += ' ';
      continue;
    }
    // Single-quoted string literal
    if (ch === "'") {
      i++;
      while (i < sql.length) {
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      if (depth === 0) out += ' ';
      continue;
    }
    // Double-quoted or backtick identifier
    if (ch === '"' || ch === '`') {
      const quote = ch;
      i++;
      while (i < sql.length) {
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) { i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      if (depth === 0) out += ' ';
      continue;
    }
    if (ch === '(') {
      depth++;
      if (depth === 1) out += ' ';
      i++;
      continue;
    }
    if (ch === ')') {
      if (depth > 0) depth--;
      i++;
      continue;
    }
    if (depth === 0) out += ch;
    i++;
  }
  return out.trim();
}

function isRowReturningSqliteSql(sql: string): boolean {
  const top = stripSqliteTopLevelSql(sql);
  if (/^(select|pragma|explain|values)\b/i.test(top)) return true;
  if (/\breturning\b/i.test(top)) return true;
  if (/^with\b/i.test(top)) {
    return !/\b(insert|update|delete|replace)\b/i.test(top);
  }
  return false;
}

/** A `SqlClient` plus schema/lifecycle helpers, backed by Node's built-in `node:sqlite`. */
export interface NodeSqliteHandle {
  client: SqlClient;
  exec(sql: string): void;
  close(): void;
}

const MAX_STMT_CACHE = 128;

/**
 * Open a SQLite database via Node's built-in `node:sqlite` and adapt it to the
 * `SqlClient` interface (positional `?` parameters). Pass a file path for durable
 * storage (e.g. `.harness/grantbound.db`) or omit for an in-memory database.
 */
export function openNodeSqlite(location = ':memory:'): NodeSqliteHandle {
  const db = new DatabaseSync(location);
  db.exec('pragma journal_mode = WAL;');
  db.exec('pragma foreign_keys = ON;');
  db.exec('pragma busy_timeout = 5000;');
  db.exec('pragma synchronous = NORMAL;');
  db.exec('pragma temp_store = MEMORY;');
  db.exec('pragma cache_size = -64000;');

  const stmtCache = new Map<string, ReturnType<DatabaseSync['prepare']>>();
  const getStmt = (sql: string) => {
    let stmt = stmtCache.get(sql);
    if (stmt) {
      // LRU touch
      stmtCache.delete(sql);
      stmtCache.set(sql, stmt);
      return stmt;
    }
    stmt = db.prepare(sql);
    if (stmtCache.size >= MAX_STMT_CACHE) {
      const oldest = stmtCache.keys().next().value;
      if (oldest !== undefined) stmtCache.delete(oldest);
    }
    stmtCache.set(sql, stmt);
    return stmt;
  };

  const client: SqlClient = {
    async query<T = unknown>(sql: string, values: readonly unknown[] = []): Promise<{ rows: T[] }> {
      const params = values.map(value => {
        if (value === undefined) return null;
        if (typeof value === 'boolean') return value ? 1 : 0;
        return value;
      }) as Array<null | number | bigint | string | Uint8Array>;
      const top = stripSqliteTopLevelSql(sql);
      const isTxnCmd = /^(begin|commit|rollback|savepoint|release)\b/i.test(top);
      const statement = isTxnCmd ? db.prepare(sql) : getStmt(sql);
      if (isRowReturningSqliteSql(sql)) {
        return { rows: statement.all(...params) as T[] };
      }
      statement.run(...params);
      return { rows: [] as T[] };
    },
  };
  return {
    client,
    exec: (sql: string) => {
      stmtCache.clear();
      db.exec(sql);
    },
    close: () => {
      stmtCache.clear();
      db.close();
    },
  };
}

/** 0.2.0 SQLite receipts table. Used to seed upgrade tests; hosts should call migrateSqliteGrantboundSchema. */
export const GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA = /* sql */ `
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null,
  actor_id text not null,
  actor_type text not null,
  capability_id text not null,
  input_hash text not null,
  decision text not null,
  result_summary text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
`;

/**
 * Upgrade an existing 0.2.0/0.3.0/0.4.0/0.5.0/0.6.0 SQLite Grantbound database in place with no receipt loss.
 * Idempotent. Runs in one serialized transaction: preserves every existing column during rebuild, adds
 * provenance, confirmation, hash-chain, content_hash, reversal, signature, delegation provenance, policy
 * resource_json, durable quota table, and consumed confirmation token tables/indexes.
 */
export async function migrateSqliteGrantboundSchema(handle: NodeSqliteHandle): Promise<void> {
  await withSerializedClient(handle.client, async () => {
    const receiptTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_receipts'");
    const hasReceipts = receiptTables.rows.length > 0;
    let rebuild = false;
    const columns = new Map<string, { name: string; notnull: number | bigint }>();
    if (hasReceipts) {
      const info = await handle.client.query<{ name: string; notnull: number | bigint }>('pragma table_info(gb_receipts)');
      for (const row of info.rows) columns.set(row.name, row);
      const inputHash = columns.get('input_hash');
      rebuild = !!inputHash && Number(inputHash.notnull) === 1;
    }
    const col = (name: string, fallback = 'null'): string => (columns.has(name) ? name : fallback);
    handle.exec('BEGIN IMMEDIATE');
    try {
      handle.exec(`
        create table if not exists gb_subjects (
          id text primary key,
          subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
          authenticated integer not null default 1,
          attributes text not null default '{}',
          created_at text not null default (datetime('now')),
          updated_at text not null default (datetime('now'))
        );
        insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
        create table if not exists gb_consumed_confirmations (
          token_key text primary key,
          kind text not null,
          consumed_at text not null default (datetime('now')),
          expires_at text
        );
        create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
        create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
        create table if not exists gb_quotas (
          quota_key text primary key,
          kind text not null check (kind in ('rate_limit', 'budget_cap')),
          state_json text not null,
          updated_at text not null default (datetime('now'))
        );
      `);
      if (hasReceipts) {
        if (rebuild) {
          handle.exec(`
            insert or ignore into gb_subjects (id, subject_type, authenticated, attributes)
            select distinct actor_id, case when actor_type = 'anonymous' then 'service' else actor_type end, case when actor_type = 'anonymous' then 0 else 1 end, '{}'
            from gb_receipts;
          `);
          handle.exec(`
            drop table if exists gb_receipts__v6;
            create table gb_receipts__v6 (
              id text primary key,
              request_id text not null,
              status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
              actor_id text not null references gb_subjects(id),
              actor_type text not null,
              on_behalf_of text,
              delegation_chain text,
              approved_by text,
              provenance text,
              capability_id text not null,
              operation text,
              resource_refs text,
              input_hash text,
              decision text not null,
              confirmation text,
              result_summary text,
              reversible_by text,
              reversed_at text,
              scrubbed integer not null default 0,
              seq integer,
              prev_hash text,
              content_hash text,
              event_hash text,
              signature text,
              created_at text not null
            );
            insert into gb_receipts__v6 (
              id, request_id, status, actor_id, actor_type,
              on_behalf_of, delegation_chain, approved_by, provenance,
              capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary,
              reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at
            )
            select
              id, request_id, status, actor_id, actor_type,
              ${col('on_behalf_of')}, ${col('delegation_chain')}, ${col('approved_by')}, ${col('provenance')},
              capability_id, ${col('operation')}, ${col('resource_refs')}, input_hash, decision, ${col('confirmation')}, result_summary,
              ${col('reversible_by')}, ${col('reversed_at')}, ${col('scrubbed', '0')}, ${col('seq')}, ${col('prev_hash')}, ${col('content_hash')}, ${col('event_hash')}, ${col('signature')}, created_at
            from gb_receipts;
            drop table gb_receipts;
            alter table gb_receipts__v6 rename to gb_receipts;
          `);
        } else {
          if (!columns.has('operation')) handle.exec('alter table gb_receipts add column operation text');
          if (!columns.has('resource_refs')) handle.exec('alter table gb_receipts add column resource_refs text');
          if (!columns.has('on_behalf_of')) handle.exec('alter table gb_receipts add column on_behalf_of text');
          if (!columns.has('delegation_chain')) handle.exec('alter table gb_receipts add column delegation_chain text');
          if (!columns.has('approved_by')) handle.exec('alter table gb_receipts add column approved_by text');
          if (!columns.has('provenance')) handle.exec('alter table gb_receipts add column provenance text');
          if (!columns.has('confirmation')) handle.exec('alter table gb_receipts add column confirmation text');
          if (!columns.has('reversible_by')) handle.exec('alter table gb_receipts add column reversible_by text');
          if (!columns.has('reversed_at')) handle.exec('alter table gb_receipts add column reversed_at text');
          if (!columns.has('scrubbed')) handle.exec('alter table gb_receipts add column scrubbed integer not null default 0');
          if (!columns.has('seq')) handle.exec('alter table gb_receipts add column seq integer');
          if (!columns.has('prev_hash')) handle.exec('alter table gb_receipts add column prev_hash text');
          if (!columns.has('content_hash')) handle.exec('alter table gb_receipts add column content_hash text');
          if (!columns.has('event_hash')) handle.exec('alter table gb_receipts add column event_hash text');
          if (!columns.has('signature')) handle.exec('alter table gb_receipts add column signature text');
        }
        handle.exec(`
          create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
          create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
          create index if not exists gb_receipts_request on gb_receipts(request_id);
        `);
        const dupSeq = await handle.client.query<{ dups: number | bigint }>(
          'select count(*) as dups from (select seq from gb_receipts where seq is not null group by seq having count(*) > 1)',
        );
        if (Number(dupSeq.rows[0]?.dups ?? 0) > 0) {
          throw new Error('GB_DUPLICATE_RECEIPT_SEQ:duplicate gb_receipts.seq values found; cannot enforce unique receipt sequence index');
        }
        handle.exec('create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;');
        const rows = await handle.client.query<{ id: string; capability_id: string }>("select id, capability_id from gb_receipts where operation is null or operation = ''");
        for (const row of rows.rows) {
          await handle.client.query('update gb_receipts set operation = ? where id = ?', [operationFromCapabilityId(row.capability_id), row.id]);
        }
      }

      const resTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_resources'");
      if (resTables.rows.length) {
        const resInfo = await handle.client.query<{ name: string }>('pragma table_info(gb_resources)');
        const resCols = new Set(resInfo.rows.map(r => r.name));
        if (!resCols.has('description')) handle.exec('alter table gb_resources add column description text');
        if (!resCols.has('provenance_tags')) handle.exec('alter table gb_resources add column provenance_tags text');
      }

      const delTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_delegation_grants'");
      if (delTables.rows.length) {
        const delInfo = await handle.client.query<{ name: string }>('pragma table_info(gb_delegation_grants)');
        const delCols = new Set(delInfo.rows.map(r => r.name));
        if (!delCols.has('parent_grant_id')) handle.exec('alter table gb_delegation_grants add column parent_grant_id text');
        if (!delCols.has('max_depth')) handle.exec('alter table gb_delegation_grants add column max_depth integer not null default 0');
        if (!delCols.has('from_subject_json')) handle.exec('alter table gb_delegation_grants add column from_subject_json text');
        if (!delCols.has('to_subject_json')) handle.exec('alter table gb_delegation_grants add column to_subject_json text');
        if (!delCols.has('obligations')) handle.exec('alter table gb_delegation_grants add column obligations text');
        if (!delCols.has('provenance_json')) handle.exec('alter table gb_delegation_grants add column provenance_json text');
        handle.exec('create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null');
        handle.exec('create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null');
      }

      const polTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_policies'");
      if (polTables.rows.length) {
        const polInfo = await handle.client.query<{ name: string }>('pragma table_info(gb_policies)');
        const polCols = new Set(polInfo.rows.map(r => r.name));
        if (!polCols.has('resource_json')) handle.exec('alter table gb_policies add column resource_json text');
        if (!polCols.has('system')) handle.exec('alter table gb_policies add column system integer not null default 0');
        if (!polCols.has('valid_during_starts_at')) handle.exec('alter table gb_policies add column valid_during_starts_at text');
        if (!polCols.has('valid_during_ends_at')) handle.exec('alter table gb_policies add column valid_during_ends_at text');
      }

      const prepTables = await handle.client.query<{ name: string }>("select name from sqlite_master where type = 'table' and name = 'gb_prepared_actions'");
      if (prepTables.rows.length) {
        handle.exec('create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash)');
      }

      handle.exec('COMMIT');
    } catch (error) {
      try { handle.exec('ROLLBACK'); } catch { /* ignore rollback failure when no tx is active */ }
      throw error;
    }
  });
}

function mapSqliteReceiptRow(row: any): Receipt {
  return {
    id: row.id,
    status: row.status,
    actor: { id: row.actor_id, type: row.actor_type },
    onBehalfOf: parseOptionalJsonStrict(row.on_behalf_of, 'receipt.on_behalf_of') as Receipt['onBehalfOf'],
    delegationChain: parseOptionalJsonStrict(row.delegation_chain, 'receipt.delegation_chain') as Receipt['delegationChain'],
    approvedBy: row.approved_by ?? undefined,
    provenance: parseOptionalJsonStrict(row.provenance, 'receipt.provenance') as Receipt['provenance'],
    capability: row.capability_id,
    operation: row.operation ?? undefined,
    resourceRefs: parseOptionalJsonStrict(row.resource_refs, 'receipt.resource_refs') as Receipt['resourceRefs'],
    inputHash: row.input_hash ?? undefined,
    decision: parseJsonStrict(row.decision, 'receipt.decision') as Receipt['decision'],
    confirmation: parseOptionalJsonStrict(row.confirmation, 'receipt.confirmation') as Receipt['confirmation'],
    resultSummary: parseOptionalJsonStrict(row.result_summary, 'receipt.result_summary'),
    reversibleBy: row.reversible_by ?? undefined,
    reversedAt: row.reversed_at ? toIsoTimestamp(row.reversed_at, 'receipt.reversed_at') : undefined,
    ...(row.scrubbed ? { scrubbed: true } : {}),
    seq: row.seq !== null && row.seq !== undefined ? Number(row.seq) : undefined,
    prevHash: row.prev_hash ?? undefined,
    contentHash: row.content_hash ?? undefined,
    eventHash: row.event_hash ?? undefined,
    signature: row.signature ?? undefined,
    createdAt: toIsoTimestamp(row.created_at, 'receipt.created_at'),
  };
}

/** SQLite read/write repository. Handler functions remain in application code. */
export class SqliteGrantboundPersistence implements GrantboundPersistence {
  private readonly clock: Clock;
  private readonly storeRawPreparedInput: boolean;

  constructor(private readonly db: SqlClient, options: PersistenceOptions = {}) {
    this.clock = options.clock ?? (() => new Date());
    this.storeRawPreparedInput = options.storeRawPreparedInput ?? false;
  }

  private nowIso(): string {
    return this.clock().toISOString();
  }

  async policyVersion(): Promise<string> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ version: number | bigint }>('select version from gb_policy_revisions where singleton = 1'),
    );
    return `policy-${result.rows[0]?.version ?? 0}`;
  }

  async resources(): Promise<Resource[]> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>('select id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags from gb_resources where active = 1 order by id'),
    );
    return result.rows.map(row => ({
      id: row.id,
      type: row.resource_type,
      version: row.version,
      sensitivity: row.sensitivity,
      description: row.description ?? undefined,
      schema: parseJsonStrict(row.schema_json, 'resource.schema_json') as Resource['schema'],
      owner: row.owner_subject_id ?? undefined,
      metadata: row.metadata ? (parseJsonStrict(row.metadata, 'resource.metadata') as Resource['metadata']) : undefined,
      provenanceTags: parseOptionalJsonStrict(row.provenance_tags, 'resource.provenance_tags') as string[] | undefined,
    }));
  }

  async saveResource(resource: Resource): Promise<void> {
    const now = this.nowIso();
    await withSerializedClient(this.db, () =>
      this.db.query(
        `insert into gb_resources (id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags, active, updated_at)
         values (?,?,?,?,?,?,?,?,?,1,?)
         on conflict(id) do update set
           resource_type = excluded.resource_type,
           version = excluded.version,
           sensitivity = excluded.sensitivity,
           description = excluded.description,
           schema_json = excluded.schema_json,
           owner_subject_id = excluded.owner_subject_id,
           metadata = excluded.metadata,
           provenance_tags = excluded.provenance_tags,
           active = 1,
           updated_at = excluded.updated_at`,
        [
          resource.id,
          resource.type,
          resource.version,
          resource.sensitivity,
          resource.description ?? null,
          JSON.stringify(resource.schema ?? {}),
          resource.owner ?? null,
          JSON.stringify(resource.metadata ?? {}),
          resource.provenanceTags ? JSON.stringify(resource.provenanceTags) : null,
          now,
        ],
      ),
    );
  }

  async deleteResource(resourceId: string): Promise<void> {
    await withSerializedClient(this.db, () =>
      this.db.query('update gb_resources set active = 0, updated_at = ? where id = ?', [this.nowIso(), resourceId]),
    );
  }

  async policies(): Promise<Policy[]> {
    const now = this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>('select policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = 1 and (expires_at is null or expires_at > ?) order by priority desc', [now]),
    );
    return result.rows.map(row => ({
      id: row.policy_key,
      effect: row.effect,
      principal: parseJsonStrict(row.principal, 'policy.principal') as Policy['principal'],
      operation: parseJsonStrict(row.operation, 'policy.operation') as Policy['operation'],
      resource: row.resource_json !== null && row.resource_json !== undefined
        ? parseResourceRef(parseJsonStrict(row.resource_json, 'policy.resource_json'), row.resource_id)
        : { id: row.resource_id },
      scope: parseOptionalJsonStrict(row.scope, 'policy.scope') as Policy['scope'],
      conditions: (parseOptionalJsonStrict(row.conditions, 'policy.conditions') ?? []) as Policy['conditions'],
      obligations: (parseOptionalJsonStrict(row.obligations, 'policy.obligations') ?? []) as Policy['obligations'],
      priority: Number(row.priority),
      system: row.system ? true : undefined,
      expiresAt: row.expires_at ? toIsoTimestamp(row.expires_at, 'policy.expires_at') : undefined,
      validDuring: (row.valid_during_starts_at || row.valid_during_ends_at)
        ? {
            startsAt: row.valid_during_starts_at ? toIsoTimestamp(row.valid_during_starts_at, 'policy.valid_during_starts_at') : undefined,
            endsAt: row.valid_during_ends_at ? toIsoTimestamp(row.valid_during_ends_at, 'policy.valid_during_ends_at') : undefined,
          }
        : undefined,
    }));
  }

  async savePolicy(policy: Policy): Promise<void> {
    if ((policy.conditions ?? []).some(c => typeof c === 'function')) {
      throw new Error('GB_UNSERIALIZABLE_POLICY_CONDITION: Function conditions cannot be persisted; use declarative conditions');
    }
    const expiresAt = policy.expiresAt ? toIsoTimestamp(policy.expiresAt, 'policy.expiresAt') : null;
    const startsAt = policy.validDuring?.startsAt ? toIsoTimestamp(policy.validDuring.startsAt, 'policy.validDuring.startsAt') : null;
    const endsAt = policy.validDuring?.endsAt ? toIsoTimestamp(policy.validDuring.endsAt, 'policy.validDuring.endsAt') : null;
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        `insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at, active, updated_at)
         values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)
         on conflict(policy_key) do update set
           effect = excluded.effect,
           principal = excluded.principal,
           operation = excluded.operation,
           resource_id = excluded.resource_id,
           resource_json = excluded.resource_json,
           scope = excluded.scope,
           conditions = excluded.conditions,
           obligations = excluded.obligations,
           priority = excluded.priority,
           system = excluded.system,
           expires_at = excluded.expires_at,
           valid_during_starts_at = excluded.valid_during_starts_at,
           valid_during_ends_at = excluded.valid_during_ends_at,
           active = 1,
           updated_at = excluded.updated_at`,
        [
          policy.id,
          policy.id,
          policy.effect,
          JSON.stringify(policy.principal),
          JSON.stringify(policy.operation),
          resourceIdForColumn(policy.resource),
          serializeResourceRef(policy.resource),
          policy.scope ? JSON.stringify(policy.scope) : null,
          JSON.stringify(policy.conditions ?? []),
          JSON.stringify(policy.obligations ?? []),
          policy.priority,
          policy.system ? 1 : 0,
          expiresAt,
          startsAt,
          endsAt,
          now,
        ],
      );
      await tx.query('update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1', [now]);
    }, { immediate: true });
  }

  async deletePolicy(policyId: string): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      const updated = await tx.query<{ policy_key: string }>(
        'update gb_policies set active = 0, updated_at = ? where policy_key = ? and active = 1 returning policy_key',
        [now, policyId],
      );
      if (updated.rows.length > 0) {
        await tx.query('update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1', [now]);
      }
    }, { immediate: true });
  }

  async appendReceipt(receipt: Receipt): Promise<void> {
    const actor = subjectRowFromActor(receipt.actor);
    const createdAt = toIsoTimestamp(receipt.createdAt, 'receipt.createdAt');
    const reversedAt = receipt.reversedAt ? toIsoTimestamp(receipt.reversedAt, 'receipt.reversedAt') : null;
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        'insert into gb_subjects (id, subject_type, authenticated, attributes) values (?,?,?,?) on conflict(id) do nothing',
        [actor.id, actor.type, actor.authenticated, '{}'],
      );
      await tx.query(
        'insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [
          receipt.id,
          receipt.decision.requestId,
          receipt.status,
          receipt.actor.id,
          receipt.actor.type,
          receipt.onBehalfOf !== undefined ? JSON.stringify(receipt.onBehalfOf) : null,
          receipt.delegationChain !== undefined ? JSON.stringify(receipt.delegationChain) : null,
          receipt.approvedBy ?? null,
          receipt.provenance !== undefined ? JSON.stringify(receipt.provenance) : null,
          receipt.capability,
          receipt.operation ?? null,
          receipt.resourceRefs !== undefined ? JSON.stringify(receipt.resourceRefs) : null,
          receipt.inputHash ?? null,
          JSON.stringify(receipt.decision),
          receipt.confirmation !== undefined ? JSON.stringify(receipt.confirmation) : null,
          receipt.resultSummary !== undefined ? JSON.stringify(receipt.resultSummary) : null,
          receipt.reversibleBy ?? null,
          reversedAt,
          receipt.scrubbed ? 1 : 0,
          receipt.seq ?? null,
          receipt.prevHash ?? null,
          receipt.contentHash ?? null,
          receipt.eventHash ?? null,
          receipt.signature ?? null,
          createdAt,
        ],
      );
    }, { immediate: true });
  }

  async receipts(query: { requestId?: string; actorId?: string; capability?: string; status?: Receipt['status']; limit?: number; offset?: number } = {}): Promise<Receipt[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (query.requestId !== undefined) { clauses.push('request_id = ?'); params.push(query.requestId); }
    if (query.actorId !== undefined) { clauses.push('actor_id = ?'); params.push(query.actorId); }
    if (query.capability !== undefined) { clauses.push('capability_id = ?'); params.push(query.capability); }
    if (query.status !== undefined) { clauses.push('status = ?'); params.push(query.status); }
    const where = clauses.length ? `where ${clauses.join(' and ')}` : '';
    let paging = '';
    if (query.limit !== undefined && Number.isFinite(query.limit)) {
      paging = ' limit ?';
      params.push(Math.max(0, Math.floor(query.limit)));
      if (query.offset !== undefined && Number.isFinite(query.offset) && query.offset > 0) {
        paging += ' offset ?';
        params.push(Math.floor(query.offset));
      }
    } else if (query.offset !== undefined && Number.isFinite(query.offset) && query.offset > 0) {
      paging = ' limit -1 offset ?';
      params.push(Math.floor(query.offset));
    }
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        `select id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts ${where} order by case when seq is null then 1 else 0 end asc, seq desc, created_at desc${paging}`,
        params,
      ),
    );
    return result.rows.map(mapSqliteReceiptRow);
  }

  async receiptById(receiptId: string): Promise<Receipt | undefined> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where id = ?',
        [receiptId],
      ),
    );
    return result.rows[0] ? mapSqliteReceiptRow(result.rows[0]) : undefined;
  }

  async latestReceiptHead(): Promise<{ seq: number; eventHash: string } | undefined> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ seq: number | bigint; event_hash: string | null }>(
        'select seq, event_hash from gb_receipts where seq is not null order by seq desc limit 1',
      ),
    );
    const row = result.rows[0];
    if (!row || row.event_hash == null) return undefined;
    return { seq: Number(row.seq), eventHash: row.event_hash };
  }

  async markReceiptReversed(receiptId: string, reversedAt?: string): Promise<boolean> {
    const ts = reversedAt ? toIsoTimestamp(reversedAt, 'receipt.reversedAt') : this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ id: string }>(
        'update gb_receipts set reversed_at = ? where id = ? and reversed_at is null returning id',
        [ts, receiptId],
      ),
    );
    return result.rows.length > 0;
  }

  async unmarkReceiptReversed(receiptId: string, expectedReversedAt?: string): Promise<void> {
    await withSerializedClient(this.db, async () => {
      if (expectedReversedAt !== undefined) {
        const expected = toIsoTimestamp(expectedReversedAt, 'receipt.expectedReversedAt');
        await this.db.query('update gb_receipts set reversed_at = null where id = ? and reversed_at = ?', [receiptId, expected]);
      } else {
        await this.db.query('update gb_receipts set reversed_at = null where id = ?', [receiptId]);
      }
    });
  }

  async appendDelegation(grant: DelegationGrant): Promise<void> {
    const now = this.nowIso();
    const expiresAt = toIsoTimestamp(grant.expiresAt, 'grant.expiresAt');
    await inSqlTransaction(this.db, async tx => {
      if (grant.parentGrantId) {
        const parent = await tx.query<{ revoked_at: string | null; expires_at: string }>(
          'select revoked_at, expires_at from gb_delegation_grants where id = ?',
          [grant.parentGrantId],
        );
        const pRow = parent.rows[0];
        if (pRow && (pRow.revoked_at != null || toIsoTimestamp(pRow.expires_at, 'delegation.expires_at') <= now)) {
          throw new Error('GB_NOT_AUTHORIZED:INVALID_PARENT_GRANT');
        }
      }
      await tx.query(
        'insert into gb_delegation_grants (id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        [
          grant.id,
          grant.from.id,
          grant.to.id,
          JSON.stringify(grant.from),
          JSON.stringify(grant.to),
          grant.capability,
          JSON.stringify(grant.operations),
          grant.scope !== undefined ? JSON.stringify(grant.scope) : null,
          grant.purpose ?? null,
          grant.obligations !== undefined ? JSON.stringify(grant.obligations) : null,
          grant.provenance !== undefined ? JSON.stringify(grant.provenance) : null,
          expiresAt,
          grant.parentGrantId ?? null,
          grant.maxDepth ?? 0,
        ],
      );
    }, { immediate: true });
  }

  async delegations(subjectId?: string): Promise<DelegationGrant[]> {
    const now = this.nowIso();
    const clauses = ['revoked_at is null', 'expires_at > ?'];
    const params: unknown[] = [now];
    if (subjectId !== undefined) { clauses.push('to_subject_id = ?'); params.push(subjectId); }
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        `select id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth from gb_delegation_grants where ${clauses.join(' and ')}`,
        params,
      ),
    );
    return result.rows.map(row => {
      const parsedProv = parseOptionalJsonStrict(row.provenance_json, 'delegation.provenance_json');
      return {
        id: row.id,
        from: parseStoredSubject(parseOptionalJsonStrict(row.from_subject_json, 'delegation.from_subject_json'), row.from_subject_id),
        to: parseStoredSubject(parseOptionalJsonStrict(row.to_subject_json, 'delegation.to_subject_json'), row.to_subject_id),
        capability: row.capability_id,
        operations: parseJsonStrict(row.operations, 'delegation.operations') as DelegationGrant['operations'],
        scope: parseOptionalJsonStrict(row.scope, 'delegation.scope') as DelegationGrant['scope'],
        purpose: row.purpose ?? undefined,
        obligations: parseOptionalJsonStrict(row.obligations, 'delegation.obligations') as DelegationGrant['obligations'],
        provenance: Array.isArray(parsedProv) ? parsedProv : undefined,
        expiresAt: toIsoTimestamp(row.expires_at, 'delegation.expires_at'),
        parentGrantId: row.parent_grant_id ?? undefined,
        maxDepth: row.max_depth !== undefined && row.max_depth !== null ? Number(row.max_depth) : 0,
      };
    });
  }

  async revokeGrant(grantId: string): Promise<void> {
    const now = this.nowIso();
    await inSqlTransaction(this.db, async tx => {
      const updated = await tx.query<{ id: string }>(
        `with recursive descendants(id) as (
           select id from gb_delegation_grants where id = ?
           union
           select g.id from gb_delegation_grants g
           join descendants d on g.parent_grant_id = d.id
         )
         update gb_delegation_grants set revoked_at = ?
         where id in (select id from descendants) and revoked_at is null
         returning id`,
        [grantId, now],
      );
      if (updated.rows.length > 0) {
        await tx.query('update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1', [now]);
      }
    }, { immediate: true });
  }

  async savePreparedAction(action: { requestId: string; subjectId: string; capabilityId: string; inputHash: string; input: unknown; decision: unknown; policyVersion: string; expiresAt?: string }): Promise<void> {
    const now = this.nowIso();
    const expiresAt = action.expiresAt ? toIsoTimestamp(action.expiresAt, 'preparedAction.expiresAt') : null;
    const storedInput = this.storeRawPreparedInput ? JSON.stringify(action.input ?? {}) : '{}';
    await inSqlTransaction(this.db, async tx => {
      const inserted = await tx.query<{ request_id: string }>(
        'insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, prepared_at, expires_at) values (?,?,?,?,?,?,?,?,?) on conflict(request_id) do nothing returning request_id',
        [action.requestId, action.subjectId, action.capabilityId, action.inputHash, storedInput, JSON.stringify(action.decision), action.policyVersion, now, expiresAt],
      );
      if (inserted.rows.length === 0) {
        const existing = await tx.query<{
          subject_id: string;
          capability_id: string;
          input_hash: string;
          policy_version: string;
          expires_at: string | null;
          consumed_at: string | null;
        }>(
          'select subject_id, capability_id, input_hash, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = ?',
          [action.requestId],
        );
        const row = existing.rows[0];
        if (
          !row
          || row.subject_id !== action.subjectId
          || row.capability_id !== action.capabilityId
          || row.input_hash !== action.inputHash
          || row.policy_version !== action.policyVersion
          || row.consumed_at != null
          || (row.expires_at != null && toIsoTimestamp(row.expires_at, 'prepared_action.expires_at') <= now)
        ) {
          throw new Error('GB_PREPARED_ACTION_CONFLICT:request_id already exists');
        }
      }
    }, { immediate: true });
  }

  async preparedAction(requestId: string) {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = ?',
        [requestId],
      ),
    );
    const row = result.rows[0];
    return row
      ? {
          requestId: row.request_id,
          subjectId: row.subject_id,
          capabilityId: row.capability_id,
          inputHash: row.input_hash,
          input: parseJsonStrict(row.input_json, 'prepared_action.input_json'),
          decision: parseJsonStrict(row.decision, 'prepared_action.decision'),
          policyVersion: row.policy_version,
          expiresAt: row.expires_at ? toIsoTimestamp(row.expires_at, 'prepared_action.expires_at') : undefined,
          consumedAt: row.consumed_at ? toIsoTimestamp(row.consumed_at, 'prepared_action.consumed_at') : undefined,
        }
      : undefined;
  }

  async preparedActionByInputHash(inputHash: string) {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<any>(
        'select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where input_hash = ? order by prepared_at desc, request_id desc limit 1',
        [inputHash],
      ),
    );
    const row = result.rows[0];
    return row
      ? {
          requestId: row.request_id,
          subjectId: row.subject_id,
          capabilityId: row.capability_id,
          inputHash: row.input_hash,
          input: parseJsonStrict(row.input_json, 'prepared_action.input_json'),
          decision: parseJsonStrict(row.decision, 'prepared_action.decision'),
          policyVersion: row.policy_version,
          expiresAt: row.expires_at ? toIsoTimestamp(row.expires_at, 'prepared_action.expires_at') : undefined,
          consumedAt: row.consumed_at ? toIsoTimestamp(row.consumed_at, 'prepared_action.consumed_at') : undefined,
        }
      : undefined;
  }

  async consumePreparedAction(requestId: string): Promise<boolean> {
    const now = this.nowIso();
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ request_id: string }>(
        "update gb_prepared_actions set consumed_at = ?, input_json = '{}' where request_id = ? and consumed_at is null and (expires_at is null or expires_at > ?) returning request_id",
        [now, requestId, now],
      ),
    );
    return result.rows.length > 0;
  }

  async consumeConfirmationToken(tokenKey: string, kind: 'confirmation_hash' | 'approval_jti', expiresAt?: string): Promise<boolean> {
    const exp = expiresAt ? toIsoTimestamp(expiresAt, 'confirmation.expiresAt') : null;
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ token_key: string }>(
        'insert into gb_consumed_confirmations (token_key, kind, consumed_at, expires_at) values (?, ?, ?, ?) on conflict(token_key) do nothing returning token_key',
        [tokenKey, kind, this.nowIso(), exp],
      ),
    );
    return result.rows.length > 0;
  }

  async isConfirmationTokenConsumed(tokenKey: string): Promise<boolean> {
    const result = await withSerializedClient(this.db, () =>
      this.db.query<{ token_key: string }>(
        'select token_key from gb_consumed_confirmations where token_key = ?',
        [tokenKey],
      ),
    );
    return result.rows.length > 0;
  }

  async consumedConfirmationTokens(limit = 4096, nowIso?: string): Promise<Array<{ tokenKey: string; kind: string; expiresAt?: string }>> {
    const safeLimit = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 4096;
    const result = await withSerializedClient(this.db, () =>
      nowIso !== undefined
        ? this.db.query<{ token_key: string; kind: string; expires_at: string | null }>(
            'select token_key, kind, expires_at from gb_consumed_confirmations where expires_at is null or expires_at > ? order by consumed_at desc limit ?',
            [toIsoTimestamp(nowIso, 'confirmation.nowIso'), safeLimit],
          )
        : this.db.query<{ token_key: string; kind: string; expires_at: string | null }>(
            'select token_key, kind, expires_at from gb_consumed_confirmations order by consumed_at desc limit ?',
            [safeLimit],
          ),
    );
    return result.rows.map(r => ({
      tokenKey: r.token_key,
      kind: r.kind,
      expiresAt: r.expires_at ? toIsoTimestamp(r.expires_at, 'confirmation.expires_at') : undefined,
    }));
  }

  async checkQuotas(
    checks: readonly QuotaCheck[],
    nowMs = this.clock().getTime(),
  ): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }> {
    if (checks.length === 0) return { ok: true };
    return withSerializedClient(this.db, async () => {
      for (const check of checks) {
        const res = await this.db.query<{ state_json: string }>('select state_json from gb_quotas where quota_key = ?', [check.key]);
        const state = res.rows[0] ? (parseJsonStrict(res.rows[0].state_json, 'quota.state_json') as any) : undefined;
        if (check.kind === 'rate_limit') {
          const timestamps: number[] = Array.isArray(state?.timestamps) ? state.timestamps : [];
          const active = timestamps.filter(ts => typeof ts === 'number' && nowMs - ts < check.windowMs);
          if (active.length >= check.maxCalls) return { ok: false, reasonCode: 'RATE_LIMIT_EXCEEDED' };
        } else {
          const prevStart = typeof state?.windowStartMs === 'number' ? state.windowStartMs : nowMs;
          const prevSpent = typeof state?.spent === 'number' ? state.spent : 0;
          const expired = state && typeof check.windowMs === 'number' && check.windowMs > 0 && (nowMs - prevStart >= check.windowMs);
          const spent = !state || expired ? 0 : prevSpent;
          if (!Number.isSafeInteger(spent + check.units) || spent + check.units > check.maxUnits) {
            return { ok: false, reasonCode: 'BUDGET_EXCEEDED' };
          }
        }
      }
      return { ok: true };
    });
  }

  async consumeQuotas(
    checks: readonly QuotaCheck[],
    nowMs = this.clock().getTime(),
  ): Promise<{ ok: true } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'BUDGET_EXCEEDED' }> {
    if (checks.length === 0) return { ok: true };
    const nowIso = new Date(nowMs).toISOString();
    const ordered = [...checks].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    return inSqlTransaction(this.db, async tx => {
      const pending = new Map<string, { kind: QuotaCheck['kind']; state: any }>();
      for (const check of ordered) {
        let state = pending.get(check.key)?.state;
        if (state === undefined) {
          const res = await tx.query<{ state_json: string }>('select state_json from gb_quotas where quota_key = ?', [check.key]);
          state = res.rows[0] ? (parseJsonStrict(res.rows[0].state_json, 'quota.state_json') as any) : undefined;
        }
        if (check.kind === 'rate_limit') {
          const timestamps: number[] = Array.isArray(state?.timestamps) ? state.timestamps : [];
          const active = timestamps.filter(ts => typeof ts === 'number' && nowMs - ts < check.windowMs);
          if (active.length >= check.maxCalls) return { ok: false, reasonCode: 'RATE_LIMIT_EXCEEDED' };
          pending.set(check.key, { kind: 'rate_limit', state: { timestamps: [...active, nowMs] } });
        } else {
          const prevStart = typeof state?.windowStartMs === 'number' ? state.windowStartMs : nowMs;
          const prevSpent = typeof state?.spent === 'number' ? state.spent : 0;
          const expired = state && typeof check.windowMs === 'number' && check.windowMs > 0 && (nowMs - prevStart >= check.windowMs);
          const spent = !state || expired ? 0 : prevSpent;
          const windowStartMs = !state || expired ? nowMs : prevStart;
          if (!Number.isSafeInteger(spent + check.units) || spent + check.units > check.maxUnits) {
            return { ok: false, reasonCode: 'BUDGET_EXCEEDED' };
          }
          pending.set(check.key, { kind: 'budget_cap', state: { spent: spent + check.units, windowStartMs } });
        }
      }
      for (const [key, entry] of pending) {
        await tx.query(
          `insert into gb_quotas (quota_key, kind, state_json, updated_at)
           values (?, ?, ?, ?)
           on conflict (quota_key) do update set state_json = excluded.state_json, updated_at = excluded.updated_at`,
          [key, entry.kind, JSON.stringify(entry.state), nowIso],
        );
      }
      return { ok: true };
    }, { immediate: true });
  }

  async scrubReceiptsForResource(resourceId: string): Promise<number> {
    let scrubbedCount = 0;
    await inSqlTransaction(this.db, async tx => {
      await tx.query(
        `update gb_prepared_actions set input_json = '{}'
         where capability_id = ?
            or (json_valid(input_json) and json_type(input_json) = 'object' and (json_extract(input_json, '$.id') = ? or json_extract(input_json, '$.resourceId') = ?))`,
        [resourceId, resourceId, resourceId],
      );
      const result = await tx.query<{ id: string }>(
        `update gb_receipts
         set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null, confirmation = null, scrubbed = 1
         where capability_id = ?
            or (resource_refs is not null and json_valid(resource_refs) and json_type(resource_refs) = 'array' and exists (
              select 1 from json_each(resource_refs) je where je.type = 'object' and json_extract(je.value, '$.id') = ?
            ))
         returning id`,
        [resourceId, resourceId],
      );
      scrubbedCount = result.rows.length;
    }, { immediate: true });
    return scrubbedCount;
  }
}
