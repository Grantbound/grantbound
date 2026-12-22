import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { GrantboundPersistence } from './persistence.js';

export const OPERATIONS = ['discover', 'inspect', 'read', 'create', 'update', 'delete', 'move', 'execute', 'share', 'delegate'] as const;
export type Operation = (typeof OPERATIONS)[number];
export type ResourceType = 'data' | 'capability' | 'workflow' | 'view' | 'agent';
export type Sensitivity = 'public' | 'personal' | 'confidential' | 'restricted';
export type Risk = 'low' | 'medium' | 'high' | 'critical';
export type Effect = 'allow' | 'deny';
export type PolicyEffect = Effect | 'escalate';
export type Visibility = 'hidden' | 'listed' | 'inspectable' | 'readable' | 'usable';
export type JsonSchema = Record<string, unknown>;
export type SideEffect = string;
export type ResourceRef = { id: string; version?: string; ids?: string[] };
export type Scope = Record<string, unknown>;
export type ActorType = Subject['type'] | 'anonymous';
export const ANONYMOUS_ACTOR = { id: 'anonymous', type: 'anonymous' } as const;
export type RequestContext = Scope & {
  purpose?: string;
  channel?: string;
  now?: Date;
  provenance?: string[];
  sensitivityCeiling?: Sensitivity;
  onBehalfOf?: { id: string; type: ActorType };
  budgetUnits?: number;
  tenantId?: string;
};

export interface Subject { id: string; type: 'user' | 'agent' | 'service' | 'group'; authenticated: boolean; attributes: Record<string, unknown>; }
export type PrincipalSelector =
  | { id: string }
  | { ids: string[] }
  | { role: string }
  | { roles: string[] }
  | { type: Subject['type'] }
  | { any: true };
export interface DeclarativeCondition {
  field: string;
  op: 'eq' | 'neq' | 'prefix' | 'in' | 'not_in' | 'regex' | 'lte' | 'gte' | 'lt' | 'gt' | 'contains' | 'absent' | 'present';
  value?: unknown;
}
export type Condition = ((request: AuthorizationRequest) => boolean) | DeclarativeCondition;
export type TimeWindow = { startsAt?: string; endsAt?: string };
export type ResourceSelector = ResourceRef | { ids: string[] };
export type ScopeExpression = Scope;
export type FieldFilter = FieldPermission[];
export type Obligation =
  | { type: 'redact'; fields: string[] }
  | { type: 'require_confirmation'; mode: ConfirmationMode }
  | { type: 'preview_changes' }
  | { type: 'write_receipt' }
  | { type: 'human_review' }
  | { type: 'rate_limit'; maxCalls: number; windowMs: number }
  | { type: 'budget_cap'; maxUnits: number; windowMs?: number };
export type ConfirmationMode = 'none' | 'preview' | 'explicit' | 'human_review';
export type Clock = () => Date;
export type NonceProvider = () => string;
export interface UiHints {
  label?: string;
  group?: string;
  previewFormat?: 'diff' | 'command' | 'markdown' | 'table' | 'json';
  destructive?: boolean;
  maskedFields?: string[];
}
export interface ProgressChunk {
  stream?: 'stdout' | 'stderr' | 'status';
  text?: string;
  percent?: number;
  data?: unknown;
}
export interface ViewInvalidationEvent {
  type: 'policy_changed' | 'grant_revoked' | 'grant_added' | 'resource_changed';
  policyVersion: string;
  resourceId?: string;
  grantId?: string;
  subjectId?: string;
  at: string;
}

export interface Resource {
  id: string; type: ResourceType; version: string;
  sensitivity: Sensitivity;
  description?: string;
  schema: JsonSchema; owner?: string; metadata?: Record<string, unknown>;
  provenanceTags?: string[];
  read?: (request: { subject: Subject; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; context: RequestContext }) => Promise<unknown[]>;
}
export interface Capability extends Resource {
  type: 'capability'; operation: Operation; inputSchema: JsonSchema; outputSchema: JsonSchema;
  sideEffects: string[]; risk: Risk; confirmation: ConfirmationMode;
  idempotency: 'none' | 'supported' | 'required'; reversibility: 'reversible' | 'partially_reversible' | 'irreversible';
  reverseCapability?: string;
  uiHints?: UiHints;
  handler: (input: unknown, context: ExecutionContext) => Promise<unknown>;
}
export interface Policy {
  id: string; effect: PolicyEffect; principal: PrincipalSelector; operation: Operation | Operation[]; resource: ResourceRef;
  scope?: Scope; conditions?: Condition[]; obligations?: Obligation[]; priority: number; expiresAt?: string; validDuring?: TimeWindow; version?: string;
  /** Marks a system-level policy (such as a Priority-50 guardrail) protected from custom policy priority clamping. */
  system?: boolean;
}
export type PolicyInput = Omit<Policy, 'effect'>;
export interface AuthorizationRequest { requestId?: string; subject: Subject; operation: Operation; resource: ResourceRef; scope?: Scope; proposedInput?: unknown; purpose?: string; context: RequestContext; }
export interface Decision { requestId: string; effect: Effect; reasonCode: string; matchedPolicies: string[]; obligations: Obligation[]; policyVersion: string; expiresAt?: string; fieldFilter?: FieldFilter; }
export interface FieldPermission { path: string; readable: boolean; writable?: boolean; }
export interface AuthorizedCapability { id: string; operation: Operation; description?: string; inputSchema: JsonSchema; outputSchema: JsonSchema; risk: Risk; sideEffects: string[]; confirmation: ConfirmationMode; reversibility?: Capability['reversibility']; uiHints?: UiHints; obligations: Obligation[]; actionToken?: string; }
export interface AuthorizedResource { ref: ResourceRef; type?: ResourceType; visibility: Visibility; sensitivity?: Sensitivity; description?: string; schema?: JsonSchema; data?: unknown; metadata?: Record<string, unknown>; fields?: FieldPermission[]; capabilities: AuthorizedCapability[]; }
export interface AuthorizedView { viewId: string; subjectId: string; goal?: string; purpose?: string; generatedAt: string; policyVersion: string; resources: AuthorizedResource[]; capabilities: AuthorizedCapability[]; globalObligations: Obligation[]; }
export interface Confirmation { inputHash: string; confirmedBy: string; approverSubject?: Subject; }
export interface ExecutionContext extends RequestContext { requestId: string; idempotencyKey?: string; actorId?: string; signal?: AbortSignal; onProgress?: (chunk: ProgressChunk) => void; }
export interface ExecutionRequest extends Omit<AuthorizationRequest, 'operation' | 'resource'> { operation?: Operation; resource?: ResourceRef; capability: string; input: unknown; actionToken?: string; confirmation?: Confirmation; idempotencyKey?: string; delegation?: DelegationGrant; signal?: AbortSignal; onProgress?: (chunk: ProgressChunk) => void; onBehalfOf?: { id: string; type: ActorType }; }
export interface Receipt {
  id: string;
  status: 'succeeded' | 'failed' | 'denied' | 'pending';
  actor: { id: string; type: ActorType };
  onBehalfOf?: { id: string; type: ActorType };
  delegationChain?: string[];
  approvedBy?: string;
  provenance?: string[];
  capability: string;
  /** Present on every newly written receipt. Optional so stored 0.2.x rows still type-check. */
  operation?: Operation;
  resourceRefs?: ResourceRef[];
  /** Omitted on some denied receipts when the input was never hashed. Never a raw payload. */
  inputHash?: string;
  decision: Decision;
  confirmation?: Confirmation;
  resultSummary?: unknown;
  reversibleBy?: string;
  reversedAt?: string;
  /** True when PII/content was scrubbed via scrubForResource while retaining hash-chain continuity. */
  scrubbed?: boolean;
  /** Monotonic sequence & SHA-256 tamper-evident hash chain fields (populated when hash-chaining is enabled). */
  seq?: number;
  prevHash?: string;
  eventHash?: string;
  /** Optional host cryptographic signature (e.g. Ed25519 / KMS / 21 CFR Part 11). */
  signature?: string;
  createdAt: string;
}
export interface DelegationGrant {
  id: string;
  from: Subject;
  to: Subject;
  capability: string;
  operations: Operation[];
  scope?: Scope;
  purpose?: string;
  obligations?: Obligation[];
  expiresAt: string;
  parentGrantId?: string;
  maxDepth?: number;
}
export interface ExecutionAdapter { capabilityId: string; invoke(input: unknown, context: ExecutionContext): Promise<unknown>; }
export interface ResourceAdapter { resourceId: string; read(request: { subject: Subject; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; context: RequestContext }): Promise<unknown[]>; }
export interface ReceiptQuery { requestId?: string; actorId?: string; capability?: string; status?: Receipt['status']; limit?: number; offset?: number; }
export interface ReceiptChainVerification { valid: boolean; checked: number; brokenAtSeq?: number; brokenReceiptId?: string; }
export interface ReceiptSink {
  append(receipt: Receipt): Promise<void>;
  /** Optional atomic chain+sign+append hook used by built-in sinks so signatures bind seq/prevHash/eventHash. */
  appendWithSigner?(receipt: Receipt, signer?: (receipt: Receipt) => string | Promise<string>): Promise<void>;
  all(): Receipt[];
  find?(query: ReceiptQuery): Receipt[];
  scrubForResource?(resourceId: string): Receipt[];
  verifyChain?(): ReceiptChainVerification;
}
export interface DeniedReceiptContext { operation: Operation; capability: string; actor: Receipt['actor']; reasonCode: string; subject?: Subject; }
export interface ResultSummaryContext { operation: Operation; capability: string; status: Receipt['status']; result: unknown; }
export type WriteDeniedReceipts = boolean | ((context: DeniedReceiptContext) => boolean);
export type ApproverPolicy = (context: { subject: Subject; approver: Subject; capability: Capability; input: unknown }) => boolean | Promise<boolean>;

const GENESIS_RECEIPT_HASH = '0'.repeat(64);
const DEFAULT_MAX_MEMORY_RECEIPTS = 10_000;

export function computeReceiptHash(receipt: Receipt, prevHash: string): string {
  const payload = {
    id: receipt.id,
    seq: receipt.seq ?? 0,
    status: receipt.status,
    actor: receipt.actor,
    onBehalfOf: receipt.onBehalfOf ?? null,
    delegationChain: receipt.delegationChain ?? null,
    approvedBy: receipt.approvedBy ?? null,
    provenance: receipt.provenance ?? null,
    capability: receipt.capability,
    operation: receipt.operation ?? null,
    resourceRefs: receipt.resourceRefs ?? null,
    inputHash: receipt.inputHash ?? null,
    decision: {
      requestId: receipt.decision.requestId,
      effect: receipt.decision.effect,
      reasonCode: receipt.decision.reasonCode,
      matchedPolicies: receipt.decision.matchedPolicies,
      obligations: receipt.decision.obligations,
      policyVersion: receipt.decision.policyVersion,
      expiresAt: receipt.decision.expiresAt ?? null,
    },
    reversibleBy: receipt.reversibleBy ?? null,
    createdAt: receipt.createdAt,
    prevHash,
  };
  return createHash('sha256').update(JSON.stringify(canonicalize(JSON.parse(JSON.stringify(payload))))).digest('hex');
}

export function verifyReceiptChain(
  receipts: readonly Receipt[],
  options: { expectedFirstPrevHash?: string; allowUnchained?: boolean } = {},
): ReceiptChainVerification {
  let prevHash = options.expectedFirstPrevHash ?? GENESIS_RECEIPT_HASH;
  let checked = 0;
  const hasAnyChained = receipts.some(r => Boolean(r.eventHash) || Boolean(r.prevHash));
  const strict = options.allowUnchained === false || hasAnyChained;
  for (const receipt of receipts) {
    if (!receipt.eventHash || !receipt.prevHash) {
      if (strict) {
        return { valid: false, checked, brokenAtSeq: receipt.seq, brokenReceiptId: receipt.id };
      }
      continue;
    }
    checked++;
    if (receipt.prevHash !== prevHash) {
      return { valid: false, checked, brokenAtSeq: receipt.seq, brokenReceiptId: receipt.id };
    }
    if (receipt.scrubbed) {
      // Scrubbed receipts retain their original eventHash tombstone so downstream chain links stay verifiable.
      if (receipt.eventHash.length !== 64 || !/^[0-9a-f]{64}$/i.test(receipt.eventHash)) {
        return { valid: false, checked, brokenAtSeq: receipt.seq, brokenReceiptId: receipt.id };
      }
      prevHash = receipt.eventHash;
      continue;
    }
    const expected = computeReceiptHash(receipt, prevHash);
    if (!hashesMatch(receipt.eventHash, expected)) {
      return { valid: false, checked, brokenAtSeq: receipt.seq, brokenReceiptId: receipt.id };
    }
    prevHash = receipt.eventHash;
  }
  return { valid: true, checked };
}

export class MemoryReceiptSink implements ReceiptSink {
  private readonly entries: Receipt[] = [];
  private readonly maxEntries: number;
  private readonly hashChain: boolean;
  private chainAnchorHash = GENESIS_RECEIPT_HASH;
  private lastHash = GENESIS_RECEIPT_HASH;
  private nextSeq = 0;

  constructor(options: { maxEntries?: number; hashChain?: boolean } = {}) {
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_MEMORY_RECEIPTS;
    this.hashChain = options.hashChain ?? true;
  }

  async appendWithSigner(receipt: Receipt, signer?: (receipt: Receipt) => string | Promise<string>): Promise<void> {
    const prevLastHash = this.lastHash;
    const prevNextSeq = this.nextSeq;
    let assignedChain = false;
    if (this.hashChain && !receipt.eventHash) {
      const seq = this.nextSeq + 1;
      const prevHash = this.lastHash;
      receipt.seq = seq;
      receipt.prevHash = prevHash;
      receipt.eventHash = computeReceiptHash(receipt, prevHash);
      assignedChain = true;
    }
    try {
      if (signer) {
        receipt.signature = await signer(receipt);
      }
      if (assignedChain) {
        this.nextSeq = receipt.seq!;
        this.lastHash = receipt.eventHash!;
      } else if (receipt.eventHash) {
        this.lastHash = receipt.eventHash;
        if (typeof receipt.seq === 'number' && receipt.seq > this.nextSeq) this.nextSeq = receipt.seq;
      }
      this.entries.push(receipt);
      if (this.maxEntries > 0 && this.entries.length > this.maxEntries) {
        const dropped = this.entries.splice(0, this.entries.length - this.maxEntries);
        const lastDropped = dropped[dropped.length - 1];
        if (lastDropped?.eventHash) this.chainAnchorHash = lastDropped.eventHash;
      }
    } catch (error) {
      this.lastHash = prevLastHash;
      this.nextSeq = prevNextSeq;
      throw error;
    }
  }

  async append(receipt: Receipt) {
    await this.appendWithSigner(receipt);
  }
  all() { return [...this.entries]; }
  find(query: ReceiptQuery) {
    const filtered = this.entries.filter(r =>
      (!query.requestId || r.decision.requestId === query.requestId)
      && (!query.actorId || r.actor.id === query.actorId)
      && (!query.capability || r.capability === query.capability)
      && (!query.status || r.status === query.status));
    if (query.offset !== undefined || query.limit !== undefined) {
      const start = Math.max(0, query.offset ?? 0);
      const end = query.limit !== undefined ? start + Math.max(0, query.limit) : undefined;
      return filtered.slice(start, end);
    }
    return filtered;
  }
  verifyChain(): ReceiptChainVerification {
    return verifyReceiptChain(this.entries, { expectedFirstPrevHash: this.chainAnchorHash });
  }
  /** Drop summaries and confirmation material from receipts that reference a resource id while keeping chain continuity. */
  scrubForResource(resourceId: string): Receipt[] {
    for (let i = 0; i < this.entries.length; i++) {
      const receipt = this.entries[i]!;
      if (receiptReferencesResource(receipt, resourceId)) this.entries[i] = stripReceiptContent(receipt);
    }
    return this.all();
  }
}

/**
 * Durable ReceiptSink backed by GrantboundPersistence with an in-memory bounded mirror
 * and SHA-256 tamper-evident hash chaining. Automatically wired by Grantbound when
 * `options.persistence` is provided without a custom `options.receipts`.
 */
export class PersistentReceiptSink implements ReceiptSink {
  private readonly mirror: Receipt[] = [];
  private readonly seen = new Set<string>();
  private readonly maxMirrorEntries: number;
  private readonly hashChain: boolean;
  private chainAnchorHash = GENESIS_RECEIPT_HASH;
  private lastHash = GENESIS_RECEIPT_HASH;
  private nextSeq = 0;
  private appendChain: Promise<void> = Promise.resolve();

  constructor(
    private readonly persistence: GrantboundPersistence,
    options: { maxMirrorEntries?: number; hashChain?: boolean } = {},
  ) {
    this.maxMirrorEntries = options.maxMirrorEntries ?? DEFAULT_MAX_MEMORY_RECEIPTS;
    this.hashChain = options.hashChain ?? true;
  }

  async hydrate(): Promise<void> {
    const existing = await this.persistence.receipts({ limit: this.maxMirrorEntries });
    // persistence.receipts() returns newest-first; restore deterministic chronological order in mirror
    const chronological = [...existing].reverse().sort((a, b) => {
      if (typeof a.seq === 'number' && typeof b.seq === 'number' && a.seq !== b.seq) return a.seq - b.seq;
      return a.createdAt.localeCompare(b.createdAt);
    });
    this.mirror.length = 0;
    this.seen.clear();
    this.chainAnchorHash = GENESIS_RECEIPT_HASH;
    this.lastHash = GENESIS_RECEIPT_HASH;
    this.nextSeq = 0;
    for (const r of chronological) {
      if (this.seen.has(r.id)) continue;
      this.seen.add(r.id);
      this.mirror.push(r);
      if (r.eventHash) this.lastHash = r.eventHash;
      if (typeof r.seq === 'number' && r.seq > this.nextSeq) this.nextSeq = r.seq;
    }
    if (this.mirror.length > 0 && this.mirror[0]?.prevHash) {
      this.chainAnchorHash = this.mirror[0].prevHash;
    }
    if (this.maxMirrorEntries > 0 && this.mirror.length > this.maxMirrorEntries) {
      const dropped = this.mirror.splice(0, this.mirror.length - this.maxMirrorEntries);
      for (const r of dropped) this.seen.delete(r.id);
      const lastDropped = dropped[dropped.length - 1];
      if (lastDropped?.eventHash) this.chainAnchorHash = lastDropped.eventHash;
    }
  }

  async appendWithSigner(receipt: Receipt, signer?: (receipt: Receipt) => string | Promise<string>): Promise<void> {
    const isSeqConflictOrBusy = (err: unknown): boolean => {
      const msg = err instanceof Error ? err.message : String(err);
      return /UNIQUE constraint failed:.*gb_receipts\.seq|gb_receipts_seq_unique|SQLITE_BUSY|database is locked/i.test(msg);
    };

    const refreshChainHead = async (): Promise<void> => {
      const recent = await this.persistence.receipts({ limit: 25 });
      let maxSeq = this.nextSeq;
      let headHash = this.lastHash;
      for (const r of recent) {
        if (typeof r.seq === 'number' && r.seq > maxSeq) {
          maxSeq = r.seq;
          if (r.eventHash) headHash = r.eventHash;
        }
      }
      this.nextSeq = maxSeq;
      this.lastHash = headHash;
    };

    const task = this.appendChain.then(async () => {
      const prevLastHash = this.lastHash;
      const prevNextSeq = this.nextSeq;
      const shouldAssignChain = this.hashChain && !receipt.eventHash;
      const maxAttempts = shouldAssignChain ? 12 : 1;

      try {
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          if (shouldAssignChain) {
            const seq = this.nextSeq + 1;
            const prevHash = this.lastHash;
            receipt.seq = seq;
            receipt.prevHash = prevHash;
            receipt.eventHash = computeReceiptHash(receipt, prevHash);
          }
          if (signer) {
            receipt.signature = await signer(receipt);
          }
          try {
            await this.persistence.appendReceipt(receipt);
            break;
          } catch (error) {
            if (shouldAssignChain && attempt < maxAttempts && isSeqConflictOrBusy(error)) {
              await new Promise(r => setTimeout(r, 5 + Math.floor(Math.random() * 20)));
              await refreshChainHead();
              continue;
            }
            throw error;
          }
        }
        if (shouldAssignChain) {
          this.nextSeq = receipt.seq!;
          this.lastHash = receipt.eventHash!;
        } else if (receipt.eventHash) {
          this.lastHash = receipt.eventHash;
          if (typeof receipt.seq === 'number' && receipt.seq > this.nextSeq) this.nextSeq = receipt.seq;
        }
        if (!this.seen.has(receipt.id)) {
          this.seen.add(receipt.id);
          this.mirror.push(receipt);
          if (this.maxMirrorEntries > 0 && this.mirror.length > this.maxMirrorEntries) {
            const dropped = this.mirror.splice(0, this.mirror.length - this.maxMirrorEntries);
            for (const r of dropped) this.seen.delete(r.id);
            const lastDropped = dropped[dropped.length - 1];
            if (lastDropped?.eventHash) this.chainAnchorHash = lastDropped.eventHash;
          }
        }
      } catch (error) {
        this.lastHash = prevLastHash;
        this.nextSeq = prevNextSeq;
        throw error;
      }
    });
    // Ensure queue continues even after a rejected write
    this.appendChain = task.catch(() => {});
    return task;
  }

  async append(receipt: Receipt): Promise<void> {
    await this.appendWithSigner(receipt);
  }

  all(): Receipt[] { return [...this.mirror]; }

  find(query: ReceiptQuery): Receipt[] {
    const filtered = this.mirror.filter(r =>
      (!query.requestId || r.decision.requestId === query.requestId)
      && (!query.actorId || r.actor.id === query.actorId)
      && (!query.capability || r.capability === query.capability)
      && (!query.status || r.status === query.status));
    if (query.offset !== undefined || query.limit !== undefined) {
      const start = Math.max(0, query.offset ?? 0);
      const end = query.limit !== undefined ? start + Math.max(0, query.limit) : undefined;
      return filtered.slice(start, end);
    }
    return filtered;
  }

  verifyChain(): ReceiptChainVerification {
    return verifyReceiptChain(this.mirror, { expectedFirstPrevHash: this.chainAnchorHash });
  }

  scrubForResource(resourceId: string, track?: (promise: Promise<unknown>, label: string) => void): Receipt[] {
    for (let i = 0; i < this.mirror.length; i++) {
      const receipt = this.mirror[i]!;
      if (receiptReferencesResource(receipt, resourceId)) this.mirror[i] = stripReceiptContent(receipt);
    }
    const p = this.persistence.scrubReceiptsForResource(resourceId);
    if (track) {
      track(p, 'scrubReceiptsForResource');
    } else {
      void p.catch(error => {
        console.error('Grantbound persistence scrubReceiptsForResource failed', error);
      });
    }
    return this.all();
  }
}

const FORBIDDEN_PATH_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SCHEMA_DEPTH = 32;
const MAX_SUBSET_STATES = 4096;
const GB_TAG_KEY = '__gb_tag__';

function codePointCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function canonicalize(value: unknown, seen = new Set<object>()): unknown {
  if (value === null) return null;
  if (value === undefined) return { [GB_TAG_KEY]: 'Undefined' };
  if (typeof value === 'bigint') return { [GB_TAG_KEY]: 'BigInt', v: value.toString() };
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return { [GB_TAG_KEY]: 'Number', v: Object.is(value, -0) ? '-0' : String(value) };
    return value;
  }
  if (typeof value !== 'object') return value;

  if (seen.has(value)) throw new Error('GB_CIRCULAR_INPUT');
  seen.add(value);
  try {
    if (value instanceof Date) {
      return { [GB_TAG_KEY]: 'Date', v: Number.isNaN(value.getTime()) ? 'Invalid Date' : value.toISOString() };
    }
    if (value instanceof RegExp) {
      return { [GB_TAG_KEY]: 'RegExp', s: value.source, f: value.flags };
    }
    if (value instanceof Uint8Array) {
      return { [GB_TAG_KEY]: 'Uint8Array', v: Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64') };
    }
    if (value instanceof Map) {
      return {
        [GB_TAG_KEY]: 'Map',
        v: Array.from(value.entries(), ([k, v]) => [canonicalize(k, seen), canonicalize(v, seen)]),
      };
    }
    if (value instanceof Set) {
      return {
        [GB_TAG_KEY]: 'Set',
        v: Array.from(value.values(), item => canonicalize(item, seen)),
      };
    }
    if (Array.isArray(value)) return value.map(item => canonicalize(item, seen));

    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(codePointCompare);
    const entries: Array<[string, unknown]> = keys.map(k => [k, canonicalize(record[k], seen)]);
    if (Object.hasOwn(record, GB_TAG_KEY)) {
      return { [GB_TAG_KEY]: 'Object', v: entries };
    }
    return Object.fromEntries(entries);
  } finally {
    seen.delete(value);
  }
}
function digest(payload: string, confirmationKey?: string): string {
  if (confirmationKey) return createHmac('sha256', confirmationKey).update(payload).digest('hex');
  return createHash('sha256').update(payload).digest('hex');
}
function hash(value: unknown, confirmationKey?: string): string {
  return digest(JSON.stringify(canonicalize(value)), confirmationKey);
}
function matchesScope(required: Scope | undefined, actual: Scope | undefined): boolean {
  return !required || (!!actual && Object.entries(required).every(([key, value]) => {
    if (!Object.hasOwn(actual, key)) return false;
    const got = actual[key];
    if (Array.isArray(value) && Array.isArray(got)) {
      return got.length === value.length && got.every((v, idx) => v === value[idx]);
    }
    return got === value;
  }));
}
function matchesPrincipal(selector: PrincipalSelector, subject: Subject): boolean {
  if ('any' in selector) return selector.any === true;
  if ('id' in selector) return selector.id === subject.id;
  if ('ids' in selector) return Array.isArray(selector.ids) && selector.ids.includes(subject.id);
  if ('type' in selector) return selector.type === subject.type;
  if ('roles' in selector) {
    if (!Array.isArray(selector.roles) || selector.roles.length === 0) return false;
    const subjectRole = typeof subject.attributes.role === 'string' ? subject.attributes.role : undefined;
    const subjectRoles = Array.isArray(subject.attributes.roles) ? subject.attributes.roles : [];
    return selector.roles.some(r => typeof r === 'string' && r.length > 0 && (subjectRole === r || subjectRoles.includes(r)));
  }
  if (typeof selector.role !== 'string' || selector.role.length === 0) return false;
  if (subject.attributes.role === selector.role) return true;
  return Array.isArray(subject.attributes.roles) && subject.attributes.roles.includes(selector.role);
}
function isPlainDataObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value) || value instanceof Date || value instanceof RegExp || value instanceof Uint8Array || value instanceof Map || value instanceof Set) {
    return false;
  }
  return true;
}
export function redactValue(value: unknown, paths: string[], seen = new WeakSet<object>()): unknown {
  if (!value || typeof value !== 'object' || paths.length === 0) return value;
  if (seen.has(value)) return value;
  if (Array.isArray(value)) {
    seen.add(value);
    try {
      return value.map(item => redactValue(item, paths, seen));
    } finally {
      seen.delete(value);
    }
  }
  if (!isPlainDataObject(value)) return value;
  seen.add(value);
  try {
    const output: Record<string, unknown> = { ...value };
    for (const path of paths) {
      const [head, ...tail] = path.split('.');
      if (!head || FORBIDDEN_PATH_KEYS.has(head)) continue;
      if (!Object.hasOwn(output, head)) continue;
      if (tail.length === 0) delete output[head];
      else output[head] = redactPath(output[head], tail, seen);
    }
    return output;
  } finally {
    seen.delete(value);
  }
}
function redactPath(value: unknown, path: string[], seen = new WeakSet<object>()): unknown {
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return value;
  if (Array.isArray(value)) {
    seen.add(value);
    try {
      return value.map(item => redactPath(item, path, seen));
    } finally {
      seen.delete(value);
    }
  }
  if (!isPlainDataObject(value)) return value;
  seen.add(value);
  try {
    const output: Record<string, unknown> = { ...value };
    const [head, ...tail] = path;
    if (head && !FORBIDDEN_PATH_KEYS.has(head) && Object.hasOwn(output, head)) {
      if (!tail.length) delete output[head];
      else output[head] = redactPath(output[head], tail, seen);
    }
    return output;
  } finally {
    seen.delete(value);
  }
}
const SENSITIVITY_RANK: Record<Sensitivity, number> = {
  public: 0,
  personal: 1,
  confidential: 2,
  restricted: 3,
};

type GlobToken = { kind: 'dstar' } | { kind: 'star' } | { kind: 'lit'; ch: string };
const globTokenCache = new Map<string, GlobToken[]>();

function tokenizeGlob(pattern: string): GlobToken[] {
  const cached = globTokenCache.get(pattern);
  if (cached) return cached;
  const tokens: GlobToken[] = [];
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === '*') {
      let stars = 1;
      while (i + 1 < pattern.length && pattern[i + 1] === '*') {
        stars++;
        i++;
      }
      const next: GlobToken = stars >= 2 ? { kind: 'dstar' } : { kind: 'star' };
      const prev = tokens[tokens.length - 1];
      if (prev?.kind === 'dstar') continue;
      if (prev?.kind === 'star' && next.kind === 'dstar') {
        tokens[tokens.length - 1] = next;
        continue;
      }
      if (prev?.kind === 'star' && next.kind === 'star') continue;
      tokens.push(next);
    } else {
      tokens.push({ kind: 'lit', ch: pattern[i]! });
    }
  }
  if (globTokenCache.size >= 512) globTokenCache.clear();
  globTokenCache.set(pattern, tokens);
  return tokens;
}

export function matchesResourcePattern(pattern: string, resourceId: string): boolean {
  if (pattern === resourceId || pattern === '**') return true;
  if (!pattern.includes('*')) return false;
  if (pattern === '*') return !resourceId.includes('/');
  const tokens = tokenizeGlob(pattern);
  const rLen = resourceId.length;
  let prev = new Uint8Array(rLen + 1);
  let curr = new Uint8Array(rLen + 1);
  prev[0] = 1;

  for (const token of tokens) {
    curr.fill(0);
    if (token.kind === 'dstar') {
      let seen = 0;
      for (let j = 0; j <= rLen; j++) {
        if (prev[j]) seen = 1;
        curr[j] = seen;
      }
    } else if (token.kind === 'star') {
      let seen = 0;
      for (let j = 0; j <= rLen; j++) {
        if (prev[j]) seen = 1;
        curr[j] = seen;
        if (j < rLen && resourceId[j] === '/') seen = 0;
      }
    } else {
      for (let j = 0; j < rLen; j++) {
        if (prev[j] && resourceId[j] === token.ch) curr[j + 1] = 1;
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }
  return prev[rLen] === 1;
}

/**
 * Returns true iff every resource id matched by `childPattern` is also matched by `parentPattern`.
 * Uses exact NFA bitmask inclusion over glob tokens to prevent wildcard escalation (including `*` -> `**`).
 */
export function isPatternSubsetOf(parentPattern: string, childPattern: string): boolean {
  if (parentPattern === childPattern || parentPattern === '**') return true;
  if (childPattern === '**') return false;
  if (!parentPattern.includes('*')) return childPattern === parentPattern;
  if (!childPattern.includes('*')) return matchesResourcePattern(parentPattern, childPattern);

  const pTokens = tokenizeGlob(parentPattern);
  const cTokens = tokenizeGlob(childPattern);
  const pLen = pTokens.length;
  const acceptBit = 1n << BigInt(pLen);

  // Build representative alphabet: every literal char in parent + '/' + a fresh non-'/' sentinel char
  const parentChars = new Set<string>();
  for (const t of pTokens) if (t.kind === 'lit') parentChars.add(t.ch);
  let otherChar = '\u0000';
  while (parentChars.has(otherChar) || otherChar === '/') {
    otherChar = String.fromCharCode(otherChar.charCodeAt(0) + 1);
  }
  const nonSlashAlphabet: string[] = [otherChar];
  for (const ch of parentChars) if (ch !== '/') nonSlashAlphabet.push(ch);
  const fullAlphabet: string[] = [...nonSlashAlphabet, '/'];

  const epsClosure = (mask: bigint): bigint => {
    let cur = mask;
    for (let i = 0; i < pLen; i++) {
      const bit = 1n << BigInt(i);
      if ((cur & bit) !== 0n) {
        const tok = pTokens[i]!;
        if (tok.kind === 'star' || tok.kind === 'dstar') {
          cur |= 1n << BigInt(i + 1);
        }
      }
    }
    return cur;
  };

  const stepParent = (mask: bigint, ch: string): bigint => {
    let next = 0n;
    for (let i = 0; i < pLen; i++) {
      const bit = 1n << BigInt(i);
      if ((mask & bit) === 0n) continue;
      const tok = pTokens[i]!;
      if (tok.kind === 'dstar') {
        next |= bit;
      } else if (tok.kind === 'star') {
        if (ch !== '/') next |= bit;
      } else if (tok.ch === ch) {
        next |= 1n << BigInt(i + 1);
      }
    }
    return epsClosure(next);
  };

  const startMask = epsClosure(1n);
  const visited = new Set<string>();
  const queue: Array<[number, bigint]> = [[0, startMask]];
  visited.add(`0:${startMask.toString(16)}`);

  let head = 0;
  while (head < queue.length) {
    if (visited.size > MAX_SUBSET_STATES) return false; // fail closed on adversarial patterns
    const [cIdx, mask] = queue[head++]!;
    if (cIdx === cTokens.length) {
      if ((mask & acceptBit) === 0n) return false;
      continue;
    }
    const cTok = cTokens[cIdx]!;
    const enqueue = (nextIdx: number, nextMask: bigint) => {
      const key = `${nextIdx}:${nextMask.toString(16)}`;
      if (!visited.has(key)) {
        visited.add(key);
        queue.push([nextIdx, nextMask]);
      }
    };
    if (cTok.kind === 'lit') {
      enqueue(cIdx + 1, stepParent(mask, cTok.ch));
    } else if (cTok.kind === 'star') {
      enqueue(cIdx + 1, mask);
      for (const ch of nonSlashAlphabet) enqueue(cIdx, stepParent(mask, ch));
    } else {
      enqueue(cIdx + 1, mask);
      for (const ch of fullAlphabet) enqueue(cIdx, stepParent(mask, ch));
    }
  }
  return true;
}

function getByPath(root: unknown, path: string): unknown {
  const parts = path.split('.');
  let current: unknown = root;
  for (const part of parts) {
    if (!part || FORBIDDEN_PATH_KEYS.has(part)) return undefined;
    if (current == null || typeof current !== 'object') return undefined;
    if (!Object.hasOwn(current, part)) return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

const MAX_SAFE_REGEX_LENGTH = 256;
const safeRegexCache = new Map<string, RegExp | null>();

/**
 * Stack-based static check that rejects regex constructs prone to catastrophic backtracking (ReDoS):
 * backreferences, lookbehinds, nested or quantified lookaheads, and quantified groups containing
 * inner quantifiers or alternations.
 */
const MAX_BOUNDED_QUANTIFIER = 1000;
const MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS = 3;

export function isSafeRegexPattern(pattern: string): boolean {
  if (!pattern || pattern.length > MAX_SAFE_REGEX_LENGTH) return false;
  if (/\\[1-9]|\\k<|\(\?<[=!]/.test(pattern)) return false;

  const groupStack: Array<{ hasQuantifier: boolean; hasAlternation: boolean; isLookahead: boolean }> = [];
  let inCharClass = false;
  let consecutiveQuantifier = false;
  let unboundedQuantifierCount = 0;
  let prevAtomSignature = '';
  let prevAtomQuantified = false;
  let currentAtomSignature = '';

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      const nextCh = pattern[i + 1] ?? '';
      currentAtomSignature = `\\${nextCh}`;
      i++; // skip escaped char
      consecutiveQuantifier = false;
      continue;
    }
    if (inCharClass) {
      currentAtomSignature += ch;
      if (ch === ']') inCharClass = false;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      currentAtomSignature = '[';
      consecutiveQuantifier = false;
      continue;
    }
    if (ch === '(') {
      const isLookahead = pattern[i + 1] === '?' && (pattern[i + 2] === '=' || pattern[i + 2] === '!');
      // Reject nested lookaheads inside another lookahead
      if (isLookahead && groupStack.some(g => g.isLookahead)) return false;
      groupStack.push({ hasQuantifier: false, hasAlternation: false, isLookahead });
      consecutiveQuantifier = false;
      prevAtomQuantified = false;
      prevAtomSignature = '';
      currentAtomSignature = '(';
      continue;
    }
    if (ch === '|') {
      const top = groupStack[groupStack.length - 1];
      if (top) top.hasAlternation = true;
      consecutiveQuantifier = false;
      prevAtomQuantified = false;
      prevAtomSignature = '';
      currentAtomSignature = '';
      continue;
    }
    if (ch === ')') {
      const popped = groupStack.pop();
      const next = pattern[i + 1];
      const quantified = next === '+' || next === '*' || next === '{';
      if (popped && quantified && (popped.isLookahead || popped.hasQuantifier || popped.hasAlternation)) {
        return false;
      }
      if (popped) {
        const parent = groupStack[groupStack.length - 1];
        if (parent) {
          if (popped.hasQuantifier || quantified) parent.hasQuantifier = true;
          if (popped.hasAlternation) parent.hasAlternation = true;
          if (popped.isLookahead) parent.hasQuantifier = true;
        }
      }
      consecutiveQuantifier = false;
      prevAtomQuantified = false;
      prevAtomSignature = '';
      currentAtomSignature = ')';
      continue;
    }
    if (ch === '+' || ch === '*' || ch === '{') {
      // Reject direct nested quantifiers like a++ or a*+ (allow lazy ? modifier)
      if (consecutiveQuantifier) return false;
      let isUnbounded = ch === '+' || ch === '*';
      if (ch === '{') {
        const closeIdx = pattern.indexOf('}', i + 1);
        if (closeIdx === -1) return false;
        const body = pattern.slice(i + 1, closeIdx);
        if (!/^\d+(?:,\d*)?$/.test(body)) return false;
        const [minRaw, maxRaw] = body.split(',');
        const minVal = Number(minRaw);
        const maxVal = maxRaw === undefined ? minVal : maxRaw === '' ? Number.POSITIVE_INFINITY : Number(maxRaw);
        if (!Number.isFinite(minVal) || minVal > MAX_BOUNDED_QUANTIFIER) return false;
        if (maxRaw !== undefined && maxRaw !== '' && (!Number.isFinite(maxVal) || maxVal > MAX_BOUNDED_QUANTIFIER || maxVal < minVal)) {
          return false;
        }
        if (maxRaw === '') isUnbounded = true;
        i = closeIdx;
      }
      if (isUnbounded) {
        unboundedQuantifierCount++;
        // Reject adjacent identical/wildcard unbounded quantifiers (e.g. a+a+, .*.*, \w+\w+)
        if (
          prevAtomQuantified
          && (currentAtomSignature === prevAtomSignature || currentAtomSignature === '.' || prevAtomSignature === '.')
        ) {
          return false;
        }
        if (unboundedQuantifierCount > MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS && prevAtomQuantified) {
          return false;
        }
        prevAtomQuantified = true;
        prevAtomSignature = currentAtomSignature;
      }
      const top = groupStack[groupStack.length - 1];
      if (top) top.hasQuantifier = true;
      consecutiveQuantifier = true;
      continue;
    }
    if (ch === '?') {
      consecutiveQuantifier = false;
      continue;
    }
    // Non-quantified literal or anchor separates adjacent quantifiers
    if (prevAtomQuantified && currentAtomSignature !== '' && pattern[i + 1] !== '+' && pattern[i + 1] !== '*' && pattern[i + 1] !== '{') {
      prevAtomQuantified = false;
      prevAtomSignature = '';
    }
    currentAtomSignature = ch;
    consecutiveQuantifier = false;
  }

  try {
    new RegExp(pattern);
    return true;
  } catch {
    return false;
  }
}

function compileSafeRegex(pattern: string): RegExp | null {
  if (safeRegexCache.has(pattern)) return safeRegexCache.get(pattern)!;
  let compiled: RegExp | null = null;
  if (isSafeRegexPattern(pattern)) {
    try {
      compiled = new RegExp(pattern);
    } catch {
      compiled = null;
    }
  }
  if (safeRegexCache.size >= 256) safeRegexCache.clear();
  safeRegexCache.set(pattern, compiled);
  return compiled;
}

export function evaluateDeclarativeCondition(condition: DeclarativeCondition, request: AuthorizationRequest): boolean {
  const root: Record<string, unknown> = {
    input: request.proposedInput,
    proposedInput: request.proposedInput,
    context: request.context,
    scope: request.scope,
    subject: request.subject,
    resource: request.resource,
    purpose: request.purpose,
    operation: request.operation,
  };
  const actual = getByPath(root, condition.field);
  switch (condition.op) {
    case 'eq': return actual === condition.value;
    case 'neq': return actual !== undefined && actual !== condition.value;
    case 'prefix': return typeof actual === 'string' && typeof condition.value === 'string' && actual.startsWith(condition.value);
    case 'in': return Array.isArray(condition.value) && condition.value.includes(actual);
    case 'not_in': return actual !== undefined && Array.isArray(condition.value) && !condition.value.includes(actual);
    case 'regex': {
      if (typeof actual !== 'string' || typeof condition.value !== 'string') return false;
      const re = compileSafeRegex(condition.value);
      return re ? re.test(actual) : false;
    }
    case 'lte': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual <= condition.value;
    case 'gte': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual >= condition.value;
    case 'lt': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual < condition.value;
    case 'gt': return typeof actual === 'number' && Number.isFinite(actual) && typeof condition.value === 'number' && Number.isFinite(condition.value) && actual > condition.value;
    case 'contains':
      if (Array.isArray(actual)) return actual.includes(condition.value);
      if (typeof actual === 'string' && typeof condition.value === 'string') return actual.includes(condition.value);
      return false;
    case 'absent':
      if (condition.value !== undefined) {
        if (actual === undefined || actual === null) return true;
        return Array.isArray(actual) ? !actual.includes(condition.value) : false;
      }
      return actual === undefined || actual === null;
    case 'present':
      if (condition.value !== undefined) {
        return Array.isArray(actual) && actual.includes(condition.value);
      }
      return actual !== undefined && actual !== null;
    default: return false;
  }
}

function evaluateCondition(condition: Condition, request: AuthorizationRequest): boolean {
  if (typeof condition === 'function') return condition(request);
  return evaluateDeclarativeCondition(condition, request);
}

const FORMAT_VALIDATORS: Record<string, (v: string) => boolean> = {
  email: v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v),
  uuid: v => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v),
  uri: v => { try { new URL(v); return true; } catch { return false; } },
  'date-time': v => /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(v) && Number.isFinite(Date.parse(v)),
};

export function validateSchema(value: unknown, schema: JsonSchema, path = '$', depth = 0): string[] {
  if (depth > MAX_SCHEMA_DEPTH) return [`${path}: max schema depth exceeded`];
  const errors: string[] = [];
  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf as JsonSchema[]) {
      errors.push(...validateSchema(value, sub, path, depth + 1));
    }
  }
  if (schema.not && typeof schema.not === 'object') {
    if (validateSchema(value, schema.not as JsonSchema, path, depth + 1).length === 0) {
      errors.push(`${path}: must not match negated schema`);
    }
  }
  if (Array.isArray(schema.oneOf)) {
    const matches = (schema.oneOf as JsonSchema[]).filter(sub => validateSchema(value, sub, path, depth + 1).length === 0).length;
    if (matches !== 1) errors.push(`${path}: must match exactly one schema in oneOf`);
  }
  if (Array.isArray(schema.anyOf)) {
    const matches = (schema.anyOf as JsonSchema[]).some(sub => validateSchema(value, sub, path, depth + 1).length === 0);
    if (!matches) errors.push(`${path}: must match at least one schema in anyOf`);
  }
  if (Object.hasOwn(schema, 'const')) {
    try {
      if (JSON.stringify(canonicalize(value)) !== JSON.stringify(canonicalize(schema.const))) {
        errors.push(`${path}: value does not match const`);
      }
    } catch {
      if (value !== schema.const) errors.push(`${path}: value does not match const`);
    }
  }
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${path}: value not in enum`);
  }
  const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
  const checkSingleType = (t: string): boolean => {
    if (t === 'number') return actual === 'number' && Number.isFinite(value as number);
    if (t === 'integer') return actual === 'number' && Number.isInteger(value);
    return t === actual;
  };
  if (Array.isArray(schema.type)) {
    const allowedTypes = schema.type.filter((t): t is string => typeof t === 'string');
    if (allowedTypes.length > 0 && !allowedTypes.some(checkSingleType)) {
      errors.push(`${path}: expected one of [${allowedTypes.join(', ')}], got ${actual}`);
    }
  } else if (typeof schema.type === 'string') {
    if (schema.type === 'number') {
      if (actual !== 'number' || !Number.isFinite(value as number)) {
        errors.push(`${path}: expected finite number, got ${actual === 'number' ? String(value) : actual}`);
      }
    } else if (schema.type === 'integer') {
      if (actual !== 'number' || !Number.isInteger(value)) {
        errors.push(`${path}: expected integer, got ${actual}`);
      }
    } else if (schema.type !== actual) {
      errors.push(`${path}: expected ${schema.type}, got ${actual}`);
    }
  }
  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) errors.push(`${path}: minLength ${schema.minLength}`);
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) errors.push(`${path}: maxLength ${schema.maxLength}`);
    if (typeof schema.pattern === 'string') {
      const re = compileSafeRegex(schema.pattern);
      if (!re) errors.push(`${path}: invalid pattern`);
      else if (!re.test(value)) errors.push(`${path}: pattern mismatch`);
    }
    if (typeof schema.format === 'string' && FORMAT_VALIDATORS[schema.format]) {
      if (!FORMAT_VALIDATORS[schema.format]!(value)) errors.push(`${path}: invalid format ${schema.format}`);
    }
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (typeof schema.minimum === 'number' && value < schema.minimum) errors.push(`${path}: minimum ${schema.minimum}`);
    if (typeof schema.maximum === 'number' && value > schema.maximum) errors.push(`${path}: maximum ${schema.maximum}`);
    if (typeof schema.exclusiveMinimum === 'number' && value <= schema.exclusiveMinimum) errors.push(`${path}: exclusiveMinimum ${schema.exclusiveMinimum}`);
    if (typeof schema.exclusiveMaximum === 'number' && value >= schema.exclusiveMaximum) errors.push(`${path}: exclusiveMaximum ${schema.exclusiveMaximum}`);
    if (typeof schema.multipleOf === 'number' && schema.multipleOf > 0) {
      const rem = Math.abs(value % schema.multipleOf);
      const eps = 1e-9;
      if (rem > eps && Math.abs(rem - schema.multipleOf) > eps) errors.push(`${path}: multipleOf ${schema.multipleOf}`);
    }
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const keys = Object.keys(value as Record<string, unknown>);
    if (typeof schema.minProperties === 'number' && keys.length < schema.minProperties) errors.push(`${path}: minProperties ${schema.minProperties}`);
    if (typeof schema.maxProperties === 'number' && keys.length > schema.maxProperties) errors.push(`${path}: maxProperties ${schema.maxProperties}`);
    if (Array.isArray(schema.required)) {
      for (const key of schema.required as string[]) {
        if (!Object.hasOwn(value as object, key)) errors.push(`${path}.${key}: required`);
      }
    }
    const props = (schema.properties && typeof schema.properties === 'object' ? schema.properties : {}) as Record<string, JsonSchema>;
    for (const [key, child] of Object.entries(props)) {
      if (Object.hasOwn(value as object, key)) errors.push(...validateSchema((value as Record<string, unknown>)[key], child, `${path}.${key}`, depth + 1));
    }
    if (schema.additionalProperties === false) {
      for (const key of keys) {
        if (!Object.hasOwn(props, key)) errors.push(`${path}.${key}: additional property not allowed`);
      }
    } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      const extraSchema = schema.additionalProperties as JsonSchema;
      for (const key of keys) {
        if (!Object.hasOwn(props, key)) {
          errors.push(...validateSchema((value as Record<string, unknown>)[key], extraSchema, `${path}.${key}`, depth + 1));
        }
      }
    }
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) errors.push(`${path}: minItems ${schema.minItems}`);
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) errors.push(`${path}: maxItems ${schema.maxItems}`);
    if (schema.uniqueItems === true) {
      const seenItems = new Set<string>();
      for (let i = 0; i < value.length; i++) {
        const sig = JSON.stringify(canonicalize(value[i]));
        if (seenItems.has(sig)) {
          errors.push(`${path}[${i}]: duplicate item not allowed`);
          break;
        }
        seenItems.add(sig);
      }
    }
    if (schema.items && typeof schema.items === 'object') {
      value.forEach((item, i) => errors.push(...validateSchema(item, schema.items as JsonSchema, `${path}[${i}]`, depth + 1)));
    }
  }
  return errors;
}
function obligationsOf(policies: Policy[]): Obligation[] { return policies.flatMap(policy => policy.obligations ?? []); }
function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}
function receiptActor(subject: Subject | undefined): Receipt['actor'] {
  if (!subject || !subject.authenticated) return { ...ANONYMOUS_ACTOR };
  return { id: subject.id, type: subject.type };
}
function isKnownOperation(value: string): value is Operation {
  return (OPERATIONS as readonly string[]).includes(value);
}

export function pickIdsAndCounts(result: unknown): unknown | undefined {
  if (result == null) return undefined;
  if (Array.isArray(result)) {
    const ids = result.flatMap(item => {
      if (typeof item === 'string' || typeof item === 'number') return [item];
      const record = asRecord(item);
      if (typeof record?.id === 'string' || typeof record?.id === 'number') return [record.id];
      return [];
    });
    return ids.length ? { count: result.length, ids } : { count: result.length };
  }
  const record = asRecord(result);
  if (!record) return undefined;
  const output: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'id' || key.endsWith('Id')) {
      if (typeof value === 'string' || typeof value === 'number') output[key] = value;
    } else if (key === 'ids' || key.endsWith('Ids')) {
      if (Array.isArray(value)) {
        const ids = value.filter((item): item is string | number => typeof item === 'string' || typeof item === 'number');
        if (ids.length) output[key] = ids;
      }
    } else if (key === 'count' || key === 'length' || key.endsWith('Count')) {
      if (typeof value === 'number') output[key] = value;
    }
  }
  return Object.keys(output).length ? output : undefined;
}

export function defaultSummarizeResult(context: ResultSummaryContext): unknown | undefined {
  if (context.operation === 'delete') return undefined;
  return pickIdsAndCounts(context.result);
}

export function receiptReferencesResource(receipt: Receipt, resourceId: string): boolean {
  if (receipt.capability === resourceId) return true;
  return (receipt.resourceRefs ?? []).some(ref => ref.id === resourceId);
}

/** Keep audit identity and hash-chain tombstones; drop summaries and confirmation material after a hard delete. */
export function stripReceiptContent(receipt: Receipt): Receipt {
  return {
    id: receipt.id,
    status: receipt.status,
    actor: receipt.actor,
    capability: receipt.capability,
    operation: receipt.operation,
    resourceRefs: receipt.resourceRefs,
    decision: receipt.decision,
    ...(receipt.seq !== undefined ? { seq: receipt.seq } : {}),
    ...(receipt.prevHash !== undefined ? { prevHash: receipt.prevHash } : {}),
    ...(receipt.eventHash !== undefined ? { eventHash: receipt.eventHash, scrubbed: true } : {}),
    ...(receipt.signature !== undefined ? { signature: receipt.signature } : {}),
    createdAt: receipt.createdAt,
  };
}

export function scrubReceiptsForResource(receipts: Receipt[], resourceId: string): Receipt[] {
  return receipts.map(receipt => receiptReferencesResource(receipt, resourceId) ? stripReceiptContent(receipt) : receipt);
}

function resourceRefsFor(operation: Operation, capabilityId: string, input: unknown): ResourceRef[] {
  switch (operation) {
    case 'move': {
      const body = asRecord(input);
      if (typeof body?.id === 'string' && typeof body.toType === 'string') return [{ id: body.id }, { id: body.toType }];
      return [{ id: capabilityId }];
    }
    case 'update':
    case 'delete': {
      const body = asRecord(input);
      if (typeof body?.id === 'string') return [{ id: body.id }];
      return [{ id: capabilityId }];
    }
    case 'discover':
    case 'inspect':
    case 'read':
    case 'create':
    case 'execute':
    case 'share':
    case 'delegate':
      return [{ id: capabilityId }];
    default: {
      const _exhaustive: never = operation;
      return _exhaustive;
    }
  }
}

const MAX_PREPARED_ENTRIES = 2048;
const MAX_CONSUMED_PREPARED = 4096;
const MAX_IDEMPOTENCY_ENTRIES = 4096;
const MAX_RATE_LIMIT_KEYS = 4096;
const MAX_BUDGET_KEYS = 4096;
const DEFAULT_PREPARED_TTL_MS = 15 * 60_000;

interface PreparedEntry {
  decision: Decision;
  subjectId: string;
  capabilityId: string;
  operation: Operation;
  inputHash: string;
  baseInputHash: string;
  expiresAt: number;
}

interface ActiveSubscription {
  request: { subject: Subject; resource: string; events: string[]; scope?: Scope; context: RequestContext };
  decision: Decision;
  eventCallbacks: Set<(event: ResourceEvent) => void>;
  accessRemovedCallbacks: Set<(event: ResourceEvent) => void>;
  closed: boolean;
}

function parseTimestampMs(value: string): number {
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : Number.NaN;
}

function setBounded<K, V>(map: Map<K, V>, key: K, value: V, maxSize: number): void {
  if (map.has(key)) map.delete(key);
  map.set(key, value);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

function addBounded<T>(set: Set<T>, value: T, maxSize: number): void {
  if (set.has(value)) set.delete(value);
  set.add(value);
  while (set.size > maxSize) {
    const oldest = set.values().next().value;
    if (oldest === undefined) break;
    set.delete(oldest);
  }
}

export type PolicyBatchOperation =
  | { type: 'allow'; input: PolicyInput }
  | { type: 'deny'; input: PolicyInput }
  | { type: 'guardrail'; input: Omit<PolicyInput, 'priority'> & { priority?: number } }
  | { type: 'system'; policy: Policy }
  | { type: 'replace'; policy: Policy; allowSystem?: boolean }
  | { type: 'remove'; id: string };

export class PolicyStore {
  private rules: Policy[] = [];
  private revision = 0;
  private maxCustomPriority?: number;
  private readonly changeListeners = new Set<() => void>();
  private readonly mutationListeners = new Set<(event: { type: 'upsert' | 'remove'; policy?: Policy; policyId: string }) => void>();

  private notify(): void { for (const listener of this.changeListeners) listener(); }
  private notifyMutation(event: { type: 'upsert' | 'remove'; policy?: Policy; policyId: string }): void {
    for (const listener of this.mutationListeners) listener(event);
  }
  private sortRules(): void {
    this.rules.sort((a, b) => b.priority - a.priority);
  }
  private normalizePolicy(policy: Policy, options: { allowSystem?: boolean } = {}): Policy {
    const isAllowedSystem = Boolean(options.allowSystem) || policy.effect === 'escalate';
    const sanitized: Policy = isAllowedSystem
      ? policy
      : { ...policy, system: undefined };
    if (
      this.maxCustomPriority !== undefined
      && !isAllowedSystem
      && sanitized.priority > this.maxCustomPriority
    ) {
      throw new Error(`GB_POLICY_PRIORITY_RESERVED:Priority ${sanitized.priority} exceeds maxCustomPolicyPriority ${this.maxCustomPriority}`);
    }
    return sanitized;
  }

  onChange(listener: () => void): () => void {
    this.changeListeners.add(listener);
    return () => { this.changeListeners.delete(listener); };
  }
  onMutation(listener: (event: { type: 'upsert' | 'remove'; policy?: Policy; policyId: string }) => void): () => void {
    this.mutationListeners.add(listener);
    return () => { this.mutationListeners.delete(listener); };
  }
  setMaxCustomPriority(maxPriority: number | undefined): void {
    this.maxCustomPriority = maxPriority;
  }
  setRevision(revision: number): void {
    if (Number.isInteger(revision) && revision >= 0) {
      this.revision = Math.max(this.revision, revision);
    }
  }
  bumpRevision(): void {
    this.revision++;
    this.notify();
  }
  allow(input: PolicyInput): void { this.replace({ ...input, effect: 'allow', system: undefined }); }
  deny(input: PolicyInput): void { this.replace({ ...input, effect: 'deny', system: undefined }); }
  /**
   * Register a host/system policy (e.g., Priority-100 org hard-deny or Priority-80 unattended guardrail)
   * exempt from `maxCustomPolicyPriority` clamping. Callers must never expose this to untrusted user input.
   */
  registerSystemPolicy(policy: Policy): void {
    this.replace({ ...policy, system: true }, { allowSystem: true });
  }
  /**
   * Register an obligation-only guardrail policy (`effect: 'escalate'`).
   * Escalate policies NEVER grant access on their own and NEVER override `deny`;
   * when access is allowed, all matching `escalate` rules merge their obligations (such as `human_review`).
   */
  guardrail(input: Omit<PolicyInput, 'priority'> & { priority?: number }): void {
    const priority = input.priority ?? 50;
    this.replace({ ...input, priority, effect: 'escalate', system: input.system ?? priority >= 50 }, { allowSystem: true });
  }
  remove(id: string): boolean {
    const before = this.rules.length;
    this.rules = this.rules.filter(rule => rule.id !== id);
    if (this.rules.length === before) return false;
    this.revision++;
    this.notifyMutation({ type: 'remove', policyId: id });
    this.notify();
    return true;
  }
  replace(policy: Policy, options: { allowSystem?: boolean } = {}): void {
    const normalized = this.normalizePolicy(policy, options);
    const idx = this.rules.findIndex(rule => rule.id === normalized.id);
    if (idx === -1) this.rules.push(normalized);
    else this.rules[idx] = normalized;
    this.sortRules();
    this.revision++;
    this.notifyMutation({ type: 'upsert', policy: normalized, policyId: normalized.id });
    this.notify();
  }
  /** Apply multiple policy mutations with a single sort, revision bump, and change notification. */
  batch(operations: readonly PolicyBatchOperation[]): void {
    if (operations.length === 0) return;
    const byId = new Map<string, Policy>(this.rules.map(r => [r.id, r]));
    const mutations: Array<{ type: 'upsert' | 'remove'; policy?: Policy; policyId: string }> = [];
    for (const op of operations) {
      if (op.type === 'remove') {
        if (byId.delete(op.id)) {
          mutations.push({ type: 'remove', policyId: op.id });
        }
      } else if (op.type === 'allow') {
        const normalized = this.normalizePolicy({ ...op.input, effect: 'allow', system: undefined });
        byId.set(normalized.id, normalized);
        mutations.push({ type: 'upsert', policy: normalized, policyId: normalized.id });
      } else if (op.type === 'deny') {
        const normalized = this.normalizePolicy({ ...op.input, effect: 'deny', system: undefined });
        byId.set(normalized.id, normalized);
        mutations.push({ type: 'upsert', policy: normalized, policyId: normalized.id });
      } else if (op.type === 'guardrail') {
        const priority = op.input.priority ?? 50;
        const normalized = this.normalizePolicy(
          { ...op.input, priority, effect: 'escalate', system: op.input.system ?? priority >= 50 },
          { allowSystem: true },
        );
        byId.set(normalized.id, normalized);
        mutations.push({ type: 'upsert', policy: normalized, policyId: normalized.id });
      } else if (op.type === 'system') {
        const normalized = this.normalizePolicy({ ...op.policy, system: true }, { allowSystem: true });
        byId.set(normalized.id, normalized);
        mutations.push({ type: 'upsert', policy: normalized, policyId: normalized.id });
      } else if (op.type === 'replace') {
        const normalized = this.normalizePolicy(op.policy, { allowSystem: op.allowSystem });
        byId.set(normalized.id, normalized);
        mutations.push({ type: 'upsert', policy: normalized, policyId: normalized.id });
      }
    }
    if (mutations.length === 0) return;
    this.rules = [...byId.values()];
    this.sortRules();
    this.revision++;
    for (const m of mutations) this.notifyMutation(m);
    this.notify();
  }
  /** Bulk-load policies with a single sort, revision sync, and change notification. */
  loadSnapshot(policies: readonly Policy[], options: { replaceExisting?: boolean; minRevision?: number; allowSystem?: boolean } = {}): void {
    const allowSystem = options.allowSystem ?? true;
    if (options.replaceExisting) {
      this.rules = [];
    }
    const byId = new Map<string, Policy>(this.rules.map(r => [r.id, r]));
    for (const pol of policies) {
      const normalized = this.normalizePolicy(pol, { allowSystem: allowSystem && Boolean(pol.system) });
      byId.set(normalized.id, normalized);
    }
    this.rules = [...byId.values()];
    this.sortRules();
    if (typeof options.minRevision === 'number' && Number.isInteger(options.minRevision) && options.minRevision > this.revision) {
      this.revision = options.minRevision;
    } else if (policies.length > 0 || options.replaceExisting) {
      this.revision++;
    }
    this.notify();
  }
  list(): Policy[] { return this.rules.map(r => ({ ...r })); }
  version(): string { return `policy-${this.revision}`; }
  matching(request: AuthorizationRequest, clockNow?: Date): Policy[] {
    const contextNow = request.context.now instanceof Date && Number.isFinite(request.context.now.getTime())
      ? request.context.now
      : undefined;
    const now = clockNow ?? contextNow ?? new Date();
    const nowMs = now.getTime();
    // Ensure function conditions like timeBetween() observe the authoritative clock when clockNow is provided
    const evalRequest = clockNow && request.context.now !== clockNow
      ? { ...request, context: { ...request.context, now: clockNow } }
      : request;
    const matched: Policy[] = [];
    for (const rule of this.rules) {
      const ops = Array.isArray(rule.operation) ? rule.operation : [rule.operation];
      if (!ops.includes(request.operation)) continue;
      const resourceMatches = Array.isArray(rule.resource.ids) && rule.resource.ids.length > 0
        ? rule.resource.ids.some(pattern => matchesResourcePattern(pattern, request.resource.id))
        : matchesResourcePattern(rule.resource.id, request.resource.id);
      if (!resourceMatches) continue;
      if (rule.resource.version !== undefined && request.resource.version !== undefined && rule.resource.version !== request.resource.version) {
        continue;
      }
      if (!matchesPrincipal(rule.principal, request.subject)) continue;
      if (!matchesScope(rule.scope, request.scope)) continue;
      if (rule.expiresAt) {
        const expMs = parseTimestampMs(rule.expiresAt);
        if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
      }
      if (rule.validDuring) {
        if (rule.validDuring.startsAt) {
          const startMs = parseTimestampMs(rule.validDuring.startsAt);
          if (!Number.isFinite(startMs) || startMs > nowMs) continue;
        }
        if (rule.validDuring.endsAt) {
          const endMs = parseTimestampMs(rule.validDuring.endsAt);
          if (!Number.isFinite(endMs) || endMs <= nowMs) continue;
        }
      }
      if (rule.conditions && !rule.conditions.every(condition => evaluateCondition(condition, evalRequest))) continue;
      matched.push(rule);
    }
    return matched;
  }
}

const defaultApproverPolicy: ApproverPolicy = ({ subject, approver }) =>
  approver.authenticated && ((approver.id === subject.id && approver.type === 'user') || (subject.type === 'agent' && approver.type === 'user'));

const MAX_ACTION_TOKENS = 4096;

function cloneSubject(s: Subject): Subject {
  return {
    id: s.id,
    type: s.type,
    authenticated: s.authenticated,
    attributes: { ...s.attributes },
  };
}

function cloneDelegation(grant: DelegationGrant): DelegationGrant {
  return {
    id: grant.id,
    from: cloneSubject(grant.from),
    to: cloneSubject(grant.to),
    capability: grant.capability,
    operations: [...grant.operations],
    scope: grant.scope ? structuredClone(grant.scope) : undefined,
    purpose: grant.purpose,
    expiresAt: grant.expiresAt,
    parentGrantId: grant.parentGrantId,
    maxDepth: grant.maxDepth,
    obligations: grant.obligations ? structuredClone(grant.obligations) : undefined,
  };
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

function delegationStructurallyMatches(stored: DelegationGrant, candidate: DelegationGrant): boolean {
  if (stored === candidate) return true;
  if (
    stored.id !== candidate.id
    || stored.from.id !== candidate.from.id
    || stored.from.type !== candidate.from.type
    || stored.from.authenticated !== candidate.from.authenticated
    || stored.to.id !== candidate.to.id
    || stored.to.type !== candidate.to.type
    || stored.capability !== candidate.capability
    || stored.expiresAt !== candidate.expiresAt
    || (stored.parentGrantId ?? undefined) !== (candidate.parentGrantId ?? undefined)
    || (stored.maxDepth ?? 0) !== (candidate.maxDepth ?? 0)
    || (stored.purpose ?? undefined) !== (candidate.purpose ?? undefined)
  ) {
    return false;
  }
  if (!Array.isArray(candidate.operations) || stored.operations.length !== candidate.operations.length) return false;
  const storedOps = [...stored.operations].sort();
  const candOps = [...candidate.operations].sort();
  for (let i = 0; i < storedOps.length; i++) {
    if (storedOps[i] !== candOps[i]) return false;
  }
  if (canonicalJson(stored.scope ?? null) !== canonicalJson(candidate.scope ?? null)) return false;
  if (canonicalJson(stored.obligations ?? null) !== canonicalJson(candidate.obligations ?? null)) return false;
  return true;
}

export class Grantbound {
  readonly policy = new PolicyStore(); readonly receipts: ReceiptSink;
  private readonly clock: Clock; private readonly nonce: NonceProvider;
  private readonly confirmationKey: string;
  private readonly writeDeniedReceipts: WriteDeniedReceipts;
  private readonly summarizeResult: (context: ResultSummaryContext) => unknown | undefined;
  private readonly persistence?: GrantboundPersistence;
  private readonly persistentReceiptSink?: PersistentReceiptSink;
  private readonly approverPolicy: ApproverPolicy;
  private readonly strictDelegation: boolean;
  private readonly denyOverrides: boolean;
  private readonly requireActionToken: boolean;
  private readonly validateOutputs: boolean;
  private readonly resolveSubject?: (subjectId: string) => Subject | undefined;
  private readonly signReceipt?: (receipt: Receipt) => string | Promise<string>;
  private readonly resources = new Map<string, Resource>(); private readonly capabilities = new Map<string, Capability>();
  private readonly codeRegisteredResourceIds = new Set<string>();
  private readonly delegations = new Map<string, DelegationGrant>();
  private readonly prepared = new Map<string, PreparedEntry>();
  private readonly preparedByHash = new Map<string, string>();
  private readonly consumedPreparedIds = new Set<string>();
  private readonly consumedPreparedHashes = new Set<string>();
  private readonly consumedApprovalJtis = new Set<string>();
  private readonly subscriptions = new Map<string, Set<ActiveSubscription>>();
  private readonly viewListeners = new Set<(event: ViewInvalidationEvent) => void>();
  private readonly actionTokens = new Map<string, { capability: string; subjectId: string; policyVersion: string; audience: string; expiresAt: number }>();
  private readonly inFlightActionTokens = new Set<string>();
  private readonly idempotency = new Map<string, { inputHash?: string; receipt: Receipt; result?: unknown }>();
  private readonly inFlightIdempotency = new Map<string, { inputHash: string; promise: Promise<{ receipt: Receipt; result?: unknown }> }>();
  private readonly rateLimitWindows = new Map<string, number[]>();
  private readonly budgetSpent = new Map<string, { spent: number; windowStartMs: number }>();
  private readonly reversedReceipts = new Set<string>();
  private readonly pendingPersistence = new Set<Promise<unknown>>();
  private readonly persistenceErrors: Error[] = [];
  private hydratedOnce = false;

  private trackPersistence(promise: Promise<unknown>, label: string): void {
    const tracked = promise.catch(error => {
      const err = error instanceof Error ? error : new Error(String(error));
      this.persistenceErrors.push(err);
      if (this.persistenceErrors.length > 64) this.persistenceErrors.shift();
      console.error(`Grantbound persistence ${label} failed`, error);
    }).finally(() => {
      this.pendingPersistence.delete(tracked);
    });
    this.pendingPersistence.add(tracked);
  }

  /** Wait for all background persistence writes (saveResource, savePolicy, deletePolicy, scrubReceiptsForResource) to settle. */
  async flushPersistence(options: { throwOnError?: boolean } = {}): Promise<void> {
    while (this.pendingPersistence.size > 0) {
      await Promise.all([...this.pendingPersistence]);
    }
    if (options.throwOnError && this.persistenceErrors.length > 0) {
      const err = this.persistenceErrors.shift()!;
      this.persistenceErrors.length = 0;
      throw err;
    }
  }

  constructor(options: ReceiptSink | GrantboundOptions = {}) {
    if ('append' in options) {
      this.receipts = options;
      this.clock = () => new Date();
      this.nonce = randomUUID;
      this.confirmationKey = randomBytes(32).toString('hex');
      this.writeDeniedReceipts = true;
      this.summarizeResult = defaultSummarizeResult;
      this.approverPolicy = defaultApproverPolicy;
      this.strictDelegation = true;
      this.denyOverrides = true;
      this.requireActionToken = false;
      this.validateOutputs = false;
    } else {
      this.persistence = options.persistence;
      if (options.receipts) {
        this.receipts = options.receipts;
      } else if (options.persistence) {
        this.persistentReceiptSink = new PersistentReceiptSink(options.persistence, {
          hashChain: options.hashChainReceipts ?? true,
        });
        this.receipts = this.persistentReceiptSink;
      } else {
        this.receipts = new MemoryReceiptSink({ hashChain: options.hashChainReceipts ?? true });
      }
      this.clock = options.clock ?? (() => new Date());
      this.nonce = options.nonce ?? randomUUID;
      if (options.confirmationKey !== undefined && options.confirmationKey.length === 0) {
        throw new Error('GB_INVALID_CONFIG:EMPTY_CONFIRMATION_KEY');
      }
      if (options.persistence && !options.confirmationKey) {
        console.warn('Grantbound: persistence is configured without an explicit confirmationKey; using an ephemeral per-process key. Set confirmationKey for cross-restart confirmation verification.');
      }
      this.confirmationKey = options.confirmationKey ?? randomBytes(32).toString('hex');
      this.writeDeniedReceipts = options.writeDeniedReceipts ?? true;
      this.summarizeResult = options.summarizeResult ?? defaultSummarizeResult;
      this.approverPolicy = options.approverPolicy ?? defaultApproverPolicy;
      this.strictDelegation = options.strictDelegation ?? true;
      this.denyOverrides = options.denyOverrides ?? true;
      this.requireActionToken = options.requireActionToken ?? false;
      this.validateOutputs = options.validateOutputs ?? false;
      this.resolveSubject = options.resolveSubject;
      this.signReceipt = options.signReceipt;
      if (options.maxCustomPolicyPriority !== undefined) {
        this.policy.setMaxCustomPriority(options.maxCustomPolicyPriority);
      }
      if ((options.persistPolicies ?? true) && options.persistence) {
        const persist = options.persistence;
        this.policy.onMutation(ev => {
          if (ev.type === 'upsert' && ev.policy && persist.savePolicy) {
            if (!(ev.policy.conditions ?? []).some(c => typeof c === 'function')) {
              this.trackPersistence(persist.savePolicy(ev.policy), 'savePolicy');
            } else {
              console.warn(`Grantbound: skipping persistence for policy '${ev.policy.id}' because it contains non-serializable function conditions; use declarative conditions for durable persistence.`);
            }
          } else if (ev.type === 'remove' && persist.deletePolicy) {
            this.trackPersistence(persist.deletePolicy(ev.policyId), 'deletePolicy');
          }
        });
      }
    }
    this.policy.onChange(() => {
      this.emitViewInvalidation({ type: 'policy_changed', policyVersion: this.policy.version(), at: this.clock().toISOString() });
    });
  }

  private emitViewInvalidation(event: ViewInvalidationEvent): void {
    this.reauthorizeSubscriptions();
    for (const listener of this.viewListeners) listener(event);
  }

  private reauthorizeSubscriptions(): void {
    for (const [resourceId, subs] of [...this.subscriptions.entries()]) {
      const resource = this.resources.get(resourceId);
      for (const sub of [...subs]) {
        if (sub.closed) {
          subs.delete(sub);
          continue;
        }
        const nextDecision = resource ? this.authorizeReadOrDelegatedSync(sub.request.subject, resource, sub.request.context, sub.request.scope) : undefined;
        if (!nextDecision || nextDecision.effect !== 'allow') {
          this.revokeSubscription(sub, subs, resourceId);
        } else {
          sub.decision = nextDecision;
        }
      }
      if (subs.size === 0) this.subscriptions.delete(resourceId);
    }
  }

  private revokeSubscription(sub: ActiveSubscription, subs: Set<ActiveSubscription>, resourceId: string): void {
    if (sub.closed) return;
    sub.closed = true;
    subs.delete(sub);
    if (subs.size === 0) this.subscriptions.delete(resourceId);
    const removedEvent: ResourceEvent = { resource: { id: resourceId }, type: 'access_removed' };
    const callbacks = [...sub.accessRemovedCallbacks];
    sub.eventCallbacks.clear();
    sub.accessRemovedCallbacks.clear();
    for (const callback of callbacks) callback(removedEvent);
  }

  private pruneExpiredActionTokens(): void {
    if (this.actionTokens.size <= 512) return;
    const nowMs = this.clock().getTime();
    for (const [token, entry] of this.actionTokens) {
      if (entry.expiresAt <= nowMs) this.actionTokens.delete(token);
    }
  }

  private pruneExpiredPrepared(): void {
    if (this.prepared.size < MAX_PREPARED_ENTRIES) return;
    const nowMs = this.clock().getTime();
    for (const [id, entry] of this.prepared) {
      if (entry.expiresAt <= nowMs) {
        this.prepared.delete(id);
        if (this.preparedByHash.get(entry.inputHash) === id) this.preparedByHash.delete(entry.inputHash);
      }
    }
  }

  private pruneExpiredDelegations(): void {
    if (this.delegations.size <= 256) return;
    const nowMs = this.clock().getTime();
    for (const [id, grant] of this.delegations) {
      const expMs = parseTimestampMs(grant.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) this.delegations.delete(id);
    }
  }

  /** Subscribe to policy, delegation, and resource changes that invalidate cached AuthorizedViews. */
  subscribeView(callback: (event: ViewInvalidationEvent) => void): () => void {
    this.viewListeners.add(callback);
    return () => { this.viewListeners.delete(callback); };
  }

  /** Verify cryptographic hash-chain integrity of recorded receipts. */
  verifyReceiptChain(): ReceiptChainVerification {
    if (this.receipts.verifyChain) return this.receipts.verifyChain();
    return verifyReceiptChain(this.receipts.all());
  }

  /** Hydrate persisted resources, policies, policy revision, receipts, and active delegations from GrantboundPersistence into memory. */
  async hydrate(options: { replacePolicies?: boolean } = {}): Promise<void> {
    if (!this.persistence) return;
    const [resources, policies, delegations, persistedVersion] = await Promise.all([
      this.persistence.resources(),
      this.persistence.policies(),
      this.persistence.delegations(),
      this.persistence.policyVersion().catch(() => undefined),
    ]);
    const persistedResourceIds = new Set(resources.map(r => r.id));
    // Reconcile persisted-only resources that were deactivated in DB (preserve code-registered handlers/resources)
    for (const id of [...this.resources.keys()]) {
      if (!this.codeRegisteredResourceIds.has(id) && !persistedResourceIds.has(id)) {
        this.resources.delete(id);
        this.capabilities.delete(id);
      }
    }
    for (const res of resources) {
      const existing = this.resources.get(res.id);
      if (!existing) {
        this.resources.set(res.id, res);
      } else if (!this.codeRegisteredResourceIds.has(res.id)) {
        this.resources.set(res.id, res);
      }
    }
    let minRevision: number | undefined;
    if (persistedVersion) {
      const match = persistedVersion.match(/(\d+)$/);
      if (match) minRevision = Number(match[1]);
    }
    // Reconcile deletions on subsequent hydrations or when explicitly requested
    const shouldReplacePolicies = options.replacePolicies ?? this.hydratedOnce;
    this.policy.loadSnapshot(policies, { minRevision, replaceExisting: shouldReplacePolicies });
    // Always reconcile delegations so revoked grants in SQL are evicted from memory
    this.delegations.clear();
    for (const grant of delegations) {
      this.delegations.set(grant.id, cloneDelegation(grant));
    }
    if (this.persistentReceiptSink) {
      await this.persistentReceiptSink.hydrate();
    }
    this.hydratedOnce = true;
  }

  register(resource: Resource | Capability): void {
    const registered = applyDeleteDefaults(resource);
    this.resources.set(registered.id, registered);
    this.codeRegisteredResourceIds.add(registered.id);
    if (registered.type === 'capability' && 'handler' in registered) this.capabilities.set(registered.id, registered);
    if (this.persistence?.saveResource) {
      this.trackPersistence(this.persistence.saveResource(registered), 'saveResource');
    }
    this.emitViewInvalidation({ type: 'resource_changed', policyVersion: this.policy.version(), resourceId: registered.id, at: this.clock().toISOString() });
  }

  /** Remove a previously registered resource or capability and notify active views/subscriptions. */
  unregister(resourceId: string): boolean {
    const existed = this.resources.delete(resourceId);
    this.capabilities.delete(resourceId);
    this.codeRegisteredResourceIds.delete(resourceId);
    if (existed) {
      if (this.persistence?.deleteResource) {
        this.trackPersistence(this.persistence.deleteResource(resourceId), 'deleteResource');
      }
      this.emitViewInvalidation({ type: 'resource_changed', policyVersion: this.policy.version(), resourceId, at: this.clock().toISOString() });
    }
    return existed;
  }

  getResource(id: string): Resource | undefined { return this.resources.get(id); }
  listResources(): Resource[] { return [...this.resources.values()]; }
  listCapabilities(): Capability[] { return [...this.capabilities.values()]; }
  listDelegations(subjectId?: string): DelegationGrant[] {
    this.pruneExpiredDelegations();
    return [...this.delegations.values()]
      .filter(g => this.isDelegationChainValid(g) && (!subjectId || g.to.id === subjectId))
      .map(cloneDelegation);
  }

  /** Scrub stored receipts and cached idempotent results that reference a resource id. */
  scrubForResource(resourceId: string): Receipt[] {
    for (const [key, entry] of this.idempotency) {
      if (receiptReferencesResource(entry.receipt, resourceId)) {
        this.idempotency.set(key, { inputHash: entry.inputHash, receipt: stripReceiptContent(entry.receipt) });
      }
    }
    if (this.persistentReceiptSink) {
      return this.persistentReceiptSink.scrubForResource(resourceId, (p, label) => this.trackPersistence(p, label));
    }
    if (this.persistence) {
      this.trackPersistence(this.persistence.scrubReceiptsForResource(resourceId), 'scrubReceiptsForResource');
    }
    if ('scrubForResource' in this.receipts && typeof this.receipts.scrubForResource === 'function') {
      return this.receipts.scrubForResource(resourceId);
    }
    return scrubReceiptsForResource(this.receipts.all(), resourceId);
  }

  confirmationHash(
    capabilityId: string,
    input: unknown,
    operation?: Operation,
    binding?: { subjectId?: string; scope?: Scope; purpose?: string; requestId?: string },
  ): string {
    const capability = this.capabilities.get(capabilityId);
    return canonicalConfirmationHash({
      capability: capabilityId,
      operation: operation ?? capability?.operation ?? 'execute',
      input,
      policyVersion: this.policy.version(),
      ...(binding?.subjectId !== undefined ? { subjectId: binding.subjectId } : {}),
      ...(binding?.scope !== undefined ? { scope: binding.scope } : {}),
      ...(binding?.purpose !== undefined ? { purpose: binding.purpose } : {}),
      ...(binding?.requestId !== undefined ? { requestId: binding.requestId } : {}),
    }, this.confirmationKey);
  }

  /** Helper checking whether a capability + decision requires explicit or human-review confirmation. */
  requiresConfirmation(capability: Capability, decision: Decision): boolean {
    return (
      capability.confirmation !== 'none'
      || decision.obligations.some(
        obligation =>
          obligation.type === 'preview_changes'
          || obligation.type === 'human_review'
          || (obligation.type === 'require_confirmation' && obligation.mode !== 'none'),
      )
    );
  }

  /** Issue a tamper-evident HMAC-signed single-use approval token bound to an inputHash, subject, approver, policyVersion, and unique jti. */
  issueApprovalToken(params: { inputHash: string; subjectId: string; approverId: string; requestId?: string; expiresInMs?: number }): string {
    const payload = {
      v: 1,
      jti: this.nonce(),
      inputHash: params.inputHash,
      subjectId: params.subjectId,
      approverId: params.approverId,
      ...(params.requestId !== undefined ? { requestId: params.requestId } : {}),
      policyVersion: this.policy.version(),
      expiresAt: this.clock().getTime() + (params.expiresInMs ?? DEFAULT_PREPARED_TTL_MS),
    };
    const encoded = Buffer.from(canonicalJson(payload), 'utf8').toString('base64url');
    const sig = createHmac('sha256', this.confirmationKey).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
  }

  /** Verify an HMAC-signed approval token issued by issueApprovalToken(). Single-use by default (`consume: true`). */
  verifyApprovalToken(
    token: string,
    expected: { inputHash: string; subjectId: string; approverId?: string; requestId?: string; consume?: boolean },
  ): { valid: boolean; approverId?: string; reason?: string } {
    const parts = token.split('.');
    if (parts.length !== 2) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const encoded = parts[0];
    const sig = parts[1];
    if (!encoded || !sig) return { valid: false, reason: 'MALFORMED_TOKEN' };
    const expectedSig = createHmac('sha256', this.confirmationKey).update(encoded).digest('base64url');
    if (!hashesMatch(sig, expectedSig)) return { valid: false, reason: 'INVALID_SIGNATURE' };
    try {
      const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
        v?: number; jti?: string; inputHash?: string; subjectId?: string; approverId?: string; requestId?: string; policyVersion?: string; expiresAt?: number;
      };
      if (payload.v !== 1 || typeof payload.inputHash !== 'string' || typeof payload.subjectId !== 'string' || typeof payload.approverId !== 'string' || typeof payload.expiresAt !== 'number') {
        return { valid: false, reason: 'MALFORMED_PAYLOAD' };
      }
      if (payload.expiresAt <= this.clock().getTime()) return { valid: false, reason: 'TOKEN_EXPIRED' };
      if (payload.policyVersion !== this.policy.version()) return { valid: false, reason: 'POLICY_VERSION_MISMATCH' };
      if (!hashesMatch(payload.inputHash, expected.inputHash)) return { valid: false, reason: 'INPUT_HASH_MISMATCH' };
      if (payload.subjectId !== expected.subjectId) return { valid: false, reason: 'SUBJECT_MISMATCH' };
      if (expected.approverId && payload.approverId !== expected.approverId) return { valid: false, reason: 'APPROVER_MISMATCH' };
      if (payload.requestId !== undefined || expected.requestId !== undefined) {
        if (payload.requestId !== expected.requestId) return { valid: false, reason: 'REQUEST_ID_MISMATCH' };
      }
      const tokenId = typeof payload.jti === 'string' && payload.jti.length > 0 ? payload.jti : sig;
      if (this.consumedApprovalJtis.has(tokenId)) {
        return { valid: false, reason: 'TOKEN_ALREADY_USED' };
      }
      if (expected.consume !== false) {
        addBounded(this.consumedApprovalJtis, tokenId, MAX_CONSUMED_PREPARED);
      }
      return { valid: true, approverId: payload.approverId };
    } catch {
      return { valid: false, reason: 'MALFORMED_PAYLOAD' };
    }
  }

  registerAdapter(adapter: ResourceAdapter | ExecutionAdapter): void {
    const id = 'resourceId' in adapter ? adapter.resourceId : adapter.capabilityId;
    const resource = this.resources.get(id); if (!resource) throw new Error('GB_RESOURCE_NOT_FOUND');
    if ('read' in adapter) resource.read = adapter.read.bind(adapter);
    else if ('invoke' in adapter && resource.type === 'capability' && 'handler' in resource) resource.handler = adapter.invoke.bind(adapter);
  }

  /**
   * Synchronously evaluate policies for an AuthorizationRequest.
   * - By default (`denyOverrides: true`), any matching `deny` overrides `allow` at any priority.
   * - `escalate` guardrail rules never grant access and never override `deny`; when access is
   *   allowed, all matching `escalate` rules append their obligations (e.g. `human_review`).
   */
  authorizeSync(request: AuthorizationRequest): Decision {
    const requestId = request.requestId ?? this.nonce();
    if (!isKnownOperation(request.operation)) return { requestId, effect: 'deny', reasonCode: 'UNKNOWN_OPERATION', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
    const resourceObj = this.resources.get(request.resource.id);
    if (resourceObj && request.context.sensitivityCeiling) {
      if (SENSITIVITY_RANK[resourceObj.sensitivity] > SENSITIVITY_RANK[request.context.sensitivityCeiling]) {
        return { requestId, effect: 'deny', reasonCode: 'SENSITIVITY_CEILING_EXCEEDED', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
      }
    }
    const rawMatched = this.policy.matching(request, this.clock());
    const matched = request.subject.authenticated
      ? rawMatched
      : rawMatched.filter(rule => {
          if (rule.effect === 'deny' || rule.effect === 'escalate') return true;
          return 'any' in rule.principal && rule.principal.any === true && resourceObj?.sensitivity === 'public';
        });

    const decisionRules = matched.filter(rule => rule.effect === 'allow' || rule.effect === 'deny');
    const escalateRules = matched.filter(rule => rule.effect === 'escalate');

    if (this.denyOverrides) {
      const denyRules = decisionRules.filter(rule => rule.effect === 'deny');
      if (denyRules.length > 0) {
        return {
          requestId,
          effect: 'deny',
          reasonCode: 'EXPLICIT_DENY',
          matchedPolicies: denyRules.map(rule => rule.id),
          obligations: obligationsOf(denyRules),
          policyVersion: this.policy.version(),
          expiresAt: denyRules.find(rule => rule.expiresAt)?.expiresAt,
        };
      }
    }

    const priority = decisionRules[0]?.priority;
    const effective = priority === undefined ? [] : decisionRules.filter(rule => rule.priority === priority);
    const denied = effective.some(rule => rule.effect === 'deny');
    const allowed = effective.some(rule => rule.effect === 'allow');
    const reasonCode = denied ? 'EXPLICIT_DENY' : allowed ? 'ALLOWED' : request.subject.authenticated ? 'NO_MATCHING_ALLOW' : 'NO_ACCOUNT';
    if (denied || !allowed) {
      return {
        requestId,
        effect: 'deny',
        reasonCode,
        matchedPolicies: effective.map(rule => rule.id),
        obligations: obligationsOf(effective),
        policyVersion: this.policy.version(),
        expiresAt: effective.find(rule => rule.expiresAt)?.expiresAt,
      };
    }

    const combined = escalateRules.length > 0 ? [...effective, ...escalateRules] : effective;
    const obligations = obligationsOf(combined);
    const redactedPaths = obligations
      .filter((o): o is { type: 'redact'; fields: string[] } => o.type === 'redact')
      .flatMap(o => o.fields);
    const fieldFilter: FieldFilter | undefined = redactedPaths.length > 0
      ? [...new Set(redactedPaths)].map(path => ({ path, readable: false, writable: false }))
      : undefined;
    return {
      requestId,
      effect: 'allow',
      reasonCode: 'ALLOWED',
      matchedPolicies: combined.map(rule => rule.id),
      obligations,
      policyVersion: this.policy.version(),
      expiresAt: effective.find(rule => rule.expiresAt)?.expiresAt,
      ...(fieldFilter ? { fieldFilter } : {}),
    };
  }

  /** Evaluate multiple authorization requests synchronously in a single batch. */
  authorizeBatch(requests: AuthorizationRequest[]): Decision[] {
    return requests.map(req => this.authorizeSync(req));
  }

  private escalateRulesFor(request: AuthorizationRequest): Policy[] {
    return this.policy.matching(request, this.clock()).filter(rule => rule.effect === 'escalate');
  }

  /** Synchronous discoverability check used by CapabilityRegistry.listDiscoverable. */
  isDiscoverableSync(resource: Resource, subjectValue: Subject, context: RequestContext = {}): boolean {
    const req: AuthorizationRequest = { subject: subjectValue, operation: 'discover', resource, purpose: context.purpose, context };
    const d = this.authorizeSync(req);
    if (d.effect === 'allow') return true;
    if (d.reasonCode === 'NO_MATCHING_ALLOW') {
      const grants = this.activeDelegationsFor(subjectValue.id, resource.id, 'discover', context.purpose);
      return grants.some(grant => this.resolveDelegatedDecisionSync(grant, req, d) !== undefined);
    }
    return false;
  }

  async authorize(request: AuthorizationRequest): Promise<Decision> {
    return this.authorizeSync(request);
  }

  /** Dry-run authorization explanation without writing any receipts (includes active delegations). */
  async simulate(request: AuthorizationRequest): Promise<{ decision: Decision; matchedPolicies: Policy[]; matchingDelegations: DelegationGrant[] }> {
    let decision = await this.authorize(request);
    const matchedPolicies = this.policy.matching(request, this.clock());
    const matchingDelegations = this.activeDelegationsFor(
      request.subject.id,
      request.resource.id,
      request.operation,
      request.purpose ?? request.context.purpose,
      request.scope,
    );
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      for (const grant of matchingDelegations) {
        const delegated = this.resolveDelegatedDecisionSync(grant, request, decision);
        if (delegated) {
          decision = delegated;
          break;
        }
      }
    }
    return { decision, matchedPolicies, matchingDelegations: matchingDelegations.map(cloneDelegation) };
  }

  /** Verify a grant and every ancestor in its parentGrantId chain are active (present, structurally matching, unexpired, acyclic). */
  private isDelegationChainValid(grant: DelegationGrant): boolean {
    const nowMs = this.clock().getTime();
    const seen = new Set<string>();
    let current: DelegationGrant | undefined = grant;
    while (current) {
      if (seen.has(current.id)) return false;
      seen.add(current.id);
      const stored = this.delegations.get(current.id);
      if (!stored || !delegationStructurallyMatches(stored, current)) return false;
      const expMs = parseTimestampMs(stored.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
      if (!stored.parentGrantId) break;
      const parent = this.delegations.get(stored.parentGrantId);
      if (!parent || parent.to.id !== stored.from.id) return false;
      current = parent;
    }
    return true;
  }

  private resolveDelegationChain(grant: DelegationGrant): DelegationGrant[] | undefined {
    const storedLeaf = this.delegations.get(grant.id);
    if (!storedLeaf || !delegationStructurallyMatches(storedLeaf, grant)) return undefined;
    const chain: DelegationGrant[] = [];
    const seen = new Set<string>();
    let current: DelegationGrant | undefined = storedLeaf;
    while (current) {
      if (seen.has(current.id)) return undefined;
      seen.add(current.id);
      chain.unshift(current);
      if (!current.parentGrantId) break;
      const parent = this.delegations.get(current.parentGrantId);
      if (!parent || parent.to.id !== current.from.id) return undefined;
      current = parent;
    }
    return chain;
  }

  private resolveDelegatedDecisionSync(grant: DelegationGrant, request: AuthorizationRequest, baseDecision: Decision): Decision | undefined {
    if (!request.subject.authenticated) return undefined;
    const chain = this.resolveDelegationChain(grant);
    if (!chain || chain.length === 0) return undefined;
    const rootGrant = chain[0];
    const storedRootFrom = rootGrant?.from;
    if (!storedRootFrom || !storedRootFrom.authenticated) return undefined;
    const rootFrom = this.resolveSubject ? (this.resolveSubject(storedRootFrom.id) ?? storedRootFrom) : storedRootFrom;
    if (!rootFrom.authenticated) return undefined;

    const rootDecision = this.authorizeSync({ ...request, subject: rootFrom });
    const collectedObligations: Obligation[] = [];
    const matchedPolicies: string[] = [];

    if (rootDecision.effect === 'deny') {
      if (rootDecision.reasonCode === 'EXPLICIT_DENY' || rootDecision.reasonCode === 'SENSITIVITY_CEILING_EXCEEDED' || this.strictDelegation) {
        return undefined;
      }
      const delDecision = this.authorizeSync({ ...request, subject: rootFrom, operation: 'delegate' });
      if (delDecision.effect !== 'allow') return undefined;
      collectedObligations.push(...delDecision.obligations, ...rootDecision.obligations);
    } else {
      collectedObligations.push(...rootDecision.obligations);
    }

    // Re-check every intermediate delegator in multi-hop chains so explicit denies or escalations on any hop apply
    for (let i = 0; i < chain.length - 1; i++) {
      const hop = chain[i];
      if (!hop) return undefined;
      const storedInter = hop.to;
      const intermediate = this.resolveSubject ? (this.resolveSubject(storedInter.id) ?? storedInter) : storedInter;
      if (!intermediate.authenticated) return undefined;
      const interDecision = this.authorizeSync({ ...request, subject: intermediate });
      if (interDecision.reasonCode === 'EXPLICIT_DENY' || interDecision.reasonCode === 'SENSITIVITY_CEILING_EXCEEDED') {
        return undefined;
      }
      if (interDecision.obligations.length > 0) {
        collectedObligations.push(...interDecision.obligations);
      }
    }

    // Collect obligations attached directly to grants along the chain
    for (const hop of chain) {
      matchedPolicies.push(`delegation:${hop.id}`);
      if (hop.obligations?.length) collectedObligations.push(...hop.obligations);
    }

    // Always apply any escalate guardrails matching the delegatee's actual request (e.g. Priority-50 taint/external-input)
    const escalateRules = this.escalateRulesFor(request);
    for (const rule of escalateRules) {
      matchedPolicies.push(rule.id);
      if (rule.obligations?.length) collectedObligations.push(...rule.obligations);
    }

    return {
      ...baseDecision,
      effect: 'allow',
      reasonCode: 'DELEGATED_ALLOW',
      matchedPolicies,
      obligations: collectedObligations,
    };
  }

  private authorizeReadOrDelegatedSync(subjectValue: Subject, resource: Resource, context: RequestContext, scope?: Scope): Decision {
    const req: AuthorizationRequest = { subject: subjectValue, operation: 'read', resource, scope, purpose: context.purpose, context };
    const decision = this.authorizeSync(req);
    if (decision.effect === 'allow') return decision;
    if (decision.reasonCode === 'NO_MATCHING_ALLOW' && subjectValue.authenticated) {
      for (const grant of this.activeDelegationsFor(subjectValue.id, resource.id, 'read', context.purpose, scope)) {
        const delegated = this.resolveDelegatedDecisionSync(grant, req, decision);
        if (delegated) return delegated;
      }
    }
    return decision;
  }

  private activeDelegationsFor(subjectId: string, resourceId: string, operation: Operation, purpose?: string, scope?: Scope): DelegationGrant[] {
    return [...this.delegations.values()].filter(grant =>
      grant.to.id === subjectId
      && this.isDelegationChainValid(grant)
      && matchesResourcePattern(grant.capability, resourceId)
      && grant.operations.includes(operation)
      && (!grant.purpose || grant.purpose === purpose)
      && matchesScope(grant.scope, scope)
    );
  }

  private delegationChainFor(grant: DelegationGrant): string[] {
    const chain = this.resolveDelegationChain(grant);
    return chain ? chain.map(g => g.id) : [grant.id];
  }

  async discover(request: { subject: Subject; scope?: Scope; purpose?: string; context: RequestContext }): Promise<AuthorizedResource[]> {
    const output: AuthorizedResource[] = [];
    const purpose = request.purpose ?? request.context.purpose;
    for (const resource of this.resources.values()) {
      const authReq: AuthorizationRequest = { subject: request.subject, operation: 'discover', resource, scope: request.scope, purpose, context: request.context };
      const d = await this.authorize(authReq);
      let allowed = d.effect === 'allow';
      if (!allowed && d.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        const grants = this.activeDelegationsFor(request.subject.id, resource.id, 'discover', purpose, request.scope);
        allowed = grants.some(grant => this.resolveDelegatedDecisionSync(grant, authReq, d) !== undefined);
      }
      if (allowed) output.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility: 'listed', sensitivity: resource.sensitivity, description: resource.description, capabilities: [] });
    }
    return output;
  }

  async project(request: { subject: Subject; goal?: string; scope?: Scope; context: RequestContext; issueTokens?: boolean }): Promise<AuthorizedView> {
    this.pruneExpiredActionTokens();
    const issueTokens = request.issueTokens ?? true;
    const resources: AuthorizedResource[] = []; const capabilities: AuthorizedCapability[] = [];
    const purpose = request.context.purpose;
    for (const resource of this.resources.values()) {
      const discoverReq: AuthorizationRequest = { subject: request.subject, operation: 'discover', resource, scope: request.scope, purpose, context: request.context };
      const discover = await this.authorize(discoverReq);
      let discoverAllowed = discover.effect === 'allow';
      if (!discoverAllowed && discover.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        const discoverGrants = this.activeDelegationsFor(request.subject.id, resource.id, 'discover', purpose, request.scope);
        const readGrants = this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope);
        const readBaseReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: request.context };
        discoverAllowed = discoverGrants.some(g => this.resolveDelegatedDecisionSync(g, discoverReq, discover) !== undefined)
          || readGrants.some(g => this.resolveDelegatedDecisionSync(g, readBaseReq, discover) !== undefined);
      }
      if (!discoverAllowed) continue;

      let visibility: Visibility = 'listed'; let schema: JsonSchema | undefined;
      const inspectReq: AuthorizationRequest = { subject: request.subject, operation: 'inspect', resource, scope: request.scope, purpose, context: request.context };
      const inspect = await this.authorize(inspectReq);
      const inspectAllowed = inspect.effect === 'allow' || (
        inspect.reasonCode === 'NO_MATCHING_ALLOW'
        && request.subject.authenticated
        && this.activeDelegationsFor(request.subject.id, resource.id, 'inspect', purpose, request.scope)
          .some(g => this.resolveDelegatedDecisionSync(g, inspectReq, inspect) !== undefined)
      );
      if (inspectAllowed) {
        visibility = 'inspectable'; schema = resource.schema;
      }

      const readReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: request.context };
      let read = await this.authorize(readReq);
      if (read.effect !== 'allow' && read.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        for (const grant of this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope)) {
          const delegatedRead = this.resolveDelegatedDecisionSync(grant, readReq, read);
          if (delegatedRead) { read = delegatedRead; break; }
        }
      }
      let fields: FieldPermission[] | undefined;
      if (read.effect === 'allow') {
        visibility = 'readable';
        schema = resource.schema;
        const redactedSet = new Set(read.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields));
        const updateAllowed = this.authorizeSync({
          subject: request.subject,
          operation: 'update',
          resource,
          scope: request.scope,
          purpose,
          context: request.context,
        }).effect === 'allow';
        const permList: FieldPermission[] = [...redactedSet].map(path => ({ path, readable: false, writable: false }));
        if (updateAllowed && resource.schema && typeof resource.schema.properties === 'object' && resource.schema.properties) {
          for (const key of Object.keys(resource.schema.properties as Record<string, unknown>)) {
            if (!redactedSet.has(key)) permList.push({ path: key, readable: true, writable: true });
          }
        }
        fields = permList;
      }
      resources.push({ ref: { id: resource.id, version: resource.version }, type: resource.type, visibility, sensitivity: resource.sensitivity, description: resource.description, schema, metadata: resource.metadata, fields, capabilities: [] });
    }
    for (const capability of this.capabilities.values()) {
      const operation = capability.operation;
      const capReq: AuthorizationRequest = { subject: request.subject, operation, resource: capability, scope: request.scope, purpose, context: request.context };
      let d = await this.authorize(capReq);
      if (d.effect !== 'allow' && d.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        for (const grant of this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope)) {
          const delegatedCap = this.resolveDelegatedDecisionSync(grant, capReq, d);
          if (delegatedCap) { d = delegatedCap; break; }
        }
      }
      if (d.effect === 'allow') {
        let actionToken: string | undefined;
        if (issueTokens) {
          actionToken = randomBytes(24).toString('base64url');
          const audience = request.context.channel ?? 'default';
          setBounded(this.actionTokens, actionToken, {
            capability: capability.id,
            subjectId: request.subject.id,
            policyVersion: d.policyVersion,
            audience,
            expiresAt: this.clock().getTime() + 5 * 60_000,
          }, MAX_ACTION_TOKENS);
        }
        const authorized: AuthorizedCapability = { id: capability.id, operation: capability.operation, description: capability.description, inputSchema: capability.inputSchema, outputSchema: capability.outputSchema, risk: capability.risk, sideEffects: capability.sideEffects, confirmation: capability.confirmation, reversibility: capability.reversibility, uiHints: capability.uiHints, obligations: d.obligations, actionToken };
        capabilities.push(authorized);
        const parent = resources.find(resource => resource.ref.id === capability.id);
        if (parent) {
          parent.capabilities.push(authorized);
          if (parent.type === 'capability' && parent.visibility !== 'readable') {
            parent.visibility = 'usable';
          }
        }
      }
    }
    const globalObligations: Obligation[] = this.escalateRulesFor({
      subject: request.subject,
      operation: 'execute',
      resource: { id: '*' },
      scope: request.scope,
      purpose,
      context: request.context,
    }).flatMap(r => r.obligations ?? []);
    return { viewId: this.nonce(), subjectId: request.subject.id, goal: request.goal, purpose: request.context.purpose, generatedAt: this.clock().toISOString(), policyVersion: this.policy.version(), resources, capabilities, globalObligations };
  }

  /** Validate rate_limit and budget_cap obligations atomically, returning pending Map updates or a denial reasonCode. */
  private evaluateQuotas(
    subjectId: string,
    targetId: string,
    obligations: Obligation[],
    context: RequestContext,
  ): { ok: true; pendingRateLimits: Map<string, number[]>; pendingBudgets: Map<string, { spent: number; windowStartMs: number }> } | { ok: false; reasonCode: 'RATE_LIMIT_EXCEEDED' | 'INVALID_BUDGET_UNITS' | 'BUDGET_EXCEEDED' } {
    const pendingRateLimits = new Map<string, number[]>();
    const pendingBudgets = new Map<string, { spent: number; windowStartMs: number }>();
    const nowMs = this.clock().getTime();
    for (const obligation of obligations) {
      if (obligation.type === 'rate_limit') {
        const key = `${subjectId}:${targetId}:${obligation.windowMs}:${obligation.maxCalls}`;
        const current = pendingRateLimits.get(key) ?? (this.rateLimitWindows.get(key) ?? []).filter(ts => nowMs - ts < obligation.windowMs);
        if (current.length >= obligation.maxCalls) {
          return { ok: false, reasonCode: 'RATE_LIMIT_EXCEEDED' };
        }
        pendingRateLimits.set(key, [...current, nowMs]);
      } else if (obligation.type === 'budget_cap') {
        const key = `${subjectId}:${targetId}:${obligation.windowMs ?? 'total'}`;
        const units = context.budgetUnits ?? 1;
        if (typeof units !== 'number' || !Number.isFinite(units) || !Number.isInteger(units) || units < 1) {
          return { ok: false, reasonCode: 'INVALID_BUDGET_UNITS' };
        }
        const existing = pendingBudgets.get(key) ?? this.budgetSpent.get(key);
        const expired = existing && typeof obligation.windowMs === 'number' && obligation.windowMs > 0 && (nowMs - existing.windowStartMs >= obligation.windowMs);
        const spent = !existing || expired ? 0 : existing.spent;
        const windowStartMs = !existing || expired ? nowMs : existing.windowStartMs;
        if (spent + units > obligation.maxUnits) {
          return { ok: false, reasonCode: 'BUDGET_EXCEEDED' };
        }
        pendingBudgets.set(key, { spent: spent + units, windowStartMs });
      }
    }
    return { ok: true, pendingRateLimits, pendingBudgets };
  }

  private commitQuotas(pendingRateLimits: Map<string, number[]>, pendingBudgets: Map<string, { spent: number; windowStartMs: number }>): void {
    for (const [key, next] of pendingRateLimits) setBounded(this.rateLimitWindows, key, next, MAX_RATE_LIMIT_KEYS);
    for (const [key, next] of pendingBudgets) setBounded(this.budgetSpent, key, next, MAX_BUDGET_KEYS);
  }

  /** Prepare a read() call on a data resource so human_review / confirmation obligations bind to a single-use requestId. */
  async prepareRead(request: {
    subject: Subject;
    resource: string;
    query?: Record<string, unknown>;
    fields?: string[];
    scope?: Scope;
    purpose?: string;
    context: RequestContext;
  }): Promise<{
    request: { subject: Subject; resource: string; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; purpose?: string; requestId: string; context: RequestContext };
    inputHash: string;
    obligations: Obligation[];
    requiresConfirmation: boolean;
  }> {
    const resource = this.resources.get(request.resource);
    if (!resource?.read) throw new Error('GB_RESOURCE_NOT_READABLE');
    const purpose = request.purpose ?? request.context.purpose;
    const evalContext: RequestContext = request.fields !== undefined && request.context.fields === undefined
      ? { ...request.context, fields: request.fields }
      : request.context;
    const authReq: AuthorizationRequest = { subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: evalContext };
    let decision = await this.authorize(authReq);
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      for (const grant of this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope)) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(grant, authReq, decision);
        if (delegatedDecision) { decision = delegatedDecision; break; }
      }
    }
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const readInput = { query: request.query, fields: request.fields, scope: request.scope };
    const baseBinding = {
      capability: resource.id,
      operation: 'read' as const,
      input: readInput,
      policyVersion: decision.policyVersion,
      subjectId: request.subject.id,
      ...(request.scope !== undefined ? { scope: request.scope } : {}),
      ...(purpose !== undefined ? { purpose } : {}),
    };
    const baseInputHash = canonicalConfirmationHash(baseBinding, this.confirmationKey);
    const inputHash = canonicalConfirmationHash({ ...baseBinding, requestId: decision.requestId }, this.confirmationKey);
    const expiresAt = this.clock().getTime() + DEFAULT_PREPARED_TTL_MS;
    this.pruneExpiredPrepared();
    if (this.persistence) {
      await this.persistence.savePreparedAction({
        requestId: decision.requestId,
        subjectId: request.subject.id,
        capabilityId: resource.id,
        inputHash,
        input: readInput,
        decision,
        policyVersion: decision.policyVersion,
        expiresAt: new Date(expiresAt).toISOString(),
      });
    }
    setBounded(this.prepared, decision.requestId, {
      decision,
      subjectId: request.subject.id,
      capabilityId: resource.id,
      operation: 'read',
      inputHash,
      baseInputHash,
      expiresAt,
    }, MAX_PREPARED_ENTRIES);
    setBounded(this.preparedByHash, inputHash, decision.requestId, MAX_PREPARED_ENTRIES);
    const requiresConfirmation = decision.obligations.some(
      o => o.type === 'preview_changes' || o.type === 'human_review' || (o.type === 'require_confirmation' && o.mode !== 'none'),
    );
    return {
      request: { ...request, purpose, requestId: decision.requestId, context: evalContext },
      inputHash,
      obligations: decision.obligations,
      requiresConfirmation,
    };
  }

  async read(request: { requestId?: string; subject: Subject; resource: string; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; purpose?: string; delegation?: DelegationGrant; confirmation?: Confirmation; context: RequestContext }): Promise<{ items: unknown[]; receiptId: string; provenanceTags: string[] }> {
    const resource = this.resources.get(request.resource); if (!resource?.read) throw new Error('GB_RESOURCE_NOT_READABLE');
    const purpose = request.purpose ?? request.context.purpose;
    const evalContext: RequestContext = request.fields !== undefined && request.context.fields === undefined
      ? { ...request.context, fields: request.fields }
      : request.context;
    const authReq: AuthorizationRequest = { requestId: request.requestId, subject: request.subject, operation: 'read', resource, scope: request.scope, purpose, context: evalContext };
    let decision = await this.authorize(authReq);
    let usedGrant: DelegationGrant | undefined;
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      const candidates: DelegationGrant[] = [];
      if (request.delegation) {
        const g = request.delegation;
        if (this.isDelegationChainValid(g) && g.to.id === request.subject.id && matchesResourcePattern(g.capability, resource.id) && g.operations.includes('read') && (!g.purpose || g.purpose === purpose) && matchesScope(g.scope, request.scope)) {
          candidates.push(this.delegations.get(g.id)!);
        }
      } else {
        candidates.push(...this.activeDelegationsFor(request.subject.id, resource.id, 'read', purpose, request.scope));
      }
      for (const candidate of candidates) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(candidate, authReq, decision);
        if (delegatedDecision) {
          usedGrant = candidate;
          decision = delegatedDecision;
          break;
        }
      }
    }
    if (decision.effect !== 'allow') {
      await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, decision }, request.subject);
      throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    }

    const readInput = { query: request.query, fields: request.fields, scope: request.scope };
    const baseReadBinding = {
      capability: resource.id,
      operation: 'read' as const,
      input: readInput,
      policyVersion: decision.policyVersion,
      subjectId: request.subject.id,
      ...(request.scope !== undefined ? { scope: request.scope } : {}),
      ...(purpose !== undefined ? { purpose } : {}),
    };
    const baseReadInputHash = canonicalConfirmationHash(baseReadBinding, this.confirmationKey);
    let expectedReadConfirmHash = request.requestId
      ? canonicalConfirmationHash({ ...baseReadBinding, requestId: request.requestId }, this.confirmationKey)
      : baseReadInputHash;
    let boundPreparedReadId: string | undefined;

    if (request.requestId) {
      if (this.consumedPreparedIds.has(request.requestId)) {
        const staleDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'PREPARED_DECISION_STALE' };
        await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: baseReadInputHash, decision: staleDecision }, request.subject);
        throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
      }
      const memPrepared = this.prepared.get(request.requestId);
      if (memPrepared) {
        boundPreparedReadId = request.requestId;
        if (
          memPrepared.decision.policyVersion !== this.policy.version()
          || memPrepared.subjectId !== request.subject.id
          || memPrepared.capabilityId !== resource.id
          || !hashesMatch(memPrepared.inputHash, expectedReadConfirmHash)
          || memPrepared.expiresAt <= this.clock().getTime()
        ) {
          const staleDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'PREPARED_DECISION_STALE' };
          await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: baseReadInputHash, decision: staleDecision }, request.subject);
          throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
        }
      } else if (this.persistence) {
        const persisted = await this.persistence.preparedAction(request.requestId).catch(() => undefined);
        if (persisted) {
          boundPreparedReadId = request.requestId;
          const expMs = persisted.expiresAt ? parseTimestampMs(persisted.expiresAt) : Number.POSITIVE_INFINITY;
          if (
            persisted.policyVersion !== this.policy.version()
            || Boolean(persisted.consumedAt)
            || persisted.subjectId !== request.subject.id
            || persisted.capabilityId !== resource.id
            || !hashesMatch(persisted.inputHash, expectedReadConfirmHash)
            || expMs <= this.clock().getTime()
          ) {
            const staleDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'PREPARED_DECISION_STALE' };
            await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: baseReadInputHash, decision: staleDecision }, request.subject);
            throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
          }
        }
      }
    } else if (request.confirmation) {
      const mappedId = this.preparedByHash.get(request.confirmation.inputHash);
      if (mappedId) {
        const memPrepared = this.prepared.get(mappedId);
        if (
          !memPrepared
          || this.consumedPreparedIds.has(mappedId)
          || memPrepared.decision.policyVersion !== this.policy.version()
          || memPrepared.subjectId !== request.subject.id
          || memPrepared.capabilityId !== resource.id
          || !hashesMatch(memPrepared.baseInputHash, baseReadInputHash)
          || memPrepared.expiresAt <= this.clock().getTime()
        ) {
          const staleDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'PREPARED_DECISION_STALE' };
          await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: baseReadInputHash, decision: staleDecision }, request.subject);
          throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
        }
        boundPreparedReadId = mappedId;
        expectedReadConfirmHash = memPrepared.inputHash;
      } else if (this.consumedPreparedHashes.has(request.confirmation.inputHash)) {
        const staleDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'PREPARED_DECISION_STALE' };
        await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: baseReadInputHash, decision: staleDecision }, request.subject);
        throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
      }
    }

    const requiresReadConfirmation = decision.obligations.some(
      o => o.type === 'preview_changes' || o.type === 'human_review' || (o.type === 'require_confirmation' && o.mode !== 'none'),
    );
    if (requiresReadConfirmation) {
      const syntheticCap: Capability = {
        ...resource,
        type: 'capability',
        operation: 'read',
        inputSchema: resource.schema,
        outputSchema: resource.schema,
        sideEffects: [],
        risk: 'medium',
        confirmation: decision.obligations.some(o => o.type === 'human_review' || (o.type === 'require_confirmation' && o.mode === 'human_review')) ? 'human_review' : 'explicit',
        idempotency: 'none',
        reversibility: 'irreversible',
        handler: async () => undefined,
      };
      const syntheticExecReq: ExecutionRequest = {
        requestId: request.requestId,
        subject: request.subject,
        capability: resource.id,
        operation: 'read',
        input: readInput,
        scope: request.scope,
        purpose,
        confirmation: request.confirmation,
        context: evalContext,
      };
      if (!(await this.verifyConfirmation(request.confirmation, expectedReadConfirmHash, syntheticExecReq, syntheticCap, decision))) {
        const deniedDecision: Decision = { ...decision, effect: 'deny', reasonCode: 'CONFIRMATION_REQUIRED' };
        await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: expectedReadConfirmHash, decision: deniedDecision }, request.subject);
        throw new Error('GB_NOT_AUTHORIZED:CONFIRMATION_REQUIRED');
      }
      // Enforce single-use confirmation on read()
      if (boundPreparedReadId) {
        if (this.consumedPreparedIds.has(boundPreparedReadId)) {
          throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
        }
        this.prepared.delete(boundPreparedReadId);
        if (this.preparedByHash.get(expectedReadConfirmHash) === boundPreparedReadId) {
          this.preparedByHash.delete(expectedReadConfirmHash);
        }
        addBounded(this.consumedPreparedIds, boundPreparedReadId, MAX_CONSUMED_PREPARED);
        addBounded(this.consumedPreparedHashes, expectedReadConfirmHash, MAX_CONSUMED_PREPARED);
        if (this.persistence?.consumePreparedAction) {
          const consumed = await this.persistence.consumePreparedAction(boundPreparedReadId);
          if (consumed === false) throw new Error('GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE');
        }
      } else if (request.confirmation) {
        addBounded(this.consumedPreparedHashes, request.confirmation.inputHash, MAX_CONSUMED_PREPARED);
      }
    }

    const quota = this.evaluateQuotas(request.subject.id, resource.id, decision.obligations, evalContext);
    if (!quota.ok) {
      const deniedDecision: Decision = { ...decision, effect: 'deny', reasonCode: quota.reasonCode };
      await this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), onBehalfOf: evalContext.onBehalfOf, capability: resource.id, operation: 'read', resourceRefs: [{ id: resource.id }], provenance: evalContext.provenance, inputHash: expectedReadConfirmHash, decision: deniedDecision }, request.subject);
      throw new Error(`GB_NOT_AUTHORIZED:${quota.reasonCode}`);
    }
    this.commitQuotas(quota.pendingRateLimits, quota.pendingBudgets);

    const raw = await resource.read({ subject: request.subject, query: request.query, fields: request.fields, scope: request.scope, context: evalContext });
    const fields = decision.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields); const items = raw.map(item => redactValue(item, fields));
    const provenanceTags = [...new Set([...(resource.provenanceTags ?? []), ...(resource.sensitivity === 'restricted' ? ['restricted_data'] : [])])];
    const receipt = await this.record({
      status: 'succeeded',
      actor: receiptActor(request.subject),
      onBehalfOf: evalContext.onBehalfOf,
      delegationChain: usedGrant ? this.delegationChainFor(usedGrant) : undefined,
      approvedBy: request.confirmation?.confirmedBy,
      provenance: provenanceTags.length ? provenanceTags : evalContext.provenance,
      capability: resource.id,
      operation: 'read',
      resourceRefs: [{ id: resource.id }],
      inputHash: hash(readInput, this.confirmationKey),
      decision,
    });
    return { items, receiptId: receipt.id, provenanceTags };
  }

  async prepare(request: { subject: Subject; capability: string; input: unknown; scope?: Scope; purpose?: string; context: RequestContext }): Promise<{ request: ExecutionRequest; inputHash: string; preview: { capability: string; input: unknown; sideEffects: string[]; risk: Risk; uiHints?: UiHints }; obligations: Obligation[]; requiresConfirmation: boolean }> {
    const capability = this.capabilities.get(request.capability); if (!capability) throw new Error('GB_CAPABILITY_NOT_FOUND');
    const errors = validateSchema(request.input, capability.inputSchema); if (errors.length) throw new Error(`GB_INVALID_INPUT:${errors.join(';')}`);
    const operation = capability.operation;
    const purpose = request.purpose ?? request.context.purpose;
    const authReq: AuthorizationRequest = { ...request, purpose, operation, resource: capability, proposedInput: request.input };
    let decision = await this.authorize(authReq);
    if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
      for (const grant of this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope)) {
        const delegatedDecision = this.resolveDelegatedDecisionSync(grant, authReq, decision);
        if (delegatedDecision) { decision = delegatedDecision; break; }
      }
    }
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const baseBinding = {
      capability: capability.id,
      operation,
      input: request.input,
      policyVersion: decision.policyVersion,
      subjectId: request.subject.id,
      ...(request.scope !== undefined ? { scope: request.scope } : {}),
      ...(purpose !== undefined ? { purpose } : {}),
    };
    const baseInputHash = canonicalConfirmationHash(baseBinding, this.confirmationKey);
    // Bind prepared inputHash to the unique decision.requestId so re-prepare() with identical input yields a distinct hash
    // and can NEVER replay a previously approved confirmation.
    const inputHash = canonicalConfirmationHash({
      ...baseBinding,
      requestId: decision.requestId,
    }, this.confirmationKey);
    const expiresAt = this.clock().getTime() + DEFAULT_PREPARED_TTL_MS;
    this.pruneExpiredPrepared();
    if (this.persistence) {
      await this.persistence.savePreparedAction({
        requestId: decision.requestId,
        subjectId: request.subject.id,
        capabilityId: capability.id,
        inputHash,
        input: request.input,
        decision,
        policyVersion: decision.policyVersion,
        expiresAt: new Date(expiresAt).toISOString(),
      });
    }
    setBounded(this.prepared, decision.requestId, {
      decision,
      subjectId: request.subject.id,
      capabilityId: capability.id,
      operation,
      inputHash,
      baseInputHash,
      expiresAt,
    }, MAX_PREPARED_ENTRIES);
    setBounded(this.preparedByHash, inputHash, decision.requestId, MAX_PREPARED_ENTRIES);
    return {
      request: { ...request, purpose, requestId: decision.requestId, operation, resource: capability },
      inputHash,
      preview: { capability: capability.id, input: request.input, sideEffects: capability.sideEffects, risk: capability.risk, uiHints: capability.uiHints },
      obligations: decision.obligations,
      requiresConfirmation: this.requiresConfirmation(capability, decision),
    };
  }

  private async verifyConfirmation(
    confirmation: Confirmation | undefined,
    inputHash: string,
    request: ExecutionRequest,
    capability: Capability,
    decision: Decision,
  ): Promise<boolean> {
    if (!confirmation || !hashesMatch(confirmation.inputHash, inputHash)) return false;
    const requiresHumanReview =
      capability.confirmation === 'human_review'
      || decision.obligations.some(
        obligation => obligation.type === 'human_review' || (obligation.type === 'require_confirmation' && obligation.mode === 'human_review'),
      );

    if (requiresHumanReview) {
      if (request.subject.type === 'user' && request.subject.authenticated && confirmation.confirmedBy === request.subject.id) {
        return await this.approverPolicy({ subject: request.subject, approver: request.subject, capability, input: request.input });
      }
      if (
        confirmation.approverSubject
        && confirmation.approverSubject.id === confirmation.confirmedBy
        && confirmation.approverSubject.authenticated
        && confirmation.approverSubject.type === 'user'
      ) {
        return await this.approverPolicy({ subject: request.subject, approver: confirmation.approverSubject, capability, input: request.input });
      }
      return false;
    }

    // All confirmations route through approverPolicy so host policies (e.g. dual-control / four-eyes) apply consistently.
    if (confirmation.confirmedBy === request.subject.id) {
      return await this.approverPolicy({ subject: request.subject, approver: request.subject, capability, input: request.input });
    }
    if (confirmation.approverSubject && confirmation.approverSubject.id === confirmation.confirmedBy) {
      return await this.approverPolicy({ subject: request.subject, approver: confirmation.approverSubject, capability, input: request.input });
    }
    return false;
  }

  async executeWithResult(request: ExecutionRequest): Promise<{ receipt: Receipt; result?: unknown }> {
    const capability = this.capabilities.get(request.capability);
    const actor = receiptActor(request.subject);
    const onBehalfOf = request.onBehalfOf ?? request.context.onBehalfOf;
    const provenance = request.context.provenance;
    const purpose = request.purpose ?? request.context.purpose;
    const baseBinding = {
      capability: capability ? capability.id : request.capability,
      operation: capability ? capability.operation : (request.operation ?? 'execute'),
      input: request.input,
      policyVersion: this.policy.version(),
      subjectId: request.subject.id,
      ...(request.scope !== undefined ? { scope: request.scope } : {}),
      ...(purpose !== undefined ? { purpose } : {}),
    };
    let baseInputHash: string;
    try {
      baseInputHash = canonicalConfirmationHash(baseBinding, this.confirmationKey);
    } catch {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: request.capability, operation: capability?.operation ?? request.operation ?? 'execute', decision: this.denial(request, 'INVALID_INPUT') }, request.subject) };
    }
    let expectedConfirmHash = baseInputHash;
    if (!capability) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: request.capability, operation: request.operation ?? 'execute', inputHash: baseInputHash, decision: await this.authorize({ ...request, purpose, operation: request.operation ?? 'execute', resource: { id: request.capability } }) }, request.subject) };
    }
    const operation = capability.operation;
    const refs = resourceRefsFor(operation, capability.id, request.input);
    if (operation === 'move') {
      const body = asRecord(request.input);
      if (typeof body?.id !== 'string' || typeof body.toType !== 'string') {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_INPUT') }, request.subject) };
      }
    }
    if (capability.idempotency === 'required' && !request.idempotencyKey) return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'IDEMPOTENCY_KEY_REQUIRED') }, request.subject) };

    // Synchronously validate and reserve single-use actionToken to eliminate async TOCTOU races
    let reservedActionToken: string | undefined;
    if (this.requireActionToken && !request.actionToken) {
      return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_ACTION_TOKEN') }, request.subject) };
    }
    if (request.actionToken) {
      if (this.inFlightActionTokens.has(request.actionToken)) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_ACTION_TOKEN') }, request.subject) };
      }
      const token = this.actionTokens.get(request.actionToken);
      if (!token || token.capability !== capability.id || token.subjectId !== request.subject.id || token.audience !== (request.context.channel ?? 'default') || token.policyVersion !== this.policy.version() || token.expiresAt <= this.clock().getTime()) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_ACTION_TOKEN') }, request.subject) };
      }
      this.inFlightActionTokens.add(request.actionToken);
      reservedActionToken = request.actionToken;
    }

    const releaseActionToken = () => {
      if (reservedActionToken) {
        this.inFlightActionTokens.delete(reservedActionToken);
        reservedActionToken = undefined;
      }
    };
    const consumeActionToken = () => {
      if (reservedActionToken) {
        this.actionTokens.delete(reservedActionToken);
        this.inFlightActionTokens.delete(reservedActionToken);
        reservedActionToken = undefined;
      }
    };

    try {
      const delegated = !!request.delegation;
      if (delegated && !this.validDelegation(request.delegation!, request, capability)) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_DELEGATION') }, request.subject) };
      }

      const errors = validateSchema(request.input, capability.inputSchema);
      if (errors.length) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'INVALID_INPUT') }, request.subject) };
      }

      const authReq: AuthorizationRequest = { ...request, purpose, operation, resource: capability, proposedInput: request.input };
      let decision = await this.authorize(authReq);
      let usedGrant = request.delegation ? this.delegations.get(request.delegation.id) : undefined;
      if (decision.effect !== 'allow' && decision.reasonCode === 'NO_MATCHING_ALLOW' && request.subject.authenticated) {
        const candidates: DelegationGrant[] = [];
        if (request.delegation) {
          if (this.validDelegation(request.delegation, request, capability)) {
            const stored = this.delegations.get(request.delegation.id);
            if (stored) candidates.push(stored);
          }
        } else {
          candidates.push(...this.activeDelegationsFor(request.subject.id, capability.id, operation, purpose, request.scope));
        }
        usedGrant = undefined;
        for (const candidate of candidates) {
          const delegatedDecision = this.resolveDelegatedDecisionSync(candidate, authReq, decision);
          if (delegatedDecision) {
            usedGrant = candidate;
            decision = delegatedDecision;
            break;
          }
        }
      }
      if (decision.effect !== 'allow') {
        if (request.requestId && request.subject.authenticated) {
          const memPrepared = this.prepared.get(request.requestId);
          if (memPrepared && memPrepared.subjectId === request.subject.id && memPrepared.capabilityId === capability.id && memPrepared.decision.policyVersion !== this.policy.version()) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
          }
        }
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision }, request.subject) };
      }

      // Compute idempotency hit BEFORE prepared-consumption rejection so prepared+idempotent retries succeed cleanly
      const idempKey = request.idempotencyKey ? `${request.subject.id}:${capability.id}:${request.idempotencyKey}` : undefined;
      if (idempKey) {
        const prior = this.idempotency.get(idempKey);
        if (prior) {
          if (prior.inputHash !== undefined && !hashesMatch(prior.inputHash, baseInputHash)) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: { ...decision, effect: 'deny', reasonCode: 'IDEMPOTENCY_KEY_CONFLICT' } }, request.subject) };
          }
          const reqBoundHash = request.requestId
            ? canonicalConfirmationHash({ ...baseBinding, requestId: request.requestId }, this.confirmationKey)
            : baseInputHash;
          const retryHash = request.confirmation && hashesMatch(request.confirmation.inputHash, reqBoundHash) ? reqBoundHash : baseInputHash;
          if (this.requiresConfirmation(capability, decision) && !(await this.verifyConfirmation(request.confirmation, retryHash, request, capability, decision))) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: retryHash, decision: { ...decision, effect: 'deny', reasonCode: 'CONFIRMATION_REQUIRED' } }, request.subject) };
          }
          consumeActionToken();
          return { receipt: prior.receipt, result: prior.result };
        }
        const inFlight = this.inFlightIdempotency.get(idempKey);
        if (inFlight) {
          if (!hashesMatch(inFlight.inputHash, baseInputHash)) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: { ...decision, effect: 'deny', reasonCode: 'IDEMPOTENCY_KEY_CONFLICT' } }, request.subject) };
          }
          consumeActionToken();
          return await inFlight.promise;
        }
      }

      let boundPreparedRequestId: string | undefined;
      let hasPreparedBinding = false;
      if (request.requestId) {
        if (this.consumedPreparedIds.has(request.requestId)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
        }
        const reqBoundHash = canonicalConfirmationHash({ ...baseBinding, requestId: request.requestId }, this.confirmationKey);
        const memPrepared = this.prepared.get(request.requestId);
        if (memPrepared) {
          hasPreparedBinding = true;
          boundPreparedRequestId = request.requestId;
          expectedConfirmHash = memPrepared.inputHash;
          if (
            memPrepared.decision.policyVersion !== this.policy.version()
            || memPrepared.subjectId !== request.subject.id
            || memPrepared.capabilityId !== capability.id
            || !hashesMatch(memPrepared.inputHash, reqBoundHash)
            || memPrepared.expiresAt <= this.clock().getTime()
          ) {
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: reqBoundHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
          }
        } else if (this.persistence) {
          let persistedPrepared: Awaited<ReturnType<GrantboundPersistence['preparedAction']>>;
          try {
            persistedPrepared = await this.persistence.preparedAction(request.requestId);
          } catch (error) {
            console.error('Grantbound persistence preparedAction lookup failed', error);
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: reqBoundHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
          }
          if (persistedPrepared) {
            hasPreparedBinding = true;
            boundPreparedRequestId = request.requestId;
            expectedConfirmHash = persistedPrepared.inputHash;
            const expMs = persistedPrepared.expiresAt ? parseTimestampMs(persistedPrepared.expiresAt) : Number.POSITIVE_INFINITY;
            const hashMatchesPrepared = hashesMatch(persistedPrepared.inputHash, reqBoundHash) || hashesMatch(persistedPrepared.inputHash, baseInputHash);
            if (
              persistedPrepared.policyVersion !== this.policy.version()
              || Boolean(persistedPrepared.consumedAt)
              || persistedPrepared.subjectId !== request.subject.id
              || persistedPrepared.capabilityId !== capability.id
              || !hashMatchesPrepared
              || (!Number.isFinite(expMs) && persistedPrepared.expiresAt !== undefined)
              || expMs <= this.clock().getTime()
            ) {
              return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: reqBoundHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
            }
          }
        }
      } else if (request.confirmation) {
        // Even when caller omits requestId, bind to prepared action by confirmation.inputHash to block single-use confirmation replay
        const suppliedHash = request.confirmation.inputHash;
        if (this.consumedPreparedHashes.has(suppliedHash)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: suppliedHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
        }
        const mappedId = this.preparedByHash.get(suppliedHash);
        if (mappedId) {
          const memPrepared = this.prepared.get(mappedId);
          if (
            !memPrepared
            || this.consumedPreparedIds.has(mappedId)
            || memPrepared.decision.policyVersion !== this.policy.version()
            || memPrepared.subjectId !== request.subject.id
            || memPrepared.capabilityId !== capability.id
            || !hashesMatch(memPrepared.baseInputHash, baseInputHash)
            || memPrepared.expiresAt <= this.clock().getTime()
          ) {
            // Do not leak prepared binding across subjects/scopes/inputs: return CONFIRMATION_REQUIRED if subject/input mismatched
            const reason = !memPrepared || this.consumedPreparedIds.has(mappedId) || memPrepared.decision.policyVersion !== this.policy.version() || memPrepared.expiresAt <= this.clock().getTime()
              ? 'PREPARED_DECISION_STALE'
              : 'CONFIRMATION_REQUIRED';
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, reason) }, request.subject) };
          }
          hasPreparedBinding = true;
          boundPreparedRequestId = mappedId;
          expectedConfirmHash = memPrepared.inputHash;
        } else if (this.persistence?.preparedActionByInputHash) {
          const persistedByHash = await this.persistence.preparedActionByInputHash(suppliedHash).catch(() => undefined);
          if (persistedByHash) {
            const expMs = persistedByHash.expiresAt ? parseTimestampMs(persistedByHash.expiresAt) : Number.POSITIVE_INFINITY;
            if (
              Boolean(persistedByHash.consumedAt)
              || persistedByHash.policyVersion !== this.policy.version()
              || expMs <= this.clock().getTime()
            ) {
              return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
            }
            const reqBound = canonicalConfirmationHash({ ...baseBinding, requestId: persistedByHash.requestId }, this.confirmationKey);
            if (
              persistedByHash.subjectId !== request.subject.id
              || persistedByHash.capabilityId !== capability.id
              || (!hashesMatch(persistedByHash.inputHash, reqBound) && !hashesMatch(persistedByHash.inputHash, baseInputHash))
            ) {
              return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: baseInputHash, decision: this.denial(request, 'CONFIRMATION_REQUIRED') }, request.subject) };
            }
            hasPreparedBinding = true;
            boundPreparedRequestId = persistedByHash.requestId;
            expectedConfirmHash = persistedByHash.inputHash;
          }
        }
      }

      // Check confirmation BEFORE consuming rate_limit or budget_cap slots
      const needsConfirm = this.requiresConfirmation(capability, decision);
      if (needsConfirm && !(await this.verifyConfirmation(request.confirmation, expectedConfirmHash, request, capability, decision))) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: { ...decision, effect: 'deny', reasonCode: 'CONFIRMATION_REQUIRED' } }, request.subject) };
      }

      // Validate ALL rate_limit and budget_cap obligations atomically before committing any counters
      const quota = this.evaluateQuotas(request.subject.id, capability.id, decision.obligations, request.context);
      if (!quota.ok) {
        return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: { ...decision, effect: 'deny', reasonCode: quota.reasonCode } }, request.subject) };
      }

      // Consume prepared binding (or unprepared confirmation hash) BEFORE dispatching handler to prevent TOCTOU concurrent replay
      if (boundPreparedRequestId && hasPreparedBinding) {
        if (this.consumedPreparedIds.has(boundPreparedRequestId)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
        }
        this.prepared.delete(boundPreparedRequestId);
        if (this.preparedByHash.get(expectedConfirmHash) === boundPreparedRequestId) {
          this.preparedByHash.delete(expectedConfirmHash);
        }
        addBounded(this.consumedPreparedIds, boundPreparedRequestId, MAX_CONSUMED_PREPARED);
        addBounded(this.consumedPreparedHashes, expectedConfirmHash, MAX_CONSUMED_PREPARED);
        if (this.persistence?.consumePreparedAction) {
          try {
            const consumed = await this.persistence.consumePreparedAction(boundPreparedRequestId);
            if (consumed === false) {
              return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
            }
          } catch (error) {
            console.error('Grantbound persistence consumePreparedAction failed', error);
            return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
          }
        }
      } else if (needsConfirm && request.confirmation) {
        // Also make unprepared confirmations (via confirmationHash() or confirm()) single-use
        if (this.consumedPreparedHashes.has(request.confirmation.inputHash)) {
          return { receipt: await this.recordDenied({ status: 'denied', actor, onBehalfOf, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: this.denial(request, 'PREPARED_DECISION_STALE') }, request.subject) };
        }
        addBounded(this.consumedPreparedHashes, request.confirmation.inputHash, MAX_CONSUMED_PREPARED);
      }

      // Finalize single-use actionToken consumption after all checks succeed
      consumeActionToken();

      this.commitQuotas(quota.pendingRateLimits, quota.pendingBudgets);

      const delegationChain = usedGrant ? this.delegationChainFor(usedGrant) : undefined;
      const approvedBy = request.confirmation?.confirmedBy;
      const redactFields = decision.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields);

      const runExecution = async (): Promise<{ receipt: Receipt; result?: unknown }> => {
        try {
          const rawResult = await capability.handler(request.input, { ...request.context, requestId: decision.requestId, idempotencyKey: request.idempotencyKey, actorId: request.subject.id, signal: request.signal, onProgress: request.onProgress });
          if (this.validateOutputs && rawResult !== undefined) {
            const outErrors = validateSchema(rawResult, capability.outputSchema);
            if (outErrors.length) {
              throw new Error(`GB_INVALID_OUTPUT:${outErrors.join(';')}`);
            }
          }
          const result = redactFields.length > 0 && rawResult !== undefined ? redactValue(rawResult, redactFields) : rawResult;
          const resultSummary = this.summarizeResult({ operation, capability: capability.id, status: 'succeeded', result });
          const receipt = await this.record({ status: 'succeeded', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision, reversibleBy: capability.reversibility !== 'irreversible' ? capability.reverseCapability : undefined, resultSummary });
          if (idempKey) setBounded(this.idempotency, idempKey, { inputHash: baseInputHash, receipt, result }, MAX_IDEMPOTENCY_ENTRIES);
          return { receipt, result };
        } catch (error) {
          const result = { error: error instanceof Error ? error.message : 'unknown error' };
          const receipt = await this.record({ status: 'failed', actor, onBehalfOf, delegationChain, approvedBy, provenance, capability: capability.id, operation, resourceRefs: refs, inputHash: expectedConfirmHash, decision: { ...decision, reasonCode: 'HANDLER_FAILED' }, resultSummary: this.summarizeResult({ operation, capability: capability.id, status: 'failed', result }) });
          return { receipt, result };
        } finally {
          if (idempKey) this.inFlightIdempotency.delete(idempKey);
        }
      };

      const executionPromise = runExecution();
      if (idempKey) this.inFlightIdempotency.set(idempKey, { inputHash: baseInputHash, promise: executionPromise });
      return await executionPromise;
    } finally {
      releaseActionToken();
    }
  }

  async execute(request: ExecutionRequest): Promise<Receipt> {
    const { receipt } = await this.executeWithResult(request);
    return receipt;
  }

  async delegate(request: {
    from: Subject;
    to: Subject;
    capability: string;
    operations: Operation[];
    scope?: Scope;
    purpose?: string;
    context?: RequestContext;
    expiresInMs: number;
    parentGrantId?: string;
    maxDepth?: number;
    enforceAttenuation?: boolean;
    obligations?: Obligation[];
  }): Promise<DelegationGrant> {
    const evalContext: RequestContext = { ...(request.context ?? {}), ...(request.purpose !== undefined ? { purpose: request.purpose } : {}) };
    const actor = receiptActor(request.from);
    if (!request.from.authenticated) {
      await this.recordDenied({ status: 'denied', actor, provenance: evalContext.provenance, capability: request.capability, operation: 'delegate', resourceRefs: [{ id: request.capability }], decision: { requestId: this.nonce(), effect: 'deny', reasonCode: 'NO_ACCOUNT', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() } }, request.from);
      throw new Error('GB_NOT_AUTHORIZED:NO_ACCOUNT');
    }
    if (!Number.isFinite(request.expiresInMs) || request.expiresInMs <= 0) throw new Error('GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS');
    if (!Array.isArray(request.operations) || request.operations.length === 0 || !request.operations.every(isKnownOperation)) {
      throw new Error('GB_INVALID_INPUT:INVALID_OPERATIONS');
    }
    const requestedMaxDepth = request.maxDepth ?? 0;
    if (!Number.isInteger(requestedMaxDepth) || requestedMaxDepth < 0 || requestedMaxDepth > 32) {
      throw new Error('GB_INVALID_INPUT:INVALID_MAX_DEPTH');
    }
    const resource = this.resources.get(request.capability);
    if (!resource && !request.capability.includes('*')) throw new Error('GB_RESOURCE_NOT_FOUND');
    const targetRef: ResourceRef = resource ?? { id: request.capability };
    const expiresAt = new Date(this.clock().getTime() + request.expiresInMs);
    let inheritedObligations: Obligation[] | undefined = request.obligations ? structuredClone(request.obligations) : undefined;
    const appendObligations = (obs: Obligation[]) => {
      if (!obs.length) return;
      inheritedObligations = [...(inheritedObligations ?? []), ...structuredClone(obs)];
    };
    let decisionForReceipt: Decision = { requestId: this.nonce(), effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };

    const denyAndThrow = async (reasonCode: string, decisionOverride?: Decision): Promise<never> => {
      const dec: Decision = decisionOverride ?? { requestId: this.nonce(), effect: 'deny', reasonCode, matchedPolicies: [], obligations: [], policyVersion: this.policy.version() };
      await this.recordDenied({ status: 'denied', actor, provenance: evalContext.provenance, capability: request.capability, operation: 'delegate', resourceRefs: [{ id: request.capability }], decision: dec }, request.from);
      throw new Error(`GB_NOT_AUTHORIZED:${reasonCode}`);
    };

    if (request.parentGrantId) {
      const parent = this.delegations.get(request.parentGrantId);
      if (!parent || parent.to.id !== request.from.id || !this.isDelegationChainValid(parent)) {
        await denyAndThrow('INVALID_PARENT_GRANT');
      }
      const validParent = parent!;
      const parentDepth = validParent.maxDepth ?? 0;
      if (parentDepth <= 0 || requestedMaxDepth >= parentDepth || requestedMaxDepth < 0) {
        await denyAndThrow('DELEGATION_DEPTH_EXCEEDED');
      }
      if (!isPatternSubsetOf(validParent.capability, request.capability)) {
        await denyAndThrow('ATTENUATION_VIOLATION');
      }
      if (!request.operations.every(op => validParent.operations.includes(op))) {
        await denyAndThrow('ATTENUATION_VIOLATION');
      }
      const parentExpMs = parseTimestampMs(validParent.expiresAt);
      if (!Number.isFinite(parentExpMs) || expiresAt.getTime() > parentExpMs) {
        await denyAndThrow('ATTENUATION_VIOLATION');
      }
      if (validParent.purpose && request.purpose !== validParent.purpose) {
        await denyAndThrow('ATTENUATION_VIOLATION');
      }
      if (validParent.scope && !matchesScope(validParent.scope, request.scope)) {
        await denyAndThrow('ATTENUATION_VIOLATION');
      }
      // Check explicit denies and escalate guardrails on sub-delegator for operation: 'delegate'
      const subDelAuth = await this.authorize({ subject: request.from, operation: 'delegate', resource: targetRef, purpose: request.purpose, scope: request.scope, context: evalContext });
      if (subDelAuth.reasonCode === 'EXPLICIT_DENY' || subDelAuth.reasonCode === 'SENSITIVITY_CEILING_EXCEEDED') {
        await denyAndThrow(subDelAuth.reasonCode, subDelAuth);
      }
      const subEscalate = this.escalateRulesFor({ subject: request.from, operation: 'delegate', resource: targetRef, purpose: request.purpose, scope: request.scope, context: evalContext });
      if (validParent.obligations?.length) {
        inheritedObligations = [...structuredClone(validParent.obligations), ...(inheritedObligations ?? [])];
      }
      appendObligations(subDelAuth.obligations);
      for (const rule of subEscalate) appendObligations(rule.obligations ?? []);
      decisionForReceipt = {
        ...subDelAuth,
        effect: 'allow',
        reasonCode: 'DELEGATED_ALLOW',
        matchedPolicies: [...new Set([`delegation:${validParent.id}`, ...subDelAuth.matchedPolicies, ...subEscalate.map(r => r.id)])],
        obligations: inheritedObligations ?? [],
      };
    } else {
      const d = await this.authorize({ subject: request.from, operation: 'delegate', resource: targetRef, purpose: request.purpose, scope: request.scope, context: evalContext });
      if (d.effect !== 'allow') {
        await denyAndThrow(d.reasonCode, d);
      }
      appendObligations(d.obligations);
      decisionForReceipt = d;
      if (this.strictDelegation || request.enforceAttenuation) {
        for (const op of request.operations) {
          const check = await this.authorize({ subject: request.from, operation: op, resource: targetRef, purpose: request.purpose, scope: request.scope, context: evalContext });
          if (check.effect !== 'allow') {
            await denyAndThrow(`ATTENUATION_VIOLATION:${op}`, { ...check, reasonCode: `ATTENUATION_VIOLATION:${op}` });
          }
          appendObligations(check.obligations);
        }
      }
    }

    this.pruneExpiredDelegations();
    const grant: DelegationGrant = cloneDelegation({
      id: this.nonce(),
      from: request.from,
      to: request.to,
      capability: request.capability,
      operations: [...new Set(request.operations)],
      scope: request.scope,
      purpose: request.purpose,
      expiresAt: expiresAt.toISOString(),
      parentGrantId: request.parentGrantId,
      maxDepth: requestedMaxDepth,
      obligations: inheritedObligations,
    });
    if (this.persistence) {
      await this.persistence.appendDelegation(grant);
    }
    this.delegations.set(grant.id, grant);
    await this.record({
      status: 'succeeded',
      actor,
      provenance: evalContext.provenance,
      capability: grant.capability,
      operation: 'delegate',
      resourceRefs: [{ id: grant.capability }],
      decision: decisionForReceipt,
      resultSummary: { grantId: grant.id, to: grant.to.id, operations: grant.operations },
    });
    this.emitViewInvalidation({ type: 'grant_added', policyVersion: this.policy.version(), grantId: grant.id, subjectId: grant.to.id, resourceId: grant.capability, at: this.clock().toISOString() });
    return cloneDelegation(grant);
  }

  /** Revoke a delegation grant and cascade-revoke all descendant grants derived from it. Updates memory synchronously and awaits durable persistence. */
  revokeGrant(grantId: string): Promise<void> {
    const toRevoke = new Set<string>([grantId]);
    let added = true;
    while (added) {
      added = false;
      for (const g of this.delegations.values()) {
        if (g.parentGrantId && toRevoke.has(g.parentGrantId) && !toRevoke.has(g.id)) {
          toRevoke.add(g.id);
          added = true;
        }
      }
    }
    const revokedEntries: Array<{ id: string; existing?: DelegationGrant }> = [];
    for (const id of toRevoke) {
      const existing = this.delegations.get(id);
      this.delegations.delete(id);
      revokedEntries.push({ id, existing });
    }
    if (revokedEntries.some(e => e.existing !== undefined)) {
      this.policy.bumpRevision();
    }
    const nowIso = this.clock().toISOString();
    for (const { id, existing } of revokedEntries) {
      this.emitViewInvalidation({ type: 'grant_revoked', policyVersion: this.policy.version(), grantId: id, subjectId: existing?.to.id, resourceId: existing?.capability, at: nowIso });
    }
    if (!this.persistence) return Promise.resolve();
    const persistence = this.persistence;
    const work = (async () => {
      for (const { id } of revokedEntries) {
        await persistence.revokeGrant(id);
      }
    })();
    this.trackPersistence(work, 'revokeGrant');
    return work;
  }

  async reverse(receiptId: string, request: Omit<ExecutionRequest, 'capability' | 'input'> & { capability?: string }): Promise<Receipt> {
    let original: Receipt | undefined;
    if (this.persistence?.receiptById) {
      original = await this.persistence.receiptById(receiptId);
    }
    if (!original) {
      try {
        original = this.receipts.all().find(receipt => receipt.id === receiptId);
      } catch {
        original = undefined;
      }
    }
    if (!original && this.persistence) {
      const persisted = await this.persistence.receipts();
      original = persisted.find(receipt => receipt.id === receiptId);
    }
    if (!original?.reversibleBy) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: request.capability ?? 'unknown', operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: request.capability ?? 'unknown', input: { receiptId } }, 'RECEIPT_NOT_REVERSIBLE') }, request.subject);
    }
    if (request.capability && request.capability !== original.reversibleBy) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: request.capability, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: request.capability, input: { receiptId } }, 'REVERSAL_CAPABILITY_MISMATCH') }, request.subject);
    }
    if (this.reversedReceipts.has(receiptId) || Boolean(original.reversedAt)) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'RECEIPT_ALREADY_REVERSED') }, request.subject);
    }
    if (!request.subject.authenticated) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'NO_ACCOUNT') }, request.subject);
    }
    const isOriginalActor = original.actor.id === request.subject.id;
    if (!isOriginalActor) {
      const canInspectOriginal = await this.authorize({ subject: request.subject, operation: 'read', resource: { id: original.capability }, context: request.context });
      if (canInspectOriginal.effect !== 'allow') {
        return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'NOT_AUTHORIZED_TO_REVERSE') }, request.subject);
      }
    }
    // Synchronously claim in-process lock, then atomically claim DB row BEFORE dispatching reversal capability
    if (this.reversedReceipts.has(receiptId)) {
      return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'RECEIPT_ALREADY_REVERSED') }, request.subject);
    }
    this.reversedReceipts.add(receiptId);
    const reversedAt = this.clock().toISOString();
    let claimedInPersistence = false;
    if (this.persistence?.markReceiptReversed) {
      const claimed = await this.persistence.markReceiptReversed(receiptId, reversedAt);
      if (claimed === false) {
        this.reversedReceipts.delete(receiptId);
        return this.recordDenied({ status: 'denied', actor: receiptActor(request.subject), capability: original.reversibleBy, operation: 'execute', inputHash: hash({ receiptId }, this.confirmationKey), decision: this.denial({ ...request, capability: original.reversibleBy, input: { receiptId } }, 'RECEIPT_ALREADY_REVERSED') }, request.subject);
      }
      claimedInPersistence = true;
    }
    const result = await this.execute({ ...request, capability: original.reversibleBy, input: { receiptId, original: original.resultSummary }, context: { ...request.context, purpose: request.purpose ?? 'reverse' } });
    if (result.status !== 'succeeded') {
      this.reversedReceipts.delete(receiptId);
      if (claimedInPersistence && this.persistence?.unmarkReceiptReversed) {
        await this.persistence.unmarkReceiptReversed(receiptId).catch(() => {});
      }
    } else {
      original.reversedAt = reversedAt;
    }
    return result;
  }

  confirm(
    token: string,
    input: unknown,
    subjectId: string,
    approverSubject?: Subject,
    options?: { audience?: string; scope?: Scope; purpose?: string; requestId?: string },
  ): Confirmation {
    const action = this.actionTokens.get(token);
    if (!action || action.expiresAt <= this.clock().getTime()) throw new Error('INVALID_ACTION_TOKEN');
    if (action.policyVersion !== this.policy.version()) throw new Error('INVALID_ACTION_TOKEN');
    if (options?.audience && action.audience !== options.audience) throw new Error('INVALID_ACTION_TOKEN');
    if (action.subjectId !== subjectId) {
      if (!approverSubject || approverSubject.id !== subjectId || !approverSubject.authenticated || approverSubject.type !== 'user') {
        throw new Error('INVALID_ACTION_TOKEN');
      }
    }
    const capability = this.capabilities.get(action.capability);
    return {
      inputHash: canonicalConfirmationHash({
        capability: action.capability,
        operation: capability?.operation ?? 'execute',
        input,
        policyVersion: action.policyVersion,
        subjectId: action.subjectId,
        ...(options?.scope !== undefined ? { scope: options.scope } : {}),
        ...(options?.purpose !== undefined ? { purpose: options.purpose } : {}),
        ...(options?.requestId !== undefined ? { requestId: options.requestId } : {}),
      }, this.confirmationKey),
      confirmedBy: subjectId,
      approverSubject,
    };
  }

  async subscribe(request: { subject: Subject; resource: string; events: string[]; scope?: Scope; context: RequestContext }): Promise<Subscription> {
    const resource = this.resources.get(request.resource); if (!resource) throw new Error('GB_RESOURCE_NOT_FOUND');
    const decision = this.authorizeReadOrDelegatedSync(request.subject, resource, request.context, request.scope);
    if (decision.effect !== 'allow') throw new Error(`GB_NOT_AUTHORIZED:${decision.reasonCode}`);
    const subs = this.subscriptions.get(request.resource) ?? new Set<ActiveSubscription>();
    this.subscriptions.set(request.resource, subs);
    const active: ActiveSubscription = {
      request,
      decision,
      eventCallbacks: new Set(),
      accessRemovedCallbacks: new Set(),
      closed: false,
    };
    subs.add(active);
    return {
      on: (event, callback) => {
        if (active.closed) return;
        if (event === 'event') active.eventCallbacks.add(callback);
        else if (event === 'access_removed') active.accessRemovedCallbacks.add(callback);
      },
      close: () => {
        active.closed = true;
        active.eventCallbacks.clear();
        active.accessRemovedCallbacks.clear();
        subs.delete(active);
        if (subs.size === 0) this.subscriptions.delete(request.resource);
      },
    };
  }

  publish(event: ResourceEvent): void {
    const subs = this.subscriptions.get(event.resource.id);
    if (!subs) return;
    const resource = this.resources.get(event.resource.id);
    for (const sub of [...subs]) {
      if (sub.closed) {
        subs.delete(sub);
        continue;
      }
      const nextDecision = resource ? this.authorizeReadOrDelegatedSync(sub.request.subject, resource, sub.request.context, sub.request.scope) : undefined;
      if (!nextDecision || nextDecision.effect !== 'allow') {
        this.revokeSubscription(sub, subs, event.resource.id);
        continue;
      }
      sub.decision = nextDecision;
      if (sub.request.events.length > 0 && !sub.request.events.includes('*') && !sub.request.events.includes(event.type)) {
        continue;
      }
      const redactFields = sub.decision.obligations.filter(o => o.type === 'redact').flatMap(o => o.fields);
      const delivered: ResourceEvent = redactFields.length > 0 && event.data !== undefined
        ? { ...event, data: redactValue(event.data, redactFields) }
        : event;
      for (const callback of [...sub.eventCallbacks]) callback(delivered);
    }
    if (subs.size === 0) this.subscriptions.delete(event.resource.id);
  }

  private validDelegation(grant: DelegationGrant, request: ExecutionRequest, capability: Capability): boolean {
    const purpose = request.purpose ?? request.context.purpose;
    return request.subject.authenticated && this.isDelegationChainValid(grant) && grant.to.id === request.subject.id && matchesResourcePattern(grant.capability, capability.id) && grant.operations.includes(capability.operation) && (!grant.purpose || grant.purpose === purpose) && matchesScope(grant.scope, request.scope);
  }
  private denial(request: ExecutionRequest, reasonCode: string): Decision { return { requestId: request.requestId ?? this.nonce(), effect: 'deny', reasonCode, matchedPolicies: [], obligations: [], policyVersion: this.policy.version() }; }
  private shouldWriteDenied(context: DeniedReceiptContext): boolean {
    const setting = this.writeDeniedReceipts;
    if (setting === false) return false;
    if (typeof setting === 'function') return setting(context);
    return true;
  }
  private async finalizeAndAppendReceipt(receipt: Receipt): Promise<void> {
    if (this.receipts.appendWithSigner) {
      await this.receipts.appendWithSigner(receipt, this.signReceipt);
      return;
    }
    if (this.signReceipt) {
      receipt.signature = await this.signReceipt(receipt);
    }
    await this.receipts.append(receipt);
  }
  private async recordDenied(input: Omit<Receipt, 'id' | 'createdAt'>, deniedSubject?: Subject): Promise<Receipt> {
    const receipt: Receipt = { ...input, status: 'denied' as const, resultSummary: undefined, confirmation: undefined, id: this.nonce(), createdAt: this.clock().toISOString() };
    delete receipt.resultSummary;
    if (this.shouldWriteDenied({ operation: receipt.operation ?? 'execute', capability: receipt.capability, actor: receipt.actor, reasonCode: receipt.decision.reasonCode, subject: deniedSubject })) {
      try { await this.finalizeAndAppendReceipt(receipt); }
      catch (error) {
        console.error('Grantbound denied-receipt write failed', error);
      }
    }
    return receipt;
  }
  private async record(input: Omit<Receipt, 'id' | 'createdAt'>): Promise<Receipt> {
    const receipt: Receipt = { ...input, id: this.nonce(), createdAt: this.clock().toISOString() };
    await this.finalizeAndAppendReceipt(receipt);
    return receipt;
  }
}

export interface ResourceEvent { resource: ResourceRef; type: string; data?: unknown; }
export interface Subscription { on(event: 'event' | 'access_removed', callback: (event: ResourceEvent) => void): void; close(): void; }
export interface IdentityAdapter { resolve(request: unknown): Promise<Subject> | Subject; }
export interface PolicyAdapter { authorize(request: AuthorizationRequest): Promise<Decision> | Decision; policyVersion(): string; }
export interface CapabilityAdapter { capabilityId: string; invoke(input: unknown, context: ExecutionContext): Promise<unknown>; }
export interface RendererAdapter<T> { render(view: AuthorizedView, target: T): unknown; }
export interface GrantboundOptions {
  registry?: Array<Resource | Capability>;
  receipts?: ReceiptSink;
  persistence?: GrantboundPersistence;
  clock?: Clock;
  nonce?: NonceProvider;
  /** HMAC key for confirmation hashes. Defaults to a per-instance 256-bit CSPRNG key when omitted. */
  confirmationKey?: string;
  /** When false or when the function returns false, denied receipts are not persisted. Default true. */
  writeDeniedReceipts?: WriteDeniedReceipts;
  /** Host hook for receipt result summaries. Default drops delete bodies and keeps ids/counts only. */
  summarizeResult?: (context: ResultSummaryContext) => unknown | undefined;
  /** Custom policy deciding whether an approverSubject may confirm a prepared action for another subject (e.g. human approving agent). */
  approverPolicy?: ApproverPolicy;
  /** When true (default), delegate() requires `from` to hold every delegated operation and re-validates the root delegator at execution time. */
  strictDelegation?: boolean;
  /** When true (default), any matching `deny` policy overrides `allow` policies regardless of priority. Set false for legacy priority-band override semantics. */
  denyOverrides?: boolean;
  /** When true, every execute/executeWithResult call must supply a valid single-use actionToken minted by project(). Default false. */
  requireActionToken?: boolean;
  /** When true, validate handler return values against Capability.outputSchema before recording success. Default false. */
  validateOutputs?: boolean;
  /** Optional live subject resolver used when re-authorizing delegators in active delegation chains. */
  resolveSubject?: (subjectId: string) => Subject | undefined;
  /** Enable SHA-256 hash chaining on built-in MemoryReceiptSink / PersistentReceiptSink. Default true. */
  hashChainReceipts?: boolean;
  /** Optional cryptographic signature hook invoked on every receipt AFTER hash-chain fields are assigned and BEFORE persistence. */
  signReceipt?: (receipt: Receipt) => string | Promise<string>;
  /** Maximum priority allowed for non-system custom policies (e.g. 49 to reserve >= 50 for system guardrails). */
  maxCustomPolicyPriority?: number;
  /** Automatically persist declarative policy mutations (`allow`/`deny`/`guardrail`/`replace`/`remove`) when `persistence` is configured. Default true. */
  persistPolicies?: boolean;
}
export function createGrantbound(options: GrantboundOptions = {}): Grantbound { const grantbound = new Grantbound(options); for (const item of options.registry ?? []) grantbound.register(item); return grantbound; }
/** Convenience: creates a Grantbound and documents that the policy starts closed. Use this at the top of host setup to make the deny-by-default guarantee explicit. */
export function denyByDefault(options: GrantboundOptions = {}): Grantbound { return createGrantbound(options); }
export function verifyActionToken(view: AuthorizedView, token: string): AuthorizedCapability | undefined { return view.capabilities.find(capability => capability.actionToken === token); }
export function canonicalInputHash(input: unknown, confirmationKey?: string): string { return hash(input, confirmationKey); }
export function canonicalConfirmationHash(
  binding: { capability: string; operation: Operation; input: unknown; policyVersion?: string; subjectId?: string; scope?: Scope; purpose?: string; requestId?: string },
  confirmationKey?: string,
): string {
  return hash(binding, confirmationKey);
}
export function hashesMatch(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}
export function operationFromCapabilityId(capabilityId: string): Operation {
  const suffix = capabilityId.split('.').pop() ?? '';
  return isKnownOperation(suffix) ? suffix : 'read';
}
function applyDeleteDefaults(resource: Resource | Capability): Resource | Capability {
  if (resource.type !== 'capability' || !('handler' in resource) || resource.operation !== 'delete') return resource;
  return { ...resource, risk: resource.risk ?? 'high', confirmation: resource.confirmation ?? 'explicit' };
}
export function subject(id: string, attributes: Record<string, unknown> = {}, authenticated = true): Subject {
  const type: Subject['type'] = id.startsWith('agent:')
    ? 'agent'
    : id.startsWith('service:')
      ? 'service'
      : id.startsWith('group:')
        ? 'group'
        : 'user';
  return { id, type, authenticated, attributes };
}
export function resource(id: string, version = '1.0'): ResourceRef { return { id, version }; }
export function capability(id: string): ResourceRef { return { id }; }
export type DefineCapabilityInput = Omit<Capability, 'type' | 'risk' | 'confirmation'> & { risk?: Risk; confirmation?: ConfirmationMode };
export function defineCapability(config: DefineCapabilityInput): Capability {
  const isDelete = config.operation === 'delete';
  return { ...config, type: 'capability', risk: config.risk ?? (isDelete ? 'high' : 'medium'), confirmation: config.confirmation ?? (isDelete ? 'explicit' : 'none') };
}
export function inMemoryReceipts(): MemoryReceiptSink { return new MemoryReceiptSink(); }
export const conditions = {
  subjectIs: (id: string): Condition => request => request.subject.id === id,
  roleIs: (role: string): Condition => request => request.subject.attributes.role === role || (Array.isArray(request.subject.attributes.roles) && request.subject.attributes.roles.includes(role)),
  ownerIsSubject: (owner: string): Condition => request => owner === request.subject.id,
  resourceInWorkspace: (workspace: string): Condition => request => request.scope?.workspace === workspace || request.context.workspace === workspace || request.context.workspaceId === workspace,
  fieldsWithin: (fields: string[]): Condition => request => { const requested = (request.context.fields ?? request.scope?.fields) as unknown; return Array.isArray(requested) && requested.every(field => fields.includes(String(field))); },
  purposeIs: (purpose: string): Condition => request => request.purpose === purpose,
  approvalPresent: (approval: string): Condition => request => request.context.approval === approval || request.context.approvalId === approval,
  timeBetween: (startHour: number, endHour: number): Condition => request => {
    const now = request.context.now instanceof Date && Number.isFinite(request.context.now.getTime()) ? request.context.now : new Date();
    const hour = now.getUTCHours();
    if (startHour <= endHour) return hour >= startHour && hour < endHour;
    // Overnight window (e.g. 22 -> 6)
    return hour >= startHour || hour < endHour;
  },
  deviceTrustAtLeast: (level: number): Condition => request => {
    const v = request.context.deviceTrust;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v >= level;
  },
  mfaRecent: (maxAgeMs: number): Condition => request => {
    const v = request.context.mfaAgeMs;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= maxAgeMs;
  },
  recipientCountAtMost: (max: number): Condition => request => Array.isArray((request.proposedInput as Record<string, unknown> | undefined)?.recipients) && ((request.proposedInput as Record<string, unknown>).recipients as unknown[]).length <= max,
  amountAtMost: (max: number): Condition => request => {
    const v = (request.proposedInput as Record<string, unknown> | undefined)?.amount;
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max;
  },
  domainIs: (domain: string): Condition => request => (request.proposedInput as Record<string, unknown> | undefined)?.domain === domain,
  queryContainsNoSecrets: (patterns: string[] = ['password', 'token', 'secret']): Condition => request => {
    try {
      const value = JSON.stringify(
        { proposedInput: request.proposedInput, context: request.context },
        (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
      ).toLowerCase();
      return patterns.every(pattern => !value.includes(pattern.toLowerCase()));
    } catch {
      return false;
    }
  },
  inputFieldEquals: (field: string, expected: unknown): Condition => request => (request.proposedInput as Record<string, unknown> | undefined)?.[field] === expected,
  /** Declarative (serializable) condition helpers */
  inputPrefix: (field: string, prefix: string): DeclarativeCondition => ({ field: `input.${field}`, op: 'prefix', value: prefix }),
  inputEq: (field: string, value: unknown): DeclarativeCondition => ({ field: `input.${field}`, op: 'eq', value }),
  provenanceAbsent: (tag: string): DeclarativeCondition => ({ field: 'context.provenance', op: 'absent', value: tag }),
  provenancePresent: (tag: string): DeclarativeCondition => ({ field: 'context.provenance', op: 'present', value: tag }),
};

export const requireConfirmation = (mode: ConfirmationMode = 'explicit'): Obligation => ({ type: 'require_confirmation', mode });
export const writeReceipt = (): Obligation => ({ type: 'write_receipt' });
export const redact = (fields: string[]): Obligation => ({ type: 'redact', fields });
export const previewChanges = (): Obligation => ({ type: 'preview_changes' });
export const requireHumanReview = (): Obligation => ({ type: 'human_review' });
export const rateLimit = (maxCalls: number, windowMs: number): Obligation => ({ type: 'rate_limit', maxCalls, windowMs });
export const budgetCap = (maxUnits: number, windowMs?: number): Obligation => ({ type: 'budget_cap', maxUnits, ...(windowMs !== undefined ? { windowMs } : {}) });

export interface MCPRequest { jsonrpc: '2.0'; id?: string | number; method: string; params?: Record<string, unknown>; }
export interface MCPResponse { jsonrpc: '2.0'; id?: string | number; result?: unknown; error?: { code: number; message: string }; }
export interface MCPPrompt { name: string; description?: string; arguments?: Array<{ name: string; required?: boolean }>; get: (args: Record<string, unknown>, subject: Subject) => Promise<unknown> | unknown; }
export interface MCPSession { id: string; subject: Subject; purpose?: string; transport: 'stdio' | 'streamable_http'; policyVersion: string; createdAt: string; expiresAt: string; }

function sanitizeMcpContext(raw: unknown): RequestContext {
  const record = asRecord(raw);
  const out: RequestContext = {};
  if (typeof record?.purpose === 'string') out.purpose = record.purpose;
  if (typeof record?.channel === 'string') out.channel = record.channel;
  return out;
}

function sanitizeMcpConfirmation(raw: unknown): Confirmation | undefined {
  const record = asRecord(raw);
  if (!record || typeof record.inputHash !== 'string' || typeof record.confirmedBy !== 'string') return undefined;
  // Never trust wire-supplied approverSubject; hosts must verify approvals via resolveConfirmation.
  return { inputHash: record.inputHash, confirmedBy: record.confirmedBy };
}

function sanitizeMcpError(error: unknown): string {
  if (error instanceof Error && /^GB_[A-Z0-9_]+(?::[^\r\n]*)?$/.test(error.message)) {
    return error.message.slice(0, 200);
  }
  return 'Request failed';
}

function sanitizeReceiptForWire(receipt: Receipt, exposePolicyMetadata: boolean): Receipt {
  if (exposePolicyMetadata) return receipt;
  return {
    ...receipt,
    decision: {
      ...receipt.decision,
      matchedPolicies: [],
      policyVersion: 'redacted',
    },
  };
}

function mcpAnnotationsFor(cap: AuthorizedCapability): { readOnlyHint: boolean; destructiveHint: boolean; idempotentHint: boolean; openWorldHint: boolean } {
  const isReadOnly = cap.operation === 'read' || cap.operation === 'discover' || cap.operation === 'inspect';
  const isDestructive = cap.operation === 'delete' || cap.risk === 'high' || cap.risk === 'critical';
  const isIdempotent = isReadOnly || cap.sideEffects.length === 0;
  const openWorldHint = cap.sideEffects.some(se => /external|network|email|http|webhook|send|publish/i.test(se));
  return { readOnlyHint: isReadOnly, destructiveHint: isDestructive, idempotentHint: isIdempotent, openWorldHint };
}

const MAX_MCP_SUBSCRIPTIONS = 1024;

export interface CreateMCPServerOptions {
  grantbound: Grantbound;
  name: string;
  authenticate?: (request: MCPRequest) => Promise<Subject> | Subject;
  resolveContext?: (request: MCPRequest, subject: Subject, clientContext: RequestContext) => Promise<RequestContext> | RequestContext;
  resolveScope?: (request: MCPRequest, subject: Subject, rawScope: Scope | undefined) => Promise<Scope | undefined> | Scope | undefined;
  resolveConfirmation?: (request: MCPRequest, subject: Subject, rawConfirmation: Confirmation | undefined) => Promise<Confirmation | undefined> | Confirmation | undefined;
  /** Callback invoked when subscribed resources emit updates or lose access. */
  onResourceEvent?: (notification: { subscriptionId: string; subjectId: string; uri: string; event: ResourceEvent }) => void;
  prompts?: MCPPrompt[];
  /** When true, include `matchedPolicies` and `policyVersion` in MCP tool call receipts. Default false (redacted to prevent policy enumeration). */
  exposePolicyMetadata?: boolean;
  /** When true, unregistered prompts require an explicit policy instead of allowing any authenticated subject. Default false. */
  requireExplicitPromptPolicy?: boolean;
  /** When true, `tools/list` also includes capabilities with `discover` access (marked with `_grantbound.callable: false`). Default false. */
  listDiscoverableTools?: boolean;
}

export function createMCPServer(options: CreateMCPServerOptions) {
  const { grantbound } = options;
  const ANONYMOUS_MCP_SUBJECT: Subject = { id: 'anonymous', type: 'service', authenticated: false, attributes: {} };
  const activeSubscriptions = new Map<string, { subjectId: string; resourceId: string; subscription: Subscription }>();
  const promptResourceId = (promptName: string): string | undefined => {
    if (grantbound.getResource(`prompt:${promptName}`)) return `prompt:${promptName}`;
    if (grantbound.getResource(promptName)) return promptName;
    return undefined;
  };
  return {
    async handle(request: MCPRequest): Promise<MCPResponse> {
      try {
        if (request.method === 'ping') {
          return { jsonrpc: '2.0', id: request.id, result: {} };
        }
        if (request.method === 'notifications/initialized') {
          return { jsonrpc: '2.0', id: request.id, result: {} };
        }
        const params = request.params ?? {};
        const subjectValue = options.authenticate ? await options.authenticate(request) : { ...ANONYMOUS_MCP_SUBJECT, attributes: {} };
        const clientContext = sanitizeMcpContext(params.context);
        const context = options.resolveContext ? await options.resolveContext(request, subjectValue, clientContext) : clientContext;
        const rawScope = asRecord(params.scope) as Scope | undefined;
        const scope = options.resolveScope ? await options.resolveScope(request, subjectValue, rawScope) : undefined;
        const session: MCPSession = { id: randomUUID(), subject: subjectValue, purpose: context.purpose, transport: context.channel === 'stdio' ? 'stdio' : 'streamable_http', policyVersion: grantbound.policy.version(), createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 24 * 60 * 60_000).toISOString() };
        if (request.method === 'initialize') {
          return {
            jsonrpc: '2.0',
            id: request.id,
            result: {
              protocolVersion: '2025-06-18',
              serverInfo: { name: options.name, version: '0.5.0' },
              capabilities: { resources: { subscribe: true }, tools: { listChanged: true }, prompts: { listChanged: false } },
              _grantbound: { session, operations: OPERATIONS },
            },
          };
        }
        if (request.method === 'resources/list') {
          return { jsonrpc: '2.0', id: request.id, result: { resources: await grantbound.discover({ subject: subjectValue, scope, purpose: context.purpose, context }) } };
        }
        if (request.method === 'resources/prepare') {
          const uri = String(params.uri ?? '');
          const id = uri.replace(/^grantbound:\/\//, '');
          const query = asRecord(params.query);
          const fields = Array.isArray(params.fields) ? params.fields.filter((f): f is string => typeof f === 'string') : undefined;
          const prepared = await grantbound.prepareRead({ subject: subjectValue, resource: id, query, fields, scope, purpose: context.purpose, context });
          return {
            jsonrpc: '2.0',
            id: request.id,
            result: {
              requestId: prepared.request.requestId,
              inputHash: prepared.inputHash,
              requiresConfirmation: prepared.requiresConfirmation,
              obligations: prepared.obligations,
            },
          };
        }
        if (request.method === 'resources/read') {
          const uri = String(params.uri ?? '');
          const id = uri.replace(/^grantbound:\/\//, '');
          const query = asRecord(params.query);
          const fields = Array.isArray(params.fields) ? params.fields.filter((f): f is string => typeof f === 'string') : undefined;
          const wireConfirmation = sanitizeMcpConfirmation(params.confirmation);
          const confirmation = options.resolveConfirmation
            ? await options.resolveConfirmation(request, subjectValue, wireConfirmation)
            : wireConfirmation;
          const requestId = typeof params.requestId === 'string' && params.requestId ? params.requestId : undefined;
          return {
            jsonrpc: '2.0',
            id: request.id,
            result: await grantbound.read({
              requestId,
              subject: subjectValue,
              resource: id,
              query,
              fields,
              scope,
              purpose: context.purpose,
              confirmation,
              delegation: params.delegation as DelegationGrant | undefined,
              context,
            }),
          };
        }
        if (request.method === 'resources/templates/list') {
          const view = await grantbound.project({ subject: subjectValue, scope, context, issueTokens: false });
          const templates = view.resources.filter(r => r.visibility === 'inspectable' || r.visibility === 'readable' || r.visibility === 'usable').map(r => ({ uriTemplate: `grantbound://${r.ref.id}`, name: r.ref.id, schema: r.schema }));
          return { jsonrpc: '2.0', id: request.id, result: { resourceTemplates: templates } };
        }
        if (request.method === 'tools/list') {
          const view = await grantbound.project({ subject: subjectValue, goal: String(params.goal ?? ''), scope, context });
          const tools: Array<Record<string, unknown>> = view.capabilities.map(c => ({
            name: c.id,
            description: c.description ?? `${c.id} (${c.risk} risk)`,
            inputSchema: c.inputSchema,
            annotations: mcpAnnotationsFor(c),
            _grantbound: { ...c, callable: true },
          }));
          if (options.listDiscoverableTools) {
            const seen = new Set(view.capabilities.map(c => c.id));
            for (const cap of grantbound.listCapabilities()) {
              if (seen.has(cap.id)) continue;
              if (grantbound.isDiscoverableSync(cap, subjectValue, context)) {
                tools.push({
                  name: cap.id,
                  description: cap.description ?? `${cap.id} (${cap.risk} risk)`,
                  inputSchema: cap.inputSchema,
                  _grantbound: { id: cap.id, operation: cap.operation, risk: cap.risk, confirmation: cap.confirmation, callable: false },
                });
              }
            }
          }
          return { jsonrpc: '2.0', id: request.id, result: { tools } };
        }
        if (request.method === 'tools/prepare') {
          const name = String(params.name ?? '');
          const args = params.arguments ?? {};
          const prepared = await grantbound.prepare({
            subject: subjectValue,
            capability: name,
            input: args,
            scope,
            purpose: context.purpose,
            context,
          });
          return {
            jsonrpc: '2.0',
            id: request.id,
            result: {
              requestId: prepared.request.requestId,
              inputHash: prepared.inputHash,
              requiresConfirmation: prepared.requiresConfirmation,
              preview: prepared.preview,
              obligations: prepared.obligations,
            },
          };
        }
        if (request.method === 'tools/call') {
          const name = String(params.name ?? '');
          const args = params.arguments ?? {};
          const wireConfirmation = sanitizeMcpConfirmation(params.confirmation);
          const confirmation = options.resolveConfirmation
            ? await options.resolveConfirmation(request, subjectValue, wireConfirmation)
            : wireConfirmation;
          const idempotencyKey = typeof params.idempotencyKey === 'string' && params.idempotencyKey ? params.idempotencyKey : undefined;
          const actionToken = typeof params.actionToken === 'string' ? params.actionToken : undefined;
          const requestId = typeof params.requestId === 'string' && params.requestId ? params.requestId : undefined;
          const { receipt, result } = await grantbound.executeWithResult({
            requestId,
            subject: subjectValue,
            capability: name,
            input: args,
            scope,
            purpose: context.purpose,
            context,
            confirmation,
            idempotencyKey,
            actionToken,
            delegation: params.delegation as DelegationGrant | undefined,
          });
          const wireReceipt = sanitizeReceiptForWire(receipt, options.exposePolicyMetadata ?? false);
          return {
            jsonrpc: '2.0',
            id: request.id,
            result: {
              isError: receipt.status !== 'succeeded',
              content: [{ type: 'text', text: JSON.stringify(wireReceipt) }],
              structuredContent: {
                receipt: wireReceipt,
                ...(result !== undefined ? { result } : {}),
              },
            },
          };
        }
        if (request.method === 'prompts/list') {
          const visible: Array<{ name: string; description?: string; arguments?: MCPPrompt['arguments'] }> = [];
          for (const prompt of options.prompts ?? []) {
            const resId = promptResourceId(prompt.name);
            if (resId) {
              const d = await grantbound.authorize({ subject: subjectValue, operation: 'discover', resource: { id: resId }, scope, purpose: context.purpose, context });
              if (d.effect !== 'allow') continue;
            } else if (options.requireExplicitPromptPolicy) {
              const d = await grantbound.authorize({ subject: subjectValue, operation: 'discover', resource: { id: `prompt:${prompt.name}` }, scope, purpose: context.purpose, context });
              if (d.effect !== 'allow') continue;
            } else if (!subjectValue.authenticated) {
              continue;
            }
            visible.push({ name: prompt.name, description: prompt.description, arguments: prompt.arguments });
          }
          return { jsonrpc: '2.0', id: request.id, result: { prompts: visible } };
        }
        if (request.method === 'prompts/get') {
          const promptName = String(params.name ?? '');
          const prompt = (options.prompts ?? []).find(item => item.name === promptName);
          if (!prompt) return { jsonrpc: '2.0', id: request.id, error: { code: -32602, message: 'Prompt not found' } };
          const resId = promptResourceId(prompt.name);
          let promptDecision: Decision | undefined;
          if (resId) {
            const sim = await grantbound.simulate({ subject: subjectValue, operation: 'read', resource: { id: resId }, scope, purpose: context.purpose, context });
            promptDecision = sim.decision;
            if (promptDecision.effect !== 'allow') return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: `GB_NOT_AUTHORIZED:${promptDecision.reasonCode}` } };
          } else if (options.requireExplicitPromptPolicy) {
            const sim = await grantbound.simulate({ subject: subjectValue, operation: 'read', resource: { id: `prompt:${prompt.name}` }, scope, purpose: context.purpose, context });
            promptDecision = sim.decision;
            if (promptDecision.effect !== 'allow') return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: `GB_NOT_AUTHORIZED:${promptDecision.reasonCode}` } };
          } else if (!subjectValue.authenticated) {
            return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'GB_NOT_AUTHORIZED:NO_ACCOUNT' } };
          } else {
            promptDecision = { requestId: randomUUID(), effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: grantbound.policy.version() };
          }
          const promptResult = await prompt.get((params.arguments as Record<string, unknown>) ?? {}, subjectValue);
          await grantbound.receipts.append({
            id: randomUUID(),
            status: 'succeeded',
            actor: receiptActor(subjectValue),
            provenance: context.provenance,
            capability: resId ?? `prompt:${prompt.name}`,
            operation: 'read',
            resourceRefs: [{ id: resId ?? `prompt:${prompt.name}` }],
            decision: promptDecision,
            createdAt: new Date().toISOString(),
          });
          return { jsonrpc: '2.0', id: request.id, result: promptResult };
        }
        if (request.method === 'resources/subscribe') {
          if (activeSubscriptions.size >= MAX_MCP_SUBSCRIPTIONS) {
            return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: 'GB_SUBSCRIPTION_LIMIT_REACHED' } };
          }
          const uri = String(params.uri ?? '');
          const resourceId = uri.replace(/^grantbound:\/\//, '');
          const subscription = await grantbound.subscribe({ subject: subjectValue, resource: resourceId, events: (params.events as string[]) ?? ['updated'], scope, context });
          const subscriptionId = randomUUID();
          activeSubscriptions.set(subscriptionId, { subjectId: subjectValue.id, resourceId, subscription });
          subscription.on('event', event => {
            options.onResourceEvent?.({ subscriptionId, subjectId: subjectValue.id, uri: `grantbound://${resourceId}`, event });
          });
          subscription.on('access_removed', event => {
            activeSubscriptions.delete(subscriptionId);
            options.onResourceEvent?.({ subscriptionId, subjectId: subjectValue.id, uri: `grantbound://${resourceId}`, event });
          });
          return { jsonrpc: '2.0', id: request.id, result: { subscribed: true, subscriptionId, close: typeof subscription.close === 'function' } };
        }
        if (request.method === 'resources/unsubscribe') {
          const subscriptionId = typeof params.subscriptionId === 'string' ? params.subscriptionId : undefined;
          const uri = typeof params.uri === 'string' ? params.uri.replace(/^grantbound:\/\//, '') : undefined;
          let closed = 0;
          if (subscriptionId) {
            const entry = activeSubscriptions.get(subscriptionId);
            if (entry && entry.subjectId === subjectValue.id) {
              entry.subscription.close();
              activeSubscriptions.delete(subscriptionId);
              closed++;
            }
          } else if (uri) {
            for (const [id, entry] of [...activeSubscriptions.entries()]) {
              if (entry.subjectId === subjectValue.id && entry.resourceId === uri) {
                entry.subscription.close();
                activeSubscriptions.delete(id);
                closed++;
              }
            }
          }
          return { jsonrpc: '2.0', id: request.id, result: { unsubscribed: closed > 0, closed } };
        }
        return { jsonrpc: '2.0', id: request.id, error: { code: -32601, message: 'Method not found' } };
      } catch (error) { return { jsonrpc: '2.0', id: request.id, error: { code: -32000, message: sanitizeMcpError(error) } }; }
    },
    closeAllSubscriptions(): void {
      for (const entry of activeSubscriptions.values()) entry.subscription.close();
      activeSubscriptions.clear();
    },
  };
}
