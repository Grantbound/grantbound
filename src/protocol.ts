import { randomBytes } from 'node:crypto';
import type { AuthorizedCapability, AuthorizedView, ExecutionRequest, Receipt, Subject } from './runtime.js';

export interface ActionTokenClaims {
  token: string;
  capabilityId: string;
  subjectId: string;
  policyVersion: string;
  issuedAt: string;
  expiresAt: string;
  audience: string;
}

export interface ActionTokenService {
  issue(input: Omit<ActionTokenClaims, 'token'>): string;
  verify(
    token: string,
    expected: { capabilityId: string; subjectId: string; audience: string; policyVersion: string },
    options?: { consume?: boolean },
  ): ActionTokenClaims;
  revoke(token: string): void;
}

const MAX_MEMORY_ACTION_TOKENS = 4096;
const MAX_ACTION_TOKENS_PER_SUBJECT = 512;
const MAX_ACTION_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

export class MemoryActionTokenService implements ActionTokenService {
  private readonly tokens = new Map<string, ActionTokenClaims>();

  private prune(nowMs: number): void {
    for (const [k, v] of this.tokens) {
      const exp = Date.parse(v.expiresAt);
      if (!Number.isFinite(exp) || exp <= nowMs) this.tokens.delete(k);
    }
  }

  issue(input: Omit<ActionTokenClaims, 'token'>): string {
    const nowMs = Date.now();
    if (this.tokens.size >= 512) this.prune(nowMs);
    // Enforce per-subject cap so one noisy subject cannot evict other subjects' tokens
    let subjectCount = 0;
    let oldestForSubject: string | undefined;
    for (const [k, v] of this.tokens) {
      if (v.subjectId === input.subjectId) {
        if (oldestForSubject === undefined) oldestForSubject = k;
        subjectCount++;
      }
    }
    if (subjectCount >= MAX_ACTION_TOKENS_PER_SUBJECT && oldestForSubject !== undefined) {
      this.tokens.delete(oldestForSubject);
    }
    if (this.tokens.size >= MAX_MEMORY_ACTION_TOKENS) {
      this.prune(nowMs);
      if (this.tokens.size >= MAX_MEMORY_ACTION_TOKENS) {
        const oldest = this.tokens.keys().next().value;
        if (oldest !== undefined) this.tokens.delete(oldest);
      }
    }
    const token = `gb_at_${randomBytes(24).toString('base64url')}`;
    this.tokens.set(token, { ...input, token });
    return token;
  }

  verify(
    token: string,
    expected: { capabilityId: string; subjectId: string; audience: string; policyVersion: string },
    options: { consume?: boolean } = {},
  ): ActionTokenClaims {
    const claims = this.tokens.get(token);
    const nowMs = Date.now();
    const expMs = claims ? Date.parse(claims.expiresAt) : Number.NaN;
    const issuedMs = claims ? Date.parse(claims.issuedAt) : Number.NaN;
    if (
      !claims
      || !Number.isFinite(expMs)
      || !Number.isFinite(issuedMs)
      || expMs <= nowMs
      || issuedMs > nowMs + 60_000
      || expMs - issuedMs > MAX_ACTION_TOKEN_TTL_MS
    ) {
      if (claims) this.tokens.delete(token);
      throw new Error('INVALID_ACTION_TOKEN');
    }
    if (claims.capabilityId !== expected.capabilityId || claims.subjectId !== expected.subjectId || claims.audience !== expected.audience || claims.policyVersion !== expected.policyVersion) {
      throw new Error('INVALID_ACTION_TOKEN');
    }
    if (options.consume !== false) {
      this.tokens.delete(token);
    }
    return { ...claims };
  }

  revoke(token: string): void { this.tokens.delete(token); }
}

export interface MCPTransportProfile {
  protocolVersion: string;
  initialize(): Promise<unknown>;
  listResources(subject: Subject): Promise<unknown>;
  readResource(subject: Subject, uri: string): Promise<unknown>;
  listTools(subject: Subject, goal?: string): Promise<AuthorizedCapability[]>;
  callTool(subject: Subject, name: string, args: unknown): Promise<Receipt>;
}

export interface RenderResult { content: unknown; warnings?: string[]; actionTokens?: string[]; }

export function capabilityToTool(
  capability: AuthorizedCapability,
  options: { includeActionToken?: boolean } = {},
): Record<string, unknown> {
  return {
    name: capability.id,
    description: capability.description ?? `${capability.id} (${capability.risk} risk)`,
    inputSchema: capability.inputSchema,
    outputSchema: capability.outputSchema,
    risk: capability.risk,
    sideEffects: capability.sideEffects,
    confirmation: capability.confirmation,
    ...(capability.provenanceTags ? { provenanceTags: [...capability.provenanceTags] } : {}),
    ...(capability.obligations?.length ? { obligations: [...capability.obligations] } : {}),
    ...(options.includeActionToken && capability.actionToken ? { actionToken: capability.actionToken } : {}),
  };
}

export function buildExecutionRequest(subject: Subject, capability: AuthorizedCapability, input: unknown, context: ExecutionRequest['context']): ExecutionRequest {
  return { subject, capability: capability.id, actionToken: capability.actionToken, input, context };
}
