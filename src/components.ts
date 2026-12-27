import type {
  AuthorizationRequest,
  AuthorizedView,
  Capability,
  Confirmation,
  Decision,
  ExecutionRequest,
  Policy,
  PolicyBatchOperation,
  PolicyInput,
  Resource,
  ResourceRef,
  Scope,
  Subject,
} from './runtime.js';
import { Grantbound, PolicyStore, redactValue, validateSchema } from './runtime.js';
import type { ResourceRegistry } from './adapters.js';

export class CapabilityRegistry implements ResourceRegistry {
  private readonly resources = new Map<string, Resource>();

  constructor(private readonly grantbound?: Grantbound) {}

  register(resource: Resource | Capability): void {
    if (this.grantbound) {
      this.grantbound.register(resource);
      return;
    }
    this.resources.set(resource.id, resource);
  }
  unregister(id: string): boolean {
    if (this.grantbound) return this.grantbound.unregister(id);
    return this.resources.delete(id);
  }
  get(id: string, version?: string): Resource | undefined {
    const resource = this.grantbound ? this.grantbound.getResource(id) : this.resources.get(id);
    return !resource || (version !== undefined && resource.version !== version) ? undefined : resource;
  }
  list(): Resource[] {
    if (this.grantbound) return this.grantbound.listResources();
    return [...this.resources.values()];
  }
  getVersion(id: string): string | undefined { return this.get(id)?.version; }
  ref(id: string): ResourceRef { const resource = this.get(id); return { id, version: resource?.version }; }
  /** Returns resources discoverable by the given subject when bound to Grantbound; always fails closed without a policy engine or subject. */
  listDiscoverable(request?: { subject?: Subject; context?: Record<string, unknown>; scope?: Scope }): Resource[] {
    if (!this.grantbound || !request?.subject) return [];
    const all = this.list();
    return all.filter(resource => this.grantbound!.isDiscoverableSync(resource, request.subject!, request.context ?? {}, request.scope));
  }
  validate(id: string, input: unknown): string[] {
    const resource = this.get(id);
    if (!resource) return ['RESOURCE_NOT_FOUND'];
    const schema = resource.type === 'capability' && 'inputSchema' in resource
      ? (resource as Capability).inputSchema
      : resource.schema;
    return validateSchema(input, schema);
  }
}

export class PolicyEngine {
  constructor(private readonly store = new PolicyStore()) {}
  allow(policy: PolicyInput): void { this.store.allow(policy); }
  deny(policy: PolicyInput): void { this.store.deny(policy); }
  guardrail(policy: Omit<PolicyInput, 'priority'> & { priority?: number }): void { this.store.guardrail(policy); }
  registerSystemPolicy(policy: Policy): void { this.store.registerSystemPolicy(policy); }
  replace(policy: Policy, options?: { allowSystem?: boolean }): void { this.store.replace(policy, options); }
  remove(id: string, options?: { allowSystem?: boolean }): boolean { return this.store.remove(id, options); }
  batch(operations: readonly PolicyBatchOperation[], options?: { allowSystem?: boolean }): void { this.store.batch(operations, options); }
  loadSnapshot(policies: readonly Policy[], options?: { replaceExisting?: boolean; minRevision?: number; allowSystem?: boolean }): void {
    this.store.loadSnapshot(policies, options);
  }
  setMaxCustomPriority(maxPriority: number | undefined): void { this.store.setMaxCustomPriority(maxPriority); }
  list(): Policy[] { return this.store.list(); }
  authorize(request: AuthorizationRequest, evaluator: (request: AuthorizationRequest) => Promise<Decision> | Decision): Promise<Decision> | Decision { return evaluator(request); }
  policyVersion(): string { return this.store.version(); }
  matching(request: AuthorizationRequest): Policy[] { return this.store.matching(request); }
  explain(request: AuthorizationRequest, evaluator: (request: AuthorizationRequest) => Promise<Decision> | Decision): Promise<{ decision: Decision; matchedPolicies: Policy[] }> | { decision: Decision; matchedPolicies: Policy[] } {
    const matchedPolicies = this.matching(request);
    const decision = evaluator(request);
    return decision instanceof Promise
      ? decision.then(value => ({ decision: value, matchedPolicies }))
      : { decision, matchedPolicies };
  }
  invalidate(_cacheKey?: string): void { /* PolicyStore is uncached; this is the invalidation boundary for external caches. */ }
}

export class Projector {
  constructor(private readonly grantbound: Grantbound) {}
  project(request: { subject: Subject; goal?: string; scope?: Scope; issueTokens?: boolean; context: Record<string, unknown> }): Promise<AuthorizedView> { return this.grantbound.project(request); }
  buildActionSchema(capability: Capability): Record<string, unknown> { return { id: capability.id, operation: capability.operation, inputSchema: capability.inputSchema, outputSchema: capability.outputSchema, risk: capability.risk, sideEffects: capability.sideEffects, confirmation: capability.confirmation, reversibility: capability.reversibility }; }
  /** Applies field-level redaction from a decision's redact obligations to a data payload (cycle-safe & DAG-safe). */
  redact(data: unknown, decision: Decision): unknown {
    const fields = decision.obligations.filter(o => o.type === 'redact').flatMap(o => (o as { type: 'redact'; fields: string[] }).fields);
    return redactValue(data, fields);
  }
}

export class Executor {
  constructor(private readonly grantbound: Grantbound) {}
  prepare(request: { subject: Subject; capability: string; input: unknown; scope?: Scope; purpose?: string; context: Record<string, unknown> }) { return this.grantbound.prepare(request); }
  prepareRead(request: { subject: Subject; resource: string; query?: Record<string, unknown>; fields?: string[]; scope?: Scope; purpose?: string; context: Record<string, unknown> }) { return this.grantbound.prepareRead(request); }
  execute(request: ExecutionRequest) { return this.grantbound.execute(request); }
  executeWithResult(request: ExecutionRequest) { return this.grantbound.executeWithResult(request); }
  reverse(receiptId: string, request: Omit<ExecutionRequest, 'capability' | 'input'> & { capability?: string }) { return this.grantbound.reverse(receiptId, request); }
  async executePrepared(prepared: Awaited<ReturnType<Grantbound['prepare']>>, confirmation?: Confirmation) {
    return this.grantbound.execute({ ...prepared.request, confirmation: confirmation ?? prepared.request.confirmation });
  }
}

export function createComponents(grantbound: Grantbound) {
  return { registry: new CapabilityRegistry(grantbound), policy: new PolicyEngine(grantbound.policy), projector: new Projector(grantbound), executor: new Executor(grantbound) };
}
