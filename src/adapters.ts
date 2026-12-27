import type {
  Capability,
  ExecutionContext,
  Resource,
  Subject,
} from './runtime.js';

/** Minimal registry contract used by hosts that load definitions from SQL or config. */
export interface ExternalAgentResource extends Resource {
  type: 'agent';
  endpoint: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
  supportedTasks: string[];
}

export interface AgentRuntimeAdapter {
  invoke(agent: ExternalAgentResource, input: unknown, context: ExecutionContext): Promise<unknown>;
}

export interface AgentAction { kind: 'action'; capability: string; input: unknown; }

/** Minimal registry contract used by hosts that load definitions from SQL or config. */
export interface ResourceRegistry {
  register(resource: Resource | Capability): void;
  unregister?(id: string): boolean;
  get(id: string): Resource | undefined;
  list(): Resource[];
}

/** Adapter bundle for constructing a runtime without coupling Grantbound to a framework. */
export interface RuntimeAdapters {
  identity?: unknown;
  policy?: unknown;
  capabilities?: unknown[];
}

/** A small registry implementation useful for bootstrapping SQL-backed snapshots. */
export class MemoryResourceRegistry implements ResourceRegistry {
  private readonly resources = new Map<string, Resource>();

  register(resource: Resource | Capability): void {
    if (
      !resource
      || typeof resource.id !== 'string'
      || !resource.id.trim()
      || resource.id.includes('*')
      || /[\x00-\x1f\x7f]/.test(resource.id)
    ) {
      throw new Error('GB_INVALID_RESOURCE_ID');
    }
    if (resource.type === 'capability' && 'operation' in resource && resource.operation === 'delete') {
      const cap = resource as Capability;
      this.resources.set(resource.id, {
        ...cap,
        risk: !cap.risk || cap.risk === 'low' || cap.risk === 'medium' ? 'high' : cap.risk,
        confirmation: !cap.confirmation || cap.confirmation === 'none' ? 'explicit' : cap.confirmation,
      } as Capability);
      return;
    }
    this.resources.set(resource.id, resource);
  }

  unregister(id: string): boolean {
    return this.resources.delete(id);
  }

  get(id: string): Resource | undefined {
    return this.resources.get(id);
  }

  list(): Resource[] {
    return [...this.resources.values()];
  }
}

export function memoryRegistry(): MemoryResourceRegistry { return new MemoryResourceRegistry(); }
