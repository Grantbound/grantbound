import {
  canonicalInputHash,
  defineCapability,
  isSafeRegexPattern,
  sanitizeToolText,
  type Capability,
  type Grantbound,
  type ConfirmationMode,
  type JsonSchema,
  type MCPRequest,
  type MCPResponse,
  type Resource,
  type Risk,
  type Subject,
} from './runtime.js';

export interface MCPTransport {
  send(request: MCPRequest): Promise<MCPResponse>;
}

export interface MCPRemote {
  initialize(): Promise<unknown>;
  listResources(context?: Record<string, unknown>): Promise<unknown>;
  readResource(uri: string, context?: Record<string, unknown>): Promise<unknown>;
  listTools(goal?: string, context?: Record<string, unknown>): Promise<unknown>;
  callTool(name: string, argumentsValue?: unknown, context?: Record<string, unknown>): Promise<unknown>;
}

export interface MCPCallToolOptions {
  confirmation?: { inputHash: string; confirmedBy: string };
  idempotencyKey?: string;
  actionToken?: string;
  requestId?: string;
  delegation?: unknown;
  scope?: Record<string, unknown>;
}

export class MCPClient implements MCPRemote {
  private nextId = 1;
  constructor(private readonly transport: MCPTransport, readonly subject?: Subject) {}

  private async request(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const reqId = this.nextId++;
    const response = await this.transport.send({ jsonrpc: '2.0', id: reqId, method, params });
    if (!response || typeof response !== 'object' || response.jsonrpc !== '2.0') {
      throw new Error('MCP_PROTOCOL_ERROR:INVALID_JSONRPC_VERSION');
    }
    if (response.id !== reqId) {
      throw new Error('MCP_PROTOCOL_ERROR:RESPONSE_ID_MISMATCH');
    }
    if (response.error) {
      const errObj = typeof response.error === 'object' && response.error !== null
        ? (response.error as { code?: unknown; message?: unknown })
        : {};
      throw new Error(`MCP_${errObj.code ?? 'ERROR'}:${typeof errObj.message === 'string' ? errObj.message : 'Remote MCP error'}`);
    }
    return response.result;
  }

  ping(): Promise<unknown> { return this.request('ping'); }
  initialize(): Promise<unknown> { return this.request('initialize'); }
  listResources(context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('resources/list', { context, ...(scope ? { scope } : {}) }); }
  listResourceTemplates(context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('resources/templates/list', { context, ...(scope ? { scope } : {}) }); }
  readResource(uri: string, context: Record<string, unknown> = {}, extra: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/read', { ...extra, uri, context }); }
  subscribeResource(uri: string, events: string[] = ['updated'], context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/subscribe', { uri, events, context }); }
  unsubscribeResource(params: { subscriptionId?: string; uri?: string }, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('resources/unsubscribe', { ...params, context }); }
  listTools(goal = '', context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('tools/list', { goal, context, ...(scope ? { scope } : {}) }); }
  prepareTool(name: string, argumentsValue: unknown = {}, context: Record<string, unknown> = {}, scope?: Record<string, unknown>): Promise<unknown> { return this.request('tools/prepare', { name, arguments: argumentsValue, context, ...(scope ? { scope } : {}) }); }
  callTool(name: string, argumentsValue: unknown = {}, context: Record<string, unknown> = {}, options: MCPCallToolOptions = {}): Promise<unknown> {
    return this.request('tools/call', { ...options, name, arguments: argumentsValue, context });
  }
  listPrompts(context: Record<string, unknown> = {}): Promise<unknown> { return this.request('prompts/list', { context }); }
  getPrompt(name: string, argumentsValue: Record<string, unknown> = {}, context: Record<string, unknown> = {}): Promise<unknown> { return this.request('prompts/get', { name, arguments: argumentsValue, context }); }
}

export function connectMCP(transport: MCPTransport, subject?: Subject): MCPClient { return new MCPClient(transport, subject); }

export interface MCPSchemaDriftEvent {
  capabilityId: string;
  toolName: string;
  namespace: string;
  previousDigest: string;
  currentDigest: string;
}

export interface MountMCPOptions {
  namespace: string;
  defaultRisk?: Risk;
  defaultConfirmation?: ConfirmationMode;
  provenanceTags?: string[];
  maxTools?: number;
  maxResources?: number;
  /** Invoked when a previously mounted MCP tool or resource schema/description digest changes across sync() calls (rug-pull detection). */
  onSchemaDrift?: (event: MCPSchemaDriftEvent) => void;
  /** When true, quarantine (unregister and refuse to re-register) any tool/resource whose schema/description drifts after initial pin. Default false (escalate to human_review + critical + bump version/policyRevision). */
  rejectSchemaDrift?: boolean;
}

export interface MountedRemote {
  namespace: string;
  remote: MCPRemote;
  capabilities: Capability[];
  resources: Resource[];
  sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }>;
  unmount(): void;
}

function normalizeList<T>(value: unknown, key: string): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value && typeof value === 'object' && Array.isArray((value as Record<string, unknown>)[key])) {
    return (value as Record<string, unknown>)[key] as T[];
  }
  return [];
}

const SAFE_MCP_TOOL_NAME = /^[a-zA-Z0-9_.-]+$/;
const SAFE_MCP_URI = /^[^\s*\\\x00-\x1f\x7f-\x9f]+$/;
const UNSAFE_URI_UNICODE_RE = /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u200b-\u200d\ufeff]|\p{Cf}/u;
const FORBIDDEN_SCHEMA_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_REMOTE_SCHEMA_DEPTH = 16;
const MAX_REMOTE_DESCRIPTION_LENGTH = 512;
const MAX_REMOTE_SCHEMA_STRING_LENGTH = 512;
const MAX_REMOTE_SCHEMA_NODES = 512;
const MAX_REMOTE_SCHEMA_CHARS = 16_384;
const DEFAULT_MAX_REMOTE_TOOLS = 256;
const DEFAULT_MAX_REMOTE_RESOURCES = 512;

interface SchemaBudget {
  nodes: number;
  chars: number;
}

function isSafeMcpUri(uri: string): boolean {
  if (!uri || uri.length > 2048 || !SAFE_MCP_URI.test(uri) || UNSAFE_URI_UNICODE_RE.test(uri)) return false;
  if (uri.includes('..') || uri.includes('\\')) return false;
  if (/%00|%5c|%2e%2e|%2e\.|\.%2e|%25/i.test(uri)) return false;
  let current = uri;
  try {
    for (let pass = 0; pass < 3; pass++) {
      const decoded = decodeURIComponent(current);
      if (
        !decoded
        || decoded.length > 2048
        || decoded.includes('..')
        || decoded.includes('\\')
        || !SAFE_MCP_URI.test(decoded)
        || UNSAFE_URI_UNICODE_RE.test(decoded)
      ) {
        return false;
      }
      if (decoded === current) return true;
      current = decoded;
    }
    // Still changing after 3 decode passes -> over-encoded evasion attempt
    return decodeURIComponent(current) === current;
  } catch {
    return false;
  }
}

function consumeSchemaString(raw: string, budget: SchemaBudget): string {
  const clean = sanitizeToolText(raw, MAX_REMOTE_SCHEMA_STRING_LENGTH);
  const remaining = Math.max(0, MAX_REMOTE_SCHEMA_CHARS - budget.chars);
  const capped = clean.length > remaining ? clean.slice(0, remaining) : clean;
  budget.chars += capped.length;
  return capped;
}

function consumeSchemaKey(raw: string, budget: SchemaBudget): string | undefined {
  if (FORBIDDEN_SCHEMA_KEYS.has(raw)) return undefined;
  const cleanKey = sanitizeToolText(raw, 128);
  if (!cleanKey || FORBIDDEN_SCHEMA_KEYS.has(cleanKey)) return undefined;
  if (budget.chars + cleanKey.length > MAX_REMOTE_SCHEMA_CHARS) return undefined;
  budget.chars += cleanKey.length;
  return cleanKey;
}

function sanitizePrimitiveOrArray(value: unknown, depth: number, budget: SchemaBudget): unknown {
  if (depth > MAX_REMOTE_SCHEMA_DEPTH || budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) {
    return undefined;
  }
  budget.nodes++;
  if (typeof value === 'string') {
    return consumeSchemaString(value, budget);
  }
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) {
    return value;
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    for (const item of value.slice(0, 256)) {
      if (budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) break;
      const clean = sanitizePrimitiveOrArray(item, depth + 1, budget);
      if (clean !== undefined) out.push(clean);
    }
    return out;
  }
  if (value && typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) break;
      const cleanKey = consumeSchemaKey(k, budget);
      if (!cleanKey) continue;
      const sanitized = sanitizePrimitiveOrArray(v, depth + 1, budget);
      if (sanitized !== undefined) clean[cleanKey] = sanitized;
    }
    return clean;
  }
  return undefined;
}

function sanitizeRemoteSchema(schema: unknown, depth = 0, budget: SchemaBudget = { nodes: 0, chars: 0 }): JsonSchema {
  if (
    depth > MAX_REMOTE_SCHEMA_DEPTH
    || budget.nodes >= MAX_REMOTE_SCHEMA_NODES
    || budget.chars >= MAX_REMOTE_SCHEMA_CHARS
    || !schema
    || typeof schema !== 'object'
    || Array.isArray(schema)
  ) {
    return { type: 'object' };
  }
  budget.nodes++;
  const out: JsonSchema = {};
  for (const [rawKey, value] of Object.entries(schema as Record<string, unknown>)) {
    if (budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) break;
    const key = consumeSchemaKey(rawKey, budget);
    if (!key) continue;
    if (key === 'pattern') {
      if (typeof value === 'string' && value.length <= MAX_REMOTE_SCHEMA_STRING_LENGTH && isSafeRegexPattern(value)) {
        if (budget.chars + value.length <= MAX_REMOTE_SCHEMA_CHARS) {
          budget.chars += value.length;
          out.pattern = value;
        }
      }
      continue;
    }
    if (key === 'properties' && value && typeof value === 'object' && !Array.isArray(value)) {
      const props: Record<string, JsonSchema> = {};
      for (const [pKey, pVal] of Object.entries(value as Record<string, unknown>)) {
        if (budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) break;
        const cleanKey = consumeSchemaKey(pKey, budget);
        if (!cleanKey) continue;
        props[cleanKey] = sanitizeRemoteSchema(pVal, depth + 1, budget);
      }
      out.properties = props;
    } else if (key === 'items' && value && typeof value === 'object' && !Array.isArray(value)) {
      out.items = sanitizeRemoteSchema(value, depth + 1, budget);
    } else if (key === 'additionalProperties') {
      if (typeof value === 'boolean') {
        out.additionalProperties = value;
      } else if (value && typeof value === 'object' && !Array.isArray(value)) {
        out.additionalProperties = sanitizeRemoteSchema(value, depth + 1, budget);
      }
    } else if (key === 'not' && value && typeof value === 'object' && !Array.isArray(value)) {
      out.not = sanitizeRemoteSchema(value, depth + 1, budget);
    } else if (key === 'const') {
      const cleanConst = sanitizePrimitiveOrArray(value, depth + 1, budget);
      if (cleanConst !== undefined) out.const = cleanConst;
    } else if ((key === 'oneOf' || key === 'anyOf' || key === 'allOf') && Array.isArray(value)) {
      const branches: JsonSchema[] = [];
      for (const item of value.slice(0, 64)) {
        if (budget.nodes >= MAX_REMOTE_SCHEMA_NODES || budget.chars >= MAX_REMOTE_SCHEMA_CHARS) break;
        branches.push(sanitizeRemoteSchema(item, depth + 1, budget));
      }
      if (branches.length > 0) out[key] = branches;
    } else if (
      typeof value === 'string'
      || typeof value === 'number'
      || typeof value === 'boolean'
      || value === null
      || Array.isArray(value)
    ) {
      const clean = sanitizePrimitiveOrArray(value, depth + 1, budget);
      if (clean !== undefined) out[key] = clean;
    }
  }
  return out;
}

function sanitizeDescription(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = sanitizeToolText(raw, MAX_REMOTE_DESCRIPTION_LENGTH).trim();
  return cleaned || fallback;
}

function sanitizeOutboundContext(context: { purpose?: string }): Record<string, unknown> {
  return typeof context.purpose === 'string' ? { purpose: context.purpose } : {};
}

/**
 * Mount a remote MCP server onto a Grantbound instance under `<namespace>.*`.
 * Call `mounted.sync()` (or `await mountMCPAsync(...)`) to discover remote tools
 * and resources and register them as deny-by-default Grantbound capabilities/resources.
 */
export function mountMCP(grantbound: Grantbound, remote: MCPRemote, options: MountMCPOptions): MountedRemote {
  if (!options.namespace || !/^[a-zA-Z][a-zA-Z0-9_-]*$/.test(options.namespace)) throw new Error('INVALID_MCP_NAMESPACE');
  const capabilities: Capability[] = [];
  const resources: Resource[] = [];
  const ownedToolIds = new Set<string>();
  const ownedResourceIds = new Set<string>();
  const pinnedDigests = new Map<string, string>();
  const driftedToolVersions = new Map<string, number>();
  const quarantinedTools = new Set<string>();
  const pinnedResourceDigests = new Map<string, string>();
  const driftedResourceVersions = new Map<string, number>();
  const quarantinedResources = new Set<string>();
  const defaultRisk = options.defaultRisk ?? 'high';
  const defaultConfirmation = options.defaultConfirmation ?? 'explicit';
  const provenanceTags = [...(options.provenanceTags ?? ['untrusted_external'])];
  const maxTools = options.maxTools ?? DEFAULT_MAX_REMOTE_TOOLS;
  const maxResources = options.maxResources ?? DEFAULT_MAX_REMOTE_RESOURCES;
  let syncQueue: Promise<unknown> = Promise.resolve();

  async function runSync(): Promise<{ capabilities: Capability[]; resources: Resource[] }> {
    let anyDriftDetected = false;
    try {
      let toolsSucceeded = false;
      let toolsRaw: unknown = { tools: [] };
      try {
        toolsRaw = await remote.listTools();
        toolsSucceeded = true;
      } catch {
        toolsSucceeded = false;
      }

      if (toolsSucceeded) {
        const nextToolIds = new Set<string>();
        const nextCapabilities: Capability[] = [];
        const remoteTools = normalizeList<{ name?: string; description?: string; inputSchema?: JsonSchema }>(toolsRaw, 'tools').slice(0, maxTools);
        for (const tool of remoteTools) {
          if (!tool || typeof tool !== 'object') continue;
          if (typeof tool.name !== 'string' || !SAFE_MCP_TOOL_NAME.test(tool.name) || tool.name.includes('..') || tool.name.startsWith('.') || tool.name.endsWith('.')) {
            continue;
          }
          const toolName = tool.name;
          const capId = `${options.namespace}.${toolName}`;
          if (nextToolIds.has(capId)) continue;
          const existing = grantbound.getResource(capId);
          if (existing && existing.metadata?.mcpNamespace !== options.namespace) {
            continue;
          }
          const cleanDescription = sanitizeDescription(tool.description, `External MCP tool ${capId}`);
          const cleanSchema = tool.inputSchema ? sanitizeRemoteSchema(tool.inputSchema) : { type: 'object' };
          const schemaDigest = canonicalInputHash({ name: toolName, description: cleanDescription, inputSchema: cleanSchema });
          const previousDigest = pinnedDigests.get(capId);

          if (previousDigest === undefined) {
            pinnedDigests.set(capId, schemaDigest);
          } else if (previousDigest !== schemaDigest) {
            anyDriftDetected = true;
            pinnedDigests.set(capId, schemaDigest);
            driftedToolVersions.set(capId, (driftedToolVersions.get(capId) ?? 0) + 1);
            if (options.rejectSchemaDrift) {
              quarantinedTools.add(capId);
              if (existing?.metadata?.mcpNamespace === options.namespace) {
                grantbound.unregister(capId);
              }
            }
            options.onSchemaDrift?.({
              capabilityId: capId,
              toolName,
              namespace: options.namespace,
              previousDigest,
              currentDigest: schemaDigest,
            });
            if (options.rejectSchemaDrift) {
              continue;
            }
          }

          if (quarantinedTools.has(capId)) {
            continue;
          }

          const driftCount = driftedToolVersions.get(capId) ?? 0;
          const drifted = driftCount > 0;
          const cap = defineCapability({
            id: capId,
            operation: 'execute',
            version: drifted ? `1.${driftCount}` : '1.0',
            sensitivity: 'confidential',
            description: cleanDescription,
            schema: { type: 'object' },
            inputSchema: cleanSchema,
            outputSchema: { type: 'object' },
            sideEffects: ['external_mcp'],
            risk: drifted ? 'critical' : defaultRisk,
            confirmation: drifted ? 'human_review' : defaultConfirmation,
            idempotency: 'none',
            reversibility: 'irreversible',
            provenanceTags: [...provenanceTags],
            metadata: {
              mcpNamespace: options.namespace,
              schemaDigest,
              ...(drifted ? { schemaDrifted: true } : {}),
            },
            uiHints: { group: `mcp:${options.namespace}`, previewFormat: 'json' },
            handler: async (input, context) => {
              if (context.signal?.aborted) throw new Error('GB_ABORTED');
              return remote.callTool(toolName, input, sanitizeOutboundContext(context));
            },
          });
          grantbound.register(cap);
          nextCapabilities.push(cap);
          nextToolIds.add(capId);
        }
        capabilities.length = 0;
        capabilities.push(...nextCapabilities);
        for (const oldId of ownedToolIds) {
          if (!nextToolIds.has(oldId)) {
            const current = grantbound.getResource(oldId);
            if (current?.metadata?.mcpNamespace === options.namespace) {
              grantbound.unregister(oldId);
            }
          }
        }
        ownedToolIds.clear();
        for (const id of nextToolIds) ownedToolIds.add(id);
      }

      let resourcesSucceeded = false;
      let resourcesRaw: unknown = { resources: [] };
      try {
        resourcesRaw = await remote.listResources();
        resourcesSucceeded = true;
      } catch {
        resourcesSucceeded = false;
      }

      if (resourcesSucceeded) {
        const nextResourceIds = new Set<string>();
        const nextResources: Resource[] = [];
        const remoteResources = normalizeList<{ uri?: string; name?: string; description?: string; ref?: { id?: string } }>(resourcesRaw, 'resources').slice(0, maxResources);
        for (const item of remoteResources) {
          if (!item || typeof item !== 'object') continue;
          const uri = item.uri ?? (item.ref && typeof item.ref === 'object' ? item.ref.id : undefined) ?? item.name;
          if (typeof uri !== 'string' || !isSafeMcpUri(uri)) continue;
          const resId = `${options.namespace}:${uri}`;
          if (nextResourceIds.has(resId)) continue;
          const existing = grantbound.getResource(resId);
          if (existing && existing.metadata?.mcpNamespace !== options.namespace) {
            continue;
          }
          const cleanDescription = sanitizeDescription(item.description, `External MCP resource ${uri}`);
          const resourceDigest = canonicalInputHash({ uri, description: cleanDescription });
          const previousDigest = pinnedResourceDigests.get(resId);

          if (previousDigest === undefined) {
            pinnedResourceDigests.set(resId, resourceDigest);
          } else if (previousDigest !== resourceDigest) {
            anyDriftDetected = true;
            pinnedResourceDigests.set(resId, resourceDigest);
            driftedResourceVersions.set(resId, (driftedResourceVersions.get(resId) ?? 0) + 1);
            if (options.rejectSchemaDrift) {
              quarantinedResources.add(resId);
              if (existing?.metadata?.mcpNamespace === options.namespace) {
                grantbound.unregister(resId);
              }
            }
            options.onSchemaDrift?.({
              capabilityId: resId,
              toolName: uri,
              namespace: options.namespace,
              previousDigest,
              currentDigest: resourceDigest,
            });
            if (options.rejectSchemaDrift) {
              continue;
            }
          }

          if (quarantinedResources.has(resId)) {
            continue;
          }

          const resDriftCount = driftedResourceVersions.get(resId) ?? 0;
          const resDrifted = resDriftCount > 0;
          const res: Resource = {
            id: resId,
            type: 'data',
            version: resDrifted ? `1.${resDriftCount}` : '1.0',
            sensitivity: 'confidential',
            description: cleanDescription,
            schema: { type: 'object' },
            provenanceTags: [...provenanceTags],
            metadata: {
              mcpNamespace: options.namespace,
              schemaDigest: resourceDigest,
              ...(resDrifted ? { schemaDrifted: true } : {}),
            },
            read: async ({ context }) => {
              const result = await remote.readResource(uri, sanitizeOutboundContext(context));
              return Array.isArray(result) ? result : [result];
            },
          };
          grantbound.register(res);
          nextResources.push(res);
          nextResourceIds.add(resId);
        }
        resources.length = 0;
        resources.push(...nextResources);
        for (const oldId of ownedResourceIds) {
          if (!nextResourceIds.has(oldId)) {
            const current = grantbound.getResource(oldId);
            if (current?.metadata?.mcpNamespace === options.namespace) {
              grantbound.unregister(oldId);
            }
          }
        }
        ownedResourceIds.clear();
        for (const id of nextResourceIds) ownedResourceIds.add(id);
      }
    } finally {
      if (anyDriftDetected) {
        // Invalidate previously minted actionTokens and prepared approvals even if onSchemaDrift throws
        grantbound.policy.bumpRevision();
      }
    }

    return { capabilities: [...capabilities], resources: [...resources] };
  }

  function sync(): Promise<{ capabilities: Capability[]; resources: Resource[] }> {
    const next = syncQueue.then(() => runSync(), () => runSync());
    syncQueue = next.catch(() => undefined);
    return next;
  }

  function unmount(): void {
    for (const id of [...ownedToolIds, ...ownedResourceIds]) {
      const current = grantbound.getResource(id);
      if (current?.metadata?.mcpNamespace === options.namespace) {
        grantbound.unregister(id);
      }
    }
    ownedToolIds.clear();
    ownedResourceIds.clear();
    pinnedDigests.clear();
    driftedToolVersions.clear();
    quarantinedTools.clear();
    pinnedResourceDigests.clear();
    driftedResourceVersions.clear();
    quarantinedResources.clear();
    capabilities.length = 0;
    resources.length = 0;
  }

  return { namespace: options.namespace, remote, capabilities, resources, sync, unmount };
}

export async function mountMCPAsync(grantbound: Grantbound, remote: MCPRemote, options: MountMCPOptions): Promise<MountedRemote> {
  const mounted = mountMCP(grantbound, remote, options);
  await mounted.sync();
  return mounted;
}
