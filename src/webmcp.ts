import type {
  AuthorizedCapability,
  AuthorizedView,
  Confirmation,
  Grantbound,
  JsonSchema,
  Receipt,
  RequestContext,
  Scope,
  Subject,
} from './runtime.js';

/** Minimal W3C / Chrome WebMCP navigator.modelContext tool descriptor. */
export interface WebMcpToolAnnotations {
  readOnlyHint: boolean;
  consequentialHint: boolean;
  untrustedContentHint: boolean;
}

export interface WebMcpToolDescriptor {
  name: string;
  description: string;
  inputSchema: JsonSchema;
  annotations: WebMcpToolAnnotations;
  execute(input: Record<string, unknown>, client?: WebMcpExecutionClient, options?: { idempotencyKey?: string }): Promise<{ receipt: Receipt; result?: unknown }>;
}

export interface WebMcpExecutionClient {
  requestUserInteraction?<T = unknown>(callback: () => Promise<T> | T): Promise<T>;
}

/** Structural interface matching `navigator.modelContext` in WebMCP-capable browsers. */
export interface WebMcpModelContext {
  registerTool(tool: WebMcpToolDescriptor, options?: { signal?: AbortSignal }): void;
  unregisterTool?(name: string): void;
}

export interface WebMcpBridgeOptions {
  grantbound: Grantbound;
  subject: Subject;
  context?: RequestContext;
  scope?: Scope;
  goal?: string;
  /** Optional interactive approval hook invoked when a capability requires explicit or human_review confirmation. */
  confirmAction?: (params: {
    capability: AuthorizedCapability;
    input: Record<string, unknown>;
    inputHash: string;
    requestId: string;
    client?: WebMcpExecutionClient;
  }) => Promise<Confirmation | undefined> | Confirmation | undefined;
}

export interface BoundWebMcpContext {
  view: AuthorizedView;
  tools: WebMcpToolDescriptor[];
  sync(): Promise<AuthorizedView>;
  dispose(): void;
}

function webMcpAnnotationsFor(cap: AuthorizedCapability): WebMcpToolAnnotations {
  const readOnlyHint = cap.operation === 'read' || cap.operation === 'discover' || cap.operation === 'inspect';
  const consequentialHint =
    !readOnlyHint
    || cap.confirmation !== 'none'
    || cap.risk === 'high'
    || cap.risk === 'critical'
    || cap.obligations.some(o => o.type === 'human_review' || (o.type === 'require_confirmation' && o.mode !== 'none'));
  const hasUntrustedProvenance = (cap.provenanceTags ?? []).some(
    tag => tag === 'untrusted_external' || tag === 'external_input' || tag === 'untrusted' || tag.startsWith('untrusted_') || tag.startsWith('external_'),
  );
  const untrustedContentHint = hasUntrustedProvenance || cap.sideEffects.some(se => /external|network|http|webhook|email|browser/i.test(se));
  return { readOnlyHint, consequentialHint, untrustedContentHint };
}

/** Project a Grantbound AuthorizedView into zero-dependency WebMCP tool descriptors. */
export function projectToWebMcpTools(
  view: AuthorizedView,
  options: WebMcpBridgeOptions & { isDisposed?: () => boolean },
): WebMcpToolDescriptor[] {
  const baseContext: RequestContext = { channel: 'webmcp', ...(options.context ?? {}) };
  return view.capabilities.map(cap => {
    let unusedToken: string | undefined = cap.actionToken;
    return {
      name: cap.id,
      description: cap.description ?? `${cap.id} (${cap.risk} risk)`,
      inputSchema: cap.inputSchema,
      annotations: webMcpAnnotationsFor(cap),
      async execute(
        input: Record<string, unknown>,
        client?: WebMcpExecutionClient,
        execOptions?: { idempotencyKey?: string },
      ): Promise<{ receipt: Receipt; result?: unknown; provenanceTags: string[] }> {
        if (options.isDisposed?.()) {
          throw new Error('GB_WEBMCP_DISPOSED');
        }
        const prepared = await options.grantbound.prepare({
          subject: options.subject,
          capability: cap.id,
          input,
          scope: options.scope,
          purpose: baseContext.purpose,
          context: baseContext,
        });
        if (options.isDisposed?.()) {
          throw new Error('GB_WEBMCP_DISPOSED');
        }
        let confirmation: Confirmation | undefined;
        if (prepared.requiresConfirmation && options.confirmAction) {
          confirmation = await options.confirmAction({
            capability: cap,
            input,
            inputHash: prepared.inputHash,
            requestId: prepared.request.requestId!,
            client,
          });
        }
        if (options.isDisposed?.()) {
          throw new Error('GB_WEBMCP_DISPOSED');
        }
        // Use the view's minted actionToken once, then mint a fresh token via project() on subsequent calls so repeat invocations succeed.
        let actionToken = unusedToken;
        unusedToken = undefined;
        if (!actionToken) {
          const refreshed = await options.grantbound.project({
            subject: options.subject,
            goal: options.goal,
            scope: options.scope,
            context: baseContext,
            issueTokens: true,
          });
          actionToken = refreshed.capabilities.find(c => c.id === cap.id)?.actionToken;
        }
        if (options.isDisposed?.()) {
          throw new Error('GB_WEBMCP_DISPOSED');
        }
        return options.grantbound.executeWithResult({
          requestId: prepared.request.requestId,
          subject: options.subject,
          capability: cap.id,
          input,
          scope: options.scope,
          purpose: baseContext.purpose,
          actionToken,
          confirmation,
          idempotencyKey: execOptions?.idempotencyKey,
          context: baseContext,
        });
      },
    };
  });
}

/**
 * Bind a Grantbound instance to a browser `navigator.modelContext` (WebMCP).
 * Automatically registers only currently-authorized tools and aborts/re-registers
 * whenever Grantbound policies, delegations, or resources change.
 */
export async function bindWebMcpContext(
  modelContext: WebMcpModelContext,
  options: WebMcpBridgeOptions,
): Promise<BoundWebMcpContext> {
  const baseContext: RequestContext = { channel: 'webmcp', ...(options.context ?? {}) };
  let activeController: AbortController | undefined;
  let activeNames: string[] = [];
  let currentView: AuthorizedView;
  let currentTools: WebMcpToolDescriptor[] = [];
  let disposed = false;
  let syncChain: Promise<AuthorizedView> = Promise.resolve(undefined as unknown as AuthorizedView);

  const clearRegistered = () => {
    if (activeController) {
      activeController.abort();
      activeController = undefined;
    }
    if (typeof modelContext.unregisterTool === 'function') {
      for (const name of activeNames) {
        modelContext.unregisterTool(name);
      }
    }
    activeNames = [];
  };

  const runSync = async (): Promise<AuthorizedView> => {
    if (disposed) return currentView;
    const nextView = await options.grantbound.project({
      subject: options.subject,
      goal: options.goal,
      scope: options.scope,
      context: baseContext,
    });
    if (disposed) return currentView;
    clearRegistered();
    currentView = nextView;
    const controller = new AbortController();
    activeController = controller;
    currentTools = projectToWebMcpTools(currentView, {
      ...options,
      isDisposed: () => disposed || controller.signal.aborted,
    });
    for (const tool of currentTools) {
      modelContext.registerTool(tool, { signal: controller.signal });
      activeNames.push(tool.name);
    }
    return currentView;
  };

  const sync = (): Promise<AuthorizedView> => {
    const next = syncChain.then(() => runSync(), () => runSync());
    syncChain = next;
    return next;
  };

  currentView = await sync();
  const unsubscribe = options.grantbound.subscribeView(() => {
    if (!disposed) {
      void sync().catch(error => {
        console.error('Grantbound WebMCP sync failed', error);
      });
    }
  });

  return {
    get view() { return currentView; },
    get tools() { return currentTools; },
    sync,
    dispose() {
      disposed = true;
      unsubscribe();
      clearRegistered();
    },
  };
}
