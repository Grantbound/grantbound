import { pathToFileURL } from 'node:url';
import { createMCPServer, subject, type Grantbound, type Confirmation, type MCPPrompt, type MCPRequest, type MCPResponse, type Scope, type Subject } from './runtime.js';

export interface GrantboundCliHost {
  grantbound: Grantbound;
  name?: string;
  authenticate?: (request: MCPRequest) => Promise<Subject> | Subject;
  resolveContext?: (request: MCPRequest, subject: Subject, rawContext?: Record<string, unknown>) => Promise<Record<string, unknown>> | Record<string, unknown>;
  resolveScope?: (request: MCPRequest, subject: Subject, rawScope?: Scope) => Promise<Scope | undefined> | Scope | undefined;
  resolveConfirmation?: (request: MCPRequest, subject: Subject, rawConfirmation?: Confirmation) => Promise<Confirmation | undefined> | Confirmation | undefined;
  /** Opt in to trusting the --approver CLI flag as an authenticated approverSubject. Default false (rejects --approver unless custom resolveConfirmation is supplied). */
  allowApproverFlag?: boolean;
  prompts?: MCPPrompt[];
}

export interface GrantboundCliOptions {
  argv: string[];
  grantbound?: Grantbound;
  name?: string;
  authenticate?: GrantboundCliHost['authenticate'];
  resolveContext?: GrantboundCliHost['resolveContext'];
  resolveScope?: GrantboundCliHost['resolveScope'];
  resolveConfirmation?: GrantboundCliHost['resolveConfirmation'];
  allowApproverFlag?: boolean;
  prompts?: MCPPrompt[];
  write?: (text: string) => void;
  writeError?: (text: string) => void;
}

export interface GrantboundCliResult {
  exitCode: number;
  response?: MCPResponse;
}

const USAGE = `Usage: grantbound-core [flags] <command>

Grantbound Core CLI is an MCP-shaped client. Every command becomes one JSON-RPC method
against the same Grantbound server profile used by agents.

Commands:
  init                         initialize
  resources list               resources/list
  resources prepare <uri>      resources/prepare
  resources read <uri>         resources/read
  resources templates          resources/templates/list
  tools list                   tools/list
  tools prepare <name>         tools/prepare
  tools call <name>            tools/call
  prompts list                 prompts/list
  prompts get <name>           prompts/get

Flags:
  --host <module>              ESM module exporting { grantbound }
  --subject <id>               principal for this call
  --approver <id>              human approver principal for --confirm (requires host opt-in)
  --purpose <text>             request purpose
  --scope <json>               request scope object
  --context <json>             extra request context
  --goal <text>                goal for tools list
  --args <json>                tool or prompt arguments
  --request-id <id>            prepared requestId for tools call / resources read
  --action-token <token>       actionToken from tools list / project()
  --confirm                    bind confirmation to the authenticated subject and args
  --idempotency-key <key>      required when the capability says so
  --delegation <json>          DelegationGrant JSON for an attenuated call
  --help                       print this message
`;

interface ParsedCli {
  help: boolean;
  host?: string;
  subjectId?: string;
  approverId?: string;
  purpose?: string;
  scope?: Record<string, unknown>;
  context: Record<string, unknown>;
  goal?: string;
  args: Record<string, unknown>;
  requestId?: string;
  actionToken?: string;
  confirm: boolean;
  idempotencyKey?: string;
  delegation?: unknown;
  command: string[];
}

function parseJsonObject(raw: string, flag: string): Record<string, unknown> {
  const value = JSON.parse(raw) as unknown;
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${flag} must be a JSON object`);
  return value as Record<string, unknown>;
}

function parseArgv(argv: string[]): ParsedCli {
  const parsed: ParsedCli = { help: false, context: {}, args: {}, confirm: false, command: [] };
  let positionalOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token) continue;
    if (positionalOnly) {
      parsed.command.push(token);
      continue;
    }
    if (token === '--') { positionalOnly = true; continue; }
    if (token === '--help' || token === '-h') { parsed.help = true; continue; }
    if (token === '--confirm') { parsed.confirm = true; continue; }
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const value = argv[++i];
      if (value === undefined) throw new Error(`Missing value for --${key}`);
      switch (key) {
        case 'host': parsed.host = value; break;
        case 'subject': parsed.subjectId = value; break;
        case 'approver': parsed.approverId = value; break;
        case 'purpose': parsed.purpose = value; break;
        case 'goal': parsed.goal = value; break;
        case 'request-id': parsed.requestId = value; break;
        case 'action-token': parsed.actionToken = value; break;
        case 'idempotency-key': parsed.idempotencyKey = value; break;
        case 'scope': parsed.scope = parseJsonObject(value, '--scope'); break;
        case 'context': parsed.context = parseJsonObject(value, '--context'); break;
        case 'args': parsed.args = parseJsonObject(value, '--args'); break;
        case 'delegation': parsed.delegation = JSON.parse(value); break;
        default: throw new Error(`Unknown flag --${key}`);
      }
      continue;
    }
    parsed.command.push(token);
  }
  return parsed;
}

function toMethod(command: string[]): { method: string; extra: Record<string, unknown> } {
  const [head, sub, ...rest] = command;
  if (head === 'init' || head === 'initialize') return { method: 'initialize', extra: {} };
  if (head === 'resources' && sub === 'list') return { method: 'resources/list', extra: {} };
  if (head === 'resources' && sub === 'prepare') return { method: 'resources/prepare', extra: { uri: rest[0] } };
  if (head === 'resources' && sub === 'read') return { method: 'resources/read', extra: { uri: rest[0] } };
  if (head === 'resources' && sub === 'templates') return { method: 'resources/templates/list', extra: {} };
  if (head === 'tools' && sub === 'list') return { method: 'tools/list', extra: {} };
  if (head === 'tools' && sub === 'prepare') return { method: 'tools/prepare', extra: { name: rest[0] } };
  if (head === 'tools' && sub === 'call') return { method: 'tools/call', extra: { name: rest[0] } };
  if (head === 'prompts' && sub === 'list') return { method: 'prompts/list', extra: {} };
  if (head === 'prompts' && sub === 'get') return { method: 'prompts/get', extra: { name: rest[0] } };
  throw new Error(`Unknown command: ${command.join(' ') || '(empty)'}`);
}

export async function loadGrantboundCliHost(modulePath: string): Promise<GrantboundCliHost> {
  const url = modulePath.startsWith('file:') ? modulePath : pathToFileURL(modulePath).href;
  const loaded = await import(url) as GrantboundCliHost & { default?: GrantboundCliHost };
  const host = loaded.default ?? loaded;
  if (!host?.grantbound) throw new Error('Host module must export { grantbound }');
  return host;
}

export function createGrantboundCli(host: GrantboundCliHost) {
  let cachedServer: ReturnType<typeof createMCPServer> | undefined;
  return {
    get server() {
      cachedServer ??= createMCPServer({
        grantbound: host.grantbound,
        name: host.name ?? 'grantbound-cli',
        authenticate: host.authenticate,
        resolveContext: host.resolveContext,
        resolveScope: host.resolveScope,
        resolveConfirmation: host.resolveConfirmation,
        prompts: host.prompts,
      });
      return cachedServer;
    },
    async run(argv: string[], write: (text: string) => void = text => process.stdout.write(text)): Promise<GrantboundCliResult> {
      return runGrantboundCli({ ...host, argv, write });
    },
  };
}

export async function runGrantboundCli(options: GrantboundCliOptions): Promise<GrantboundCliResult> {
  const write = options.write ?? (text => process.stdout.write(text));
  const writeError = options.writeError ?? options.write ?? (text => process.stderr.write(text));
  try {
    const parsed = parseArgv(options.argv);
    if (parsed.help) {
      write(USAGE);
      return { exitCode: 0 };
    }
    if (parsed.command.length === 0) {
      writeError(USAGE);
      return { exitCode: 2 };
    }
    const host: GrantboundCliHost | GrantboundCliOptions = options.grantbound
      ? options
      : parsed.host
        ? await loadGrantboundCliHost(parsed.host)
        : options;
    if (!host.grantbound) throw new Error('Provide --host <module> or pass { grantbound } to runGrantboundCli');
    const customResolveConfirmation = host.resolveConfirmation ?? options.resolveConfirmation;
    const allowApproverFlag = host.allowApproverFlag ?? options.allowApproverFlag ?? false;
    if (parsed.approverId && !allowApproverFlag && !customResolveConfirmation) {
      throw new Error('CLI --approver requires explicit host opt-in (allowApproverFlag: true or custom resolveConfirmation)');
    }
    const { method, extra } = toMethod(parsed.command);
    if ((method === 'resources/read' || method === 'resources/prepare' || method === 'tools/call' || method === 'tools/prepare' || method === 'prompts/get') && !extra.name && !extra.uri) {
      throw new Error(`${method} requires a name or uri argument`);
    }
    const purpose = typeof parsed.purpose === 'string'
      ? parsed.purpose
      : typeof parsed.context.purpose === 'string'
        ? parsed.context.purpose
        : undefined;
    const context: Record<string, unknown> = {
      ...parsed.context,
      purpose,
      channel: parsed.context.channel ?? 'cli',
    };
    const authenticateFn = host.authenticate ?? options.authenticate ?? ((incoming: MCPRequest) => {
      const rawId = incoming.params?.subjectId;
      if (typeof rawId !== 'string' || !rawId.trim()) {
        return subject('anonymous', {}, false);
      }
      return subject(rawId.trim(), {}, true);
    });
    const baseRequest: MCPRequest = {
      jsonrpc: '2.0',
      id: 1,
      method,
      params: {
        subjectId: parsed.subjectId,
        scope: parsed.scope,
        context,
        goal: parsed.goal,
        arguments: parsed.args,
        requestId: parsed.requestId,
        actionToken: parsed.actionToken,
        idempotencyKey: parsed.idempotencyKey,
        delegation: parsed.delegation,
        ...extra,
      },
    };
    const authenticatedSubject = await authenticateFn(baseRequest);
    const targetResourceId = method === 'resources/read'
      ? (typeof extra.uri === 'string' ? extra.uri.replace(/^grantbound:\/\//, '') : undefined)
      : method === 'prompts/get'
        ? (typeof extra.name === 'string'
            ? (host.grantbound.getResource(`prompt:${extra.name}`)
                ? `prompt:${extra.name}`
                : host.grantbound.getResource(extra.name)
                  ? extra.name
                  : `prompt:${extra.name}`)
            : undefined)
        : (typeof extra.name === 'string' ? extra.name : undefined);
    const confirmOperation = method === 'resources/read' || method === 'prompts/get' ? 'read' : undefined;
    const confirmInput = method === 'resources/read'
      ? {
          ...(parsed.args.query && typeof parsed.args.query === 'object' ? { query: parsed.args.query } : {}),
          ...(Array.isArray(parsed.args.fields) ? { fields: parsed.args.fields } : {}),
        }
      : parsed.args;
    const confirmedBy = parsed.approverId ?? authenticatedSubject.id;
    const approverSubject = parsed.approverId && allowApproverFlag
      ? subject(parsed.approverId, {}, true)
      : undefined;
    const confirmation: Confirmation | undefined = parsed.confirm && authenticatedSubject.authenticated && confirmedBy && targetResourceId
      ? {
          inputHash: host.grantbound.confirmationHash(targetResourceId, confirmInput, confirmOperation, {
            subjectId: authenticatedSubject.id,
            ...(parsed.scope !== undefined ? { scope: parsed.scope } : {}),
            ...(purpose !== undefined ? { purpose } : {}),
            ...(parsed.requestId !== undefined ? { requestId: parsed.requestId } : {}),
          }),
          confirmedBy,
          ...(approverSubject ? { approverSubject } : {}),
        }
      : undefined;
    const request: MCPRequest = {
      ...baseRequest,
      params: {
        ...baseRequest.params,
        ...(confirmation ? { confirmation } : {}),
      },
    };
    const customResolveContext = host.resolveContext ?? options.resolveContext;
    const customResolveScope = host.resolveScope ?? options.resolveScope;
    const server = createMCPServer({
      grantbound: host.grantbound,
      name: host.name ?? options.name ?? 'grantbound-cli',
      authenticate: () => authenticatedSubject,
      resolveContext: customResolveContext ?? (() => context),
      resolveScope: customResolveScope ?? (() => parsed.scope),
      resolveConfirmation: customResolveConfirmation ?? ((_req, _sub, wireConf) => confirmation ?? wireConf),
      prompts: host.prompts ?? options.prompts,
    });
    const response = await server.handle(request);
    write(`${JSON.stringify(response, null, 2)}\n`);
    if (response.error) return { exitCode: 1, response };
    const result = response.result as { isError?: boolean } | undefined;
    return { exitCode: result?.isError ? 1 : 0, response };
  } catch (error) {
    writeError(`${error instanceof Error ? error.message : 'CLI failed'}\n${USAGE}`);
    return { exitCode: 2 };
  }
}
