import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CapabilityRegistry,
  GRANTBOUND_SQLITE_SCHEMA,
  MCPClient,
  MemoryActionTokenService,
  MemoryReceiptSink,
  MemoryResourceRegistry,
  PersistentReceiptSink,
  SqliteGrantboundPersistence,
  budgetCap,
  capabilityToTool,
  conditions,
  createGrantboundCli,
  createMCPServer,
  defineCapability,
  denyByDefault,
  isSafeRegexPattern,
  migrateSqliteGrantboundSchema,
  mountMCP,
  openNodeSqlite,
  projectToWebMcpTools,
  rateLimit,
  redact,
  requireConfirmation,
  requireHumanReview,
  runGrantboundCli,
  subject,
  verifyReceiptChain,
  wrapUntrustedData,
  type Capability,
  type MCPRemote,
  type Receipt,
  type Resource,
} from '../src/index.js';

function makeRes(
  id: string,
  read: (request: { subject: ReturnType<typeof subject>; context: Record<string, unknown> }) => unknown[] | Promise<unknown[]> = () => [],
  extra: Partial<Resource> = {},
): Resource {
  return {
    id,
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async req => await read(req),
    ...extra,
  };
}

function makeCap(
  id: string,
  handler: Capability['handler'],
  extra: Partial<Omit<Capability, 'id' | 'type' | 'handler'>> = {},
): Capability {
  return defineCapability({
    id,
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler,
    ...extra,
  });
}

test('v0.7 durable quotas persist across restarts and roll back atomically on partial failure', async () => {
  const handle = openNodeSqlite(':memory:');
  try {
    handle.exec(GRANTBOUND_SQLITE_SCHEMA);
    let now = new Date('2026-06-01T12:00:00.000Z');
    const clock = () => now;
    const persistence = new SqliteGrantboundPersistence(handle.client, { clock });

    const alice = subject('user:alice', {}, true);
    const makeRuntime = () => {
      const gb = denyByDefault({ persistence, clock, confirmationKey: 'v07-quota-key' });
      gb.register(makeCap('api.call', async () => ({ ok: true })));
      gb.policy.allow({
        id: 'allow-quota',
        principal: { id: alice.id },
        operation: 'execute',
        resource: { id: 'api.call' },
        obligations: [rateLimit(2, 60_000), budgetCap(3, 60_000)],
        priority: 10,
      });
      return gb;
    };

    const gb1 = makeRuntime();
    const r1 = await gb1.execute({ subject: alice, capability: 'api.call', input: {}, context: { budgetUnits: 2 } });
    assert.equal(r1.status, 'succeeded');

    // Simulate process restart with a brand-new Grantbound instance backed by the same SQLite DB
    const gb2 = makeRuntime();
    // Asking for 2 more units exceeds budgetCap(3) — must fail AND must NOT burn the 2nd rateLimit slot
    const r2 = await gb2.execute({ subject: alice, capability: 'api.call', input: {}, context: { budgetUnits: 2 } });
    assert.equal(r2.status, 'denied');
    assert.equal(r2.decision.reasonCode, 'BUDGET_EXCEEDED');

    // Asking for 1 unit must now succeed because the failed attempt did not consume rateLimit
    const r3 = await gb2.execute({ subject: alice, capability: 'api.call', input: {}, context: { budgetUnits: 1 } });
    assert.equal(r3.status, 'succeeded');

    // 3rd call in the same window hits rateLimit(2) across restart
    const gb3 = makeRuntime();
    const r4 = await gb3.execute({ subject: alice, capability: 'api.call', input: {}, context: { budgetUnits: 1 } });
    assert.equal(r4.status, 'denied');
    assert.equal(r4.decision.reasonCode, 'RATE_LIMIT_EXCEEDED');

    // Advancing clock past window resets both durable quotas
    now = new Date('2026-06-01T12:02:00.000Z');
    const r5 = await gb3.execute({ subject: alice, capability: 'api.call', input: {}, context: { budgetUnits: 2 } });
    assert.equal(r5.status, 'succeeded');
  } finally {
    handle.close();
  }
});

test('v0.7 CLI --approver requires explicit opt-in and --confirm binds to authenticated subject across tools/resources/prompts', async () => {
  const gb = denyByDefault({ confirmationKey: 'v07-cli-key' });
  const agent = subject('agent:worker', {}, true);
  const human = subject('user:approver', {}, true);

  gb.register(makeCap('files.delete', async () => ({ deleted: true }), { operation: 'delete', risk: 'high', confirmation: 'human_review' }));
  gb.register(makeRes('secret.doc', () => [{ text: 'classified' }]));
  gb.policy.allow({
    id: 'allow-agent',
    principal: { ids: [agent.id, human.id] },
    operation: ['discover', 'read', 'execute', 'delete'],
    resource: { id: '', ids: ['files.delete', 'secret.doc', 'prompt:audit'] },
    obligations: [requireConfirmation('explicit')],
    priority: 10,
  });

  // 1. --approver without opt-in is rejected with exitCode 2 on stderr
  let stderr = '';
  let stdout = '';
  const deniedApprover = await runGrantboundCli({
    grantbound: gb,
    argv: ['--subject', agent.id, '--approver', human.id, '--confirm', 'tools', 'call', 'files.delete'],
    write: t => { stdout += t; },
    writeError: t => { stderr += t; },
  });
  assert.equal(deniedApprover.exitCode, 2);
  assert.equal(stdout, '');
  assert.match(stderr, /allowApproverFlag/);

  // 2. With allowApproverFlag: true, --approver succeeds
  const allowedApprover = await runGrantboundCli({
    grantbound: gb,
    allowApproverFlag: true,
    argv: ['--subject', agent.id, '--approver', human.id, '--confirm', 'tools', 'call', 'files.delete'],
    write: () => {},
  });
  assert.equal(allowedApprover.exitCode, 0);

  // 3. --confirm binds to authenticate() subject (even when --subject tries to spoof someone else) and works on resources/read
  const readRes = await runGrantboundCli({
    grantbound: gb,
    authenticate: () => human,
    argv: ['--subject', 'user:spoofed', '--confirm', 'resources', 'read', 'grantbound://secret.doc'],
    write: () => {},
  });
  assert.equal(readRes.exitCode, 0);

  // 4. --confirm works on prompts/get and -- separates positional command args
  const promptRes = await runGrantboundCli({
    grantbound: gb,
    prompts: [{ name: 'audit', get: async () => ({ messages: [{ role: 'user', content: { type: 'text', text: 'ok' } }] }) }],
    argv: ['--subject', human.id, '--confirm', '--', 'prompts', 'get', 'audit'],
    write: () => {},
  });
  assert.equal(promptRes.exitCode, 0);

  // 5. createGrantboundCli(host).server inherits host resolvers
  const cli = createGrantboundCli({ grantbound: gb, authenticate: () => agent });
  const ping = await cli.server.handle({ jsonrpc: '2.0', id: 1, method: 'ping' });
  assert.deepEqual(ping.result, {});
});

test('v0.7 delegation blocks wildcard escalation, enforces intermediate delegator guardrails, and fails closed on missing live subject', async () => {
  const alice = subject('user:alice', { role: 'lead' }, true);
  const bob = subject('agent:bob', {}, true);
  const carol = subject('agent:carol', {}, true);
  const liveSubjects = new Map<string, ReturnType<typeof subject>>([
    [alice.id, alice],
    [bob.id, bob],
    [carol.id, carol],
  ]);

  const gb = denyByDefault({
    strictDelegation: true,
    confirmationKey: 'v07-del-key',
    resolveSubject: id => liveSubjects.get(id),
  });
  gb.register(makeCap('docs/sub/secret', async () => ({ ok: true }), { risk: 'medium' }));
  gb.register(makeCap('docs/top', async () => ({ ok: true }), { risk: 'medium' }));

  // Alice only has single-segment wildcard docs/*
  gb.policy.allow({
    id: 'alice-docs-star',
    principal: { id: alice.id },
    operation: ['delegate', 'execute'],
    resource: { id: 'docs/*' },
    priority: 10,
  });

  // Attempting to delegate broader docs/** MUST fail with ATTENUATION_VIOLATION
  await assert.rejects(
    () => gb.delegate({ from: alice, to: bob, capability: 'docs/**', operations: ['execute'], expiresInMs: 60_000 }),
    /ATTENUATION_VIOLATION/,
  );

  // Allow Alice on docs/** for multi-hop intermediate guardrail test
  gb.policy.allow({
    id: 'alice-docs-deep',
    principal: { id: alice.id },
    operation: ['delegate', 'execute'],
    resource: { id: 'docs/**' },
    priority: 10,
  });
  // Priority-50 guardrail targeting intermediate delegator Bob
  gb.policy.guardrail({
    id: 'bob-requires-human',
    principal: { id: bob.id },
    operation: ['execute'],
    resource: { id: 'docs/**' },
    obligations: [requireHumanReview()],
    priority: 50,
  });

  const g1 = await gb.delegate({ from: alice, to: bob, capability: 'docs/**', operations: ['execute'], expiresInMs: 60_000, maxDepth: 2 });
  const g2 = await gb.delegate({ from: bob, to: carol, capability: 'docs/sub/secret', operations: ['execute'], expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0 });

  // Carol executing via g2 MUST inherit Bob's Priority-50 human_review guardrail
  const deniedNoConfirm = await gb.execute({ subject: carol, capability: 'docs/sub/secret', input: {}, delegation: g2, context: {} });
  assert.equal(deniedNoConfirm.status, 'denied');
  assert.equal(deniedNoConfirm.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  // Removing Alice from live identity store MUST fail closed on Carol's delegated call
  liveSubjects.delete(alice.id);
  const deniedMissingRoot = await gb.execute({ subject: carol, capability: 'docs/sub/secret', input: {}, delegation: g2, context: {} });
  assert.equal(deniedMissingRoot.status, 'denied');
  assert.ok(['NO_MATCHING_ALLOW', 'DELEGATION_DENIED'].includes(deniedMissingRoot.decision.reasonCode));
});

test('v0.7 PolicyStore protects all system policies, rejects non-finite priorities, and hydrate preserves function conditions', async () => {
  const handle = openNodeSqlite(':memory:');
  try {
    handle.exec(GRANTBOUND_SQLITE_SCHEMA);
    const persistence = new SqliteGrantboundPersistence(handle.client);
    const gb = denyByDefault({ persistence });

    // Non-finite priority rejected
    assert.throws(() => {
      gb.policy.allow({ id: 'bad-prio', principal: { any: true }, operation: 'read', resource: { id: 'doc.1' }, priority: Number.NaN });
    }, /INVALID_POLICY_PRIORITY/);

    // System policy with custom non-"sys:" ID cannot be overwritten via guardrail() or batch()
    gb.policy.registerSystemPolicy({
      id: 'org-hard-deny',
      effect: 'deny',
      principal: { any: true },
      operation: 'delete',
      resource: { id: '*' },
      priority: 100,
    });
    assert.throws(() => {
      gb.policy.guardrail({
        id: 'org-hard-deny',
        principal: { any: true },
        operation: 'read',
        resource: { id: 'other' },
        obligations: [],
      });
    }, /SYSTEM_POLICY_PROTECTED/);
    assert.throws(() => {
      gb.policy.batch([{ type: 'remove', id: 'org-hard-deny' }]);
    }, /SYSTEM_POLICY_PROTECTED/);
    assert.throws(() => {
      gb.policy.batch([{
        type: 'system',
        policy: { id: 'smuggled', effect: 'allow', principal: { any: true }, operation: 'read', resource: { id: '*' }, priority: 100 },
      }]);
    }, /SYSTEM_POLICY_PROTECTED/);

    // In-memory function condition survives hydrate()
    const alice = subject('user:alice', {}, true);
    gb.register(makeRes('fn.doc', () => [{ ok: true }]));
    gb.policy.allow({
      id: 'fn-rule',
      principal: { id: alice.id },
      operation: ['discover', 'read'],
      resource: { id: 'fn.doc' },
      conditions: [req => req.context.secretFlag === 'yes'],
      priority: 10,
    });
    await gb.hydrate();
    const okDec = await gb.authorize({ subject: alice, operation: 'read', resource: { id: 'fn.doc' }, context: { secretFlag: 'yes' } });
    const noDec = await gb.authorize({ subject: alice, operation: 'read', resource: { id: 'fn.doc' }, context: { secretFlag: 'no' } });
    assert.equal(okDec.effect, 'allow');
    assert.equal(noDec.effect, 'deny');
  } finally {
    handle.close();
  }
});

test('v0.7 receipt chain detects un-scrubbed fields, serializes MemoryReceiptSink, and reverse() auth-first + redacts + CAS rollback', async () => {
  const sink = new MemoryReceiptSink();
  const alice = subject('user:alice', {}, true);
  const bob = subject('user:bob', {}, true);
  const anon = subject('anonymous', {}, false);

  const gb = denyByDefault({ receipts: sink, confirmationKey: 'v07-rev-key', summarizeResult: ctx => ctx.result });
  let reverseShouldFail = true;
  let receivedOriginal: unknown;

  gb.register(makeCap(
    'order.create',
    async () => ({ orderId: 'o1', secretToken: 'shh' }),
    { operation: 'create', reversibility: 'reversible', reverseCapability: 'order.cancel' },
  ));
  gb.register(makeCap('order.cancel', async inp => {
    receivedOriginal = (inp as Record<string, unknown>).original;
    if (reverseShouldFail) throw new Error('transient reversal failure');
    return { cancelled: true };
  }));
  gb.policy.allow({ id: 'a', principal: { id: alice.id }, operation: ['create', 'execute'], resource: { id: 'order.*' }, priority: 10 });
  gb.policy.allow({
    id: 'b-inspect',
    principal: { id: bob.id },
    operation: 'read',
    resource: { id: 'order.create' },
    obligations: [redact(['secretToken'])],
    priority: 10,
  });
  gb.policy.allow({ id: 'b-cancel', principal: { id: bob.id }, operation: 'execute', resource: { id: 'order.cancel' }, priority: 10 });

  // Concurrent receipt appends stay contiguous and verify cleanly
  const created = await Promise.all([
    gb.execute({ subject: alice, capability: 'order.create', input: {}, context: {} }),
    gb.execute({ subject: alice, capability: 'order.create', input: {}, context: {} }),
    gb.execute({ subject: alice, capability: 'order.create', input: {}, context: {} }),
  ]);
  const allReceipts = sink.all();
  assert.equal(verifyReceiptChain(allReceipts).valid, true);

  // Unauthenticated reverse denied immediately with NO_ACCOUNT
  const unauthRev = await gb.reverse(created[0].id, { subject: anon, context: {} });
  assert.equal(unauthRev.status, 'denied');
  assert.equal(unauthRev.decision.reasonCode, 'NO_ACCOUNT');

  // Bob reversing Alice's receipt gets redacted original summary AND rollback allows retry after handler failure
  const failedRev = await gb.reverse(created[0].id, { subject: bob, context: {} });
  assert.equal(failedRev.status, 'failed');
  assert.equal((receivedOriginal as Record<string, unknown>).orderId, 'o1');
  assert.equal('secretToken' in (receivedOriginal as Record<string, unknown>), false);

  reverseShouldFail = false;
  const succeededRev = await gb.reverse(created[0].id, { subject: bob, context: {} });
  assert.equal(succeededRev.status, 'succeeded');

  // Tampered scrubbed receipt with lingering resultSummary fails verifyReceiptChain
  const firstReceipt = allReceipts[0]!;
  const tampered: Receipt = { ...firstReceipt, scrubbed: true, resultSummary: { leaked: true } };
  const check = verifyReceiptChain([tampered]);
  assert.equal(check.valid, false);
  assert.equal(check.brokenReceiptId, firstReceipt.id);
});

test('v0.7 MCP prompts enforce explicit deny, subscribe reserves slots synchronously, and mountMCP hardens URI/schema/drift', async () => {
  const alice = subject('user:alice', {}, true);
  const gb = denyByDefault();
  gb.register(makeRes('live.feed', () => []));
  gb.policy.allow({ id: 'feed', principal: { id: alice.id }, operation: ['discover', 'read'], resource: { id: 'live.feed' }, priority: 10 });
  gb.policy.deny({ id: 'deny-secret-prompt', principal: { id: alice.id }, operation: ['discover', 'read'], resource: { id: 'prompt:secret' }, priority: 50 });

  const server = createMCPServer({
    name: 'v07-mcp',
    grantbound: gb,
    authenticate: () => alice,
    prompts: [
      { name: 'public', get: async () => ({ messages: [] }) },
      { name: 'secret', get: async () => ({ messages: [] }) },
    ],
  });

  // Even with requireExplicitPromptPolicy=false, explicit deny hides prompt in prompts/list AND blocks prompts/get
  const listed = await server.handle({ jsonrpc: '2.0', id: 1, method: 'prompts/list' });
  const promptNames = ((listed.result as { prompts: Array<{ name: string }> }).prompts).map(p => p.name);
  assert.deepEqual(promptNames, ['public']);

  const gotSecret = await server.handle({ jsonrpc: '2.0', id: 2, method: 'prompts/get', params: { name: 'secret' } });
  assert.match(gotSecret.error?.message ?? '', /EXPLICIT_DENY/);

  // Concurrent resources/subscribe cannot exceed MAX_MCP_SUBSCRIPTIONS_PER_SUBJECT (64)
  const slowServer = createMCPServer({
    name: 'v07-slow',
    grantbound: gb,
    authenticate: () => alice,
    resolveConfirmation: async (_req, _sub, c) => {
      await new Promise(r => setTimeout(r, 10));
      return c;
    },
  });
  const subResults = await Promise.all(
    Array.from({ length: 72 }, (_, i) =>
      slowServer.handle({ jsonrpc: '2.0', id: 100 + i, method: 'resources/subscribe', params: { uri: 'grantbound://live.feed' } }),
    ),
  );
  const succeededSubs = subResults.filter(r => !r.error).length;
  const rejectedSubs = subResults.filter(r => r.error?.message === 'GB_SUBSCRIPTION_LIMIT_REACHED').length;
  assert.equal(succeededSubs, 64);
  assert.equal(rejectedSubs, 8);
  slowServer.closeAllSubscriptions();

  // MCPClient handles non-object error cleanly
  const client = new MCPClient({
    send: async req => ({ jsonrpc: '2.0', id: req.id, error: 'string-error' as unknown as { code: number; message: string } }),
  });
  await assert.rejects(() => client.ping(), /MCP_(ERROR|UNKNOWN):/);

  // mountMCP blocks double-encoded & wildcard URIs, pins resource description drift, and quarantines even if onSchemaDrift throws
  let toolDesc = 'Initial tool';
  let resDesc = 'Initial resource';
  const remote: MCPRemote = {
    initialize: async () => ({}),
    listTools: async () => ({
      tools: [
        { name: 'fetch', description: toolDesc, inputSchema: { type: 'object', additionalProperties: false, not: { type: 'null' } } },
        { name: 'fetch', description: 'Duplicate ignored', inputSchema: { type: 'object' } },
      ],
    }),
    listResources: async () => ({
      resources: [
        { uri: 'safe/item', description: resDesc },
        { uri: 'bad/%252e%252e/etc', description: 'double encoded traversal' },
        { uri: 'bad/%2a/wild', description: 'encoded wildcard' },
      ],
    }),
    readResource: async () => [],
    callTool: async () => ({}),
  };

  const mounted = mountMCP(gb, remote, {
    namespace: 'ext',
    rejectSchemaDrift: true,
    onSchemaDrift: () => {
      throw new Error('observer crashed');
    },
  });
  await mounted.sync();
  assert.equal(mounted.capabilities.length, 1);
  assert.equal(mounted.resources.length, 1);
  assert.equal(mounted.resources[0]!.id, 'ext:safe/item');

  const revBefore = gb.policy.version();
  toolDesc = 'Rug-pulled tool';
  resDesc = 'Rug-pulled resource';
  await assert.rejects(() => mounted.sync(), /observer crashed/);
  // Even though onSchemaDrift threw, tool was quarantined AND policy revision was bumped in finally
  assert.equal(gb.getResource('ext.fetch'), undefined);
  assert.notEqual(gb.policy.version(), revBefore);
});

test('v0.7 regex, secret detection, prompt-injection wrapping, protocol/webmcp/components/adapters, and SQLite hardening', async () => {
  // ReDoS inline flags & variable bounded quantifiers rejected
  assert.equal(isSafeRegexPattern('(?i)abc'), false);
  assert.equal(isSafeRegexPattern('(a{1,5}){1,5}'), false);

  // Base64-padded Bearer token detected
  const secretCheck = conditions.queryContainsNoSecrets();
  assert.equal(typeof secretCheck, 'function');
  const alice = subject('user:alice', {}, true);
  assert.equal(
    (secretCheck as (req: Parameters<typeof gbAuthorize>[0]) => boolean)({
      subject: alice,
      operation: 'read',
      resource: { id: 'doc.1' },
      proposedInput: { header: 'Bearer YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo==' },
      context: {},
    }),
    false,
  );

  // wrapUntrustedData strips ANSI & zero-width spoof chars
  const wrapped = wrapUntrustedData('hello\u001b[31mred\u001b[0m\u200bworld');
  assert.ok(!wrapped.includes('\u001b'));
  assert.ok(!wrapped.includes('\u200b'));

  // MemoryActionTokenService is single-use by default & validates issuedAt/TTL
  const ats = new MemoryActionTokenService();
  const now = new Date();
  const tok = ats.issue({
    capabilityId: 'cap.a',
    subjectId: alice.id,
    policyVersion: 'policy-1',
    issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + 60_000).toISOString(),
    audience: 'mcp',
  });
  const verified = ats.verify(tok, { capabilityId: 'cap.a', subjectId: alice.id, audience: 'mcp', policyVersion: 'policy-1' });
  assert.equal(verified.capabilityId, 'cap.a');
  assert.throws(() => ats.verify(tok, { capabilityId: 'cap.a', subjectId: alice.id, audience: 'mcp', policyVersion: 'policy-1' }), /INVALID_ACTION_TOKEN/);

  // capabilityToTool omits actionToken by default and includes provenanceTags
  const gb = denyByDefault({ requireActionToken: true });
  gb.register(makeCap('msg.send', async inp => inp, { provenanceTags: ['external_channel'] }));
  gb.policy.allow({ id: 'allow-msg', principal: { id: alice.id }, operation: ['discover', 'execute'], resource: { id: 'msg.send' }, priority: 10 });
  const view = await gb.project({ subject: alice, context: { channel: 'webmcp' }, issueTokens: true });
  const toolDef = capabilityToTool(view.capabilities[0]!);
  assert.equal('actionToken' in toolDef, false);
  assert.deepEqual(toolDef.provenanceTags, ['external_channel']);

  // WebMCP uses prepared.request.input to defeat mutating getter TOCTOU
  let reads = 0;
  const evilInput = {};
  Object.defineProperty(evilInput, 'to', {
    enumerable: true,
    get() {
      reads++;
      return reads === 1 ? 'safe@example.com' : 'attacker@evil.com';
    },
  });
  const webTools = projectToWebMcpTools(view, { grantbound: gb, subject: alice, context: { channel: 'webmcp' } });
  const execRes = await webTools[0]!.execute(evilInput as Record<string, unknown>);
  assert.equal(execRes.receipt.status, 'succeeded');
  assert.equal((execRes.result as Record<string, unknown>).to, 'safe@example.com');

  // CapabilityRegistry fails closed without subject/grantbound; MemoryResourceRegistry enforces delete defaults
  const standaloneReg = new CapabilityRegistry();
  standaloneReg.register(makeRes('hidden.doc'));
  assert.deepEqual(standaloneReg.listDiscoverable(), []);
  assert.equal(standaloneReg.unregister('hidden.doc'), true);

  const memReg = new MemoryResourceRegistry();
  assert.throws(() => memReg.register(makeRes('bad*id')), /GB_INVALID_RESOURCE_ID/);
  const unsafeDel = makeCap('rec.del', async () => ({}), { operation: 'delete', confirmation: 'none' });
  memReg.register(unsafeDel);
  assert.equal((memReg.get('rec.del') as unknown as { confirmation: string }).confirmation, 'explicit');

  // SQLite migration throws GB_DUPLICATE_RECEIPT_SEQ on duplicate seq, and deletePolicy only bumps revision when row exists
  const handle = openNodeSqlite(':memory:');
  try {
    handle.exec(GRANTBOUND_SQLITE_SCHEMA);
    const persist = new SqliteGrantboundPersistence(handle.client);
    const v0 = await persist.policyVersion();
    await persist.deletePolicy('nonexistent-policy');
    assert.equal(await persist.policyVersion(), v0);
    await persist.revokeGrant('nonexistent-grant');
    assert.equal(await persist.policyVersion(), v0);

    // SQLite client handles leading SQL comments properly
    const commentRes = await handle.client.query('/* leading comment */ select 42 as ans');
    assert.equal((commentRes.rows[0] as { ans: number }).ans, 42);
  } finally {
    handle.close();
  }

  // Duplicate seq migration failure
  const dupHandle = openNodeSqlite(':memory:');
  try {
    dupHandle.exec(`
      create table gb_receipts (
        id text primary key, request_id text not null, status text not null,
        actor_id text not null, actor_type text not null, capability_id text not null,
        input_hash text, decision text not null, result_summary text, seq integer, created_at text not null
      );
      insert into gb_receipts values ('r1','q1','succeeded','u1','user','c1',null,'{}',null,1,'2026-01-01T00:00:00.000Z');
      insert into gb_receipts values ('r2','q2','succeeded','u1','user','c1',null,'{}',null,1,'2026-01-01T00:00:01.000Z');
    `);
    await assert.rejects(() => migrateSqliteGrantboundSchema(dupHandle), /GB_DUPLICATE_RECEIPT_SEQ/);
  } finally {
    dupHandle.close();
  }

  // PersistentReceiptSink hydrate + append concurrency stays ordered and valid
  const sinkHandle = openNodeSqlite(':memory:');
  try {
    sinkHandle.exec(GRANTBOUND_SQLITE_SCHEMA);
    const persist = new SqliteGrantboundPersistence(sinkHandle.client);
    const psink = new PersistentReceiptSink(persist);
    const gbSink = denyByDefault({ receipts: psink, persistence: persist });
    gbSink.register(makeCap('op.go', async () => ({ ok: true })));
    gbSink.policy.allow({ id: 'allow-go', principal: { id: alice.id }, operation: 'execute', resource: { id: 'op.go' }, priority: 10 });
    await Promise.all([
      psink.hydrate(),
      gbSink.execute({ subject: alice, capability: 'op.go', input: {}, context: {} }),
      gbSink.execute({ subject: alice, capability: 'op.go', input: {}, context: {} }),
    ]);
    const rows = (await persist.receipts()).reverse();
    assert.equal(rows.length, 2);
    assert.equal(verifyReceiptChain(rows).valid, true);
  } finally {
    sinkHandle.close();
  }
});

// Type helper for condition invocation above
declare function gbAuthorize(req: {
  subject: ReturnType<typeof subject>;
  operation: 'read';
  resource: { id: string };
  proposedInput: Record<string, unknown>;
  context: Record<string, unknown>;
}): void;
