import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GRANTBOUND_SQLITE_SCHEMA,
  MemoryReceiptSink,
  PersistentReceiptSink,
  Projector,
  SqliteGrantboundPersistence,
  bindWebMcpContext,
  createMCPServer,
  defineCapability,
  denyByDefault,
  mountMCP,
  openNodeSqlite,
  projectToWebMcpTools,
  redactValue,
  runGrantboundCli,
  subject,
  validateSchema,
  verifyReceiptChain,
  type GrantboundPersistence,
  type MCPRemote,
  type Receipt,
  type Resource,
} from '../src/index.js';

const alice = subject('user:alice', { role: 'owner', roles: ['owner', 'finance'], department: 'ops' });
const bob = subject('user:bob', { role: 'viewer', roles: ['viewer'] });
const agent = subject('agent:worker', { role: 'assistant' });

function makeCap(id: string, handler: (input: unknown) => Promise<unknown>, extra: Record<string, unknown> = {}) {
  return defineCapability({
    id,
    version: '1.0',
    sensitivity: 'personal',
    schema: { type: 'object' },
    operation: 'execute',
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['external'],
    risk: 'high',
    confirmation: 'explicit',
    idempotency: 'supported',
    reversibility: 'irreversible',
    handler,
    ...extra,
  });
}

function makeRes(id: string, read?: Resource['read']): Resource {
  return {
    id,
    type: 'data',
    version: '1.0',
    sensitivity: 'personal',
    schema: { type: 'object' },
    read,
  };
}

test('Wave 1: re-prepare() cannot un-consume prior confirmation hash and fresh prepare succeeds', async () => {
  const gb = denyByDefault({ confirmationKey: 'test-key' });
  let calls = 0;
  gb.register(makeCap('wire.send', async () => ({ ok: true, n: ++calls })));
  gb.policy.allow({ id: 'allow-wire', principal: { id: alice.id }, operation: 'execute', resource: { id: 'wire.send' }, priority: 10 });

  const input = { to: 'acct-1', amount: 100 };
  const prep1 = await gb.prepare({ subject: alice, capability: 'wire.send', input, context: {} });
  const r1 = await gb.execute({
    subject: alice, capability: 'wire.send', input,
    confirmation: { inputHash: prep1.inputHash, confirmedBy: alice.id }, context: {},
  });
  assert.equal(r1.status, 'succeeded');
  assert.equal(calls, 1);

  // Re-preparing with the identical input must produce a new requestId-bound hash
  // and must NOT un-consume prep1.inputHash
  const prep2 = await gb.prepare({ subject: alice, capability: 'wire.send', input, context: {} });
  assert.notEqual(prep2.inputHash, prep1.inputHash);

  const replayOld = await gb.execute({
    subject: alice, capability: 'wire.send', input,
    confirmation: { inputHash: prep1.inputHash, confirmedBy: alice.id }, context: {},
  });
  assert.equal(replayOld.status, 'denied');
  assert.equal(replayOld.decision.reasonCode, 'PREPARED_DECISION_STALE');
  assert.equal(calls, 1);

  // The fresh prep2 succeeds once and cannot be replayed either
  const r2 = await gb.execute({
    subject: alice, capability: 'wire.send', input,
    confirmation: { inputHash: prep2.inputHash, confirmedBy: alice.id }, context: {},
  });
  assert.equal(r2.status, 'succeeded');
  assert.equal(calls, 2);

  const replayNew = await gb.execute({
    subject: alice, capability: 'wire.send', input,
    confirmation: { inputHash: prep2.inputHash, confirmedBy: alice.id }, context: {},
  });
  assert.equal(replayNew.status, 'denied');
  assert.equal(replayNew.decision.reasonCode, 'PREPARED_DECISION_STALE');
  assert.equal(calls, 2);
});

test('Wave 1: prepared + idempotencyKey retry returns cached receipt without false PREPARED_DECISION_STALE', async () => {
  const gb = denyByDefault({ confirmationKey: 'test-key' });
  let calls = 0;
  gb.register(makeCap('pay.send', async () => ({ paid: ++calls })));
  gb.policy.allow({ id: 'allow-pay', principal: { id: alice.id }, operation: 'execute', resource: { id: 'pay.send' }, priority: 10 });

  const input = { amount: 50 };
  const prep = await gb.prepare({ subject: alice, capability: 'pay.send', input, context: {} });
  const req = {
    ...prep.request,
    idempotencyKey: 'idem-1',
    confirmation: { inputHash: prep.inputHash, confirmedBy: alice.id },
  };
  const first = await gb.executeWithResult(req);
  assert.equal(first.receipt.status, 'succeeded');
  assert.equal(calls, 1);

  const retry = await gb.executeWithResult(req);
  assert.equal(retry.receipt.status, 'succeeded');
  assert.equal(retry.receipt.id, first.receipt.id);
  assert.deepEqual(retry.result, { paid: 1 });
  assert.equal(calls, 1);
});

test('Wave 1: prepareRead + read confirmation replay, unprepared confirmation single-use, and approvalToken jti single-use', async () => {
  const gb = denyByDefault({ confirmationKey: 'secret-key' });
  let reads = 0;
  gb.register(makeRes('vault.secrets', async () => [{ id: 's1', val: ++reads }]));
  gb.policy.allow({
    id: 'read-vault',
    principal: { id: alice.id },
    operation: 'read',
    resource: { id: 'vault.secrets' },
    obligations: [{ type: 'require_confirmation', mode: 'explicit' }],
    priority: 10,
  });

  const prepRead = await gb.prepareRead({ subject: alice, resource: 'vault.secrets', context: {} });
  const tok = gb.issueApprovalToken({
    inputHash: prepRead.inputHash,
    approverId: alice.id,
    subjectId: alice.id,
    requestId: prepRead.request.requestId,
    expiresInMs: 60_000,
  });
  // First verifyApprovalToken succeeds and consumes jti; second replay fails
  const v1 = gb.verifyApprovalToken(tok, { inputHash: prepRead.inputHash, subjectId: alice.id, requestId: prepRead.request.requestId });
  assert.equal(v1.valid, true);
  assert.equal(v1.approverId, alice.id);
  const v2 = gb.verifyApprovalToken(tok, { inputHash: prepRead.inputHash, subjectId: alice.id, requestId: prepRead.request.requestId });
  assert.equal(v2.valid, false);

  const ok = await gb.read({
    ...prepRead.request,
    confirmation: { inputHash: prepRead.inputHash, confirmedBy: alice.id },
  });
  assert.equal(ok.items.length, 1);
  assert.equal(reads, 1);

  // Replay of prepared read is blocked
  await assert.rejects(
    () => gb.read({
      ...prepRead.request,
      confirmation: { inputHash: prepRead.inputHash, confirmedBy: alice.id },
    }),
    /PREPARED_DECISION_STALE/,
  );

  // Unprepared confirmation hash is also single-use (readInput omits undefined keys, matching Python parity)
  const rawHash = gb.confirmationHash('vault.secrets', {}, 'read', { subjectId: alice.id });
  const r1 = await gb.read({
    subject: alice, resource: 'vault.secrets', context: {},
    confirmation: { inputHash: rawHash, confirmedBy: alice.id },
  });
  assert.equal(r1.items.length, 1);
  await assert.rejects(
    () => gb.read({
      subject: alice, resource: 'vault.secrets', context: {},
      confirmation: { inputHash: rawHash, confirmedBy: alice.id },
    }),
    /PREPARED_DECISION_STALE/,
  );
});

test('Wave 1: redactValue handles DAG shared references and Projector.redact handles cycles and Dates', () => {
  const shared = { public: 'ok', secret: 'leaked' };
  const payload = { a: shared, b: shared };
  const redacted = redactValue(payload, ['a.secret', 'b.secret']) as { a: Record<string, unknown>; b: Record<string, unknown> };
  assert.deepEqual(redacted.a, { public: 'ok' });
  assert.deepEqual(redacted.b, { public: 'ok' });
  assert.equal('secret' in redacted.b, false);

  const listRedacted = redactValue([shared, shared], ['secret']) as Array<Record<string, unknown>>;
  assert.deepEqual(listRedacted, [{ public: 'ok' }, { public: 'ok' }]);

  const cyclic: Record<string, unknown> = { keep: 'yes', token: 'drop', createdAt: new Date('2026-01-01T00:00:00.000Z') };
  cyclic.self = cyclic;
  const gb = denyByDefault();
  const projector = new Projector(gb);
  const out = projector.redact(cyclic, {
    requestId: 'req-1', effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [],
    obligations: [{ type: 'redact', fields: ['token'] }], policyVersion: 'policy-1',
  }) as Record<string, unknown>;
  assert.equal(out.keep, 'yes');
  assert.equal('token' in out, false);
  assert.ok(out.createdAt instanceof Date);
});

test('Wave 1: delegate() checks context, propagates obligations, emits receipt, and honors live resolveSubject', async () => {
  let aliceActive = true;
  const activeAlice = subject('user:alice', { active: true, role: 'owner' });
  const gb = denyByDefault({
    resolveSubject: id => id === activeAlice.id ? subject(activeAlice.id, { active: aliceActive, role: 'owner' }) : undefined,
  });
  gb.register(makeCap('docs.export', async () => ({ ok: true }), { confirmation: 'none' }));
  gb.policy.allow({
    id: 'alice-all',
    principal: { id: activeAlice.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'docs.export' },
    conditions: [{ op: 'eq', field: 'subject.attributes.active', value: true }],
    obligations: [{ type: 'redact', fields: ['ssn'] }],
    priority: 10,
  });

  const grant = await gb.delegate({
    from: activeAlice,
    to: agent,
    capability: 'docs.export',
    operations: ['execute'],
    expiresInMs: 60_000,
    obligations: [{ type: 'require_confirmation', mode: 'explicit' }],
    context: { channel: 'api' },
  });
  // Delegation emits an audit receipt
  const delegateReceipt = gb.receipts.all().find(r => r.operation === 'delegate' && r.capability === 'docs.export');
  assert.ok(delegateReceipt);
  assert.equal(delegateReceipt.status, 'succeeded');

  // Agent inherits grant obligations (require_confirmation)
  const deniedNoConfirm = await gb.execute({ subject: agent, capability: 'docs.export', input: {}, delegation: grant, context: {} });
  assert.equal(deniedNoConfirm.status, 'denied');
  assert.equal(deniedNoConfirm.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  // If alice's live attributes become inactive via resolveSubject, delegation immediately fails!
  aliceActive = false;
  const deniedAfterRevoke = await gb.execute({ subject: agent, capability: 'docs.export', input: {}, delegation: grant, context: {} });
  assert.equal(deniedAfterRevoke.status, 'denied');
});

test('Wave 1: signReceipt runs after hash-chain, verifyReceiptChain rejects unchained rows & handles eviction/scrubbing, PersistentReceiptSink rolls back on error', async () => {
  const signedHashes: string[] = [];
  const sink = new MemoryReceiptSink({ maxEntries: 3, hashChain: true });
  const gb = denyByDefault({
    receipts: sink,
    signReceipt: r => {
      assert.ok(typeof r.seq === 'number');
      assert.ok(typeof r.eventHash === 'string' && r.eventHash.length === 64);
      signedHashes.push(r.eventHash);
      return `sig:${r.eventHash.slice(0, 8)}`;
    },
  });
  gb.register(makeCap('ping.run', async () => ({ pong: true, secret: 'x' }), { confirmation: 'none' }));
  gb.policy.allow({ id: 'a', principal: { id: alice.id }, operation: 'execute', resource: { id: 'ping.run' }, priority: 10 });

  for (let i = 0; i < 5; i++) {
    const rec = await gb.execute({ subject: alice, capability: 'ping.run', input: { i }, context: {} });
    assert.equal(rec.signature, `sig:${rec.eventHash!.slice(0, 8)}`);
  }
  assert.equal(signedHashes.length, 5);
  // After ring-buffer eviction (kept 3 of 5), verifyReceiptChain uses internal chainAnchorHash
  assert.equal(gb.verifyReceiptChain().valid, true);
  assert.equal(gb.verifyReceiptChain().checked, 3);

  // Scrubbing preserves hash chain fields and marks scrubbed: true
  gb.scrubForResource('ping.run');
  assert.equal(gb.verifyReceiptChain().valid, true);
  assert.equal(sink.all()[0]?.scrubbed, true);

  // Unchained row spliced into a chained array must fail verification
  const tampered: Receipt[] = [
    ...sink.all(),
    { ...sink.all()[0]!, id: 'injected', seq: undefined, prevHash: undefined, eventHash: undefined },
  ];
  assert.equal(verifyReceiptChain(tampered, { expectedFirstPrevHash: sink.all()[0]!.prevHash }).valid, false);

  // PersistentReceiptSink rollback on DB write failure
  let failNext = true;
  const saved: Receipt[] = [];
  const flakyPersistence: GrantboundPersistence = {
    async policyVersion() { return 'policy-1'; },
    async resources() { return []; },
    async policies() { return []; },
    async appendReceipt(r: Receipt) {
      if (failNext) {
        failNext = false;
        throw new Error('disk full');
      }
      saved.push(r);
    },
    async receipts() { return saved; },
    async scrubReceiptsForResource() { return 0; },
    async appendDelegation() {},
    async delegations() { return []; },
    async revokeGrant() {},
    async savePreparedAction() {},
    async preparedAction() { return undefined; },
    async consumePreparedAction() { return true; },
  };
  const psink = new PersistentReceiptSink(flakyPersistence, { hashChain: true });
  const baseReceipt: Receipt = {
    id: 'r1', status: 'succeeded', actor: { id: alice.id, type: 'user' },
    capability: 'ping.run', operation: 'execute', resourceRefs: [],
    decision: { requestId: 'req1', effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-1' },
    createdAt: '2026-01-01T00:00:00.000Z',
  };
  await assert.rejects(() => psink.append({ ...baseReceipt, id: 'r-fail' }), /disk full/);
  await psink.append({ ...baseReceipt, id: 'r-ok' });
  assert.equal(saved.length, 1);
  assert.equal(saved[0]?.seq, 1);
  assert.equal(verifyReceiptChain(saved).valid, true);
});

test('Wave 1: atomic actionToken reservation, requireActionToken, and atomic reverse() with rollback', async () => {
  const gb = denyByDefault({ requireActionToken: true });
  let execCalls = 0;
  gb.register(makeCap('order.create', async () => {
    await new Promise(r => setTimeout(r, 15));
    return { orderId: `o-${++execCalls}` };
  }, { confirmation: 'none' }));
  gb.policy.allow({ id: 'a', principal: { id: alice.id }, operation: ['discover', 'execute'], resource: { id: 'order.*' }, priority: 10 });

  // Missing actionToken denied when requireActionToken: true
  const missingTok = await gb.execute({ subject: alice, capability: 'order.create', input: {}, context: {} });
  assert.equal(missingTok.status, 'denied');
  assert.equal(missingTok.decision.reasonCode, 'INVALID_ACTION_TOKEN');

  const view = await gb.project({ subject: alice, context: {} });
  const tok = view.capabilities.find(c => c.id === 'order.create')?.actionToken;
  assert.ok(tok);

  // Concurrent race with same single-use actionToken: exactly 1 succeeds, 1 denied
  const [c1, c2] = await Promise.all([
    gb.execute({ subject: alice, capability: 'order.create', input: {}, actionToken: tok, context: {} }),
    gb.execute({ subject: alice, capability: 'order.create', input: {}, actionToken: tok, context: {} }),
  ]);
  assert.deepEqual([c1.status, c2.status].sort(), ['denied', 'succeeded']);
  assert.equal(execCalls, 1);

  // Atomic concurrent reverse + rollback on failure
  const gb2 = denyByDefault();
  let revCalls = 0;
  let shouldFail = true;
  gb2.register(makeCap('item.create', async () => ({ id: 'i1' }), { confirmation: 'none', reversibility: 'reversible', reverseCapability: 'item.delete' }));
  gb2.register(makeCap('item.delete', async () => {
    await new Promise(r => setTimeout(r, 15));
    revCalls++;
    if (shouldFail) throw new Error('upstream timeout');
    return { ok: true };
  }, { confirmation: 'none' }));
  gb2.policy.allow({ id: 'a2', principal: { id: alice.id }, operation: 'execute', resource: { id: 'item.*' }, priority: 10 });

  const created = await gb2.execute({ subject: alice, capability: 'item.create', input: {}, context: {} });
  const failedRev = await gb2.reverse(created.id, { subject: alice, context: {} });
  assert.equal(failedRev.status, 'failed');

  // After failure rollback, concurrent retry allows exactly 1 reversal
  shouldFail = false;
  const [rv1, rv2] = await Promise.all([
    gb2.reverse(created.id, { subject: alice, context: {} }),
    gb2.reverse(created.id, { subject: alice, context: {} }),
  ]);
  assert.equal(revCalls, 2); // 1 failed + 1 succeeded
  assert.deepEqual([rv1.status, rv2.status].sort(), ['denied', 'succeeded']);
});

test('Wave 1: maxCustomPolicyPriority blocks system:true spoofing, registerSystemPolicy works, policy.batch + new selectors/conditions/schema', async () => {
  const gb = denyByDefault({ maxCustomPolicyPriority: 49 });
  assert.throws(() => gb.policy.allow({
    id: 'spoof',
    principal: { id: alice.id },
    operation: 'execute',
    resource: { id: '*' },
    priority: 100,
    system: true,
  }), /GB_POLICY_PRIORITY_RESERVED/);

  gb.policy.registerSystemPolicy({
    id: 'sys-guard',
    effect: 'escalate',
    principal: { any: true },
    operation: 'execute',
    resource: { id: 'admin.*' },
    priority: 80,
    obligations: [{ type: 'require_confirmation', mode: 'explicit' }],
  });

  const revBefore = gb.policy.version();
  gb.policy.batch([
    { type: 'allow', input: { id: 'p1', principal: { roles: ['finance', 'audit'] }, operation: 'execute', resource: { id: 'admin.*', ids: ['admin.pay', 'admin.refund'] }, conditions: [{ op: 'lt', field: 'input.amount', value: 1000 }, { op: 'gt', field: 'input.amount', value: 0 }], priority: 20 } },
    { type: 'allow', input: { id: 'p2', principal: { ids: [alice.id, bob.id] }, operation: 'read', resource: { id: 'docs.public' }, priority: 10 } },
  ]);
  // Batch bumps policy version exactly once
  const numBefore = Number(revBefore.split('-')[1]);
  const numAfter = Number(gb.policy.version().split('-')[1]);
  assert.equal(numAfter, numBefore + 1);

  gb.register(makeCap('admin.pay', async () => ({ ok: true }), { confirmation: 'none' }));
  const okDec = await gb.authorize({ subject: alice, operation: 'execute', resource: { id: 'admin.pay' }, proposedInput: { amount: 500 }, context: {} });
  assert.equal(okDec.effect, 'allow');
  assert.ok(okDec.obligations.some(o => o.type === 'require_confirmation'));

  const deniedOver = await gb.authorize({ subject: alice, operation: 'execute', resource: { id: 'admin.pay' }, proposedInput: { amount: 1500 }, context: {} });
  assert.equal(deniedOver.effect, 'deny');

  // Expanded validateSchema + ReDoS protection
  const schemaErrs = validateSchema(
    { email: 'bad', n: 5, items: [1, 1], extra: true },
    {
      type: 'object',
      properties: {
        email: { type: 'string', format: 'email' },
        n: { type: 'number', exclusiveMinimum: 5, multipleOf: 2 },
        items: { type: 'array', uniqueItems: true },
      },
      additionalProperties: false,
    },
  );
  assert.ok(schemaErrs.length >= 4);
  const redosErr = validateSchema('aaaa', { type: 'string', pattern: 'a{1,50000}' });
  assert.ok(redosErr.some(e => e.includes('invalid pattern')));
});

test('Wave 1: WebMCP 2nd call refreshes actionToken & mountMCP sync survives transient outage', async () => {
  const gb = denyByDefault({ requireActionToken: true });
  let count = 0;
  gb.register(makeCap('note.add', async () => ({ n: ++count }), { confirmation: 'none' }));
  gb.policy.allow({ id: 'a', principal: { id: alice.id }, operation: ['discover', 'execute'], resource: { id: 'note.add' }, priority: 10 });

  const view = await gb.project({ subject: alice, context: { channel: 'webmcp' }, issueTokens: true });
  const tools = projectToWebMcpTools(view, { grantbound: gb, subject: alice, context: { channel: 'webmcp' } });
  assert.equal(tools.length, 1);
  const first = await tools[0]!.execute({ text: 'one' });
  const second = await tools[0]!.execute({ text: 'two' });
  assert.equal(first.receipt.status, 'succeeded');
  assert.equal(second.receipt.status, 'succeeded');
  assert.equal(count, 2);

  // bindWebMcpContext serializes concurrent syncs
  const registered: string[] = [];
  const binding = await bindWebMcpContext(
    {
      registerTool(def) { registered.push(def.name); },
      unregisterTool() {},
    },
    { grantbound: gb, subject: alice, context: { channel: 'webmcp' } },
  );
  await Promise.all([binding.sync(), binding.sync()]);
  assert.ok(registered.length >= 1);
  binding.dispose();

  // mountMCP().sync() retains previously mounted tools on transient transport error
  let failList = false;
  const fakeClient: MCPRemote = {
    async initialize() { return { protocolVersion: '2025-03-26', capabilities: {}, serverInfo: { name: 'fake', version: '1.0' } }; },
    async listTools() {
      if (failList) throw new Error('ECONNRESET');
      return [{ name: 'search', description: 'Search', inputSchema: { type: 'object' } }];
    },
    async listResources() { return []; },
    async readResource() { return []; },
    async callTool() { return { content: [{ type: 'text', text: '{}' }] }; },
  };
  const mounted = mountMCP(gb, fakeClient, { namespace: 'remote' });
  await mounted.sync();
  assert.ok(gb.listCapabilities().some(c => c.id === 'remote.search'));
  failList = true;
  await mounted.sync();
  assert.ok(gb.listCapabilities().some(c => c.id === 'remote.search'), 'tool must remain registered after transient transport error');
});

test('Wave 1: hydrate() reconciles deletions, unregister() persists, MCP server supports resources/prepare & prompts/get receipts, CLI preserves --context', async () => {
  const handle = openNodeSqlite(':memory:');
  try {
    handle.exec(GRANTBOUND_SQLITE_SCHEMA);
    const persistence = new SqliteGrantboundPersistence(handle.client);
    const gb = denyByDefault({ persistence, confirmationKey: 'k' });
    gb.register(makeRes('docs.a', async () => [{ id: '1' }]));
    gb.policy.allow({ id: 'p-read', principal: { id: alice.id }, operation: ['discover', 'read'], resource: { id: 'docs.a' }, priority: 10 });
    await gb.flushPersistence({ throwOnError: true });
    await gb.hydrate();

    // Remove policy directly in persistence and re-hydrate -> stale policy removed from memory
    await persistence.deletePolicy('p-read');
    await gb.hydrate();
    assert.equal(gb.policy.list().some(p => p.id === 'p-read'), false);

    // unregister removes from persistence
    gb.unregister('docs.a');
    await gb.flushPersistence({ throwOnError: true });
    assert.equal((await persistence.resources()).some(r => r.id === 'docs.a'), false);
  } finally {
    handle.close();
  }

  // MCP server resources/prepare + onResourceEvent + prompts/get receipt
  const gb2 = denyByDefault({ confirmationKey: 'mcp-k' });
  gb2.register(makeRes('feed.items', async () => [{ id: 'f1', secret: 'no' }]));
  gb2.policy.allow({
    id: 'feed-allow',
    principal: { id: alice.id },
    operation: ['discover', 'read'],
    resource: { id: 'feed.items' },
    obligations: [{ type: 'require_confirmation', mode: 'explicit' }],
    priority: 10,
  });
  const events: unknown[] = [];
  const server = createMCPServer({
    name: 'test-mcp',
    grantbound: gb2,
    authenticate: () => alice,
    onResourceEvent: ev => events.push(ev),
    prompts: [{ name: 'brief', description: 'Brief', get: () => ({ messages: [{ role: 'user', content: { type: 'text', text: 'hi' } }] }) }],
  });
  const prepRes = await server.handle({ jsonrpc: '2.0', id: 1, method: 'resources/prepare', params: { uri: 'grantbound://feed.items' } });
  const prepPayload = prepRes.result as { inputHash: string; requestId: string };
  assert.ok(prepPayload.inputHash);
  const readRes = await server.handle({
    jsonrpc: '2.0', id: 2, method: 'resources/read',
    params: { uri: 'grantbound://feed.items', requestId: prepPayload.requestId, confirmation: { inputHash: prepPayload.inputHash, confirmedBy: alice.id } },
  });
  assert.ok(!readRes.error);

  const unconfirmedSub = await server.handle({ jsonrpc: '2.0', id: 3, method: 'resources/subscribe', params: { uri: 'grantbound://feed.items' } });
  assert.ok(unconfirmedSub.error?.message.includes('CONFIRMATION_REQUIRED'));
  const subHash = gb2.confirmationHash('feed.items', { events: ['updated'] }, 'read', { subjectId: alice.id });
  const confirmedSub = await server.handle({
    jsonrpc: '2.0', id: 30, method: 'resources/subscribe',
    params: { uri: 'grantbound://feed.items', confirmation: { inputHash: subHash, confirmedBy: alice.id } },
  });
  assert.ok(!confirmedSub.error);
  gb2.publish({ resource: { id: 'feed.items' }, type: 'updated', data: { id: 'f2' } });
  assert.equal(events.length, 1);

  gb2.policy.allow({ id: 'prompt-allow', principal: { id: alice.id }, operation: ['discover', 'read'], resource: { id: 'prompt:brief' }, priority: 10 });
  const promptRes = await server.handle({ jsonrpc: '2.0', id: 4, method: 'prompts/get', params: { name: 'brief' } });
  assert.ok(!promptRes.error);
  assert.ok(gb2.receipts.all().some(r => r.capability === 'prompt:brief'));

  // CLI preserves --context into resources/read
  const gbCli = denyByDefault();
  gbCli.register(makeRes('ctx.doc', async () => [{ ok: true }]));
  gbCli.policy.allow({
    id: 'ctx-only',
    principal: { id: alice.id },
    operation: ['discover', 'read'],
    resource: { id: 'ctx.doc' },
    conditions: [{ op: 'eq', field: 'context.env', value: 'prod' }],
    priority: 10,
  });
  const cliOk = await runGrantboundCli({
    grantbound: gbCli,
    argv: ['--subject', alice.id, '--context', '{"env":"prod"}', 'resources', 'read', 'grantbound://ctx.doc'],
    write: () => {},
  });
  assert.equal(cliOk.exitCode, 0);
  const cliDenied = await runGrantboundCli({
    grantbound: gbCli,
    argv: ['--subject', alice.id, '--context', '{"env":"dev"}', 'resources', 'read', 'grantbound://ctx.doc'],
    write: () => {},
  });
  assert.notEqual(cliDenied.exitCode, 0);
});
