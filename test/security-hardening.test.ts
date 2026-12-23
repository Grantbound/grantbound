import test from 'node:test';
import assert from 'node:assert/strict';
import {
  budgetCap,
  canonicalInputHash,
  conditions,
  createComponents,
  createMCPServer,
  defineCapability,
  denyByDefault,
  GRANTBOUND_SQLITE_SCHEMA,
  isPatternSubsetOf,
  matchesResourcePattern,
  MCPClient,
  MemoryActionTokenService,
  mountMCPAsync,
  openNodeSqlite,
  rateLimit,
  redact,
  requireHumanReview,
  runGrantboundCli,
  SqliteGrantboundPersistence,
  subject,
} from '../src/index.js';

test('agents cannot self-confirm human_review or explicit capabilities without an authenticated human approver', async () => {
  const gb = denyByDefault({ confirmationKey: 'test-key' });
  const agent = subject('agent:coder', { role: 'coder' }, true);
  const human = subject('user:alice', { role: 'owner' }, true);
  let calls = 0;

  gb.register(defineCapability({
    id: 'danger.deploy',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['deploy'],
    risk: 'critical',
    confirmation: 'human_review',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => { calls++; return { deployed: true }; },
  }));
  gb.policy.allow({
    id: 'allow-deploy',
    principal: { id: agent.id },
    operation: ['discover', 'inspect', 'execute'],
    resource: { id: 'danger.deploy' },
    obligations: [requireHumanReview()],
    priority: 10,
  });

  const prep = await gb.prepare({ subject: agent, capability: 'danger.deploy', input: {}, context: {} });

  // Agent self-confirmation fails
  const selfAttempt = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    confirmation: { inputHash: prep.inputHash, confirmedBy: agent.id },
    context: {},
  });
  assert.equal(selfAttempt.receipt.status, 'denied');
  assert.equal(selfAttempt.receipt.decision.reasonCode, 'CONFIRMATION_REQUIRED');
  assert.equal(calls, 0);

  // Another agent cannot approve human_review either
  const otherAgent = subject('agent:reviewer', {}, true);
  const peerAttempt = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    confirmation: { inputHash: prep.inputHash, confirmedBy: otherAgent.id, approverSubject: otherAgent },
    context: {},
  });
  assert.equal(peerAttempt.receipt.status, 'denied');
  assert.equal(calls, 0);

  // Authenticated human approver succeeds
  const humanApproved = await gb.executeWithResult({
    requestId: prep.request.requestId,
    subject: agent,
    capability: 'danger.deploy',
    input: {},
    onBehalfOf: { id: human.id, type: 'user' },
    confirmation: { inputHash: prep.inputHash, confirmedBy: human.id, approverSubject: human },
    context: {},
  });
  assert.equal(humanApproved.receipt.status, 'succeeded');
  assert.equal(humanApproved.receipt.approvedBy, human.id);
  assert.equal(calls, 1);
});

test('parent grant revocation cascades to all child grants and rejects revoked chains', async () => {
  const gb = denyByDefault({ strictDelegation: true });
  const owner = subject('user:alice', {}, true);
  const sub1 = subject('agent:lead', {}, true);
  const sub2 = subject('agent:worker', {}, true);

  gb.register(defineCapability({
    id: 'repo.read',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'reversible',
    handler: async () => ({ ok: true }),
  }));
  gb.policy.allow({
    id: 'owner-all',
    principal: { id: owner.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'repo.read' },
    priority: 10,
  });

  const g1 = await gb.delegate({ from: owner, to: sub1, capability: 'repo.read', operations: ['execute'], expiresInMs: 60_000, maxDepth: 2 });
  const g2 = await gb.delegate({ from: sub1, to: sub2, capability: 'repo.read', operations: ['execute'], expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0 });
  assert.equal(gb.listDelegations(sub2.id).length, 1);

  gb.revokeGrant(g1.id);
  assert.equal(gb.listDelegations(sub2.id).length, 0);

  const denied = await gb.execute({ subject: sub2, capability: 'repo.read', input: {}, delegation: g2, context: {} });
  assert.equal(denied.status, 'denied');
  assert.equal(denied.decision.reasonCode, 'INVALID_DELEGATION');
});

test('sub-delegation enforces wildcard subset, scope superset, and purpose preservation', async () => {
  assert.equal(isPatternSubsetOf('workspace.*', 'workspace.read'), true);
  assert.equal(isPatternSubsetOf('workspace.*', 'workspace.**'), false);
  assert.equal(isPatternSubsetOf('workspace.read', 'workspace.*'), false);
  assert.equal(isPatternSubsetOf('artifact:file:**', 'artifact:file:src/*'), true);

  const gb = denyByDefault({ strictDelegation: true });
  const owner = subject('user:alice', {}, true);
  const sub1 = subject('agent:lead', {}, true);
  const sub2 = subject('agent:worker', {}, true);

  gb.policy.allow({
    id: 'owner-star',
    principal: { id: owner.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'workspace.*' },
    priority: 10,
  });
  const g1 = await gb.delegate({
    from: owner,
    to: sub1,
    capability: 'workspace.*',
    operations: ['execute'],
    scope: { env: 'staging' },
    purpose: 'audit',
    expiresInMs: 60_000,
    maxDepth: 2,
  });

  // Wildcard escalation rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.**', operations: ['execute'],
      scope: { env: 'staging' }, purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Dropped scope rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
      purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Altered/dropped purpose rejected
  await assert.rejects(
    () => gb.delegate({
      from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
      scope: { env: 'staging' }, expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
    }),
    /ATTENUATION_VIOLATION/,
  );

  // Narrowed scope + matching purpose succeeds
  const g2 = await gb.delegate({
    from: sub1, to: sub2, capability: 'workspace.*', operations: ['execute'],
    scope: { env: 'staging', region: 'us' }, purpose: 'audit', expiresInMs: 30_000, parentGrantId: g1.id, maxDepth: 0,
  });
  assert.equal(g2.parentGrantId, g1.id);
});

test('omitting purpose cannot bypass purpose-restricted delegations on read()', async () => {
  const gb = denyByDefault();
  const owner = subject('user:alice', {}, true);
  const sub = subject('agent:reader', {}, true);

  gb.register({
    id: 'secret:doc',
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async () => [{ secret: 'top-secret' }],
  });
  gb.policy.allow({ id: 'o', principal: { id: owner.id }, operation: ['read', 'delegate'], resource: { id: 'secret:doc' }, priority: 10 });
  await gb.delegate({ from: owner, to: sub, capability: 'secret:doc', operations: ['read'], purpose: 'compliance_only', expiresInMs: 60_000 });

  await assert.rejects(() => gb.read({ subject: sub, resource: 'secret:doc', context: {} }), /GB_NOT_AUTHORIZED/);
  const ok = await gb.read({ subject: sub, resource: 'secret:doc', purpose: 'compliance_only', context: {} });
  assert.equal(ok.items.length, 1);
});

test('negative budgetUnits is rejected and CONFIRMATION_REQUIRED does not burn rate_limit slots', async () => {
  const gb = denyByDefault();
  const user = subject('user:alice', {}, true);
  gb.register(defineCapability({
    id: 'api.call',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'explicit',
    idempotency: 'none',
    reversibility: 'reversible',
    handler: async () => ({ ok: true }),
  }));
  gb.policy.allow({
    id: 'capped',
    principal: { id: user.id },
    operation: 'execute',
    resource: { id: 'api.call' },
    obligations: [rateLimit(1, 60_000), budgetCap(5)],
    priority: 10,
  });

  // Missing confirmation is denied without burning rate_limit
  const rUnconfirmed = await gb.execute({ subject: user, capability: 'api.call', input: {}, context: {} });
  assert.equal(rUnconfirmed.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  const hash = gb.confirmationHash('api.call', {}, undefined, { subjectId: user.id });
  // Negative budgetUnits denied
  const rNeg = await gb.execute({
    subject: user, capability: 'api.call', input: {},
    confirmation: { inputHash: hash, confirmedBy: user.id },
    context: { budgetUnits: -10 },
  });
  assert.equal(rNeg.decision.reasonCode, 'INVALID_BUDGET_UNITS');

  // Valid confirmed call still succeeds because earlier denials did not consume rate_limit
  const rOk = await gb.execute({
    subject: user, capability: 'api.call', input: {},
    confirmation: { inputHash: hash, confirmedBy: user.id },
    context: { budgetUnits: 3 },
  });
  assert.equal(rOk.status, 'succeeded');
});

test('idempotency respects policy revocation, invalid regex fails closed, and subject() infers service/group', async () => {
  assert.equal(subject('service:mcp').type, 'service');
  assert.equal(subject('group:admins').type, 'group');
  assert.equal(subject('agent:coder').type, 'agent');
  assert.equal(subject('user:alice').type, 'user');

  const gb = denyByDefault();
  const agent = subject('agent:coder', {}, true);
  gb.register(defineCapability({
    id: 'pay.send',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['payment'],
    risk: 'high',
    confirmation: 'none',
    idempotency: 'supported',
    reversibility: 'irreversible',
    handler: async () => ({ tx: 'tx-1' }),
  }));
  gb.policy.allow({ id: 'a', principal: { id: agent.id }, operation: 'execute', resource: { id: 'pay.send' }, priority: 10 });
  const r1 = await gb.execute({ subject: agent, capability: 'pay.send', input: {}, idempotencyKey: 'k1', context: {} });
  assert.equal(r1.status, 'succeeded');

  gb.policy.deny({ id: 'd', principal: { id: agent.id }, operation: 'execute', resource: { id: 'pay.send' }, priority: 100 });
  const r2 = await gb.execute({ subject: agent, capability: 'pay.send', input: {}, idempotencyKey: 'k1', context: {} });
  assert.equal(r2.status, 'denied');
  assert.equal(r2.decision.reasonCode, 'EXPLICIT_DENY');

  // Invalid regex fails closed without throwing
  gb.policy.allow({
    id: 'bad-regex',
    principal: { id: agent.id },
    operation: 'execute',
    resource: { id: 'other.cap' },
    conditions: [{ field: 'input.x', op: 'regex', value: '[unclosed' }],
    priority: 10,
  });
  const dec = await gb.authorize({ subject: agent, operation: 'execute', resource: { id: 'other.cap' }, proposedInput: { x: 'hi' }, context: {} });
  assert.equal(dec.effect, 'deny');
});

test('SQLite persistence round-trips reversibleBy, OBO provenance, delegationChain, approvedBy, provenance, and delegation parentGrantId/maxDepth', async () => {
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_SCHEMA);
  const p = new SqliteGrantboundPersistence(handle.client);
  const now = new Date().toISOString();

  await p.appendReceipt({
    id: 'rc-v04',
    status: 'succeeded',
    actor: { id: 'agent:sub:worker', type: 'agent' },
    onBehalfOf: { id: 'user:alice', type: 'user' },
    delegationChain: ['g1', 'g2'],
    approvedBy: 'user:alice',
    provenance: ['untrusted_external'],
    capability: 'workspace.write',
    operation: 'execute',
    resourceRefs: [{ id: 'workspace.write' }],
    inputHash: 'abc',
    decision: { requestId: 'req-1', effect: 'allow', reasonCode: 'DELEGATED_ALLOW', matchedPolicies: ['delegation:g2'], obligations: [], policyVersion: 'policy-1' },
    reversibleBy: 'workspace.revert',
    createdAt: now,
  });

  const [loaded] = await p.receipts();
  assert.equal(loaded?.reversibleBy, 'workspace.revert');
  assert.deepEqual(loaded?.onBehalfOf, { id: 'user:alice', type: 'user' });
  assert.deepEqual(loaded?.delegationChain, ['g1', 'g2']);
  assert.equal(loaded?.approvedBy, 'user:alice');
  assert.deepEqual(loaded?.provenance, ['untrusted_external']);

  await p.appendDelegation({
    id: 'g2',
    from: subject('agent:coder'),
    to: subject('agent:sub:worker'),
    capability: 'workspace.read',
    operations: ['execute'],
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    parentGrantId: 'g1',
    maxDepth: 1,
  });
  const [grant] = await p.delegations('agent:sub:worker');
  assert.equal(grant?.parentGrantId, 'g1');
  assert.equal(grant?.maxDepth, 1);
  assert.equal(grant?.from.type, 'agent');
  handle.close();
});

test('GB-H1: canonicalize preserves Date, RegExp, Uint8Array, Map, Set, avoids sentinel collisions, and rejects circular refs', () => {
  const d1 = new Date('2026-01-01T00:00:00.000Z');
  const d2 = new Date('2026-06-01T00:00:00.000Z');
  assert.notEqual(canonicalInputHash(d1), canonicalInputHash(d2));
  assert.notEqual(canonicalInputHash(d1), canonicalInputHash({}));
  assert.notEqual(canonicalInputHash(/abc/i), canonicalInputHash(/abc/g));
  assert.notEqual(canonicalInputHash(new Uint8Array([1, 2])), canonicalInputHash(new Uint8Array([1, 3])));
  assert.notEqual(canonicalInputHash(new Map([['a', 1]])), canonicalInputHash(new Map([['a', 2]])));
  assert.notEqual(canonicalInputHash(new Set([1, 2])), canonicalInputHash(new Set([1, 3])));
  // No sentinel collisions with literal strings or forged tag objects
  assert.notEqual(canonicalInputHash(undefined), canonicalInputHash('__undefined__'));
  assert.notEqual(canonicalInputHash(1n), canonicalInputHash('1n'));
  assert.notEqual(canonicalInputHash(undefined), canonicalInputHash({ __gb_tag__: 'Undefined' }));
  // Circular references fail cleanly instead of stack overflow
  const circular: Record<string, unknown> = {};
  circular.self = circular;
  assert.throws(() => canonicalInputHash(circular), /GB_CIRCULAR_INPUT/);
});

test('GB-C1/C2/H3: createMCPServer defaults to anonymous, strips wire approverSubject and privileged context, authorizes prompts, and sanitizes internal errors', async () => {
  const gb = denyByDefault({ clock: () => new Date('2030-01-01T00:00:00Z') });
  const agent = subject('agent:bot', { role: 'bot' }, true);
  const admin = subject('user:admin', { role: 'owner' }, true);
  let calls = 0;

  gb.register(defineCapability({
    id: 'prod.deploy',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['deploy'],
    risk: 'critical',
    confirmation: 'human_review',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => { calls++; return { ok: true }; },
  }));
  gb.register(defineCapability({
    id: 'internal.crash',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'reversible',
    handler: async () => { throw new Error('postgres://secret@db/prod failed'); },
  }));
  gb.register({
    id: 'prompt:secret-prompt',
    type: 'data',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
  });

  // Policy requires recent MFA and is expired at clock time (2030-01-01)
  gb.policy.allow({
    id: 'allow-bot-deploy',
    principal: { id: agent.id },
    operation: 'execute',
    resource: { id: 'prod.deploy' },
    conditions: [conditions.mfaRecent(60_000)],
    priority: 10,
  });
  gb.policy.allow({
    id: 'expired-policy',
    principal: { id: agent.id },
    operation: 'execute',
    resource: { id: 'internal.crash' },
    expiresAt: '2029-12-31T00:00:00Z',
    priority: 10,
  });

  // 1. Omitted authenticate defaults to unauthenticated anonymous (no tools or prompts visible)
  const anonServer = createMCPServer({
    name: 'anon-mcp',
    grantbound: gb,
    prompts: [{ name: 'secret-prompt', get: () => ({ secret: true }) }],
  });
  const anonTools = await anonServer.handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  assert.equal((anonTools.result as { tools: unknown[] }).tools.length, 0);
  const anonPrompts = await anonServer.handle({ jsonrpc: '2.0', id: 2, method: 'prompts/list' });
  assert.equal((anonPrompts.result as { prompts: unknown[] }).prompts.length, 0);
  const anonPromptGet = await anonServer.handle({ jsonrpc: '2.0', id: 3, method: 'prompts/get', params: { name: 'secret-prompt' } });
  assert.match(anonPromptGet.error?.message ?? '', /GB_NOT_AUTHORIZED/);

  // 2. Wire context cannot spoof mfaAgeMs or now, and wire confirmation cannot forge approverSubject
  const botServer = createMCPServer({
    name: 'bot-mcp',
    grantbound: gb,
    authenticate: () => agent,
    prompts: [{ name: 'secret-prompt', get: () => { throw new Error('db password leak'); } }],
  });
  // Attempt to bypass expired policy via context.now
  const expiredCall = await botServer.handle({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'internal.crash', arguments: {}, context: { now: '2025-01-01T00:00:00Z' } },
  });
  assert.equal((expiredCall.result as { isError: boolean }).isError, true);

  // Attempt to bypass mfaRecent + human_review by spoofing context.mfaAgeMs & params.confirmation.approverSubject
  const forgedHash = gb.confirmationHash('prod.deploy', {});
  const forgedCall = await botServer.handle({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'prod.deploy',
      arguments: {},
      context: { mfaAgeMs: 10 },
      confirmation: { inputHash: forgedHash, confirmedBy: admin.id, approverSubject: admin },
    },
  });
  assert.equal((forgedCall.result as { isError: boolean }).isError, true);
  assert.equal(calls, 0);

  // Even when policy allows without MFA, wire approverSubject is still stripped
  gb.policy.allow({ id: 'allow-bot-no-mfa', principal: { id: agent.id }, operation: 'execute', resource: { id: 'prod.deploy' }, priority: 20 });
  const hash2 = gb.confirmationHash('prod.deploy', {});
  const forgedApproverCall = await botServer.handle({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: {
      name: 'prod.deploy',
      arguments: {},
      confirmation: { inputHash: hash2, confirmedBy: admin.id, approverSubject: admin },
    },
  });
  assert.equal((forgedApproverCall.result as { isError: boolean }).isError, true);
  assert.equal(calls, 0);

  // 3. Prompt authorization enforced for authenticated subject when prompt resource is registered, and internal errors sanitized
  const deniedPrompt = await botServer.handle({ jsonrpc: '2.0', id: 7, method: 'prompts/get', params: { name: 'secret-prompt' } });
  assert.match(deniedPrompt.error?.message ?? '', /GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW/);

  gb.policy.allow({ id: 'allow-prompt', principal: { id: agent.id }, operation: ['discover', 'read'], resource: { id: 'prompt:secret-prompt' }, priority: 10 });
  const leakedPrompt = await botServer.handle({ jsonrpc: '2.0', id: 8, method: 'prompts/get', params: { name: 'secret-prompt' } });
  assert.equal(leakedPrompt.error?.message, 'Request failed');
  assert.equal((leakedPrompt.error?.message ?? '').includes('password'), false);
});

test('GB-C3: delegation inherits delegator obligations, re-evaluates root delegator, and defaults strictDelegation to true', async () => {
  const gb = denyByDefault();
  const owner = subject('user:alice', { role: 'owner' }, true);
  const sub = subject('agent:worker', { role: 'worker' }, true);
  let execCalls = 0;

  gb.register({
    id: 'crm.records',
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async () => [{ name: 'Acme', ssn: '123-45-6789' }],
  });
  gb.register(defineCapability({
    id: 'bank.wire',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['wire'],
    risk: 'high',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => { execCalls++; return { ok: true }; },
  }));

  // strictDelegation defaults to true: holding only `delegate` cannot delegate `execute`
  gb.policy.allow({ id: 'only-delegate', principal: { id: owner.id }, operation: 'delegate', resource: { id: 'bank.wire' }, priority: 10 });
  await assert.rejects(
    () => gb.delegate({ from: owner, to: sub, capability: 'bank.wire', operations: ['execute'], expiresInMs: 60_000 }),
    /ATTENUATION_VIOLATION:execute/,
  );

  // Delegator with redact obligation delegates read -> delegated read still redacts `ssn`
  gb.policy.allow({
    id: 'owner-read',
    principal: { id: owner.id },
    operation: ['discover', 'read', 'delegate'],
    resource: { id: 'crm.records' },
    obligations: [redact(['ssn'])],
    priority: 10,
  });
  await gb.delegate({ from: owner, to: sub, capability: 'crm.records', operations: ['discover', 'read'], expiresInMs: 60_000 });
  const delegatedRead = await gb.read({ subject: sub, resource: 'crm.records', context: {} });
  assert.deepEqual(delegatedRead.items, [{ name: 'Acme' }]);
  const delegatedView = await gb.project({ subject: sub, context: {} });
  assert.ok(delegatedView.resources[0]?.fields?.some(f => f.path === 'ssn' && f.readable === false));

  // Delegator with human_review obligation delegates execute -> delegate itself enforces human_review AND delegated execute requires human_review
  gb.policy.allow({
    id: 'owner-wire',
    principal: { id: owner.id },
    operation: ['execute', 'delegate'],
    resource: { id: 'bank.wire' },
    obligations: [requireHumanReview()],
    priority: 10,
  });
  await assert.rejects(
    () => gb.delegate({ from: owner, to: sub, capability: 'bank.wire', operations: ['execute'], expiresInMs: 60_000 }),
    /CONFIRMATION_REQUIRED/,
  );
  const delHash = gb.confirmationHash(
    'bank.wire',
    { to: sub.id, capability: 'bank.wire', operations: ['execute'], maxDepth: 0 },
    'delegate',
    { subjectId: owner.id },
  );
  await gb.delegate({
    from: owner,
    to: sub,
    capability: 'bank.wire',
    operations: ['execute'],
    expiresInMs: 60_000,
    confirmation: { inputHash: delHash, confirmedBy: owner.id },
  });
  const unconfirmed = await gb.execute({ subject: sub, capability: 'bank.wire', input: {}, context: {} });
  assert.equal(unconfirmed.status, 'denied');
  assert.equal(unconfirmed.decision.reasonCode, 'CONFIRMATION_REQUIRED');
  assert.equal(execCalls, 0);

  // Explicit deny on root delegator immediately revokes delegated access
  gb.policy.deny({ id: 'deny-owner-read', principal: { id: owner.id }, operation: 'read', resource: { id: 'crm.records' }, priority: 50 });
  await assert.rejects(() => gb.read({ subject: sub, resource: 'crm.records', context: {} }), /GB_NOT_AUTHORIZED/);
});

test('GB-C4: prepared requestId is single-use, bound to subject/capability/input, and blocks concurrent replay', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice', {}, true);
  const bob = subject('user:bob', {}, true);
  let calls = 0;

  gb.register(defineCapability({
    id: 'transfer.send',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['transfer'],
    risk: 'high',
    confirmation: 'explicit',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => {
      await new Promise(resolve => setTimeout(resolve, 15));
      calls++;
      return { ok: true };
    },
  }));
  gb.policy.allow({ id: 'allow-all', principal: { any: true }, operation: 'execute', resource: { id: 'transfer.send' }, priority: 10 });

  const prep = await gb.prepare({ subject: alice, capability: 'transfer.send', input: { amount: 10 }, context: {} });

  // Different subject cannot reuse Alice's prepared requestId
  const wrongSubject = await gb.execute({
    requestId: prep.request.requestId,
    subject: bob,
    capability: 'transfer.send',
    input: { amount: 10 },
    confirmation: { inputHash: prep.inputHash, confirmedBy: bob.id },
    context: {},
  });
  assert.equal(wrongSubject.decision.reasonCode, 'PREPARED_DECISION_STALE');

  // Concurrent replay of the same prepared requestId executes only once
  const [r1, r2] = await Promise.all([
    gb.execute({ ...prep.request, confirmation: { inputHash: prep.inputHash, confirmedBy: alice.id } }),
    gb.execute({ ...prep.request, confirmation: { inputHash: prep.inputHash, confirmedBy: alice.id } }),
  ]);
  const statuses = [r1.status, r2.status].sort();
  assert.deepEqual(statuses, ['denied', 'succeeded']);
  assert.equal(calls, 1);

  // Subsequent replay is also rejected as PREPARED_DECISION_STALE
  const r3 = await gb.execute({ ...prep.request, confirmation: { inputHash: prep.inputHash, confirmedBy: alice.id } });
  assert.equal(r3.status, 'denied');
  assert.equal(r3.decision.reasonCode, 'PREPARED_DECISION_STALE');
  assert.equal(calls, 1);
});

test('GB-C5: unauthenticated subjects cannot match id/role/type policies or non-public { any: true } policies', async () => {
  const gb = denyByDefault();
  gb.register({
    id: 'vault.secret',
    type: 'data',
    version: '1.0',
    sensitivity: 'confidential',
    schema: { type: 'object' },
    read: async () => [{ secret: 'x' }],
  });
  gb.policy.allow({ id: 'by-id', principal: { id: 'user:alice' }, operation: 'read', resource: { id: 'vault.secret' }, priority: 10 });
  gb.policy.allow({ id: 'by-role', principal: { role: 'owner' }, operation: 'read', resource: { id: 'vault.secret' }, priority: 10 });
  gb.policy.allow({ id: 'by-type', principal: { type: 'user' }, operation: 'read', resource: { id: 'vault.secret' }, priority: 10 });
  gb.policy.allow({ id: 'by-any', principal: { any: true }, operation: 'read', resource: { id: 'vault.secret' }, priority: 10 });

  const spoofed = subject('user:alice', { role: 'owner' }, false);
  const d = await gb.authorize({ subject: spoofed, operation: 'read', resource: { id: 'vault.secret' }, context: {} });
  assert.equal(d.effect, 'deny');
  assert.equal(d.reasonCode, 'NO_ACCOUNT');
});

test('GB-H4: custom dual-control approverPolicy applies to human users', async () => {
  const alice = subject('user:alice', {}, true);
  const bob = subject('user:bob', {}, true);
  const gb = denyByDefault({
    approverPolicy: ({ subject: actor, approver }) => approver.authenticated && approver.type === 'user' && approver.id !== actor.id,
  });
  gb.register(defineCapability({
    id: 'vault.rotate',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'restricted',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: ['rotate'],
    risk: 'critical',
    confirmation: 'human_review',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ rotated: true }),
  }));
  gb.policy.allow({ id: 'alice-rotate', principal: { id: alice.id }, operation: 'execute', resource: { id: 'vault.rotate' }, priority: 10 });

  const hash = gb.confirmationHash('vault.rotate', {}, undefined, { subjectId: alice.id });
  const selfConfirm = await gb.execute({
    subject: alice, capability: 'vault.rotate', input: {},
    confirmation: { inputHash: hash, confirmedBy: alice.id }, context: {},
  });
  assert.equal(selfConfirm.status, 'denied');
  assert.equal(selfConfirm.decision.reasonCode, 'CONFIRMATION_REQUIRED');

  const dualConfirm = await gb.execute({
    subject: alice, capability: 'vault.rotate', input: {},
    confirmation: { inputHash: hash, confirmedBy: bob.id, approverSubject: bob }, context: {},
  });
  assert.equal(dualConfirm.status, 'succeeded');
});

test('GB-H5: glob matcher blocks sentinel injection, * -> ** escalation, and ReDoS', () => {
  assert.equal(matchesResourcePattern('___DOUBLE_STAR___', 'anything/else'), false);
  assert.equal(matchesResourcePattern('workspace.*', 'workspace.a/b'), false);
  assert.equal(isPatternSubsetOf('*', '**'), false);
  assert.equal(isPatternSubsetOf('workspace.*.read', 'workspace.*'), false);
  assert.equal(isPatternSubsetOf('a*b', 'a*b*'), false);
  assert.equal(isPatternSubsetOf('a*b', 'a*b*b'), true);

  // Adversarial ReDoS pattern completes quickly in linear/polynomial DP
  const start = Date.now();
  assert.equal(matchesResourcePattern('a*a*a*a*a*a*a*a*a*a*a*b', `${'a'.repeat(50)}c`), false);
  assert.ok(Date.now() - start < 500);
});

test('GB-H8: subscribe separates access_removed, redacts published data, and stops delivery on revocation', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice', {}, true);
  gb.register({ id: 'doc.live', type: 'data', version: '1.0', sensitivity: 'confidential', schema: { type: 'object' } });
  gb.policy.allow({
    id: 'alice-sub',
    principal: { id: alice.id },
    operation: 'read',
    resource: { id: 'doc.live' },
    obligations: [redact(['secret'])],
    priority: 10,
  });

  const sub = await gb.subscribe({ subject: alice, resource: 'doc.live', events: ['updated'], context: {} });
  const received: unknown[] = [];
  const removed: unknown[] = [];
  sub.on('event', ev => received.push(ev));
  sub.on('access_removed', ev => removed.push(ev));

  gb.publish({ resource: { id: 'doc.live' }, type: 'updated', data: { title: 'ok', secret: 'hidden' } });
  assert.equal(received.length, 1);
  assert.deepEqual((received[0] as { data: unknown }).data, { title: 'ok' });
  assert.equal(removed.length, 0);

  // Revoke access: access_removed fires immediately and subsequent publishes are NOT delivered
  gb.policy.deny({ id: 'alice-deny', principal: { id: alice.id }, operation: 'read', resource: { id: 'doc.live' }, priority: 50 });
  assert.equal(removed.length, 1);
  gb.publish({ resource: { id: 'doc.live' }, type: 'updated', data: { title: 'leaked', secret: 'x' } });
  assert.equal(received.length, 1);
});

test('GB-H2/H6/H7: SQLite persistence rejects function conditions, fails closed on corrupt JSON, preserves service/group types, filters expired prepared actions, and scrubs full provenance', async () => {
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_SCHEMA);
  const p = new SqliteGrantboundPersistence(handle.client);

  // Function condition rejected instead of silently stripped
  await assert.rejects(
    () => p.savePolicy({
      id: 'fn-policy',
      effect: 'allow',
      principal: { id: 'user:alice' },
      operation: 'read',
      resource: { id: 'notes' },
      conditions: [() => false],
      priority: 10,
    }),
    /GB_UNSERIALIZABLE_POLICY_CONDITION/,
  );

  // Service and group subject types round-trip properly
  await p.appendDelegation({
    id: 'g-svc',
    from: subject('service:scheduler'),
    to: subject('group:ops'),
    capability: 'jobs.run',
    operations: ['execute'],
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  });
  const [svcGrant] = await p.delegations('group:ops');
  assert.equal(svcGrant?.from.type, 'service');
  assert.equal(svcGrant?.to.type, 'group');

  // H-1: Expired prepared action row is returned (so runtime detects expiry as PREPARED_DECISION_STALE) while consumePreparedAction refuses it
  await p.savePreparedAction({
    requestId: 'req-exp',
    subjectId: 'user:alice',
    capabilityId: 'a.b',
    inputHash: 'h',
    input: {},
    decision: { effect: 'allow' },
    policyVersion: 'policy-0',
    expiresAt: new Date(Date.now() - 10_000).toISOString(),
  });
  const expRow = await p.preparedAction('req-exp');
  assert.ok(expRow);
  assert.ok(expRow.expiresAt && Date.parse(expRow.expiresAt) < Date.now());
  assert.equal(await p.consumePreparedAction('req-exp'), false);

  await p.savePreparedAction({
    requestId: 'req-live',
    subjectId: 'user:alice',
    capabilityId: 'a.b',
    inputHash: 'h',
    input: {},
    decision: { effect: 'allow' },
    policyVersion: 'policy-0',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  });
  assert.equal(await p.consumePreparedAction('req-live'), true);
  assert.equal(await p.consumePreparedAction('req-live'), false);

  // scrubReceiptsForResource clears provenance fields too
  await p.appendReceipt({
    id: 'rc-scrub',
    status: 'succeeded',
    actor: { id: 'agent:bot', type: 'agent' },
    onBehalfOf: { id: 'user:alice', type: 'user' },
    delegationChain: ['g1'],
    approvedBy: 'user:alice',
    provenance: ['untrusted_external'],
    reversibleBy: 'undo.op',
    capability: 'notes.delete',
    operation: 'delete',
    resourceRefs: [{ id: 'notes.1' }],
    inputHash: 'hash',
    decision: { requestId: 'r1', effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-0' },
    resultSummary: { id: 'notes.1' },
    createdAt: new Date().toISOString(),
  });
  await p.scrubReceiptsForResource('notes.1');
  const [scrubbed] = await p.receipts({ capability: 'notes.delete' });
  assert.equal(scrubbed?.approvedBy, undefined);
  assert.equal(scrubbed?.onBehalfOf, undefined);
  assert.equal(scrubbed?.delegationChain, undefined);
  assert.equal(scrubbed?.provenance, undefined);
  assert.equal(scrubbed?.reversibleBy, undefined);

  // Corrupt policy JSON fails closed
  await handle.client.query(
    'insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, active) values (?,?,?,?,?,?,?,?,?,?,1)',
    ['bad-1', 'bad-1', 'allow', '{"id":"user:alice"}', '"read"', 'notes', null, '{corrupt-json', '[]', 10],
  );
  await assert.rejects(() => p.policies(), /GB_CORRUPT_PERSISTENCE_JSON/);
  handle.close();
});

test('Medium hardening: Invalid Date delegation/token, schema Object.hasOwn/NaN/pattern, conditions, idempotency conflict, reverse guards, mountMCPAsync, components, CLI', async () => {
  const gb = denyByDefault();
  const alice = subject('user:alice', {}, true);
  const bob = subject('user:bob', {}, true);

  // validateSchema rejects prototype properties, NaN, and invalid regex pattern
  gb.register(defineCapability({
    id: 'schema.test',
    operation: 'execute',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: {
      type: 'object',
      required: ['toString'],
      properties: { n: { type: 'number' }, s: { type: 'string', pattern: '[bad' } },
    },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'supported',
    reversibility: 'reversible',
    reverseCapability: 'schema.undo',
    handler: async () => ({ ok: true }),
  }));
  gb.register(defineCapability({
    id: 'schema.undo',
    operation: 'delete',
    version: '1.0',
    sensitivity: 'public',
    schema: { type: 'object' },
    inputSchema: { type: 'object' },
    outputSchema: { type: 'object' },
    sideEffects: [],
    risk: 'low',
    confirmation: 'none',
    idempotency: 'none',
    reversibility: 'irreversible',
    handler: async () => ({ undone: true }),
  }));
  gb.policy.allow({ id: 'a', principal: { id: alice.id }, operation: ['execute', 'delete', 'discover'], resource: { id: 'schema.*' }, priority: 10 });
  gb.policy.allow({ id: 'b-undo', principal: { id: bob.id }, operation: 'delete', resource: { id: 'schema.undo' }, priority: 10 });

  const protoBypass = await gb.execute({ subject: alice, capability: 'schema.test', input: {}, context: {} });
  assert.equal(protoBypass.decision.reasonCode, 'INVALID_INPUT');
  const nanInput = await gb.execute({ subject: alice, capability: 'schema.test', input: { toString: 'ok', n: Number.NaN }, context: {} });
  assert.equal(nanInput.decision.reasonCode, 'INVALID_INPUT');
  const badPat = await gb.execute({ subject: alice, capability: 'schema.test', input: { toString: 'ok', s: 'abc' }, context: {} });
  assert.equal(badPat.decision.reasonCode, 'INVALID_INPUT');

  // Idempotency key conflict when input differs
  const ok1 = await gb.execute({ subject: alice, capability: 'schema.test', input: { toString: 'v1' }, idempotencyKey: 'idem-1', context: {} });
  assert.equal(ok1.status, 'succeeded');
  const conflict = await gb.execute({ subject: alice, capability: 'schema.test', input: { toString: 'v2' }, idempotencyKey: 'idem-1', context: {} });
  assert.equal(conflict.status, 'denied');
  assert.equal(conflict.decision.reasonCode, 'IDEMPOTENCY_KEY_CONFLICT');

  // reverse() rejects capability override, unauthorized third party, and double reversal
  const wrongCap = await gb.reverse(ok1.id, { subject: alice, capability: 'schema.test', context: {} });
  assert.equal(wrongCap.decision.reasonCode, 'REVERSAL_CAPABILITY_MISMATCH');
  const thirdParty = await gb.reverse(ok1.id, { subject: bob, context: {} });
  assert.equal(thirdParty.decision.reasonCode, 'NOT_AUTHORIZED_TO_REVERSE');
  const rev1 = await gb.reverse(ok1.id, { subject: alice, context: {} });
  assert.equal(rev1.status, 'succeeded');
  const rev2 = await gb.reverse(ok1.id, { subject: alice, context: {} });
  assert.equal(rev2.decision.reasonCode, 'RECEIPT_ALREADY_REVERSED');

  // Strict numeric condition checks & queryContainsNoSecrets on context + circular
  assert.equal((conditions.mfaRecent(1000) as (r: any) => boolean)({ context: { mfaAgeMs: -5 } }), false);
  assert.equal((conditions.amountAtMost(100) as (r: any) => boolean)({ proposedInput: { amount: -10 }, context: {} }), false);
  assert.equal((conditions.deviceTrustAtLeast(5) as (r: any) => boolean)({ context: { deviceTrust: Number.NaN } }), false);
  assert.equal((conditions.queryContainsNoSecrets() as (r: any) => boolean)({ proposedInput: { ok: 1 }, context: { header: 'my_secret_key' } }), false);

  // MemoryActionTokenService fails closed on Invalid Date
  const tokenSvc = new MemoryActionTokenService();
  const badToken = tokenSvc.issue({ capabilityId: 'c', subjectId: alice.id, policyVersion: 'p1', audience: 'web', issuedAt: new Date().toISOString(), expiresAt: 'not-a-date' });
  assert.throws(() => tokenSvc.verify(badToken, { capabilityId: 'c', subjectId: alice.id, policyVersion: 'p1', audience: 'web' }), /INVALID_ACTION_TOKEN/);

  // createComponents(gb).registry.listDiscoverable enforces discover policy
  const components = createComponents(gb);
  assert.ok(components.registry.listDiscoverable({ subject: alice }).some(r => r.id === 'schema.test'));
  assert.equal(components.registry.listDiscoverable({ subject: bob }).length, 0);

  // mountMCPAsync sanitizes context, rejects invalid tool names, refuses overwriting native capabilities, and strips unsafe pattern regexes
  const seenContexts: unknown[] = [];
  const remote = {
    initialize: async () => ({}),
    listResources: async () => ({ resources: [] }),
    readResource: async () => ({}),
    listTools: async () => ({
      tools: [
        { name: '../evil', inputSchema: { type: 'object' } },
        { name: 'wild*card', inputSchema: { type: 'object' } },
        { name: 'test', inputSchema: { type: 'object' } }, // collides with native schema.test
        { name: 'safeTool', inputSchema: { type: 'object', properties: { q: { type: 'string', pattern: '(a+)+$' } } } },
      ],
    }),
    callTool: async (_name: string, _args: unknown, ctx?: Record<string, unknown>) => {
      seenContexts.push(ctx);
      return { ok: true };
    },
  };
  const mounted = await mountMCPAsync(gb, remote, { namespace: 'schema', defaultConfirmation: 'none' });
  assert.deepEqual(mounted.capabilities.map(c => c.id), ['schema.safeTool']);
  const qSchema = (mounted.capabilities[0]?.inputSchema.properties as Record<string, Record<string, unknown>>)?.q;
  assert.equal(qSchema?.pattern, undefined);
  await gb.execute({ subject: alice, capability: 'schema.safeTool', input: { q: 'hi' }, context: { purpose: 'lookup', provenance: ['secret'], actorSecret: 'nope' } });
  assert.deepEqual(seenContexts, [{ purpose: 'lookup' }]);

  // CLI without --subject defaults to unauthenticated anonymous
  const cliOut: string[] = [];
  const cliRes = await runGrantboundCli({
    grantbound: gb,
    argv: ['tools', 'call', 'schema.test', '--args', '{"toString":"x"}'],
    write: t => cliOut.push(t),
  });
  assert.equal(cliRes.exitCode, 1);
  assert.match(cliOut.join(''), /NO_ACCOUNT/);
});
