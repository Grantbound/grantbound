import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  openNodeSqlite,
  SqliteGrantboundPersistence,
  PersistentReceiptSink,
  verifyReceiptChain,
  GRANTBOUND_SQLITE_SCHEMA,
  GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA,
  migrateSqliteGrantboundSchema,
  PostgresPersistence,
  type DelegationGrant,
  type Receipt,
} from '../src/index.js';

function setup() {
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_SCHEMA);
  return { ...handle, p: new SqliteGrantboundPersistence(handle.client) };
}

test('sqlite persistence: policyVersion defaults to policy-0', async () => {
  const { p, close } = setup();
  assert.equal(await p.policyVersion(), 'policy-0');
  close();
});

test('sqlite persistence: resources and policies round-trip', async () => {
  const { client, p, close } = setup();
  await client.query(
    'insert into gb_resources (id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata, active) values (?,?,?,?,?,?,?,1)',
    ['notes.summarize', 'capability', '1.0', 'personal', JSON.stringify({ type: 'object' }), 'user:john', JSON.stringify({ k: 1 })],
  );
  await client.query(
    'insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, active) values (?,?,?,?,?,?,?,?,?,?,1)',
    ['p1', 'john-exec', 'allow', JSON.stringify({ id: 'user:john' }), JSON.stringify('execute'), 'notes.summarize', null, JSON.stringify([]), JSON.stringify([]), 10],
  );

  const resources = await p.resources();
  assert.equal(resources.length, 1);
  assert.equal(resources[0]?.id, 'notes.summarize');
  assert.equal(resources[0]?.owner, 'user:john');
  assert.deepEqual(resources[0]?.metadata, { k: 1 });

  const policies = await p.policies();
  assert.equal(policies.length, 1);
  assert.equal(policies[0]?.effect, 'allow');
  assert.equal(policies[0]?.priority, 10);
  assert.deepEqual(policies[0]?.principal, { id: 'user:john' });
  assert.equal(policies[0]?.operation, 'execute');
  close();
});

test('sqlite persistence: appendReceipt + filtered receipts', async () => {
  const { p, close } = setup();
  const decision = { requestId: 'r1', effect: 'allow' as const, reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-0' };
  const at = new Date().toISOString();
  await p.appendReceipt({ id: 'rc1', status: 'succeeded', actor: { id: 'agent:coder', type: 'agent' }, capability: 'workspace.read', operation: 'read', inputHash: 'h', decision, resultSummary: { id: 'w1' }, createdAt: at } as Receipt);
  await p.appendReceipt({ id: 'rc2', status: 'denied', actor: { id: 'agent:coder', type: 'agent' }, capability: 'workspace.bash', operation: 'execute', decision: { ...decision, requestId: 'r2' }, createdAt: at } as Receipt);

  assert.equal((await p.receipts()).length, 2);
  const denied = await p.receipts({ status: 'denied' });
  assert.equal(denied.length, 1);
  assert.equal(denied[0]?.capability, 'workspace.bash');
  const reads = await p.receipts({ capability: 'workspace.read' });
  assert.equal(reads.length, 1);
  assert.deepEqual(reads[0]?.resultSummary, { id: 'w1' });
  assert.equal(reads[0]?.operation, 'read');
  assert.equal(denied[0]?.operation, 'execute');
  assert.equal(denied[0]?.inputHash, undefined);
  close();
});

test('sqlite persistence: delegation grant, list, and revoke', async () => {
  const { p, close } = setup();
  const grant: DelegationGrant = {
    id: 'g1',
    from: { id: 'agent:coder', type: 'agent', authenticated: true, attributes: {} },
    to: { id: 'agent:sub:reviewer', type: 'agent', authenticated: true, attributes: {} },
    capability: 'workspace.read',
    operations: ['execute'],
    scope: { path: 'src' },
    purpose: 'review',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  await p.appendDelegation(grant);
  let grants = await p.delegations('agent:sub:reviewer');
  assert.equal(grants.length, 1);
  assert.equal(grants[0]?.capability, 'workspace.read');
  assert.deepEqual(grants[0]?.operations, ['execute']);
  assert.deepEqual(grants[0]?.scope, { path: 'src' });

  await p.revokeGrant('g1');
  grants = await p.delegations('agent:sub:reviewer');
  assert.equal(grants.length, 0);
  close();
});

test('sqlite persistence: prepared action insert, default input redaction, and conflict rejection', async () => {
  const { p, close } = setup();
  await p.savePreparedAction({ requestId: 'req1', subjectId: 'agent:coder', capabilityId: 'mail.send', inputHash: 'h1', input: { to: 'x' }, decision: { effect: 'allow' }, policyVersion: 'policy-0' });
  let action = await p.preparedAction('req1');
  assert.ok(action);
  assert.equal(action?.inputHash, 'h1');
  // H-6: raw unredacted inputs are not persisted by default
  assert.deepEqual(action?.input, {});

  // Idempotent re-save with identical hash succeeds
  await p.savePreparedAction({ requestId: 'req1', subjectId: 'agent:coder', capabilityId: 'mail.send', inputHash: 'h1', input: { to: 'x' }, decision: { effect: 'allow' }, policyVersion: 'policy-0' });

  // H-6: conflicting request_id overwrite with different inputHash is rejected
  await assert.rejects(
    () => p.savePreparedAction({ requestId: 'req1', subjectId: 'agent:coder', capabilityId: 'mail.send', inputHash: 'h2', input: { to: 'y' }, decision: { effect: 'allow' }, policyVersion: 'policy-0' }),
    /GB_PREPARED_ACTION_CONFLICT/,
  );
  action = await p.preparedAction('req1');
  assert.equal(action?.inputHash, 'h1');

  assert.equal(await p.preparedAction('missing'), undefined);
  close();
});

test('sqlite migrateSqliteGrantboundSchema upgrades a 0.2.0 receipts table in place', async () => {
  const handle = openNodeSqlite(':memory:');
  handle.exec(GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA);
  const decision = JSON.stringify({ requestId: 'r1', effect: 'allow', reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-0' });
  const at = '2030-01-01T00:00:00.000Z';
  await handle.client.query(
    'insert into gb_receipts (id, request_id, status, actor_id, actor_type, capability_id, input_hash, decision, result_summary, created_at) values (?,?,?,?,?,?,?,?,?,?)',
    ['old-exec', 'req-1', 'succeeded', 'user:john', 'user', 'mail.execute', 'hash-1', decision, JSON.stringify({ sent: true }), at],
  );
  await handle.client.query(
    'insert into gb_receipts (id, request_id, status, actor_id, actor_type, capability_id, input_hash, decision, result_summary, created_at) values (?,?,?,?,?,?,?,?,?,?)',
    ['old-read', 'req-2', 'succeeded', 'user:john', 'user', 'notes.john', 'hash-2', decision, JSON.stringify({ title: 'kept' }), at],
  );
  await migrateSqliteGrantboundSchema(handle);
  await migrateSqliteGrantboundSchema(handle);
  const p = new SqliteGrantboundPersistence(handle.client);
  const rows = await p.receipts();
  assert.equal(rows.length, 2);
  const exec = rows.find(row => row.id === 'old-exec');
  const read = rows.find(row => row.id === 'old-read');
  assert.equal(exec?.operation, 'execute');
  assert.equal(exec?.inputHash, 'hash-1');
  assert.deepEqual(exec?.resultSummary, { sent: true });
  assert.equal(read?.operation, 'read');
  assert.equal(read?.resultSummary && (read.resultSummary as { title: string }).title, 'kept');
  const info = await handle.client.query<{ name: string; notnull: number }>('pragma table_info(gb_receipts)');
  assert.equal(info.rows.find(col => col.name === 'input_hash')?.notnull, 0);
  await p.appendReceipt({
    id: 'new-denied', status: 'denied', actor: { id: 'anonymous', type: 'anonymous' },
    capability: 'mail.execute', operation: 'execute',
    decision: { requestId: 'req-3', effect: 'deny', reasonCode: 'NO_ACCOUNT', matchedPolicies: [], obligations: [], policyVersion: 'policy-0' },
    createdAt: at,
  } as Receipt);
  assert.equal((await p.receipts()).length, 3);
  handle.close();
});

test('sqlite persistence: scrubReceiptsForResource drops summaries', async () => {
  const { p, close } = setup();
  const decision = { requestId: 'r1', effect: 'allow' as const, reasonCode: 'ALLOWED', matchedPolicies: [], obligations: [], policyVersion: 'policy-0' };
  const at = new Date().toISOString();
  await p.appendReceipt({ id: 'rc1', status: 'succeeded', actor: { id: 'user:john', type: 'user' }, capability: 'notes.john', operation: 'read', resourceRefs: [{ id: 'notes.john' }], inputHash: 'h', decision, resultSummary: { title: 'secret' }, createdAt: at } as Receipt);
  await p.appendReceipt({ id: 'rc2', status: 'succeeded', actor: { id: 'user:john', type: 'user' }, capability: 'mail.send', operation: 'execute', inputHash: 'h2', decision: { ...decision, requestId: 'r2' }, resultSummary: { sent: true }, createdAt: at } as Receipt);
  assert.equal(await p.scrubReceiptsForResource('notes.john'), 1);
  const notes = await p.receipts({ capability: 'notes.john' });
  assert.equal(notes[0]?.resultSummary, undefined);
  assert.equal(notes[0]?.inputHash, undefined);
  const mail = await p.receipts({ capability: 'mail.send' });
  assert.deepEqual(mail[0]?.resultSummary, { sent: true });
  close();
});

function deniedReadReceipt(actorId: string, actorType: 'user' | 'agent' | 'service' | 'group' = 'user'): Receipt {
  return {
    id: 'denied-1',
    status: 'denied',
    actor: { id: actorId, type: actorType },
    capability: 'notes.john',
    operation: 'read',
    decision: {
      requestId: 'req-denied',
      effect: 'deny',
      reasonCode: 'NO_MATCHING_ALLOW',
      matchedPolicies: [],
      obligations: [],
      policyVersion: 'policy-0',
    },
    createdAt: new Date().toISOString(),
  } as Receipt;
}

test('sqlite appendReceipt persists a denied receipt for an authenticated actor with no prior subject row', async () => {
  const { client, p, close } = setup();
  const before = await client.query<{ id: string }>('select id from gb_subjects where id = ?', ['user:signed-in']);
  assert.equal(before.rows.length, 0);
  await p.appendReceipt(deniedReadReceipt('user:signed-in'));
  const rows = await p.receipts({ actorId: 'user:signed-in', status: 'denied' });
  assert.equal(rows.length, 1);
  assert.equal(rows[0]?.id, 'denied-1');
  assert.equal(rows[0]?.capability, 'notes.john');
  const subject = await client.query<{ id: string; subject_type: string }>('select id, subject_type from gb_subjects where id = ?', ['user:signed-in']);
  assert.equal(subject.rows[0]?.id, 'user:signed-in');
  assert.equal(subject.rows[0]?.subject_type, 'user');
  close();
});

test('postgres appendReceipt upserts a missing signed-in actor then inserts the denied receipt in one transaction', async () => {
  const subjects = new Set<string>();
  const inserted: string[] = [];
  let inTxn = false;
  const db = {
    query: async <T>(sql: string, values?: readonly unknown[]) => {
      const command = sql.trim().toLowerCase();
      if (command === 'begin') { inTxn = true; return { rows: [] as T[] }; }
      if (command === 'commit') { inTxn = false; return { rows: [] as T[] }; }
      if (command === 'rollback') { inTxn = false; return { rows: [] as T[] }; }
      if (/insert into gb_subjects/i.test(sql)) {
        assert.equal(inTxn, true);
        assert.match(sql, /on conflict \(id\) do nothing/i);
        assert.equal(values?.[0], 'user:signed-in');
        assert.equal(values?.[1], 'user');
        subjects.add(String(values?.[0]));
        return { rows: [] as T[] };
      }
      if (/insert into gb_receipts/i.test(sql)) {
        assert.equal(inTxn, true);
        const actorId = String(values?.[3]);
        if (!subjects.has(actorId)) throw new Error('fk cup_receipts_actor_id_fkey');
        inserted.push(String(values?.[0]));
        return { rows: [] as T[] };
      }
      return { rows: [] as T[] };
    },
  };
  const store = new PostgresPersistence(db);
  await store.appendReceipt(deniedReadReceipt('user:signed-in'));
  assert.ok(subjects.has('user:signed-in'));
  assert.deepEqual(inserted, ['denied-1']);
});

test('postgres persistence: scrubReceiptsForResource issues a single SQL update without N+1 select', async () => {
  const calls: Array<{ sql: string; values?: readonly unknown[] }> = [];
  const db = {
    query: async <T>(sql: string, values?: readonly unknown[]) => {
      calls.push({ sql, values });
      if (/update gb_receipts/i.test(sql) && /returning id/i.test(sql)) {
        return { rows: [{ id: 'r1' }] as T[] };
      }
      return { rows: [] as T[] };
    },
  };
  const store = new PostgresPersistence(db);
  assert.equal(await store.scrubReceiptsForResource('notes.john'), 1);
  assert.equal(calls.length, 1);
  assert.match(calls[0]!.sql, /update gb_receipts\s+set result_summary = null/i);
  assert.match(calls[0]!.sql, /confirmation = null/i);
});

test('sqlite persistence: two independent PersistentReceiptSink connections sharing one DB file never fork gb_receipts.seq', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'gb-seq-race-'));
  const dbPath = join(dir, 'receipts.db');
  const h1 = openNodeSqlite(dbPath);
  h1.exec(GRANTBOUND_SQLITE_SCHEMA);
  const h2 = openNodeSqlite(dbPath);
  try {
    const p1 = new SqliteGrantboundPersistence(h1.client);
    const p2 = new SqliteGrantboundPersistence(h2.client);
    const sink1 = new PersistentReceiptSink(p1);
    const sink2 = new PersistentReceiptSink(p2);
    await sink1.hydrate();
    await sink2.hydrate();

    const makeRec = (id: string, actor: string): Receipt => ({
      id,
      status: 'succeeded',
      actor: { id: actor, type: 'agent' },
      capability: 'workspace.read',
      operation: 'execute',
      decision: {
        requestId: `req-${id}`,
        effect: 'allow',
        reasonCode: 'POLICY_ALLOW',
        matchedPolicies: ['p1'],
        obligations: [],
        policyVersion: 'policy-1',
      },
      createdAt: '2026-12-22T00:00:00.000Z',
    });

    // 1. Interleaved writes from two independent handles with stale in-memory chain heads
    await sink1.append(makeRec('r-a1', 'agent:p1'));
    await sink2.append(makeRec('r-b1', 'agent:p2')); // stale seq=1 -> hits UNIQUE(seq), refreshes to seq=2
    await sink1.append(makeRec('r-a2', 'agent:p1')); // stale seq=2 -> hits UNIQUE(seq), refreshes to seq=3
    await sink2.append(makeRec('r-b2', 'agent:p2')); // stale seq=3 -> hits UNIQUE(seq), refreshes to seq=4

    const all4 = (await p1.receipts({ limit: 50 })).sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
    assert.equal(all4.length, 4);
    assert.deepEqual(all4.map(r => r.seq), [1, 2, 3, 4]);
    assert.equal(verifyReceiptChain(all4).valid, true);

    // 2. Two real concurrent OS processes racing on the same SQLite DB file
    const { spawn } = await import('node:child_process');
    const distIndexUrl = new URL('../src/index.js', import.meta.url).href;
    const workerCode = `
      import { openNodeSqlite, SqliteGrantboundPersistence, PersistentReceiptSink } from ${JSON.stringify(distIndexUrl)};
      const [dbPath, prefix] = process.argv.slice(1);
      const h = openNodeSqlite(dbPath);
      const p = new SqliteGrantboundPersistence(h.client);
      const sink = new PersistentReceiptSink(p);
      await sink.hydrate();
      for (let i = 1; i <= 6; i++) {
        await sink.append({
          id: prefix + '-' + i,
          status: 'succeeded',
          actor: { id: 'agent:' + prefix, type: 'agent' },
          capability: 'workspace.read',
          operation: 'execute',
          decision: { requestId: 'req-' + prefix + '-' + i, effect: 'allow', reasonCode: 'POLICY_ALLOW', matchedPolicies: ['p1'], obligations: [], policyVersion: 'policy-1' },
          createdAt: new Date().toISOString(),
        });
      }
      h.close();
    `;
    const runWorker = (prefix: string) => new Promise<void>((resolve, reject) => {
      const child = spawn(process.execPath, ['--input-type=module', '-e', workerCode, dbPath, prefix], { stdio: 'pipe' });
      let stderr = '';
      child.stderr.on('data', d => { stderr += String(d); });
      child.on('exit', code => code === 0 ? resolve() : reject(new Error(`worker ${prefix} exited ${code}: ${stderr}`)));
    });

    await Promise.all([runWorker('procA'), runWorker('procB')]);

    const all16 = (await p1.receipts({ limit: 50 })).sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
    assert.equal(all16.length, 16);
    assert.deepEqual(all16.map(r => r.seq), Array.from({ length: 16 }, (_, i) => i + 1));
    const check = verifyReceiptChain(all16);
    assert.equal(check.valid, true, `Expected unbroken 16-receipt multi-process chain, got: ${JSON.stringify(check)}`);
  } finally {
    h1.close();
    h2.close();
    rmSync(dir, { recursive: true, force: true });
  }
});


