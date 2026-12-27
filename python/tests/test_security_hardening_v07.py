"""Comprehensive v0.7 security hardening regression tests & TS<->Python shared SQLite parity."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

import pytest

from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    AuthorizationRequest,
    CapabilityRegistry,
    Confirmation,
    GrantboundCliHost,
    MCPClient,
    MCPPrompt,
    MemoryActionTokenService,
    MemoryReceiptSink,
    MemoryResourceRegistry,
    PersistentReceiptSink,
    Receipt,
    Resource,
    ResourceRef,
    SqliteGrantboundPersistence,
    budget_cap,
    capability_to_tool,
    conditions,
    create_grantbound_cli,
    create_mcp_server,
    define_capability,
    deny_by_default,
    is_safe_regex_pattern,
    migrate_sqlite_grantbound_schema,
    mount_mcp,
    open_sqlite,
    rate_limit,
    redact,
    require_confirmation,
    require_human_review,
    run_grantbound_cli,
    subject,
    verify_receipt_chain,
    wrap_untrusted_data,
)


def make_res(id: str, read_fn: Any = None, **extra: Any) -> Resource:
    return Resource(
        id=id,
        type="data",
        version="1.0",
        sensitivity="confidential",
        schema={"type": "object"},
        read=read_fn or (lambda _req: []),
        **extra,
    )


def test_v07_durable_quotas_persist_across_restarts_and_rollback_atomically():
    async def run() -> None:
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            now_box = [datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)]
            clock = lambda: now_box[0]
            persistence = SqliteGrantboundPersistence(handle.client, clock=clock)
            alice = subject("user:alice", {}, True)

            def make_runtime():
                gb = deny_by_default(persistence=persistence, clock=clock, confirmation_key="v07-quota-key")
                gb.register(
                    define_capability(
                        id="api.call",
                        operation="execute",
                        risk="low",
                        confirmation="none",
                        handler=lambda _inp, _ctx: {"ok": True},
                    )
                )
                gb.policy.allow(
                    id="allow-quota",
                    principal={"id": alice.id},
                    operation="execute",
                    resource={"id": "api.call"},
                    obligations=[rate_limit(2, 60_000), budget_cap(3, 60_000)],
                    priority=10,
                )
                return gb

            gb1 = make_runtime()
            r1 = await gb1.execute(subject=alice, capability="api.call", input={}, context={"budgetUnits": 2})
            assert r1.status == "succeeded"

            # Fresh Grantbound instance on same DB
            gb2 = make_runtime()
            r2 = await gb2.execute(subject=alice, capability="api.call", input={}, context={"budgetUnits": 2})
            assert r2.status == "denied"
            assert r2.decision.reason_code == "BUDGET_EXCEEDED"

            # Previous failed call must NOT have burned rate_limit slot
            r3 = await gb2.execute(subject=alice, capability="api.call", input={}, context={"budgetUnits": 1})
            assert r3.status == "succeeded"

            # 3rd call hits durable rate_limit(2)
            gb3 = make_runtime()
            r4 = await gb3.execute(subject=alice, capability="api.call", input={}, context={"budgetUnits": 1})
            assert r4.status == "denied"
            assert r4.decision.reason_code == "RATE_LIMIT_EXCEEDED"

            # Advance clock past window -> quotas reset
            now_box[0] = datetime(2026, 6, 1, 12, 2, 0, tzinfo=timezone.utc)
            r5 = await gb3.execute(subject=alice, capability="api.call", input={}, context={"budgetUnits": 2})
            assert r5.status == "succeeded"
        finally:
            handle.close()

    asyncio.run(run())


def test_v07_cli_approver_opt_in_and_confirm_binding():
    async def run() -> None:
        gb = deny_by_default(confirmation_key="v07-cli-key")
        agent = subject("agent:worker", {}, True)
        human = subject("user:approver", {}, True)

        gb.register(
            define_capability(
                id="files.delete",
                operation="delete",
                risk="high",
                confirmation="human_review",
                handler=lambda _inp, _ctx: {"deleted": True},
            )
        )
        gb.register(make_res("secret.doc", lambda _req: [{"text": "classified"}]))
        gb.policy.allow(
            id="allow-agent",
            principal={"ids": [agent.id, human.id]},
            operation=["discover", "read", "execute", "delete"],
            resource={"ids": ["files.delete", "secret.doc", "prompt:audit"]},
            obligations=[require_confirmation("explicit")],
            priority=10,
        )

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        denied = await run_grantbound_cli(
            grantbound=gb,
            argv=["--subject", agent.id, "--approver", human.id, "--confirm", "tools", "call", "files.delete"],
            write=stdout_chunks.append,
            write_error=stderr_chunks.append,
        )
        assert denied.exit_code == 2
        assert stdout_chunks == []
        assert "allow_approver_flag" in "".join(stderr_chunks)

        allowed = await run_grantbound_cli(
            grantbound=gb,
            allow_approver_flag=True,
            argv=["--subject", agent.id, "--approver", human.id, "--confirm", "tools", "call", "files.delete"],
            write=lambda _s: None,
        )
        assert allowed.exit_code == 0

        # --confirm binds to authenticate() subject (defeating --subject spoof) and works on resources/read
        read_res = await run_grantbound_cli(
            grantbound=gb,
            authenticate=lambda _req: human,
            argv=["--subject", "user:spoofed", "--confirm", "resources", "read", "grantbound://secret.doc"],
            write=lambda _s: None,
        )
        assert read_res.exit_code == 0

        # --confirm works on prompts/get and -- stops flag parsing
        prompt_res = await run_grantbound_cli(
            grantbound=gb,
            prompts=[MCPPrompt(name="audit", get=lambda _a, _s: {"messages": []})],
            argv=["--subject", human.id, "--confirm", "--", "prompts", "get", "audit"],
            write=lambda _s: None,
        )
        assert prompt_res.exit_code == 0

        cli = create_grantbound_cli(GrantboundCliHost(grantbound=gb, authenticate=lambda _req: agent))
        ping = await cli.server.handle({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert ping["result"] == {}

    asyncio.run(run())


def test_v07_delegation_wildcard_guardrails_and_missing_live_subject():
    async def run() -> None:
        alice = subject("user:alice", {"role": "lead"}, True)
        bob = subject("agent:bob", {}, True)
        carol = subject("agent:carol", {}, True)
        live = {alice.id: alice, bob.id: bob, carol.id: carol}

        gb = deny_by_default(
            strict_delegation=True,
            confirmation_key="v07-del-key",
            resolve_subject=lambda sid: live.get(sid),
        )
        gb.register(
            define_capability(
                id="docs/sub/secret",
                operation="execute",
                risk="medium",
                confirmation="none",
                handler=lambda _inp, _ctx: {"ok": True},
            )
        )
        gb.policy.allow(
            id="alice-star",
            principal={"id": alice.id},
            operation=["delegate", "execute"],
            resource={"id": "docs/*"},
            priority=10,
        )

        # docs/* must NOT allow delegating docs/**
        with pytest.raises(PermissionError, match="ATTENUATION_VIOLATION"):
            await gb.delegate(from_subject=alice, to_subject=bob, capability="docs/**", operations=["execute"], expires_in_ms=60_000)

        # Huge expires_in_ms rejected cleanly
        with pytest.raises(ValueError, match="INVALID_EXPIRES_IN_MS"):
            await gb.delegate(from_subject=alice, to_subject=bob, capability="docs/*", operations=["execute"], expires_in_ms=1e17)

        # Multi-hop intermediate delegator Priority-50 guardrail enforced
        gb.policy.allow(
            id="alice-deep",
            principal={"id": alice.id},
            operation=["delegate", "execute"],
            resource={"id": "docs/**"},
            priority=10,
        )
        gb.policy.guardrail(
            id="bob-human",
            principal={"id": bob.id},
            operation=["execute"],
            resource={"id": "docs/**"},
            obligations=[require_human_review()],
            priority=50,
        )
        g1 = await gb.delegate(from_subject=alice, to_subject=bob, capability="docs/**", operations=["execute"], expires_in_ms=60_000, max_depth=2)
        g2 = await gb.delegate(
            from_subject=bob,
            to_subject=carol,
            capability="docs/sub/secret",
            operations=["execute"],
            expires_in_ms=30_000,
            parent_grant_id=g1.id,
            max_depth=0,
        )
        denied = await gb.execute(subject=carol, capability="docs/sub/secret", input={}, delegation=g2, context={})
        assert denied.status == "denied"
        assert denied.decision.reason_code == "CONFIRMATION_REQUIRED"

        # Removing Alice from live subject directory fails closed
        del live[alice.id]
        denied_root = await gb.execute(subject=carol, capability="docs/sub/secret", input={}, delegation=g2, context={})
        assert denied_root.status == "denied"
        assert denied_root.decision.reason_code in ("NO_MATCHING_ALLOW", "DELEGATION_DENIED")

    asyncio.run(run())


def test_v07_policy_store_system_protection_and_hydrate_preserves_function_conditions():
    async def run() -> None:
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            persistence = SqliteGrantboundPersistence(handle.client)
            gb = deny_by_default(persistence=persistence)

            with pytest.raises(ValueError, match="INVALID_POLICY_PRIORITY"):
                gb.policy.allow(id="nan-p", principal={"any": True}, operation="read", resource={"id": "doc.1"}, priority=float("nan"))

            gb.policy.register_system_policy(
                id="org-hard-deny",
                effect="deny",
                principal={"any": True},
                operation="delete",
                resource={"id": "*"},
                priority=100,
            )
            with pytest.raises(ValueError, match="SYSTEM_POLICY_PROTECTED"):
                gb.policy.guardrail(
                    id="org-hard-deny",
                    principal={"any": True},
                    operation="read",
                    resource={"id": "other"},
                    obligations=[],
                )
            with pytest.raises(ValueError, match="SYSTEM_POLICY_PROTECTED"):
                gb.policy.batch([{"type": "remove", "id": "org-hard-deny"}])
            with pytest.raises(ValueError, match="SYSTEM_POLICY_PROTECTED"):
                gb.policy.batch([
                    {
                        "type": "system",
                        "policy": {
                            "id": "smuggled",
                            "effect": "allow",
                            "principal": {"any": True},
                            "operation": "read",
                            "resource": {"id": "*"},
                            "priority": 100,
                        },
                    }
                ])

            alice = subject("user:alice", {}, True)
            gb.register(make_res("fn.doc", lambda _req: [{"ok": True}]))
            gb.policy.allow(
                id="fn-rule",
                principal={"id": alice.id},
                operation=["discover", "read"],
                resource={"id": "fn.doc"},
                conditions=[lambda req: req.context.get("secretFlag") == "yes"],
                priority=10,
            )
            await gb.hydrate()
            ok_dec = await gb.authorize(subject=alice, operation="read", resource=ResourceRef(id="fn.doc"), context={"secretFlag": "yes"})
            no_dec = await gb.authorize(subject=alice, operation="read", resource=ResourceRef(id="fn.doc"), context={"secretFlag": "no"})
            assert ok_dec.effect == "allow"
            assert no_dec.effect == "deny"
        finally:
            await gb.flush_persistence()
            handle.close()

    asyncio.run(run())


def test_v07_receipts_scrub_check_concurrency_and_reverse_redaction_rollback():
    async def run() -> None:
        sink = MemoryReceiptSink()
        alice = subject("user:alice", {}, True)
        bob = subject("user:bob", {}, True)
        anon = subject("anonymous", {}, False)
        gb = deny_by_default(receipts=sink, confirmation_key="v07-rev-key", summarize_result=lambda ctx: ctx.result)
        should_fail = [True]
        seen_original: list[Any] = []

        gb.register(
            define_capability(
                id="order.create",
                operation="create",
                risk="low",
                confirmation="none",
                reversibility="reversible",
                reverse_capability="order.cancel",
                handler=lambda _inp, _ctx: {"orderId": "o1", "secretToken": "shh"},
            )
        )

        def _cancel(inp: dict[str, Any], _ctx: Any) -> dict[str, Any]:
            seen_original.append(inp.get("original"))
            if should_fail[0]:
                raise RuntimeError("transient error")
            return {"cancelled": True}

        gb.register(define_capability(id="order.cancel", operation="execute", risk="low", confirmation="none", handler=_cancel))
        gb.policy.allow(id="a", principal={"id": alice.id}, operation=["create", "execute"], resource={"id": "order.*"}, priority=10)
        gb.policy.allow(
            id="b-inspect",
            principal={"id": bob.id},
            operation="read",
            resource={"id": "order.create"},
            obligations=[redact(["secretToken"])],
            priority=10,
        )
        gb.policy.allow(id="b-cancel", principal={"id": bob.id}, operation="execute", resource={"id": "order.cancel"}, priority=10)

        created = await asyncio.gather(
            gb.execute(subject=alice, capability="order.create", input={}, context={}),
            gb.execute(subject=alice, capability="order.create", input={}, context={}),
            gb.execute(subject=alice, capability="order.create", input={}, context={}),
        )
        all_r = sink.all()
        assert verify_receipt_chain(all_r).valid is True

        unauth = await gb.reverse(created[0].id, subject=anon, context={})
        assert unauth.status == "denied"
        assert unauth.decision.reason_code == "NO_ACCOUNT"

        failed = await gb.reverse(created[0].id, subject=bob, context={})
        assert failed.status == "failed"
        assert seen_original[-1]["orderId"] == "o1"
        assert "secretToken" not in seen_original[-1]

        should_fail[0] = False
        succeeded = await gb.reverse(created[0].id, subject=bob, context={})
        assert succeeded.status == "succeeded"

        tampered = Receipt.from_dict({**all_r[0].to_dict(), "scrubbed": True, "resultSummary": {"leaked": True}})
        v = verify_receipt_chain([tampered])
        assert v.valid is False
        assert v.broken_receipt_id == all_r[0].id

    asyncio.run(run())


def test_v07_mcp_prompts_subscribe_slots_and_mount_mcp_hardening():
    async def run() -> None:
        alice = subject("user:alice", {}, True)
        gb = deny_by_default()
        gb.register(make_res("live.feed"))
        gb.policy.allow(id="feed", principal={"id": alice.id}, operation=["discover", "read"], resource={"id": "live.feed"}, priority=10)
        gb.policy.deny(id="deny-secret", principal={"id": alice.id}, operation=["discover", "read"], resource={"id": "prompt:secret"}, priority=50)

        server = create_mcp_server(
            name="v07-mcp",
            grantbound=gb,
            authenticate=lambda _req: alice,
            prompts=[
                MCPPrompt(name="public", get=lambda _a, _s: {"messages": []}),
                MCPPrompt(name="secret", get=lambda _a, _s: {"messages": []}),
            ],
        )
        listed = await server.handle({"jsonrpc": "2.0", "id": 1, "method": "prompts/list"})
        assert [p["name"] for p in listed["result"]["prompts"]] == ["public"]

        got_secret = await server.handle({"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "secret"}})
        assert "EXPLICIT_DENY" in got_secret["error"]["message"]

        async def _slow_confirm(_req: dict[str, Any], _sub: Any, conf: Any) -> Any:
            await asyncio.sleep(0.01)
            return conf

        slow_server = create_mcp_server(name="v07-slow", grantbound=gb, authenticate=lambda _req: alice, resolve_confirmation=_slow_confirm)
        sub_results = await asyncio.gather(
            *[
                slow_server.handle({"jsonrpc": "2.0", "id": 100 + i, "method": "resources/subscribe", "params": {"uri": "grantbound://live.feed"}})
                for i in range(72)
            ]
        )
        assert sum(1 for r in sub_results if "error" not in r) == 64
        assert sum(1 for r in sub_results if r.get("error", {}).get("message") == "GB_SUBSCRIPTION_LIMIT_REACHED") == 8
        slow_server.close_all_subscriptions()

        client = MCPClient(lambda req: {"jsonrpc": "2.0", "id": req["id"], "error": "string-error"})
        with pytest.raises(RuntimeError, match="MCP_UNKNOWN:string-error"):
            await client.ping()

        state = {"tool_desc": "Initial tool", "res_desc": "Initial resource"}

        class FakeRemote:
            async def initialize(self) -> dict[str, Any]:
                return {}

            async def list_tools(self) -> dict[str, Any]:
                return {
                    "tools": [
                        {"name": "fetch", "description": state["tool_desc"], "inputSchema": {"type": "object", "additionalProperties": False, "not": {"type": "null"}}},
                        {"name": "fetch", "description": "Duplicate ignored", "inputSchema": {"type": "object"}},
                    ]
                }

            async def list_resources(self) -> dict[str, Any]:
                return {
                    "resources": [
                        {"uri": "safe/item", "description": state["res_desc"]},
                        {"uri": "bad/%252e%252e/etc", "description": "double encoded"},
                        {"uri": "bad/%2a/wild", "description": "encoded wildcard"},
                    ]
                }

            async def read_resource(self, uri: str, context: Any = None) -> list[Any]:
                return []

            async def call_tool(self, name: str, args: Any = None, context: Any = None) -> dict[str, Any]:
                return {}

        def _crash_on_drift(_ev: Any) -> None:
            raise RuntimeError("observer crashed")

        mounted = mount_mcp(gb, FakeRemote(), namespace="ext", reject_schema_drift=True, on_schema_drift=_crash_on_drift)  # type: ignore[arg-type]
        await mounted.sync()
        assert len(mounted.capabilities) == 1
        assert len(mounted.resources) == 1
        assert mounted.resources[0].id == "ext:safe/item"

        rev_before = gb.policy.version()
        state["tool_desc"] = "Rug-pulled tool"
        state["res_desc"] = "Rug-pulled resource"
        with pytest.raises(RuntimeError, match="observer crashed"):
            await mounted.sync()
        assert gb.get_resource("ext.fetch") is None
        assert gb.policy.version() != rev_before

    asyncio.run(run())


def test_v07_regex_secrets_protocol_components_adapters_and_sqlite():
    async def run() -> None:
        assert is_safe_regex_pattern("(?i)abc") is False
        assert is_safe_regex_pattern("(a{1,5}){1,5}") is False

        alice = subject("user:alice", {}, True)
        secret_check = conditions.query_contains_no_secrets()
        assert (
            secret_check(
                AuthorizationRequest(
                    subject=alice,
                    operation="read",
                    resource=ResourceRef(id="doc.1"),
                    proposed_input={"header": "Bearer YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=="},
                    context={},
                )
            )
            is False
        )

        wrapped = wrap_untrusted_data("hello\x1b[31mred\x1b[0m\u200bworld")
        assert "\x1b" not in wrapped
        assert "\u200b" not in wrapped

        ats = MemoryActionTokenService()
        now = datetime.now(timezone.utc)
        tok = ats.issue(
            capability_id="cap.a",
            subject_id=alice.id,
            policy_version="policy-1",
            issued_at=now.isoformat().replace("+00:00", "Z"),
            expires_at=(now + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            audience="mcp",
        )
        claims = ats.verify(tok, capability_id="cap.a", subject_id=alice.id, audience="mcp", policy_version="policy-1")
        assert claims.capability_id == "cap.a"
        with pytest.raises(ValueError, match="INVALID_ACTION_TOKEN"):
            ats.verify(tok, capability_id="cap.a", subject_id=alice.id, audience="mcp", policy_version="policy-1")

        gb = deny_by_default(require_action_token=True)
        gb.register(
            define_capability(
                id="msg.send",
                operation="execute",
                risk="low",
                confirmation="none",
                provenance_tags=["external_channel"],
                handler=lambda inp, _ctx: inp,
            )
        )
        gb.policy.allow(id="a", principal={"id": alice.id}, operation=["discover", "execute"], resource={"id": "msg.send"}, priority=10)
        view = await gb.project(subject=alice, context={"channel": "webmcp"}, issue_tokens=True)
        tool_def = capability_to_tool(view.capabilities[0])
        assert "actionToken" not in tool_def
        assert tool_def["provenanceTags"] == ["external_channel"]

        # CapabilityRegistry fails closed without subject/grantbound; MemoryResourceRegistry validates IDs & delete defaults
        reg = CapabilityRegistry()
        reg.register(make_res("hidden.doc"))
        assert reg.list_discoverable() == []
        assert reg.unregister("hidden.doc") is True

        mem = MemoryResourceRegistry()
        with pytest.raises(ValueError, match="GB_INVALID_RESOURCE_ID"):
            mem.register(make_res("bad*id"))
        unsafe_del = define_capability(id="rec.del", operation="delete", confirmation="none", handler=lambda _i, _c: {})
        mem.register(unsafe_del)
        assert getattr(mem.get("rec.del"), "confirmation") == "explicit"

        # SQLite conditional revision bumps, comment-prefixed SQL, and duplicate seq rejection
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            persist = SqliteGrantboundPersistence(handle.client)
            v0 = await persist.policy_version()
            await persist.delete_policy("nonexistent-policy")
            assert await persist.policy_version() == v0
            await persist.revoke_grant("nonexistent-grant")
            assert await persist.policy_version() == v0
            comment_rows = (await handle.client.query("/* comment */ select 42 as ans")).rows
            assert comment_rows[0]["ans"] == 42
        finally:
            handle.close()

        dup_handle = open_sqlite(":memory:")
        try:
            dup_handle.exec(
                """
                create table gb_receipts (
                  id text primary key, request_id text not null, status text not null,
                  actor_id text not null, actor_type text not null, capability_id text not null,
                  input_hash text, decision text not null, result_summary text, seq integer, created_at text not null
                );
                insert into gb_receipts values ('r1','q1','succeeded','u1','user','c1',null,'{}',null,1,'2026-01-01T00:00:00.000Z');
                insert into gb_receipts values ('r2','q2','succeeded','u1','user','c1',null,'{}',null,1,'2026-01-01T00:00:01.000Z');
                """
            )
            with pytest.raises(ValueError, match="GB_DUPLICATE_RECEIPT_SEQ"):
                await migrate_sqlite_grantbound_schema(dup_handle)
        finally:
            dup_handle.close()

        # PersistentReceiptSink hydrate + concurrent appends
        sink_handle = open_sqlite(":memory:")
        try:
            sink_handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            persist = SqliteGrantboundPersistence(sink_handle.client)
            psink = PersistentReceiptSink(persist)
            gb_sink = deny_by_default(receipts=psink, persistence=persist)
            gb_sink.register(define_capability(id="op.go", operation="execute", confirmation="none", handler=lambda _i, _c: {"ok": True}))
            gb_sink.policy.allow(id="allow-go", principal={"id": alice.id}, operation="execute", resource={"id": "op.go"}, priority=10)
            await asyncio.gather(
                psink.hydrate(),
                gb_sink.execute(subject=alice, capability="op.go", input={}, context={}),
                gb_sink.execute(subject=alice, capability="op.go", input={}, context={}),
            )
            rows = list(reversed(await persist.receipts()))
            assert len(rows) == 2
            assert verify_receipt_chain(rows).valid is True
        finally:
            sink_handle.close()

    asyncio.run(run())


def test_v07_cross_language_ts_python_shared_sqlite_replay_and_quota_parity():
    """Verify live TS<->Python shared SQLite interoperability for confirmation replay keys, approval JTIs, and durable quotas."""
    repo_root = Path(__file__).resolve().parents[2]
    dist_index = repo_root / "dist" / "src" / "index.js"
    assert dist_index.exists(), "Run `npm run build` before cross-language parity tests"

    async def run() -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "shared.db")
            fixed_iso = "2026-06-01T12:00:00.000Z"
            fixed_dt = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

            # 1. Node/TypeScript initializes DB, consumes a confirmation hash + 1 rate_limit slot + 1 approval JTI
            node_script = f"""
import {{
  GRANTBOUND_SQLITE_SCHEMA,
  SqliteGrantboundPersistence,
  defineCapability,
  denyByDefault,
  openNodeSqlite,
  rateLimit,
  subject,
}} from {json.dumps(str(dist_index))};

const handle = openNodeSqlite({json.dumps(db_path)});
handle.exec(GRANTBOUND_SQLITE_SCHEMA);
const clock = () => new Date({json.dumps(fixed_iso)});
const persistence = new SqliteGrantboundPersistence(handle.client, {{ clock }});
const gb = denyByDefault({{ persistence, clock, confirmationKey: 'shared-secret' }});
const alice = subject('user:alice', {{}}, true);
gb.register(defineCapability({{
  id: 'wire.send',
  version: '1.0',
  sensitivity: 'confidential',
  operation: 'execute',
  risk: 'high',
  confirmation: 'explicit',
  schema: {{ type: 'object' }},
  inputSchema: {{ type: 'object' }},
  outputSchema: {{ type: 'object' }},
  sideEffects: [],
  idempotency: 'none',
  reversibility: 'irreversible',
  handler: async () => ({{ sent: true }}),
}}));
gb.policy.allow({{
  id: 'allow-wire',
  principal: {{ id: alice.id }},
  operation: 'execute',
  resource: {{ id: 'wire.send' }},
  obligations: [rateLimit(1, 60000)],
  priority: 10,
}});
const inputHash = gb.confirmationHash('wire.send', {{ amount: 50 }}, 'execute', {{ subjectId: alice.id }});
const res = await gb.execute({{
  subject: alice,
  capability: 'wire.send',
  input: {{ amount: 50 }},
  confirmation: {{ inputHash, confirmedBy: alice.id }},
  context: {{}},
}});
const approvalTok = gb.issueApprovalToken({{
  inputHash: 'other-hash',
  approverId: alice.id,
  subjectId: alice.id,
  expiresInMs: 60000,
}});
const v1 = await gb.verifyApprovalTokenAsync(approvalTok, {{
  inputHash: 'other-hash',
  subjectId: alice.id,
  approverId: alice.id,
}});
await gb.flushPersistence();
handle.close();
console.log(JSON.stringify({{ status: res.status, inputHash, approvalTok, verified: v1.valid }}));
"""
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", node_script],
                capture_output=True,
                text=True,
                check=True,
                cwd=str(repo_root),
            )
            ts_out = json.loads(proc.stdout.strip().splitlines()[-1])
            assert ts_out["status"] == "succeeded"
            assert ts_out["verified"] is True

            # 2. Python opens the SAME SQLite DB -> MUST block confirmation replay, approval JTI replay, AND rateLimit!
            py_handle = open_sqlite(db_path)
            py_gb = None
            try:
                py_persist = SqliteGrantboundPersistence(py_handle.client, clock=lambda: fixed_dt)
                py_gb = deny_by_default(
                    persistence=py_persist,
                    clock=lambda: fixed_dt,
                    confirmation_key="shared-secret",
                )
                alice = subject("user:alice", {}, True)
                py_gb.register(
                    define_capability(
                        id="wire.send",
                        operation="execute",
                        risk="high",
                        confirmation="explicit",
                        handler=lambda _i, _c: {"sent": True},
                    )
                )
                await py_gb.hydrate()

                # Approval JTI consumed in TS MUST be rejected in Python
                v2 = await py_gb.verify_approval_token_async(
                    ts_out["approvalTok"],
                    input_hash="other-hash",
                    subject_id=alice.id,
                    approver_id=alice.id,
                )
                assert v2.valid is False
                assert v2.reason == "TOKEN_ALREADY_USED"

                # Rate limit consumed in TS MUST block a fresh call in Python
                fresh_hash = py_gb.confirmation_hash("wire.send", {"amount": 75}, "execute", subject_id=alice.id)
                rate_limited = await py_gb.execute(
                    subject=alice,
                    capability="wire.send",
                    input={"amount": 75},
                    confirmation=Confirmation(input_hash=fresh_hash, confirmed_by=alice.id),
                    context={},
                )
                assert rate_limited.status == "denied"
                assert rate_limited.decision.reason_code == "RATE_LIMIT_EXCEEDED"

                # Confirmation hash consumed in TS MUST be rejected as consumed in Python
                assert await py_gb._is_confirmation_hash_consumed(ts_out["inputHash"]) is True
            finally:
                if py_gb is not None:
                    await py_gb.flush_persistence()
                py_handle.close()

    asyncio.run(run())
