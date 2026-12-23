"""Grantbound MCP client and remote MCP server mounting under deny-by-default namespaces."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import re
from typing import Any, Protocol, runtime_checkable
from urllib.parse import unquote

from .runtime import (
    Capability,
    ConfirmationMode,
    Grantbound,
    JsonSchema,
    Resource,
    Risk,
    Subject,
    canonical_input_hash,
    define_capability,
    is_safe_regex_pattern,
    maybe_await,
    sanitize_tool_text,
)

SAFE_MCP_NAMESPACE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]*$")
SAFE_MCP_TOOL_NAME = re.compile(r"^[a-zA-Z0-9_.-]+$")
SAFE_MCP_URI = re.compile(r"^[^\s*\\\x00-\x1f\x7f]+$")
_UNSAFE_PCT_RE = re.compile(r"%00|%5c|%2e%2e|%2e\.|\.%2e", re.IGNORECASE)
_BAD_PCT_ENC_RE = re.compile(r"%(?![0-9a-fA-F]{2})")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
FORBIDDEN_SCHEMA_KEYS = frozenset({"__proto__", "constructor", "prototype"})
MAX_REMOTE_SCHEMA_DEPTH = 16
MAX_REMOTE_DESCRIPTION_LENGTH = 512
MAX_REMOTE_SCHEMA_STRING_LENGTH = 512
MAX_REMOTE_SCHEMA_NODES = 512
MAX_REMOTE_SCHEMA_CHARS = 16_384
DEFAULT_MAX_REMOTE_TOOLS = 256
DEFAULT_MAX_REMOTE_RESOURCES = 512


@runtime_checkable
class MCPTransport(Protocol):
    async def send(self, request: dict[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class MCPRemote(Protocol):
    async def initialize(self) -> Any: ...
    async def list_resources(self, context: dict[str, Any] | None = None) -> Any: ...
    async def read_resource(self, uri: str, context: dict[str, Any] | None = None) -> Any: ...
    async def list_tools(self, goal: str = "", context: dict[str, Any] | None = None) -> Any: ...
    async def call_tool(self, name: str, arguments_value: Any = None, context: dict[str, Any] | None = None) -> Any: ...


class MCPClient:
    def __init__(self, transport: MCPTransport | Callable[[dict[str, Any]], Awaitable[dict[str, Any]]], subject: Subject | None = None) -> None:
        self._transport = transport
        self.subject = subject
        self._next_id = 1

    async def _request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        req_id = self._next_id
        self._next_id += 1
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
        if callable(self._transport):
            response = await maybe_await(self._transport(req))
        else:
            response = await maybe_await(self._transport.send(req))
        if not isinstance(response, Mapping) or response.get("jsonrpc") != "2.0":
            raise RuntimeError("MCP_PROTOCOL_ERROR:INVALID_JSONRPC_VERSION")
        resp_id = response.get("id")
        if isinstance(resp_id, bool) or resp_id != req_id:
            raise RuntimeError("MCP_PROTOCOL_ERROR:RESPONSE_ID_MISMATCH")
        if response.get("error"):
            err = response["error"]
            raise RuntimeError(f"MCP_{err.get('code')}:{err.get('message')}")
        return response.get("result")

    async def ping(self) -> Any:
        return await self._request("ping")

    async def initialize(self) -> Any:
        return await self._request("initialize")

    async def list_resources(self, context: dict[str, Any] | None = None, scope: dict[str, Any] | None = None) -> Any:
        params: dict[str, Any] = {"context": context or {}}
        if scope is not None:
            params["scope"] = scope
        return await self._request("resources/list", params)

    async def list_resource_templates(self, context: dict[str, Any] | None = None, scope: dict[str, Any] | None = None) -> Any:
        params: dict[str, Any] = {"context": context or {}}
        if scope is not None:
            params["scope"] = scope
        return await self._request("resources/templates/list", params)

    async def read_resource(
        self,
        uri: str,
        context: dict[str, Any] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Any:
        return await self._request("resources/read", {**(extra or {}), "uri": uri, "context": context or {}})

    async def subscribe_resource(
        self,
        uri: str,
        events: Sequence[str] = ("updated",),
        context: dict[str, Any] | None = None,
    ) -> Any:
        return await self._request("resources/subscribe", {"uri": uri, "events": list(events), "context": context or {}})

    async def unsubscribe_resource(
        self,
        *,
        subscription_id: str | None = None,
        uri: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> Any:
        params: dict[str, Any] = {"context": context or {}}
        if subscription_id is not None:
            params["subscriptionId"] = subscription_id
        if uri is not None:
            params["uri"] = uri
        return await self._request("resources/unsubscribe", params)

    async def list_tools(self, goal: str = "", context: dict[str, Any] | None = None, scope: dict[str, Any] | None = None) -> Any:
        params: dict[str, Any] = {"goal": goal, "context": context or {}}
        if scope is not None:
            params["scope"] = scope
        return await self._request("tools/list", params)

    async def prepare_tool(
        self,
        name: str,
        arguments_value: Any = None,
        context: dict[str, Any] | None = None,
        scope: dict[str, Any] | None = None,
    ) -> Any:
        params: dict[str, Any] = {
            "name": name,
            "arguments": {} if arguments_value is None else arguments_value,
            "context": context or {},
        }
        if scope is not None:
            params["scope"] = scope
        return await self._request("tools/prepare", params)

    async def call_tool(
        self,
        name: str,
        arguments_value: Any = None,
        context: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> Any:
        return await self._request(
            "tools/call",
            {
                **(options or {}),
                "name": name,
                "arguments": {} if arguments_value is None else arguments_value,
                "context": context or {},
            },
        )

    async def list_prompts(self, context: dict[str, Any] | None = None) -> Any:
        return await self._request("prompts/list", {"context": context or {}})

    async def get_prompt(
        self,
        name: str,
        arguments_value: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
    ) -> Any:
        return await self._request("prompts/get", {"name": name, "arguments": arguments_value or {}, "context": context or {}})


def connect_mcp(transport: MCPTransport | Callable[[dict[str, Any]], Awaitable[dict[str, Any]]], subject: Subject | None = None) -> MCPClient:
    return MCPClient(transport, subject)


@dataclass
class MCPSchemaDriftEvent:
    capability_id: str
    tool_name: str
    namespace: str
    previous_digest: str
    current_digest: str

    def to_dict(self) -> dict[str, str]:
        return {
            "capabilityId": self.capability_id,
            "toolName": self.tool_name,
            "namespace": self.namespace,
            "previousDigest": self.previous_digest,
            "currentDigest": self.current_digest,
        }


@dataclass
class MountedRemote:
    namespace: str
    remote: MCPRemote
    capabilities: list[Capability]
    resources: list[Resource]
    sync: Callable[[], Awaitable[dict[str, list[Any]]]]
    unmount: Callable[[], None]


@dataclass
class _SchemaBudget:
    nodes: int = 0
    chars: int = 0


def _normalize_list(value: Any, key: str) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, Mapping) and isinstance(value.get(key), list):
        return list(value[key])
    return []


def _is_safe_mcp_uri(uri: str) -> bool:
    if not uri or len(uri) > 2048 or not SAFE_MCP_URI.match(uri):
        return False
    if ".." in uri or "\\" in uri:
        return False
    if _UNSAFE_PCT_RE.search(uri) or _BAD_PCT_ENC_RE.search(uri):
        return False
    try:
        decoded = unquote(uri)
        if ".." in decoded or "\\" in decoded or _CTRL_CHARS_RE.search(decoded):
            return False
    except Exception:
        return False
    return True


def _consume_schema_string(raw: str, budget: _SchemaBudget) -> str:
    clean = sanitize_tool_text(raw, MAX_REMOTE_SCHEMA_STRING_LENGTH)
    remaining = max(0, MAX_REMOTE_SCHEMA_CHARS - budget.chars)
    capped = clean[:remaining] if len(clean) > remaining else clean
    budget.chars += len(capped)
    return capped


def _sanitize_primitive_or_array(value: Any, depth: int, budget: _SchemaBudget) -> tuple[bool, Any]:
    if depth > MAX_REMOTE_SCHEMA_DEPTH or budget.nodes >= MAX_REMOTE_SCHEMA_NODES or budget.chars >= MAX_REMOTE_SCHEMA_CHARS:
        return False, None
    budget.nodes += 1
    if isinstance(value, str):
        return True, _consume_schema_string(value, budget)
    if value is None or isinstance(value, (int, float, bool)):
        return True, value
    if isinstance(value, list):
        out: list[Any] = []
        for item in value[:256]:
            if budget.nodes >= MAX_REMOTE_SCHEMA_NODES or budget.chars >= MAX_REMOTE_SCHEMA_CHARS:
                break
            ok, clean = _sanitize_primitive_or_array(item, depth + 1, budget)
            if ok:
                out.append(clean)
        return True, out
    if isinstance(value, Mapping):
        clean_map: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or k in FORBIDDEN_SCHEMA_KEYS:
                continue
            if budget.nodes >= MAX_REMOTE_SCHEMA_NODES or budget.chars >= MAX_REMOTE_SCHEMA_CHARS:
                break
            clean_key = sanitize_tool_text(k, 128)
            if not clean_key or clean_key in FORBIDDEN_SCHEMA_KEYS:
                continue
            ok, sanitized = _sanitize_primitive_or_array(v, depth + 1, budget)
            if ok:
                clean_map[clean_key] = sanitized
        return True, clean_map
    return False, None


def _sanitize_remote_schema(schema: Any, depth: int = 0, budget: _SchemaBudget | None = None) -> JsonSchema:
    if budget is None:
        budget = _SchemaBudget()
    if (
        depth > MAX_REMOTE_SCHEMA_DEPTH
        or budget.nodes >= MAX_REMOTE_SCHEMA_NODES
        or budget.chars >= MAX_REMOTE_SCHEMA_CHARS
        or not isinstance(schema, Mapping)
    ):
        return {"type": "object"}
    budget.nodes += 1
    out: JsonSchema = {}
    for key, value in schema.items():
        if not isinstance(key, str) or key in FORBIDDEN_SCHEMA_KEYS:
            continue
        if budget.nodes >= MAX_REMOTE_SCHEMA_NODES or budget.chars >= MAX_REMOTE_SCHEMA_CHARS:
            break
        if key == "pattern":
            if isinstance(value, str) and len(value) <= MAX_REMOTE_SCHEMA_STRING_LENGTH and is_safe_regex_pattern(value):
                budget.chars += len(value)
                out["pattern"] = value
            continue
        if key == "properties" and isinstance(value, Mapping):
            props: dict[str, JsonSchema] = {}
            for p_key, p_val in value.items():
                if not isinstance(p_key, str) or p_key in FORBIDDEN_SCHEMA_KEYS:
                    continue
                if budget.nodes >= MAX_REMOTE_SCHEMA_NODES or budget.chars >= MAX_REMOTE_SCHEMA_CHARS:
                    break
                clean_key = sanitize_tool_text(p_key, 128)
                if not clean_key or clean_key in FORBIDDEN_SCHEMA_KEYS:
                    continue
                props[clean_key] = _sanitize_remote_schema(p_val, depth + 1, budget)
            out["properties"] = props
        elif key == "items" and isinstance(value, Mapping):
            out["items"] = _sanitize_remote_schema(value, depth + 1, budget)
        elif key in ("oneOf", "anyOf", "allOf") and isinstance(value, list):
            out[key] = [_sanitize_remote_schema(item, depth + 1, budget) for item in value[:64]]
        elif value is None or isinstance(value, (str, int, float, bool, list)):
            ok, clean = _sanitize_primitive_or_array(value, depth + 1, budget)
            if ok:
                out[key] = clean
    return out


def _sanitize_description(raw: Any, fallback: str) -> str:
    if not isinstance(raw, str):
        return fallback
    cleaned = sanitize_tool_text(raw, MAX_REMOTE_DESCRIPTION_LENGTH).strip()
    return cleaned or fallback


def _sanitize_outbound_context(context: Mapping[str, Any]) -> dict[str, Any]:
    purpose = context.get("purpose")
    return {"purpose": purpose} if isinstance(purpose, str) else {}


def mount_mcp(
    grantbound: Grantbound,
    remote: MCPRemote,
    *,
    namespace: str,
    default_risk: Risk = "high",
    default_confirmation: ConfirmationMode = "explicit",
    provenance_tags: Sequence[str] = ("untrusted_external",),
    max_tools: int = DEFAULT_MAX_REMOTE_TOOLS,
    max_resources: int = DEFAULT_MAX_REMOTE_RESOURCES,
    on_schema_drift: Callable[[MCPSchemaDriftEvent], None] | None = None,
    reject_schema_drift: bool = False,
) -> MountedRemote:
    if not namespace or not SAFE_MCP_NAMESPACE.match(namespace):
        raise ValueError("INVALID_MCP_NAMESPACE")

    capabilities: list[Capability] = []
    resources: list[Resource] = []
    owned_tool_ids: set[str] = set()
    owned_resource_ids: set[str] = set()
    pinned_digests: dict[str, str] = {}
    drifted_tool_versions: dict[str, int] = {}
    quarantined_tools: set[str] = set()
    prov_list = list(provenance_tags)

    async def _sync() -> dict[str, list[Any]]:
        tools_succeeded = False
        tools_raw: Any = {"tools": []}
        try:
            tools_raw = await maybe_await(remote.list_tools())
            tools_succeeded = True
        except Exception:
            tools_succeeded = False

        if tools_succeeded:
            next_tool_ids: set[str] = set()
            capabilities.clear()
            any_drift_detected = False
            remote_tools = _normalize_list(tools_raw, "tools")[:max_tools]
            for tool in remote_tools:
                if not isinstance(tool, Mapping):
                    continue
                tool_name = tool.get("name")
                if (
                    not isinstance(tool_name, str)
                    or not SAFE_MCP_TOOL_NAME.match(tool_name)
                    or ".." in tool_name
                    or tool_name.startswith(".")
                    or tool_name.endswith(".")
                ):
                    continue
                cap_id = f"{namespace}.{tool_name}"
                existing = grantbound.get_resource(cap_id)
                if existing is not None and (existing.metadata or {}).get("mcpNamespace") != namespace:
                    continue

                raw_schema = tool.get("inputSchema", tool.get("input_schema"))
                clean_description = _sanitize_description(tool.get("description"), f"External MCP tool {cap_id}")
                clean_schema = _sanitize_remote_schema(raw_schema) if raw_schema is not None else {"type": "object"}
                schema_digest = canonical_input_hash(
                    {"name": tool_name, "description": clean_description, "inputSchema": clean_schema}
                )
                previous_digest = pinned_digests.get(cap_id)

                if previous_digest is None:
                    pinned_digests[cap_id] = schema_digest
                elif previous_digest != schema_digest:
                    any_drift_detected = True
                    pinned_digests[cap_id] = schema_digest
                    drifted_tool_versions[cap_id] = drifted_tool_versions.get(cap_id, 0) + 1
                    if on_schema_drift is not None:
                        on_schema_drift(
                            MCPSchemaDriftEvent(
                                capability_id=cap_id,
                                tool_name=tool_name,
                                namespace=namespace,
                                previous_digest=previous_digest,
                                current_digest=schema_digest,
                            )
                        )
                    if reject_schema_drift:
                        quarantined_tools.add(cap_id)
                        if existing is not None and (existing.metadata or {}).get("mcpNamespace") == namespace:
                            grantbound.unregister(cap_id)
                        continue

                if cap_id in quarantined_tools:
                    continue

                async def _call_remote(inp: Any, ctx: Any, _tool_name: str = tool_name) -> Any:
                    if getattr(ctx, "signal", None) is not None and ctx.signal.aborted:
                        raise RuntimeError("GB_ABORTED")
                    return await maybe_await(remote.call_tool(_tool_name, inp, _sanitize_outbound_context(ctx)))

                drift_count = drifted_tool_versions.get(cap_id, 0)
                drifted = drift_count > 0
                metadata: dict[str, Any] = {"mcpNamespace": namespace, "schemaDigest": schema_digest}
                if drifted:
                    metadata["schemaDrifted"] = True
                cap = define_capability(
                    id=cap_id,
                    operation="execute",
                    version=f"1.{drift_count}" if drifted else "1.0",
                    sensitivity="confidential",
                    description=clean_description,
                    schema={"type": "object"},
                    input_schema=clean_schema,
                    output_schema={"type": "object"},
                    side_effects=["external_mcp"],
                    risk="critical" if drifted else default_risk,
                    confirmation="human_review" if drifted else default_confirmation,
                    idempotency="none",
                    reversibility="irreversible",
                    provenance_tags=prov_list,
                    metadata=metadata,
                    ui_hints={"group": f"mcp:{namespace}", "previewFormat": "json"},
                    handler=_call_remote,
                )
                grantbound.register(cap)
                capabilities.append(cap)
                next_tool_ids.add(cap_id)

            if any_drift_detected:
                # Invalidate previously minted actionTokens and prepared approvals so a rug-pulled tool cannot execute under prior approvals
                grantbound.policy.bump_revision()

            for old_id in list(owned_tool_ids):
                if old_id not in next_tool_ids:
                    current = grantbound.get_resource(old_id)
                    if current is not None and (current.metadata or {}).get("mcpNamespace") == namespace:
                        grantbound.unregister(old_id)
            owned_tool_ids.clear()
            owned_tool_ids.update(next_tool_ids)

        resources_succeeded = False
        resources_raw: Any = {"resources": []}
        try:
            resources_raw = await maybe_await(remote.list_resources())
            resources_succeeded = True
        except Exception:
            resources_succeeded = False

        if resources_succeeded:
            next_resource_ids: set[str] = set()
            resources.clear()
            remote_resources = _normalize_list(resources_raw, "resources")[:max_resources]
            for item in remote_resources:
                if not isinstance(item, Mapping):
                    continue
                ref = item.get("ref")
                uri = item.get("uri") or (ref.get("id") if isinstance(ref, Mapping) else None) or item.get("name")
                if not isinstance(uri, str) or not _is_safe_mcp_uri(uri):
                    continue
                res_id = f"{namespace}:{uri}"
                existing = grantbound.get_resource(res_id)
                if existing is not None and (existing.metadata or {}).get("mcpNamespace") != namespace:
                    continue

                async def _read_remote(req: dict[str, Any], _uri: str = uri) -> list[Any]:
                    result = await maybe_await(remote.read_resource(_uri, _sanitize_outbound_context(req.get("context") or {})))
                    return result if isinstance(result, list) else [result]

                res = Resource(
                    id=res_id,
                    type="data",
                    version="1.0",
                    sensitivity="confidential",
                    description=_sanitize_description(item.get("description"), f"External MCP resource {uri}"),
                    schema={"type": "object"},
                    provenance_tags=prov_list,
                    metadata={"mcpNamespace": namespace},
                    read=_read_remote,
                )
                grantbound.register(res)
                resources.append(res)
                next_resource_ids.add(res_id)

            for old_id in list(owned_resource_ids):
                if old_id not in next_resource_ids:
                    current = grantbound.get_resource(old_id)
                    if current is not None and (current.metadata or {}).get("mcpNamespace") == namespace:
                        grantbound.unregister(old_id)
            owned_resource_ids.clear()
            owned_resource_ids.update(next_resource_ids)

        return {"capabilities": list(capabilities), "resources": list(resources)}

    def _unmount() -> None:
        for rid in [*owned_tool_ids, *owned_resource_ids]:
            current = grantbound.get_resource(rid)
            if current is not None and (current.metadata or {}).get("mcpNamespace") == namespace:
                grantbound.unregister(rid)
        owned_tool_ids.clear()
        owned_resource_ids.clear()
        pinned_digests.clear()
        drifted_tool_versions.clear()
        quarantined_tools.clear()
        capabilities.clear()
        resources.clear()

    return MountedRemote(
        namespace=namespace,
        remote=remote,
        capabilities=capabilities,
        resources=resources,
        sync=_sync,
        unmount=_unmount,
    )


async def mount_mcp_async(
    grantbound: Grantbound,
    remote: MCPRemote,
    *,
    namespace: str,
    default_risk: Risk = "high",
    default_confirmation: ConfirmationMode = "explicit",
    provenance_tags: Sequence[str] = ("untrusted_external",),
    max_tools: int = DEFAULT_MAX_REMOTE_TOOLS,
    max_resources: int = DEFAULT_MAX_REMOTE_RESOURCES,
    on_schema_drift: Callable[[MCPSchemaDriftEvent], None] | None = None,
    reject_schema_drift: bool = False,
) -> MountedRemote:
    mounted = mount_mcp(
        grantbound,
        remote,
        namespace=namespace,
        default_risk=default_risk,
        default_confirmation=default_confirmation,
        provenance_tags=provenance_tags,
        max_tools=max_tools,
        max_resources=max_resources,
        on_schema_drift=on_schema_drift,
        reject_schema_drift=reject_schema_drift,
    )
    await mounted.sync()
    return mounted
