"""Composable Grantbound runtime components: CapabilityRegistry, PolicyEngine, Projector, Executor."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import inspect
from typing import Any, Union

from .runtime import (
    AuthorizationRequest,
    AuthorizedView,
    Capability,
    Confirmation,
    Decision,
    ExecuteWithResult,
    ExecutionRequest,
    Grantbound,
    Policy,
    PolicyStore,
    PreparedActionResult,
    PreparedReadResult,
    Receipt,
    RequestContext,
    Resource,
    ResourceRef,
    Scope,
    Subject,
    redact_value,
    validate_schema,
)


class CapabilityRegistry:
    def __init__(self, grantbound: Grantbound | None = None) -> None:
        self._grantbound = grantbound
        self._resources: dict[str, Resource] = {}

    def register(self, resource: Resource) -> None:
        if self._grantbound is not None:
            self._grantbound.register(resource)
            return
        self._resources[resource.id] = resource

    def unregister(self, resource_id: str) -> bool:
        if self._grantbound is not None:
            return self._grantbound.unregister(resource_id)
        return self._resources.pop(resource_id, None) is not None

    def get(self, resource_id: str, version: str | None = None) -> Resource | None:
        res = self._grantbound.get_resource(resource_id) if self._grantbound is not None else self._resources.get(resource_id)
        if res is None or (version is not None and res.version != version):
            return None
        return res

    def list(self) -> list[Resource]:
        if self._grantbound is not None:
            return self._grantbound.list_resources()
        return list(self._resources.values())

    def get_version(self, resource_id: str) -> str | None:
        res = self.get(resource_id)
        return res.version if res is not None else None

    def ref(self, resource_id: str) -> ResourceRef:
        res = self.get(resource_id)
        return ResourceRef(id=resource_id, version=res.version if res is not None else None)

    def list_discoverable(
        self,
        *,
        subject: Subject | None = None,
        context: RequestContext | None = None,
        scope: Scope | None = None,
    ) -> list[Resource]:
        # Fail closed when no subject or Grantbound instance is provided
        if subject is None or self._grantbound is None:
            return []
        ctx = dict(context or {})
        return [res for res in self.list() if self._grantbound.is_discoverable_sync(res, subject, ctx, scope)]

    def validate(self, resource_id: str, input_value: Any) -> list[str]:
        res = self.get(resource_id)
        if res is None:
            return ["RESOURCE_NOT_FOUND"]
        schema = res.input_schema if (isinstance(res, Capability) and res.type == "capability") else res.schema
        return validate_schema(input_value, schema)


class PolicyEngine:
    def __init__(self, store: PolicyStore | None = None) -> None:
        self._store = store if store is not None else PolicyStore()

    def allow(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.allow(policy, **kwargs)

    def deny(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.deny(policy, **kwargs)

    def guardrail(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.guardrail(policy, **kwargs)

    def register_system_policy(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        self._store.register_system_policy(policy, **kwargs)

    def replace(self, policy: Policy | Mapping[str, Any], *, allow_system: bool = False) -> None:
        self._store.replace(policy, allow_system=allow_system)

    def remove(self, policy_id: str, *, allow_system: bool = False) -> bool:
        return self._store.remove(policy_id, allow_system=allow_system)

    def batch(self, operations: Sequence[Mapping[str, Any]], *, allow_system: bool = False) -> None:
        self._store.batch(operations, allow_system=allow_system)

    def load_snapshot(
        self,
        policies: Sequence[Policy],
        *,
        replace_existing: bool = False,
        min_revision: int | None = None,
        allow_system: bool = False,
    ) -> None:
        self._store.load_snapshot(
            policies,
            replace_existing=replace_existing,
            min_revision=min_revision,
            allow_system=allow_system,
        )

    def set_max_custom_priority(self, max_priority: int | None) -> None:
        self._store.set_max_custom_priority(max_priority)

    def list(self) -> list[Policy]:
        return self._store.list()

    def authorize(
        self,
        request: AuthorizationRequest,
        evaluator: Callable[[AuthorizationRequest], Union[Decision, Awaitable[Decision]]],
    ) -> Union[Decision, Awaitable[Decision]]:
        return evaluator(request)

    def policy_version(self) -> str:
        return self._store.version()

    def matching(self, request: AuthorizationRequest) -> list[Policy]:
        return self._store.matching(request)

    def explain(
        self,
        request: AuthorizationRequest,
        evaluator: Callable[[AuthorizationRequest], Union[Decision, Awaitable[Decision]]],
    ) -> Union[dict[str, Any], Awaitable[dict[str, Any]]]:
        pre_matched = self.matching(request)
        decision = evaluator(request)
        if inspect.isawaitable(decision):

            async def _resolve() -> dict[str, Any]:
                val = await decision
                return {"decision": val, "matchedPolicies": pre_matched}

            return _resolve()
        return {"decision": decision, "matchedPolicies": pre_matched}

    def invalidate(self, _cache_key: str | None = None) -> None:
        return None


class Projector:
    def __init__(self, grantbound: Grantbound) -> None:
        self._grantbound = grantbound

    async def project(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        goal: str | None = None,
        scope: Scope | None = None,
        issue_tokens: bool = True,
    ) -> AuthorizedView:
        return await self._grantbound.project(
            subject=subject,
            goal=goal,
            scope=scope,
            issue_tokens=issue_tokens,
            context=context or {},
        )

    def build_action_schema(self, cap: Capability) -> dict[str, Any]:
        return {
            "id": cap.id,
            "operation": cap.operation,
            "inputSchema": cap.input_schema,
            "outputSchema": cap.output_schema,
            "risk": cap.risk,
            "sideEffects": list(cap.side_effects),
            "confirmation": cap.confirmation,
            "reversibility": cap.reversibility,
        }

    def redact(self, data: Any, decision: Decision) -> Any:
        fields = [f for ob in decision.obligations if ob.get("type") == "redact" for f in ob.get("fields", [])]
        return redact_value(data, fields)


class Executor:
    def __init__(self, grantbound: Grantbound) -> None:
        self._grantbound = grantbound

    async def prepare(
        self,
        *,
        subject: Subject,
        capability: str,
        input: Any,
        context: RequestContext | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> PreparedActionResult:
        return await self._grantbound.prepare(
            subject=subject,
            capability=capability,
            input=input,
            scope=scope,
            purpose=purpose,
            context=context or {},
        )

    async def prepare_read(
        self,
        *,
        subject: Subject,
        resource: str,
        query: dict[str, Any] | None = None,
        fields: list[str] | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        context: RequestContext | None = None,
    ) -> PreparedReadResult:
        return await self._grantbound.prepare_read(
            subject=subject,
            resource=resource,
            query=query,
            fields=fields,
            scope=scope,
            purpose=purpose,
            context=context or {},
        )

    async def execute(self, request: ExecutionRequest | Mapping[str, Any] | None = None, **kwargs: Any) -> Receipt:
        return await self._grantbound.execute(request, **kwargs)

    async def execute_with_result(self, request: ExecutionRequest | Mapping[str, Any] | None = None, **kwargs: Any) -> ExecuteWithResult:
        return await self._grantbound.execute_with_result(request, **kwargs)

    async def reverse(self, receipt_id: str, **kwargs: Any) -> Receipt:
        return await self._grantbound.reverse(receipt_id, **kwargs)

    async def execute_prepared(
        self,
        prepared: PreparedActionResult,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
    ) -> Receipt:
        if confirmation is not None:
            return await self._grantbound.execute(prepared.request, confirmation=confirmation)
        return await self._grantbound.execute(prepared.request)


@dataclass
class GrantboundComponents:
    registry: CapabilityRegistry
    policy: PolicyEngine
    projector: Projector
    executor: Executor


def create_components(grantbound: Grantbound) -> GrantboundComponents:
    return GrantboundComponents(
        registry=CapabilityRegistry(grantbound),
        policy=PolicyEngine(grantbound.policy),
        projector=Projector(grantbound),
        executor=Executor(grantbound),
    )
