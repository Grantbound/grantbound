"""Adapter contracts and in-memory resource registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from .runtime import Capability, ExecutionContext, JsonSchema, Resource, _has_control_chars


@dataclass
class ExternalAgentResource(Resource):
    type: Literal["agent"] = "agent"  # type: ignore[assignment]
    endpoint: str = ""
    input_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    output_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    supported_tasks: list[str] = field(default_factory=list)


@runtime_checkable
class AgentRuntimeAdapter(Protocol):
    async def invoke(self, agent: ExternalAgentResource, input_value: Any, context: ExecutionContext) -> Any: ...


@dataclass
class AgentAction:
    capability: str
    input: Any
    kind: Literal["action"] = "action"


@runtime_checkable
class ResourceRegistry(Protocol):
    def register(self, resource: Resource) -> None: ...
    def unregister(self, resource_id: str) -> bool: ...
    def get(self, resource_id: str) -> Resource | None: ...
    def list(self) -> list[Resource]: ...


@dataclass
class RuntimeAdapters:
    identity: Any = None
    policy: Any = None
    capabilities: list[Any] | None = None


class MemoryResourceRegistry:
    def __init__(self) -> None:
        self._resources: dict[str, Resource] = {}

    def register(self, resource: Resource) -> None:
        if (
            not isinstance(resource.id, str)
            or len(resource.id) == 0
            or "*" in resource.id
            or _has_control_chars(resource.id)
        ):
            raise ValueError("GB_INVALID_RESOURCE_ID")
        if isinstance(resource, Capability) and resource.type == "capability" and resource.operation == "delete":
            if resource.confirmation == "none":
                resource = Capability(
                    **{
                        **resource.__dict__,
                        "risk": "high" if resource.risk in ("low", "medium") else resource.risk,
                        "confirmation": "explicit",
                    }
                )
        self._resources[resource.id] = resource

    def unregister(self, resource_id: str) -> bool:
        return self._resources.pop(resource_id, None) is not None

    def get(self, resource_id: str) -> Resource | None:
        return self._resources.get(resource_id)

    def list(self) -> list[Resource]:
        return list(self._resources.values())


def memory_registry() -> MemoryResourceRegistry:
    return MemoryResourceRegistry()
