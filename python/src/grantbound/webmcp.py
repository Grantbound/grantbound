"""WebMCP bridge: project AuthorizedView into WebMCP tool descriptors and auto-sync on view invalidation."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
import logging
import re
from typing import Any, Protocol, Union, runtime_checkable

from .runtime import (
    AbortController,
    AbortSignal,
    AuthorizedCapability,
    AuthorizedView,
    Confirmation,
    ExecuteWithResult,
    Grantbound,
    JsonSchema,
    RequestContext,
    Scope,
    Subject,
    maybe_await,
)

logger = logging.getLogger("grantbound")
_UNTRUSTED_SIDE_EFFECT_RE = re.compile(r"external|network|http|webhook|email|browser", re.IGNORECASE)


@dataclass
class WebMcpToolAnnotations:
    read_only_hint: bool
    consequential_hint: bool
    untrusted_content_hint: bool

    def to_dict(self) -> dict[str, bool]:
        return {
            "readOnlyHint": self.read_only_hint,
            "consequentialHint": self.consequential_hint,
            "untrustedContentHint": self.untrusted_content_hint,
        }


@runtime_checkable
class WebMcpExecutionClient(Protocol):
    async def request_user_interaction(self, callback: Callable[[], Any]) -> Any: ...


@dataclass
class WebMcpToolDescriptor:
    name: str
    description: str
    input_schema: JsonSchema
    annotations: WebMcpToolAnnotations
    execute: Callable[[dict[str, Any], WebMcpExecutionClient | None], Awaitable[ExecuteWithResult]]


@runtime_checkable
class WebMcpModelContext(Protocol):
    def register_tool(self, tool: WebMcpToolDescriptor, *, signal: AbortSignal | None = None) -> None: ...
    def unregister_tool(self, name: str) -> None: ...


ConfirmActionCallback = Callable[
    [dict[str, Any]],
    Union[Confirmation | None, Awaitable[Confirmation | None]],
]


@dataclass
class WebMcpBridgeOptions:
    grantbound: Grantbound
    subject: Subject
    context: RequestContext | None = None
    scope: Scope | None = None
    goal: str | None = None
    confirm_action: ConfirmActionCallback | None = None


class BoundWebMcpContext:
    def __init__(
        self,
        *,
        get_view: Callable[[], AuthorizedView],
        get_tools: Callable[[], list[WebMcpToolDescriptor]],
        sync_fn: Callable[[], Awaitable[AuthorizedView]],
        dispose_fn: Callable[[], None],
    ) -> None:
        self._get_view = get_view
        self._get_tools = get_tools
        self.sync = sync_fn
        self.dispose = dispose_fn

    @property
    def view(self) -> AuthorizedView:
        return self._get_view()

    @property
    def tools(self) -> list[WebMcpToolDescriptor]:
        return self._get_tools()


def _web_mcp_annotations_for(cap: AuthorizedCapability) -> WebMcpToolAnnotations:
    read_only_hint = cap.operation in ("read", "discover", "inspect")
    consequential_hint = (
        not read_only_hint
        or cap.confirmation != "none"
        or cap.risk in ("high", "critical")
        or any(
            ob.get("type") == "human_review"
            or (ob.get("type") == "require_confirmation" and ob.get("mode") != "none")
            for ob in cap.obligations
        )
    )
    has_untrusted_provenance = any(
        tag in ("untrusted_external", "external_input", "untrusted")
        or tag.startswith("untrusted_")
        or tag.startswith("external_")
        for tag in (cap.provenance_tags or ())
    )
    untrusted_content_hint = has_untrusted_provenance or any(_UNTRUSTED_SIDE_EFFECT_RE.search(se) for se in cap.side_effects)
    return WebMcpToolAnnotations(
        read_only_hint=read_only_hint,
        consequential_hint=consequential_hint,
        untrusted_content_hint=untrusted_content_hint,
    )


def project_to_web_mcp_tools(
    view: AuthorizedView,
    options: WebMcpBridgeOptions,
    *,
    is_disposed: Callable[[], bool] | None = None,
    signal: AbortSignal | None = None,
) -> list[WebMcpToolDescriptor]:
    base_context: RequestContext = {"channel": "webmcp", **(options.context or {})}
    descriptors: list[WebMcpToolDescriptor] = []

    for cap in view.capabilities:
        unused_token_box: list[str | None] = [cap.action_token]

        async def _execute(
            input_value: dict[str, Any],
            client: WebMcpExecutionClient | None = None,
            exec_options: dict[str, Any] | None = None,
            *,
            idempotency_key: str | None = None,
            _cap: AuthorizedCapability = cap,
            _tok_box: list[str | None] = unused_token_box,
        ) -> ExecuteWithResult:
            if is_disposed is not None and is_disposed():
                raise RuntimeError("GB_WEBMCP_DISPOSED")
            prepared = await options.grantbound.prepare(
                subject=options.subject,
                capability=_cap.id,
                input=input_value,
                scope=options.scope,
                purpose=base_context.get("purpose"),
                context=base_context,
            )
            if is_disposed is not None and is_disposed():
                raise RuntimeError("GB_WEBMCP_DISPOSED")
            snapped_input = prepared.request.input
            confirmation: Confirmation | None = None
            if prepared.requires_confirmation and options.confirm_action is not None:
                confirmation = await maybe_await(
                    options.confirm_action(
                        {
                            "capability": _cap,
                            "input": snapped_input,
                            "input_hash": prepared.input_hash,
                            "inputHash": prepared.input_hash,
                            "request_id": prepared.request.request_id,
                            "requestId": prepared.request.request_id,
                            "client": client,
                        }
                    )
                )
            if is_disposed is not None and is_disposed():
                raise RuntimeError("GB_WEBMCP_DISPOSED")
            # Use the view's minted action_token once, then mint a single-capability token on subsequent calls.
            action_token = _tok_box[0]
            _tok_box[0] = None
            if not action_token:
                action_token = await options.grantbound.issue_capability_action_token(
                    subject=options.subject,
                    capability=_cap.id,
                    scope=options.scope,
                    context=base_context,
                )
            if is_disposed is not None and is_disposed():
                raise RuntimeError("GB_WEBMCP_DISPOSED")
            eff_idemp = idempotency_key
            if eff_idemp is None and isinstance(exec_options, dict):
                eff_idemp = exec_options.get("idempotency_key", exec_options.get("idempotencyKey"))
            eff_signal = signal
            if isinstance(exec_options, dict) and exec_options.get("signal") is not None:
                eff_signal = exec_options["signal"]
            return await options.grantbound.execute_with_result(
                request_id=prepared.request.request_id,
                subject=options.subject,
                capability=_cap.id,
                input=snapped_input,
                scope=options.scope,
                purpose=base_context.get("purpose"),
                action_token=action_token,
                confirmation=confirmation,
                idempotency_key=eff_idemp,
                signal=eff_signal,
                context=base_context,
            )

        descriptors.append(
            WebMcpToolDescriptor(
                name=cap.id,
                description=cap.description or f"{cap.id} ({cap.risk} risk)",
                input_schema=cap.input_schema,
                annotations=_web_mcp_annotations_for(cap),
                execute=_execute,
            )
        )

    return descriptors


async def bind_web_mcp_context(
    model_context: WebMcpModelContext,
    options: WebMcpBridgeOptions,
) -> BoundWebMcpContext:
    base_context: RequestContext = {"channel": "webmcp", **(options.context or {})}
    bound_loop = asyncio.get_running_loop()
    active_controller: AbortController | None = None
    active_names: list[str] = []
    current_view: AuthorizedView
    current_tools: list[WebMcpToolDescriptor] = []
    disposed = False
    sync_lock = asyncio.Lock()
    sync_dirty = False
    active_sync_task: asyncio.Task[AuthorizedView] | None = None

    def _clear_registered() -> None:
        nonlocal active_controller, active_names
        if active_controller is not None:
            active_controller.abort()
            active_controller = None
        if hasattr(model_context, "unregister_tool") and callable(model_context.unregister_tool):
            for name in active_names:
                try:
                    model_context.unregister_tool(name)
                except Exception:
                    pass
        active_names = []

    async def _run_sync() -> AuthorizedView:
        nonlocal active_controller, current_view, current_tools
        if disposed:
            return current_view
        next_view = await options.grantbound.project(
            subject=options.subject,
            goal=options.goal,
            scope=options.scope,
            context=base_context,
        )
        if disposed:
            return current_view
        _clear_registered()
        current_view = next_view
        controller = AbortController()
        active_controller = controller
        def _is_disposed(c: AbortController = controller) -> bool:
            return disposed or c.signal.aborted

        current_tools = project_to_web_mcp_tools(
            current_view,
            options,
            is_disposed=_is_disposed,
            signal=controller.signal,
        )
        try:
            for tool in current_tools:
                model_context.register_tool(tool, signal=controller.signal)
                active_names.append(tool.name)
        except BaseException:
            _clear_registered()
            raise
        return current_view

    async def _sync() -> AuthorizedView:
        nonlocal sync_dirty
        async with sync_lock:
            while True:
                sync_dirty = False
                view = await _run_sync()
                if not sync_dirty or disposed:
                    return view

    current_view = await _sync()

    def _schedule_coalesced_sync() -> None:
        nonlocal sync_dirty, active_sync_task
        if disposed:
            return
        sync_dirty = True
        if active_sync_task is not None and not active_sync_task.done():
            return

        async def _safe_sync() -> AuthorizedView:
            try:
                return await _sync()
            except asyncio.CancelledError:
                return current_view
            except Exception as exc:
                logger.error("Grantbound WebMCP sync failed: %s", exc)
                return current_view

        active_sync_task = bound_loop.create_task(_safe_sync())

    def _on_invalidation(_ev: Any) -> None:
        if disposed:
            return
        try:
            running = asyncio.get_running_loop()
            if running is bound_loop:
                _schedule_coalesced_sync()
                return
        except RuntimeError:
            pass
        if not bound_loop.is_closed():
            try:
                bound_loop.call_soon_threadsafe(_schedule_coalesced_sync)
            except RuntimeError:
                pass

    unsubscribe = options.grantbound.subscribe_view(_on_invalidation)

    def _dispose() -> None:
        nonlocal disposed, active_sync_task
        disposed = True
        unsubscribe()
        if active_sync_task is not None and not active_sync_task.done():
            active_sync_task.cancel()
            active_sync_task = None
        _clear_registered()

    return BoundWebMcpContext(
        get_view=lambda: current_view,
        get_tools=lambda: current_tools,
        sync_fn=_sync,
        dispose_fn=_dispose,
    )
