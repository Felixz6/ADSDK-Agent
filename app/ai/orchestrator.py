"""Two-phase, low-token AI orchestrator (M6A).

Flow (at most two model calls in the normal case):

1. **Plan** — the model receives the task objective, the *deterministic*
   candidate tool list for the routed strategy, and a compact context. It
   returns an ``ai-plan-v1`` object.
2. **Execute** — the orchestrator runs the planned tools itself, against the
   whitelisted registry only, reusing existing valid artifacts.
3. **Report** — the model receives the deterministic evidence digest (never a
   full artifact) and returns an ``ai-report-v1`` object, which the composer
   validates against the digest before anything is persisted.

Budget, degradation, and safety rules are enforced here:

* ``AI_MAX_ROUNDS`` caps total model rounds; one structured repair is allowed
  when plan JSON fails schema validation, after which the deterministic
  default plan is used.
* ``AI_MAX_TOOL_CALLS`` caps executed tools; excess steps are trimmed by the
  fixed priority order.
* Exceeding the token budget stops further model calls, keeps existing tool
  results, emits the deterministic report, and marks ``budget_exhausted`` —
  it never fails the task.
* ``device_state_change`` tools without confirmation are never executed and
  report ``blocked_confirmation_required``.
* Cancellation stops further model calls and further tools while keeping every
  artifact already produced.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from app.config import (
    AI_CACHE_ENABLED,
    AI_CACHE_TTL_SECONDS,
    AI_ENABLED,
    AI_MAX_INPUT_TOKENS,
    AI_MAX_OUTPUT_TOKENS,
    AI_MAX_ROUNDS,
    AI_MAX_TOOL_CALLS,
    AI_MAX_TOOL_RESULT_CHARS,
    AI_PLANNER_MAX_OUTPUT_TOKENS,
    AI_PROMPT_VERSION,
    AI_PROVIDER_PROFILE,
    AI_REPAIR_MAX_OUTPUT_TOKENS,
    AI_REPORT_MAX_OUTPUT_TOKENS,
    AI_THINKING_MODE,
)
from app.core.artifacts import atomic_write_json

from .cache import AIResponseCache
from .context_builder import AIContextBuilder
from .diagnostics_builder import (
    build_runtime_diagnostic,
    compute_diagnostic_outcome,
    error_text as _error_text,
    estimate_tokens as _estimate_tokens,
    finalize_token_usage,
    mark_usage as _mark_usage,
)
from .executor import AIPlanExecutor, ToolExecutor
from .models import (
    AIErrorObservation,
    AIOrchestrationRequest,
    AIOrchestrationResult,
    AIPerRoundUsage,
    AIPlan,
    AIReport,
    AIReportSource,
    AIRoundType,
    AIRuntimeDiagnostic,
    AISynthesisStatus,
    AITokenUsage,
    AIToolTrace,
    EvidenceDigest,
    PlanValidationRound,
    PreparedPlan,
    TokenUsageSource,
    ToolCompactResult,
)
from .narrator import AINarrator
from .planner import AIPlanner, _normalize_plan_envelope, _normalize_strategy
from .prompts import build_planning_prompt, build_report_prompt
from .provider import AIProvider, ProviderError, ProviderResponse, build_system_prompt
from .report_composer import AIReportComposer
from .tool_registry import (
    AIToolRegistry,
)

# Deterministic dynamic-strategy normalization owns the
# ``requested_strategy -> effective_strategy`` decision. The
# orchestrator records both on the runtime diagnostic so the acceptance
# metrics can show when the AI requested ``dynamic_only`` but the runtime
# normalized to ``attach_only`` (e.g. the target process was not running).
#
# Imported lazily at the call site (see ``AIOrchestrationRequest``-handling):
# ``app.orchestration.dynamic_strategy`` is a leaf module, but the
# ``app.orchestration`` package ``__init__`` eagerly imports
# ``full_analysis_session``, which imports ``AIOrchestrationRequest`` back from
# this module. A top-level ``from app.orchestration...`` import would therefore
# trigger the package ``__init__`` mid-load and raise a circular import before
# this module finishes initializing. ``DynamicStrategyDecision`` is only used
# as a stringised type annotation here (``from __future__ import annotations``
# is active), so a ``TYPE_CHECKING`` guard suffices for the type checker.
if TYPE_CHECKING:
    from app.orchestration.dynamic_strategy import DynamicStrategyDecision


class AIOrchestrator:
    """Schedules whitelisted tools and composes an evidence-grounded report."""

    def __init__(
        self,
        *,
        provider: AIProvider | None = None,
        registry: AIToolRegistry | None = None,
        composer: AIReportComposer | None = None,
        context_builder: AIContextBuilder | None = None,
        cache: AIResponseCache | None = None,
        enabled: bool = AI_ENABLED,
        max_rounds: int = AI_MAX_ROUNDS,
        max_tool_calls: int = AI_MAX_TOOL_CALLS,
        max_input_tokens: int = AI_MAX_INPUT_TOKENS,
        max_output_tokens: int = AI_MAX_OUTPUT_TOKENS,
        max_tool_result_chars: int = AI_MAX_TOOL_RESULT_CHARS,
        planner_max_output_tokens: int = AI_PLANNER_MAX_OUTPUT_TOKENS,
        report_max_output_tokens: int = AI_REPORT_MAX_OUTPUT_TOKENS,
        repair_max_output_tokens: int = AI_REPAIR_MAX_OUTPUT_TOKENS,
        prompt_version: str = AI_PROMPT_VERSION,
        provider_profile: str = AI_PROVIDER_PROFILE,
        thinking_mode: str = AI_THINKING_MODE,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self._provider = provider
        self._registry = registry or AIToolRegistry()
        self._composer = composer or AIReportComposer()
        self._context = context_builder or AIContextBuilder()
        self._cache = cache or AIResponseCache(
            enabled=AI_CACHE_ENABLED, ttl_seconds=AI_CACHE_TTL_SECONDS
        )
        self._enabled = enabled
        self._max_rounds = max(1, max_rounds)
        self._max_tool_calls = max(1, max_tool_calls)
        self._max_input_tokens = max_input_tokens
        self._max_output_tokens = max_output_tokens
        self._max_tool_result_chars = max_tool_result_chars
        self._prompt_version = prompt_version
        self._cancelled = cancelled or (lambda: False)
        # M6C — per-stage output-token caps. _stage_cap() takes
        # min(stage_cap, global, remaining budget) so a stage never exceeds the
        # global ceiling and each stage keeps its own tight low-token bound.
        self._planner_max_output_tokens = planner_max_output_tokens
        self._report_max_output_tokens = report_max_output_tokens
        self._repair_max_output_tokens = repair_max_output_tokens
        # Compatibility profile / thinking mode recorded on diagnostics only
        # (never used to alter the provider, which owns them).
        self._provider_profile = provider_profile
        self._thinking_mode = thinking_mode
        # Runtime diagnostics accumulator: per-round usage provenance, classified
        # errors, retry counts, outcome. Secret-free. See AIRuntimeDiagnostic.
        self._diagnostic_errors: list[AIErrorObservation] = []
        self._diagnostic_rounds: list[AIPerRoundUsage] = []
        self._planner = AIPlanner(
            registry=self._registry,
            call_model=self._call_model,
            cancelled=self._cancelled,
            max_rounds=self._max_rounds,
            max_tool_calls=self._max_tool_calls,
            record_provider_error=self._record_provider_error,
            provider_retry_count_for=self._provider_retry_count_for,
        )
        self._executor = AIPlanExecutor(
            registry=self._registry,
            cancelled=self._cancelled,
            max_tool_calls=self._max_tool_calls,
            max_tool_result_chars=self._max_tool_result_chars,
        )
        self._narrator = AINarrator(
            composer=self._composer,
            call_model=self._call_model,
            cancelled=self._cancelled,
            record_provider_error=self._record_provider_error,
            cache=self._cache,
            max_rounds=self._max_rounds,
            budget_exhausted=self._budget_exhausted,
            cache_key=self._cache_key,
            mark_usage_cache_hit=_mark_usage,
        )

    # -- public entry point ---------------------------------------------
    def run(
        self,
        request: AIOrchestrationRequest,
        *,
        execute_tool: ToolExecutor,
        build_digest: Callable[[list[ToolCompactResult]], EvidenceDigest],
    ) -> AIOrchestrationResult:
        """Compatibility wrapper for callers that do not need an outer gate."""
        prepared = self.prepare_plan(request)
        return self.execute_prepared_plan(
            prepared,
            request=request,
            execute_tool=execute_tool,
            build_digest=build_digest,
        )

    def prepare_plan(self, request: AIOrchestrationRequest) -> PreparedPlan:
        """Build and validate a plan without executing any tool or side effect."""
        usage = AITokenUsage()
        trace = AIToolTrace()
        started = time.perf_counter()
        # M6C — reset per-run diagnostics so a reused orchestrator instance
        # never carries an earlier run's errors/rounds into this one.
        self._diagnostic_errors = []
        self._diagnostic_rounds = []
        self._narrator.used_deterministic_report = False
        self._planner.reset_for_run()
        # Availability is represented in the prepared value; execution keeps
        # the legacy deterministic degradation behavior.
        unavailable = self._unavailable_reason()
        if unavailable is not None:
            plan = self._default_plan(request, reason=unavailable)
            return PreparedPlan(
                plan=plan,
                usage=usage,
                trace=trace,
                unavailable_reason=unavailable,
                started_monotonic=started,
            )

        plan, plan_error = self._plan(request, usage)
        return PreparedPlan(
            plan=plan,
            usage=usage,
            trace=trace,
            plan_error=plan_error,
            started_monotonic=started,
        )

    def execute_prepared_plan(
        self,
        prepared: PreparedPlan,
        *,
        request: AIOrchestrationRequest,
        execute_tool: ToolExecutor,
        build_digest: Callable[[list[ToolCompactResult]], EvidenceDigest],
        effective_plan: AIPlan | None = None,
        strategy_decision: DynamicStrategyDecision | None = None,
    ) -> AIOrchestrationResult:
        """Execute the externally-gated effective plan and compose its report."""
        usage = prepared.usage.model_copy(deep=True)
        trace = prepared.trace.model_copy(deep=True)
        started = prepared.started_monotonic or time.perf_counter()
        plan = effective_plan or prepared.plan
        unavailable = prepared.unavailable_reason

        if unavailable is not None:
            results, trace = self._execute_plan(plan, request, execute_tool, trace, usage)
            digest = build_digest(results)
            if unavailable == "disabled":
                report = self._composer.disabled_report("AI 功能未启用")
            elif unavailable == "not_configured":
                report = self._composer.disabled_report(
                    "AI Provider / Model / Key 未配置"
                ).model_copy(update={"status": "disabled"})
            else:
                report = self._composer.deterministic_report(
                    digest, status="partial", usage=usage, reason=unavailable
                )
            report = report.model_copy(update={"usage": usage.model_dump(mode="json")})
            usage = usage.model_copy(
                update={
                    "latency_ms": int((time.perf_counter() - started) * 1000),
                }
            )
            diagnostic = self._build_diagnostic(
                request,
                usage,
                outcome=("disabled" if unavailable == "disabled" else "failed"),
                deterministic_fallback=True,
                disabled=(unavailable == "disabled"),
            )
            return AIOrchestrationResult(
                status=report.status,
                plan=plan,
                digest=digest,
                report=report,
                trace=trace,
                usage=usage,
                tool_results=results,
                unavailable_reason=unavailable,
                diagnostic=diagnostic,
            )

        # Tool execution begins only in this second phase.  FullAnalysisSession
        # supplies ``effective_plan`` after freshness/runtime/strategy gates.
        results, trace = self._execute_plan(plan, request, execute_tool, trace, usage)

        # 4. Deterministic digest — code-built, never AI-authored.
        digest = build_digest(results)

        # 5. Reporting phase (model round 2), unless budget/cancel stop us.
        report, status, error_code = self._compose_report(
            request, digest, usage, prepared.plan_error
        )

        # Track whether we ever attempted a model call vs degrading immediately.
        model_attempted = bool(self._diagnostic_rounds) or bool(self._diagnostic_errors)
        # A deterministic_fallback run is one whose final report came from the
        # composer template rather than a validated model report. Tracked at the
        # point of use, so budget_exhausted (a template) and a validated model
        # report carrying a plan_error are both classified correctly.
        deterministic_fallback = self._used_deterministic_report
        # Deterministic dynamic-strategy normalization owns
        # the ``requested_strategy -> effective_strategy`` decision. The AI may
        # *request* ``dynamic_only`` but the operator's flags (allow_dynamic /
        # allow_network / confirmed_tools) deterministic gate it. We record
        # BOTH on the runtime artifact so the acceptance metrics can show the
        # gap between intent and what actually executed. ``target_running`` is a
        # preflight fact not available to the orchestrator in Phase A; the
        # default ``False`` only matters under attach_only policy (Rule E), which
        # the static_only default path never reaches, so it is safe here.
        # Lazy import: see the ``TYPE_CHECKING`` note near the top of file.
        if strategy_decision is None:
            from app.orchestration.dynamic_strategy import normalize_dynamic_strategy

            strategy_decision = normalize_dynamic_strategy(
                requested_strategy=request.dynamic_mode_policy,
                requested_scope=_normalize_strategy(
                    request.analysis_mode or request.analysis_scope
                ),
                allow_dynamic=request.allow_dynamic,
                allow_network=request.allow_network,
                confirmed_tools=request.confirmed_tools,
                target_running=False,
            )
        report_source = report.report_source

        usage = usage.model_copy(
            update={
                "latency_ms": int((time.perf_counter() - started) * 1000),
                "tool_call_count": len([item for item in results if item.status != "not_run"]),
            }
        )
        usage = self._finalize_usage(usage)
        trace = trace.model_copy(
            update={
                "model_round_count": usage.model_round_count,
                "cache_hit": usage.cache_hit,
                "budget_exhausted": usage.budget_exhausted,
            }
        )
        report = report.model_copy(update={"usage": usage.model_dump(mode="json")})
        outcome = self._diagnostic_outcome(status, error_code, model_attempted)
        diagnostic = self._build_diagnostic(
            request,
            usage,
            outcome=outcome,
            deterministic_fallback=deterministic_fallback,
            strategy_decision=strategy_decision,
            report_source=report_source,
        )
        return AIOrchestrationResult(
            status=status,
            plan=plan,
            digest=digest,
            report=report,
            trace=trace,
            usage=usage,
            tool_results=results,
            error_code=error_code,
            diagnostic=diagnostic,
        )

    # -- availability ----------------------------------------------------
    def _unavailable_reason(self) -> str | None:
        if not self._enabled:
            return "disabled"
        if self._provider is None:
            return "not_configured"
        if not self._provider.is_configured():
            return "not_configured"
        return None

    # -- planning --------------------------------------------------------

    @property
    def plan_rounds(self) -> list[PlanValidationRound]:
        return self._planner.plan_rounds

    @property
    def _plan_rounds(self) -> list[PlanValidationRound]:
        return self._planner.plan_rounds

    @property
    def _plan_validation_rounds(self) -> list[PlanValidationRound]:
        return self._planner.plan_rounds

    @property
    def plan_source(self) -> str:
        return self._planner.plan_source

    @property
    def _plan_source(self) -> str:
        return self._planner.plan_source

    @property
    def planning_failed(self) -> bool:
        return self._planner.planning_failed

    @property
    def _planning_failed(self) -> bool:
        return self._planner.planning_failed

    @property
    def deterministic_plan_fallback(self) -> bool:
        return self._planner.deterministic_plan_fallback

    @property
    def _deterministic_plan_fallback(self) -> bool:
        return self._planner.deterministic_plan_fallback

    @property
    def repair_attempted(self) -> bool:
        return self._planner.repair_attempted

    @property
    def _repair_attempted(self) -> bool:
        return self._planner.repair_attempted

    @property
    def normalization_shape(self) -> dict[str, Any]:
        return self._planner.normalization_shape

    @property
    def _normalization_shape(self) -> dict[str, Any]:
        return self._planner.normalization_shape

    @property
    def used_deterministic_report(self) -> bool:
        return self._narrator.used_deterministic_report

    @property
    def _used_deterministic_report(self) -> bool:
        return self._narrator.used_deterministic_report

    def _plan(
        self,
        request: AIOrchestrationRequest,
        usage: AITokenUsage,
    ) -> tuple[AIPlan, str | None]:
        return self._planner.plan(request, usage)

    def _default_plan(
        self,
        request: AIOrchestrationRequest,
        *,
        reason: str | None = None,
    ) -> AIPlan:
        return self._planner._default_plan(request, reason=reason)

    def _execute_plan(
        self,
        plan: AIPlan,
        request: AIOrchestrationRequest,
        execute_tool: ToolExecutor,
        trace: AIToolTrace,
        usage: AITokenUsage,
    ) -> tuple[list[ToolCompactResult], AIToolTrace]:
        return self._executor.execute_plan(plan, request, execute_tool, trace, usage)

    def _compose_report(
        self,
        request: AIOrchestrationRequest,
        digest: EvidenceDigest,
        usage: AITokenUsage,
        plan_error: str | None,
    ) -> tuple[AIReport, AISynthesisStatus, str | None]:
        return self._narrator.compose_report(request, digest, usage, plan_error)

    def _deterministic_report(
        self,
        digest: EvidenceDigest,
        *,
        status: AISynthesisStatus,
        usage: AITokenUsage,
        reason: str | None = None,
    ) -> AIReport:
        return self._narrator.deterministic_report(
            digest, status=status, usage=usage, reason=reason
        )

    def _stage_cap(
        self,
        stage: AIRoundType,
        *,
        input_floor: int = 1,
    ) -> int:
        """Per-stage output-token cap = min(stage_cap, global, remaining budget).

        ``remaining`` is gated by the optional task budget when one is set; when
        there is no budget the remaining term is unbounded (returns the larger of
        the stage cap and ``input_floor`` so callers always have >=1 token).
        """

        stage_cap = {
            "plan": self._planner_max_output_tokens,
            "report": self._report_max_output_tokens,
            "repair": self._repair_max_output_tokens,
        }[stage]
        cap = min(stage_cap, self._max_output_tokens)
        # We don't know the request budget here; the call site that has it
        # adjusts via _remaining_cap. This helper returns the stage/global min.
        return max(input_floor, cap)

    def _remaining_output_cap(
        self,
        stage: AIRoundType,
        request: AIOrchestrationRequest,
        usage: AITokenUsage,
    ) -> int:
        """min(stage_cap, global_output_cap, budget_remaining) for one stage."""
        stage_cap = min(
            {
                "plan": self._planner_max_output_tokens,
                "report": self._report_max_output_tokens,
                "repair": self._repair_max_output_tokens,
            }[stage],
            self._max_output_tokens,
        )
        budget = request.token_budget
        if budget is None or budget <= 0:
            return max(1, stage_cap)
        spent = usage.input_tokens + usage.output_tokens + usage.estimated_tokens
        remaining = max(0, budget - spent)
        return max(1, min(stage_cap, remaining))

    def _call_model(
        self,
        prompt: str,
        catalogue: list[dict[str, Any]],
        usage: AITokenUsage,
        *,
        stage: AIRoundType = "plan",
        request: AIOrchestrationRequest | None = None,
    ) -> ProviderResponse:
        assert self._provider is not None
        # A round is consumed whether or not the call succeeds. Counting only
        # successes would let a persistently failing provider be called more
        # times than AI_MAX_ROUNDS allows.
        usage.model_round_count += 1
        if request is not None:
            out_cap = self._remaining_output_cap(stage, request, usage)
        else:
            out_cap = self._stage_cap(stage)
        response = self._provider.call(
            system_prompt=build_system_prompt(),
            user_prompt=prompt,
            tools=catalogue,
            max_input_tokens=self._max_input_tokens,
            max_output_tokens=out_cap,
        )
        real_input = response.usage.input_tokens
        real_output = response.usage.output_tokens
        has_real = real_input is not None or real_output is not None
        src: TokenUsageSource = (
            "provider" if has_real else ("estimated" if prompt else "unavailable")
        )
        # Detect provider-reported truncation (finish_reason=length/content_filter)
        # without re-asking — cap-driven low-token guard.
        finish = response.finish_reason
        retry_count = self._provider_retry_count_for(stage, response)
        round_record = AIPerRoundUsage(
            round_index=usage.model_round_count,
            round_type=stage,
            usage_source=src,
            input_tokens=int(real_input or 0),
            output_tokens=int(real_output or 0),
            cached_tokens=int(response.usage.cached_tokens or 0),
            latency_ms=int(response.latency_ms or 0),
            finish_reason=finish,
            reasoning_content_present=bool(response.reasoning_content_present),
            retry_count=retry_count,
            cache_hit=usage.cache_hit,
            requested_output_tokens=out_cap,
            response_chars=response.content_chars,
        )
        self._diagnostic_rounds.append(round_record)
        _mark_usage(
            usage,
            input_tokens=int(real_input or 0),
            output_tokens=int(real_output or 0),
            cached_tokens=int(response.usage.cached_tokens or 0),
            estimated_tokens=(0 if has_real else _estimate_tokens(prompt)),
            usage_is_estimate=not has_real,
        )
        # Aggregate reasoning-content presence (bool only) at the usage level.
        if response.reasoning_content_present:
            usage.reasoning_content_present = True
        # Provenance on the aggregate usage: provider wins, then estimated.
        if src == "provider":
            usage.usage_source = "provider"
            usage.real_tokens += int(real_input or 0) + int(real_output or 0)
        elif src == "estimated" and usage.usage_source != "provider":
            usage.usage_source = "estimated"
            usage.estimated_total_tokens += _estimate_tokens(prompt)
        return response

    def _provider_retry_count_for(self, stage: AIRoundType, response: ProviderResponse) -> int:
        """Best-effort per-round retry count from a provider response.

        The OpenAICompatibleProvider retries internally and does not surface the
        count on the success path; MockAIProvider records it for tests. We read
        ``retry_count`` defensively so missing attributes never break the run.
        """
        return int(getattr(response, "retry_count", 0) or 0)

    def _record_provider_error(
        self,
        exc: ProviderError,
        *,
        stage: AIRoundType,
        attempt: int,
        finalized: bool,
    ) -> None:
        """Append a classified provider error observation to diagnostics."""
        code = exc.code or "ai_provider_error"
        self._diagnostic_errors.append(
            AIErrorObservation(
                code=code,  # type: ignore[arg-type]
                retryable=bool(exc.retryable),
                attempt=max(1, attempt),
                retry_count=max(0, getattr(exc, "retry_count", 0) or 0),
                stage=stage,
                http_status=getattr(exc, "status_code", None),
                latency_ms=int(getattr(exc, "latency_ms", 0) or 0),
                finalized=finalized,
            )
        )

    def _diagnostic_outcome(
        self,
        status: AISynthesisStatus,
        error_code: str | None,
        model_attempted: bool,
    ) -> Literal["ok", "degraded", "failed", "disabled"]:
        return compute_diagnostic_outcome(status, error_code, model_attempted)

    def _finalize_usage(self, usage: AITokenUsage) -> AITokenUsage:
        """Push aggregate provenance/round onto the persisted usage record."""
        return finalize_token_usage(usage, self._diagnostic_rounds)

    def _build_diagnostic(
        self,
        request: AIOrchestrationRequest,
        usage: AITokenUsage,
        *,
        outcome: Literal["ok", "degraded", "failed", "disabled"],
        deterministic_fallback: bool,
        disabled: bool = False,
        strategy_decision: DynamicStrategyDecision | None = None,
        report_source: AIReportSource = "deterministic_fallback",
    ) -> AIRuntimeDiagnostic:
        return build_runtime_diagnostic(
            request,
            usage,
            model=getattr(self._provider, "model", "") if self._provider else "",
            provider_profile=self._provider_profile,
            thinking_mode=self._thinking_mode,
            enabled=self._enabled,
            cache_enabled=self._cache.enabled,
            diagnostic_rounds=self._diagnostic_rounds,
            diagnostic_errors=self._diagnostic_errors,
            plan_validation_rounds=self._plan_validation_rounds,
            plan_source=self._plan_source,
            planning_failed=self._planning_failed,
            deterministic_plan_fallback=self._deterministic_plan_fallback,
            repair_attempted=self._repair_attempted,
            normalization_shape=self._normalization_shape,
            outcome=outcome,
            deterministic_fallback=deterministic_fallback,
            disabled=disabled,
            strategy_decision=strategy_decision,
            report_source=report_source,
        )

    def _budget_exhausted(
        self,
        request: AIOrchestrationRequest,
        usage: AITokenUsage,
    ) -> bool:
        budget = request.token_budget
        if budget is None or budget <= 0:
            return False
        spent = usage.input_tokens + usage.output_tokens + usage.estimated_tokens
        return spent >= budget

    def _cache_key(
        self,
        request: AIOrchestrationRequest,
        digest: EvidenceDigest,
    ) -> str | None:
        if not self._cache.enabled or self._provider is None:
            return None
        strategy = _normalize_strategy(request.analysis_mode or request.analysis_scope)
        return AIResponseCache.make_key(
            provider=getattr(self._provider, "name", "unknown"),
            model=getattr(self._provider, "model", "unknown"),
            prompt_version=self._prompt_version,
            objective=request.objective,
            tools_digest=self._registry.catalogue_digest(
                strategy, allow_dynamic=request.allow_dynamic
            ),
            evidence_digest_hash=digest.digest_hash,
            report_language=request.report_language,
        )

    # -- prompts ---------------------------------------------------------
    def _planning_prompt(
        self,
        request: AIOrchestrationRequest,
        strategy: str,
        catalogue: list[dict[str, Any]],
    ) -> str:
        return build_planning_prompt(
            request,
            strategy,
            catalogue,
            max_tool_calls=self._max_tool_calls,
        )

    def _report_prompt(
        self,
        request: AIOrchestrationRequest,
        digest: EvidenceDigest,
    ) -> str:
        return build_report_prompt(request, digest)


# ---------------------------------------------------------------------------
# Module helpers.
# ---------------------------------------------------------------------------
def write_ai_artifacts(run_dir: Path, result: AIOrchestrationResult) -> dict[str, str]:
    """Persist the AI artifacts atomically. Never writes secrets."""
    written: dict[str, str] = {}
    for filename, payload in result.artifact_payloads().items():
        path = Path(run_dir) / filename
        try:
            atomic_write_json(path, payload)
            written[filename] = str(path)
        except Exception:
            continue
    diagnostic_payload = result.diagnostic_payload()
    if diagnostic_payload is not None:
        diag_path = Path(run_dir) / "ai-runtime-diagnostics.json"
        try:
            atomic_write_json(diag_path, diagnostic_payload)
            written["ai-runtime-diagnostics.json"] = str(diag_path)
        except Exception:
            pass
    return written


__all__ = [
    "AIOrchestrationRequest",
    "AIOrchestrationResult",
    "AIOrchestrator",
    "ToolExecutor",
    "_error_text",
    "_estimate_tokens",
    "_mark_usage",
    "_normalize_plan_envelope",
    "write_ai_artifacts",
]
