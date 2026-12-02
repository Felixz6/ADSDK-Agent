"""Runtime diagnostics, token-usage provenance, and error helpers for AIOrchestrator."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Literal

from pydantic import ValidationError

from app.core.clock import utc_now_iso as _utc_now_iso

from .models import (
    AIErrorObservation,
    AIOrchestrationRequest,
    AIPerRoundUsage,
    AIReportSource,
    AIRuntimeDiagnostic,
    AISynthesisStatus,
    AITokenUsage,
    PlanValidationRound,
)

if TYPE_CHECKING:
    from app.orchestration.dynamic_strategy import DynamicStrategyDecision


def compute_diagnostic_outcome(
    status: AISynthesisStatus,
    error_code: str | None,
    model_attempted: bool,
) -> Literal["ok", "degraded", "failed", "disabled"]:
    del error_code
    if status == "completed":
        return "ok"
    if status == "disabled":
        return "disabled"
    if status == "failed":
        return "failed"
    # partial / budget_exhausted: degraded iff a model call ran.
    return "degraded" if model_attempted else "failed"


def finalize_token_usage(
    usage: AITokenUsage,
    diagnostic_rounds: Sequence[AIPerRoundUsage],
) -> AITokenUsage:
    """Push aggregate provenance/round onto the persisted usage record."""
    rounds = list(diagnostic_rounds)
    return usage.model_copy(
        update={
            "rounds": rounds,
            "usage_source": usage.usage_source,
            "reasoning_content_present": any(r.reasoning_content_present for r in rounds),
            "real_tokens": usage.real_tokens,
            "estimated_total_tokens": usage.estimated_total_tokens,
        }
    )


def build_runtime_diagnostic(
    request: AIOrchestrationRequest,
    usage: AITokenUsage,
    *,
    model: str,
    provider_profile: str,
    thinking_mode: str,
    enabled: bool,
    cache_enabled: bool,
    diagnostic_rounds: Sequence[AIPerRoundUsage],
    diagnostic_errors: Sequence[AIErrorObservation],
    plan_validation_rounds: Sequence[PlanValidationRound],
    plan_source: str,
    planning_failed: bool,
    deterministic_plan_fallback: bool,
    repair_attempted: bool,
    normalization_shape: dict[str, Any],
    outcome: Literal["ok", "degraded", "failed", "disabled"],
    deterministic_fallback: bool,
    disabled: bool = False,
    strategy_decision: DynamicStrategyDecision | None = None,
    report_source: AIReportSource = "deterministic_fallback",
) -> AIRuntimeDiagnostic:
    requested = ""
    effective = ""
    normalized = False
    normalization_reason: str | None = None
    target_running = False
    if strategy_decision is not None:
        requested = strategy_decision.requested_strategy
        effective = strategy_decision.effective_strategy
        normalized = strategy_decision.normalized
        normalization_reason = strategy_decision.reason_code
        target_running = strategy_decision.target_running
    validation_issue = next(
        (issue for round_ in plan_validation_rounds for issue in round_.issues),
        None,
    )
    return AIRuntimeDiagnostic(
        task_id=request.task_id or "",
        model=model,
        provider_profile=provider_profile,
        thinking_mode=thinking_mode,
        enabled=enabled and not disabled,
        usage=usage,
        rounds=list(diagnostic_rounds),
        errors=list(diagnostic_errors),
        total_rounds=usage.model_round_count,
        total_retries=sum(r.retry_count for r in diagnostic_rounds),
        cache_hit=usage.cache_hit,
        cache_enabled=cache_enabled,
        deterministic_fallback=deterministic_fallback,
        outcome=outcome,
        # Plan-validation provenance accumulated by ``_plan``; on the
        # availability-gate path these stay at their safest defaults
        # (deterministic / planning failed / no repair).
        plan_source=plan_source,  # type: ignore[arg-type]
        planning_failed=planning_failed,
        deterministic_plan_fallback=deterministic_plan_fallback,
        requested_strategy=requested,
        effective_strategy=effective,
        repair_attempted=repair_attempted,
        repair_succeeded=plan_source == "repaired",
        fallback_used=deterministic_plan_fallback,
        validation_error_code=(validation_issue.code if validation_issue else None),
        validation_json_path=(validation_issue.json_path if validation_issue else None),
        normalized=normalized,
        normalization_reason=normalization_reason,
        target_running=target_running,
        preflight_changed=False,
        root_type=str(normalization_shape.get("root_type", "unknown")),
        schema_version_present=bool(normalization_shape.get("schema_version_present", False)),
        steps_present=bool(normalization_shape.get("steps_present", False)),
        steps_type=str(normalization_shape.get("steps_type", "missing")),
        normalization_eligible=bool(normalization_shape.get("normalization_eligible", False)),
        normalization_applied=bool(normalization_shape.get("normalization_applied", False)),
        normalization_reason_code=normalization_shape.get("normalization_reason_code"),
        safe_wrapper_detected=bool(normalization_shape.get("safe_wrapper_detected", False)),
        top_level_field_count=int(normalization_shape.get("top_level_field_count", 0)),
        analysis_mode=request.analysis_mode or request.analysis_scope,
        orchestration_entrypoint=request.orchestration_entrypoint,
        session_engine=request.session_engine,
        execution_pipeline_version=request.execution_pipeline_version,
        report_source=report_source,
        generated_at=_utc_now_iso(),
    )


def error_text(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        errors = exc.errors()
        if errors:
            first = errors[0]
            location = ".".join(str(part) for part in first.get("loc", ()))
            return f"{location}: {first.get('msg', 'invalid')}"[:200]
    return str(exc)[:200]


def mark_usage(
    usage: AITokenUsage,
    *,
    rounds: int = 0,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cached_tokens: int = 0,
    estimated_tokens: int = 0,
    cache_hit: bool = False,
    usage_is_estimate: bool | None = None,
) -> None:
    """Mutate the shared usage accumulator in place."""
    usage.model_round_count += rounds
    usage.input_tokens += input_tokens
    usage.output_tokens += output_tokens
    usage.cached_tokens += cached_tokens
    usage.estimated_tokens += estimated_tokens
    if cache_hit:
        usage.cache_hit = True
    if usage_is_estimate is not None:
        usage.usage_is_estimate = usage.usage_is_estimate and usage_is_estimate


def estimate_tokens(text: str) -> int:
    """Explicitly-labelled estimate; never presented as a real token count."""
    return max(1, len(text) // 4)


__all__ = [
    "build_runtime_diagnostic",
    "compute_diagnostic_outcome",
    "error_text",
    "estimate_tokens",
    "finalize_token_usage",
    "mark_usage",
]
