"""M5B explainable privacy findings engine (``privacy-findings-v2``).

Converts existing static / dynamic / network / Consent-timeline / correlation-v1
evidence into deterministic, traceable, explainable privacy findings.

Findings are risk prompts formed from the current observation window. They are
never legal compliance conclusions: the engine must never state that an app is
illegal, non-compliant, or that it uploaded personal data. Observed technical
facts (``observed``) stay separated from inference based on temporal proximity
(``suspected``) and from missing coverage (``evidence_gap``). A rule that cannot
be evaluated reports ``not_evaluated``; absence of findings never means "safe".

Every public builder is pure: inputs are copied into narrow Pydantic models and
are never modified, ordering and identifiers are stable, no network access or
real device is required, and no raw sensitive content (Cookie / Authorization /
Token / request body / response body / full query value / device serial /
Android ID / IMEI / OAID / advertising ID / user input / unredacted device path)
is ever copied into a finding.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .evidence import (
    _correlation_ref,
    _dedupe,
    _diagnostic_ref,
    _event_ref,
    _make_finding,
    _normalized_grade,
    _request_ref,
    _supported_reasons,
    _timeline_ref,
    _validate_correlations,
    _validate_events,
    _validate_requests,
    build_evidence_refs,
    build_finding_id,
    calculate_finding_confidence,
    safe_path_summary,
)
from .models import (
    FINDINGS_DISCLAIMER,
    MAX_EVIDENCE_REFS,
    REASON_CODE_EXPLANATIONS,
    RULE_IDS,
    SCHEMA_VERSION,
    SENSITIVE_APIS,
    SUPPORTED_REASON_CODES,
    ConsentState,
    CorrelationEvidence,
    DynamicEventEvidence,
    DynamicEvidenceGrade,
    EvidenceType,
    FindingConfidence,
    FindingSeverity,
    FindingsStatus,
    FindingType,
    NetworkRequestEvidence,
    PrivacyEvidenceRef,
    PrivacyFinding,
    PrivacyFindings,
    PrivacyFindingsSummary,
    PrivacyRuleContext,
    PrivacyRuleResult,
    RuleStatus,
)
from .rules_gaps_and_consent import (
    _rule_consent_state_unknown,
    _rule_dynamic_evidence_gap,
    _rule_network_evidence_gap,
    _rule_postconsent_observation,
)
from .rules_preconsent import (
    _rule_preconsent_correlated_activity,
    _rule_preconsent_network,
    _rule_preconsent_sensitive_event,
)

_RULES: tuple[
    tuple[str, Any],
    ...,
] = (
    ("PF-PRECONSENT-SENSITIVE-EVENT", _rule_preconsent_sensitive_event),
    ("PF-PRECONSENT-NETWORK", _rule_preconsent_network),
    ("PF-PRECONSENT-CORRELATED-ACTIVITY", _rule_preconsent_correlated_activity),
    ("PF-CONSENT-STATE-UNKNOWN", _rule_consent_state_unknown),
    ("PF-DYNAMIC-EVIDENCE-GAP", _rule_dynamic_evidence_gap),
    ("PF-NETWORK-EVIDENCE-GAP", _rule_network_evidence_gap),
    ("PF-POSTCONSENT-OBSERVATION", _rule_postconsent_observation),
)


def evaluate_privacy_rules(
    context: PrivacyRuleContext,
) -> tuple[list[PrivacyRuleResult], list[PrivacyFinding]]:
    """Evaluate every rule independently with per-rule fault isolation.

    A failing rule is reported as ``status="error"`` with a redacted reason and
    never prevents the remaining rules from being evaluated.
    """

    results: list[PrivacyRuleResult] = []
    findings: list[PrivacyFinding] = []
    for rule_id, rule in _RULES:
        try:
            result, rule_findings = rule(context)
        except Exception as exc:  # per-rule isolation, never a global swallow
            results.append(
                PrivacyRuleResult(
                    rule_id=rule_id,
                    status="error",
                    reason_codes=["rule_execution_error"],
                    limitations=[f"规则执行异常（{type(exc).__name__}），其他规则不受影响"],
                )
            )
            continue
        results.append(result)
        findings.extend(rule_findings)
    return results, findings


def build_findings_summary(
    findings: Sequence[PrivacyFinding],
    rule_results: Sequence[PrivacyRuleResult],
) -> PrivacyFindingsSummary:
    return PrivacyFindingsSummary(
        finding_count=len(findings),
        high_severity_count=sum(item.severity == "high" for item in findings),
        medium_severity_count=sum(item.severity == "medium" for item in findings),
        low_severity_count=sum(item.severity == "low" for item in findings),
        info_severity_count=sum(item.severity == "info" for item in findings),
        confirmed_observation_count=sum(item.finding_type == "observed" for item in findings),
        suspected_risk_count=sum(item.finding_type == "suspected" for item in findings),
        evidence_gap_count=sum(item.finding_type == "evidence_gap" for item in findings),
        matched_rule_count=sum(item.status == "matched" for item in rule_results),
        not_matched_rule_count=sum(item.status == "not_matched" for item in rule_results),
        not_evaluated_rule_count=sum(item.status == "not_evaluated" for item in rule_results),
        error_rule_count=sum(item.status == "error" for item in rule_results),
    )


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_TYPE_ORDER = {"observed": 0, "suspected": 1, "evidence_gap": 2}


def _sort_findings(findings: Sequence[PrivacyFinding]) -> list[PrivacyFinding]:
    return sorted(
        findings,
        key=lambda item: (
            _SEVERITY_ORDER.get(item.severity, 9),
            _TYPE_ORDER.get(item.finding_type, 9),
            item.rule_id,
            item.finding_id,
        ),
    )


def _derive_status(
    rule_results: Sequence[PrivacyRuleResult],
    *,
    has_observations: bool,
) -> FindingsStatus:
    statuses = {item.status for item in rule_results}
    decided = {"matched", "not_matched"} & statuses
    if not decided:
        if statuses == {"error"}:
            return "error"
        return "not_evaluated"
    if not has_observations and not ({"matched"} & statuses):
        return "no_observations"
    if {"not_evaluated", "error"} & statuses:
        return "partially_evaluated"
    return "evaluated"


def build_privacy_findings(
    *,
    dynamic_events: Sequence[Mapping[str, Any]] | None = None,
    network_requests: Sequence[Mapping[str, Any]] | None = None,
    correlation: Mapping[str, Any] | None = None,
    manifest_evidence: Mapping[str, Any] | None = None,
    dynamic_evidence_available: bool = False,
    network_evidence_available: bool = False,
    consent_boundary_available: bool = False,
    dynamic_evidence_grade: str | None = None,
    request_consent_states: Mapping[str, str] | None = None,
) -> PrivacyFindings:
    """Build explainable privacy findings from already-redacted evidence.

    Inputs are read-only. Every rule is evaluated independently, so a missing
    Manifest never blocks dynamic rules and a missing correlation result never
    blocks the independent dynamic and network rules.
    """

    events = _validate_events(dynamic_events or [])
    requests = _validate_requests(
        network_requests or [],
        request_consent_states=request_consent_states,
    )
    correlations, correlation_status = _validate_correlations(correlation)
    manifest_status = None
    if isinstance(manifest_evidence, Mapping):
        raw_status = manifest_evidence.get("status")
        manifest_status = str(raw_status) if raw_status is not None else None

    context = PrivacyRuleContext(
        events=events,
        requests=requests,
        correlations=correlations,
        correlation_status=correlation_status,
        dynamic_evidence_available=dynamic_evidence_available,
        network_evidence_available=network_evidence_available,
        consent_boundary_available=consent_boundary_available,
        dynamic_grade=_normalized_grade(dynamic_evidence_grade),
        manifest_status=manifest_status,
    )
    rule_results, findings = evaluate_privacy_rules(context)
    ordered_findings = _sort_findings(findings)
    ordered_results = sorted(rule_results, key=lambda item: item.rule_id)

    limitations = [FINDINGS_DISCLAIMER]
    if manifest_status is not None and manifest_status != "evaluated":
        limitations.append("Manifest 证据不可用，依赖 Manifest 的静态判断未评估")
    if correlation_status is None:
        limitations.append("本次没有可用的事件—请求关联结果，关联类发现未评估")
    if not events and not requests:
        limitations.append("本次没有可用于隐私发现的动态或网络观察")

    return PrivacyFindings(
        status=_derive_status(
            ordered_results,
            has_observations=bool(events or requests or correlations),
        ),
        findings=ordered_findings,
        rule_results=ordered_results,
        summary=build_findings_summary(ordered_findings, ordered_results),
        limitations=_dedupe(limitations),
    )


def build_error_privacy_findings(
    *,
    reason: str | None = None,
) -> PrivacyFindings:
    """Return a safe degraded result when the engine itself fails."""

    rule_results = [
        PrivacyRuleResult(
            rule_id=rule_id,
            status="error",
            reason_codes=["rule_execution_error"],
            limitations=["隐私发现模块执行异常，主报告仍基于原始证据生成"],
        )
        for rule_id in RULE_IDS
    ]
    limitations = [
        FINDINGS_DISCLAIMER,
        "隐私发现模块执行异常，本次未形成可解释隐私发现",
    ]
    if reason:
        limitations.append(f"异常类型：{reason}")
    return PrivacyFindings(
        status="error",
        findings=[],
        rule_results=rule_results,
        summary=build_findings_summary([], rule_results),
        limitations=_dedupe(limitations),
    )


__all__ = [
    "ConsentState",
    "CorrelationEvidence",
    "DynamicEventEvidence",
    "DynamicEvidenceGrade",
    "EvidenceType",
    "FINDINGS_DISCLAIMER",
    "FindingConfidence",
    "FindingSeverity",
    "FindingType",
    "FindingsStatus",
    "MAX_EVIDENCE_REFS",
    "NetworkRequestEvidence",
    "PrivacyEvidenceRef",
    "PrivacyFinding",
    "PrivacyFindings",
    "PrivacyFindingsSummary",
    "PrivacyRuleContext",
    "PrivacyRuleResult",
    "REASON_CODE_EXPLANATIONS",
    "RULE_IDS",
    "RuleStatus",
    "SCHEMA_VERSION",
    "SENSITIVE_APIS",
    "SUPPORTED_REASON_CODES",
    "_RULES",
    "_correlation_ref",
    "_dedupe",
    "_derive_status",
    "_diagnostic_ref",
    "_event_ref",
    "_make_finding",
    "_normalized_grade",
    "_request_ref",
    "_rule_consent_state_unknown",
    "_rule_dynamic_evidence_gap",
    "_rule_network_evidence_gap",
    "_rule_postconsent_observation",
    "_rule_preconsent_correlated_activity",
    "_rule_preconsent_network",
    "_rule_preconsent_sensitive_event",
    "_sort_findings",
    "_supported_reasons",
    "_timeline_ref",
    "_validate_correlations",
    "_validate_events",
    "_validate_requests",
    "build_error_privacy_findings",
    "build_evidence_refs",
    "build_finding_id",
    "build_findings_summary",
    "build_privacy_findings",
    "calculate_finding_confidence",
    "evaluate_privacy_rules",
    "safe_path_summary",
]
