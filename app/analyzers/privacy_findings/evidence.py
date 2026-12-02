"""Evidence projection, confidence calculation, and reference-building helpers."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from .models import (
    MAX_EVIDENCE_REFS,
    SCHEMA_VERSION,
    SUPPORTED_REASON_CODES,
    ConsentState,
    CorrelationEvidence,
    DynamicEventEvidence,
    FindingConfidence,
    FindingSeverity,
    FindingType,
    NetworkRequestEvidence,
    PrivacyEvidenceRef,
    PrivacyFinding,
    normalized_grade,
)

_normalized_grade = normalized_grade


def safe_path_summary(path: Any) -> str:
    """Reduce a request path to a coarse, non-identifying summary."""

    if not isinstance(path, str) or not path.strip():
        return "/"
    segments = [segment for segment in path.split("?")[0].split("/") if segment]
    if not segments:
        return "/"
    kept = ["".join(segment[:24]) for segment in segments[:2]]
    summary = "/" + "/".join(kept)
    return f"{summary}/…" if len(segments) > 2 else summary


def _dedupe(values: Sequence[str]) -> list[str]:
    # Preserves order and keeps all entries including empty strings (unlike report_composer._dedupe).
    return list(dict.fromkeys(values))


def _supported_reasons(values: Sequence[str]) -> list[str]:
    return [code for code in _dedupe(values) if code in SUPPORTED_REASON_CODES]


def build_finding_id(
    *,
    rule_id: str,
    evidence_ids: Sequence[str],
    consent_state: str,
) -> str:
    """Build a stable identifier for one finding.

    The digest covers the schema version, the rule, the sorted evidence
    identifiers and the consent state, so identical evidence always yields an
    identical identifier regardless of input ordering.
    """

    joined = "\0".join(sorted(str(value) for value in evidence_ids))
    digest = hashlib.sha256(
        f"{SCHEMA_VERSION}\0{rule_id}\0{joined}\0{consent_state}".encode()
    ).hexdigest()
    return f"pf-{digest[:24]}"


def calculate_finding_confidence(
    *,
    dynamic_grade: str | None = None,
    correlation_confidence: str | None = None,
    utc_time_fallback: bool = False,
    consent_state: str = "unknown",
    base: FindingConfidence = "medium",
) -> FindingConfidence:
    """Derive confidence from evidence quality, never from severity.

    Dynamic grade A supports high confidence, B high-to-medium, C at most
    medium, and D supports no deterministic dynamic conclusion (low). A
    correlation ceiling, a wall-clock (UTC) fallback and an unknown consent
    state each lower the ceiling independently.
    """

    order = {"high": 3, "medium": 2, "low": 1}
    ceiling = order[base]

    grade = _normalized_grade(dynamic_grade)
    if grade == "A":
        ceiling = min(ceiling, order["high"])
    elif grade == "B":
        ceiling = min(ceiling, order["high"])
    elif grade == "C":
        ceiling = min(ceiling, order["medium"])
    elif grade == "D":
        ceiling = min(ceiling, order["low"])

    if isinstance(correlation_confidence, str):
        normalized = correlation_confidence.strip().lower()
        if normalized == "medium":
            ceiling = min(ceiling, order["medium"])
        elif normalized == "low":
            ceiling = min(ceiling, order["low"])

    if utc_time_fallback:
        ceiling = min(ceiling, order["low"])
    if consent_state == "unknown":
        ceiling = min(ceiling, order["low"])

    if ceiling == 3:
        return "high"
    if ceiling == 2:
        return "medium"
    return "low"


def _event_ref(event: DynamicEventEvidence) -> PrivacyEvidenceRef:
    descriptor = event.api or event.category or event.event_type
    return PrivacyEvidenceRef(
        evidence_type="dynamic_event",
        evidence_id=event.event_id,
        artifact="events.json",
        label=f"{event.event_type} · {descriptor}",
    )


def _request_ref(request: NetworkRequestEvidence) -> PrivacyEvidenceRef:
    return PrivacyEvidenceRef(
        evidence_type="network_request",
        evidence_id=request.request_id,
        artifact="traffic/requests.jsonl",
        label=(f"{request.method.upper()} {request.host}{safe_path_summary(request.path)}"),
    )


def _correlation_ref(item: CorrelationEvidence) -> PrivacyEvidenceRef:
    return PrivacyEvidenceRef(
        evidence_type="correlation",
        evidence_id=item.correlation_id,
        artifact="correlations.json",
        label=(
            f"{item.event_type} 与 {item.request_method.upper()} "
            f"{item.request_host} 时间差 {item.delta_ms} ms"
        ),
    )


def _timeline_ref(evidence_id: str, label: str) -> PrivacyEvidenceRef:
    return PrivacyEvidenceRef(
        evidence_type="timeline",
        evidence_id=evidence_id,
        artifact="sessions.json#timeline",
        label=label,
    )


def _diagnostic_ref(evidence_id: str, label: str) -> PrivacyEvidenceRef:
    return PrivacyEvidenceRef(
        evidence_type="diagnostic",
        evidence_id=evidence_id,
        artifact="report.json",
        label=label,
    )


def build_evidence_refs(
    refs: Sequence[PrivacyEvidenceRef],
) -> tuple[list[PrivacyEvidenceRef], list[str]]:
    """Sort, deduplicate and bound evidence references."""

    unique: dict[tuple[str, str], PrivacyEvidenceRef] = {}
    for ref in refs:
        unique.setdefault((ref.evidence_type, ref.evidence_id), ref)
    ordered = sorted(
        unique.values(),
        key=lambda ref: (ref.evidence_type, ref.evidence_id),
    )
    if len(ordered) <= MAX_EVIDENCE_REFS:
        return ordered, []
    dropped = len(ordered) - MAX_EVIDENCE_REFS
    return (
        ordered[:MAX_EVIDENCE_REFS],
        [f"证据引用超过 {MAX_EVIDENCE_REFS} 条，已省略 {dropped} 条（原始证据仍可查阅）"],
    )


def _make_finding(
    *,
    rule_id: str,
    title: str,
    category: str,
    severity: FindingSeverity,
    confidence: FindingConfidence,
    finding_type: FindingType,
    consent_state: ConsentState,
    summary: str,
    explanation: str,
    reason_codes: Sequence[str],
    refs: Sequence[PrivacyEvidenceRef],
    limitations: Sequence[str] = (),
) -> PrivacyFinding:
    bounded_refs, truncation_limits = build_evidence_refs(refs)
    codes = list(reason_codes)
    if truncation_limits:
        codes.append("evidence_refs_truncated")
    return PrivacyFinding(
        finding_id=build_finding_id(
            rule_id=rule_id,
            evidence_ids=[ref.evidence_id for ref in bounded_refs],
            consent_state=consent_state,
        ),
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        finding_type=finding_type,
        consent_state=consent_state,
        summary=summary,
        explanation=explanation,
        reason_codes=_supported_reasons(codes),
        evidence_refs=bounded_refs,
        limitations=_dedupe([*limitations, *truncation_limits]),
    )


def _validate_events(
    raw_events: Sequence[Mapping[str, Any]],
) -> list[DynamicEventEvidence]:
    events: list[DynamicEventEvidence] = []
    for index, raw in enumerate(raw_events):
        if not isinstance(raw, Mapping):
            continue
        if raw.get("type") == "control":
            continue
        payload = {
            **raw,
            "event_id": str(raw.get("event_id") or f"event-{index + 1}"),
            "event_type": str(
                raw.get("event_type") or raw.get("category") or raw.get("action") or "dynamic_event"
            ),
        }
        try:
            events.append(DynamicEventEvidence.model_validate(payload))
        except (TypeError, ValueError):
            continue
    return events


def _validate_requests(
    raw_requests: Sequence[Mapping[str, Any]],
    *,
    request_consent_states: Mapping[str, str] | None = None,
) -> list[NetworkRequestEvidence]:
    states = request_consent_states or {}
    requests: list[NetworkRequestEvidence] = []
    for index, raw in enumerate(raw_requests):
        if not isinstance(raw, Mapping):
            continue
        request_id = str(raw.get("request_id") or raw.get("flow_id") or f"request-{index + 1}")
        payload = {**raw, "request_id": request_id}
        resolved_state = states.get(request_id)
        if resolved_state in {"pre_consent", "post_consent", "unknown"}:
            payload["consent_state"] = resolved_state
        try:
            requests.append(NetworkRequestEvidence.model_validate(payload))
        except (TypeError, ValueError):
            continue
    return requests


def _validate_correlations(
    correlation: Mapping[str, Any] | None,
) -> tuple[list[CorrelationEvidence], str | None]:
    if not isinstance(correlation, Mapping):
        return [], None
    status = correlation.get("status")
    items: list[CorrelationEvidence] = []
    for index, raw in enumerate(correlation.get("items") or []):
        if not isinstance(raw, Mapping):
            continue
        payload = {
            **raw,
            "correlation_id": str(raw.get("correlation_id") or f"correlation-{index + 1}"),
        }
        try:
            items.append(CorrelationEvidence.model_validate(payload))
        except (TypeError, ValueError):
            continue
    return items, str(status) if status is not None else None
