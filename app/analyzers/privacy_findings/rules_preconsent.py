"""Pre-consent privacy finding rules."""

from __future__ import annotations

from .evidence import (
    _correlation_ref,
    _event_ref,
    _make_finding,
    _request_ref,
    calculate_finding_confidence,
)
from .models import PrivacyFinding, PrivacyRuleContext, PrivacyRuleResult


def _rule_preconsent_sensitive_event(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-PRECONSENT-SENSITIVE-EVENT"
    if not context.dynamic_evidence_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["dynamic_evidence_unavailable"],
                limitations=["缺少可信动态事件证据，该规则未评估"],
            ),
            [],
        )
    if not context.dynamic_conclusions_allowed:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["dynamic_evidence_grade_insufficient"],
                limitations=["动态证据等级为 D，未形成确定性动态结论"],
            ),
            [],
        )
    if not context.consent_boundary_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["consent_boundary_missing"],
                limitations=["缺少可信 Consent 时间边界，Consent 前后无法判定"],
            ),
            [],
        )

    matched = [
        event
        for event in context.events
        if event.is_sensitive and event.consent_state == "pre_consent"
    ]
    if not matched:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation", "observation_window_limited"],
                limitations=["未观察到该行为不代表其在其他环境下不会发生"],
            ),
            [],
        )

    refs = [_event_ref(event) for event in matched]
    confidence = calculate_finding_confidence(
        dynamic_grade=context.dynamic_grade,
        consent_state="pre_consent",
        base="high",
    )
    finding = _make_finding(
        rule_id=rule_id,
        title="Consent 前存在敏感 API 调用观察",
        category="privacy_sensitive_access",
        severity="high",
        confidence=confidence,
        finding_type="observed",
        consent_state="pre_consent",
        summary=(f"在 Consent 之前观察到 {len(matched)} 条敏感 API 调用记录。"),
        explanation=(
            "本次采集在可信 Consent 边界之前记录到敏感 API 调用。"
            "这是对技术调用行为的观察，不代表这些数据被上传或被用于特定用途，"
            "也不构成法律合规结论。"
        ),
        reason_codes=[
            "pre_consent_sensitive_api_observed",
            "observation_window_limited",
        ],
        refs=refs,
        limitations=[
            "调用发生不等同于数据外发；是否外发需结合网络侧证据判断",
        ],
    )
    return (
        PrivacyRuleResult(
            rule_id=rule_id,
            status="matched",
            reason_codes=finding.reason_codes,
            evidence_refs=finding.evidence_refs,
            limitations=finding.limitations,
        ),
        [finding],
    )


def _rule_preconsent_network(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-PRECONSENT-NETWORK"
    if not context.network_evidence_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["network_evidence_unavailable"],
                limitations=["网络侧证据不可用，该规则未评估"],
            ),
            [],
        )
    if not context.consent_boundary_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["consent_boundary_missing"],
                limitations=["缺少可信 Consent 时间边界，Consent 前后无法判定"],
            ),
            [],
        )

    matched = [request for request in context.requests if request.consent_state == "pre_consent"]
    if not matched:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation", "observation_window_limited"],
                limitations=["零请求或无 Consent 前请求不代表应用没有网络行为"],
            ),
            [],
        )

    refs = [_request_ref(request) for request in matched]
    hosts = sorted({request.host for request in matched})
    confidence = calculate_finding_confidence(
        consent_state="pre_consent",
        base="high",
    )
    finding = _make_finding(
        rule_id=rule_id,
        title="Consent 前存在网络请求观察",
        category="privacy_network_activity",
        severity="high",
        confidence=confidence,
        finding_type="observed",
        consent_state="pre_consent",
        summary=(f"在 Consent 之前观察到 {len(matched)} 条网络请求，涉及 {len(hosts)} 个主机。"),
        explanation=(
            "采集器在可信 Consent 边界之前记录到网络请求元数据（主机、方法、粗粒度路径）。"
            "请求内容未被解析或保存，因此不能据此判断是否传输了个人信息，"
            "也不构成法律合规结论。"
        ),
        reason_codes=[
            "pre_consent_network_request_observed",
            "observation_window_limited",
        ],
        refs=refs,
        limitations=[
            "仅记录请求元数据，不包含请求体、响应体或完整查询参数",
        ],
    )
    return (
        PrivacyRuleResult(
            rule_id=rule_id,
            status="matched",
            reason_codes=finding.reason_codes,
            evidence_refs=finding.evidence_refs,
            limitations=finding.limitations,
        ),
        [finding],
    )


def _rule_preconsent_correlated_activity(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-PRECONSENT-CORRELATED-ACTIVITY"
    if context.correlation_status is None or context.correlation_status in {
        "not_evaluated",
        "error",
    }:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["correlation_not_available"],
                limitations=["没有可用的事件—请求关联结果，该规则未评估"],
            ),
            [],
        )

    matched = [item for item in context.correlations if item.consent_state == "pre_consent"]
    if not matched:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation", "temporal_proximity_only"],
                limitations=["未形成 Consent 前的时间接近关系，不代表相关行为未发生"],
            ),
            [],
        )

    order = {"high": 3, "medium": 2, "low": 1}
    best = max(matched, key=lambda item: order.get(item.confidence, 1))
    utc_fallback = any(
        "clock_unreliable" in item.reason_codes or "utc_time_near" in item.reason_codes
        for item in matched
    )
    confidence = calculate_finding_confidence(
        dynamic_grade=context.dynamic_grade,
        correlation_confidence=best.confidence,
        utc_time_fallback=utc_fallback,
        consent_state="pre_consent",
        base="medium",
    )
    reason_codes = [
        "temporal_proximity_only",
        "no_causality_established",
        "correlation_confidence_capped",
        "observation_window_limited",
    ]
    if utc_fallback:
        reason_codes.append("utc_time_fallback")
    finding = _make_finding(
        rule_id=rule_id,
        title="Consent 前动态事件与网络请求时间接近",
        category="privacy_correlated_activity",
        severity="medium",
        confidence=confidence,
        finding_type="suspected",
        consent_state="pre_consent",
        summary=(f"在 Consent 之前存在 {len(matched)} 组时间接近的动态事件与网络请求。"),
        explanation=(
            "该结果只表示两类证据在时间上接近，可能相关。"
            "它不证明事件触发了网络请求，也不证明请求中包含个人信息，"
            "更不构成法律合规结论。需要人工结合业务逻辑复核。"
        ),
        reason_codes=reason_codes,
        refs=[_correlation_ref(item) for item in matched],
        limitations=[
            "时间接近不等于因果关系",
            "关联置信度上限由时间证据质量决定",
        ],
    )
    return (
        PrivacyRuleResult(
            rule_id=rule_id,
            status="matched",
            reason_codes=finding.reason_codes,
            evidence_refs=finding.evidence_refs,
            limitations=finding.limitations,
        ),
        [finding],
    )
