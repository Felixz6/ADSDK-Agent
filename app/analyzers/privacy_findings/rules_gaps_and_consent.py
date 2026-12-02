"""Evidence-gap and post-consent observation privacy finding rules."""

from __future__ import annotations

from .evidence import (
    _diagnostic_ref,
    _event_ref,
    _make_finding,
    _normalized_grade,
    _request_ref,
    _timeline_ref,
    calculate_finding_confidence,
)
from .models import PrivacyFinding, PrivacyRuleContext, PrivacyRuleResult


def _rule_consent_state_unknown(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-CONSENT-STATE-UNKNOWN"
    if not context.dynamic_evidence_available and not context.network_evidence_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=[
                    "dynamic_evidence_unavailable",
                    "network_evidence_unavailable",
                ],
                limitations=["没有可判定 Consent 阶段的观察，该规则未评估"],
            ),
            [],
        )

    unknown_events = [event for event in context.events if event.consent_state == "unknown"]
    unknown_requests = [
        request for request in context.requests if request.consent_state == "unknown"
    ]
    total = len(unknown_events) + len(unknown_requests)
    if total == 0 and context.consent_boundary_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation"],
            ),
            [],
        )

    refs = [
        *(_event_ref(event) for event in unknown_events),
        *(_request_ref(request) for request in unknown_requests),
    ]
    reason_codes = ["consent_state_unknown", "observation_window_limited"]
    limitations = ["Consent 阶段未知的观察不参与 Consent 前后判定"]
    if not context.consent_boundary_available:
        reason_codes.insert(0, "consent_boundary_missing")
        limitations.append("缺少可信 Consent 时间边界")
        refs.append(_timeline_ref("consent_boundary", "Consent 边界缺失或时间不可信"))
    finding = _make_finding(
        rule_id=rule_id,
        title="部分观察的 Consent 阶段无法判定",
        category="evidence_coverage",
        severity="info",
        confidence="low",
        finding_type="evidence_gap",
        consent_state="unknown",
        summary=(f"有 {total} 条观察缺少可信时间信息，无法归入 Consent 前或 Consent 后。"),
        explanation=(
            "这是证据覆盖度提示，不是风险判定。"
            "这些观察既不能用于支持 Consent 前风险提示，也不能用于证明不存在相关行为。"
        ),
        reason_codes=reason_codes,
        refs=refs,
        limitations=limitations,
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


def _rule_dynamic_evidence_gap(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-DYNAMIC-EVIDENCE-GAP"
    grade = _normalized_grade(context.dynamic_grade)
    if context.dynamic_evidence_available and grade in {"A", "B", "C"}:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation"],
            ),
            [],
        )

    reason_codes = ["observation_window_limited"]
    details: list[str] = []
    if not context.dynamic_evidence_available:
        reason_codes.insert(0, "dynamic_evidence_unavailable")
        details.append("本次没有可信的动态事件证据")
    if grade == "D" or grade is None:
        reason_codes.append("dynamic_evidence_grade_insufficient")
        details.append("动态证据等级不足以形成确定性动态结论")
    finding = _make_finding(
        rule_id=rule_id,
        title="动态证据覆盖不足",
        category="evidence_coverage",
        severity="info",
        confidence="low",
        finding_type="evidence_gap",
        consent_state="unknown",
        summary="；".join(details) or "动态证据覆盖不足。",
        explanation=(
            "依赖动态事件的规则本次未评估。"
            "未评估代表证据不足，不代表相关行为不存在，也不代表应用安全或合规。"
        ),
        reason_codes=reason_codes,
        refs=[
            _diagnostic_ref(
                "dynamic_evidence_quality",
                f"动态证据等级：{grade or '未记录'}",
            )
        ],
        limitations=["未评估不等于安全，需要在可用环境中重新采集"],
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


def _rule_network_evidence_gap(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-NETWORK-EVIDENCE-GAP"
    if context.network_evidence_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation"],
            ),
            [],
        )
    finding = _make_finding(
        rule_id=rule_id,
        title="网络侧证据覆盖不足",
        category="evidence_coverage",
        severity="info",
        confidence="low",
        finding_type="evidence_gap",
        consent_state="unknown",
        summary="本次没有可信的网络侧证据，依赖网络证据的规则未评估。",
        explanation=(
            "采集器未成功产出可信网络证据（例如未启用、启动失败或证书限制）。"
            "缺少网络观察不代表应用没有网络行为，也不代表不存在数据外发。"
        ),
        reason_codes=["network_evidence_unavailable", "observation_window_limited"],
        refs=[_diagnostic_ref("traffic_summary", "网络采集结果不可信或不可用")],
        limitations=["零请求不代表应用没有网络行为"],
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


def _rule_postconsent_observation(
    context: PrivacyRuleContext,
) -> tuple[PrivacyRuleResult, list[PrivacyFinding]]:
    rule_id = "PF-POSTCONSENT-OBSERVATION"
    if not context.dynamic_evidence_available and not context.network_evidence_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=[
                    "dynamic_evidence_unavailable",
                    "network_evidence_unavailable",
                ],
                limitations=["没有可信观察，该规则未评估"],
            ),
            [],
        )
    if not context.consent_boundary_available:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_evaluated",
                reason_codes=["consent_boundary_missing"],
                limitations=["缺少可信 Consent 时间边界，Consent 后无法判定"],
            ),
            [],
        )

    events = [
        event
        for event in context.events
        if event.is_sensitive and event.consent_state == "post_consent"
    ]
    requests = [request for request in context.requests if request.consent_state == "post_consent"]
    if not events and not requests:
        return (
            PrivacyRuleResult(
                rule_id=rule_id,
                status="not_matched",
                reason_codes=["no_matching_observation"],
            ),
            [],
        )

    confidence = calculate_finding_confidence(
        dynamic_grade=context.dynamic_grade if events else None,
        consent_state="post_consent",
        base="medium",
    )
    finding = _make_finding(
        rule_id=rule_id,
        title="Consent 后的敏感行为与网络活动观察",
        category="privacy_post_consent_activity",
        severity="low",
        confidence=confidence,
        finding_type="observed",
        consent_state="post_consent",
        summary=(
            f"Consent 之后观察到 {len(events)} 条敏感 API 调用与 {len(requests)} 条网络请求。"
        ),
        explanation=(
            "这些观察发生在 Consent 之后，作为行为基线信息记录。"
            "本条目不是风险判定，也不评价这些行为是否在授权范围之内。"
        ),
        reason_codes=["post_consent_observation_only", "observation_window_limited"],
        refs=[
            *(_event_ref(event) for event in events),
            *(_request_ref(request) for request in requests),
        ],
        limitations=["Consent 后行为是否符合授权范围需人工结合隐私政策判断"],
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
