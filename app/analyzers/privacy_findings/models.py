"""Models and constants for the explainable privacy findings engine (privacy-findings-v2)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

SCHEMA_VERSION: Literal["privacy-findings-v2"] = "privacy-findings-v2"

FINDINGS_DISCLAIMER = (
    "本结果是基于当前观察窗口和技术证据形成的风险提示，不构成法律合规结论。"
    "未观察到某项行为不代表该行为不会在其他设备、时间、账号或操作路径下发生。"
)

MAX_EVIDENCE_REFS = 20
"""Upper bound of evidence references kept per finding (truncation is reported)."""

SENSITIVE_APIS: frozenset[str] = frozenset(
    {
        "Settings.Secure.getString",
        "ClipboardManager.getPrimaryClip",
        "TelephonyManager.getDeviceId",
        "TelephonyManager.getImei",
        "TelephonyManager.getMeid",
        "TelephonyManager.getSubscriberId",
        "TelephonyManager.getSimSerialNumber",
        "Build.getSerial",
        "NetworkInterface.getHardwareAddress",
        "WifiInfo.getMacAddress",
        "LocationManager.getLastKnownLocation",
        "LocationManager.requestLocationUpdates",
        "WifiManager.getScanResults",
        "PackageManager.getInstalledPackages",
        "PackageManager.getInstalledApplications",
        "SensorManager.registerListener",
        "AudioRecord.startRecording",
        "CameraManager.openCamera",
    }
)

FindingsStatus = Literal[
    "evaluated",
    "partially_evaluated",
    "not_evaluated",
    "no_observations",
    "error",
]
FindingSeverity = Literal["high", "medium", "low", "info"]
FindingConfidence = Literal["high", "medium", "low"]
FindingType = Literal["observed", "suspected", "evidence_gap"]
ConsentState = Literal["pre_consent", "post_consent", "unknown"]
EvidenceType = Literal[
    "manifest",
    "dynamic_event",
    "network_request",
    "correlation",
    "timeline",
    "diagnostic",
]
RuleStatus = Literal["matched", "not_matched", "not_evaluated", "error"]
DynamicEvidenceGrade = Literal["A", "B", "C", "D"]

RULE_IDS: tuple[str, ...] = (
    "PF-PRECONSENT-SENSITIVE-EVENT",
    "PF-PRECONSENT-NETWORK",
    "PF-PRECONSENT-CORRELATED-ACTIVITY",
    "PF-CONSENT-STATE-UNKNOWN",
    "PF-DYNAMIC-EVIDENCE-GAP",
    "PF-NETWORK-EVIDENCE-GAP",
    "PF-POSTCONSENT-OBSERVATION",
)

SUPPORTED_REASON_CODES: frozenset[str] = frozenset(
    {
        "pre_consent_sensitive_api_observed",
        "pre_consent_network_request_observed",
        "post_consent_observation_only",
        "temporal_proximity_only",
        "no_causality_established",
        "consent_boundary_missing",
        "consent_state_unknown",
        "dynamic_evidence_unavailable",
        "dynamic_evidence_grade_insufficient",
        "network_evidence_unavailable",
        "correlation_not_available",
        "correlation_confidence_capped",
        "utc_time_fallback",
        "manifest_evidence_unavailable",
        "observation_window_limited",
        "no_matching_observation",
        "rule_execution_error",
        "evidence_refs_truncated",
    }
)

REASON_CODE_EXPLANATIONS: dict[str, str] = {
    "pre_consent_sensitive_api_observed": "在 Consent 之前观察到敏感 API 调用记录。",
    "pre_consent_network_request_observed": "在 Consent 之前观察到网络请求记录。",
    "post_consent_observation_only": "相关观察仅出现在 Consent 之后。",
    "temporal_proximity_only": "仅存在时间接近关系，未建立因果关系。",
    "no_causality_established": "证据不支持“事件触发了请求”这一结论。",
    "consent_boundary_missing": "缺少可信的 Consent 时间边界。",
    "consent_state_unknown": "部分观察的 Consent 阶段无法判定。",
    "dynamic_evidence_unavailable": "本次没有可信的动态事件证据。",
    "dynamic_evidence_grade_insufficient": "动态证据等级不足以形成确定性动态结论。",
    "network_evidence_unavailable": "本次没有可信的网络侧证据。",
    "correlation_not_available": "本次没有可用的事件—请求关联结果。",
    "correlation_confidence_capped": "关联置信度限制了本发现的置信度上限。",
    "utc_time_fallback": "时间对齐依赖墙钟时间，置信度上限为低。",
    "manifest_evidence_unavailable": "Manifest 证据不可用，相关静态判断未评估。",
    "observation_window_limited": "结论仅覆盖本次采集窗口。",
    "no_matching_observation": "在可评估证据中没有匹配到该规则的观察。",
    "rule_execution_error": "该规则执行异常，其他规则不受影响。",
    "evidence_refs_truncated": "证据引用数量过多，仅展示前若干条。",
}


def normalized_grade(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    grade = value.strip().upper()
    return grade if grade in {"A", "B", "C", "D"} else None


class PrivacyEvidenceRef(BaseModel):
    """A traceable pointer to already-redacted evidence."""

    model_config = ConfigDict(extra="forbid")

    evidence_type: EvidenceType
    evidence_id: str
    artifact: str
    label: str


class PrivacyFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    rule_id: str
    title: str
    category: str
    severity: FindingSeverity
    confidence: FindingConfidence
    finding_type: FindingType
    consent_state: ConsentState
    summary: str
    explanation: str
    reason_codes: list[str] = Field(default_factory=list)
    evidence_refs: list[PrivacyEvidenceRef] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class PrivacyRuleResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    status: RuleStatus
    reason_codes: list[str] = Field(default_factory=list)
    evidence_refs: list[PrivacyEvidenceRef] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class PrivacyFindingsSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_count: int = Field(ge=0)
    high_severity_count: int = Field(ge=0)
    medium_severity_count: int = Field(ge=0)
    low_severity_count: int = Field(ge=0)
    info_severity_count: int = Field(ge=0)
    confirmed_observation_count: int = Field(ge=0)
    suspected_risk_count: int = Field(ge=0)
    evidence_gap_count: int = Field(ge=0)
    matched_rule_count: int = Field(ge=0)
    not_matched_rule_count: int = Field(ge=0)
    not_evaluated_rule_count: int = Field(ge=0)
    error_rule_count: int = Field(ge=0)


class PrivacyFindings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["privacy-findings-v2"] = SCHEMA_VERSION
    status: FindingsStatus
    disclaimer: str = FINDINGS_DISCLAIMER
    findings: list[PrivacyFinding] = Field(default_factory=list)
    rule_results: list[PrivacyRuleResult] = Field(default_factory=list)
    summary: PrivacyFindingsSummary
    limitations: list[str] = Field(default_factory=list)


class DynamicEventEvidence(BaseModel):
    """Safe dynamic-event projection; raw Hook parameters are excluded."""

    model_config = ConfigDict(extra="ignore")

    event_id: str
    event_type: str = "dynamic_event"
    api: str | None = None
    identifier_type: str | None = None
    category: str | None = None
    consent_state: ConsentState = "unknown"
    timestamp_utc: str | None = Field(
        default=None,
        validation_alias=AliasChoices("timestamp_utc", "timestamp"),
    )
    timing_reliable: bool = True

    @property
    def is_sensitive(self) -> bool:
        return self.api in SENSITIVE_APIS


class NetworkRequestEvidence(BaseModel):
    """Safe request metadata only; bodies, headers and query values are absent."""

    model_config = ConfigDict(extra="ignore")

    request_id: str = Field(validation_alias=AliasChoices("request_id", "flow_id"))
    host: str = Field(
        default="unknown",
        validation_alias=AliasChoices("host", "hostname", "request_host"),
    )
    method: str = Field(
        default="HTTP",
        validation_alias=AliasChoices("method", "request_method"),
    )
    path: str | None = None
    timestamp_utc: str | None = Field(
        default=None,
        validation_alias=AliasChoices("timestamp_utc", "timestamp"),
    )
    consent_state: ConsentState = "unknown"


class CorrelationEvidence(BaseModel):
    """Safe correlation-v1 projection."""

    model_config = ConfigDict(extra="ignore")

    correlation_id: str
    dynamic_event_id: str = ""
    network_request_id: str = ""
    event_type: str = "dynamic_event"
    request_host: str = "unknown"
    request_method: str = "HTTP"
    delta_ms: int = 0
    consent_state: ConsentState = "unknown"
    confidence: FindingConfidence = "low"
    reason_codes: list[str] = Field(default_factory=list)


class PrivacyRuleContext(BaseModel):
    """Read-only, already-redacted inputs shared by every rule."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    events: list[DynamicEventEvidence] = Field(default_factory=list)
    requests: list[NetworkRequestEvidence] = Field(default_factory=list)
    correlations: list[CorrelationEvidence] = Field(default_factory=list)
    correlation_status: str | None = None
    dynamic_evidence_available: bool = False
    network_evidence_available: bool = False
    consent_boundary_available: bool = False
    dynamic_grade: str | None = None
    manifest_status: str | None = None

    @property
    def dynamic_conclusions_allowed(self) -> bool:
        return self.dynamic_evidence_available and normalized_grade(self.dynamic_grade) in {
            "A",
            "B",
            "C",
        }
