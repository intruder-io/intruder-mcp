from typing import List, Optional, Dict, Any, Union
from pydantic import BaseModel, Field, HttpUrl
from datetime import datetime, date
from enum import StrEnum

class ExploitLikelihoodEnum(StrEnum):
    RARE = "rare"
    UNLIKELY = "unlikely"
    LIKELY = "likely"
    VERY_LIKELY = "very_likely"
    KNOWN = "known"
    UNKNOWN = "unknown"

class ScanStatusField(StrEnum):
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    CANCELLED_NO_ACTIVE_TARGETS = "cancelled_no_active_targets"
    CANCELLED_NO_VALID_TARGETS = "cancelled_no_valid_targets"
    ANALYSING_RESULTS = "analysing_results"

class ScanTypeEnum(StrEnum):
    ASSESSMENT_SCHEDULE = "assessment_schedule"
    NEW_SERVICE = "new_service"
    CLOUDBOT_NEW_TARGET = "cloudbot_new_target"
    RAPID_REMEDIATION = "rapid_remediation"
    ADVISORY = "advisory"
    CLOUD_SECURITY = "cloud_security"
    CONTAINER_IMAGE = "container_image"

class SchedulePeriodEnum(StrEnum):
    MONTHLY = "monthly"
    DAILY = "daily"
    ONE_OFF = "one_off"
    WEEKLY = "weekly"
    QUARTERLY = "quarterly"

class ScanFrequencyEnum(StrEnum):
    MONTHLY = "monthly"
    DAILY = "daily"
    WEEKLY = "weekly"
    QUARTERLY = "quarterly"

class TypeEnum(StrEnum):
    HTTP_HEADER = "http_header"
    SESSION_COOKIE = "session_cookie"
    HTTP = "http"
    FORM = "form"
    RECORDED = "recorded"
    UNAUTHENTICATED = "unauthenticated"
    OAUTH_CLIENT_CREDENTIALS = "oauth_client_credentials"

class TargetStatusEnum(StrEnum):
    LIVE = "live"
    LICENSE_EXCEEDED = "license_exceeded"
    UNSCANNED = "unscanned"
    UNRESPONSIVE = "unresponsive"
    AGENT_UNINSTALLED = "agent_uninstalled"

class LicenseTypeEnum(StrEnum):
    # Ignore the swagger file here - it incorrectly defines this as an int
    INFRASTRUCTURE = "infrastructure"
    APPLICATION = "application"

class TargetAuthenticationGenericJSONField(BaseModel):
    name: str
    value: str

class PluginDetail(BaseModel):
    cve: Optional[List[Any]] = None
    cvss_base_score: Optional[str] = None
    cvss3_base_score: Optional[str] = None
    name: str

class Tags(BaseModel):
    name: str

class TagsRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=40)

class TargetAuthentications(BaseModel):
    id: int
    url: str
    type: TypeEnum
    name: Optional[str] = None
    logout_url: Optional[str] = None
    logged_in_indicator: Optional[str] = None
    csrf_token_field: Optional[str] = None
    login_form_url: Optional[str] = None
    login_url: Optional[str] = None
    password_field: Optional[str] = None
    realm: Optional[str] = None
    username_field: Optional[str] = None
    enabled: Optional[bool] = None
    is_ajax_spider_enabled: Optional[bool] = None
    recorded_login_file: Optional[HttpUrl] = None

class TargetAuthenticationsRequest(BaseModel):
    url: str = Field(..., min_length=1)
    type: TypeEnum
    name: Optional[str] = None
    logout_url: Optional[str] = None
    logged_in_indicator: Optional[str] = None
    csrf_token_field: Optional[str] = None
    login_form_url: Optional[str] = None
    login_url: Optional[str] = None
    password_field: Optional[str] = None
    realm: Optional[str] = None
    username_field: Optional[str] = None
    enabled: Optional[bool] = None
    is_ajax_spider_enabled: Optional[bool] = None
    recorded_login_file: Optional[bytes] = None
    additional_parameters: Optional[List[TargetAuthenticationGenericJSONField]] = None
    cookies: Optional[List[TargetAuthenticationGenericJSONField]] = None
    headers: Optional[List[TargetAuthenticationGenericJSONField]] = None
    password: Optional[str] = Field(None, min_length=1)
    username: Optional[str] = Field(None, min_length=1)

class Target(BaseModel):
    id: int
    address: str
    has_api_schemas: bool
    has_authentications: bool
    license_type: Optional[LicenseTypeEnum] = None
    tags: Optional[List[Optional[str]]] = None
    target_status: TargetStatusEnum
    ip_address: Optional[str] = None
    hostnames: Optional[List[str]] = None

class NetworkService(BaseModel):
    id: int
    target_id: int
    port: int
    protocol: str
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    http_title: Optional[str] = None
    ssl_cert_expiry_date: Optional[datetime] = None
    waf_provider: Optional[str] = None
    first_observed_at: Optional[datetime] = None
    last_observed_at: Optional[datetime] = None

class TargetCreateRequest(BaseModel):
    address: str
    tags: Optional[List[str]] = Field(None, min_items=1, max_length=40)
    target_authentication: Optional[TargetAuthenticationsRequest] = None

class Scan(BaseModel):
    id: int
    status: ScanStatusField
    created_at: datetime
    target_addresses: Optional[List[str]] = None
    scan_type: ScanTypeEnum
    schedule_period: SchedulePeriodEnum
    start_time: Optional[datetime] = None
    completed_time: Optional[datetime] = None

class ScanList(BaseModel):
    id: int
    status: ScanStatusField
    created_at: datetime
    scan_type: ScanTypeEnum
    schedule_period: Optional[SchedulePeriodEnum] = None
    name: Optional[str] = None

class ScanRequest(BaseModel):
    target_addresses: Optional[List[str]] = None
    tag_names: Optional[List[str]] = Field(None, min_items=1)

class ScannerOutputList(BaseModel):
    id: int
    plugin: PluginDetail
    scanner_output: Optional[List[Any]] = None

class Issue(BaseModel):
    id: int
    severity: str
    title: str
    description: str
    remediation: str
    snoozed: Optional[bool] = None
    snooze_reason: Optional[str] = None
    snooze_until: Optional[date] = None
    occurrences: Optional[HttpUrl] = None
    exploit_likelihood: Union[ExploitLikelihoodEnum, None]
    cvss_score: Optional[float] = None
    vulnerability_category: Optional[str] = None
    first_seen_at: Optional[datetime] = None

class Occurrence(BaseModel):
    id: int
    target: str
    port: Optional[Union[str, int]] = None
    protocol: str
    extra_info: Optional[Dict[str, str]] = None
    age: str
    snoozed: Optional[bool] = None
    snooze_reason: Optional[str] = None
    snooze_until: Optional[date] = None
    snooze_details: Optional[str] = None
    exploit_likelihood: Union[ExploitLikelihoodEnum, None]
    cvss_score: Optional[float] = None
    first_seen_at: Optional[datetime] = None
    cves: Optional[List[str]] = None

class FixedOccurrence(BaseModel):
    id: int
    title: str
    severity: Optional[str] = None
    affected_host: str
    affected_port: Optional[int] = None
    first_seen_at: Optional[datetime] = None
    remediated_at: datetime

class Licenses(BaseModel):
    total_infrastructure_licenses: int
    available_infrastructure_licenses: int
    consumed_infrastructure_licenses: int
    total_application_licenses: int
    available_application_licenses: int
    consumed_application_licenses: int

class Health(BaseModel):
    status: str = Field(..., description="API health status")
    authenticated_as: str = Field(..., format="email")

class APISchemas(BaseModel):
    id: int
    base_url: HttpUrl
    name: str
    target_authentication_id: Optional[int] = None

class APISchemasRequest(BaseModel):
    base_url: HttpUrl = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    target_authentication_id: Optional[int] = None
    file: bytes

class PatchedAPISchemasRequest(BaseModel):
    base_url: Optional[HttpUrl] = Field(None, min_length=1)
    name: Optional[str] = Field(None, min_length=1)
    target_authentication_id: Optional[int] = None
    file: Optional[bytes] = None

class PatchedTargetAuthenticationsRequest(BaseModel):
    url: Optional[str] = Field(None, min_length=1)
    type: Optional[TypeEnum] = None
    name: Optional[str] = None
    logout_url: Optional[str] = None
    logged_in_indicator: Optional[str] = None
    csrf_token_field: Optional[str] = None
    login_form_url: Optional[str] = None
    login_url: Optional[str] = None
    password_field: Optional[str] = None
    realm: Optional[str] = None
    username_field: Optional[str] = None
    enabled: Optional[bool] = None
    is_ajax_spider_enabled: Optional[bool] = None
    recorded_login_file: Optional[bytes] = None
    additional_parameters: Optional[List[TargetAuthenticationGenericJSONField]] = None
    cookies: Optional[List[TargetAuthenticationGenericJSONField]] = None
    headers: Optional[List[TargetAuthenticationGenericJSONField]] = None
    password: Optional[str] = Field(None, min_length=1)
    username: Optional[str] = Field(None, min_length=1)

# Paginated response models
class PaginatedResponse(BaseModel):
    count: int
    next: Optional[HttpUrl] = None
    previous: Optional[HttpUrl] = None

class PaginatedIssueList(PaginatedResponse):
    results: List[Issue]

class PaginatedOccurrenceList(PaginatedResponse):
    results: List[Occurrence]

class PaginatedFixedOccurrenceList(PaginatedResponse):
    results: List[FixedOccurrence]

class PaginatedScanListList(PaginatedResponse):
    results: List[ScanList]

class PaginatedScannerOutputListList(PaginatedResponse):
    results: List[ScannerOutputList]

class PaginatedTagsList(PaginatedResponse):
    results: List[Tags]

class PaginatedTargetAuthenticationsList(PaginatedResponse):
    results: List[TargetAuthentications]

class PaginatedTargetList(PaginatedResponse):
    results: List[Target]

class PaginatedLicensesList(PaginatedResponse):
    results: List[Licenses]

class PaginatedNetworkServiceList(PaginatedResponse):
    results: List[NetworkService]

class AiPentest(BaseModel):
    id: str
    status: str
    url: str
    application_name: Optional[str] = None
    environment: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None
    canceled_at: Optional[datetime] = None
    retest_status: Optional[str] = None
    release_test_status: Optional[str] = None

class AiPentestFindingLocation(BaseModel):
    file: Optional[str] = None
    lines: Optional[List[str]] = None

class AiPentestFinding(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    impact: str
    likelihood: str
    overview: str
    evidence: str
    technical_details: str
    remediation: str
    retest_summary: Optional[str] = None
    location: Optional[AiPentestFindingLocation] = None
    first_seen_at: Optional[datetime] = None
    first_seen_in: Optional[str] = None

class PaginatedAiPentestList(PaginatedResponse):
    results: List[AiPentest]

class PaginatedAiPentestFindingList(PaginatedResponse):
    results: List[AiPentestFinding]

class AiPentestPreflightError(BaseModel):
    code: str
    detail: Dict[str, Any] = {}

class AiPentestRun(BaseModel):
    id: str
    type: str
    status: str
    created_at: datetime
    preflight_errors: List[AiPentestPreflightError] = []

class PaginatedAiPentestRunList(PaginatedResponse):
    results: List[AiPentestRun]

class OccurrencesSnoozeReasonEnum(StrEnum):
    ACCEPT_RISK = "ACCEPT_RISK"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    MITIGATING_CONTROLS = "MITIGATING_CONTROLS"

class AssessmentScheduleList(BaseModel):
    id: int
    name: str
    schedule_period: SchedulePeriodEnum
    first_scan_time: Optional[datetime] = None
    next_scan_date: datetime
    status: str
    throttled: bool
    web_ports_only: bool
    latest_scan_id: Optional[int] = None
    latest_scan_status: Optional[str] = None
    last_scan_start_time: Optional[datetime] = None
    last_scan_end_time: Optional[datetime] = None
    targets: List[int] = []
    target_tags: List[str] = []
    upload_to_drata: bool
    upload_to_vanta: bool

class AssessmentScheduleListResponse(BaseModel):
    count: int
    results: List[AssessmentScheduleList]

class AssessmentScheduleCreateUpdateRequest(BaseModel):
    name: str = Field(..., min_length=1)
    first_scan_time: datetime
    scan_frequency: ScanFrequencyEnum
    tags: Optional[List[str]] = None
    targets: Optional[List[int]] = None
    throttled: Optional[bool] = None
    web_ports_only: Optional[bool] = None
    upload_to_drata: Optional[bool] = None
    upload_to_vanta: Optional[bool] = None

class PatchedAssessmentScheduleCreateUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1)
    first_scan_time: Optional[datetime] = None
    scan_frequency: Optional[ScanFrequencyEnum] = None
    tags: Optional[List[str]] = None
    targets: Optional[List[int]] = None
    throttled: Optional[bool] = None
    web_ports_only: Optional[bool] = None
    upload_to_drata: Optional[bool] = None
    upload_to_vanta: Optional[bool] = None

class SnoozeOccurrenceRequest(BaseModel):
    details: Optional[str] = None
    duration: Optional[int] = None
    duration_type: Optional[str] = None  # Should match DurationTypeEnum if defined
    reason: OccurrencesSnoozeReasonEnum 