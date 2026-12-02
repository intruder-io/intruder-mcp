from typing import List, Optional, Dict, Any, Generator
import httpx
import os
import re
import json
from datetime import datetime
from .enums import (
    Health, Issue, Occurrence, Licenses, Scan, ScanList, ScanRequest, Target, TargetCreateRequest,
    TargetAuthentications, TargetAuthenticationsRequest, Tags, TagsRequest, APISchemas, APISchemasRequest,
    PatchedAPISchemasRequest, PatchedTargetAuthenticationsRequest, PaginatedIssueList, PaginatedOccurrenceList,
    PaginatedScanListList, PaginatedScannerOutputListList, PaginatedTagsList, PaginatedTargetAuthenticationsList,
    PaginatedTargetList, PaginatedLicensesList, ScannerOutputList, SnoozeOccurrenceRequest,
    OccurrencesSnoozeReasonEnum, AssessmentScheduleList, AssessmentScheduleListResponse,
    AssessmentScheduleCreateUpdateRequest, PatchedAssessmentScheduleCreateUpdateRequest, ScanFrequencyEnum,
    PaginatedNetworkServiceList, AiPentest, AiPentestRun, PaginatedAiPentestList,
    PaginatedAiPentestFindingList, PaginatedAiPentestRunList, PaginatedFixedOccurrenceList
)


# The API reads list filters as one comma-separated value; sent as repeated parameters, only the last is applied.
def _csv(values: List[Any]) -> str:
    return ",".join(str(value) for value in values)


def _raise_on_error(response: httpx.Response) -> None:
    # Surface HTTP errors instead of a JSON decode error on HTML error pages,
    # and include the API's JSON error body so callers see why it failed.
    if not response.is_error:
        return
    response.read()  # body isn't read yet when a response hook runs in httpx 0.28
    message = f"{response.status_code} {response.reason_phrase}"
    if response.headers.get("content-type", "").startswith("application/json"):
        message += f": {response.text[:500]}"
    raise httpx.HTTPStatusError(message, request=response.request, response=response)


# IDs are interpolated into URL paths, and httpx resolves ".." segments, so anything that isn't a
# public ID (e.g. "../../scans/123" planted in a finding's evidence) could reach a different endpoint.
def _public_id(value: str, prefix: str) -> str:
    if not re.fullmatch(rf"{prefix}_[A-Za-z0-9]+", value):
        raise ValueError(f"Invalid ID {value!r}: expected an ID starting with {prefix}_")
    return value


class IntruderAPI:
    def __init__(self, api_key: str):
        self.base_url = "https://api.intruder.io/v1"
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "Intruder-MCP/1.0"
        }
        self.client = httpx.Client(
            headers=self.headers,
            # starting and cancelling AI pentest runs wait on the scanner, which can take longer than httpx's 5s default
            timeout=60,
            event_hooks={"response": [_raise_on_error]},
        )

    def get_health(self) -> Health:
        return Health(**self.client.get(f"{self.base_url}/health/").json())

    def list_issues(self, severity: Optional[str] = None, snoozed: Optional[bool] = None,
                   issue_ids: Optional[List[int]] = None, tag_names: Optional[List[str]] = None,
                   target_addresses: Optional[List[str]] = None, exploit_likelihood: Optional[str] = None,
                   since: Optional[datetime] = None, limit: Optional[int] = None,
                   offset: Optional[int] = None) -> PaginatedIssueList:
        params = {}
        if severity:
            params["severity"] = severity
        if snoozed is not None:
            params["snoozed"] = snoozed
        if issue_ids:
            params["issue_ids"] = _csv(issue_ids)
        if tag_names:
            params["tag_names"] = _csv(tag_names)
        if target_addresses:
            params["target_addresses"] = _csv(target_addresses)
        if exploit_likelihood:
            params["exploit_likelihood"] = exploit_likelihood
        if since:
            params["since"] = since.isoformat()
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedIssueList(**self.client.get(f"{self.base_url}/issues/", params=params).json())

    def list_issues_all(self, severity: Optional[str] = None, snoozed: Optional[bool] = None,
                       issue_ids: Optional[List[int]] = None, tag_names: Optional[List[str]] = None,
                       target_addresses: Optional[List[str]] = None, exploit_likelihood: Optional[str] = None,
                       since: Optional[datetime] = None) -> Generator[Issue, None, None]:
        offset = 0
        while True:
            response = self.list_issues(severity=severity, snoozed=snoozed, issue_ids=issue_ids,
                                      tag_names=tag_names, target_addresses=target_addresses,
                                      exploit_likelihood=exploit_likelihood, since=since,
                                      limit=100, offset=offset)
            for issue in response.results:
                yield issue
            if not response.next:
                break
            offset += len(response.results)

    def get_issue_occurrences(self, issue_id: int, snoozed: Optional[bool] = None,
                             tag_names: Optional[List[str]] = None,
                             target_addresses: Optional[List[str]] = None,
                             since: Optional[datetime] = None,
                             limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedOccurrenceList:
        params = {}
        if snoozed is not None:
            params["snoozed"] = snoozed
        if tag_names:
            params["tag_names"] = _csv(tag_names)
        if target_addresses:
            params["target_addresses"] = _csv(target_addresses)
        if since:
            params["since"] = since.isoformat()
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedOccurrenceList(**self.client.get(f"{self.base_url}/issues/{issue_id}/occurrences/", params=params).json())

    def get_issue_occurrences_all(self, issue_id: int, snoozed: Optional[bool] = None,
                                 tag_names: Optional[List[str]] = None,
                                 target_addresses: Optional[List[str]] = None,
                                 since: Optional[datetime] = None) -> Generator[Occurrence, None, None]:
        offset = 0
        while True:
            response = self.get_issue_occurrences(issue_id, snoozed=snoozed, tag_names=tag_names,
                                                target_addresses=target_addresses, since=since,
                                                limit=100, offset=offset)
            for occurrence in response.results:
                yield occurrence
            if not response.next:
                break
            offset += len(response.results)

    def get_scanner_output(self, issue_id: int, occurrence_id: int,
                          limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedScannerOutputListList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedScannerOutputListList(**self.client.get(f"{self.base_url}/issues/{issue_id}/occurrences/{occurrence_id}/scanner_output/", params=params).json())

    def get_scanner_output_all(self, issue_id: int, occurrence_id: int) -> Generator[ScannerOutputList, None, None]:
        offset = 0
        while True:
            response = self.get_scanner_output(issue_id, occurrence_id, limit=100, offset=offset)
            for output in response.results:
                yield output
            if not response.next:
                break
            offset += len(response.results)

    def list_licenses(self, limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedLicensesList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedLicensesList(**self.client.get(f"{self.base_url}/licenses/", params=params).json())

    def list_licenses_all(self) -> Generator[Licenses, None, None]:
        offset = 0
        while True:
            response = self.list_licenses(limit=100, offset=offset)
            for license in response.results:
                yield license
            if not response.next:
                break
            offset += len(response.results)

    def list_scans(self, scan_type: Optional[str] = None, schedule_period: Optional[str] = None,
                  status: Optional[str] = None, tag_names: Optional[List[str]] = None,
                  limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedScanListList:
        params = {}
        if scan_type:
            params["scan_type"] = scan_type
        if schedule_period:
            params["schedule_period"] = schedule_period
        if status:
            params["status"] = status
        if tag_names:
            params["tag_names"] = _csv(tag_names)
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedScanListList(**self.client.get(f"{self.base_url}/scans/", params=params).json())

    def list_scans_all(self, scan_type: Optional[str] = None, schedule_period: Optional[str] = None,
                      status: Optional[str] = None,
                      tag_names: Optional[List[str]] = None) -> Generator[ScanList, None, None]:
        offset = 0
        while True:
            response = self.list_scans(scan_type=scan_type, schedule_period=schedule_period,
                                     status=status, tag_names=tag_names, limit=100, offset=offset)
            for scan in response.results:
                yield scan
            if not response.next:
                break
            offset += len(response.results)

    def list_fixed_occurrences(self, remediated_after: Optional[datetime] = None,
                               remediated_before: Optional[datetime] = None,
                               target_addresses: Optional[List[str]] = None,
                               tag_names: Optional[List[str]] = None, severity: Optional[str] = None,
                               limit: Optional[int] = None,
                               offset: Optional[int] = None) -> PaginatedFixedOccurrenceList:
        params = {}
        if remediated_after:
            params["remediated_after"] = remediated_after.isoformat()
        if remediated_before:
            params["remediated_before"] = remediated_before.isoformat()
        if target_addresses:
            params["target_addresses"] = _csv(target_addresses)
        if tag_names:
            params["tag_names"] = _csv(tag_names)
        if severity:
            params["severity"] = severity
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedFixedOccurrenceList(**self.client.get(f"{self.base_url}/occurrences/fixed/", params=params).json())

    def list_targets(self, address: Optional[str] = None, target_status: Optional[str] = None,
                    limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedTargetList:
        params = {}
        if address:
            params["address"] = address
        if target_status:
            params["target_status"] = target_status
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedTargetList(**self.client.get(f"{self.base_url}/targets/", params=params).json())

    def list_network_services(self, target_ids: Optional[List[int]] = None, tag_names: Optional[List[str]] = None,
                              ports: Optional[List[int]] = None, protocols: Optional[List[str]] = None,
                              names: Optional[List[str]] = None, ssl_cert_expiry_after: Optional[datetime] = None,
                              ssl_cert_expiry_before: Optional[datetime] = None, search: Optional[str] = None,
                              limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedNetworkServiceList:
        params = {}
        for key, values in (("target_ids", target_ids), ("tag_names", tag_names), ("ports", ports),
                            ("protocols", protocols), ("names", names)):
            if values:
                params[key] = ",".join(str(value) for value in values)
        if ssl_cert_expiry_after:
            params["ssl_cert_expiry_after"] = ssl_cert_expiry_after.isoformat()
        if ssl_cert_expiry_before:
            params["ssl_cert_expiry_before"] = ssl_cert_expiry_before.isoformat()
        if search:
            params["search"] = search
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedNetworkServiceList(**self.client.get(f"{self.base_url}/attack-surface/services/", params=params).json())

    def list_targets_all(self, address: Optional[str] = None, target_status: Optional[str] = None) -> Generator[Target, None, None]:
        offset = 0
        while True:
            response = self.list_targets(address=address, target_status=target_status,
                                       limit=100, offset=offset)
            for target in response.results:
                yield target
            if not response.next:
                break
            offset += len(response.results)

    def list_tags(self, limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedTagsList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedTagsList(**self.client.get(f"{self.base_url}/tags/", params=params).json())

    def list_tags_all(self) -> Generator[Tags, None, None]:
        offset = 0
        while True:
            response = self.list_tags(limit=100, offset=offset)
            for tag in response.results:
                yield tag
            if not response.next:
                break
            offset += len(response.results)

    def list_ai_pentests(self, limit: Optional[int] = None, offset: Optional[int] = None) -> PaginatedAiPentestList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedAiPentestList(**self.client.get(f"{self.base_url}/ai-pentests/", params=params).json())

    def list_ai_pentests_all(self) -> Generator[AiPentest, None, None]:
        offset = 0
        while True:
            response = self.list_ai_pentests(limit=100, offset=offset)
            for ai_pentest in response.results:
                yield ai_pentest
            if not response.next:
                break
            offset += len(response.results)

    def get_ai_pentest(self, ai_pentest_id: str) -> AiPentest:
        return AiPentest(**self.client.get(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/").json())

    def list_ai_pentest_findings(self, ai_pentest_id: str, statuses: Optional[List[str]] = None,
                                 run_id: Optional[str] = None,
                                 limit: Optional[int] = None,
                                 offset: Optional[int] = None) -> PaginatedAiPentestFindingList:
        params = {}
        if statuses:
            params["statuses"] = ",".join(statuses)
        if run_id:
            params["run_id"] = run_id
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedAiPentestFindingList(
            **self.client.get(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/findings/", params=params).json()
        )

    def start_ai_pentest_release_test(self, ai_pentest_id: str) -> AiPentestRun:
        return AiPentestRun(**self.client.post(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/release-tests/").json())

    def start_ai_pentest_retest(self, ai_pentest_id: str, finding_ids: List[str]) -> AiPentestRun:
        return AiPentestRun(**self.client.post(
            f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/retests/", json={"finding_ids": finding_ids}
        ).json())

    def cancel_ai_pentest_run(self, ai_pentest_id: str, run_id: str) -> AiPentestRun:
        return AiPentestRun(**self.client.post(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/runs/{_public_id(run_id, 'aipr')}/cancel/").json())

    def list_ai_pentest_runs(self, ai_pentest_id: str, limit: Optional[int] = None,
                             offset: Optional[int] = None) -> PaginatedAiPentestRunList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedAiPentestRunList(
            **self.client.get(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/runs/", params=params).json()
        )

    def list_ai_pentest_runs_all(self, ai_pentest_id: str) -> Generator[AiPentestRun, None, None]:
        offset = 0
        while True:
            response = self.list_ai_pentest_runs(ai_pentest_id, limit=100, offset=offset)
            for run in response.results:
                yield run
            if not response.next:
                break
            offset += len(response.results)

    def get_ai_pentest_run(self, ai_pentest_id: str, run_id: str) -> AiPentestRun:
        return AiPentestRun(**self.client.get(f"{self.base_url}/ai-pentests/{_public_id(ai_pentest_id, 'aip')}/runs/{_public_id(run_id, 'aipr')}/").json())

    def create_scan(self, target_addresses: Optional[List[str]] = None,
                   tag_names: Optional[List[str]] = None) -> Scan:
        data = ScanRequest(target_addresses=target_addresses, tag_names=tag_names)
        return Scan(**self.client.post(f"{self.base_url}/scans/", json=data.dict(exclude_none=True)).json())

    def get_scan(self, scan_id: int) -> Scan:
        return Scan(**self.client.get(f"{self.base_url}/scans/{scan_id}/").json())

    def cancel_scan(self, scan_id: int) -> str:
        return self.client.post(f"{self.base_url}/scans/{scan_id}/cancel/").text

    def create_target(self, address: str, tags: Optional[List[str]] = None) -> Target:
        data = TargetCreateRequest(address=address, tags=tags)
        return Target(**self.client.post(f"{self.base_url}/targets/", json=data.dict(exclude_none=True)).json())

    def delete_target(self, target_id: str) -> None:
        self.client.delete(f"{self.base_url}/targets/{target_id}/")

    def bulk_create_targets(self, targets: List[Dict[str, str]]) -> List[Target]:
        # Get list of existing target addresses
        existing_targets = list(self.list_targets_all())
        existing_addresses = {target.address for target in existing_targets}
        
        # Filter out targets that already exist
        new_targets = [target for target in targets if target['address'] not in existing_addresses]
        
        if not new_targets:
            return [target for target in existing_targets if target.address in {t['address'] for t in targets}]
            
        response = self.client.post(f"{self.base_url}/targets/bulk/", json=new_targets)
        created_targets = [Target(**target) for target in response.json()]
        
        # Combine newly created targets with existing ones
        return created_targets + [target for target in existing_targets if target.address in {t['address'] for t in targets}]

    def list_target_api_schemas(self, target_id: int, limit: Optional[int] = None, 
                              offset: Optional[int] = None) -> PaginatedTagsList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedTagsList(**self.client.get(f"{self.base_url}/targets/{target_id}/api_schemas/", params=params).json())

    def list_target_api_schemas_all(self, target_id: int) -> Generator[Tags, None, None]:
        offset = 0
        while True:
            response = self.list_target_api_schemas(target_id, limit=100, offset=offset)
            for schema in response.results:
                yield schema
            if not response.next:
                break
            offset += len(response.results)

    def create_target_api_schema(self, target_id: int, base_url: str, name: str, 
                               file: bytes, target_authentication_id: Optional[int] = None) -> APISchemas:
        data = APISchemasRequest(base_url=base_url, name=name, target_authentication_id=target_authentication_id, file=file)
        return APISchemas(**self.client.post(f"{self.base_url}/targets/{target_id}/api_schemas/", 
                              files={"file": file}, data=data.dict(exclude_none=True)).json())

    def update_target_api_schema(self, target_id: int, schema_id: int, 
                               base_url: Optional[str] = None, name: Optional[str] = None,
                               file: Optional[bytes] = None, 
                               target_authentication_id: Optional[int] = None) -> APISchemas:
        data = PatchedAPISchemasRequest(base_url=base_url, name=name, target_authentication_id=target_authentication_id, file=file)
        files = {"file": file} if file else None
        return APISchemas(**self.client.patch(f"{self.base_url}/targets/{target_id}/api_schemas/{schema_id}/", 
                               files=files, data=data.dict(exclude_none=True)).json())

    def delete_target_api_schema(self, target_id: int, schema_id: int) -> None:
        self.client.delete(f"{self.base_url}/targets/{target_id}/api_schemas/{schema_id}/")

    def list_target_authentications(self, target_id: int, limit: Optional[int] = None, 
                                  offset: Optional[int] = None) -> PaginatedTargetAuthenticationsList:
        params = {}
        if limit:
            params["limit"] = limit
        if offset:
            params["offset"] = offset
        return PaginatedTargetAuthenticationsList(**self.client.get(f"{self.base_url}/targets/{target_id}/authentications/", params=params).json())

    def list_target_authentications_all(self, target_id: int) -> Generator[TargetAuthentications, None, None]:
        offset = 0
        while True:
            response = self.list_target_authentications(target_id, limit=100, offset=offset)
            for auth in response.results:
                yield auth
            if not response.next:
                break
            offset += len(response.results)

    def create_target_authentication(self, target_id: int, auth_type: str, url: str, 
                                   **kwargs: Any) -> TargetAuthentications:
        data = TargetAuthenticationsRequest(type=auth_type, url=url, **kwargs)
        return TargetAuthentications(**self.client.post(f"{self.base_url}/targets/{target_id}/authentications/", json=data.dict(exclude_none=True)).json())

    def update_target_authentication(self, target_id: int, auth_id: int, **kwargs: Any) -> TargetAuthentications:
        data = PatchedTargetAuthenticationsRequest(**kwargs)
        return TargetAuthentications(**self.client.patch(f"{self.base_url}/targets/{target_id}/authentications/{auth_id}/", 
                               json=data.dict(exclude_none=True)).json())

    def delete_target_authentication(self, target_id: int, auth_id: int) -> None:
        self.client.delete(f"{self.base_url}/targets/{target_id}/authentications/{auth_id}/")

    def create_target_tag(self, target_id: int, name: str) -> Tags:
        data = TagsRequest(name=name)
        return Tags(**self.client.post(f"{self.base_url}/targets/{target_id}/tags/", json=data.dict()).json())

    def delete_target_tag(self, target_id: int, tag_name: str) -> None:
        self.client.delete(f"{self.base_url}/targets/{target_id}/tags/{tag_name}/")

    def list_scan_schedules(self) -> AssessmentScheduleListResponse:
        return AssessmentScheduleListResponse(**self.client.get(f"{self.base_url}/scans/schedules/").json())

    def create_scan_schedule(self, name: str, first_scan_time: datetime, scan_frequency: ScanFrequencyEnum,
                            tags: Optional[List[str]] = None, targets: Optional[List[int]] = None,
                            throttled: Optional[bool] = None, web_ports_only: Optional[bool] = None,
                            upload_to_drata: Optional[bool] = None, upload_to_vanta: Optional[bool] = None) -> dict:
        data = AssessmentScheduleCreateUpdateRequest(
            name=name, first_scan_time=first_scan_time, scan_frequency=scan_frequency,
            tags=tags, targets=targets, throttled=throttled, web_ports_only=web_ports_only,
            upload_to_drata=upload_to_drata, upload_to_vanta=upload_to_vanta,
        )
        return self.client.post(f"{self.base_url}/scans/schedules/",
                                json=data.model_dump(mode="json", exclude_none=True)).json()

    def update_scan_schedule(self, schedule_id: int, name: Optional[str] = None,
                            first_scan_time: Optional[datetime] = None,
                            scan_frequency: Optional[ScanFrequencyEnum] = None,
                            tags: Optional[List[str]] = None, targets: Optional[List[int]] = None,
                            throttled: Optional[bool] = None, web_ports_only: Optional[bool] = None,
                            upload_to_drata: Optional[bool] = None, upload_to_vanta: Optional[bool] = None) -> dict:
        data = PatchedAssessmentScheduleCreateUpdateRequest(
            name=name, first_scan_time=first_scan_time, scan_frequency=scan_frequency,
            tags=tags, targets=targets, throttled=throttled, web_ports_only=web_ports_only,
            upload_to_drata=upload_to_drata, upload_to_vanta=upload_to_vanta,
        )
        return self.client.patch(f"{self.base_url}/scans/schedules/{schedule_id}/",
                                 json=data.model_dump(mode="json", exclude_none=True)).json()

    def delete_scan_schedule(self, schedule_id: int) -> None:
        self.client.delete(f"{self.base_url}/scans/schedules/{schedule_id}/")

    def snooze_occurrence(self, issue_id: int, occurrence_id: int, reason: OccurrencesSnoozeReasonEnum, details: Optional[str] = None, duration: Optional[int] = None, duration_type: Optional[str] = None) -> dict:
        data = SnoozeOccurrenceRequest(details=details, duration=duration, duration_type=duration_type, reason=reason)
        return self.client.post(f"{self.base_url}/issues/{issue_id}/occurrences/{occurrence_id}/snooze/", json=data.dict(exclude_none=True)).json()
