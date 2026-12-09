from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


def now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class Dependency:
    dependency_id: str
    original_package_name: str | None
    original_version: str | None
    normalized_package_name: str | None = None
    normalized_version: str | None = None
    ecosystem: str = "PyPI"
    purl: str | None = None
    status: str = "INCONCLUSIVE"
    scan_status: str = "NOT_SCANNED"
    enrichment_status: str = "NOT_REQUESTED"
    vulnerability_count: int = 0
    highest_severity: str = "UNKNOWN"
    highest_cvss_score: float | None = None
    highest_epss_score: float | None = None
    kev_count: int = 0
    remediation_priority: str = "UNASSESSED"
    recommended_fixed_version: str | None = None
    vulnerabilities: list["Vulnerability"] = field(default_factory=list)
    sources: dict[str, Any] = field(default_factory=dict)
    public_metadata: dict[str, Any] | None = None
    errors: list[str] = field(default_factory=list)
    scanned_at: str | None = None


@dataclass
class Vulnerability:
    vulnerability_id: str
    cve_id: str | None
    ghsa_ids: list[str]
    aliases: list[str]
    package_name: str
    affected_version: str
    title: str | None = None
    description: str | None = None
    affected_version_ranges: list[Any] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    recommended_fixed_version: str | None = None
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    cvss_source: str | None = None
    cvss_metrics: list[dict] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    cisa_kev: bool | None = None
    cisa_kev_date_added: str | None = None
    cisa_kev_due_date: str | None = None
    cisa_kev_required_action: str | None = None
    known_ransomware_use: str | None = None
    remediation_priority: str = "UNASSESSED"
    remediation_reason: str | None = None
    remediation_recommendation: str | None = None
    published_at: str | None = None
    modified_at: str | None = None
    references: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    withdrawn: bool = False
    last_checked_at: str = field(default_factory=now)
