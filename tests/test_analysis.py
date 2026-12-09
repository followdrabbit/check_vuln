from dataclasses import dataclass

import pytest

from dependency_analyzer.cli import exit_code
from dependency_analyzer.config import DEFAULTS
from dependency_analyzer.intelligence import correlate, prioritize, severity, url
from dependency_analyzer.matching import match
from dependency_analyzer.models import Dependency
from dependency_analyzer.scanner import permitted, summary


def osv(events, **extra):
    return {
        "id": "PYSEC-2050-1",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "demo"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
        ],
        **extra,
    }


@pytest.mark.parametrize(
    "version,applies",
    [
        ("1.0.dev1", False),
        ("1.0rc2", True),
        ("1.0", True),
        ("1.1+corp", True),
        ("1.2", False),
        ("1.2.post1", False),
        ("1!1.0", True),
        ("1!2.0", False),
    ],
)
def test_discontinuous_versions(version, applies):
    advisory = osv([{"introduced": "1.0rc1"}, {"fixed": "1.2"}, {"introduced": "1!1.0"}, {"fixed": "1!2.0"}])
    result = match("osv", advisory, "demo", version)
    assert result.applies is applies
    assert result.fixes == {"1.2", "1!2.0"}
    assert not result.uncertain


@pytest.mark.parametrize(
    "events,version,applies",
    [
        ([{"introduced": "0"}, {"last_affected": "1.0"}], "1.0", True),
        ([{"introduced": "0"}, {"last_affected": "1.0"}], "1.0.post1", False),
        ([{"introduced": "0"}, {"limit": "1.0"}], "1.0", False),
        ([{"introduced": "0"}, {"limit": "*"}], "99.0", True),
        ([{"introduced": "0"}, {"limit": "1"}, {"limit": "2"}], "1.5", True),
        ([{"introduced": "0"}, {"fixed": "2"}, {"limit": "1.1"}], "1.5", False),
    ],
)
def test_bounds(events, version, applies):
    assert match("osv", osv(events), "demo", version).applies is applies


def test_uncertain_and_withdrawn():
    assert match("osv", osv([{"fixed": "1"}]), "demo", "1").uncertain
    assert match("osv", osv([{"introduced": "no"}]), "demo", "1").uncertain
    assert not match("osv", osv([{"introduced": "0"}], withdrawn="2050-01-01"), "demo", "1").applies
    assert match("osv", osv([{"introduced": "0"}]), "similar-demo", "1").uncertain


def test_alias_transitivity_without_cve():
    def hit(*ids):
        return ("osv", {}, None, set(ids))

    groups = correlate(
        {("x", "1"): [hit("PYSEC-1", "GHSA-X")], ("x", "2"): [hit("GHSA-X", "CVE-2050-0001"), hit("OSV-A")]}
    )
    assert groups["PYSEC-1"] == ["CVE-2050-0001", "GHSA-X", "PYSEC-1"]
    assert groups["OSV-A"] == ["OSV-A"]


@dataclass
class Risk:
    cisa_kev: bool
    severity: str
    epss_score: float | None


@pytest.mark.parametrize(
    "kev,label,epss,result",
    [
        (True, "UNKNOWN", None, "P0"),
        (False, "CRITICAL", None, "P1"),
        (False, "HIGH", 0.1, "P1"),
        (False, "HIGH", 0.09, "P2"),
        (False, "MEDIUM", None, "P2"),
        (False, "LOW", None, "P3"),
        (False, "NONE", None, "P3"),
        (False, "UNKNOWN", None, "UNASSESSED"),
    ],
)
def test_priority(kev, label, epss, result):
    assert prioritize(Risk(kev, label, epss), 0.10)[0] == result


@pytest.mark.parametrize(
    "score,version,label",
    [
        (0, "3.1", "NONE"),
        (0, "2.0", "LOW"),
        (0.1, "4.0", "LOW"),
        (4, "4.0", "MEDIUM"),
        (7, "3.0", "HIGH"),
        (9, "4.0", "CRITICAL"),
        (10, "2.0", "HIGH"),
        (None, None, "UNKNOWN"),
    ],
)
def test_severity(score, version, label):
    assert severity(score, version) == label


def test_privacy_and_exit_policy():
    assert not permitted("internal-x", {**DEFAULTS, "private_patterns": ["internal-*"]})
    assert not permitted("demo", {**DEFAULTS, "allowlist": ["requests"]})
    dep = Dependency("a", "pkg", "1")
    assert exit_code([dep], DEFAULTS) == 3
    dep.highest_severity = "HIGH"
    assert exit_code([dep], {**DEFAULTS, "fail_on": "high"}) == 2
    assert dep.status in summary([dep])["status_distribution"]


@pytest.mark.parametrize(
    "value",
    [
        "javascript:alert(1)",
        "file:///data",
        "https://user:pass@example.com",
        "//example.com",
        "https://[",
        "https://site.test/hello world",
    ],
)
def test_untrusted_urls(value):
    assert url(value) is None
