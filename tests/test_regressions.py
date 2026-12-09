import json

import httpx
import pytest

from dependency_analyzer.config import DEFAULTS
from dependency_analyzer.matching import match
from dependency_analyzer.models import Dependency
from dependency_analyzer.scanner import Scanner
from dependency_analyzer.transport import Transport


def record(ranges=None, versions=None):
    return {
        "id": "PYSEC-2050-1",
        "affected": [
            {
                "package": {"name": "sample-widget", "ecosystem": "PyPI"},
                "versions": versions or [],
                "ranges": ranges or [],
            }
        ],
    }


def ecosystem(events):
    return {"type": "ECOSYSTEM", "events": events}


def test_out_of_order_maintenance_lines():
    advisory = record(
        [ecosystem([{"introduced": "2.0"}, {"fixed": "2.0.2"}, {"introduced": "0"}, {"fixed": "1.9.1"}])]
    )
    result = match("osv", advisory, "sample-widget", "1.8")
    assert result.applies and not result.uncertain
    assert result.fixes == {"1.9.1", "2.0.2"}
    assert not match("osv", advisory, "sample-widget", "1.9.1").applies


@pytest.mark.parametrize(
    "advisory",
    [
        None,
        {},
        {"affected": [{"package": None}]},
        record([{"type": "GIT"}]),
        record([{}]),
        record([ecosystem(None)]),
        record([ecosystem([{"introduced": False}])]),
        record([ecosystem([{"introduced": "3"}, {"fixed": "2"}])]),
        record([ecosystem([{"introduced": "1"}, {"limit": None}])]),
        record([ecosystem([{"introduced": "1"}, {"fixed": "2"}, {"last_affected": "3"}])]),
        record(versions=["not-a-version"]),
        record(),
    ],
)
def test_malformed_osv_keeps_uncertainty(advisory):
    assert match("osv", advisory, "sample-widget", "1").uncertain


def test_enumerated_versions_support_git_advisory():
    advisory = record([{"type": "GIT"}], ["1.0.post2+build"])
    assessment = match("osv", advisory, "sample-widget", "1.0.post2+build")
    assert assessment.applies and not assessment.uncertain


def test_github_covers_only_matching_name_and_version():
    advisory = {
        "ghsa_id": "GHSA-2222-3333-4444",
        "vulnerabilities": [
            {"package": {"name": "other", "ecosystem": "pip"}, "vulnerable_version_range": "<5"},
            {
                "package": {"name": "sample_widget", "ecosystem": "pip"},
                "vulnerable_version_range": ">=1.1rc1, <=1.1",
                "first_patched_version": {"identifier": "1.2"},
            },
        ],
    }
    assert not match("github", advisory, "sample-widget", "2.0").applies
    result = match("github", advisory, "sample-widget", "1.1rc2")
    assert result.applies and result.fixes == {"1.2"}
    advisory["vulnerabilities"][1]["vulnerable_version_range"] = "unknown"
    assert match("github", advisory, "sample-widget", "1.1").uncertain


def test_10000_dependencies_in_50_batches():
    config = {**DEFAULTS, "providers": ["osv"]}
    rows = [Dependency(str(i), f"test-{i}", "1.0", f"test-{i}", "1.0") for i in range(10000)]

    def handler(request):
        queries = json.loads(request.content)["queries"]
        assert len(queries) == 200
        return httpx.Response(200, json={"results": [{} for _ in queries]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        sources = Scanner(Transport(client, config), config).scan(rows)
    assert sources[0]["queries"] == 50
    assert all(row.status == "NO_KNOWN_VULNERABILITIES" for row in rows)


def test_scope_disagreement_retains_finding():
    config = {**DEFAULTS, "providers": ["osv", "github"]}
    dep = Dependency("demo", "sample-widget", "1", "sample-widget", "1")
    osv = record(versions=["1"])
    github = {
        "ghsa_id": "GHSA-2222-3333-4444",
        "identifiers": [{"value": osv["id"]}],
        "vulnerabilities": [
            {"package": {"name": "sample-widget", "ecosystem": "pip"}, "vulnerable_version_range": "<1"}
        ],
    }
    with httpx.Client() as client:
        scanner = Scanner(Transport(client, config), config)
        hits, states, errors = scanner.evaluate(
            (dep.normalized_package_name, dep.normalized_version),
            [("osv", [osv], None), ("github", [github], None)],
        )
    assert len(hits) == 1 and all(state == "OK" for state in states.values())
    assert "disagree" in errors[0]
