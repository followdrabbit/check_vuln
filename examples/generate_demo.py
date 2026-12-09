"""Generate labeled demonstration reports using only simulated source responses."""

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dependency_analyzer import cli
from dependency_analyzer.cli import main
from dependency_analyzer.reporting import write_reports

CVE_ID = "CVE-2050-10001"
GHSA_ID = "GHSA-2222-3333-4444"
OSV_ID = "PYSEC-2050-1"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def simulate(request):
    host, path = request.url.host, request.url.path
    if path == "/v1/querybatch":
        queries = json.loads(request.content)["queries"]
        results = [
            {"vulns": [{"id": OSV_ID}]}
            if q["package"]["name"] == "sample-widget" and q["version"] == "1.0"
            else {}
            for q in queries
        ]
        return httpx.Response(200, json={"results": results})
    if path == "/v1/vulns/" + OSV_ID:
        return httpx.Response(
            200,
            json={
                "id": OSV_ID,
                "aliases": [CVE_ID, GHSA_ID],
                "summary": "Simulated widget advisory",
                "details": "Demonstration record. All advisory and scoring data in this report is simulated.",
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "sample-widget"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}],
                    }
                ],
                "severity": [{"type": "CVSS_V3", "score": VECTOR}],
            },
        )
    if host == "api.github.com":
        rows = (
            [
                {
                    "ghsa_id": GHSA_ID,
                    "cve_id": CVE_ID,
                    "vulnerabilities": [
                        {
                            "package": {"ecosystem": "pip", "name": "sample-widget"},
                            "vulnerable_version_range": "<1.1",
                            "first_patched_version": "1.1",
                        }
                    ],
                    "cwes": [{"cwe_id": "CWE-20"}],
                }
            ]
            if request.url.params.get("affects") == "sample-widget"
            else []
        )
        return httpx.Response(200, json=rows)
    if host == "services.nvd.nist.gov":
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": CVE_ID,
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "source": "demonstration",
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": VECTOR,
                                            "baseScore": 9.8,
                                        },
                                    }
                                ]
                            },
                        }
                    }
                ]
            },
        )
    if host == "www.cisa.gov":
        return httpx.Response(
            200,
            json={
                "count": 1,
                "vulnerabilities": [
                    {
                        "cveID": CVE_ID,
                        "dateAdded": "2050-01-01",
                        "dueDate": "2050-01-22",
                        "knownRansomwareCampaignUse": "Unknown",
                        "requiredAction": "Apply the simulated vendor update.",
                    }
                ],
            },
        )
    if host == "api.first.org":
        return httpx.Response(
            200,
            json={
                "total": 1,
                "data": [{"cve": CVE_ID, "epss": "0.17", "percentile": "0.92", "date": "2050-01-01"}],
            },
        )
    if host == "pypi.org" and "sample-widget" in path:
        return httpx.Response(
            200,
            json={
                "info": {"name": "sample-widget"},
                "releases": {"1.0": [{"yanked": False}], "1.1": [{"yanked": False}]},
            },
        )
    if host == "pypi.org":
        return httpx.Response(404)
    raise AssertionError("Unexpected demonstration request")


def demonstration():
    original = httpx.Client

    def client(**kwargs):
        return original(transport=httpx.MockTransport(simulate), **kwargs)

    def reports(report, *args):
        report["metadata"]["demonstration"] = True
        return write_reports(report, *args)

    with tempfile.TemporaryDirectory() as folder:
        config = Path(folder) / "demo.toml"
        config.write_text('private_patterns = ["private-*"]\n', encoding="utf-8")
        with (
            patch.object(cli.httpx, "Client", client),
            patch.object(cli, "write_reports", reports),
            patch.dict(os.environ, {"GITHUB_TOKEN": "", "NVD_API_KEY": ""}),
            patch("dependency_analyzer.transport.time.sleep"),
        ):
            return main(
                [
                    "--input",
                    str(ROOT / "examples" / "demo_inventory.csv"),
                    "--config",
                    str(config),
                    "--providers",
                    "osv,github,nvd,kev,epss,pypi",
                    "--output",
                    str(ROOT / "examples" / "demo"),
                    "--no-cache",
                    "--quiet",
                ]
            )


if __name__ == "__main__":
    # The demonstration intentionally includes a private entry with inconclusive coverage.
    raise SystemExit(0 if demonstration() == 3 else 1)
