import json
import os
from pathlib import Path

import httpx
import pytest

from dependency_analyzer import cli
from dependency_analyzer.config import DEFAULTS, load_config
from dependency_analyzer.reporting import REPORT, script_data
from dependency_analyzer.transport import SourceError, Transport
from examples.generate_demo import CVE_ID, OSV_ID, simulate

PUBLIC_EXAMPLE = [("sample-widget", "1.0"), ("sample-widget", "1.1")]


def setup_cli(tmp_path, monkeypatch, handler=simulate):
    client_cls = httpx.Client
    calls = []

    def respond(request):
        calls.append(request)
        return handler(request)

    monkeypatch.setattr(
        cli.httpx, "Client", lambda **kw: client_cls(transport=httpx.MockTransport(respond), **kw)
    )
    monkeypatch.setattr("dependency_analyzer.transport.time.sleep", lambda *args: None)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    inventory = tmp_path / "inventory.csv"
    inventory.write_text(
        "package,version\n" + "".join(",".join(row) + "\n" for row in PUBLIC_EXAMPLE), encoding="utf-8"
    )
    config = tmp_path / "config.toml"
    config.write_text("retries = 0\ncache_dir = " + json.dumps(str(tmp_path / "cache")), encoding="utf-8")
    arguments = [
        "--input",
        str(inventory),
        "--output",
        str(tmp_path / "report"),
        "--config",
        str(config),
        "--quiet",
    ]
    return calls, arguments, tmp_path / "report" / (REPORT + ".json")


def test_credentials_and_progress(tmp_path, monkeypatch, capsys):
    calls, args, report = setup_cli(tmp_path, monkeypatch)
    github_token = "test-github-token"
    nvd_key = "test-nvd-environment-key"
    (tmp_path / ".env").write_text(
        f'GITHUB_TOKEN="{github_token}"\nNVD_API_KEY=file-nvd-key\n', encoding="utf-8"
    )
    monkeypatch.setenv("NVD_API_KEY", nvd_key)
    args.remove("--quiet")

    assert cli.main(args + ["--providers", "osv,github,nvd"]) == 0

    headers = {request.url.host: request.headers for request in calls}
    assert headers["api.github.com"]["Authorization"] == f"Bearer {github_token}"
    assert headers["services.nvd.nist.gov"]["apiKey"] == nvd_key
    captured = capsys.readouterr()
    assert "GITHUB_TOKEN loaded from .env" in captured.err
    assert "NVD_API_KEY loaded from environment" in captured.err
    assert "Detecting / GitHub [####################] 1/1" in captured.err
    assert "Enriching / NVD [####################] 1/1" in captured.err
    for secret in (github_token, nvd_key, "file-nvd-key"):
        assert secret not in captured.err + captured.out + report.read_text(encoding="utf-8")


def test_full_scan_and_fixes(tmp_path, monkeypatch):
    calls, args, file = setup_cli(tmp_path, monkeypatch)
    code = cli.main(args + ["--providers", "osv,github,nvd,kev,epss,pypi", "--fail-on", "high"])
    assert code == 2
    doc = json.loads(file.read_text(encoding="utf-8"))
    vuln, corrected = doc["dependencies"]
    assert corrected["status"] == "NO_KNOWN_VULNERABILITIES"
    assert corrected["public_metadata"]["installed_version_has_active_artifacts"] is True
    assert vuln["status"] == "VULNERABLE"
    assert vuln["vulnerability_count"] == 1
    assert vuln["recommended_fixed_version"] == "1.1"
    result = vuln["vulnerabilities"][0]
    assert result["vulnerability_id"] == CVE_ID
    assert result["cvss_score"] == 9.8
    assert result["epss_score"] == 0.17
    assert result["cisa_kev"] is True
    assert result["remediation_priority"] == "P0"
    assert result["cwe_ids"] == ["CWE-20"]
    assert {item["source"] for item in result["evidence"]} == {"osv", "github"}
    assert doc["summary"]["total_unique_vulnerabilities"] == 1
    assert doc["summary"]["total_vulnerability_occurrences"] == 1
    assert len([req for req in calls if "/v1/vulns/" in req.url.path]) == 1
    assert len({req.url.host for req in calls}) == 6
    assert file.with_suffix(".html").is_file()


def test_cache_and_offline(tmp_path, monkeypatch):
    calls, args, file = setup_cli(tmp_path, monkeypatch)
    opts = args + ["--providers", "osv"]
    assert cli.main(opts + ["--offline"]) == 3
    assert calls == []
    assert cli.main(opts + ["--cache"]) == 0
    count = len(calls)
    assert cli.main(opts + ["--offline"]) == 0
    assert len(calls) == count
    report = json.loads(file.read_text(encoding="utf-8"))
    assert report["source_status"][0]["cache_hits"] > 0
    assert report["source_status"][0]["oldest_cached_at"]
    monkeypatch.setenv("DVA_CACHE_TTL", "1")
    monkeypatch.setattr("dependency_analyzer.transport.time.time", lambda: 10**12)
    assert cli.main(opts + ["--offline"]) == 3


def test_provider_failures_are_partial(tmp_path, monkeypatch):
    def handler(request):
        if request.url.host == "api.github.com":
            return httpx.Response(500)
        return simulate(request)

    _, args, file = setup_cli(tmp_path, monkeypatch, handler)
    assert cli.main(args + ["--providers", "osv,github"]) == 3
    doc = json.loads(file.read_text(encoding="utf-8"))
    assert [dep["status"] for dep in doc["dependencies"]] == ["VULNERABLE", "INCONCLUSIVE"]
    assert doc["metadata"]["sources_failed"] == ["github"]
    assert doc["dependencies"][0]["recommended_fixed_version"] is None


def test_pagination_and_missing_detail(tmp_path, monkeypatch):
    def handler(request):
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            if queries[0].get("page_token"):
                assert len(queries) == 1
                return httpx.Response(200, json={"results": [{"vulns": [{"id": OSV_ID}]}]})
            return httpx.Response(200, json={"results": [{"next_page_token": "second"}, {}]})
        return httpx.Response(404)

    _, args, file = setup_cli(tmp_path, monkeypatch, handler)
    assert cli.main(args + ["--providers", "osv"]) == 3
    doc = json.loads(file.read_text(encoding="utf-8"))
    assert [dep["status"] for dep in doc["dependencies"]] == ["INCONCLUSIVE", "NO_KNOWN_VULNERABILITIES"]


def test_untrusted_advisory_and_report(tmp_path, monkeypatch):
    marker = "</script><script>window.fixture_marker=1</script>"

    def handler(request):
        if request.url.path.startswith("/v1/vulns/"):
            data = simulate(request).json()
            data["details"] = marker
            data["references"] = [{"url": "javascript:fixture()"}, {"url": "https://example.test/advisory"}]
            return httpx.Response(200, json=data)
        return simulate(request)

    _, args, file = setup_cli(tmp_path, monkeypatch, handler)
    assert cli.main(args + ["--providers", "osv"]) == 0
    result = json.loads(file.read_text(encoding="utf-8"))["dependencies"][0]["vulnerabilities"][0]
    assert result["description"] == marker
    assert "javascript:fixture()" not in result["references"]
    html = file.with_suffix(".html").read_text(encoding="utf-8")
    assert marker not in html
    assert script_data(marker) in html
    assert "Content-Security-Policy" in html and "innerHTML" not in html
    assert '"filtered_results.csv"' in html


def test_reject_provider_identifiers_and_invalid_json(tmp_path, monkeypatch):
    for reply in (
        httpx.Response(200, content=b"invalid"),
        httpx.Response(200, json={"results": [{"vulns": [{"id": "../../outside"}]}, {}]}),
    ):
        calls, args, file = setup_cli(tmp_path, monkeypatch, lambda request, reply=reply: reply)
        assert cli.main(args + ["--providers", "osv"]) == 3
        assert len(calls) == 1
        assert json.loads(file.read_text(encoding="utf-8"))["metadata"]["scan_status"] == "INCOMPLETE"
        monkeypatch.undo()


def test_credentials_rejected_and_not_logged(tmp_path, monkeypatch, capsys):
    token = "fixture-credential-sensitive"
    _, args, file = setup_cli(tmp_path, monkeypatch, lambda _: httpx.Response(200, json={"token": token}))
    monkeypatch.setenv("GITHUB_TOKEN", token)
    assert cli.main(args + ["--providers", "github"]) == 3
    assert token not in file.read_text(encoding="utf-8")
    assert token not in capsys.readouterr().err


def test_retry_limit_and_response_cap(monkeypatch):
    sleeps, attempts = [], []
    monkeypatch.setattr("dependency_analyzer.transport.time.sleep", sleeps.append)

    def handler(_):
        attempts.append(None)
        return (
            httpx.Response(429, headers={"Retry-After": "3"})
            if len(attempts) == 1
            else httpx.Response(200, content=b"123456")
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        http = Transport(client, {**DEFAULTS, "max_response_bytes": 5})
        with pytest.raises(SourceError, match="exceeds"):
            http.request("osv", "/v1/querybatch")
    assert len(attempts) == 2
    assert sleeps == [3]


def test_config_order(tmp_path, monkeypatch):
    path = tmp_path / "setup.toml"
    path.write_text("timeout = 3\ncache = true", encoding="utf-8")
    monkeypatch.setenv("DVA_TIMEOUT", "7")
    _, config = load_config(["--input", "test.txt", "--config", str(path), "--timeout", "4", "--no-cache"])
    assert config["timeout"] == 4
    assert config["cache"] is False
    _, config = load_config(["--input", "test.txt", "--config", str(path)])
    assert config["timeout"] == 7
    assert config["cache"] is True


def test_output_cannot_overwrite_input(tmp_path, monkeypatch):
    _, args, file = setup_cli(tmp_path, monkeypatch)
    file.parent.mkdir()
    file.write_text('[{"package":"sample-widget","version":"1.0"}]', encoding="utf-8")
    original = file.read_bytes()
    args[1] = str(file)
    assert cli.main(args + ["--providers", "osv"]) == 1
    assert file.read_bytes() == original
    assert not file.with_suffix(".html").exists()


@pytest.mark.live
@pytest.mark.skipif(os.getenv("DVA_LIVE_TESTS") != "1", reason="opt-in public source test")
def test_live_osv(tmp_path):
    example = Path("examples/dependencies.csv")
    assert (
        cli.main(
            [
                "--input",
                str(example),
                "--providers",
                "osv",
                "--output",
                str(tmp_path),
                "--format",
                "json",
                "--quiet",
            ]
        )
        == 0
    )
    doc = json.loads((tmp_path / (REPORT + ".json")).read_text(encoding="utf-8"))
    assert doc["source_status"][0]["status"] == "AVAILABLE"
