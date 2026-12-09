import os
import ssl
import sys
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from zipfile import BadZipFile

import httpx
from defusedxml.common import DefusedXmlException
from jsonschema.exceptions import ValidationError
from openpyxl.utils.exceptions import InvalidFileException

from . import TOOL, VERSION
from .config import load_config
from .intelligence import SEVERITIES
from .inventory import InventoryError, inventory
from .models import now
from .reporting import write_reports
from .scanner import Scanner, summary
from .transport import Transport


def exit_code(dependencies, config):
    limit = config["fail_on"]
    if limit != "none" and any(
        SEVERITIES.index(dep.highest_severity) >= SEVERITIES.index(limit.upper()) for dep in dependencies
    ):
        return 2
    if any(dep.scan_status == "PARTIAL" or dep.status == "INCONCLUSIVE" for dep in dependencies):
        return 3
    if not any(dep.normalized_version is not None for dep in dependencies):
        return 3
    if config["strict"] and any(dep.errors for dep in dependencies):
        return 3
    return 0


def redact(value, secrets):
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, "[REDACTED]")
    elif isinstance(value, list):
        return [redact(item, secrets) for item in value]
    elif isinstance(value, dict):
        return {key: redact(item, secrets) for key, item in value.items()}
    return value


def main(argv=None):
    try:
        path, config = load_config(argv)
        started, baseline = now(), time.monotonic()
        deps, input_metadata = inventory(path, config["max_input_bytes"], config["max_records"])
        quiet = config["quiet"]

        def progress(stage, done, total):
            if not quiet:
                print(f"{stage} [{done}/{total}]", file=sys.stderr)

        if not quiet:
            print(f"{TOOL} | {len(deps):,} records", file=sys.stderr)
        verify = (
            True
            if config["offline"]
            else ssl.create_default_context(
                cafile=os.getenv("SSL_CERT_FILE") or None, capath=os.getenv("SSL_CERT_DIR") or None
            )
        )
        with httpx.Client(
            timeout=config["timeout"],
            verify=verify,
            trust_env=not config["offline"],
            follow_redirects=False,
            limits=httpx.Limits(max_connections=config["max_workers"]),
        ) as client:
            http = Transport(client, config)
            sources = Scanner(http, config, progress).scan(deps)
        stats = summary(deps)
        code = exit_code(deps, config)
        scan_errors = [
            {"dependency_id": dep.dependency_id, "status": dep.status, "message": error}
            for dep in deps
            for error in dep.errors
        ]
        failures = [source["source"] for source in sources if source["status"] in {"FAILED", "PARTIAL"}]
        failures_affect_coverage = code == 3 or any(
            dep.scan_status == "PARTIAL" or dep.status == "INCONCLUSIVE" for dep in deps
        )
        if config["strict"] and failures and code == 0:
            code = 3
        report = {
            "schema_version": "1.0.0",
            "metadata": {
                "schema_version": "1.0.0",
                "tool_name": TOOL,
                "tool_version": VERSION,
                "scan_id": str(uuid.uuid4()),
                "scan_started_at": started,
                "scan_finished_at": now(),
                "scan_duration_seconds": round(time.monotonic() - baseline, 3),
                "scan_status": "INCOMPLETE" if failures_affect_coverage else "COMPLETE",
                "offline": config["offline"],
                "cache_ttl_seconds": config["cache_ttl"],
                "epss_threshold": config["epss_threshold"],
                "sources_enabled": config["providers"],
                "sources_failed": failures,
                "sources_available": [
                    s["source"] for s in sources if s["status"] in {"AVAILABLE", "PARTIAL"}
                ],
                "scan_errors": scan_errors,
                **input_metadata,
                **stats,
            },
            "summary": stats,
            "source_status": sources,
            "dependencies": [asdict(dep) for dep in deps],
            "errors": scan_errors,
        }
        report = redact(report, http.secrets)
        paths = write_reports(report, Path(config["output"]), config["format"], path)
        if not quiet:
            print(f"Inventory: {report['metadata']['input_file_name']}")
            for key, value in stats.items():
                print(f"{key.removeprefix('total_').replace('_', ' ').capitalize():42} {value}")
            for row in report["source_status"]:
                detail = " | ".join(row["errors_detail"]) if config["verbose"] else ""
                print(f"{row['source']:8} {row['status']:12} {detail}")
            print(f"Elapsed: {report['metadata']['scan_duration_seconds']} seconds")
            for target in paths:
                print(f"Report: {redact(target.name, http.secrets)}")
        return code
    except InventoryError as error:
        print(f"Inventory error: {error}", file=sys.stderr)
    except (
        OSError,
        ValueError,
        BadZipFile,
        InvalidFileException,
        DefusedXmlException,
        ValidationError,
        KeyError,
        TypeError,
        RecursionError,
        httpx.HTTPError,
    ) as error:
        print(
            f"Execution failed ({type(error).__name__}). Check input, configuration and output access.",
            file=sys.stderr,
        )
    return 1
