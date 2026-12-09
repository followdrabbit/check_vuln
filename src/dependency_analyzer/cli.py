import os
import ssl
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from threading import Event, Lock, Thread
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
from .transport import AUTH_VARIABLES, Transport


def load_credentials(providers, quiet):
    selected = {source: key for source, key in AUTH_VARIABLES.items() if source in providers}
    environment = {key: os.getenv(key) for key in selected.values()}
    missing = {key for key, value in environment.items() if value is None}
    file_values = {}
    if missing:
        try:
            with Path(".env").open(encoding="utf-8-sig") as stream:
                for line in stream:
                    key, _, value = line.partition("=")
                    key = key.strip().removeprefix("export ").strip()
                    if key in missing:
                        value = value.strip()
                        if len(value) >= 2 and value[0] in {"'", '"'} and value[-1] == value[0]:
                            value = value[1:-1]
                        file_values[key] = value
        except FileNotFoundError:
            pass
    credentials = {}
    for source, key in selected.items():
        value = environment[key]
        credentials[source] = file_values.get(key) if value is None else value
        if not quiet:
            origin = ".env" if value is None else "environment"
            status = f"loaded from {origin}" if credentials[source] else "missing (anonymous requests)"
            print(f"{source}: {key} {status}", file=sys.stderr, flush=True)
    return credentials


@contextmanager
def scan_progress(quiet):
    if quiet:
        yield lambda *_: None
        return

    stop, lock = Event(), Lock()
    current = None
    last_print = stage_started = time.monotonic()

    def render(waiting=False):
        nonlocal last_print
        stage, done, total = current
        last_print = time.monotonic()
        filled = 20 * done // total if total else 20
        bar = "#" * filled + "-" * (20 - filled)
        elapsed = last_print - stage_started
        status = " | in progress" if waiting else ""
        print(f"{stage} [{bar}] {done}/{total} | {elapsed:.0f}s{status}", file=sys.stderr, flush=True)

    def update(stage, done, total):
        nonlocal current, stage_started
        with lock:
            changed = current is None or current[0] != stage or done == 0
            if changed:
                stage_started = time.monotonic()
            current = stage, done, total
            if changed or done == total or time.monotonic() - last_print >= 5:
                render()

    def heartbeat():
        while not stop.wait(1):
            with lock:
                if current and current[1] < current[2] and time.monotonic() - last_print >= 5:
                    render(waiting=True)

    worker = Thread(target=heartbeat, daemon=True)
    worker.start()
    try:
        yield update
    finally:
        stop.set()
        worker.join()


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
        quiet = config["quiet"]
        if not quiet:
            print("Reading inventory", file=sys.stderr, flush=True)
        deps, input_metadata = inventory(path, config["max_input_bytes"], config["max_records"])
        if not quiet:
            print(f"{TOOL} | {len(deps):,} records", file=sys.stderr, flush=True)
            if config["offline"]:
                print("Offline mode | using local cache", file=sys.stderr, flush=True)
        credentials = {} if config["offline"] else load_credentials(config["providers"], quiet)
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
            http = Transport(client, config, credentials)
            with scan_progress(quiet) as progress:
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
        if not quiet:
            print("Writing reports", file=sys.stderr, flush=True)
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
