import hashlib
import json
import os
import random
import tempfile
import time
from collections import defaultdict
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from threading import Lock

import httpx

from .models import now

HOSTS = {
    "osv": "https://api.osv.dev",
    "github": "https://api.github.com",
    "nvd": "https://services.nvd.nist.gov",
    "kev": "https://www.cisa.gov",
    "epss": "https://api.first.org",
    "pypi": "https://pypi.org",
}
AUTH_VARIABLES = {"github": "GITHUB_TOKEN", "nvd": "NVD_API_KEY"}


class SourceError(Exception):
    pass


def atomic(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            temporary.replace(path)
        finally:
            stream.close()
            temporary.unlink(missing_ok=True)


def retry_delay(value):
    try:
        return max(0, float(value))
    except (TypeError, ValueError):
        try:
            return max(0, (parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return 0


class Transport:
    def __init__(self, client, config, credentials=None):
        self.client, self.config = client, config
        self.stats = defaultdict(
            lambda: {"queries": 0, "successes": 0, "errors": 0, "elapsed_seconds": 0, "cache_hits": 0}
        )
        self.lock = Lock()
        self.gates = defaultdict(Lock)
        self.next_call = defaultdict(float)
        environment = {source: os.getenv(key) for source, key in AUTH_VARIABLES.items()}
        self.credentials = environment if credentials is None else credentials
        self.secrets = list(
            dict.fromkeys(value for value in (*environment.values(), *self.credentials.values()) if value)
        )
        self.secrets.extend(
            value
            for value in (
                httpx.URL(os.environ[key]).password for key in ("HTTPS_PROXY", "HTTP_PROXY") if os.getenv(key)
            )
            if value
        )

    def request(self, source, path, *, params=None, body=None, missing=False):
        started = time.monotonic()
        hit = False
        cached_at = None
        try:
            result, cached_at = self._request(source, path, params, body, missing)
            hit = cached_at is not None
        except SourceError:
            with self.lock:
                self.stats[source]["errors"] += 1
            raise
        else:
            with self.lock:
                self.stats[source]["successes"] += 1
            return result
        finally:
            with self.lock:
                stats = self.stats[source]
                stats["queries"] += 1
                stats["cache_hits"] += hit
                stats["elapsed_seconds"] += round(time.monotonic() - started, 4)
                stats["last_query"] = now()
                if hit:
                    stats["oldest_cached_at"] = min(stats.get("oldest_cached_at", cached_at), cached_at)

    def _request(self, source, path, params, body, missing):
        config = self.config
        key = hashlib.sha256(
            json.dumps([source, path, params, body, missing], sort_keys=True).encode()
        ).hexdigest()
        cache = Path(config["cache_dir"]) / (key + ".json")
        maximum = config["max_response_bytes"]
        if config["cache"] or config["offline"]:
            try:
                from .inventory import read_bounded

                entry = json.loads(read_bounded(cache, maximum * 2 + 4096), parse_constant=reject_constant)
                age = time.time() - entry["timestamp"]
                if (
                    0 <= age <= config["cache_ttl"]
                    and "data" in entry
                    and not any(
                        secret in json.dumps(entry["data"], ensure_ascii=False) for secret in self.secrets
                    )
                ):
                    return entry["data"], datetime.fromtimestamp(entry["timestamp"], UTC).isoformat()
            except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
                pass
        if config["offline"]:
            raise SourceError("Missing, expired or invalid cached data")
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        credential = self.credentials.get(source)
        if source == "github":
            headers["Accept"] = "application/vnd.github+json"
            if credential:
                headers["Authorization"] = "Bearer " + credential
        if source == "nvd" and credential:
            headers["apiKey"] = credential
        for attempt in range(config["retries"] + 1):
            delay = 0
            try:
                if source in {"nvd", "github"}:
                    with self.gates[source]:
                        time.sleep(max(0, self.next_call[source] - time.monotonic()))
                        interval = (
                            (0.7 if credential else 6.2) if source == "nvd" else (0.8 if credential else 61)
                        )
                        self.next_call[source] = time.monotonic() + interval
                with self.client.stream(
                    "POST" if body is not None else "GET",
                    HOSTS[source] + path,
                    params=params,
                    json=body,
                    headers=headers,
                ) as response:
                    status = response.status_code
                    if status == 404 and missing:
                        data = None
                    elif status == 200:
                        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                            raise SourceError("Unexpected compressed provider response")
                        raw = bytearray()
                        for block in response.iter_bytes(chunk_size=65536):
                            if len(raw) + len(block) > maximum:
                                raise SourceError("Response exceeds configured size")
                            raw.extend(block)
                        data = json.loads(raw, parse_constant=reject_constant)
                        if any(secret in json.dumps(data, ensure_ascii=False) for secret in self.secrets):
                            raise SourceError("Response contains credential material")
                    elif status == 429 or 500 <= status < 600:
                        delay = retry_delay(response.headers.get("Retry-After"))
                        error = f"HTTP {status}"
                        if delay > config["max_retry_wait"]:
                            raise SourceError(error + " (retry delay exceeds limit)")
                        if attempt < config["retries"]:
                            time.sleep(
                                min(config["max_retry_wait"], max(delay, 2**attempt + random.random()))
                            )
                        continue
                    else:
                        raise SourceError(f"HTTP {status}")
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                error = "Network failure or timeout"
                if attempt < config["retries"]:
                    time.sleep(min(config["max_retry_wait"], 2**attempt + random.random()))
                continue
            except (httpx.HTTPError, ValueError, RecursionError):
                raise SourceError("Invalid response or transport configuration") from None
            if config["cache"]:
                try:
                    atomic(cache, json.dumps({"timestamp": time.time(), "data": data}, ensure_ascii=False))
                except OSError:
                    with self.lock:
                        self.stats[source]["cache_write_errors"] = (
                            self.stats[source].get("cache_write_errors", 0) + 1
                        )
            return data, None
        raise SourceError(error)


def reject_constant(_):
    raise ValueError("Non-finite JSON number")
