import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

from .transport import SourceError

IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def field(value, key, expected, default=...):
    result = value.get(key, default) if isinstance(value, dict) else ...
    if not isinstance(result, expected):
        raise SourceError("Unexpected provider response structure")
    return result


def chunks(values, size):
    for offset in range(0, len(values), size):
        yield values[offset : offset + size]


def capture(call, *args):
    try:
        return call(*args), None
    except SourceError as error:
        return None, str(error)


def parallel(function, values, workers, progress, stage):
    total = len(values)
    progress(stage, 0, total)
    results = {}
    if values:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            pending = {pool.submit(capture, function, value): value for value in values}
            for done, future in enumerate(as_completed(pending), 1):
                results[pending[future]] = future.result()
                progress(stage, done, total)
    return {value: results[value] for value in values}


class OSV:
    def __init__(self, http, batch_size, workers):
        self.http, self.batch_size, self.workers = http, batch_size, workers
        self.details = {}

    def query(self, batch):
        pending = [
            (key, {"package": {"ecosystem": "PyPI", "name": key[0]}, "version": key[1]}) for key in batch
        ]
        found = {key: set() for key in batch}
        errors, tokens = {}, set()
        for _ in range(100):
            if not pending:
                return found, errors
            try:
                data = self.http.request("osv", "/v1/querybatch", body={"queries": [q for _, q in pending]})
                results = field(data, "results", list)
                if len(results) != len(pending):
                    raise SourceError("OSV result count differs from query count")
            except SourceError as error:
                errors.update((key, str(error)) for key, _ in pending)
                return found, errors
            following = []
            for (key, query), result in zip(pending, results, strict=True):
                try:
                    for record in field(result, "vulns", list, []):
                        ident = field(record, "id", str)
                        if not IDENTIFIER.fullmatch(ident):
                            raise SourceError("Invalid OSV advisory identifier")
                        found[key].add(ident)
                    if token := field(result, "next_page_token", str, ""):
                        if len(token) > 4096 or (key, token) in tokens:
                            raise SourceError("Invalid or repeated OSV page token")
                        tokens.add((key, token))
                        following.append((key, {**query, "page_token": token}))
                except SourceError as error:
                    errors[key] = str(error)
            pending = following
        errors.update((key, "OSV pagination limit reached") for key, _ in pending)
        return found, errors

    def detail(self, ident):
        data = self.http.request("osv", "/v1/vulns/" + quote(ident, safe=""))
        if field(data, "id", str) != ident:
            raise SourceError("OSV advisory identifier mismatch")
        return data

    def scan(self, keys, progress=lambda *_: None, stage="Detecting"):
        found, errors = {}, {}
        progress(stage + " / OSV batches", 0, len(keys))
        for batch in chunks(keys, self.batch_size):
            matches, failures = self.query(batch)
            found.update(matches)
            errors.update(failures)
            progress(stage + " / OSV batches", len(found), len(keys))
        ids = sorted(set().union(*found.values()) - self.details.keys()) if found else []
        self.details.update(parallel(self.detail, ids, self.workers, progress, stage + " / OSV advisories"))
        return {
            key: (
                [self.details[i][0] for i in sorted(found[key]) if self.details[i][0] is not None],
                errors.get(key)
                or next((self.details[i][1] for i in sorted(found[key]) if self.details[i][1]), None),
            )
            for key in keys
        }


class GitHub:
    def __init__(self, http):
        self.http = http

    def advisories(self, name):
        records = []
        for page in range(1, 101):
            data = self.http.request(
                "github",
                "/advisories",
                params={"ecosystem": "pip", "affects": name, "per_page": 100, "page": page},
            )
            if not isinstance(data, list) or len(data) > 100:
                raise SourceError("Unexpected GitHub advisory page")
            records.extend(data)
            if len(data) < 100:
                return records
        raise SourceError("GitHub pagination limit reached")


class NVD:
    def __init__(self, http):
        self.http = http

    def cve(self, ident):
        data = self.http.request("nvd", "/rest/json/cves/2.0", params={"cveId": ident})
        rows = field(data, "vulnerabilities", list)
        if not rows:
            return None
        record = field(rows[0], "cve", dict)
        if record.get("id") != ident:
            raise SourceError("NVD CVE identifier mismatch")
        return record


class KEV:
    def __init__(self, http):
        self.http = http

    def catalog(self):
        data = self.http.request("kev", "/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        rows = field(data, "vulnerabilities", list)
        if field(data, "count", int) != len(rows):
            raise SourceError("Incomplete KEV catalog")
        return {field(record, "cveID", str): record for record in rows}


class EPSS:
    def __init__(self, http):
        self.http = http

    def batch(self, ids):
        data = self.http.request("epss", "/data/v1/epss", params={"cve": ",".join(ids), "limit": len(ids)})
        rows = field(data, "data", list)
        if field(data, "total", int) != len(rows):
            raise SourceError("Incomplete EPSS response")
        return {field(record, "cve", str): record for record in rows if record.get("cve") in ids}


class PyPI:
    def __init__(self, http):
        self.http = http

    def project(self, name):
        data = self.http.request("pypi", f"/pypi/{quote(name, safe='')}/json", missing=True)
        if data is not None:
            field(data, "releases", dict)
            field(data, "info", dict)
        return data
