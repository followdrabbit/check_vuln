from collections import defaultdict
from math import isfinite
from urllib.parse import urlsplit

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packaging.version import Version

from .models import Vulnerability
from .providers import CVE, IDENTIFIER

SEVERITIES = ("UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
PRIORITIES = ("P0", "P1", "P2", "P3", "UNASSESSED")


def objects(items):
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def strings(items):
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


def string(value):
    return value if isinstance(value, str) else None


def url(value):
    if not isinstance(value, str) or any(ord(char) < 33 or char == chr(92) for char in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme in {"https", "http"} and parts.hostname and not parts.username and not parts.password:
            return value
    except ValueError:
        pass
    return None


def probability(value):
    try:
        value = float(value)
        return value if isfinite(value) and 0 <= value <= 1 else None
    except (ValueError, TypeError, OverflowError):
        return None


def identifiers(source, record):
    if source == "osv":
        ids = [record.get("id"), *strings(record.get("aliases"))]
    else:
        ids = [
            record.get("ghsa_id"),
            record.get("cve_id"),
            *(item.get("value") for item in objects(record.get("identifiers"))),
        ]
    return {value.upper() for value in ids if isinstance(value, str) and IDENTIFIER.fullmatch(value)}


def correlate(detections):
    parents = {}

    def root(ident):
        while parents[ident] != ident:
            parents[ident] = parents[parents[ident]]
            ident = parents[ident]
        return ident

    for hits in detections.values():
        for _, _, _, ids in hits:
            group = sorted(ids)
            for ident in group:
                parents.setdefault(ident, ident)
                parents[root(ident)] = root(group[0])
    groups = defaultdict(set)
    for ident in parents:
        groups[root(ident)].add(ident)
    return {
        ident: sorted(
            groups[root(ident)],
            key=lambda word: (
                0
                if CVE.fullmatch(word)
                else 1
                if word.startswith("GHSA-")
                else 2
                if word.startswith("PYSEC-")
                else 3,
                word,
            ),
        )
        for ident in parents
    }


def metrics(source, record):
    if source == "osv":
        rows = [(item.get("type"), item.get("score"), None, None) for item in objects(record.get("severity"))]
    elif source == "github":
        scores = (
            objects(list(record["cvss_severities"].values()))
            if isinstance(record.get("cvss_severities"), dict)
            else []
        )
        if isinstance(record.get("cvss"), dict):
            scores.append(record["cvss"])
        rows = [(None, item.get("vector_string"), item.get("score"), None) for item in scores]
    else:
        all_metrics = record.get("metrics")
        rows = (
            [
                (data.get("version"), data.get("vectorString"), data.get("baseScore"), item.get("source"))
                for group in all_metrics.values()
                for item in objects(group)
                if isinstance(data := item.get("cvssData"), dict)
            ]
            if isinstance(all_metrics, dict)
            else []
        )
    for version, vector, raw, origin in rows:
        vector = string(vector)
        if vector:
            if vector.startswith("CVSS:"):
                version = vector[5:].split("/", 1)[0]
            elif version in {"CVSS_V2", "2.0"} or vector.startswith(("AV:", "(")):
                version = "2.0"
        if version not in {"4.0", "3.1", "3.0", "2.0"}:
            continue
        unit = probability(raw / 10) if type(raw) in (int, float) and abs(raw) <= 10 else None
        score = float(raw) if unit is not None else None
        if score is None and vector:
            calculator = {"4.0": CVSS4, "3.1": CVSS3, "3.0": CVSS3, "2.0": CVSS2}[version]
            try:
                score = float(calculator(vector.strip("()")).scores()[0])
            except (CVSSError, ValueError):
                continue
        if score is not None:
            yield {
                "source": source,
                "origin": string(origin),
                "version": version,
                "vector": vector,
                "score": score,
            }


def severity(score, version):
    if score is None:
        return "UNKNOWN"
    if version == "2.0":
        return "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    return next(
        label
        for limit, label in [(9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM"), (0.1, "LOW"), (0, "NONE")]
        if score >= limit
    )


def prioritize(vuln, threshold):
    if vuln.cisa_kev is True:
        return "P0", "Listed in CISA KEV"
    if vuln.severity == "CRITICAL":
        return "P1", "Critical CVSS severity"
    if vuln.severity == "HIGH" and vuln.epss_score is not None and vuln.epss_score >= threshold:
        return "P1", f"High severity and EPSS at or above {threshold:.0%}"
    if vuln.severity in {"HIGH", "MEDIUM"}:
        return "P2", f"{vuln.severity.title()} CVSS severity"
    if vuln.severity in {"LOW", "NONE"}:
        return "P3", f"{vuln.severity.title()} CVSS severity"
    return "UNASSESSED", "Insufficient scoring evidence"


def make_vulnerability(dep, aliases, hits, nvd, kev, epss, threshold):
    cves = [ident for ident in aliases if CVE.fullmatch(ident)]
    vuln = Vulnerability(
        aliases[0],
        next(iter(cves), None),
        [i for i in aliases if i.startswith("GHSA-")],
        list(aliases),
        dep.normalized_package_name,
        dep.normalized_version,
    )
    refs, cwes, sources, fixes = set(), set(), set(), set()
    records = [(source, record) for source, record, _, _ in hits]
    for source, record, match, _ in hits:
        vuln.affected_version_ranges.extend(match.ranges)
        fixes.update(match.fixes)
        vuln.evidence.append(
            {
                "source": source,
                "id": record.get("id") or record.get("ghsa_id"),
                "ranges": match.ranges,
                "fixed_versions": sorted(match.fixes, key=Version),
                "applicable": True,
                "partly_uninterpretable": match.uncertain,
            }
        )
    records.extend(("nvd", nvd[ident]) for ident in cves if nvd.get(ident))
    for source, record in records:
        sources.add(source)
        vuln.title = vuln.title or string(record.get("summary"))
        description = next(
            (row.get("value") for row in objects(record.get("descriptions")) if row.get("lang") == "en"), None
        )
        vuln.description = vuln.description or string(
            record.get("details") or record.get("description") or description
        )
        vuln.published_at = vuln.published_at or string(record.get("published") or record.get("published_at"))
        vuln.modified_at = vuln.modified_at or string(
            record.get("modified") or record.get("updated_at") or record.get("lastModified")
        )
        refs_raw = record.get("references")
        for ref in refs_raw if isinstance(refs_raw, list) else []:
            if link := url(ref.get("url") if isinstance(ref, dict) else ref):
                refs.add(link)
        for field in ("html_url",):
            if link := url(record.get(field)):
                refs.add(link)
        cwes.update(
            item["cwe_id"] for item in objects(record.get("cwes")) if isinstance(item.get("cwe_id"), str)
        )
        cwes.update(
            item["value"]
            for row in objects(record.get("weaknesses"))
            for item in objects(row.get("description"))
            if isinstance(item.get("value"), str) and item["value"].startswith("CWE-")
        )
        for metric in metrics(source, record):
            if metric not in vuln.cvss_metrics:
                vuln.cvss_metrics.append(metric)
    for ident in aliases:
        if ident.startswith("GHSA-"):
            refs.add("https://github.com/advisories/" + ident)
        elif CVE.fullmatch(ident):
            refs.add("https://nvd.nist.gov/vuln/detail/" + ident)
    refs.update(
        "https://osv.dev/vulnerability/" + record["id"]
        for source, record in records
        if source == "osv" and IDENTIFIER.fullmatch(record["id"])
    )
    if vuln.cvss_metrics:
        selected = max(
            vuln.cvss_metrics,
            key=lambda row: (row["version"], row["score"], row["source"], row["vector"] or ""),
        )
        vuln.cvss_score, vuln.cvss_version = selected["score"], selected["version"]
        vuln.cvss_vector, vuln.cvss_source = selected["vector"], selected["source"]
    vuln.severity = severity(vuln.cvss_score, vuln.cvss_version)
    if cves and kev is not None:
        sources.add("kev")
        known = next((kev[ident] for ident in cves if ident in kev), None)
        vuln.cisa_kev = known is not None
        if known:
            vuln.cisa_kev_date_added = string(known.get("dateAdded"))
            vuln.cisa_kev_due_date = string(known.get("dueDate"))
            vuln.cisa_kev_required_action = string(known.get("requiredAction"))
            vuln.known_ransomware_use = string(known.get("knownRansomwareCampaignUse"))
    scores = [
        (value, ident)
        for ident in cves
        if (value := probability(epss.get(ident, {}).get("epss"))) is not None
    ]
    if scores:
        sources.add("epss")
        vuln.epss_score, ident = max(scores)
        vuln.epss_percentile = probability(epss[ident].get("percentile"))
        vuln.epss_date = string(epss[ident].get("date"))
    vuln.remediation_priority, vuln.remediation_reason = prioritize(vuln, threshold)
    vuln.references, vuln.cwe_ids, vuln.sources = sorted(refs), sorted(cwes), sorted(sources)
    vuln.fixed_versions = sorted(fixes, key=Version)
    return vuln
