from collections import Counter, defaultdict
from fnmatch import fnmatchcase

from packaging.version import InvalidVersion, Version

from .intelligence import PRIORITIES, SEVERITIES, correlate, identifiers, make_vulnerability, url
from .matching import match
from .models import now
from .providers import CVE, EPSS, KEV, NVD, OSV, GitHub, PyPI, capture, chunks, parallel


def permitted(name, config):
    return not any(fnmatchcase(name, pattern) for pattern in config["private_patterns"]) and (
        not config["allowlist"] or name in config["allowlist"]
    )


class Scanner:
    def __init__(self, http, config, progress=lambda *_: None):
        self.http, self.config, self.progress = http, config, progress
        self.enabled = set(config["providers"])
        self.workers = config["max_workers"]
        self.osv = OSV(http, config["batch_size"], self.workers)
        self.github = {}
        self.errors = defaultdict(set)
        self.success = set()

    def record(self, source, result):
        data, error = result
        if error:
            self.errors[source].add(error)
        else:
            self.success.add(source)
        return data, error

    def detect(self, keys, stage="Detecting"):
        results = defaultdict(list)
        if "osv" in self.enabled:
            for key, result in self.osv.scan(keys, self.progress, stage).items():
                results[key].append(("osv", *self.record("osv", result)))
        if "github" in self.enabled:
            names = sorted({name for name, _ in keys} - self.github.keys())
            self.github.update(
                parallel(
                    GitHub(self.http).advisories, names, self.workers, self.progress, stage + " / GitHub"
                )
            )
            for key in keys:
                results[key].append(("github", *self.record("github", self.github[key[0]])))
        return results

    def evaluate(self, key, scans):
        hits, states, errors = [], {}, []
        decisions = defaultdict(dict)
        for source, records, failure in scans:
            uncertain = False
            for record in records or []:
                assessment = match(source, record, *key)
                ids = identifiers(source, record) if isinstance(record, dict) else set()
                uncertain |= assessment.uncertain or (assessment.applies and not ids)
                if assessment.uncertain and ids:
                    errors.append(f"{source}: unconfirmed coverage for {', '.join(sorted(ids))}")
                if assessment.applies and ids:
                    hits.append((source, record, assessment, ids))
                if ids and not assessment.uncertain:
                    for ident in ids:
                        decisions[ident][source] = decisions[ident].get(source, False) or assessment.applies
            states[source] = "PARTIAL" if uncertain or failure else "OK"
            if uncertain:
                self.errors[source].add("Uninterpretable advisory or range")
                if not any(error.startswith(f"{source}:") for error in errors):
                    errors.append(f"{source}: uninterpretable advisory or range")
            if failure:
                errors.append(f"{source}: {failure}")
        conflicts = sorted(ident for ident, values in decisions.items() if len(set(values.values())) > 1)
        if conflicts:
            errors.append("Detection sources disagree on applicability: " + ", ".join(conflicts))
        return hits, states, errors

    def scan(self, dependencies):
        targets = {}
        for dep in dependencies:
            if dep.normalized_version is None:
                continue
            if not permitted(dep.normalized_package_name, self.config):
                dep.errors.append("Excluded by inventory privacy policy")
                continue
            targets[dep.normalized_package_name, dep.normalized_version] = dep
        scanned = self.detect(list(targets))
        self.progress("Evaluating dependencies", 0, len(targets))
        detections = {}
        for index, (key, dep) in enumerate(targets.items(), 1):
            hits, sources, errors = self.evaluate(key, scanned[key])
            if not sources:
                errors.append("No detection source enabled")
            detections[key] = hits
            dep.sources.update(sources)
            dep.errors.extend(errors)
            dep.scanned_at = now()
            dep.scan_status = (
                "COMPLETE" if sources and not errors else "PARTIAL" if sources else "NOT_SCANNED"
            )
            dep.status = (
                "VULNERABLE"
                if hits
                else "NO_KNOWN_VULNERABILITIES"
                if sources and not errors
                else "INCONCLUSIVE"
            )
            if index % 100 == 0 or index == len(targets):
                self.progress("Evaluating dependencies", index, len(targets))
        groups = correlate(detections)
        cves = sorted(ident for ident in groups if CVE.fullmatch(ident))
        nvd_results = (
            parallel(NVD(self.http).cve, cves, self.workers, self.progress, "Enriching / NVD")
            if "nvd" in self.enabled
            else {}
        )
        nvd = {ident: self.record("nvd", result)[0] for ident, result in nvd_results.items()}
        kev = None
        if cves and "kev" in self.enabled:
            self.progress("Enriching / KEV catalog", 0, 1)
            kev = self.record("kev", capture(KEV(self.http).catalog))[0]
            self.progress("Enriching / KEV catalog", 1, 1)
        epss, epss_errors = {}, {}
        if "epss" in self.enabled:
            self.progress("Enriching / EPSS", 0, len(cves))
            done = 0
            for batch in chunks(cves, 50):
                records, error = self.record("epss", capture(EPSS(self.http).batch, batch))
                epss.update(records or {})
                if error:
                    epss_errors.update(dict.fromkeys(batch, error))
                done += len(batch)
                self.progress("Enriching / EPSS", done, len(cves))
        projects = (
            parallel(
                PyPI(self.http).project,
                sorted({key[0] for key in targets}),
                self.workers,
                self.progress,
                "Enriching / PyPI",
            )
            if "pypi" in self.enabled
            else {}
        )
        for result in projects.values():
            self.record("pypi", result)
        public_releases = {name: self.public_releases(project) for name, (project, _) in projects.items()}
        candidates = {}
        for key, dep in targets.items():
            by_id = defaultdict(list)
            for hit in detections[key]:
                group = groups[next(iter(hit[3]))]
                by_id[tuple(group)].append(hit)
            dep.vulnerabilities = [
                make_vulnerability(dep, aliases, hits, nvd, kev, epss, self.config["epss_threshold"])
                for aliases, hits in sorted(by_id.items())
            ]
            if key[0] in projects:
                project, error = projects[key[0]]
                dep.sources["pypi"] = "ERROR" if error else "NOT_FOUND" if project is None else "OK"
                if error:
                    dep.errors.append("pypi: " + error)
                elif project is None and dep.status == "NO_KNOWN_VULNERABILITIES":
                    dep.status = "PACKAGE_NOT_FOUND"
                elif project is not None:
                    published = public_releases[key[0]]
                    installed = Version(key[1])
                    info = project["info"]
                    project_urls = info.get("project_urls")
                    refs = list(project_urls.values()) if isinstance(project_urls, dict) else []
                    refs.extend(info.get(field) for field in ("project_url", "package_url", "home_page"))
                    dep.public_metadata = {
                        "latest_version": info.get("version")
                        if isinstance(info.get("version"), str)
                        else None,
                        "release_count": len(published),
                        "installed_version_published": installed in published,
                        "installed_version_has_active_artifacts": published.get(installed),
                        "references": sorted({link for ref in refs if (link := url(ref))}),
                    }
                    if installed not in published:
                        dep.errors.append("Installed version is absent from public PyPI metadata")
                    elif not published[installed]:
                        dep.errors.append("Installed version is yanked or lacks public artifacts")
            all_cves = {ident for aliases in by_id for ident in aliases if CVE.fullmatch(ident)}
            for source in ("nvd", "kev", "epss"):
                if all_cves and source in self.enabled:
                    failed = (
                        (source == "kev" and kev is None)
                        or (source == "nvd" and any(nvd_results[i][1] for i in all_cves))
                        or (source == "epss" and any(i in epss_errors for i in all_cves))
                    )
                    dep.sources[source] = "PARTIAL" if failed else "OK"
                    if failed:
                        dep.errors.append(f"{source}: enrichment incomplete")
            enrichment = [state for source, state in dep.sources.items() if source not in {"osv", "github"}]
            if enrichment:
                dep.enrichment_status = (
                    "PARTIAL" if any(s in {"ERROR", "PARTIAL"} for s in enrichment) else "COMPLETE"
                )
            self.summarize_dependency(dep)
            if dep.vulnerabilities and dep.scan_status == "COMPLETE":
                fixes = {Version(fix) for vuln in dep.vulnerabilities for fix in vuln.fixed_versions}
                releases = public_releases.get(key[0])
                candidates[key] = [
                    (key[0], str(fix))
                    for fix in sorted(fixes)
                    if fix > Version(key[1])
                    and not fix.is_prerelease
                    and (releases is None or releases.get(fix))
                ][:20]
        candidate_keys = {item for fixes in candidates.values() for item in fixes}
        checked = {key: scanned[key] for key in candidate_keys & scanned.keys()}
        checked.update(self.detect(sorted(candidate_keys - checked.keys()), "Validating remediation"))
        self.progress("Evaluating remediation", 0, len(checked))
        # Evaluate each candidate once, even when several installed versions share it.
        verified = set()
        for index, (candidate, scans) in enumerate(checked.items(), 1):
            hits, sources, errors = self.evaluate(candidate, scans)
            if sources and not hits and not errors:
                verified.add(candidate)
            if index % 100 == 0 or index == len(checked):
                self.progress("Evaluating remediation", index, len(checked))
        for key, dep in targets.items():
            chosen = next(
                (candidate[1] for candidate in candidates.get(key, []) if candidate in verified), None
            )
            dep.recommended_fixed_version = chosen
            for vuln in dep.vulnerabilities:
                vuln.recommended_fixed_version = chosen
                vuln.remediation_recommendation = (
                    f"Evaluate upgrade to {chosen}. Validate application compatibility."
                    if chosen
                    else "No candidate was verified across enabled detection sources. Review advisory and mitigations."
                )
        return self.source_status()

    @staticmethod
    def public_releases(project):
        releases = {}
        if project is not None:
            for release, files in project["releases"].items():
                try:
                    releases[Version(release)] = (
                        any(isinstance(item, dict) and item.get("yanked") is False for item in files)
                        if isinstance(files, list)
                        else False
                    )
                except InvalidVersion:
                    continue
        return releases

    @staticmethod
    def summarize_dependency(dep):
        rows = dep.vulnerabilities
        if not rows:
            return
        dep.vulnerability_count = len(rows)
        dep.highest_severity = max((v.severity for v in rows), key=SEVERITIES.index)
        dep.highest_cvss_score = max((v.cvss_score for v in rows if v.cvss_score is not None), default=None)
        dep.highest_epss_score = max((v.epss_score for v in rows if v.epss_score is not None), default=None)
        dep.kev_count = sum(v.cisa_kev is True for v in rows)
        dep.remediation_priority = min((v.remediation_priority for v in rows), key=PRIORITIES.index)

    def source_status(self):
        return [
            {
                "source": source,
                "type": "detection" if source in {"osv", "github"} else "enrichment",
                "status": (
                    "DISABLED"
                    if source not in self.enabled
                    else "PARTIAL"
                    if self.errors[source] and source in self.success
                    else "FAILED"
                    if self.errors[source]
                    else "AVAILABLE"
                    if source in self.success
                    else "NOT_QUERIED"
                ),
                **dict(self.http.stats[source]),
                "errors_detail": sorted(self.errors[source]),
            }
            for source in ("osv", "github", "nvd", "kev", "epss", "pypi")
        ]


def summary(dependencies):
    valid = [d for d in dependencies if d.normalized_version is not None]
    occurrences = [v for d in valid for v in d.vulnerabilities]
    statuses = Counter(d.status for d in dependencies)
    unique = {v.vulnerability_id for v in occurrences}
    fixed = {v.vulnerability_id for v in occurrences if v.fixed_versions}
    return {
        "total_valid_records": len(valid),
        "total_invalid_records": len(dependencies) - len(valid),
        "total_unique_packages": len({d.normalized_package_name for d in valid}),
        "total_unique_package_versions": len(valid),
        "total_packages_scanned": sum(
            d.scanned_at is not None and bool(d.sources.keys() & {"osv", "github"}) for d in valid
        ),
        "total_vulnerable_packages": len({d.normalized_package_name for d in valid if d.vulnerabilities}),
        "total_vulnerable_package_versions": statuses["VULNERABLE"],
        "total_packages_without_known_vulnerabilities": statuses["NO_KNOWN_VULNERABILITIES"],
        "total_inconclusive_packages": statuses["INCONCLUSIVE"],
        "total_unique_vulnerabilities": len(unique),
        "total_vulnerability_occurrences": len(occurrences),
        "severity_distribution": dict(Counter(v.severity for v in occurrences)),
        "priority_distribution": dict(Counter(v.remediation_priority for v in occurrences)),
        "status_distribution": dict(statuses),
        "total_kev_vulnerabilities": len({v.vulnerability_id for v in occurrences if v.cisa_kev is True}),
        "total_vulnerabilities_with_fix": len(fixed),
        "total_vulnerabilities_without_known_fix": len(unique - fixed),
    }
