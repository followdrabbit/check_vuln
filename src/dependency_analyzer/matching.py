from dataclasses import dataclass, field

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version


@dataclass
class Match:
    applies: bool = False
    uncertain: bool = False
    ranges: list = field(default_factory=list)
    fixes: set = field(default_factory=set)


def interval(events, installed, output):
    if not isinstance(events, list) or not events:
        raise ValueError("Missing events")
    lower = None
    active = False
    limits = [event["limit"] for event in events if isinstance(event, dict) and set(event) == {"limit"}]
    if any(not isinstance(limit, str) for limit in limits):
        raise ValueError("Invalid limit")
    cap = None if not limits or "*" in limits else max(Version(limit) for limit in limits)
    events = [event for event in events if not isinstance(event, dict) or set(event) != {"limit"}]
    if (
        not events
        or any("fixed" in e for e in events if isinstance(e, dict))
        and any("last_affected" in e for e in events if isinstance(e, dict))
    ):
        raise ValueError("Incompatible interval events")
    affected, fixes = False, set()
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise ValueError("Invalid event")
        kind, raw = next(iter(event.items()))
        if not isinstance(raw, str):
            raise TypeError("Invalid version boundary")
        if kind == "introduced" and not active:
            lower = None if raw == "0" else Version(raw)
            active = True
        elif kind in {"fixed", "last_affected"} and active:
            upper = Version(raw)
            if lower is not None and upper < lower:
                raise ValueError("Inverted interval")
            active = False
            if (lower is None or installed >= lower) and (
                installed <= upper if kind == "last_affected" else installed < upper
            ):
                affected = True
            if kind == "fixed":
                fixes.add(str(upper))
        else:
            raise ValueError("Unsupported event sequence")
    if cap is None or installed < cap:
        output.applies |= affected or (active and (lower is None or installed >= lower))
    output.fixes.update(fixes)


def match(source, record, name, version):
    installed = Version(version)
    result = Match()
    if not isinstance(record, dict):
        return Match(uncertain=True)
    if record.get("withdrawn") or record.get("withdrawn_at"):
        return result
    key = "affected" if source == "osv" else "vulnerabilities"
    rows = record.get(key)
    if not isinstance(rows, list) or not rows:
        return Match(uncertain=True)
    matched_package = False
    for row in rows:
        package = row.get("package", {}) if isinstance(row, dict) else {}
        if not isinstance(package, dict):
            result.uncertain = True
            continue
        ecosystem = "PyPI" if source == "osv" else "pip"
        if package.get("ecosystem") != ecosystem:
            result.uncertain |= not isinstance(package.get("ecosystem"), str)
            continue
        try:
            package_name = canonicalize_name(package["name"], validate=True)
        except (TypeError, KeyError, InvalidName):
            result.uncertain = True
            continue
        if package_name != name:
            continue
        matched_package = True
        if source == "github":
            spec = row.get("vulnerable_version_range")
            try:
                if not isinstance(spec, str) or not spec.strip():
                    raise ValueError("Missing GitHub range")
                result.ranges.append(spec)
                result.applies |= SpecifierSet(spec).contains(installed, prereleases=True)
                fixed = row.get("first_patched_version")
                if isinstance(fixed, dict):
                    fixed = fixed.get("identifier")
                if fixed:
                    result.fixes.add(str(Version(fixed)))
            except (ValueError, TypeError, InvalidSpecifier):
                result.uncertain = True
            continue
        versions, ranges = row.get("versions", []), row.get("ranges", [])
        if not isinstance(versions, list) or not isinstance(ranges, list):
            result.uncertain = True
            continue
        if not versions and not ranges:
            result.uncertain = True
        for item in versions:
            try:
                result.applies |= installed == Version(item)
            except (TypeError, InvalidVersion):
                result.uncertain = True
        if versions:
            result.ranges.append({"versions": versions})
        for affected in ranges:
            result.ranges.append(affected)
            try:
                if not isinstance(affected, dict):
                    raise TypeError("Invalid range")
                if affected.get("type") != "ECOSYSTEM":
                    # Git and SemVer cannot be compared as PyPI version ranges.
                    if not versions:
                        result.uncertain = True
                    continue
                interval(affected.get("events"), installed, result)
            except (ValueError, TypeError):
                result.uncertain = True
    if source == "osv" and not matched_package:
        result.uncertain = True
    return result
