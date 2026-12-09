import csv
import hashlib
import io
import json
import re
from pathlib import Path
from urllib.parse import quote
from zipfile import ZipFile

from openpyxl import load_workbook
from packaging.utils import InvalidName, canonicalize_name
from packaging.version import InvalidVersion, Version

from .models import Dependency

PACKAGE = {"package", "library", "dependency", "name", "biblioteca"}
VERSION = {"version", "installed_version", "versão", "versao"}


class InventoryError(ValueError):
    pass


def read_bounded(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise InventoryError("Expected a regular input file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise InventoryError("File exceeds configured size limit")
    return data


def tabular(rows):
    rows = iter(rows)
    header = next((row for row in rows if row and any(v not in ("", None) for v in row)), ())
    names = [str(cell).strip().casefold() for cell in header]
    indices = [[i for i, name in enumerate(names) if name in aliases] for aliases in (PACKAGE, VERSION)]
    if any(len(matches) != 1 for matches in indices):
        raise InventoryError("Expected one package column and one version column")
    for row in rows:
        if row and any(v not in ("", None) for v in row):
            yield tuple(row[i[0]] if i[0] < len(row) else None for i in indices) + (False,)


def rows_for(data, extension, limit):
    if extension == ".xlsx":
        with ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > 2048 or sum(item.file_size for item in members) > limit:
                raise InventoryError("Workbook exceeds expansion limits")
        workbook = load_workbook(io.BytesIO(data), read_only=True, keep_links=False)
        try:
            if (workbook.active.max_column or 0) > 128 or (workbook.active.max_row or 0) > 100001:
                raise InventoryError("Workbook dimensions exceed limits")
            values = (
                tuple(cell.value if cell.data_type != "f" else "[formula]" for cell in row)
                for row in workbook.active.iter_rows(max_col=128, max_row=workbook.active.max_row)
            )
            yield from tabular(values)
        finally:
            workbook.close()
        return
    if extension not in {".txt", ".csv", ".json"}:
        raise InventoryError("Unsupported inventory extension")
    content = data.decode("utf-8-sig")
    if extension == ".json":
        records = json.loads(content)
        if not isinstance(records, list):
            raise InventoryError("Expected a JSON array")
        for record in records:
            if not isinstance(record, dict):
                yield None, None, False
                continue
            values = [
                [value for key, value in record.items() if key.casefold().strip() in names]
                for names in (PACKAGE, VERSION)
            ]
            package, version = (items[0] if len(items) == 1 else None for items in values)
            yield package, version, False
    elif extension == ".csv":
        header = next((line for line in content.splitlines() if line.strip()), "")
        delimiter = max(",;\t|", key=header.count)
        yield from tabular(csv.reader(io.StringIO(content), delimiter=delimiter))
    else:
        for line in content.splitlines():
            line = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
            if not line:
                continue
            match = re.fullmatch(r"([^=]+)==([^=]*)", line)
            if match and not re.search(r"[;@/\\*<>~\[\]]", line):
                yield match[1], match[2], False
            else:
                yield line, None, bool(re.search(r"[;@/\\*<>~=\[\]]|^-", line))


def inventory(path: Path, max_bytes: int, max_records: int):
    data = read_bounded(path, max_bytes)
    dependencies, seen = [], set()
    duplicate = total = 0
    for total, (name, version, unsupported) in enumerate(rows_for(data, path.suffix.lower(), max_bytes), 1):
        if total > max_records:
            raise InventoryError("Inventory exceeds record limit")
        dep = Dependency(
            f"row-{total}",
            name if isinstance(name, str) else None,
            version if isinstance(version, str) else None,
        )
        try:
            if unsupported or (isinstance(version, str) and re.search(r"[;@/\\*<>~=]", version)):
                dep.status = "UNSUPPORTED_INPUT"
                dep.errors.append("Exact installed version required")
            else:
                dep.normalized_package_name = canonicalize_name(
                    (dep.original_package_name or "").strip(), validate=True
                )
                version_value = Version((dep.original_version or "").strip())
                dep.normalized_version = str(version_value)
                key = dep.normalized_package_name, version_value
                if key in seen:
                    duplicate += 1
                    continue
                seen.add(key)
                identity = f"pkg:pypi/{key[0]}@{quote(dep.normalized_version, safe='')}"
                dep.purl = dep.dependency_id = identity
        except (InvalidName, InvalidVersion):
            dep.status = "INVALID_INPUT"
            dep.errors.append("Invalid package name or PEP 440 version")
        dependencies.append(dep)
    return dependencies, {
        "input_file_name": path.name,
        "input_file_sha256": hashlib.sha256(data).hexdigest(),
        "total_input_records": total,
        "total_duplicate_records": duplicate,
    }
