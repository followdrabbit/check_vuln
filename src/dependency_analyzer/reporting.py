import base64
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from .transport import atomic

ROOT = Path(__file__).resolve().parents[2]
ASSETS = Path(__file__).parent / "assets"
REPORT = "dependency_vulnerability_report"


def payload(report):
    return json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2)


def script_data(serialized):
    return serialized.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def write_reports(report, output, format_, input_path):
    schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(report)
    serialized = payload(report)
    results = []
    for ext in ("html", "json") if format_ == "both" else (format_,):
        path = output / f"{REPORT}.{ext}"
        if path.resolve() == input_path.resolve() or (path.exists() and path.samefile(input_path)):
            raise ValueError("Report path overlaps with input")
        results.append(path)
    for path in results:
        if path.suffix == ".json":
            atomic(path, serialized + "\n")
        else:
            template = (ASSETS / "report.html").read_text(encoding="utf-8")
            css = (ASSETS / "styles.css").read_text(encoding="utf-8")
            js = (ASSETS / "dashboard.js").read_text(encoding="utf-8")
            template = template.replace("%%CSS_HASH%%", integrity(css)).replace("%%JS_HASH%%", integrity(js))
            template = template.replace("%%STYLE%%", css).replace("%%SCRIPT%%", js)
            atomic(path, template.replace("%%DATA%%", script_data(serialized)))
    return results


def integrity(content):
    encoded = base64.b64encode(hashlib.sha256(content.encode("utf-8")).digest()).decode("ascii")
    return "sha256-" + encoded
