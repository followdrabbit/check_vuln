import argparse
import math
import os
import tomllib
from pathlib import Path

from packaging.utils import canonicalize_name

from . import TOOL, VERSION
from .inventory import read_bounded
from .transport import HOSTS

DEFAULTS = {
    "output": "reports",
    "providers": ["osv", "kev", "epss"],
    "timeout": 15.0,
    "max_workers": 6,
    "batch_size": 200,
    "cache": False,
    "cache_ttl": 86400,
    "cache_dir": ".analyzer-cache",
    "offline": False,
    "fail_on": "none",
    "strict": False,
    "format": "both",
    "verbose": False,
    "quiet": False,
    "retries": 2,
    "max_retry_wait": 20.0,
    "max_input_bytes": 32 * 1024 * 1024,
    "max_response_bytes": 16 * 1024 * 1024,
    "max_records": 10000,
    "private_patterns": [],
    "allowlist": [],
    "epss_threshold": 0.1,
}
BOUNDS = {
    "timeout": (0.1, 300),
    "max_workers": (1, 16),
    "batch_size": (1, 500),
    "cache_ttl": (1, 31536000),
    "retries": (0, 5),
    "max_retry_wait": (0, 60),
    "max_records": (1, 100000),
    "max_input_bytes": (1, 128 * 1024 * 1024),
    "max_response_bytes": (1, 64 * 1024 * 1024),
    "epss_threshold": (0, 1),
}
CHOICES = {"fail_on": ("none", "low", "medium", "high", "critical"), "format": ("both", "html", "json")}


def convert(key, value):
    default = DEFAULTS[key]
    if isinstance(default, list):
        value = value.split(",") if isinstance(value, str) else value
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError("Expected a list of strings")
        value = list(dict.fromkeys(item.strip().lower() for item in value if item.strip()))
    elif isinstance(default, bool):
        if isinstance(value, str):
            value = {"true": True, "false": False, "1": True, "0": False}.get(value.lower())
        if type(value) is not bool:
            raise ValueError("Expected a boolean")
    elif type(default) in (int, float):
        if isinstance(value, str):
            value = type(default)(value)
        if type(value) not in ((int,) if type(default) is int else (int, float)):
            raise ValueError("Expected a number")
    elif not isinstance(value, str) or not value:
        raise ValueError("Expected a non-empty string")
    if key in BOUNDS:
        low, high = BOUNDS[key]
        if not math.isfinite(value) or not low <= value <= high:
            raise ValueError("Value outside allowed range")
    if key in CHOICES and value not in CHOICES[key]:
        raise ValueError("Unknown choice")
    if key == "providers" and set(value) - HOSTS.keys():
        raise ValueError("Unknown provider")
    if key == "allowlist":
        value = [canonicalize_name(item, validate=True) for item in value]
    return value


def load_config(argv):
    parser = argparse.ArgumentParser(description=TOOL)
    parser.add_argument("--input", required=True, help="Inventory in TXT, CSV, JSON or XLSX")
    parser.add_argument("--config", help="TOML configuration")
    parser.add_argument("--version", action="version", version=VERSION)
    flags = {
        "output",
        "providers",
        "timeout",
        "max_workers",
        "batch_size",
        "cache_ttl",
        "offline",
        "fail_on",
        "strict",
        "verbose",
        "quiet",
        "format",
    }
    for key in sorted(flags):
        parser.add_argument(
            "--" + key.replace("_", "-"),
            default=None,
            **({"action": "store_true"} if isinstance(DEFAULTS[key], bool) else {}),
        )
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument("--cache", action="store_true", default=None)
    cache.add_argument("--no-cache", action="store_false", dest="cache")
    try:
        args = vars(parser.parse_args(argv))
    except SystemExit as error:
        if error.code == 2:
            raise SystemExit(1) from None
        raise
    path = Path(args.pop("input"))
    file = args.pop("config")
    supplied = tomllib.loads(read_bounded(Path(file), 1048576).decode("utf-8")) if file else {}
    if supplied.keys() - DEFAULTS.keys():
        raise ValueError("Unknown configuration key")
    config = {}
    for key, default in DEFAULTS.items():
        env = os.getenv("DVA_" + key.upper(), supplied.get(key, default))
        try:
            config[key] = convert(key, args[key] if args.get(key) is not None else env)
        except (ValueError, TypeError, OverflowError):
            raise ValueError(f"Invalid configuration: {key}") from None
    return path, config
