"""Safe `flawx.yml` settings preview and save logic for the dashboard. Task: FX-089."""

from __future__ import annotations

import difflib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from flawx.config import (
    _ENV_PATTERN,
    CONFIG_FILENAME,
    Config,
    ConfigError,
    dump_config,
    validate_yaml_config,
)
from flawx.core.redact import _PEM_BLOCK

BACKUP_FILENAME = "flawx.yml.bak"

_RAW_TOKEN_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bsk-proj-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)
_AUTH_SCHEME_RAW = re.compile(r"^\s*(?:bearer|basic|token)\s+(.+)$", re.IGNORECASE)


@dataclass(frozen=True)
class SettingsState:
    project_root: Path
    exists: bool
    config: Config
    raw_yaml: str
    has_comments: bool
    load_error: str | None = None


@dataclass(frozen=True)
class SettingsPreview:
    proposed_yaml: str
    config: Config
    diff: str
    lost_comments: bool


def _has_comments(text: str) -> bool:
    return any(line.lstrip().startswith("#") for line in text.splitlines())


def require_project_dir(raw_path: str) -> Path:
    """Validate an absolute project directory path typed by the user (UI_PLAN §4)."""
    cleaned = raw_path.strip().strip('"')
    if not cleaned:
        raise ValueError("Choose or enter an absolute project folder path.")
    path = Path(cleaned).expanduser()
    if not path.is_absolute():
        raise ValueError("Project path must be absolute, e.g. C:\\code\\my-app")
    if not path.is_dir():
        raise ValueError(f"Project folder not found: {path}")
    return path.resolve()


def load_settings(project_root: Path) -> SettingsState:
    """Load current `flawx.yml` (or defaults) for editing without expanding secrets."""
    cfg_path = project_root / CONFIG_FILENAME
    if cfg_path.is_file():
        raw_yaml = cfg_path.read_text(encoding="utf-8")
        try:
            config = validate_yaml_config(raw_yaml)
            load_error = None
        except ConfigError as exc:
            config = Config()
            load_error = str(exc)
        return SettingsState(
            project_root=project_root,
            exists=True,
            config=config,
            raw_yaml=raw_yaml,
            has_comments=_has_comments(raw_yaml),
            load_error=load_error,
        )
    defaults = Config()
    return SettingsState(
        project_root=project_root,
        exists=False,
        config=defaults,
        raw_yaml=dump_config(defaults),
        has_comments=False,
    )


def _check_auth_value(value: str, loc: str) -> None:
    stripped = value.strip()
    if not stripped:
        return
    if not _ENV_PATTERN.search(stripped):
        raise ConfigError(
            f"{loc}: auth values must reference an environment variable using ${{ENV_VAR}}, "
            "not a raw token or password."
        )
    match = _AUTH_SCHEME_RAW.match(stripped)
    if match and not _ENV_PATTERN.fullmatch(match.group(1).strip()):
        # Allow e.g. "Bearer ${TOKEN}" but forbid extra hardcoded secret material alongside it
        remainder = _ENV_PATTERN.sub("", match.group(1)).strip()
        if any(p.search(stripped) for p in _RAW_TOKEN_PATTERNS) or len(remainder) >= 8:
            raise ConfigError(
                f"{loc}: auth values must use ${{ENV_VAR}} placeholders without raw token material."
            )


def check_no_raw_secrets(yaml_text: str) -> None:
    """Block raw tokens, private keys, or non-${ENV} auth headers/cookies."""
    if _PEM_BLOCK.search(yaml_text):
        raise ConfigError(
            "Refusing to save a private key in flawx.yml. Store secrets in environment variables "
            "and reference them with ${ENV_VAR}."
        )
    for pattern in _RAW_TOKEN_PATTERNS:
        if pattern.search(yaml_text):
            raise ConfigError(
                "Refusing to save a value that looks like a raw secret or token. Store it in an "
                "environment variable and reference it as ${ENV_VAR} instead."
            )
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError:
        return  # let validate_yaml_config report exact YAML syntax error
    if not isinstance(parsed, Mapping):
        return
    url_cfg = parsed.get("url")
    if not isinstance(url_cfg, Mapping):
        return
    for block_name in ("auth", "auth_b"):
        auth_block = url_cfg.get(block_name)
        if not isinstance(auth_block, Mapping):
            continue
        for map_name in ("headers", "cookies"):
            entries = auth_block.get(map_name)
            if isinstance(entries, Mapping):
                for key, val in entries.items():
                    if isinstance(val, str):
                        _check_auth_value(val, f"url.{block_name}.{map_name}.{key}")


def _raw_mapping(project_root: Path) -> dict[str, Any]:
    cfg_path = project_root / CONFIG_FILENAME
    if not cfg_path.is_file():
        return Config().model_dump(mode="json")
    try:
        loaded = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{CONFIG_FILENAME}: invalid YAML: {exc}") from exc
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ConfigError(f"{CONFIG_FILENAME}: top level must be a mapping of settings")
    return dict(loaded)


def parse_header_lines(raw: str) -> dict[str, str]:
    """Parse `Header: Value` lines into a dict, requiring `Header: Value` syntax."""
    headers: dict[str, str] = {}
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        if ":" not in text:
            raise ConfigError(
                f"Invalid header line {text!r}. Use 'Header-Name: Bearer ${{ENV_VAR}}' format."
            )
        name, value = text.split(":", 1)
        clean_name = name.strip()
        if not clean_name:
            raise ConfigError(f"Missing header name in {text!r}.")
        headers[clean_name] = value.strip()
    return headers


def format_header_lines(headers: Mapping[str, str]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers.items())


def parse_list_lines(raw: str) -> list[str]:
    return [part.strip() for line in raw.splitlines() for part in line.split(",") if part.strip()]


def build_yaml_from_form(
    project_root: Path,
    *,
    profile: str,
    fail_on: str,
    formats: Sequence[str],
    code_exclude: list[str],
    url_targets: list[str],
    auth_headers: dict[str, str],
    auth_b_headers: dict[str, str],
    url_har: str | None,
    url_openapi: str | None,
    image_targets: list[str],
) -> str:
    """Merge form fields into existing project YAML keys (preserving `${ENV}` placeholders)."""
    raw = _raw_mapping(project_root)
    raw["profile"] = profile
    raw["fail_on"] = fail_on

    report = dict(raw.get("report") or {})
    report["formats"] = list(formats)
    raw["report"] = report

    code = dict(raw.get("code") or {})
    code["exclude"] = code_exclude
    raw["code"] = code

    url = dict(raw.get("url") or {})
    url["targets"] = url_targets
    auth = dict(url.get("auth") or {})
    auth["headers"] = auth_headers
    url["auth"] = auth
    auth_b = dict(url.get("auth_b") or {})
    auth_b["headers"] = auth_b_headers
    url["auth_b"] = auth_b
    url["har"] = url_har or None
    url["openapi"] = url_openapi or None
    raw["url"] = url

    image = dict(raw.get("image") or {})
    image["targets"] = image_targets
    raw["image"] = image

    yaml_text = yaml.safe_dump(raw, sort_keys=False, allow_unicode=True)
    # Normalize any missing optional defaults cleanly when starting from an empty file
    validate_yaml_config(yaml_text)
    return yaml_text


def preview_settings(project_root: Path, proposed_yaml: str) -> SettingsPreview:
    """Validate proposed `flawx.yml` text (including secrets check) and compute a unified diff."""
    check_no_raw_secrets(proposed_yaml)
    config = validate_yaml_config(proposed_yaml)
    cfg_path = project_root / CONFIG_FILENAME
    old_text = cfg_path.read_text(encoding="utf-8") if cfg_path.is_file() else ""
    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            proposed_yaml.splitlines(keepends=True),
            fromfile="flawx.yml (current)" if cfg_path.is_file() else "flawx.yml (new)",
            tofile="flawx.yml (proposed)",
        )
    )
    lost_comments = _has_comments(old_text) and not _has_comments(proposed_yaml)
    return SettingsPreview(
        proposed_yaml=proposed_yaml,
        config=config,
        diff=diff,
        lost_comments=lost_comments,
    )


def save_settings(project_root: Path, proposed_yaml: str) -> Path:
    """Validate `proposed_yaml`, back up existing `flawx.yml` to `.bak`, and write `flawx.yml`."""
    preview_settings(project_root, proposed_yaml)
    cfg_path = project_root / CONFIG_FILENAME
    if cfg_path.is_file():
        bak_path = project_root / BACKUP_FILENAME
        bak_path.write_text(cfg_path.read_text(encoding="utf-8"), encoding="utf-8")
    normalized = proposed_yaml if proposed_yaml.endswith("\n") else proposed_yaml + "\n"
    cfg_path.write_text(normalized, encoding="utf-8", newline="\n")
    return cfg_path
