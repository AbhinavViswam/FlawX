"""Loads flawx.yml + CLI overrides into a validated Config model. Task: FX-003.

The `flawx.yml` format is a CONTRACT: it is exactly `flawx.example.yml` at the repo root, and the
defaults below equal that file's values (a unit test enforces this). Unknown keys are errors so
typos are caught instead of being silently ignored.

Load order: YAML file -> `${VAR}` expansion in string values -> dotted-key CLI overrides ->
validation.
Relative paths (`output_dir`, `baseline`, `code.paths`, `url.har`,
`url.openapi`) are relative to the scanned
project root; consumers resolve them.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from flawx.models import Profile, Severity

CONFIG_FILENAME = "flawx.yml"

CodeScanner = Literal["opengrep", "trivy", "gitleaks", "osv"]
DEFAULT_EXCLUDE = (
    "node_modules",
    "dist",
    ".next",
    "coverage",
    ".git",
    ".flawx",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
)
ReportFormat = Literal["html", "json", "sarif", "markdown", "badge"]
REPORT_FORMATS: tuple[str, ...] = get_args(ReportFormat)
AiProvider = Literal["ollama", "anthropic", "openai"]


def _default_scanners() -> list[CodeScanner]:
    return ["opengrep", "trivy", "gitleaks", "osv"]


def _default_formats() -> list[ReportFormat]:
    return ["html", "json"]


_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    """Config could not be loaded. The message is meant to be shown to the user as-is."""


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CodeConfig(_Section):
    paths: list[str] = Field(default_factory=lambda: ["."])
    # Build output, dependencies, VCS data, Python caches/venvs and FlawX's own output (FX-037).
    exclude: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDE))
    scanners: list[CodeScanner] = Field(default_factory=_default_scanners)
    git_history: bool = True


class AuthConfig(_Section):
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)


class UrlConfig(_Section):
    targets: list[str] = Field(default_factory=list)
    active: bool = False
    owned_domains: list[str] = Field(default_factory=list)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    # FX-062 (ADR-018): a second, lower-privileged user for IDOR/BOLA tests, and a HAR recording
    # of user A's (`auth`) browsing that lists the requests to replay.
    auth_b: AuthConfig = Field(default_factory=AuthConfig)
    har: Path | None = None
    openapi: Path | None = None  # FX-079 (ADR-019): OpenAPI/Swagger spec, GET operations replayed


class ImageConfig(_Section):
    # FX-076 (ADR-022): local container images scanned with `trivy image` (never pulled).
    targets: list[str] = Field(default_factory=list)


class ReportConfig(_Section):
    formats: list[ReportFormat] = Field(default_factory=_default_formats)
    output_dir: Path = Path(".flawx")


class AiConfig(_Section):
    enabled: bool = False
    provider: AiProvider = "ollama"
    model: str = ""


class Config(_Section):
    profile: Profile = Profile.STANDARD
    code: CodeConfig = Field(default_factory=CodeConfig)
    url: UrlConfig = Field(default_factory=UrlConfig)
    image: ImageConfig = Field(default_factory=ImageConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    fail_on: Severity = Severity.HIGH
    baseline: Path = Path(".flawx/baseline.json")
    ai: AiConfig = Field(default_factory=AiConfig)


def load_config(
    project_root: Path,
    config_path: Path | None = None,
    overrides: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> Config:
    """Build a Config from `flawx.yml` (if any), env vars and CLI overrides.

    - `config_path`: explicit file; must exist. Otherwise `<project_root>/flawx.yml` is used
      if present.
    - `overrides`: dotted keys, e.g. `{"profile": "deep", "url.targets": ["http://localhost:3000"]}`.
      They win over the file and are not env-expanded.
    - `env`: environment for `${VAR}` expansion (defaults to `os.environ`).
    """
    environ = os.environ if env is None else env
    source = "defaults"
    raw: dict[str, Any] = {}

    path = config_path if config_path is not None else project_root / CONFIG_FILENAME
    if config_path is not None and not config_path.is_file():
        raise ConfigError(f"Config file not found: {config_path}")
    if path.is_file():
        source = path.name
        raw = _read_yaml(path)
        raw = _expand_env(raw, environ, source, ())

    for dotted, value in (overrides or {}).items():
        _set_dotted(raw, dotted, value)

    try:
        return Config.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc, source)) from exc


def build_scan_config(
    project_root: Path | None = None,
    *,
    config_file: Path | None = None,
    profile: Profile | None = None,
    formats: Sequence[str] | None = None,
    output: Path | None = None,
    fail_on: Severity | None = None,
    urls: Sequence[str] = (),
    images: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
) -> Config:
    """Load `flawx.yml` (if any) and merge CLI/UI scan options into a Config."""
    overrides: dict[str, Any] = {}
    if profile is not None:
        overrides["profile"] = profile.value
    if formats:
        unknown = sorted(set(formats) - set(REPORT_FORMATS))
        if unknown:
            raise ConfigError(f"Unknown report format(s): {', '.join(unknown)}")
        overrides["report.formats"] = list(formats)
    if output is not None:
        overrides["report.output_dir"] = str(output)
    if fail_on is not None:
        overrides["fail_on"] = fail_on.value

    if project_root is not None:
        config = load_config(project_root, config_file, overrides, env=env)
    elif config_file is not None:
        config = load_config(config_file.parent, config_file, overrides, env=env)
        config = config.model_copy(update={"code": config.code.model_copy(update={"paths": []})})
    else:
        raw: dict[str, Any] = {}
        for dotted, value in overrides.items():
            _set_dotted(raw, dotted, value)
        try:
            config = Config.model_validate(raw)
        except ValidationError as exc:
            raise ConfigError(_format_validation_error(exc, "defaults")) from exc
        config = config.model_copy(update={"code": config.code.model_copy(update={"paths": []})})

    if urls:
        targets = [*config.url.targets, *(u for u in urls if u not in config.url.targets)]
        config = config.model_copy(
            update={"url": config.url.model_copy(update={"targets": targets})}
        )
    if images:
        img_targets = [*config.image.targets, *(i for i in images if i not in config.image.targets)]
        config = config.model_copy(
            update={"image": config.image.model_copy(update={"targets": img_targets})}
        )
    return config


def dump_config(config: Config) -> str:
    """Serialize a validated `Config` back to clean YAML text."""
    data = config.model_dump(mode="json")
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)


def validate_yaml_config(yaml_text: str) -> Config:
    """Validate raw `flawx.yml` text in a temp directory without needing live env secrets."""
    import tempfile

    raw_env_names = set(_ENV_PATTERN.findall(yaml_text))
    env = {
        **os.environ,
        **{name: os.environ.get(name, f"__flawx_env_{name}__") for name in raw_env_names},
    }
    with tempfile.TemporaryDirectory(prefix="flawx-cfg-") as tmp_dir:
        tmp_path = Path(tmp_dir) / CONFIG_FILENAME
        tmp_path.write_text(yaml_text, encoding="utf-8")
        return load_config(Path(tmp_dir), config_path=tmp_path, env=env)


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path.name}: invalid YAML: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"{path.name}: cannot read file: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name}: top level must be a mapping of settings")
    return data


def _expand_env(value: Any, env: Mapping[str, str], source: str, loc: tuple[str, ...]) -> Any:
    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in env:
                where = ".".join(loc) or "(root)"
                raise ConfigError(f"{source}: {where}: environment variable '{name}' is not set")
            return env[name]

        return _ENV_PATTERN.sub(replace, value)
    if isinstance(value, dict):
        return {k: _expand_env(v, env, source, (*loc, str(k))) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v, env, source, (*loc, str(i))) for i, v in enumerate(value)]
    return value


def _set_dotted(data: dict[str, Any], dotted: str, value: Any) -> None:
    keys = dotted.split(".")
    node = data
    for key in keys[:-1]:
        child = node.get(key)
        if not isinstance(child, dict):
            child = {}
            node[key] = child
        node = child
    node[keys[-1]] = value


def _format_validation_error(exc: ValidationError, source: str) -> str:
    lines = [f"Invalid configuration ({source}):"]
    for error in exc.errors():
        where = ".".join(str(part) for part in error["loc"]) or "(root)"
        message = error["msg"]
        if error["type"] == "extra_forbidden":
            message = "unknown setting (check the spelling against flawx.example.yml)"
        lines.append(f"  {source}: {where}: {message}")
    return "\n".join(lines)
