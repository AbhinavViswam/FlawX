"""Config loading tests (FX-003)."""

from __future__ import annotations

from pathlib import Path

import pytest

from flawx.config import Config, ConfigError, load_config
from flawx.models import Profile, Severity

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = REPO_ROOT / "flawx.example.yml"


def write_config(root: Path, text: str) -> Path:
    path = root / "flawx.yml"
    path.write_text(text, encoding="utf-8")
    return path


def test_config_example_file_equals_defaults(tmp_path: Path) -> None:
    assert load_config(tmp_path, config_path=EXAMPLE) == Config()


def test_config_no_file_gives_defaults(tmp_path: Path) -> None:
    config = load_config(tmp_path)
    assert config == Config()
    assert config.profile is Profile.STANDARD
    assert config.ai.enabled is False


def test_config_empty_file_gives_defaults(tmp_path: Path) -> None:
    write_config(tmp_path, "")
    assert load_config(tmp_path) == Config()


def test_config_reads_project_file(tmp_path: Path) -> None:
    write_config(tmp_path, "profile: quick\nurl:\n  targets: ['http://localhost:3000']\n")
    config = load_config(tmp_path)
    assert config.profile is Profile.QUICK
    assert config.url.targets == ["http://localhost:3000"]
    assert config.code.git_history is True


def test_config_expands_env_vars(tmp_path: Path) -> None:
    write_config(
        tmp_path, 'url:\n  auth:\n    headers:\n      Authorization: "Bearer ${FLAWX_TOKEN}"\n'
    )
    config = load_config(tmp_path, env={"FLAWX_TOKEN": "fake-token"})
    assert config.url.auth.headers == {"Authorization": "Bearer fake-token"}


def test_config_missing_env_var_names_variable_and_key(tmp_path: Path) -> None:
    write_config(tmp_path, "url:\n  auth:\n    cookies:\n      sid: ${NOPE_NOT_SET}\n")
    with pytest.raises(ConfigError, match=r"url\.auth\.cookies\.sid.*NOPE_NOT_SET"):
        load_config(tmp_path, env={})


def test_config_unknown_key_is_readable_error(tmp_path: Path) -> None:
    write_config(tmp_path, "profil: quick\n")
    with pytest.raises(ConfigError, match=r"flawx\.yml: profil: unknown setting"):
        load_config(tmp_path)


def test_config_wrong_type_is_readable_error(tmp_path: Path) -> None:
    write_config(tmp_path, "url:\n  active: maybe\n")
    with pytest.raises(ConfigError, match=r"flawx\.yml: url\.active: .*boolean"):
        load_config(tmp_path)


def test_config_invalid_enum_value_rejected(tmp_path: Path) -> None:
    write_config(tmp_path, "report:\n  formats: [pdf]\n")
    with pytest.raises(ConfigError, match=r"report\.formats\.0"):
        load_config(tmp_path)


def test_config_invalid_yaml_rejected(tmp_path: Path) -> None:
    write_config(tmp_path, "profile: [unclosed\n")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(tmp_path)


def test_config_non_mapping_rejected(tmp_path: Path) -> None:
    write_config(tmp_path, "- just\n- a list\n")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(tmp_path)


def test_config_explicit_missing_path_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path, config_path=tmp_path / "missing.yml")


def test_config_overrides_win_over_file(tmp_path: Path) -> None:
    write_config(tmp_path, "profile: quick\nfail_on: low\n")
    config = load_config(
        tmp_path,
        overrides={
            "profile": "deep",
            "url.targets": ["http://127.0.0.1:8080"],
            "fail_on": "critical",
        },
    )
    assert config.profile is Profile.DEEP
    assert config.url.targets == ["http://127.0.0.1:8080"]
    assert config.fail_on is Severity.CRITICAL


def test_config_default_exclude_skips_caches_venvs_and_flawx_output() -> None:
    import re

    from flawx.runners.gitleaks import exclude_regex

    exclude = Config().code.exclude
    for folder in ("node_modules", "__pycache__", ".venv", "venv", ".git", ".flawx"):
        assert folder in exclude
    patterns = [re.compile(exclude_regex(p)) for p in exclude]
    noisy = ["src/flawx/core/__pycache__/redact.cpython-314.pyc", ".venv/Lib/x.py", ".flawx/b.json"]
    for path in noisy:
        assert any(p.search(path) for p in patterns), path
    assert not any(p.search("src/flawx/core/redact.py") for p in patterns)
