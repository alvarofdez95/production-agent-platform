"""Release version consistency and documentation hygiene checks (D1)."""

from __future__ import annotations

import tomllib
from pathlib import Path

from agent_platform import __version__

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_release_version_consistency_across_package_docker_and_changelog() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project_version = str(pyproject["project"]["version"])
    assert project_version == __version__
    assert project_version == "0.2.0"

    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f"ARG APP_VERSION={project_version}" in dockerfile

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{project_version}]" in changelog


def test_release_documentation_hygiene_and_secret_safety() -> None:
    docs = (
        REPO_ROOT / "README.md",
        REPO_ROOT / "CHANGELOG.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "docs" / "ARCHITECTURE.md",
        REPO_ROOT / "docs" / "AWS_DEPLOYMENT.md",
        REPO_ROOT / "docs" / "API_REFERENCE.md",
    )
    for doc_path in docs:
        assert doc_path.is_file(), f"Missing required release doc: {doc_path}"
        text = doc_path.read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Em-dash found in {doc_path.name}"
        assert "<br/>" not in text.lower(), f"<br/> found in {doc_path.name}"
        assert "/Users/" not in text, f"Local machine path leaked in {doc_path.name}"
        assert "PLAN_MEJORA" not in text, f"Untracked internal plan referenced in {doc_path.name}"
        for secret_prefix in ("sk-ant-", "sk-proj-", "AKIA"):
            assert secret_prefix not in text, f"Secret prefix {secret_prefix} in {doc_path.name}"
