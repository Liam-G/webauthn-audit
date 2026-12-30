"""Run the shell of the GitHub Action and release workflow, and check release metadata."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

from webauthn_audit import __version__
from webauthn_audit.catalog import RULES

ROOT = Path(__file__).resolve().parents[1]
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def release_workflow() -> str:
    return (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")


def shell_block(text: str, marker: str) -> str:
    """Return the first `run: |` block after marker."""
    lines = text[text.index(marker) :].splitlines()
    start = next(index for index, line in enumerate(lines) if line.strip() == "run: |")
    indent = len(lines[start]) - len(lines[start].lstrip())
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body))


def job(text: str, name: str) -> str:
    match = re.search(rf"^  {re.escape(name)}:\n(?:(?:    .*)?\n)+", text + "\n", re.MULTILINE)
    assert match is not None, name
    return match.group(0)


def run_shell(
    script: str, cwd: Path, env: dict[str, str], **stubs: str
) -> subprocess.CompletedProcess[str]:
    """Run a block the way GitHub runs `shell: bash`, with stubs first on PATH."""
    assert BASH is not None
    bin_dir = cwd / "stub-bin"
    bin_dir.mkdir(exist_ok=True)
    for name, body in stubs.items():
        stub = bin_dir / name.replace("_", "-")
        stub.write_text(f"#!{BASH}\n{body}\n", encoding="utf-8")
        stub.chmod(0o755)
    return subprocess.run(
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=cwd,
        env={"PATH": f"{bin_dir}:{os.environ['PATH']}", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


RECORD_ARGUMENTS = 'printf "%s\\n" "$@" > args'


def action_inputs(tmp_path: Path, **overrides: str) -> dict[str, str]:
    """The step environment, with the defaults declared in action.yml."""

    def default(name: str) -> str:
        block = ACTION[ACTION.index(f"  {name}:\n") :]
        match = re.search(r'^    default: "?([^"\n]*)"?$', block, re.MULTILINE)
        assert match is not None
        return match.group(1)

    return {
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
        "ACTION_PATH": str(ROOT),
        "WEBAUTHN_ARTIFACTS": "a.json",
        "WEBAUTHN_PROFILE": default("profile"),
        "WEBAUTHN_CONFIG": "",
        "WEBAUTHN_FAIL_ON": default("fail-on"),
        "WEBAUTHN_VERIFY_CRYPTO": default("verify-crypto"),
        **overrides,
    }


def lint_arguments(tmp_path: Path, **overrides: str) -> list[str]:
    done = run_shell(
        shell_block(ACTION, "name: Run webauthn-audit"),
        tmp_path,
        action_inputs(tmp_path, **overrides),
        webauthn_audit=RECORD_ARGUMENTS,
    )
    assert done.returncode == 0, done.stderr
    return (tmp_path / "args").read_text(encoding="utf-8").splitlines()


@needs_bash
@pytest.mark.parametrize(
    "value", ["a.json b.json c", "a.json\nb.json\nc\n", "\n  a.json\n\tb.json  c\n"]
)
def test_action_reads_every_artifact(tmp_path: Path, value: str) -> None:
    arguments = lint_arguments(tmp_path, WEBAUTHN_ARTIFACTS=value)
    assert arguments[:4] == ["lint", "a.json", "b.json", "c"]


@needs_bash
@pytest.mark.parametrize(("value", "expected"), [("", 3), (" \n\t\n", 3), ("a.json", 0)])
def test_action_rejects_blank_artifacts(tmp_path: Path, value: str, expected: int) -> None:
    env = action_inputs(tmp_path, WEBAUTHN_ARTIFACTS=value)
    assert run_shell(shell_block(ACTION, "id: validate"), tmp_path, env).returncode == expected


@needs_bash
def test_action_leaves_policy_to_the_configuration(tmp_path: Path) -> None:
    configured = lint_arguments(tmp_path, WEBAUTHN_CONFIG="audit.toml")
    assert configured[-2:] == ["--config", "audit.toml"]
    assert "--profile" not in configured
    assert "--fail-on" not in configured


@needs_bash
def test_action_passes_explicit_policy_inputs(tmp_path: Path) -> None:
    explicit = " ".join(
        lint_arguments(
            tmp_path,
            WEBAUTHN_CONFIG="audit.toml",
            WEBAUTHN_PROFILE="high-assurance",
            WEBAUTHN_FAIL_ON="low",
        )
    )
    assert "--profile high-assurance" in explicit
    assert "--fail-on low" in explicit


@needs_bash
def test_action_without_configuration_keeps_the_passkey_profile(tmp_path: Path) -> None:
    arguments = " ".join(lint_arguments(tmp_path))
    assert "--profile passkey" in arguments
    assert "--fail-on" not in arguments


@needs_bash
@pytest.mark.parametrize(("mode", "extra"), [("auto", True), ("true", True), ("false", False)])
def test_action_installs_crypto_unless_disabled(tmp_path: Path, mode: str, extra: bool) -> None:
    env = action_inputs(tmp_path, WEBAUTHN_VERIFY_CRYPTO=mode)
    script = shell_block(ACTION, "name: Install webauthn-audit")
    assert run_shell(script, tmp_path, env, python=RECORD_ARGUMENTS).returncode == 0
    installed = (tmp_path / "args").read_text(encoding="utf-8").splitlines()[-1]
    assert installed == (f"{ROOT}[crypto]" if extra else str(ROOT))


# --- release workflow ----------------------------------------------------------------------------


@needs_bash
@pytest.mark.parametrize(
    ("tag", "expected"), [(f"v{__version__}", 0), ("v9.9.9", 1), (__version__, 1)]
)
def test_release_requires_the_tag_to_match_the_version(
    tmp_path: Path, tag: str, expected: int
) -> None:
    pytest.importorskip("tomllib")
    shutil.copy(ROOT / "pyproject.toml", tmp_path)
    package = tmp_path / "src/webauthn_audit"
    package.mkdir(parents=True)
    shutil.copy(ROOT / "src/webauthn_audit/__init__.py", package)
    block = shell_block(job(release_workflow(), "build"), "name: Check that the tag")
    done = run_shell(block, tmp_path, {"TAG_NAME": tag})
    assert done.returncode == expected, done.stdout + done.stderr


def test_github_release_does_not_depend_on_pypi() -> None:
    release = job(release_workflow(), "github-release")
    assert "needs: build\n" in release
    assert "pypi" not in release.lower()
    # The job has no checkout, so gh cannot infer the repository.
    assert "GH_REPO: ${{ github.repository }}" in release


def test_pypi_is_optional_and_can_run_later() -> None:
    workflow = release_workflow()
    publish = job(workflow, "pypi-publish")
    assert "vars.PYPI_PUBLISH == 'true'" in publish
    assert "github.event_name == 'workflow_dispatch'" in publish
    assert re.search(r"workflow_dispatch:\n    inputs:\n      tag:", workflow)
    assert "github.event_name == 'push'" in job(workflow, "build")
    # A dispatch input inside a script would be shell injection.
    assert "${{" not in shell_block(publish, "steps:")


@needs_bash
def test_release_files_and_checksums_reach_pypi_unchanged(tmp_path: Path) -> None:
    workflow = release_workflow()
    build = tmp_path / "build"
    (build / "dist").mkdir(parents=True)
    wheel, sdist = "webauthn_audit-1-py3-none-any.whl", "webauthn_audit-1.tar.gz"
    (build / "dist" / wheel).write_text("wheel")
    (build / "dist" / sdist).write_text("sdist")
    checksums = shell_block(job(workflow, "build"), "name: Write checksums")
    assert run_shell(checksums, build, {}).returncode == 0
    assets = build / "dist"
    assert {path.name for path in assets.iterdir()} == {wheel, sdist, "SHA256SUMS"}

    script = shell_block(job(workflow, "pypi-publish"), "steps:")
    # gh release download TAG --dir DIR
    stub = f'mkdir -p "$5" && cp {assets}/* "$5"/'

    def publish(name: str, tag: str) -> tuple[int, set[str]]:
        directory = tmp_path / name
        directory.mkdir()
        done = run_shell(script, directory, {"TAG_NAME": tag}, gh=stub)
        dist = directory / "dist"
        return done.returncode, {path.name for path in dist.iterdir()} if dist.exists() else set()

    assert publish("good", "v1") == (0, {wheel, sdist})
    for index, bad_tag in enumerate(("--repo=evil/x", "main", "v1; id", "")):
        assert publish(f"bad-tag-{index}", bad_tag) == (1, set())
    (assets / "extra-1-py3-none-any.whl").write_text("not in SHA256SUMS")
    assert publish("extra", "v1") == (1, set())
    (assets / "extra-1-py3-none-any.whl").rename(tmp_path / "moved")
    (assets / wheel).write_text("tampered")
    assert publish("tampered", "v1") == (1, set())


# --- metadata ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "pattern"),
    [
        ("pyproject.toml", r'^version = "([^"]+)"'),
        ("uv.lock", r'^name = "webauthn-audit"\nversion = "([^"]+)"'),
        ("CITATION.cff", r"^version: (\S+)"),
        ("README.md", r"uses: Liam-G/webauthn-audit@v(\S+)"),
        ("CHANGELOG.md", r"^## (\S+) - "),
    ],
)
def test_every_version_reference_is_current(path: str, pattern: str) -> None:
    match = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__


def test_rule_documentation_is_complete() -> None:
    documented = re.findall(
        r"^\| (WAC-\d{3}) \| (\w+) \|", (ROOT / "docs/RULES.md").read_text("utf-8"), re.MULTILINE
    )
    assert documented == [(rule.id, rule.severity.name.lower()) for rule in RULES.values()]
    assert f"contains {len(RULES)} stable rule IDs" in (ROOT / "README.md").read_text("utf-8")
