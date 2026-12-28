"""Tests for tools/check_client_hosts.py using the committed fixtures.

The guarded label is assembled at run time so this file never contains it.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "tools" / "check_client_hosts.py"
FIXTURES = ROOT / "tests" / "fixtures" / "client_host_guard"
LABEL = "fs" + "mcp"


def run(*args):
    return subprocess.run([sys.executable, str(GUARD), *args], cwd=ROOT,
                          capture_output=True, text=True)


def filled_template():
    text = (FIXTURES / "must_trigger_template.txt").read_text(encoding="utf-8")
    return text.replace("{{FORBIDDEN_LABEL_UPPER}}", LABEL.upper()).replace("{{FORBIDDEN_LABEL}}", LABEL)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def make_repo(tmp_path, files):
    git(tmp_path, "init", "-q")
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
        git(tmp_path, "add", "--", name)
    git(tmp_path, "-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
        "commit", "-q", "-m", "fixture")
    return tmp_path


def test_fixture_must_not_trigger_has_no_hits():
    sys.path.insert(0, str(ROOT / "tools"))
    import check_client_hosts as guard
    data = (FIXTURES / "must_not_trigger.txt").read_bytes()
    assert list(guard.scan("must_not_trigger.txt", data)) == []


def test_fixture_must_trigger_reports_every_case_line():
    sys.path.insert(0, str(ROOT / "tools"))
    import check_client_hosts as guard
    hits = list(guard.scan("must_trigger.txt", filled_template().encode()))
    lines = sorted(ln for _, _, ln in hits)
    expected = [i for i, line in enumerate(filled_template().split("\n"), 1)
                if line.strip() and not line.startswith("#")]
    assert lines == expected
    assert len(expected) == 4


def test_cli_passes_on_placeholder_fixture_repo(tmp_path):
    repo = make_repo(tmp_path, {"notes.md": (FIXTURES / "must_not_trigger.txt").read_text()})
    proc = run("--repo", str(repo))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


def test_cli_fails_on_guarded_host_and_prints_location_only(tmp_path):
    repo = make_repo(tmp_path, {"notes.md": filled_template()})
    proc = run("--repo", str(repo))
    assert proc.returncode == 1
    out_lines = proc.stdout.strip().split("\n")
    assert len(out_lines) == 4
    for line in out_lines:
        host, location = line.split("\t")
        assert LABEL in host
        assert location.startswith("notes.md:")
    # The line text itself is never printed.
    assert "HOST=" not in proc.stdout and "https://" not in proc.stdout


def test_cli_commit_mode_sees_committed_tree(tmp_path):
    repo = make_repo(tmp_path, {"notes.md": filled_template()})
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    (repo / "notes.md").write_text("client.example.com\n", encoding="utf-8")
    proc = run("--repo", str(repo), "--commit", sha)
    assert proc.returncode == 1
    assert run("--repo", str(repo)).returncode == 0


def test_repository_tracked_files_have_no_guarded_client_host():
    proc = run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
