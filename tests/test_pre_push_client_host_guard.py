"""Tests for hooks/pre-push, which runs tools/check_client_hosts.py on every pushed commit.

The guarded label is assembled at run time so this file never contains it.
Each test builds a temporary repository and feeds the hook the lines git passes
on stdin: <local ref> <local sha> <remote ref> <remote sha>.
"""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "hooks" / "pre-push"
GUARD = ROOT / "tools" / "check_client_hosts.py"
FIXTURES = ROOT / "tests" / "fixtures" / "pre_push_client_host_guard"
LABEL = "fs" + "mcp"
ZERO = "0" * 40


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def filled_template():
    text = (FIXTURES / "must_trigger_template.txt").read_text(encoding="utf-8")
    return text.replace("{{FORBIDDEN_LABEL_UPPER}}", LABEL.upper()).replace("{{FORBIDDEN_LABEL}}", LABEL)


def commit(repo, name, content, message):
    (repo / name).write_text(content, encoding="utf-8")
    git(repo, "add", "--", name)
    git(repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
        "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def make_repo(tmp_path):
    repo = tmp_path / "work"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "tools").mkdir()
    shutil.copy(GUARD, repo / "tools" / "check_client_hosts.py")
    git(repo, "add", "--", "tools/check_client_hosts.py")
    git(repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.com",
        "commit", "-q", "-m", "guard")
    return repo


def run_hook(repo, local_sha, remote_sha=ZERO, env=None):
    line = "refs/heads/main %s refs/heads/main %s\n" % (local_sha, remote_sha)
    return subprocess.run(["/bin/sh", str(HOOK), "origin"], cwd=repo, input=line,
                          capture_output=True, text=True, env=env)


def test_hook_is_tracked_and_executable():
    mode = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-s", "--", "hooks/pre-push"],
                          check=True, capture_output=True, text=True).stdout.split()
    assert mode and mode[0] == "100755"


def test_fixture_must_not_trigger_allows_push(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", (FIXTURES / "must_not_trigger.txt").read_text(), "clean")
    proc = run_hook(repo, sha)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout == ""


def test_fixture_must_trigger_blocks_push_and_prints_location_only(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", filled_template(), "leak")
    proc = run_hook(repo, sha)
    assert proc.returncode != 0
    hits = [line for line in proc.stdout.split("\n") if line]
    assert len(hits) == 4
    for line in hits:
        host, location = line.split("\t")
        assert LABEL in host
        assert location.startswith("notes.md:")
    assert "HOST=" not in proc.stdout and "https://" not in proc.stdout
    assert "push blocked" in proc.stderr


def test_host_added_then_removed_in_pushed_history_blocks_push(tmp_path):
    repo = make_repo(tmp_path)
    commit(repo, "notes.md", filled_template(), "leak")
    sha = commit(repo, "notes.md", (FIXTURES / "must_not_trigger.txt").read_text(), "cleanup")
    proc = run_hook(repo, sha)
    assert proc.returncode != 0
    assert "notes.md:" in proc.stdout


def test_branch_deletion_is_not_scanned(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", filled_template(), "leak")
    proc = run_hook(repo, ZERO, remote_sha=sha)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_missing_checker_blocks_push(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", (FIXTURES / "must_not_trigger.txt").read_text(), "clean")
    (repo / "tools" / "check_client_hosts.py").unlink()
    proc = run_hook(repo, sha)
    assert proc.returncode != 0
    assert "missing; push blocked" in proc.stderr


def test_checker_error_blocks_push(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", (FIXTURES / "must_not_trigger.txt").read_text(), "clean")
    proc = run_hook(repo, "f" * 40)
    assert proc.returncode != 0
    assert "push blocked" in proc.stderr


def test_missing_python3_blocks_push(tmp_path):
    repo = make_repo(tmp_path)
    sha = commit(repo, "notes.md", (FIXTURES / "must_not_trigger.txt").read_text(), "clean")
    # git stays reachable; only python3 is absent from PATH.
    no_python = tmp_path / "bin-without-python3"
    no_python.mkdir()
    (no_python / "git").symlink_to(shutil.which("git"))
    env = dict(os.environ, PATH=str(no_python))
    proc = run_hook(repo, sha, env=env)
    assert proc.returncode != 0


def test_repository_head_passes_the_hook():
    sha = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    proc = run_hook(ROOT, sha)
    assert proc.returncode == 0, proc.stdout + proc.stderr
