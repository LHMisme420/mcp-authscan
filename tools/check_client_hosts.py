#!/usr/bin/env python3
"""Fail if a tracked file names a host under the guarded client domain.

The guarded label is built from parts below so this file does not itself contain it.
Scans the tracked files of the working tree, or of each --commit tree. Every hit is
printed as host<TAB>file:line; the line text is never printed.

Exit 0: no hits. Exit 1: at least one hit. Exit 2: error (fails closed).

Usage:
    python3 tools/check_client_hosts.py [--repo PATH] [--commit SHA ...]
"""
import argparse
import os
import re
import subprocess
import sys

GUARDED_LABEL = "fs" + "mcp"
HOST = re.compile(
    r"(?<![A-Za-z0-9_-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)*"
    + GUARDED_LABEL
    + r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)


class GuardError(Exception):
    pass


def git(repo, *args):
    proc = subprocess.run(["git", "-C", repo, "--no-replace-objects", *args],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise GuardError("git-read-failed")
    return proc.stdout


def split_entries(raw):
    for entry in raw.split(b"\0"):
        if entry:
            yield entry


def worktree_files(repo):
    for entry in split_entries(git(repo, "ls-files", "-z")):
        path = os.fsdecode(entry)
        full = os.path.join(repo, path)
        if os.path.islink(full):
            yield path, os.fsencode(os.readlink(full))
        elif os.path.isfile(full):
            with open(full, "rb") as fh:
                yield path, fh.read()
        else:
            raise GuardError("tracked-file-unreadable\t" + path)


def commit_files(repo, sha):
    for entry in split_entries(git(repo, "ls-tree", "-r", "-z", sha)):
        meta, path_b = entry.split(b"\t", 1)
        mode, kind, oid = meta.split(b" ")
        if kind != b"blob" or mode == b"160000":
            continue
        yield os.fsdecode(path_b), git(repo, "cat-file", "blob", oid.decode())


def scan(path, data):
    if b"\0" in data[:8000]:
        return
    text = data.decode("utf-8", errors="replace")
    for ln, line in enumerate(text.split("\n"), 1):
        for m in HOST.finditer(line):
            yield m.group(1).lower(), path, ln


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--commit", action="append", default=[])
    args = ap.parse_args(argv)
    hits = set()
    try:
        repo = git(args.repo, "rev-parse", "--show-toplevel").decode().strip()
        if args.commit:
            for sha in dict.fromkeys(args.commit):
                for path, data in commit_files(repo, sha):
                    hits.update(scan(path, data))
        else:
            for path, data in worktree_files(repo):
                hits.update(scan(path, data))
    except GuardError as exc:
        print("check_client_hosts: error\t%s" % exc, file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed without echoing content
        print("check_client_hosts: error\tunexpected %s" % type(exc).__name__, file=sys.stderr)
        return 2
    for host, path, ln in sorted(hits, key=lambda h: (h[1], h[2], h[0])):
        print("%s\t%s:%d" % (host, path, ln))
    if hits:
        print("check_client_hosts: %d guarded client host occurrence(s); replace with a placeholder"
              % len(hits), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
