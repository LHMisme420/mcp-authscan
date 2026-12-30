"""Which mcp-authscan release carries which probe set.

A report records ``probe_set_version`` and no scanner release version, so
this table is how a reader gets from a report to the release that produced
it, using only the installed package:

    python -m mcp_authscan.releases report.json
    python -m mcp_authscan.releases --stamp 2026.11.16.1

PROBE_SET_RELEASES maps every probe-set stamp to the PyPI releases whose
wheel ships it. Entries through 1.1.24 were read from the published wheels
on PyPI (sha256-checked against PyPI's digests) on 2026-11-19, not from the
CHANGELOG. The stamp history is not monotonic: 1.1.22 shipped 2026.11.11.1
and 1.1.23 went back to 2026.11.10.1, so a stamp can name several releases.
A stamp names code only when the wheel was built from a commit: the yanked
1.1.25 wheel carries 2026.11.16.1 over uncommitted probe code, so a report
stamped 2026.11.16.1 from 1.1.25 is not reproducible from any commit.
Releases before 1.1.1 carry no stamp. Each new release adds its own entry
(tests/test_releases.py fails if the running stamp/version pair is absent).
"""
import json
import sys

PROBE_SET_RELEASES = {
    "1.1.0": ["1.1.1", "1.1.2", "1.1.3", "1.1.4", "1.1.5", "1.1.6"],
    "2026.10.31.4": ["1.1.8"],
    "2026.11.01.4": ["1.1.9"],
    "2026.11.01.7": ["1.1.10", "1.1.11"],
    "2026.11.02.1": ["1.1.12", "1.1.13", "1.1.14"],
    "2026.11.02.2": ["1.1.15", "1.1.16", "1.1.17", "1.1.18", "1.1.19"],
    "2026.11.02.4": ["1.1.20"],
    "2026.11.10.1": ["1.1.21", "1.1.23", "1.1.24"],
    "2026.11.11.1": ["1.1.22"],
    # 1.1.25 on PyPI (yanked) carries this stamp over probe code that matches
    # no commit. No release ships the committed 2026.11.16.1 probes. See
    # CHANGELOG.md [1.1.25].
    "2026.11.16.1": ["1.1.25"],
    "2026.11.19.3": ["1.1.26", "1.1.27", "1.1.28", "1.1.29", "1.1.30", "1.1.31", "1.1.32", "1.1.33", "1.1.34"],
    "2026.11.21.1": ["1.1.35", "1.1.36", "1.1.37", "1.1.38", "1.1.39"],
    # 1.1.40 is planned; this mapping does not establish publication.
    "2026.11.23.1": ["1.1.40", "1.1.41", "1.1.42", "1.1.44", "1.1.46", "1.1.47"],
    # 1.1.48 is planned (--allow-private-host); this mapping does not establish publication.
    "2026.11.27.1": ["1.1.48"],
    # 1.1.49 is planned (tool description probe); this mapping does not establish publication.
    "2026.11.28.1": ["1.1.49"],
    # 1.1.50 is planned (description probe gaps closed); this mapping does not establish publication.
    "2026.11.28.2": ["1.1.50"],
    # 1.1.51 is planned (description substring inside report_hash); this mapping does not establish publication.
    # 1.1.52 is planned (same probe set as 1.1.51); this mapping does not establish publication.
    "2026.11.28.3": ["1.1.51", "1.1.52", "1.1.53"],
    # Planned release; does not establish publication.
    "2026.11.30.1": ["1.1.54"],
    # Planned release; does not establish publication.
    "2026.11.30.2": ["1.1.55"],
    # 2026.11.30.3 ships in no release: superseded by 2026.12.01.1 before 1.1.56 was tagged.
    # Planned release; does not establish publication.
    "2026.12.01.1": ["1.1.56"],
    "2026.12.03.1": ["1.1.57"],
    "2026.12.14.1": ["1.1.58", "1.1.59", "1.1.60"],
    "2026.12.16.2": ["1.1.61", "1.1.62"],
}


def releases_for(stamp):
    """Releases that ship probe set ``stamp`` (oldest first); [] if none known."""
    return list(PROBE_SET_RELEASES.get(stamp, []))


def installed():
    """(release version, probe set version) of the installed package."""
    from mcp_authscan import __version__
    from mcp_authscan.monolith import PROBE_SET_VERSION
    return __version__, PROBE_SET_VERSION


def describe(stamp):
    version, current = installed()
    known = releases_for(stamp)
    return {
        "probe_set_version": stamp,
        "releases": known,
        "installed_release": version,
        "installed_probe_set_version": current,
        "installed_matches": stamp == current and version in known,
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] == "--stamp":
        stamp = argv[1]
    elif len(argv) == 1 and not argv[0].startswith("-"):
        with open(argv[0], encoding="utf-8") as fh:
            stamp = json.load(fh).get("probe_set_version")
        if not isinstance(stamp, str):
            print("report has no probe_set_version", file=sys.stderr)
            return 2
    elif not argv:
        version, current = installed()
        print(json.dumps({"installed_release": version, "installed_probe_set_version": current,
                          "releases_with_this_probe_set": releases_for(current)}, indent=2))
        return 0
    else:
        print("usage: python -m mcp_authscan.releases [REPORT.json | --stamp STAMP]", file=sys.stderr)
        return 2
    info = describe(stamp)
    print(json.dumps(info, indent=2))
    return 0 if info["releases"] else 1


if __name__ == "__main__":
    sys.exit(main())


MANIFEST_HASHES = {"1.1.33": "ebac90351076777601472634807a3751c9a0c9a4d888e344ed94ba08899f5c18", "1.1.34": "2728cc99fbf3b118b5e759dfcb99129c90a5468433137ccd50551963e4a4cba1", "1.1.35": "a17048a221cebd7601f1713a1bc32728495b534eba851a1487ecef5efffc726f", "1.1.36": "522f31b61ab06f6e7af482bb83c53014db021573f8d04baa7d5c562712eafd0e", "1.1.37": "74cfe1314758df8cd3e7ca963eb06d863505a138dd7279f61c1bd832868b199f", "1.1.38": "1dcc26c24c6d5dce665ba9662252857b33253eee2d8f52225f42c47856e4c8bc", "1.1.39": "4fa6b4a1696759cca9eeeeb5513be638a71fe3465c37c0da9b19bdb16f00ebe2"}


def manifest_for(version):
    return MANIFEST_HASHES.get(str(version))
