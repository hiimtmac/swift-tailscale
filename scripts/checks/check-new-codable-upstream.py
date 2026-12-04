#!/usr/bin/env python3
"""Report swift-new-codable changes past the pinned release without advancing pins.

The core watches only hiimtmac/swift-new-codable. Following Apple's
experimental/new-codable branch is that package's job (its Sync workflow); the
Apple commit a release contains is recorded in new-codable.json and in the
release's UPSTREAM.md. Two things are reported: newer release tags than the pin,
and changes to New Codable's sources, tests, manifest and licenses on the
package's main branch since the pinned release.

Exit 0: nothing new; 1: a newer release or unreleased changes need review;
2: freshness unknown.
"""
import argparse
import json
from pathlib import Path
import sys
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = (
    "Sources/NewCodable/", "Sources/NewCodableMacros/",
    "Tests/NewCodableTests/", "Tests/NewCodableMacrosTests/", "Tests/NewCodableFoundation/",
)


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "swift-tailscale-new-codable-tracker"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def relevant_files(tree):
    if tree.get("truncated"):
        raise ValueError("GitHub returned a truncated tree; freshness is unknown")
    return {entry["path"]: entry["sha"] for entry in tree["tree"]
            if entry["type"] == "blob" and (entry["path"].startswith(PREFIXES)
                                             or entry["path"] in ("Package.swift", "LICENSE.md", "LICENSE.txt"))}


def changes(original, candidate):
    before, after = relevant_files(original), relevant_files(candidate)
    return {"added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "modified": sorted(path for path in before.keys() & after.keys() if before[path] != after[path])}


def api_url(repository):
    return "https://api.github.com/repos/" + repository.removeprefix("https://github.com/")


def compare(repository, ref, baseline):
    """Compare `ref` in `repository` with the `baseline` commit; return its revision and the changes."""
    api = api_url(repository)
    commit = get_json(api + "/commits/" + urllib.parse.quote(ref, safe=""))
    revision = commit["sha"]
    if revision == baseline:
        return revision, {"added": [], "removed": [], "modified": []}
    original = get_json(api + "/git/trees/" + baseline + "?recursive=1")
    candidate = get_json(api + "/git/trees/" + commit["commit"]["tree"]["sha"] + "?recursive=1")
    return revision, changes(original, candidate)


def release(name):
    """The (major, minor, patch) of a plain X.Y.Z tag, or None."""
    parts = name.split(".")
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def newer_releases(repository, version):
    """Release tags of `repository` newer than `version`, oldest first."""
    pinned = release(version)
    if pinned is None:
        raise ValueError(f"Pinned version is not a release: {version}")
    names, page = [], 1
    while True:
        tags = get_json(api_url(repository) + f"/tags?per_page=100&page={page}")
        names += [tag["name"] for tag in tags]
        if len(tags) < 100:
            break
        page += 1
    return sorted((name for name in names if (release(name) or ()) > pinned), key=release)


def main():
    metadata = json.loads((ROOT / "Validation/References/Dependencies/new-codable.json").read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default=metadata["branch"], help="package branch or exact candidate commit")
    args = parser.parse_args()
    try:
        releases = newer_releases(metadata["repository"], metadata["version"])
        package_revision, package_delta = compare(metadata["repository"], args.ref, metadata["revision"])
    except (OSError, ValueError, KeyError) as error:
        print(f"Upstream check incomplete: {error}", file=sys.stderr)
        return 2
    print(json.dumps({
        "pinned_version": metadata["version"], "pinned_revision": metadata["revision"],
        "pinned_apple_commit": metadata["upstream"]["base"],
        "newer_releases": releases,
        "unreleased": {"tracked_ref": args.ref, "revision": package_revision, "changes": package_delta,
                       "review_url": metadata["repository"] + "/compare/" + metadata["revision"] + "..." + package_revision},
    }, indent=2))
    if releases:
        print(f"swift-new-codable released {', '.join(releases)}: review its UPSTREAM.md and changes, then "
              "update the pin and validate.", file=sys.stderr)
    elif any(package_delta.values()):
        print("swift-new-codable main has unreleased changes: tag a release with its Sync workflow before "
              "updating the pin.", file=sys.stderr)
    return 1 if releases or any(package_delta.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
