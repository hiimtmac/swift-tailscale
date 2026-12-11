#!/usr/bin/env python3
"""Report swift-serialization changes past the pinned fork release without advancing pins.

The core pins hiimtmac/swift-serialization, a fork of swiftlang/swift-serialization
whose `integration` branch carries the Apple 26 floor and project fixes on an
upstream base recorded in serialization.json. Three things are reported: newer
fork release tags than the pin, unreleased fork changes on `integration`, and
upstream changes to sources, tests, manifest and licenses since the fork's base
(with any newer upstream release), which call for rebasing the fork or retiring
a fix that upstream has merged.

Exit 0: nothing new; 1: a newer release or changes need review;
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
    "Sources/Serialization/", "Sources/SerializationJSON/", "Sources/SerializationMacros/",
    "Tests/SerializationTests/", "Tests/SerializationMacrosTests/",
)


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "swift-tailscale-serialization-tracker"})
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
    metadata = json.loads((ROOT / "Validation/References/Dependencies/serialization.json").read_text())
    upstream = metadata["upstream"]
    # The adopted release is whatever the root lockfile resolves.
    pinned = next(pin["state"] for pin in json.loads((ROOT / "Package.resolved").read_text())["pins"]
                  if pin["identity"] == "swift-serialization")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default=metadata["branch"], help="fork branch or exact candidate commit")
    args = parser.parse_args()
    try:
        releases = newer_releases(metadata["repository"], pinned["version"])
        fork_revision, fork_delta = compare(metadata["repository"], args.ref, pinned["revision"])
        upstream_releases = newer_releases(upstream["repository"], upstream["release"])
        upstream_revision, upstream_delta = compare(upstream["repository"], upstream["branch"], upstream["base"])
    except (OSError, ValueError, KeyError) as error:
        print(f"Upstream check incomplete: {error}", file=sys.stderr)
        return 2
    print(json.dumps({
        "pinned_version": pinned["version"], "pinned_revision": pinned["revision"],
        "newer_releases": releases,
        "unreleased": {"tracked_ref": args.ref, "revision": fork_revision, "changes": fork_delta,
                       "review_url": metadata["repository"] + "/compare/" + pinned["revision"] + "..." + fork_revision},
        "upstream": {"base": upstream["base"], "revision": upstream_revision, "changes": upstream_delta,
                     "newer_releases": upstream_releases,
                     "review_url": upstream["repository"] + "/compare/" + upstream["base"] + "..." + upstream_revision},
    }, indent=2))
    if releases:
        print(f"The fork released {', '.join(releases)}: review its changes, then update the pin and validate.",
              file=sys.stderr)
    elif any(fork_delta.values()):
        print("The fork's integration branch has unreleased changes: tag a release before updating the pin.",
              file=sys.stderr)
    if upstream_releases or any(upstream_delta.values()):
        print("swift-serialization upstream moved past the fork's base: review it, rebase the fork's branches "
              "and drop fixes upstream has merged.", file=sys.stderr)
    return 1 if releases or any(fork_delta.values()) or upstream_releases or any(upstream_delta.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
