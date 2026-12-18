#!/usr/bin/env python3
"""Guard check for agent pull requests.

The check fails when a pull request:
  * touches a sensitive path (CI and agent configuration, instruction files,
    license, security policy, git attributes, scanner configuration),
  * changes the permissions of a browser extension manifest,
  * adds or changes a symbolic link or a submodule,
  * adds a file larger than the size limit,
unless the repository owner approved this exact commit: a commit status named
"owner-approved" with state "success", created by the approver's account.
Secrets are checked by gitleaks in a separate workflow step.

The script only reads the git history of the checked-out pull request. It never
runs code from it.

Exit codes: 0 pass, 1 fail, 2 error.
"""
import argparse
import fnmatch
import json
import os
import subprocess
import sys
import urllib.request

SENSITIVE_DIRS = {".github", ".claude"}
SENSITIVE_NAMES = {
    "agents.md", "agents.override.md", "claude.md", "claude.local.md",
    "gemini.md", "skill.md", "copilot-instructions.md", "restricted.md",
    "security.md", "codeowners", ".gitattributes", ".gitmodules", ".mcp.json",
    ".gitleaks.toml", ".gitleaksignore",
}
LICENSE_PREFIXES = ("license", "licence", "copying")
MANIFEST_KEYS = (
    "permissions", "optional_permissions", "host_permissions",
    "optional_host_permissions", "externally_connectable",
    "content_security_policy", "web_accessible_resources",
)
LINK_MODES = {"120000": "symbolic link", "160000": "submodule"}
APPROVAL_CONTEXT = "owner-approved"


def git(repo, *args):
    result = subprocess.run(
        ["git", "-C", repo, *args],
        capture_output=True, check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), result.stderr.decode("utf-8", "replace").strip()))
    return result.stdout


def changed_files(repo, base, head):
    """Yield one dict per changed path (renames split into delete and add)."""
    out = git(repo, "diff", "--raw", "--no-renames", "--no-abbrev", "-z", base, head).decode("utf-8", "surrogateescape")
    parts = out.split("\0")
    i = 0
    while i < len(parts) - 1:
        meta = parts[i]
        if not meta.startswith(":"):
            i += 1
            continue
        old_mode, new_mode, old_sha, new_sha, status = meta[1:].split(" ")
        yield {
            "old_mode": old_mode, "new_mode": new_mode,
            "old_sha": old_sha, "new_sha": new_sha,
            "status": status[0], "path": parts[i + 1],
        }
        i += 2


def sensitive_reason(path, extra_patterns):
    parts = path.split("/")
    for directory in parts[:-1]:
        if directory.lower() in SENSITIVE_DIRS:
            return "sensitive folder %s/" % directory
    name = parts[-1].lower()
    if name in SENSITIVE_NAMES:
        return "sensitive file"
    if name.startswith(LICENSE_PREFIXES):
        return "license file"
    lowered = path.lower()
    for pattern in extra_patterns:
        if fnmatch.fnmatchcase(lowered, pattern.lower()):
            return "sensitive by this repository's list (%s)" % pattern
    return None


def manifest_fields(repo, blob):
    try:
        data = json.loads(git(repo, "cat-file", "blob", blob).decode("utf-8-sig"))
    except (RuntimeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    fields = {key: data.get(key) for key in MANIFEST_KEYS}
    scripts = data.get("content_scripts") or []
    fields["content_scripts"] = [
        {"matches": item.get("matches"), "exclude_matches": item.get("exclude_matches")}
        for item in scripts if isinstance(item, dict)
    ] if isinstance(scripts, list) else scripts
    return fields


NO_MANIFEST = dict({key: None for key in MANIFEST_KEYS}, content_scripts=[])


def manifest_reason(repo, change):
    """Compare the permission fields before and after; a new or deleted file counts as empty on the other side."""
    before = NO_MANIFEST if change["status"] == "A" else manifest_fields(repo, change["old_sha"])
    after = NO_MANIFEST if change["status"] == "D" else manifest_fields(repo, change["new_sha"])
    if before is None or after is None:
        return "manifest.json is not plain JSON, so its permissions could not be compared"
    if before != after:
        return "extension permissions changed"
    return None


def findings(repo, base, head, extra_patterns, max_bytes):
    merge_base = git(repo, "merge-base", base, head).decode().strip()
    found = []
    for change in changed_files(repo, merge_base, head):
        path = change["path"]
        for mode in (change["old_mode"], change["new_mode"]):
            if mode in LINK_MODES:
                found.append((path, LINK_MODES[mode]))
                break
        reason = sensitive_reason(path, extra_patterns)
        if reason:
            found.append((path, reason))
        if path.split("/")[-1].lower() == "manifest.json":
            reason = manifest_reason(repo, change)
            if reason:
                found.append((path, reason))
        if change["status"] != "D" and change["new_mode"] not in LINK_MODES:
            size = int(git(repo, "cat-file", "-s", change["new_sha"]).decode().strip())
            if size > max_bytes:
                found.append((path, "large file (%d KiB, the limit is %d KiB)" % (size // 1024, max_bytes // 1024)))
    return found


def statuses(repo_full, sha, token, statuses_file):
    if statuses_file:
        with open(statuses_file, encoding="utf-8") as handle:
            return json.load(handle)
    request = urllib.request.Request(
        "https://api.github.com/repos/%s/commits/%s/statuses?per_page=100" % (repo_full, sha),
        headers={"Accept": "application/vnd.github+json", "Authorization": "Bearer %s" % token,
                 "X-GitHub-Api-Version": "2022-11-28"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def owner_approved(entries, approver):
    """The newest owner-approved status set by the approver decides."""
    for entry in entries:
        if entry.get("context") != APPROVAL_CONTEXT:
            continue
        creator = (entry.get("creator") or {}).get("login", "")
        if creator.lower() != approver.lower():
            continue
        return entry.get("state") == "success"
    return False


def summary(lines):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="path of the checked-out pull request")
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--repo-full", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--approver", default="DrummingBird1")
    parser.add_argument("--max-kb", type=int, default=2048)
    parser.add_argument("--extra", default="", help="extra sensitive patterns, one per line")
    parser.add_argument("--statuses-file", default="", help="read commit statuses from this JSON file (tests)")
    args = parser.parse_args(argv)
    extra = [line.strip() for line in args.extra.splitlines() if line.strip() and not line.strip().startswith("#")]

    try:
        found = findings(args.repo, args.base, args.head, extra, args.max_kb * 1024)
    except RuntimeError as error:
        print("guard error: %s" % error)
        return 2

    if not found:
        print("guard: pass (no sensitive paths, links or large files)")
        summary(["### guard: pass", "No sensitive paths, links or large files."])
        return 0

    lines = ["- `%s`: %s" % (path, reason) for path, reason in found]
    try:
        approved = owner_approved(
            statuses(args.repo_full, args.head, os.environ.get("GITHUB_TOKEN", ""), args.statuses_file),
            args.approver)
    except (OSError, ValueError) as error:
        print("guard error: could not read commit statuses: %s" % error)
        return 2

    if approved:
        print("guard: pass, the owner approved commit %s" % args.head)
        print("\n".join(lines))
        summary(["### guard: pass (owner approved this commit)"] + lines)
        return 0

    print("guard: fail. This pull request needs the owner's approval of commit %s:" % args.head)
    print("\n".join(lines))
    summary(["### guard: needs the owner's approval", "",
             "The owner approves this exact commit with a commit status `%s` (state success); then re-run this check." % APPROVAL_CONTEXT,
             ""] + lines)
    return 1


if __name__ == "__main__":
    sys.exit(main())
