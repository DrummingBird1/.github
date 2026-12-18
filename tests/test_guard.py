"""Tests for scripts/guard.py. Run: python -m unittest discover -s tests -v"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import guard  # noqa: E402

EXTENSION_MANIFEST = {"manifest_version": 3, "name": "x", "version": "1.0.0", "permissions": ["storage"],
                      "content_scripts": [{"matches": ["https://example.com/*"], "js": ["a.js"]}]}


class Repo:
    def __init__(self):
        self.path = tempfile.mkdtemp(prefix="guard-test-")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.path, *args], check=True, capture_output=True).stdout.decode().strip()

    def write(self, rel, content):
        full = os.path.join(self.path, rel)
        os.makedirs(os.path.dirname(full) or self.path, exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(full, mode, **({} if isinstance(content, bytes) else {"encoding": "utf-8", "newline": "\n"})) as handle:
            handle.write(content)
        self.git("add", "--", rel)

    def remove(self, rel):
        self.git("rm", "-q", "--", rel)

    def index_entry(self, mode, sha, rel):
        self.git("update-index", "--add", "--cacheinfo", "%s,%s,%s" % (mode, sha, rel))

    def commit(self, message="change"):
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def close(self):
        shutil.rmtree(self.path, ignore_errors=True)


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        self.repo.write("README.md", "hello\n")
        self.repo.write("SECURITY.md", "policy\n")
        self.repo.write("manifest.json", json.dumps(EXTENSION_MANIFEST))
        self.repo.write("big.bin", b"x" * 4096)
        self.base = self.repo.commit("base")
        self.repo.git("checkout", "-q", "-b", "agent/test")
        self.statuses = os.path.join(self.repo.path, "..", os.path.basename(self.repo.path) + "-statuses.json")
        self.set_statuses([])

    def tearDown(self):
        self.repo.close()
        if os.path.exists(self.statuses):
            os.remove(self.statuses)

    def set_statuses(self, entries):
        with open(self.statuses, "w", encoding="utf-8") as handle:
            json.dump(entries, handle)

    def run_guard(self, *extra_args):
        head = self.repo.commit()
        return guard.main(["--repo", self.repo.path, "--base", self.base, "--head", head,
                           "--repo-full", "o/r", "--approver", "Owner", "--max-kb", "2",
                           "--statuses-file", self.statuses, *extra_args])

    def test_docs_change_passes(self):
        self.repo.write("README.md", "hello world\n")
        self.assertEqual(self.run_guard(), 0)

    def test_github_folder_fails(self):
        self.repo.write(".github/workflows/x.yml", "on: push\n")
        self.assertEqual(self.run_guard(), 1)

    def test_nested_instruction_file_fails(self):
        self.repo.write("docs/AGENTS.md", "rules\n")
        self.assertEqual(self.run_guard(), 1)

    def test_license_variant_fails(self):
        self.repo.write("LICENSE-MIT", "mit\n")
        self.assertEqual(self.run_guard(), 1)

    def test_rename_of_sensitive_file_fails(self):
        self.repo.git("mv", "SECURITY.md", "docs-policy.md")
        self.assertEqual(self.run_guard(), 1)

    def test_scanner_config_fails(self):
        self.repo.write(".gitleaksignore", "abc\n")
        self.assertEqual(self.run_guard(), 1)

    def test_manifest_version_bump_passes(self):
        self.repo.write("manifest.json", json.dumps(dict(EXTENSION_MANIFEST, version="1.0.1")))
        self.assertEqual(self.run_guard(), 0)

    def test_manifest_permission_change_fails(self):
        self.repo.write("manifest.json", json.dumps(dict(EXTENSION_MANIFEST, permissions=["storage", "tabs"])))
        self.assertEqual(self.run_guard(), 1)

    def test_manifest_content_script_match_change_fails(self):
        changed = dict(EXTENSION_MANIFEST, content_scripts=[{"matches": ["<all_urls>"], "js": ["a.js"]}])
        self.repo.write("manifest.json", json.dumps(changed))
        self.assertEqual(self.run_guard(), 1)

    def test_new_extension_manifest_fails(self):
        self.repo.write("firefox/manifest.json", json.dumps(EXTENSION_MANIFEST))
        self.assertEqual(self.run_guard(), 1)

    def test_new_web_app_manifest_passes(self):
        self.repo.write("site/manifest.json", json.dumps({"name": "x", "icons": []}))
        self.assertEqual(self.run_guard(), 0)

    def test_unparseable_manifest_fails(self):
        self.repo.write("manifest.json", "{ // comment\n" + json.dumps(EXTENSION_MANIFEST)[1:])
        self.assertEqual(self.run_guard(), 1)

    def test_symlink_fails(self):
        blob = self.repo.git("hash-object", "-w", "--", os.path.join(self.repo.path, "README.md"))
        self.repo.index_entry("120000", blob, "link")
        self.assertEqual(self.run_guard(), 1)

    def test_submodule_fails(self):
        self.repo.index_entry("160000", self.base, "vendor/sub")
        self.assertEqual(self.run_guard(), 1)

    def test_large_file_fails(self):
        self.repo.write("data.bin", b"y" * 3000)
        self.assertEqual(self.run_guard(), 1)

    def test_deleting_large_file_passes(self):
        self.repo.remove("big.bin")
        self.assertEqual(self.run_guard(), 0)

    def test_extra_pattern_fails(self):
        self.repo.write("store/listing.txt", "text\n")
        self.assertEqual(self.run_guard("--extra", "# store files\nstore/*"), 1)

    def test_owner_status_passes(self):
        self.repo.write(".github/workflows/x.yml", "on: push\n")
        self.set_statuses([{"context": "owner-approved", "state": "success", "creator": {"login": "owner"}}])
        self.assertEqual(self.run_guard(), 0)

    def test_bot_status_does_not_pass(self):
        self.repo.write(".github/workflows/x.yml", "on: push\n")
        self.set_statuses([{"context": "owner-approved", "state": "success", "creator": {"login": "github-actions[bot]"}}])
        self.assertEqual(self.run_guard(), 1)

    def test_other_context_does_not_pass(self):
        self.repo.write(".github/workflows/x.yml", "on: push\n")
        self.set_statuses([{"context": "ci", "state": "success", "creator": {"login": "Owner"}}])
        self.assertEqual(self.run_guard(), 1)

    def test_newest_owner_status_decides(self):
        self.repo.write(".github/workflows/x.yml", "on: push\n")
        self.set_statuses([
            {"context": "owner-approved", "state": "failure", "creator": {"login": "Owner"}},
            {"context": "owner-approved", "state": "success", "creator": {"login": "Owner"}},
        ])
        self.assertEqual(self.run_guard(), 1)

    def test_only_pull_request_changes_count(self):
        self.repo.git("checkout", "-q", "main")
        self.repo.write(".github/workflows/ci.yml", "on: push\n")
        self.base = self.repo.commit("main moved on")
        self.repo.git("checkout", "-q", "agent/test")
        self.repo.write("README.md", "hello again\n")
        self.assertEqual(self.run_guard(), 0)

    def test_bad_revision_is_an_error(self):
        self.base = "0" * 40
        self.assertEqual(self.run_guard(), 2)


if __name__ == "__main__":
    unittest.main()
