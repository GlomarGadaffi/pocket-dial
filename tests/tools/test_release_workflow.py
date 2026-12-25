#!/usr/bin/env python3
"""The release workflow: a test version is never "Latest", and a protected main does not cost the flasher its files.

main accepts no push without its required checks, and the workflow's own token cannot pass them. The firmware for
the browser flasher then has to go to a branch, for a pull request, instead of failing after the Release is out.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class ReleaseWorkflow(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8") as f:
            self.text = f.read()

    def test_a_tag_with_a_suffix_is_a_pre_release(self):
        self.assertEqual(re.findall(r"^ +prerelease: (.*)$", self.text, re.M),
                         ["${{ contains(github.ref_name, '-') }}"])

    def test_a_refused_push_to_main_falls_back_to_a_branch(self):
        push = self.text[self.text.index("git commit -m \"chore(pages): publish"):]
        self.assertRegex(push, r"if git push origin main; then\s+exit 0\s+fi")
        self.assertIn('git push origin "HEAD:refs/heads/pages/firmware-${GITHUB_REF_NAME}"', push)
        self.assertIn("::warning", push)


if __name__ == "__main__":
    unittest.main()
