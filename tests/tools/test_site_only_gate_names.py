"""A site-only PR must report the same Stack Depth Gate names a code PR does.

main requires those checks by name. The real job is skipped on a site-only
change, and a skipped matrix job never reports its expanded names, so a second
job reports them. If the two lists drift, site-only PRs wait forever.
"""
import os
import re
import unittest

CI = os.path.join(os.path.dirname(__file__), "..", "..", ".github", "workflows", "ci.yml")


def job(text, name):
    m = re.search(r"^  %s:\n(.*?)(?=^  [\w-]+:\n|\Z)" % re.escape(name), text, re.M | re.S)
    return m.group(1) if m else ""


class SiteOnlyGateNames(unittest.TestCase):
    def setUp(self):
        with open(CI, encoding="utf-8") as f:
            text = f.read()
        self.real = job(text, "stack-depth-gate")
        self.stand_in = job(text, "stack-depth-gate-site-only")

    def test_both_report_the_same_names(self):
        slugs = re.findall(r"^\s+slug: ([\w-]+)$", self.real, re.M)
        listed = re.search(r"slug: \[([^\]]+)\]", self.stand_in)
        self.assertEqual(len(slugs), 5)
        self.assertIsNotNone(listed)
        self.assertEqual(sorted(slugs), sorted(x.strip() for x in listed.group(1).split(",")))
        name = r'^    name: (.*)$'
        self.assertEqual(re.search(name, self.real, re.M).group(1), re.search(name, self.stand_in, re.M).group(1))

    def test_the_stand_in_runs_only_on_a_positive_site_only_answer(self):
        cond = re.search(r"^    if: (.*)$", self.stand_in, re.M).group(1)
        self.assertEqual(cond, "${{ needs.site-gate.result == 'success' && needs.site-gate.outputs.code == 'false' }}")
        self.assertIn("needs.site-gate.outputs.code != 'false'", re.search(r"^    if: (.*)$", self.real, re.M).group(1))


if __name__ == "__main__":
    unittest.main()
