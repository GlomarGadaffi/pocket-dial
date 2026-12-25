"""#1112: the tick() sweeps share one list of calls to end. Its buffers are held for good in internal
DRAM (one per session), so a list per sweep would cost five times that. This pins that there is one,
and that every sweep empties it before it collects."""
import os
import re
import unittest

SIP = os.path.join(os.path.dirname(__file__), "..", "..", "src", "SIP")


def code(name):
    with open(os.path.join(SIP, name), encoding="utf-8") as f:
        return "\n".join(line.split("//")[0] for line in f.read().split("\n"))


class TeardownSweepListTest(unittest.TestCase):
    def test_there_is_one_list(self):
        members = re.findall(r"^\s*SweepList\s+(\w+)\s*;", code("RequestsHandler.hpp"), re.M)
        self.assertEqual(members, ["_teardown"])

    def test_every_sweep_clears_it_collects_and_then_acts(self):
        steps = re.findall(r"_teardown\.clear\(\)|noteForTeardown\(callID|: _teardown\)", code("RequestsHandler.cpp"))
        shape = "".join({"_": "c", "n": "n", ":": "a"}[s[0]] for s in steps)
        self.assertRegex(shape, r"^(cn+a){5}$")


if __name__ == "__main__":
    unittest.main()
