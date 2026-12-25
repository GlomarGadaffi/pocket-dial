"""#1151 source gate: a build may not take more BLF subscriptions than it has message slots.

PoolConfig.hpp static_asserts the rule for whatever is compiled, but the host suite only
compiles the defaults. This reads the SIP_CONSTRAINED block of main/CMakeLists.txt as text,
like the other tests/tools gates, so the constrained profile is checked here too.
"""
import os
import re
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


class ConstrainedMessagePool(unittest.TestCase):
    def setUp(self):
        self.cfg = read("src/SIP/PoolConfig.hpp")
        cm = read("main/CMakeLists.txt")
        block = cm[cm.index("if(SIP_CONSTRAINED)"):]
        self.block = block[:block.index("endif()")]

    def cap(self, name):
        """The constrained build's value: its own define, else the header's default."""
        m = (re.search(r"^\s*%s=(\d+)" % name, self.block, re.M)
             or re.search(r"^#define %s (\d+)" % name, self.cfg, re.M))
        self.assertIsNotNone(m, name)
        return int(m.group(1))

    def test_constrained_subscriptions_fit_the_message_pool(self):
        self.assertLessEqual(self.cap("POCKETDIAL_MAX_SUBSCRIPTIONS"), self.cap("POCKETDIAL_MSG_POOL"))

    def test_constrained_pool_holds_every_call_the_reserve_and_a_notify(self):
        self.assertLess(self.cap("POCKETDIAL_MAX_SESSIONS") + self.cap("POCKETDIAL_MSG_POOL_RESERVE"),
                        self.cap("POCKETDIAL_MSG_POOL"))

    def test_the_rule_is_asserted_at_build_time(self):
        self.assertRegex(self.cfg, r"static_assert\(POCKETDIAL_MAX_SUBSCRIPTIONS <= POCKETDIAL_MSG_POOL,")


if __name__ == "__main__":
    unittest.main()
