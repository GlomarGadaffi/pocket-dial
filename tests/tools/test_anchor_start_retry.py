"""#1180: one failed start() used to leave the anchor down until a reboot. The retry rule is host-tested
(AnchorStartRetry in TelephonyAnchorLogic_test.cpp); the client compiles only for the device, so this pins the
wiring: every failed exit of start() is noted, a good one ends the retries, stop() cancels, tick() restarts."""
import os
import re
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "..", "src", "SIP", "TelephonyAnchorClient.cpp")


def body_of(src, signature):
    start = src.rindex(signature)   # the last definition: the first is the host stub
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        if depth == 0:
            return src[brace:i + 1]
    raise AssertionError("unbalanced body for " + signature)


class AnchorStartRetryWiring(unittest.TestCase):
    def setUp(self):
        with open(SRC, encoding="utf-8") as f:
            self.src = "\n".join(line.split("//")[0] for line in f.read().split("\n"))

    def test_every_failed_start_is_noted_and_a_good_one_ends_it(self):
        start = body_of(self.src, "bool TelephonyAnchorClient::start()")
        for step in ("if (!fetchToken(", "if (!connectWs())"):
            block = body_of(start[start.index(step):], step)
            self.assertIn("_startRetry.noteFailed(", block, step)
            self.assertIn("return false;", block, "positive control: this is the failed exit")
        self.assertEqual(start.count("return false;"), 3, "a new failed exit must be noted too")
        self.assertNotIn("noteStarted", start, "start() returns before the handshake: it proves no link")
        ws = body_of(self.src, "void TelephonyAnchorClient::handleWsEvent(")
        up = ws[ws.index("case WEBSOCKET_EVENT_CONNECTED:"):ws.index("case WEBSOCKET_EVENT_CLOSED:")]
        self.assertIn("_startRetry.noteStarted();", up)

    def test_a_refused_handshake_rebuilds_the_client_with_a_new_token(self):
        ws = body_of(self.src, "void TelephonyAnchorClient::handleWsEvent(")
        err = ws[ws.index("case WEBSOCKET_EVENT_ERROR:"):ws.index("case WEBSOCKET_EVENT_DATA:")]
        self.assertRegex(err, r"_running\.load[^;]*esp_ws_handshake_status_code|esp_ws_handshake_status_code")
        self.assertIn("_running.load(", err, "a client being stopped must not arm a retry")
        self.assertIn("_startRetry.noteFailed(", err)

    def test_status_reports_the_socket_not_the_call_gate(self):
        up = body_of(self.src, "bool TelephonyAnchorClient::controlLinkUp() const")
        self.assertIn("_connected.load(", up)
        self.assertIn("_wsClose.isLoss()", up, "after a server close _connected stays true (#1035)")

    def test_tick_asks_for_the_restart_before_it_looks_for_one(self):
        tick = body_of(self.src, "void TelephonyAnchorClient::tick()")
        due = re.search(r"if \([^;{]*_startRetry\.takeDue\([^;]*\)\)\s*\{?[^}]*_restartRequested\.store\(true", tick)
        self.assertIsNotNone(due, "tick() must turn a due retry into a restart")
        self.assertLess(due.start(), tick.index("_restartRequested.load("))

    def test_a_retry_waits_for_the_calls_that_are_up(self):
        tick = body_of(self.src, "void TelephonyAnchorClient::tick()")
        self.assertRegex(tick, r"if \(!anyCallUp\(\) && _startRetry\.takeDue\(")
        busy = body_of(self.src, "bool TelephonyAnchorClient::anyCallUp()")
        for part in ("_outboundPending", "participantId", "postLive"):
            self.assertIn(part, busy)

    def test_stop_cancels_before_its_early_return(self):
        stop = body_of(self.src, "void TelephonyAnchorClient::shutdownImpl()")
        self.assertIn("_startRetry.cancel();", stop)
        self.assertLess(stop.index("_startRetry.cancel();"), stop.index("return;"))

    def test_a_refused_login_is_told_apart(self):
        fetch = body_of(self.src, "bool TelephonyAnchorClient::fetchToken(")
        self.assertIn("_loginRefused.store(", fetch)


if __name__ == "__main__":
    unittest.main()
