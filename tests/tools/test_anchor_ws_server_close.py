"""#1035: a server close frame on the control WebSocket must be retried, and neither
the close nor a failed retry may take a 911/933 down with it. The decision is
telephony::ControlWsClose (pinned by TelephonyAnchorLogic_test.cpp); this pins its
wiring into the ESP-only TelephonyAnchorClient, which no host test compiles."""
import os
import unittest

SIP = os.path.join(os.path.dirname(__file__), "..", "..", "src", "SIP")


def body_of(src, signature):
    start = src.rindex(signature)   # the last definition: the ESP arm, not a host stub
    brace = src.index("{", start)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace:i + 1]
    raise AssertionError("unbalanced body for " + signature)


def code_only(text):
    return "\n".join(line.split("//")[0] for line in text.split("\n"))


def case_of(body, event):
    start = body.find("case " + event + ":")
    if start == -1:
        return ""
    end = body.find("\n\t\tcase ", start + 1)
    return body[start:end]


class AnchorWsServerCloseTest(unittest.TestCase):
    longMessage = False

    def setUp(self):
        with open(os.path.join(SIP, "TelephonyAnchorClient.cpp"), encoding="utf-8") as f:
            src = code_only(f.read())
        self.connect = body_of(src, "bool TelephonyAnchorClient::connectWs(")
        self.ws = body_of(src, "void TelephonyAnchorClient::handleWsEvent(")

    def test_the_client_is_told_to_reconnect_after_a_close_frame(self):
        on = self.connect.find("wsCfg.enable_close_reconnect = true;")
        init = self.connect.find("esp_websocket_client_init(&wsCfg)")
        self.assertNotEqual(init, -1, "positive control: connectWs builds the client from wsCfg")
        self.assertTrue(0 <= on < init, "the library ends its task on a server close unless told to retry")

    def test_a_new_client_starts_with_no_close_behind_it(self):
        clear = self.connect.find("_wsClose.noteUp()")
        self.assertTrue(0 <= clear < self.connect.find("esp_websocket_client_start(wsClient)"))

    def test_the_close_is_noted_and_takes_nothing_down(self):
        closed = case_of(self.ws, "WEBSOCKET_EVENT_CLOSED")
        self.assertIn("_wsClose.noteClosed();", closed, "CLOSED must be handled")
        for taken in ("_connected", "stopAllMediaStreams", "requestRestart", "_restartRequested"):
            self.assertNotIn(taken, closed, "a server close must not refuse or end a 911/933: " + taken)

    def test_a_failed_retry_is_skipped_before_anything_is_taken_down(self):
        drop = case_of(self.ws, "WEBSOCKET_EVENT_DISCONNECTED")
        gate = drop.find("if (!_wsClose.isLoss())")
        leave = drop.find("break;", gate)
        self.assertNotEqual(gate, -1, "a failed retry after a close must be told from a drop")
        for taken in ("_connected.store(false", "stopAllMediaStreams()", "requestRestartIfTokenStale()"):
            at = drop.find(taken)
            self.assertNotEqual(at, -1, "a real drop still does " + taken)
            self.assertLess(leave, at, "a failed retry must leave before " + taken)
        error = case_of(self.ws, "WEBSOCKET_EVENT_ERROR")
        self.assertIn("if (_wsClose.isLoss()) requestRestartIfTokenStale();", error)

    def test_a_reconnect_ends_the_retry(self):
        up = case_of(self.ws, "WEBSOCKET_EVENT_CONNECTED")
        self.assertIn("const bool afterClose = _wsClose.noteUp();", up,
                      "outside the log call, which the log level can compile out")
        self.assertIn("_connected.store(true", up)


if __name__ == "__main__":
    unittest.main()
