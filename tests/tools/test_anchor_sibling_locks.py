"""#949 items 2 and 3 (Rule 5): two waits on a lock another call holds across its I/O.
Item 2: an inbound call was announced only after a caller lookup under _statusMutex, so a PSAP
callback's ring waited for a display name. Item 3: a 911/933 that got no call slot dropped its leg
through performCtrl()'s _ctrlMutex before its 503 went out. The anchor client is ESP-only; the
decisions are host-tested (TelephonyAnchorLogic_test.cpp, OutboundLegStatus_test.cpp,
EmergencyRoute_test.cpp) and this pins that the client calls them."""
import unittest

from test_anchor_own_leg_not_inbound import body_of, read


class AnchorSiblingLocksTest(unittest.TestCase):
    longMessage = False

    def setUp(self):
        self.cpp = read("TelephonyAnchorClient.cpp")
        self.hpp = read("TelephonyAnchorClient.hpp")

    def test_the_ring_never_waits_for_a_caller_lookup_while_a_psap_may_call_back(self):
        work = body_of(self.cpp, "void TelephonyAnchorClient::processWsWork(")
        gate = work.find("_emergencyDial.open(std::chrono::steady_clock::now())")
        self.assertNotEqual(gate, -1, "the worker must ask whether a 911/933 was dialed recently")
        self.assertIn("telephony::inboundCallerForRing(w.callerId, mayBeCallback,", work)
        self.assertEqual(work.count("getParticipantCaller("), 1, "one lookup, still there for an ordinary call")
        self.assertRegex(work, r"\[&\] \{ return getParticipantCaller\(controlLeg\); \}",
                         "the lookup runs only if inboundCallerForRing() asks for it")
        self.assertLess(gate, work.index("CallEvent::Incoming"))

    def test_the_engines_911_dial_reaches_the_worker_without_a_lock(self):
        self.assertIn("void noteEmergencyDialed(std::chrono::steady_clock::time_point now) override "
                      "{ _emergencyDial.note(now); }", self.hpp)

    def test_a_911_with_no_slot_never_takes_the_ctrl_mutex(self):
        make = body_of(self.cpp, "bool TelephonyAnchorClient::makeCall(")
        self.assertIn("dropUnslottedSosLeg(ownLeg);", make, "positive control: the leg is still dropped")
        self.assertNotIn("dropCall(", make)
        self.assertNotIn("performCtrl(", make)
        drop = body_of(self.cpp, "void TelephonyAnchorClient::dropUnslottedSosLeg(")
        self.assertIn("telephony::dropUnslottedLeg([&] { return dropOrphanLeg(leg); })", drop)
        for shared in ("performCtrl", "_ctrlMutex", "_ctrlClient", "dropCall("):
            self.assertNotIn(shared, drop)

    def test_the_local_part_of_the_drop_is_kept_and_runs_first(self):
        drop = body_of(self.cpp, "void TelephonyAnchorClient::dropUnslottedSosLeg(")
        order = [drop.index(s) for s in ("_droppedLegs.add(leg);", "_ownLegs.refresh(leg,", "stopMediaStreams(leg);",
                                         "dropOrphanLeg(leg)")]
        self.assertEqual(order, sorted(order), "tombstone, hold, streams, then the request")


if __name__ == "__main__":
    unittest.main()
