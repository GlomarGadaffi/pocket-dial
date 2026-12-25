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
        self.assertEqual(work[:work.index("CallEvent::Incoming")].count("getParticipantCaller("), 1,
                         "one lookup before the ring, for an ordinary call")
        self.assertRegex(work, r"\[&\] \{ return getParticipantCaller\(controlLeg\); \}",
                         "the lookup runs only if inboundCallerForRing() asks for it")
        self.assertLess(gate, work.index("CallEvent::Incoming"))

    def test_a_number_not_looked_up_before_the_ring_is_looked_up_after_it(self):
        # Without it a PSAP callback nobody answered leaves no number to ring back.
        work = body_of(self.cpp, "void TelephonyAnchorClient::processWsWork(")
        order = [work.find(s) for s in ("callerOwed = caller.empty() && mayBeCallback;",
                                        "CallEvent ev{CallEvent::Incoming, controlLeg",
                                        "startMediaStreams(controlLeg);",
                                        "if (callerOwed) reportCallerAfterRing(controlLeg, getParticipantCaller(controlLeg), evCb);")]
        self.assertNotIn(-1, order)
        self.assertEqual(order, sorted(order), "ring, then media, then the lookup")
        late = body_of(self.cpp, "void TelephonyAnchorClient::reportCallerAfterRing(")
        self.assertIn("CallEvent ev{CallEvent::CallerLearned, leg, \"\", caller};", late)

    def test_the_engines_911_dial_reaches_the_worker_without_a_lock(self):
        self.assertIn("void noteEmergencyDialed(std::chrono::steady_clock::time_point now) override "
                      "{ _emergencyDial.note(now); }", self.hpp)

    def test_a_911_with_no_slot_does_no_drop_io_on_its_own_thread(self):
        make = body_of(self.cpp, "bool TelephonyAnchorClient::makeCall(")
        self.assertIn("dropUnslottedSosLeg(ownLeg, postSeq);", make, "positive control: the leg is still dropped")
        self.assertNotIn("dropCall(", make)
        self.assertNotIn("performCtrl(", make)
        drop = body_of(self.cpp, "void TelephonyAnchorClient::dropUnslottedSosLeg(")
        queued = drop[:drop.index("return;")]
        self.assertIn("queued = _unslottedDrops.add(leg, esp_timer_get_time());", queued)
        self.assertIn("wakeSweep()", queued)
        for io in ("performCtrl", "_ctrlMutex", "_ctrlClient", "dropCall(", "dropOrphanLeg(", "httpPostBody("):
            self.assertNotIn(io, queued)

    def test_a_leg_that_cannot_be_queued_is_dropped_there_and_then(self):
        drop = body_of(self.cpp, "void TelephonyAnchorClient::dropUnslottedSosLeg(")
        self.assertIn("if (_sweepHandle.load(std::memory_order_acquire))", drop, "no worker: nothing would drain it")
        # Named by its class: a direct call. A virtual one needs a row in tools/ci/task_stacks.json,
        # because tel_ctl reaches it and its stack must be bounded.
        self.assertIn("(void)TelephonyAnchorClient::dropCall(leg);", drop[drop.index("return;"):])

    def test_the_local_part_of_the_drop_is_kept_and_runs_first(self):
        drop = body_of(self.cpp, "void TelephonyAnchorClient::dropUnslottedSosLeg(")
        order = [drop.index(s) for s in ("_droppedLegs.add(leg);", "_ownLegs.noteNamed(leg, esp_timer_get_time(), postSeq);",
                                         "stopMediaStreams(leg);", "_unslottedDrops.add(leg")]
        self.assertEqual(order, sorted(order), "tombstone, ours, streams, then the queue")

    def test_tel_sweep_drains_the_queue_and_tick_wakes_it_until_it_is_empty(self):
        task = body_of(self.cpp, "void TelephonyAnchorClient::sweepTaskTrampoline(")
        self.assertLess(task.index("self->orphanSweepBody();"), task.index("self->unslottedDropBody();"))
        body = body_of(self.cpp, "void TelephonyAnchorClient::unslottedDropBody(")
        self.assertIn("telephony::runUnslottedDrop(", body)
        self.assertIn("dropOrphanLeg(leg, telephony::kUnslottedDropBudgetUs, &status);", body)
        self.assertIn("return _ownLegs.removedSinceNamed(leg);", body)
        for shared in ("performCtrl", "_ctrlMutex", "dropCall("):
            self.assertNotIn(shared, body, "answerCall() must not queue behind this drop")
        tick = body_of(self.cpp, "void TelephonyAnchorClient::tick(")
        wake = tick.index("if (_unslottedDrops.pending() > 0) (void)wakeSweep();")
        self.assertLess(wake, tick.index("if (!anyWedged) return;"), "ahead of the early returns")


if __name__ == "__main__":
    unittest.main()
