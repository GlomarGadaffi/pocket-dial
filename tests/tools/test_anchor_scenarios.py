#!/usr/bin/env python3
"""Self-test for the anchor scenario kind (tests/load/anchor_scenarios.py) and
the sip_agent additions it uses. Runs in CI:

    python3 -m unittest discover -s tests/tools -p 'test_anchor_scenarios.py'

Everything runs on 127.0.0.1 against fakes: a scripted UDP SIP peer, and a fake
board (tests/load/fake_pbx.py's registrar plus a fake anchor route, a fake HTTP
API with the real admin-session gate, and a syslog sender). The probe scenarios
add FakeProbeBoard: /api/bench/fault, a pcap ring and an RTP sink. No board, no
phone, no 3CX, no other network.
"""
import collections
import contextlib
import datetime
import io
import json
import os
import re
import secrets
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "load"))
import anchor_scenarios as an  # noqa: E402
import sip_agent  # noqa: E402
import sip_stress  # noqa: E402
from fake_pbx import FakePbx  # noqa: E402
from sip_agent import SipMsg, rand_hex, tag_of, uri_of, user_of  # noqa: E402

FAR = "15550104242"            # a fictional far end; never in any output or result
FAR2 = "15550107373"           # #893: a second line on the same fictional phone
PIN = "Pin-Secret-7731"
TENANT = "acme-test.3cx.us"
CLIENT_ID = "client-XYZ123"
ROUTE_DN = "rcv2"
CHECKOUT = "https://github.com/GlomarGadaffi/pocket-dial/discussions/428#discussioncomment-1"
FAST = {"calls": 3, "cancel_ms": (100, 300), "gap_s": 0.2}
FAST_RUN = {"beep_wait_s": 0.3, "roster_wait_s": 2.0, "tail_s": 0.3}


def expiry(seconds_from_now=7200):
    t = datetime.datetime.fromtimestamp(time.time() + seconds_from_now, datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def base_env(**kw):
    env = {"PD_ANCHOR_FAR_END": FAR, "PD_BOARD_ADMIN_PIN": PIN}
    env.update(kw)
    return {k: v for k, v in env.items() if v is not None}


def cli(*extra, host="127.0.0.1", approval=an.APPROVALS[0], checkout=CHECKOUT, exp=None,
        scenario="x4_cancel_ringing"):
    a = ["--scenario", scenario, "--host", host]
    if approval:
        a += ["--approval-url", approval]
    if checkout:
        a += ["--checkout-url", checkout]
    a += ["--checkout-expiry", exp or expiry()]
    return a + list(extra)


class NoNetwork:
    """An http client that fails the test if anything touches it."""

    def __getattr__(self, name):
        raise AssertionError("a refused run must not contact the board (%s)" % name)


def run_main(argv, env, **kw):
    lines = []
    rc = an.main(argv, env=env, out=lines.append, **kw)
    return rc, "\n".join(lines)


# ---------------------------------------------------------------- a scripted SIP peer
class Peer:
    """A UDP socket on loopback that hands every message to `on_msg(peer, msg, addr)`."""

    def __init__(self, on_msg):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.on_msg = on_msg
        self.log = []           # (monotonic time, SipMsg)
        self._stop = threading.Event()
        self.state = {}
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data.strip():
                continue
            msg = SipMsg.parse(data)
            self.log.append((time.monotonic(), msg))
            self.on_msg(self, msg, addr)

    def send(self, text, addr):
        self.sock.sendto(text.encode("utf-8"), addr)

    def reply(self, req, code, reason, addr, to_tag="", body="", contact=None):
        lines = ["SIP/2.0 %d %s" % (code, reason)] + ["Via: " + v for v in req.all("via")]
        to = req.get("to")
        if to_tag and not tag_of(to):
            to += ";tag=" + to_tag
        lines += ["From: " + req.get("from"), "To: " + to, "Call-ID: " + req.call_id(),
                  "CSeq: " + req.get("cseq")]
        if contact:
            lines.append("Contact: " + contact)
        if body:
            lines.append("Content-Type: application/sdp")
        lines.append("Content-Length: %d" % len(body))
        self.send("\r\n".join(lines) + "\r\n\r\n" + body, addr)

    def first(self, method):
        return next(((t, m) for t, m in self.log if not m.is_response and m.method == method), (None, None))

    def all(self, method):
        return [m for _, m in self.log if not m.is_response and m.method == method]

    def close(self):
        self._stop.set()
        self.sock.close()


SDP = ("v=0\r\no=peer 1 1 IN IP4 127.0.0.1\r\ns=x\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
       "m=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n")


class AgentCase(unittest.TestCase):
    def agent(self, peer, **kw):
        a = sip_agent.Agent("6101", "127.0.0.1", peer.port, local_ip="127.0.0.1", timeout=2.0,
                            invite_timeout=4.0, **kw)
        self.addCleanup(a.close)
        a.allow_outside(FAR, FAR2)      # the dial guard (sip_agent.target_allowed): the fictional far ends,
        a.allow_targets("6102")         # and the peer's extension, are dialed on purpose against a fake
        return a

    def peer(self, on_msg):
        p = Peer(on_msg)
        self.addCleanup(p.close)
        return p


def ringing_then_487(peer, msg, addr, provisional_after=0.0):
    """INVITE -> (after `provisional_after` s) 100 + 180; CANCEL -> 200, then 487 to the INVITE."""
    if msg.method == "INVITE" and not msg.is_response:
        if "invite" in peer.state:
            return                      # a Timer A retransmission (s17.1.1.2)
        peer.state["invite"] = (msg, addr)
        peer.state["tag"] = rand_hex(6)

        def ring():
            peer.reply(msg, 100, "Trying", addr)
            peer.reply(msg, 180, "Ringing", addr, to_tag=peer.state["tag"])
        if provisional_after:
            threading.Timer(provisional_after, ring).start()
        else:
            ring()
    elif msg.method == "CANCEL" and not msg.is_response:
        peer.reply(msg, 200, "OK", addr)
        inv, iaddr = peer.state["invite"]
        peer.reply(inv, 487, "Request Terminated", iaddr, to_tag=peer.state["tag"])


class CancelAfterTest(AgentCase):
    def test_cancel_goes_at_the_chosen_time_and_the_487_is_acked(self):
        p = self.peer(ringing_then_487)
        dlg = self.agent(p).invite(FAR, cancel_after_ms=800)
        t_inv, inv = p.first("INVITE")
        t_can, can = p.first("CANCEL")
        self.assertEqual(dlg.final_status, 487)
        self.assertEqual(dlg.cancel_status, 200)
        self.assertAlmostEqual(t_can - t_inv, 0.8, delta=0.15)
        self.assertAlmostEqual(dlg.cancel_sent_at - dlg.invite_sent_at, 0.8, delta=0.1)
        # s9.1: same branch, Call-ID, CSeq number and Request-URI; To without a tag.
        self.assertEqual((can.branch(), can.call_id(), can.cseq()[0], can.ruri),
                         (inv.branch(), inv.call_id(), inv.cseq()[0], inv.ruri))
        self.assertEqual(tag_of(can.get("to")), "")
        self.assertEqual(sorted(s for _, s in dlg.responses), [100, 180, 487])
        deadline = time.monotonic() + 1.0
        while not p.all("ACK") and time.monotonic() < deadline:
            time.sleep(0.02)
        ack = p.all("ACK")[0]
        self.assertEqual((ack.branch(), ack.cseq()), (inv.branch(), (1, "ACK")))

    def test_no_cancel_before_a_provisional(self):
        p = self.peer(lambda peer, m, a: ringing_then_487(peer, m, a, provisional_after=0.6))
        dlg = self.agent(p).invite(FAR, cancel_after_ms=100)
        t_inv, _ = p.first("INVITE")
        t_can, _ = p.first("CANCEL")
        self.assertEqual(dlg.final_status, 487)
        self.assertGreaterEqual(t_can - t_inv, 0.6, "a CANCEL went before any provisional response")

    def test_a_final_before_the_cancel_time_sends_no_cancel(self):
        def answer(peer, msg, addr):
            if msg.method == "INVITE" and not msg.is_response:
                peer.reply(msg, 200, "OK", addr, to_tag="t1", body=SDP, contact="<sip:far@127.0.0.1:%d>" % peer.port)
            elif msg.method == "BYE":
                peer.reply(msg, 200, "OK", addr)
        p = self.peer(answer)
        dlg = self.agent(p).invite(FAR, cancel_after_ms=500)
        time.sleep(0.6)
        self.assertTrue(dlg.ok)
        self.assertIsNone(dlg.cancel_sent_at)
        self.assertEqual(p.all("CANCEL"), [])
        self.assertEqual(dlg.bye(), 200)

    def test_without_cancel_after_a_refusal_is_not_cancelled(self):
        def busy(peer, msg, addr):
            if msg.method == "INVITE" and not msg.is_response:
                peer.reply(msg, 486, "Busy Here", addr, to_tag="b1")
        p = self.peer(busy)
        dlg = self.agent(p).invite("6102")
        time.sleep(0.2)
        self.assertEqual(dlg.final_status, 486)
        self.assertEqual(p.all("CANCEL"), [])


class CancelWhenTest(AgentCase):
    """invite(cancel_when=fn, cancel_when_timeout_s=N): the CANCEL goes when the caller's own
    signal says so (fn(invite_sent_at) -> the monotonic time it is due, or None), not N ms
    after the INVITE. The anchor scenarios use it to time a CANCEL from a log line."""

    def test_the_cancel_goes_at_the_time_the_signal_gives_not_at_the_invite(self):
        p = self.peer(ringing_then_487)                  # rings at once
        sig, seen = {}, []

        def when(since):
            seen.append(since)
            return sig.get("t")                          # None until the signal is known

        def signal():
            time.sleep(0.6)
            sig["t"] = time.monotonic() + 0.3            # due 0.3 s after the signal
        threading.Thread(target=signal, daemon=True).start()
        dlg = self.agent(p).invite(FAR, cancel_when=when, cancel_when_timeout_s=3.0)
        self.assertEqual((dlg.final_status, dlg.cancel_status), (487, 200))
        self.assertFalse(dlg.cancel_when_expired)
        self.assertEqual(seen[0], dlg.invite_sent_at, "fn is told when the INVITE went")
        self.assertAlmostEqual(dlg.cancel_sent_at - dlg.invite_sent_at, 0.9, delta=0.15)
        t_inv, _ = p.first("INVITE")
        t_can, _ = p.first("CANCEL")
        self.assertGreaterEqual(t_can - t_inv, 0.88, "the CANCEL went before the signal's time")

    def test_a_signal_that_never_comes_cancels_at_the_timeout_and_says_so(self):
        p = self.peer(ringing_then_487)
        dlg = self.agent(p).invite(FAR, cancel_when=lambda since: None, cancel_when_timeout_s=0.7)
        self.assertTrue(dlg.cancel_when_expired)
        self.assertEqual(dlg.final_status, 487, "the handset is never left ringing")
        self.assertAlmostEqual(dlg.cancel_sent_at - dlg.invite_sent_at, 0.7, delta=0.15)
        self.assertEqual(len(p.all("CANCEL")), 1)

    def test_a_signal_function_that_raises_cancels_at_once_and_says_so(self):
        def boom(since):
            raise RuntimeError("harness bug")
        p = self.peer(ringing_then_487)
        dlg = self.agent(p).invite(FAR, cancel_when=boom, cancel_when_timeout_s=3.0)
        self.assertTrue(dlg.cancel_when_expired)
        self.assertIn("harness bug", dlg.cancel_when_error)
        self.assertEqual(dlg.final_status, 487)
        self.assertLess(dlg.cancel_sent_at - dlg.invite_sent_at, 0.5)

    def test_no_cancel_before_a_provisional_even_when_the_signal_is_due(self):
        p = self.peer(lambda peer, m, a: ringing_then_487(peer, m, a, provisional_after=0.6))
        dlg = self.agent(p).invite(FAR, cancel_when=lambda since: time.monotonic(), cancel_when_timeout_s=3.0)
        t_inv, _ = p.first("INVITE")
        t_can, _ = p.first("CANCEL")
        self.assertEqual(dlg.final_status, 487)
        self.assertGreaterEqual(t_can - t_inv, 0.6, "s9.1: a CANCEL went before any provisional response")

    def test_a_final_before_the_signal_sends_no_cancel_and_is_not_expired(self):
        def busy(peer, msg, addr):
            if msg.method == "INVITE" and not msg.is_response:
                peer.reply(msg, 503, "Service Unavailable", addr, to_tag="b1")
        p = self.peer(busy)
        dlg = self.agent(p).invite(FAR, cancel_when=lambda since: None, cancel_when_timeout_s=3.0)
        time.sleep(0.3)
        self.assertEqual(dlg.final_status, 503)
        self.assertIsNone(dlg.cancel_sent_at)
        self.assertFalse(dlg.cancel_when_expired)
        self.assertEqual(p.all("CANCEL"), [])

    def test_the_wait_is_always_bounded_and_the_two_timings_exclude_each_other(self):
        a = self.agent(self.peer(lambda *x: None))
        with self.assertRaises(ValueError):
            a.invite(FAR, cancel_when=lambda since: None)
        with self.assertRaises(ValueError):
            a.invite(FAR, cancel_after_ms=100, cancel_when=lambda since: None, cancel_when_timeout_s=1.0)


class DialogTest(AgentCase):
    def test_hold_and_resume_are_in_dialog_reinvites(self):
        def answer(peer, msg, addr):
            if msg.method == "INVITE" and not msg.is_response:
                peer.reply(msg, 200, "OK", addr, to_tag="far1", body=SDP,
                           contact="<sip:far@127.0.0.1:%d;line=x>" % peer.port)
        p = self.peer(answer)
        dlg = self.agent(p).invite("6102")
        self.assertTrue(dlg.ok)
        self.assertEqual(dlg.hold(), 200)
        self.assertEqual(dlg.resume(), 200)
        invites = p.all("INVITE")
        self.assertEqual(len(invites), 3)
        for n, (msg, direction) in enumerate(zip(invites[1:], ("sendonly", "sendrecv")), 2):
            self.assertEqual(msg.call_id(), invites[0].call_id())
            self.assertEqual(msg.cseq(), (n, "INVITE"))
            self.assertEqual(tag_of(msg.get("to")), "far1")
            self.assertEqual(tag_of(msg.get("from")), dlg.local_tag)
            self.assertEqual(msg.ruri, "sip:far@127.0.0.1:%d;line=x" % p.port, "s12.2.1.1 remote target")
            self.assertIn("a=%s" % direction, msg.body)
        deadline = time.monotonic() + 1.0
        while len(p.all("ACK")) < 3 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual([a.cseq() for a in p.all("ACK")], [(1, "ACK"), (2, "ACK"), (3, "ACK")])

    def test_contact_params_ride_on_register_and_invite(self):
        def ok(peer, msg, addr):
            if msg.method == "REGISTER":
                peer.reply(msg, 200, "OK", addr, contact=msg.get("contact"))
            elif msg.method == "INVITE":
                peer.reply(msg, 486, "Busy Here", addr, to_tag="x")
        p = self.peer(ok)
        a = self.agent(p, contact_params=";line=pd6101")
        self.assertEqual(a.register(60), 200)
        self.assertTrue(a.registered)
        a.invite("6102")
        reg, inv = p.all("REGISTER")[0], p.all("INVITE")[0]
        for m in (reg, inv):
            self.assertEqual(uri_of(m.get("contact")), "sip:6101@127.0.0.1:%d;line=pd6101" % a.lport)

    def test_contact_without_params_is_unchanged(self):
        p = self.peer(lambda *x: None)
        a = self.agent(p)
        self.assertEqual(a.contact, "<sip:6101@127.0.0.1:%d>" % a.lport)


class StrictByeTest(AgentCase):
    """The peer calls the agent, then sends BYEs with chosen tags."""

    def call_in(self, **kw):
        p = self.peer(lambda *x: None)
        a = self.agent(p, **kw)
        cid, ftag = rand_hex(10), "pbxtag"
        addr = ("127.0.0.1", a.lport)
        inv = ("INVITE sip:6101@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s\r\n"
               "From: <sip:6102@127.0.0.1>;tag=%s\r\nTo: <sip:6101@127.0.0.1>\r\nCall-ID: %s\r\n"
               "CSeq: 1 INVITE\r\nContact: <sip:6102@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n"
               "Content-Length: %d\r\n\r\n%s" % (a.lport, p.port, rand_hex(8), ftag, cid, p.port, len(SDP), SDP))
        p.send(inv, addr)
        dlg = a.wait_incoming(0, 2.0)
        self.assertIsNotNone(dlg)

        def bye(from_tag, to_tag):
            p.log.clear()
            p.send("BYE sip:6101@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s\r\n"
                   "From: <sip:6102@127.0.0.1>;tag=%s\r\nTo: <sip:6101@127.0.0.1>;tag=%s\r\nCall-ID: %s\r\n"
                   "CSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n" % (a.lport, p.port, rand_hex(8), from_tag, to_tag, cid),
                   addr)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                for _, m in list(p.log):
                    if m.is_response and m.method == "BYE":
                        return m.status
                time.sleep(0.01)
            return None
        return a, dlg, ftag, bye

    def test_a_wrong_tag_gets_481_and_is_counted(self):
        a, dlg, ftag, bye = self.call_in(strict_dialogs=True)
        self.assertEqual(bye("not-the-tag", dlg.local_tag), 481)
        self.assertEqual(bye(ftag, "not-mine"), 481)
        self.assertEqual((dlg.bye_mismatches, dlg.byes), (2, 0))
        self.assertFalse(dlg.ended.is_set())
        self.assertEqual(len(a.bye_481), 2)
        self.assertIn("tags do not", a.bye_481[0]["why"])
        self.assertEqual(bye(ftag, dlg.local_tag), 200)
        self.assertEqual(dlg.byes, 1)
        self.assertTrue(dlg.ended.is_set())
        self.assertEqual(bye(ftag, dlg.local_tag), 481, "a second BYE on an ended dialog")
        self.assertEqual(dlg.byes, 2)

    def test_default_matching_is_unchanged(self):
        a, dlg, ftag, bye = self.call_in()
        self.assertEqual(bye("not-the-tag", "nor-this"), 200)
        self.assertEqual(a.bye_481, [])
        self.assertTrue(dlg.ended.is_set())

    def test_the_record_is_complete_when_each_bye_answer_goes_out(self):
        """#1111: the peer may read the record as soon as it has the answer, so nothing may follow the send."""
        a, dlg, ftag, bye = self.call_in(strict_dialogs=True)
        at_send, real_send = [], a._send

        def send(text, addr=None):
            if "CSeq: 2 BYE" in text:           # not the INVITE's 200, which is resent until ACKed
                at_send.append((int(text.split()[1]), len(a.bye_481),
                                [b["status"] for b in dlg.bye_log], dlg.ended.is_set()))
            real_send(text, addr)
        a._send = send
        self.assertEqual(bye("not-the-tag", dlg.local_tag), 481)
        self.assertEqual(bye(ftag, dlg.local_tag), 200)
        dlg.close()                             # forgets the dialog: the next BYE matches nothing
        self.assertEqual(bye(ftag, dlg.local_tag), 481)
        self.assertEqual(at_send, [(481, 1, [481], False),
                                   (200, 1, [481, 200], True),
                                   (481, 2, [481, 200], True)])

    def test_reject_invites_refuses_and_records(self):
        p = self.peer(lambda *x: None)
        a = self.agent(p, reject_invites=486)
        p.send("INVITE sip:6104@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKr1\r\n"
               "From: \"PSTN\" <sip:%s@127.0.0.1>;tag=a\r\nTo: <sip:%s@127.0.0.1>\r\nCall-ID: ph1\r\n"
               "CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n" % (p.port, ROUTE_DN, ROUTE_DN), ("127.0.0.1", a.lport))
        deadline = time.monotonic() + 2.0
        while not any(m.is_response for _, m in p.log) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual([m.status for _, m in p.log if m.is_response], [486])
        self.assertEqual([r["from_user"] for r in a.rejected], [ROUTE_DN])
        self.assertEqual(a.incoming, [])


# ---------------------------------------------------------------- offline refusals
class RefusalTest(unittest.TestCase):
    def refused(self, argv, env, *needles):
        rc, out = run_main(argv, env, http=NoNetwork())
        self.assertEqual(rc, an.REFUSED, out)
        for n in needles:
            self.assertIn(n, out)
        self.assertNotIn(FAR, out)
        self.assertNotIn(FAR[-10:], out)
        self.assertIn("REFUSED", out)
        return out

    def test_exit_codes_are_run_soaks(self):
        self.assertEqual(an.EXIT, {"PASS": 0, "FAIL": 1, "INVALID": 3, "ABORTED": 4, "NEEDS-HUMAN": 5})
        self.assertEqual(an.REFUSED, 2)

    def test_a_missing_or_expired_checkout_is_refused(self):
        self.refused(cli(checkout=None), base_env(), "no CHECK-OUT")
        self.refused(cli(checkout="https://github.com/GlomarGadaffi/pocket-dial/issues/428#issuecomment-1"),
                     base_env(), "not a discussion #428 comment link")
        self.refused(cli(exp=expiry(60)), base_env(), "before this run would end")

    def test_the_approval_must_be_a_recorded_one(self):
        self.refused(cli(approval=None), base_env(), "no --approval-url")
        for url in ("https://github.com/GlomarGadaffi/pocket-dial/issues/384#issuecomment-1",
                    an.APPROVALS[0] + "x",
                    "https://github.com/GlomarGadaffi/pocket-dial/discussions/451#discussioncomment-18621137"):
            self.refused(cli(approval=url), base_env(), "not a recorded approval")
        for url in an.APPROVALS:
            rc, out = run_main(cli("--dry-run", approval=url), base_env(), http=NoNetwork())
            self.assertEqual(rc, 0, out)

    def test_the_far_end_never_comes_from_argv(self):
        for extra in (["--far-end", FAR], ["--far-end=" + FAR], ["--target", FAR], [FAR], ["+" + FAR]):
            out = self.refused(cli(*extra), base_env(), "never goes on an argv")
            self.assertNotIn(FAR, out)
        # a value argparse would have echoed in "unrecognized arguments"
        self.refused(cli("--bogus", FAR), base_env(), "never goes on an argv")

    def test_the_far_end_must_be_set_exactly_once(self):
        self.refused(cli(), base_env(PD_ANCHOR_FAR_END=None), "no far end")
        self.refused(cli(), base_env(PD_ANCHOR_FAR_END_FILE="x"), "set exactly one")

    def test_emergency_and_never_dial_far_ends_are_refused(self):
        for num in ("911", "933", "112", "113", "999", "9911", "9933", "15559110000", "+19335551234"):
            rc, out = run_main(cli(), base_env(PD_ANCHOR_FAR_END=num), http=NoNetwork())
            self.assertEqual(rc, an.REFUSED, num)
            self.assertIn("emergency or never-dial", out, num)

    def test_owner_extensions_and_pbx_numbers_are_refused_as_the_far_end(self):
        for num in ("1001", "1002", "1003"):
            self.refused(cli(), base_env(PD_ANCHOR_FAR_END=num), "owner extension")
        self.refused(cli(), base_env(PD_ANCHOR_FAR_END="4242", PD_OWNER_EXTS="4242"), "owner extension")
        self.assertEqual(an.owner_set("4243,4244", None), {"1001", "1002", "1003", "113", "4243", "4244"})
        rc, out = run_main(cli("--owner-ext", "4243", "--dry-run"), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)
        # the far end itself on an argv, even as an "owner" value, is refused as a secret
        self.refused(cli("--owner-ext", "4243,%s" % FAR), base_env(), "holds a secret")
        for num in ("6101", "6104", "555", "777", "888", "985", "705"):
            self.refused(cli(), base_env(PD_ANCHOR_FAR_END=num), "this PBX owns")
        for num in ("sip:x@y", "15550104242@evil", "12", "abc"):
            self.refused(cli(), base_env(PD_ANCHOR_FAR_END=num), "not 3-15 digits")

    def test_the_far_end_file_must_be_0600_on_posix(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "far")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# the designated far end\n%s\n" % FAR)
            env = {"PD_ANCHOR_FAR_END_FILE": path}
            uid = getattr(os, "getuid", lambda: 1000)()

            def st(mode, owner=uid):
                return lambda p: os.stat_result((mode, 0, 0, 1, owner, 0, 0, 0, 0, 0))
            self.assertEqual(an.load_far_end(env, stat_fn=st(0o100600), posix=True), (FAR, "file"))
            for mode in (0o100644, 0o100640, 0o100604):
                with self.assertRaises(an.Refused) as cm:
                    an.load_far_end(env, stat_fn=st(mode), posix=True)
                self.assertIn("0600", str(cm.exception))
                self.assertNotIn(FAR, str(cm.exception))
            if hasattr(os, "getuid"):
                with self.assertRaises(an.Refused):
                    an.load_far_end(env, stat_fn=st(0o100600, owner=uid + 1), posix=True)
            if os.name == "posix":
                os.chmod(path, 0o644)
                with self.assertRaises(an.Refused):
                    an.load_far_end(env)
                os.chmod(path, 0o600)
                self.assertEqual(an.load_far_end(env), (FAR, "file"))

    def test_the_far_end_file_may_hold_two_lines_never_more_never_the_same_twice(self):
        # #893: desmo's second line on the same phone; x4 alternates them
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "far")
            env = {"PD_ANCHOR_FAR_END_FILE": path}
            ok = lambda p: os.stat_result((0o100600, 0, 0, 1, getattr(os, "getuid", lambda: 0)(), 0, 0, 0, 0, 0))
            for body, want in (("%s\n%s\n" % (FAR, FAR2), (FAR, FAR2)), ("# one\n%s\n" % FAR, (FAR,))):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(body)
                self.assertEqual(an.load_far_ends(env, stat_fn=ok, posix=True), (want, "file"))
            self.assertEqual(an.load_far_end(env, stat_fn=ok, posix=True), (FAR, "file"))
            for body, needle in (("%s\n%s\n15550109999\n" % (FAR, FAR2), "two on separate lines"),
                                 ("%s\n+%s\n" % (FAR, FAR), "the same number twice")):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(body)
                with self.assertRaises(an.Refused) as cm:
                    an.load_far_ends(env, stat_fn=ok, posix=True)
                self.assertIn(needle, str(cm.exception))
                for s in (FAR, FAR2):
                    self.assertNotIn(s, str(cm.exception))

    def test_the_second_far_end_is_refused_like_the_first(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "far")
            with open(path, "w", encoding="utf-8") as f:
                f.write("%s\n911\n" % FAR)
            os.chmod(path, 0o600)
            out = self.refused(cli(), base_env(PD_ANCHOR_FAR_END=None, PD_ANCHOR_FAR_END_FILE=path),
                               "emergency or never-dial")
            self.assertNotIn(FAR, out)

    def test_the_cdr_guard_accepts_either_far_end_and_never_echoes_a_number(self):
        rows = [{"callee": FAR}, {"callee": "+" + FAR2}, {"callee": "517"}, {"callee": ""}]
        problems = an.cdr_callee_problems(rows, (FAR, FAR2))
        self.assertEqual(len(problems), 2, problems)
        self.assertIn("CDR row 3", problems[0])
        self.assertIn("participant id", problems[0])
        self.assertIn("CDR row 4", problems[1])
        for p in problems:
            for s in (FAR, FAR2, "517"):
                self.assertNotIn(s, p)
        self.assertEqual(len(an.cdr_callee_problems(rows[:2], (FAR,))), 1, "one far end: the other line is not it")

    def test_a_real_run_needs_an_expected_version(self):
        self.refused(cli(), base_env(), "no --expect-version")
        rc, out = run_main(cli("--dry-run"), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)

    def test_the_admin_pin_comes_from_the_environment(self):
        self.refused(cli(), base_env(PD_BOARD_ADMIN_PIN=None), "PD_BOARD_ADMIN_PIN")
        out = self.refused(cli("--pin", PIN), base_env(), "holds a secret")
        self.assertNotIn(PIN, out)

    def test_only_an_approved_rig_or_loopback(self):
        self.refused(cli(host="192.168.12.110"), base_env(), "not an approved rig")
        for host in an.RIG_HOSTS:
            rc, out = run_main(cli("--dry-run", host=host), base_env(), http=NoNetwork())
            self.assertEqual(rc, 0, out)

    def test_test_uas_are_only_6101_to_6104_and_6104_detects(self):
        sc = dict(an.SCENARIOS["x4_cancel_ringing"])
        for uas, needle in (({"caller": "1001", "detector": "6104"}, "not a test UA"),
                            ({"caller": "6105", "detector": "6104"}, "not a test UA"),
                            ({"caller": "6101", "detector": "6103"}, "must be 6104"),
                            ({"caller": "6104", "detector": "6104"}, "two roles")):
            self.assertTrue(any(needle in p for p in an.scenario_problems(dict(sc, uas=uas))), uas)
            rc, out = run_main(cli(), base_env(), http=NoNetwork(), overrides={"uas": uas})
            self.assertEqual(rc, an.REFUSED)
            self.assertIn(needle, out)

    def test_calls_are_capped_at_thirty(self):
        rc, out = run_main(cli(), base_env(), http=NoNetwork(), overrides={"calls": 31})
        self.assertEqual(rc, an.REFUSED)
        self.assertIn("calls must be 1-30", out)

    def test_a_scenario_without_a_path_counter_cannot_register(self):
        with self.assertRaises(ValueError):
            an.scenario(name="x_none", uas={"caller": "6101", "detector": "6104"}, calls=1,
                        call_cap_s=10, judge=lambda *a: ([], [], {}))(lambda run, sc: None)
        self.assertNotIn("x_none", an.SCENARIOS)
        # x379_cancel_before_leg joined the registry with this change (the CANCEL-before-the-leg race)
        # h947_http_load joined the registry with #947 (the HTTP-under-load measurement; tests/tools/test_http_load.py)
        # x370_pressure_rebuild joined the registry with #370 (the GET handle's rebuild under a DRAM ballast)
        # x370_get_sock_shutdown joined it with #370/#350 (the same rebuild, forced by the get_sock_shutdown fault)
        self.assertEqual(sorted(an.SCENARIOS), ["h947_http_load", "x279_degraded_bye", "x349_unread_makecall",
                                                "x370_get_sock_shutdown", "x370_pressure_rebuild",
                                                "x379_cancel_before_leg", "x379_never_opened", "x4_cancel_ringing",
                                                "x518_403_clean_giveup", "x888_ws_upsert", "x952_token_age_held"])

    def test_dry_run_prints_the_plan_and_the_ring_required_banner(self):
        rc, out = run_main(cli("--dry-run"), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)
        self.assertIn("RING-REQUIRED", out)
        self.assertIn("rx554_window", out)
        self.assertNotIn(FAR, out)

    def test_sip_stress_delegates_the_scenario(self):
        with mock.patch.dict(os.environ, base_env(), clear=False):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = sip_stress.main(cli("--dry-run"))
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("x4_cancel_ringing", buf.getvalue())


class WitnessSampleTest(unittest.TestCase):
    """Each path witness's LOG_COUNTERS regex against the line the firmware formats (its ESP_LOGx
    or PD_WITNESS format with sample values, behind the esp_log prefix syslog carries)."""

    SAMPLES = {
        "adopted_349": "W (51234) TelephonyAnchor: makeCall: no response read (status=-1) but 3CX has our leg "
                       "517 — adopting the call instead of failing it (#349); 1 candidate leg(s) on read 2",
        "orphaned_349": "E (51234) TelephonyAnchor: makeCall: request reached 3CX but no response and no "
                        "reconcilable leg after 6 attempts (last list status=200: 2 listed, 0 direct_control, 0 "
                        "slot-claimed, 1 an earlier call's; direct_control false 0, absent 2, not a bool 0) — "
                        "a call may be ORPHANED on 3CX (#349/#328)",
        "adopt_reread_349": "W (51234) TelephonyAnchor: makeCall: no leg listed yet (list status=200, read 1: 0 "
                            "listed, 0 direct_control, 0 slot-claimed, 0 an earlier call's; direct_control false 0, "
                            "absent 0, not a bool 0) — reading again (#349)",
        "e911_notify_uri": "I (88123) e911: notify MESSAGE Request-URI: registered Contact",
        "trunk_final_tag_896": "W (40211) trunk: final 200 To-tag differs from the early dialog's: the final's defines it (#896)",
        "sdp_gate_yield_897": "W (77012) pbx: SDP gate yielded 'malformed line' for a trunk answer to our emergency INVITE (#897)",
        "anchor_drop_ringing_880": "W (61002) pbx: anchor dropped a ringing outbound leg: final 503 to the caller, no BYE, NOT ROUTED sent (#880)",
        "e911_not_routed": "W (61003) e911: NOT ROUTED correction: the carrier hung up before answering",
        "get_403_failfast_902": "W (50211) TelephonyAnchor: GET stream: HTTP 403 on 6 consecutive attempts "
                                "for /callcontrol/<dn>/participants/517/stream -- giving up now, not "
                                "at attempt 240 (#902)",
        "trunk_911_exempt_889": "W (40300) trunk: 911/933 dialog held past its no-answer bound: a provisional came, "
                                "no PBX-side timeout (#712, #889)",
        "stray_final_890": "W (40301) trunk: final 486 after the call was answered ignored (#890)",
        "beep_uri_856": "I (30100) beep: register beep Request-URI: bare (no Contact stored)",
        "upset_ignored_pending_888": "W (50300) TelephonyAnchor: Upset ignored while 1 makeCall(s) pending (oldest "
                                     "1840 ms old): nin=0 active=0 part=517: 3CX does not repeat a Connected one (#888)",
        "upset_absorbed_inflight_888": "W (50310) TelephonyAnchor: Upset absorbed while an outbound is in flight: nin=1 "
                                     "pending=0 active=1 part=518 own=517 seen=16 (#888)",
        "upset_dropped_own_leg_888": "W (50320) TelephonyAnchor: Upset dropped as own leg with no outbound slot: nin=0 "
                                     "pending=0 active=0 part=519 seen=1 (#888)",
        "upset_dropped_unqueued_888": "W (50330) TelephonyAnchor: Upset dropped, work item not queued: nin=0 pending=0 "
                                     "active=0 part=520 seen=1 (#888)",
        "witness_cap_888": "W (50340) TelephonyAnchor: witness cap reached: no further #888 witness lines this boot",
        "e911_degraded_kept_906": "W (61100) e911: audio to the anchor keeps failing on a connected 911/933: kept up, "
                                  "not hung up (#906)",
        "cdr_callee_dialed_901": "I (99001) pbx: CDR callee is the dialed number (anchor audio write failure) (#901)",
        "ctrl_request_884": "I (52010) TelephonyAnchor: ctrl request: attempt 0 resumed in 131 ms (#884)",
        "sos_status_teardown_fallback_948": "W (90400) anchor: 911 status handle: teardown claim not won within the "
                                            "bound, handle and arena left to the in-flight GET (#948)",
        "sos_status_get_fallback_948": "W (90401) anchor: 911 status GET: handle claim held, no status read, the "
                                       "call takes the conservative route (#948)",
        "start_heap_948": "I (9210) TelephonyAnchor: start: free heap 183520 B, internal min free 61044 B, "
                          "sos status arena 12288 B (#948)",
        "sos_status_body_max_948": "I (9300) anchor: 911 status body: 612 B, the largest this boot, in a 12288 B arena (#948)",
        "sos_status_body_oversize_948": "W (9301) anchor: 911 status body over the 12288 B arena: content-length 13000 B, "
                                        "-1 is unknown (#948)",
        "token_lifetime_fields_951": "W (52100) anchor: token_lifetime_fields_951: expires_in=60 exp_minus_iat=3600 "
                                     "lifetime_used=3600 (seconds; -1: not read) (#951)",
        # #952/#945: main's token witnesses, as TelephonyAnchorClient.cpp and BenchProbe.cpp format them
        "bench_token_age": "W (51000) BenchProbe: BENCHFAULT token_age fired",
        # #370/#350: the get_sock_shutdown fault's firing (BenchProbe.cpp fire()) and its shutdown (runRxLoop)
        "bench_get_sock_shutdown": "W (51010) BenchProbe: BENCHFAULT get_sock_shutdown fired",
        "get_sock_shutdown_applied": "W (51011) TelephonyAnchor: BENCHFAULT get_sock_shutdown applied: "
                                     "shutdown(SHUT_RDWR) on the published GET socket, rc=0",
        "token_refresh_near_expiry": "I (51100) TelephonyAnchor: Access token near expiry — refreshing",
        "token_refresh_deferred_live": "W (51200) TelephonyAnchor: Token near expiry but media streams active "
                                       "— deferring refresh",
        "token_retrieved": "I (51300) TelephonyAnchor: Retrieved access token (len=1043, lifetime=3600s)",
        "token_fetch_failed": "E (51400) TelephonyAnchor: Token request returned HTTP 401",
        "ws_restart_stale_token": "W (51500) TelephonyAnchor: WS disconnected/errored with an expiring token "
                                  "— requesting anchor restart to refresh it",
        # #862 (#945 image, TelephonyAnchorLogic.hpp PD_WITNESS_W): main does not emit these
        "token_maint_refresh_862": "W (51600) anchor: token_maint_refresh_862: the background refresh fetches a "
                                   "new token, the one it replaces is 3512 s old (#862)",
        "token_maint_skip_862": "W (51700) anchor: token_maint_skip_862: the background token refresh is skipped: "
                                "a call is up (#862)",
        "token_sos_live_fetch_862": "W (51800) e911: token_sos_live_fetch_862: 911/933 call 2 fetches a token while "
                                    "911/933 call 1 has live streams; (#862)",
        "token_sos_401_fetch_862": "W (51900) e911: token_sos_401_fetch_862: a 911/933 POST was answered 401, "
                                   "fetching one token on its own arena (#862)",
    }

    def test_each_witness_regex_matches_the_line_the_firmware_formats(self):
        for name, line in sorted(self.SAMPLES.items()):
            with self.subTest(counter=name):
                self.assertIn(name, an.LOG_COUNTERS)
                self.assertEqual(an.count_lines([line])[name], 1, line)

    def test_no_witness_sample_carries_a_number_beyond_a_leg_or_a_count(self):
        for name, line in self.SAMPLES.items():
            self.assertNotRegex(line, r"\d{7,}", name)


class CounterTest(unittest.TestCase):
    LINES = [
        "I (1) TelephonyAnchor: Successfully initiated call to <x> (own leg 19)",
        "I (2) TelephonyAnchor: Rx stream task started for participant 19",
        "W (3) TelephonyAnchor: startRxIfNeeded: rx task for 19 still exiting -- not restarting yet (#554)",
        "W (4) TelephonyAnchor: startRxIfNeeded: rx task for 19 had exited -- restarting (#554)",
        "I (5) TelephonyAnchor: Rx stream task started for participant 19",
        "W (6) TelephonyAnchor: startRxIfNeeded: 19 was dropped -- not re-priming (#554)",
        "I (7) TelephonyAnchor: Successfully dropped participant 19",
        "E (8) TelephonyAnchor: makeCall request failed (status=403)",
    ]

    def test_counts(self):
        c = an.count_lines(self.LINES)
        self.assertEqual((c["rx554_window"], c["rx554_restart"], c["rx554_dropped_leg"]), (2, 1, 1))
        self.assertEqual((c["initiated"], c["dropped"], c["rx_started"], c["makecall_status"]), (1, 1, 2, 1))
        self.assertEqual(an.drop_problems(self.LINES), [])
        self.assertEqual(an.rx_task_problems(self.LINES), [], "a #554 restart explains the 2nd task")

    def test_two_rx_tasks_and_drop_faults(self):
        two = self.LINES[:2] + [self.LINES[1]]
        self.assertTrue(an.rx_task_problems(two))
        self.assertIn("never dropped", " ".join(an.drop_problems(self.LINES[:1])))
        twice = self.LINES + ["Successfully dropped participant 19"]
        self.assertIn("dropped 2 times", " ".join(an.drop_problems(twice)))
        self.assertIn("failed", " ".join(an.drop_problems(["dropCall request failed for participant 7 (status=0)"])))

    def test_classify(self):
        base = {"final": 487, "cancel_status": 200, "cancel_sent_ms": 900, "cancel_answered_ms": 905,
                "final_ms": 910, "provisional": [[100, 5], [180, 300]], "bye": None}
        self.assertEqual(an.x4_classify(base), ("cancelled", None))
        self.assertEqual(an.x4_classify(dict(base, final=200, cancel_sent_ms=None, bye=200)),
                         ("answered_before_cancel", None))
        self.assertEqual(an.x4_classify(dict(base, final=200, final_ms=901, bye=200)), ("crossed_cancel", None))
        self.assertEqual(an.x4_classify(dict(base, final=200, final_ms=990, bye=200))[0], "answered_after_cancel")
        self.assertIn("a 180 before it", an.x4_classify(dict(base, final=503))[1])
        self.assertIn("no 180 before it", an.x4_classify(dict(base, final=503, provisional=[[100, 5]]))[1])
        self.assertIn("#548", an.x4_classify(dict(base, final=None))[1])

    def test_classify_a_call_with_no_ringing_reference(self):
        base = {"final": 487, "cancel_status": 200, "cancel_sent_ms": 8000, "cancel_answered_ms": 8004,
                "final_ms": 8010, "provisional": [[100, 5], [180, 6]], "bye": None, "ref_timeout": True}
        self.assertEqual(an.x4_classify(base), ("no_ringing_ref", None),
                         "a CANCEL sent at the timeout is not a CANCEL while ringing: counted apart")
        self.assertEqual(an.x4_classify(dict(base, ref_timeout=False)), ("cancelled", None))
        # a real fault on that call is still a FAIL: the CANCEL got a 503, or no final came at all
        self.assertEqual(an.x4_classify(dict(base, final=503))[0], "refused")
        self.assertIn("final 503", an.x4_classify(dict(base, final=503))[1])
        self.assertEqual(an.x4_classify(dict(base, final=None))[0], "no_final")

    def test_the_ringing_and_inbound_counters(self):
        c = an.count_lines([
            "I (1) TelephonyAnchor: Upset 38 -> control leg 38 status 'Dialing'",
            "I (2) TelephonyAnchor: Upset 38 -> control leg 38 status 'Ringing'",
            "I (3) TelephonyAnchor: Upset 38 -> control leg 38 status 'Connected'",
            "I (4) TelephonyAnchor: Upset 38 -> control leg 38 status ''",
            "I (5) TelephonyAnchor: Inbound call on DN rcv2: participant 38 caller ''",
            "I (6) TelephonyAnchor: Inbound call on DN : participant 39 caller '5551234'",
        ])
        self.assertEqual(c["leg_listed"], 2, "'Connected' and an empty status are not ringing (#667)")
        self.assertEqual(c["inbound_call"], 2, "an empty DN still counts")
        self.assertEqual(list(an.per_leg(["Inbound call on DN rcv2: participant 38 caller ''"], "inbound_call")),
                         ["38"])
        self.assertEqual(list(an.per_leg(["Upset 7 -> control leg 38 status 'Dialing'"], "leg_listed")), ["38"],
                         "keyed by the CONTROL leg, the one the slot owns")

    def test_the_x4_per_call_budget_arithmetic(self):
        sc = an.SCENARIOS["x4_cancel_ringing"]
        self.assertEqual((an.AGENT_TXN_TIMEOUT_S, an.AGENT_INVITE_TIMEOUT_S), (8.0, 16.0),
                         "the sip_agent defaults the scenarios run with")
        self.assertEqual((sc["ref_timeout_s"], sc["cancel_ms"], sc["call_cap_s"], sc["calls"]),
                         (8.0, (600, 1400), 30, 30))
        # the CANCEL leaves by 8 + 1.4 s; its own transaction and a BYE after a crossed 2xx may each take 8 s
        self.assertAlmostEqual(an.ref_call_worst_s(sc), 8.0 + 1.4 + 8.0 + 8.0)
        self.assertLessEqual(an.ref_call_worst_s(sc), sc["call_cap_s"])
        self.assertEqual(an.scenario_problems(sc), [])
        self.assertGreaterEqual(sc["ref_timeout_s"], 2 * an.MAKECALL_OBSERVED_MAX_S)
        # 12.6 s is the longest wait that fits: 12.6 + 1.4 + 16 = 30.0 s. 12 s still fits (29.4 s).
        self.assertEqual(an.scenario_problems(dict(sc, ref_timeout_s=12)), [])
        for t in (13, 20, 60):
            self.assertTrue(any("past the" in p for p in an.scenario_problems(dict(sc, ref_timeout_s=t))), t)
        # the INVITE transaction (16 s) must outlive the CANCEL and the PBX's 487
        self.assertTrue(any("INVITE" in p for p in an.scenario_problems(dict(sc, ref_timeout_s=14))))
        # shorter than twice the slowest makecall response seen on a board (3.2 s)
        self.assertTrue(any("makecall" in p for p in an.scenario_problems(dict(sc, ref_timeout_s=5))))
        self.assertTrue(an.scenario_problems(dict(sc, cancel_ms=(1400, 600))))

    def test_the_x379_per_call_budget_arithmetic(self):
        sc = an.SCENARIOS["x379_cancel_before_leg"]
        self.assertEqual((sc["calls"], sc["cancel_ms"], sc["path_counter"], sc["call_cap_s"]),
                         (10, (300, 800), "initiated", 30))
        # the agent part (0.8 s sweep + CANCEL and BYE transactions) or the wait for the leg, whichever
        # is longer, then the drop wait and the settle
        want = max(0.8 + 2 * 8.0, sc["leg_wait_s"]) + sc["drop_wait_s"] + sc["settle_s"]
        self.assertAlmostEqual(an.x379_call_worst_s(sc), want)
        self.assertLessEqual(an.x379_call_worst_s(sc), sc["call_cap_s"])
        self.assertEqual(an.scenario_problems(sc), [])
        self.assertGreaterEqual(sc["leg_wait_s"], 2 * an.MAKECALL_OBSERVED_MAX_S)
        self.assertTrue(any("past the" in p for p in an.scenario_problems(dict(sc, leg_wait_s=30))))
        self.assertTrue(any("past the" in p for p in an.scenario_problems(dict(sc, drop_wait_s=12))))
        self.assertTrue(any("makecall" in p for p in an.scenario_problems(dict(sc, leg_wait_s=4))))
        # the CANCEL must still precede the FASTEST makecall response seen on a board (1.8 s)
        self.assertLess(sc["cancel_ms"][1] / 1000.0, an.MAKECALL_OBSERVED_MIN_S)
        self.assertTrue(any("makecall" in p for p in an.scenario_problems(dict(sc, cancel_ms=(300, 2000)))))

    def test_a_scenario_may_cap_its_own_calls(self):
        sc = an.SCENARIOS["x379_cancel_before_leg"]
        self.assertTrue(any("calls must be 1-10" in p for p in an.scenario_problems(dict(sc, calls=11))))
        self.assertEqual(an.scenario_problems(dict(sc, calls=10)), [])
        x4 = an.SCENARIOS["x4_cancel_ringing"]
        self.assertTrue(any("calls must be 1-30" in p for p in an.scenario_problems(dict(x4, calls=31))))
        self.assertEqual(an.scenario_problems(dict(x4, calls=30)), [])
        self.assertEqual(an.MAX_CALLS, 30)


class LoopbackFarEndTest(unittest.TestCase):
    """A far end that routes straight back to this board's own route DN makes every call arrive
    as an inbound call on that DN. The board exposes the route DN and the DID rows, not the
    tenant's own numbers, so only those can be checked."""

    ROWS = [{"did": "rcv2", "extension": "6104"}, {"did": "+15550101111", "extension": "1003"}]

    def test_same_number(self):
        for a, b in (("15550104242", "15550104242"), ("+15550104242", "5550104242"),
                     ("15550104242", "+1 (555) 010-4242"), ("5550104242", "15550104242"),
                     ("4242", "4242")):
            self.assertTrue(an.same_number(a, b), (a, b))
        for a, b in (("15550104242", "15550104243"), ("4242", "14242"), ("555", "5550104242"),
                     ("rcv2", "2"), ("", "4242"), (None, None)):
            self.assertFalse(an.same_number(a, b), (a, b))

    def test_the_route_dn_a_did_row_and_an_extension_are_each_refused(self):
        far = "15550104242"
        self.assertEqual(an.far_end_loopback_problems(far, "rcv2", self.ROWS), [])
        self.assertEqual(an.far_end_loopback_problems(far, "+15550101234", self.ROWS), [])
        cases = ((far, "+1 555 010 4242", self.ROWS, "route DN"),
                 ("5550104242", "+15550104242", self.ROWS, "route DN"),
                 (far, "rcv2", self.ROWS + [{"did": "+1 (555) 010-4242", "extension": "1001"}], "DID row"),
                 (far, "rcv2", self.ROWS + [{"did": "5550104242", "extension": "1001"}], "DID row"),
                 ("4242", "rcv2", self.ROWS + [{"did": "rcv9", "extension": "4242"}], "extension"))
        for f, dn, rows, needle in cases:
            problems = an.far_end_loopback_problems(f, dn, rows)
            self.assertEqual(len(problems), 1, (f, dn, rows))
            self.assertIn(needle, problems[0])
            for secret in (f, f.lstrip("+"), dn):
                self.assertNotIn(secret, problems[0], "the number is never echoed")

    def test_a_non_numeric_route_dn_never_matches_by_its_digits(self):
        # "rcv2" has the digit 2 in it; a far end ending in 2 is not "rcv2"
        self.assertEqual(an.far_end_loopback_problems("15550104242", "rcv2", self.ROWS), [])
        self.assertEqual(an.far_end_loopback_problems("102", "r102", [{"did": "r102", "extension": "6104"}]), [])

    def test_a_malformed_row_is_skipped_not_fatal(self):
        rows = ["x", None, {"did": None, "extension": None}, {"did": 5550104242, "extension": "1"}]
        problems = an.far_end_loopback_problems("15550104242", "rcv2", rows)
        self.assertEqual(len(problems), 1)
        self.assertIn("DID row", problems[0])


# ---------------------------------------------------------------- the fake board
class FakeBoard(FakePbx):
    """fake_pbx.py's registrar, plus the anchor route for FAR, the admin-gated HTTP
    API and a syslog sender. Knobs change one behaviour each."""

    def __init__(self):
        super().__init__()
        self.route_dn = ROUTE_DN
        self.mappings = [{"did": self.route_dn, "extension": "6104"}]
        self.syslog_cfg = {"supported": True, "enabled": False, "host": "", "port": 514}
        self.sessions = {}
        self.uptime_base = 5000
        self.coredump = {"present": False, "size": 0, "supported": True}
        self.window_calls = {1}           # call indexes that log the #554 window line
        self.refuse_calls = set()         # -> 180 then 503
        self.phantom_calls = set()        # -> an inbound INVITE to 6104 from the route DN
        self.undropped_calls = set()      # -> no drop line
        self.beep = False
        self.lapse_after = None           # authenticated roster reads before 6104 vanishes
        self.reboot_after_call = None
        self.leak_status = False
        self.roster_reads = 0
        self.calls = {}
        self.n_calls = 0
        self.leg = 40
        self.cancels = []
        # the real board's order for an outbound anchored call: the 180 is local ringback at INVITE time,
        # the 3CX leg exists only once the makecall response is in, and 3CX lists it a little later
        self.leg_delay_s = 0.0            # makecall latency: the own-leg lines come this long after the INVITE
        self.upset_status = "Dialing"     # the status 3CX's participant list gives our leg; None: no Upset line
        self.upset_delay_s = 0.0          # the Upset line comes this long after the own-leg line
        self.no_upset_calls = set()       # call indexes that never log an Upset line
        self.no_leg_calls = set()         # call indexes whose makecall response never comes (no own-leg line)
        self.diverted_calls = set()       # #893: call indexes whose far end's audio opens with no Upset line
        self.drop_delay_s = 0.0           # a CANCEL that beat the leg: its drop follows the leg by this long
        self.cancel_drop_delay_s = 0.0    # #892: a CANCEL of a live leg: its drop follows the CANCEL by this long
        self.drop_counts = {}             # call index -> number of drop lines (default 1)
        self.drop_failed_calls = set()    # call indexes whose drop also logs a failure line
        self.inbound_calls = set()        # call indexes whose leg is announced "Inbound call on DN" after its drop
        self.upset_times = {}             # call index -> monotonic time its Upset line was sent
        self.leg_times = {}               # call index -> monotonic time its own-leg line was sent
        self.did_reads = 0
        self.late_mappings, self.late_after = [], None   # DID rows that appear after N did-mapping reads
        self.log_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def stop(self):
        super().stop()
        self.log_sock.close()

    # -- syslog
    def log(self, text):
        c = self.syslog_cfg
        if c["enabled"] and c["host"]:
            self.log_sock.sendto(("<14>1 2026-10-03T00:00:00Z - pbx-log - - - " + text).encode(),
                                 (c["host"], int(c["port"])))

    # -- SIP
    def _on_register(self, req, addr):
        user = user_of(uri_of(req.get("to")))
        new = user not in self.bindings
        super()._on_register(req, addr)
        if self.beep and new and req.get("expires") != "0":
            self._request("INVITE", uri_of(req.get("contact")), '"PocketDial" <sip:pbx@%s:%d>;tag=bp' % (
                self.host, self.port), "<sip:%s@%s>" % (user, self.host), "beep-" + rand_hex(6), 1, addr,
                on_response=lambda r: None)

    def _on_invite(self, req, addr):
        if user_of(req.ruri) not in (FAR, FAR2) or tag_of(req.get("to")):
            return super()._on_invite(req, addr)
        self.invite_users.append(user_of(req.ruri))
        i, self.n_calls = self.n_calls, self.n_calls + 1
        self.leg += 1
        leg, tag = str(self.leg), rand_hex(6)
        c = {"req": req, "addr": addr, "leg": leg, "tag": tag, "i": i, "cancelled": False, "leg_up": False}
        self.calls[req.call_id()] = c
        self._reply(req, addr, 100, "Trying")
        self.log("anchor(6101): 6101 ringing (async makeCall dispatched)")
        if i in self.refuse_calls:
            self._reply(req, addr, 180, "Ringing", to_tag=tag)
            self.log("[Telephony] Failed to initiate outbound call to %s" % FAR)
            c["done"] = True
            self._reply(req, addr, 503, "Service Unavailable", to_tag=tag)
            return
        if self.leg_delay_s > 0:
            self._reply(req, addr, 180, "Ringing", to_tag=tag)
            threading.Timer(self.leg_delay_s, self._leg_up_later, (c,)).start()
        else:
            self._leg_up(c)                       # before the 180, as the first version of this fake did
            self._reply(req, addr, 180, "Ringing", to_tag=tag)
        if i in self.phantom_calls and "6104" in self.bindings:
            b = self.bindings["6104"]
            self._request("INVITE", "sip:%s@%s:%d" % (self.route_dn, b["addr"][0], b["addr"][1]),
                          '"%s" <sip:%s@%s:%d>;tag=ph' % (FAR, self.route_dn, self.host, self.port),
                          "<sip:%s@%s>" % (self.route_dn, self.host), "ph-" + rand_hex(6), 1, b["addr"],
                          on_response=lambda r: None)

    def _leg_up_later(self, c):
        with self.lock:
            self._leg_up(c)

    def _leg_up(self, c):
        """The makecall response is in: the own-leg lines, then 3CX lists the leg (the Upset line)."""
        i, leg = c["i"], c["leg"]
        if i in self.no_leg_calls:
            return
        self.leg_times[i] = time.monotonic()
        self.log("TelephonyAnchor: Successfully initiated call to %s (own leg %s)" % (FAR, leg))
        self.log("TelephonyAnchor: POST (device->Telephony) audio stream OPEN: https://%s/callcontrol/%s/"
                 "participants/%s/stream" % (TENANT, self.route_dn, leg))
        self.log("TelephonyAnchor: Rx stream task started for participant %s" % leg)
        self.log("debug: a careless line with the admin password=%s and PIN %s" % (PIN, PIN))
        if i in self.window_calls:
            self.log("TelephonyAnchor: startRxIfNeeded: rx task for %s still exiting -- not restarting "
                     "yet (#554)" % leg)
        c["leg_up"] = True
        if i in self.diverted_calls:              # #893: voicemail answers; no Upset line ever comes
            self.log("TelephonyAnchor: GET (Telephony->device) audio stream OPEN: https://%s/callcontrol/%s/"
                     "participants/%s/stream" % (TENANT, self.route_dn, leg))
            self.log("TelephonyAnchor: GET read: first chunk 512 bytes <- Telephony (%s)" % leg)
            return
        if self.upset_status is not None and i not in self.no_upset_calls:
            if self.upset_delay_s > 0:
                threading.Timer(self.upset_delay_s, self._upset_later, (c,)).start()
            else:
                self._upset(c)
        if c["cancelled"]:                        # the CANCEL beat the makecall response: drop it now
            if self.drop_delay_s > 0:
                threading.Timer(self.drop_delay_s, self._drop_later, (c,)).start()
            else:
                self._drop(c)

    def _upset_later(self, c):
        with self.lock:
            self._upset(c)

    def _upset(self, c):
        if c["cancelled"]:
            return
        self.upset_times[c["i"]] = time.monotonic()
        self.log("TelephonyAnchor: Upset %s -> control leg %s status '%s'" % (c["leg"], c["leg"],
                                                                              self.upset_status))

    def _drop_later(self, c):
        with self.lock:
            self._drop(c)

    def _drop(self, c):
        i, leg = c["i"], c["leg"]
        for _ in range(0 if i in self.undropped_calls else self.drop_counts.get(i, 1)):
            self.log("TelephonyAnchor: Successfully dropped participant %s" % leg)
        if i in self.drop_failed_calls:
            self.log("TelephonyAnchor: dropCall request failed for participant %s (status=403)" % leg)
        if i in self.inbound_calls:
            self.log("TelephonyAnchor: Inbound call on DN %s: participant %s caller ''" % (self.route_dn, leg))

    def _on_cancel(self, req, addr):
        self._reply(req, addr, 200, "OK")
        c = self.calls.get(req.call_id())
        self.cancels.append(time.monotonic())
        if c is None or c.get("done"):
            return
        c["done"] = True
        c["cancelled"] = True
        self._send(self._resp(c["req"], 487, "Request Terminated", to_tag=c["tag"]), c["addr"])
        if c.get("leg_up"):
            if self.cancel_drop_delay_s > 0:
                threading.Timer(self.cancel_drop_delay_s, self._drop_later, (c,)).start()
            else:
                self._drop(c)
        if self.reboot_after_call == c["i"]:
            self.uptime_base = -10**6

    # -- HTTP
    def public_status(self):
        st = {"version": "v1.5.0-fake", "uptime": int(time.monotonic() - self.started) + self.uptime_base,
              "resetReason": "POWERON", "coredump": dict(self.coredump), "clientCount": len(self.bindings),
              "rosterVisible": False, "clients": [], "sessionCount": 0}
        if self.leak_status:
            st["note"] = "far end %s" % FAR
        return st

    def authed_status(self):
        self.roster_reads += 1
        st = self.public_status()
        clients = [{"number": u, "address": "%s:%d" % b["addr"]} for u, b in sorted(self.bindings.items())]
        if self.lapse_after is not None and self.roster_reads > self.lapse_after:
            clients = [c for c in clients if c["number"] != "6104"]
        st.update(rosterVisible=True, clients=clients)
        return st

    def http_get(self, path):
        return None                       # a probe board adds routes (FakeProbeBoard)

    def http_post(self, path, form):
        return None

    def pcap(self):
        sip = ("INVITE sip:%s@10.0.0.1 SIP/2.0\r\nAuthorization: Digest username=\"1001\", response=\"abc\"\r\n"
               "To: <sip:%s@10.0.0.1>\r\n\r\n" % (FAR, FAR)).encode()
        return b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + sip

    def serve_http(self, port=0):
        board = self

        class Handler(BaseHTTPRequestHandler):
            def _session(self, need_csrf):
                m = re.search(r"pd_session=([0-9a-f]+)", self.headers.get("Cookie", ""))
                cookie = m.group(1) if m else None
                if cookie not in board.sessions:
                    return False
                return not need_csrf or self.headers.get("X-CSRF") == board.sessions[cookie]

            def _send(self, code, body, ctype="application/json", extra=()):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                for k, v in extra:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                path = self.path.split("?")[0]
                with board.lock:
                    if path == "/api/status":
                        return self._send(200, board.authed_status() if self._session(False)
                                          else board.public_status())
                    if not self._session(False):
                        return self._send(401, {"error": "authentication required"})
                    if path == "/api/did-mapping":
                        board.did_reads += 1
                        late = board.late_after is not None and board.did_reads > board.late_after
                        return self._send(200, {"mappings": board.mappings + (board.late_mappings if late else [])})
                    if path == "/api/telephony-config":
                        return self._send(200, {"slots": [{"index": 0, "type": "3cx", "enabled": True,
                                                           "implemented": True, "active": True,
                                                           "baseUrl": "https://%s" % TENANT,
                                                           "clientId": CLIENT_ID, "routeDn": board.route_dn,
                                                           "secretSet": True}]})
                    if path == "/api/syslog":
                        return self._send(200, board.syslog_cfg)
                    if path == "/api/pcap":
                        return self._send(200, board.pcap(), "application/vnd.tcpdump.pcap")
                    extra = board.http_get(path)
                    if extra is not None:
                        return self._send(*extra)
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                path = self.path.split("?")[0]
                n = int(self.headers.get("Content-Length") or 0)
                form = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
                with board.lock:
                    if path == "/api/admin/login":
                        if form.get("username") != "admin" or form.get("password") != PIN:
                            return self._send(401, {"error": "bad credential"})
                        cookie, csrf = secrets.token_hex(16), secrets.token_hex(16)
                        board.sessions[cookie] = csrf
                        return self._send(200, {"csrf": csrf}, extra=[
                            ("Set-Cookie", "pd_session=%s; Path=/; HttpOnly; SameSite=Strict" % cookie)])
                    if not self._session(True):
                        return self._send(401 if not self._session(False) else 403, {"error": "denied"})
                    if path == "/api/admin/logout":
                        return self._send(200, {"status": "ok"})
                    if path == "/api/syslog":
                        host = form.get("host", "")
                        board.syslog_cfg.update(enabled=bool(host), host=host, port=int(form.get("port", 514)))
                        return self._send(200, {"status": "ok"})
                    extra = board.http_post(path, form)
                    if extra is not None:
                        return self._send(*extra)
                return self._send(404, {"error": "not found"})

            def log_message(self, *a):
                pass

        self._http = ThreadingHTTPServer((self.host, port), Handler)
        threading.Thread(target=self._http.serve_forever, daemon=True).start()
        return self._http.server_address[1]


class FakeLogger:
    """status_logger.sh's JSONL, written from the fake board's public status."""

    def __init__(self, board, argv, out_path):
        self.board, self.path = board, argv[2]
        self.argv = argv
        self._stop = threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop.wait(0.05):
            with self.board.lock:
                s = self.board.public_status()
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"t": int(time.time()), "s": s}) + "\n")

    def poll(self):
        return 0 if self._stop.is_set() else None

    def terminate(self):
        self._stop.set()


class RunTest(unittest.TestCase):
    def setUp(self):
        self.board = FakeBoard().start()
        self.http_port = self.board.serve_http()
        self.addCleanup(self.board.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.loggers = []

    def go(self, *extra, overrides=None, env=None, scenario="x4_cancel_ringing", fast=None, pin_check="0.05"):
        def start_logger(argv, out_path):
            lg = FakeLogger(self.board, argv, out_path)
            self.loggers.append(lg)
            return lg
        argv = cli("--port", str(self.board.port), "--http-port", str(self.http_port), "--local-ip", "127.0.0.1",
                   "--syslog-port", "0", "--set-syslog", "--pin-check-s", pin_check, "--out", self.tmp.name,
                   "--expect-version", "v1.5.0-fake", *extra, scenario=scenario)
        # the fast fakes shrink every wait to a fraction of a second, below the floor a real run keeps
        # above the slowest makecall response seen on a board (CounterTest pins that floor itself)
        with mock.patch.object(an, "MAKECALL_OBSERVED_MAX_S", 0.0):
            rc, out = run_main(argv, env or base_env(), start_logger=start_logger,
                               overrides=dict(fast or FAST, **(overrides or {})), run_defaults=FAST_RUN)
        dirs = [d for d in os.listdir(self.tmp.name) if os.path.isdir(os.path.join(self.tmp.name, d))]
        self.assertEqual(len(dirs), 1, out)
        self.res = os.path.join(self.tmp.name, dirs[0])
        with open(os.path.join(self.res, "manifest.json"), encoding="utf-8") as f:
            self.manifest = json.load(f)
        return rc, out

    def calls(self):
        with open(os.path.join(self.res, "calls.json"), encoding="utf-8") as f:
            return json.load(f)

    def assert_no_secret_anywhere(self, out):
        planted = (FAR, FAR[-10:], PIN, TENANT, CLIENT_ID) + tuple(self.board.sessions) + \
            tuple(self.board.sessions.values())
        for s in planted:
            self.assertNotIn(s, out)
        for d, _, files in os.walk(self.tmp.name):
            for n in files:
                if n.endswith(".tar.gz"):
                    continue
                with open(os.path.join(d, n), "rb") as f:
                    data = f.read()
                for s in planted:
                    self.assertNotIn(s.encode(), data, "%s holds a planted secret" % n)

    def test_pass(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        self.assertEqual([c["final"] for c in self.calls()], [487, 487, 487])
        self.assertEqual([c["bucket"] for c in self.calls()], ["cancelled"] * 3)
        self.assertEqual(self.manifest["log_counters"]["rx554_window"], 1)
        self.assertEqual(self.manifest["log_counters"]["dropped"], 3)
        self.assertEqual(self.manifest["route_dn"], ROUTE_DN)
        sent = [c["cancel_sent_ms"] for c in self.calls()]
        for got, want in zip(sent, (100, 200, 300)):
            self.assertAlmostEqual(got, want, delta=120)
        # every CANCEL is timed from the ringing reference, and went after it, never before
        for c in self.calls():
            self.assertIsNotNone(c["ring_ref_ms"])
            self.assertFalse(c["ref_timeout"])
            self.assertGreater(c["cancel_sent_ms"], c["ring_ref_ms"])
            self.assertAlmostEqual(c["cancel_after_ref_ms"], c["cancel_planned_ms"], delta=100)
        self.assertEqual(self.manifest["summary"]["buckets"], {"cancelled": 3})
        pcaps = sorted(os.listdir(os.path.join(self.res, "pcap")))
        self.assertEqual(pcaps, ["call-01.pcap", "call-02.pcap", "call-03.pcap", "end.pcap"])
        with open(os.path.join(self.res, "pcap", "call-01.pcap"), "rb") as f:
            masked = f.read()
        self.assertEqual(len(masked), len(self.board.pcap()), "masked at the same length")
        self.assertTrue(masked.startswith(b"\xd4\xc3\xb2\xa1"))
        self.assertEqual(self.board.syslog_cfg, {"supported": True, "enabled": False, "host": "", "port": 514},
                         "the syslog setting is restored")
        self.assertEqual(self.board.bindings, {}, "both test UAs de-registered")
        self.assertIn("RING-REQUIRED", out)
        with open(os.path.join(self.res, "syslog.log"), encoding="utf-8") as f:
            self.assertIn("(#554)", f.read())
        self.assertTrue(os.path.isfile(self.res + ".tar.gz"))
        self.assert_no_secret_anywhere(out)

    def test_the_register_beep_is_not_a_phantom(self):
        self.board.beep = True
        rc, out = self.go()
        self.assertEqual(rc, 0, out)

    def test_invalid_when_the_path_counter_is_zero(self):
        self.board.window_calls = set()
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.manifest["verdict"], "INVALID")
        self.assertIn("rx554_window is 0", out)
        self.assert_no_secret_anywhere(out)

    def test_fail_on_a_503_instead_of_487(self):
        self.board.refuse_calls = {1}
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("call 2: final 503 instead of 487 (a 180 before it", out)
        self.assertEqual([c["final"] for c in self.calls()], [487, 503, 487])
        # a refusal that beats the ringing reference is the #681 finding, a FAIL, not "no reference"
        self.assertEqual(self.calls()[1]["bucket"], "refused")
        self.assertFalse(self.calls()[1]["ref_timeout"])
        self.assertNotIn("no ringing reference", out)

    def test_fail_on_a_phantom_inbound_at_6104(self):
        self.board.phantom_calls = {0}
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("a phantom inbound (S1)", out)
        self.assertEqual(len(self.calls()), 1, "no call after the first phantom")
        self.assert_no_secret_anywhere(out)

    def test_the_phantom_verdict_says_when_it_is_not_a_firmware_finding(self):
        self.board.phantom_calls = {0}
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn(an.LOOPBACK_CAVEAT, out)

    # -- x4: the CANCEL is timed from the ringing signal, not the INVITE
    def test_x4_the_cancel_is_timed_from_the_ringing_signal_not_the_invite(self):
        self.board.leg_delay_s, self.board.upset_delay_s = 0.4, 0.3     # leg at +0.4 s, listed at +0.7 s
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        calls = self.calls()
        self.assertEqual([c["final"] for c in calls], [487, 487, 487])
        for i, c in enumerate(calls):
            self.assertAlmostEqual(c["ring_ref_ms"], 700, delta=250)
            self.assertGreater(c["cancel_sent_ms"], c["ring_ref_ms"])
            self.assertAlmostEqual(c["cancel_after_ref_ms"], c["cancel_planned_ms"], delta=100)
            # what the board saw: the CANCEL after ITS OWN Upset line plus the swept delay, never before
            self.assertGreaterEqual(self.board.cancels[i] - self.board.upset_times[i],
                                    c["cancel_planned_ms"] / 1000.0 - 0.01, "call %d" % (i + 1))

    def test_x4_the_own_leg_line_alone_does_not_start_the_clock(self):
        # the leg exists at +0.2 s but 3CX lists it only at +0.8 s: ringing is the listing, not the leg
        self.board.leg_delay_s, self.board.upset_delay_s = 0.2, 0.6
        rc, out = self.go(overrides={"calls": 2})
        self.assertEqual(rc, 0, out)
        for i, c in enumerate(self.calls()):
            self.assertAlmostEqual(c["ring_ref_ms"], 800, delta=250)
            self.assertGreaterEqual(self.board.cancels[i] - self.board.upset_times[i],
                                    c["cancel_planned_ms"] / 1000.0 - 0.01)
            self.assertGreater(self.board.cancels[i] - self.board.leg_times[i], 0.6)

    def test_x4_a_connected_status_is_not_ringing(self):
        self.board.upset_status = "Connected"
        rc, out = self.go(overrides={"ref_timeout_s": 0.5})
        self.assertEqual(rc, 3, out)
        self.assertEqual({c["bucket"] for c in self.calls()}, {"no_ringing_ref"})
        self.assertTrue(all(c["ref_timeout"] for c in self.calls()))

    def test_x4_an_empty_status_is_not_ringing(self):
        self.board.upset_status = ""
        rc, out = self.go(overrides={"ref_timeout_s": 0.5})
        self.assertEqual(rc, 3, out)
        self.assertEqual({c["bucket"] for c in self.calls()}, {"no_ringing_ref"})

    def test_x4_a_call_with_no_ringing_reference_is_invalid_and_counted(self):
        self.board.no_upset_calls = {1}
        rc, out = self.go(overrides={"ref_timeout_s": 0.6})
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.manifest["verdict"], "INVALID")
        calls = self.calls()
        self.assertEqual(len(calls), 3, "one miss does not stop the run")
        self.assertEqual(self.manifest["summary"]["buckets"], {"cancelled": 2, "no_ringing_ref": 1})
        miss = calls[1]
        self.assertTrue(miss["ref_timeout"])
        self.assertIsNone(miss["ring_ref_ms"])
        self.assertEqual(miss["final"], 487, "the handset is CANCELled at the timeout, never left ringing")
        self.assertAlmostEqual(miss["cancel_sent_ms"], 600, delta=150)
        self.assertEqual(miss["ref_stage"], "the leg was never listed as ringing")
        self.assertTrue(any("1 of 3 calls had no ringing reference" in r and "call 2" in r
                            for r in self.manifest["invalid_reasons"]), self.manifest["invalid_reasons"])
        self.assertEqual(self.manifest["fail_reasons"], [])

    def test_x4_no_ringing_reference_says_whether_the_leg_was_seen(self):
        self.board.no_leg_calls = {0}
        self.board.no_upset_calls = {1}
        rc, out = self.go(overrides={"ref_timeout_s": 0.6, "calls": 2})
        self.assertEqual(rc, 3, out)
        self.assertEqual([c["ref_stage"] for c in self.calls()],
                         ["no own-leg line: the makecall response never came",
                          "the leg was never listed as ringing"])

    def test_x4_two_calls_in_a_row_without_a_reference_stop_the_run(self):
        self.board.upset_status = None
        rc, out = self.go(overrides={"ref_timeout_s": 0.5, "calls": 3})
        self.assertEqual(rc, 3, out)
        self.assertEqual(an.MAX_NO_REF, 2)
        self.assertEqual(len(self.calls()), 2, "the third call is never placed")
        self.assertEqual(len(self.board.invite_users), 2)
        self.assertIn("2 calls in a row had no ringing reference", out)

    def test_x4_two_far_ends_alternate_per_call_and_neither_is_printed(self):
        path = os.path.join(self.tmp.name, "far-ends")
        with open(path, "w", encoding="utf-8") as f:
            f.write("%s\n%s\n" % (FAR, FAR2))
        os.chmod(path, 0o600)
        rc, out = self.go(env=base_env(PD_ANCHOR_FAR_END=None, PD_ANCHOR_FAR_END_FILE=path))
        os.remove(path)                  # the evidence scan below walks this directory
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.board.invite_users, [FAR, FAR2, FAR])
        self.assertIn("two numbers, x4 alternates them per call", out)
        self.assertNotIn(FAR2, out)
        self.assert_no_secret_anywhere(out)
        for d, _, files in os.walk(self.tmp.name):
            for n in files:
                if not n.endswith(".tar.gz"):
                    with open(os.path.join(d, n), "rb") as fh:
                        self.assertNotIn(FAR2.encode(), fh.read(), n)

    def test_x4_a_diverted_call_has_its_own_bucket_and_verdict(self):
        # #893: the audio stream opened (512 B first chunk) and no 'Dialing' Upset line came
        self.board.diverted_calls = {1}
        rc, out = self.go(overrides={"ref_timeout_s": 0.6})
        self.assertEqual(rc, 3, out)
        calls = self.calls()
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.manifest["summary"]["buckets"], {"cancelled": 2, "diverted": 1})
        self.assertTrue(calls[1]["audio_opened"])
        self.assertEqual(calls[1]["ref_stage"], an.DIVERTED)
        reasons = self.manifest["invalid_reasons"]
        self.assertTrue(any("1 of 3 calls were diverted" in r and "call 2" in r for r in reasons), reasons)
        self.assertFalse(any("had no ringing reference" in r for r in reasons), reasons)
        self.assertEqual(self.manifest["fail_reasons"], [])

    def test_x4_two_diverted_calls_in_a_row_stop_the_run_naming_the_diversion(self):
        self.board.diverted_calls = {0, 1}
        rc, out = self.go(overrides={"ref_timeout_s": 0.5, "calls": 3})
        self.assertEqual(rc, 3, out)
        self.assertEqual(len(self.calls()), 2)
        self.assertIn("2 calls in a row were diverted", out)
        self.assertNotIn("calls in a row had no ringing reference", out)

    def test_x4_a_call_with_a_ringing_reference_and_audio_is_unchanged(self):
        # the negative: an opened stream does not reclassify a call that had its reference
        base = {"final": 487, "cancel_status": 200, "cancel_sent_ms": 900, "cancel_answered_ms": 950,
                "final_ms": 960, "provisional": [[180, 5]], "bye": None}
        self.assertEqual(an.x4_classify(dict(base, audio_opened=True)), ("cancelled", None))
        self.assertEqual(an.x4_classify(dict(base, ref_timeout=True)), ("no_ringing_ref", None))
        self.assertEqual(an.x4_classify(dict(base, ref_timeout=True, audio_opened=True)), ("diverted", None))

    def test_x4_the_no_reference_stop_waits_for_the_last_legs_late_drop(self):
        # #892: the stop fell on the last call and its drop line came ~0.3 s later
        self.board.upset_status = None
        self.board.cancel_drop_delay_s = 0.3
        rc, out = self.go(overrides={"ref_timeout_s": 0.5, "calls": 3, "drop_wait_s": 2.0})
        self.assertEqual(rc, 3, out)
        self.assertEqual(len(self.calls()), 2)
        self.assertNotIn("never dropped", out)
        self.assertEqual(self.manifest["fail_reasons"], [])
        self.assertEqual(self.manifest["log_counters"]["dropped"], 2)

    def test_x4_the_no_reference_stop_still_fails_a_leg_never_dropped(self):
        self.board.upset_status = None
        self.board.cancel_drop_delay_s = 0.3
        self.board.undropped_calls = {1}
        rc, out = self.go(overrides={"ref_timeout_s": 0.5, "calls": 3, "drop_wait_s": 1.0})
        self.assertEqual(rc, 1, out)
        self.assertIn("leg 42 was initiated but never dropped", out)

    def test_x4_a_miss_between_hits_does_not_stop_the_run(self):
        self.board.no_upset_calls = {0, 2}
        rc, out = self.go(overrides={"ref_timeout_s": 0.5, "calls": 4})
        self.assertEqual(rc, 3, out)
        self.assertEqual(len(self.calls()), 4)
        self.assertEqual(self.manifest["summary"]["buckets"], {"no_ringing_ref": 2, "cancelled": 2})

    def test_x4_a_phantom_during_the_reference_wait_cancels_at_once_and_stops_the_run(self):
        self.board.upset_status = None                  # the reference will never come
        self.board.phantom_calls = {0}
        rc, out = self.go(overrides={"ref_timeout_s": 5.0})
        self.assertEqual(rc, 1, out)
        self.assertIn("a phantom inbound (S1)", out)
        calls = self.calls()
        self.assertEqual(len(calls), 1)
        self.assertLess(calls[0]["cancel_sent_ms"], 1500, "the wait ended at the phantom, not at the 5 s timeout")
        self.assertFalse(calls[0]["ref_timeout"])
        self.assertEqual(calls[0]["final"], 487)

    def test_x4_every_call_stays_inside_the_cap_even_with_a_slow_makecall(self):
        self.board.leg_delay_s, self.board.upset_delay_s = 0.8, 0.5
        rc, out = self.go(overrides={"calls": 2, "ref_timeout_s": 3.0})
        self.assertEqual(rc, 0, out)
        for c in self.calls():
            self.assertLess(c["duration_s"], an.SCENARIOS["x4_cancel_ringing"]["call_cap_s"])

    def test_a_did_shaped_route_dn_is_never_written(self):
        did = "+15550109999"
        self.board.route_dn = did
        self.board.mappings = [{"did": did, "extension": "6104"}]
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        for s in (did, did[1:], did[-10:]):
            self.assertNotIn(s, out)
        for d, _, files in os.walk(self.res):
            for n in files:
                with open(os.path.join(d, n), "rb") as f:
                    self.assertNotIn(did[-10:].encode(), f.read(), n)

    def test_fail_when_a_leg_is_never_dropped(self):
        self.board.undropped_calls = {2}
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("never dropped", out)

    def test_fail_on_a_reboot(self):
        self.board.reboot_after_call = 0
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("uptime went", out)

    def test_fail_on_a_new_coredump(self):
        orig = self.board._on_cancel

        def cancel_then_dump(req, addr):
            orig(req, addr)
            self.board.coredump = {"present": True, "size": 47264, "supported": True}
        self.board._on_cancel = cancel_then_dump
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("the coredump changed", out)

    def test_invalid_when_6104_lapses_mid_run(self):
        self.board.lapse_after = 4
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the S1 pin lapsed", out)
        self.assertLess(len(self.calls()), 3)

    def test_invalid_and_no_call_without_the_did_pin(self):
        self.board.mappings = [{"did": ROUTE_DN, "extension": "1001"}]
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no DID row maps the route DN to 6104", out)
        self.assertEqual(self.board.invite_users, [], "no call before the pin holds")
        self.assertEqual(self.board.bindings, {})

    def test_invalid_without_syslog_and_without_set_syslog(self):
        def start_logger(argv, out_path):
            return FakeLogger(self.board, argv, out_path)
        argv = cli("--port", str(self.board.port), "--http-port", str(self.http_port), "--local-ip", "127.0.0.1",
                   "--syslog-port", "0", "--out", self.tmp.name, "--expect-version", "v1.5.0-fake")
        rc, out = run_main(argv, base_env(), start_logger=start_logger, overrides=FAST, run_defaults=FAST_RUN)
        self.assertEqual(rc, 3, out)
        self.assertIn("does not send syslog", out)
        self.assertEqual(self.board.invite_users, [])

    def test_a_wrong_pin_is_invalid_and_never_printed(self):
        rc, out = self.go(env=base_env(PD_BOARD_ADMIN_PIN="wrong-pin-9"))
        self.assertEqual(rc, 3, out)
        self.assertIn("admin login answered 401", out)
        self.assertNotIn("wrong-pin-9", out)
        self.assertEqual(self.board.invite_users, [])

    def test_a_secret_the_redactor_could_not_see_is_withheld(self):
        self.board.leak_status = True        # status.jsonl is written by the logger, not redacted
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("status.jsonl", self.manifest["withheld"])
        self.assert_no_secret_anywhere(out)


# ---------------------------------------------------------------- x379_cancel_before_leg
X379 = "x379_cancel_before_leg"
X379_FAST = {"calls": 2, "cancel_ms": (50, 150), "gap_s": 0.1, "leg_wait_s": 3.0, "drop_wait_s": 1.5,
             "settle_s": 0.3}


class X379CancelBeforeLegTest(unittest.TestCase):
    """The CANCEL goes 0.3-0.8 s after the INVITE: before the makecall response, so before the
    3CX leg exists. PASS: 487, the leg dropped exactly once once it does, no inbound-call line
    for it, no INVITE at 6104, no reboot, no coredump change."""

    setUp = RunTest.setUp
    go = RunTest.go
    calls = RunTest.calls
    assert_no_secret_anywhere = RunTest.assert_no_secret_anywhere

    def run379(self, **kw):
        self.board.leg_delay_s = kw.pop("leg_delay_s", 0.3)    # makecall latency, past the CANCEL
        self.board.drop_delay_s = kw.pop("drop_delay_s", 0.1)
        return self.go(scenario=X379, fast=X379_FAST, **kw)

    def test_the_scenario_is_registered_as_specified(self):
        sc = an.SCENARIOS[X379]
        self.assertEqual((sc["issues"], sc["path_counter"], sc["cancel_ms"], sc["calls"], sc["call_cap_s"]),
                         (("#379", "#681"), "initiated", (300, 800), 10, 30))
        self.assertEqual(sc["uas"], {"caller": "6101", "detector": "6104"})
        self.assertTrue(sc["ring_required"])
        self.assertFalse(sc.get("probe"), "it needs no probe")
        self.assertEqual(an.scenario_problems(sc), [])
        self.assertIn("initiated", an.LOG_COUNTERS)

    def test_pass(self):
        rc, out = self.run379(overrides={"calls": 3})
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        calls = self.calls()
        self.assertEqual([c["final"] for c in calls], [487, 487, 487])
        self.assertEqual([c["bucket"] for c in calls], ["cancelled"] * 3)
        for c, want in zip(calls, (50, 100, 150)):
            self.assertAlmostEqual(c["cancel_sent_ms"], want, delta=120)    # from the INVITE, no reference
            self.assertNotIn("ring_ref_ms", c)
            self.assertTrue(c["cancel_before_leg"])
            self.assertGreater(c["leg_ms"], c["cancel_sent_ms"])
            self.assertIsNotNone(c["drop_ms"])
        lc = self.manifest["log_counters"]
        self.assertEqual((lc["initiated"], lc["dropped"], lc["inbound_call"], lc["drop_failed"]), (3, 3, 0, 0))
        self.assertEqual(self.board.invite_users, [FAR] * 3)
        self.assertEqual(self.manifest["path_counter"]["name"], "initiated")
        self.assertEqual(self.manifest["summary"]["race_exercised"], 3)
        self.assertEqual(self.board.bindings, {}, "both test UAs de-registered")
        self.assertIn("RING-REQUIRED", out)
        self.assert_no_secret_anywhere(out)

    def test_fail_on_an_inbound_call_line_for_the_dropped_leg(self):
        self.board.inbound_calls = {1}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("call 2", out)
        self.assertIn("Inbound call on DN", out)
        self.assertIn(an.LOOPBACK_CAVEAT, out)            # a finding only if the far end cannot route back
        self.assertEqual(self.manifest["log_counters"]["inbound_call"], 1)
        self.assert_no_secret_anywhere(out)

    def test_an_inbound_call_line_for_another_participant_is_not_this_calls_leg(self):
        orig = self.board._drop

        def drop_and_announce_someone_else(c):
            orig(c)
            self.board.log("TelephonyAnchor: Inbound call on DN %s: participant 9999 caller ''" % ROUTE_DN)
        self.board._drop = drop_and_announce_someone_else
        rc, out = self.run379()
        self.assertEqual(rc, 0, out)

    def test_fail_on_an_invite_at_6104(self):
        self.board.phantom_calls = {0}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("a phantom inbound (S1)", out)
        self.assertEqual(len(self.calls()), 1, "the first phantom stops the run")
        self.assert_no_secret_anywhere(out)

    def test_a_phantom_ends_the_wait_without_waiting_for_the_next_pin_check(self):
        # a real run checks the pin every 5 s: the wait itself must notice an INVITE at 6104
        self.board.phantom_calls = {0}
        rc, out = self.run379(pin_check="30")
        self.assertEqual(rc, 1, out)
        self.assertIsNone(self.calls()[0]["leg"], "the wait ended at the phantom, before the leg came up")

    def test_fail_on_an_invite_at_6104_after_the_leg_is_dropped(self):
        orig = self.board._drop

        def drop_then_phantom(c):
            orig(c)
            b = self.board.bindings.get("6104")
            if b and c["i"] == 1:
                self.board._request("INVITE", "sip:%s@%s:%d" % (ROUTE_DN, b["addr"][0], b["addr"][1]),
                                    '"x" <sip:%s@%s:%d>;tag=ph' % (ROUTE_DN, self.board.host, self.board.port),
                                    "<sip:%s@%s>" % (ROUTE_DN, self.board.host), "ph-" + rand_hex(6), 1,
                                    b["addr"], on_response=lambda r: None)
        self.board._drop = drop_then_phantom
        rc, out = self.run379(drop_delay_s=0.05)
        self.assertEqual(rc, 1, out)
        self.assertIn("a phantom inbound (S1)", out)
        self.assertEqual(len(self.calls()), 2)

    def test_invalid_when_a_call_has_no_own_leg_line(self):
        self.board.no_leg_calls = {1}
        rc, out = self.run379()
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.manifest["verdict"], "INVALID")
        self.assertTrue(any("call 2" in r and "never came up" in r for r in self.manifest["invalid_reasons"]),
                        self.manifest["invalid_reasons"])
        self.assertEqual(self.manifest["fail_reasons"], [])
        self.assertEqual(self.manifest["summary"]["race_exercised"], 1)

    def test_invalid_when_no_call_ever_gets_a_leg(self):
        self.board.no_leg_calls = {0, 1}
        rc, out = self.run379()
        self.assertEqual(rc, 3, out)
        self.assertIn("initiated is 0", out)
        self.assertEqual(self.manifest["log_counters"]["initiated"], 0)

    def test_invalid_when_the_makecall_response_beat_the_cancel(self):
        # no makecall latency: the own-leg line is logged before the CANCEL goes, so the race is not run
        rc, out = self.run379(leg_delay_s=0.0)
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.manifest["fail_reasons"], [])
        self.assertTrue(any("before the CANCEL" in r for r in self.manifest["invalid_reasons"]),
                        self.manifest["invalid_reasons"])
        self.assertEqual(self.manifest["summary"]["race_exercised"], 0)
        self.assertFalse(any(c["cancel_before_leg"] for c in self.calls()))

    def test_fail_when_the_leg_is_never_dropped(self):
        self.board.undropped_calls = {1}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("never dropped", out)
        self.assertIn("call 2", out)

    def test_fail_when_the_leg_is_dropped_twice(self):
        self.board.drop_counts = {1: 2}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("dropped 2 times", out)

    def test_fail_when_the_drop_fails(self):
        self.board.drop_failed_calls = {0}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("failed", out)

    def test_fail_when_the_call_does_not_end_487(self):
        self.board.refuse_calls = {1}
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("call 2: final 503 instead of 487", out)

    def test_fail_on_a_reboot(self):
        self.board.reboot_after_call = 0
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("uptime went", out)

    def test_fail_on_a_new_coredump(self):
        orig = self.board._on_cancel

        def cancel_then_dump(req, addr):
            orig(req, addr)
            self.board.coredump = {"present": True, "size": 47264, "supported": True}
        self.board._on_cancel = cancel_then_dump
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("the coredump changed", out)

    def test_fail_on_a_panic_line(self):
        orig = self.board._drop

        def drop_then_panic(c):
            orig(c)
            self.board.log("Guru Meditation Error: Core 1 panic'ed")
        self.board._drop = drop_then_panic
        rc, out = self.run379()
        self.assertEqual(rc, 1, out)
        self.assertIn("a panic line", out)

    def test_the_6104_pin_lapsing_stops_the_run_as_invalid(self):
        self.board.lapse_after = 4
        rc, out = self.run379()
        self.assertEqual(rc, 3, out)
        self.assertIn("the S1 pin lapsed", out)
        self.assertLess(len(self.calls()), 2)


class X379JudgeUnitTest(unittest.TestCase):
    """x379_judge on hand-made records and log entries: what no fake board flow reaches."""

    SC = an.SCENARIOS[X379]

    @staticmethod
    def run_of(calls, entries, pcap_phantoms=0):
        return mock.Mock(calls=calls, agents={"detector": object()}, pcap_count=lambda *a, **k: pcap_phantoms,
                         syslog=mock.Mock(entries=lambda since=None, until=None: list(entries)))

    def judge(self, calls, entries=(), pcap_phantoms=0):
        return an.x379_judge(self.run_of(calls, entries, pcap_phantoms), self.SC, [ln for _, ln in entries])

    @staticmethod
    def rec(**kw):
        c = {"call": 1, "t_start": 0.0, "final": 487, "bucket": "cancelled", "problem": None, "leg": "7",
             "cancel_before_leg": True, "duration_s": 3.0, "_leg_t": 5.0}
        c.update(kw)
        return c

    LEG = (5.0, "I TelephonyAnchor: Successfully initiated call to x (own leg 7)")
    DROP = (6.0, "I TelephonyAnchor: Successfully dropped participant 7")

    def test_a_clean_call_passes(self):
        fails, invalid, summary = self.judge([self.rec()], [self.LEG, self.DROP])
        self.assertEqual(fails, [])
        self.assertEqual(invalid, ["only 1 of 10 calls ran"], "the only thing missing is the other calls")
        self.assertEqual(summary["race_exercised"], 1)

    def test_a_call_that_was_answered_is_a_fail_even_with_no_problem_recorded(self):
        fails, _, _ = self.judge([self.rec(final=200, bucket="answered_before_cancel")], [self.LEG, self.DROP])
        self.assertTrue(any("call 1 ended 200, not 487" in f for f in fails), fails)

    def test_a_call_over_the_cap_is_a_fail(self):
        fails, _, _ = self.judge([self.rec(duration_s=31.0)], [self.LEG, self.DROP])
        self.assertTrue(any("call 1 took 31.0 s (cap 30 s)" in f for f in fails), fails)

    def test_a_drop_logged_before_its_own_leg_line_is_a_fail(self):
        fails, _, _ = self.judge([self.rec()], [(4.0, self.DROP[1]), self.LEG])
        self.assertTrue(any("before its own-leg line" in f for f in fails), fails)

    def test_a_phantom_invite_in_the_pcap_is_a_fail_with_the_caveat(self):
        fails, _, summary = self.judge([self.rec()], [self.LEG, self.DROP], pcap_phantoms=2)
        self.assertTrue(any("/api/pcap shows 2 INVITE(s)" in f and an.LOOPBACK_CAVEAT in f for f in fails), fails)
        self.assertEqual(summary["pcap_phantom_invites"], 2)

    def test_a_second_own_leg_line_in_one_call_is_invalid(self):
        two = (5.5, "I TelephonyAnchor: Successfully initiated call to x (own leg 8)")
        _, invalid, _ = self.judge([self.rec()], [self.LEG, two, self.DROP])
        self.assertTrue(any("more than one own-leg line during call 1" in r for r in invalid), invalid)


class FarEndLoopbackRunTest(unittest.TestCase):
    """The far end is checked against what the board exposes before the first INVITE, and
    again between calls: its route DN and its DID rows."""

    setUp = RunTest.setUp
    go = RunTest.go
    calls = RunTest.calls
    assert_no_secret_anywhere = RunTest.assert_no_secret_anywhere
    LOOP = "15550109999"

    def nothing_placed(self):
        self.assertEqual(self.board.invite_users, [], "no INVITE before the far end is checked")
        self.assertEqual((self.board.packets, self.board.counts), (0, {}),
                         "not even a REGISTER: the check is in the preflight, before any SIP")
        self.assertEqual(self.board.syslog_cfg["enabled"], False, "the board's syslog setting was not touched")

    def check(self, name, needle):
        rc, out = self.go(scenario=name, fast=X379_FAST if name == X379 else None,
                          env=base_env(PD_ANCHOR_FAR_END=self.LOOP))
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.manifest["verdict"], "INVALID")
        self.assertIn("preflight", out)
        self.assertIn(needle, out)
        self.assertNotIn(self.LOOP, out)
        self.assertNotIn(self.LOOP[-10:], out)
        self.nothing_placed()

    def test_a_far_end_equal_to_the_route_dn_is_invalid_before_any_call(self):
        self.board.route_dn = "+1 555 010 9999"
        self.board.mappings = [{"did": self.board.route_dn, "extension": "6104"}]
        self.check("x4_cancel_ringing", "route DN")

    def test_the_same_for_x379(self):
        self.board.route_dn = "+15550109999"
        self.board.mappings = [{"did": self.board.route_dn, "extension": "6104"}]
        self.check(X379, "route DN")

    def test_a_far_end_equal_to_a_did_row_is_invalid_before_any_call(self):
        self.board.mappings = [{"did": ROUTE_DN, "extension": "6104"}, {"did": "(555) 010-9999", "extension": "1001"}]
        self.check("x4_cancel_ringing", "DID row")

    def test_a_national_form_of_a_did_row_is_the_same_number(self):
        self.board.mappings = [{"did": ROUTE_DN, "extension": "6104"}, {"did": "+" + self.LOOP, "extension": "1001"}]
        self.check(X379, "DID row")

    def test_a_far_end_no_row_names_is_not_refused(self):
        self.board.mappings = [{"did": ROUTE_DN, "extension": "6104"}, {"did": "+15550101111", "extension": "1001"}]
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.board.invite_users), 3)

    def test_a_did_row_that_appears_mid_run_stops_the_run_as_invalid(self):
        self.board.late_mappings = [{"did": "+" + FAR, "extension": "1001"}]
        self.board.late_after = 8                       # after a few pin checks
        rc, out = self.go(overrides={"calls": 3, "gap_s": 0.6})
        self.assertEqual(rc, 3, out)
        self.assertIn("DID row", out)
        self.assertLess(len(self.calls()), 3)
        self.assert_no_secret_anywhere(out)


class X379RefusalTest(unittest.TestCase):
    """x379_cancel_before_leg inherits every refusal x4 has, offline, before a packet."""

    VER = ("--expect-version", "v1.5.0-fake")

    def refused(self, argv, env, needle, **kw):
        rc, out = run_main(argv, env, http=NoNetwork(), **kw)
        self.assertEqual(rc, an.REFUSED, out)
        self.assertIn(needle, out)
        self.assertNotIn(FAR, out)
        return out

    def test_every_inherited_refusal(self):
        s = X379
        self.refused(cli(*self.VER, scenario=s, checkout=None), base_env(), "no CHECK-OUT")
        self.refused(cli(*self.VER, scenario=s, exp=expiry(60)), base_env(), "before this run would end")
        self.refused(cli(*self.VER, scenario=s, approval=None), base_env(), "no --approval-url")
        self.refused(cli(*self.VER, scenario=s, approval=an.APPROVALS[0] + "x"), base_env(), "not a recorded approval")
        self.refused(cli("--far-end", FAR, *self.VER, scenario=s), base_env(), "never goes on an argv")
        self.refused(cli(*self.VER, scenario=s), base_env(PD_ANCHOR_FAR_END=None), "no far end")
        for num in ("911", "933", "9911", "112", "113", "999", "15559110000", "+19335551234"):
            self.refused(cli(*self.VER, scenario=s), base_env(PD_ANCHOR_FAR_END=num), "emergency or never-dial")
        for num in ("1001", "1002", "1003"):
            self.refused(cli(*self.VER, scenario=s), base_env(PD_ANCHOR_FAR_END=num), "owner extension")
        for num in ("6101", "6104", "555", "777", "985", "705"):
            self.refused(cli(*self.VER, scenario=s), base_env(PD_ANCHOR_FAR_END=num), "this PBX owns")
        self.refused(cli(*self.VER, scenario=s), base_env(PD_ANCHOR_FAR_END="sip:x@y"), "not 3-15 digits")
        self.refused(cli(*self.VER, scenario=s), base_env(PD_BOARD_ADMIN_PIN=None), "PD_BOARD_ADMIN_PIN")
        self.refused(cli("--pin", PIN, *self.VER, scenario=s), base_env(), "holds a secret")
        self.refused(cli(*self.VER, scenario=s, host="192.168.12.110"), base_env(), "not an approved rig")
        self.refused(cli(scenario=s), base_env(), "no --expect-version")
        self.refused(cli(*self.VER, scenario=s), base_env(), "not a test UA",
                     overrides={"uas": {"caller": "1001", "detector": "6104"}})
        self.refused(cli(*self.VER, scenario=s), base_env(), "must be 6104",
                     overrides={"uas": {"caller": "6101", "detector": "6103"}})
        self.refused(cli(*self.VER, scenario=s), base_env(), "two roles",
                     overrides={"uas": {"caller": "6104", "detector": "6104"}})
        self.refused(cli(*self.VER, scenario=s), base_env(), "call_cap_s must be 1-30",
                     overrides={"call_cap_s": 31})

    def test_it_is_capped_at_ten_calls_and_x4_at_thirty(self):
        self.refused(cli(*self.VER, scenario=X379), base_env(), "calls must be 1-10", overrides={"calls": 11})
        self.refused(cli(*self.VER, scenario="x4_cancel_ringing"), base_env(), "calls must be 1-30",
                     overrides={"calls": 31})
        for calls in (10, 1):
            rc, out = run_main(cli("--dry-run", scenario=X379), base_env(), http=NoNetwork(),
                               overrides={"calls": calls})
            self.assertEqual(rc, 0, out)

    def test_a_wait_that_does_not_fit_the_call_cap_is_refused(self):
        self.refused(cli(*self.VER, scenario=X379), base_env(), "past the", overrides={"leg_wait_s": 30})
        self.refused(cli(*self.VER, scenario="x4_cancel_ringing"), base_env(), "past the",
                     overrides={"ref_timeout_s": 20})

    def test_dry_run_prints_the_plan_the_counter_and_the_ring_required_banner(self):
        rc, out = run_main(cli("--dry-run", scenario=X379), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)
        self.assertIn(X379, out)
        self.assertIn("RING-REQUIRED", out)
        self.assertIn("counter initiated", out)
        self.assertNotIn("PROBE IMAGE", out)
        self.assertNotIn(FAR, out)
        with mock.patch.dict(os.environ, base_env(), clear=False):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = sip_stress.main(cli("--dry-run", scenario=X379))
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn(X379, buf.getvalue())


# ---------------------------------------------------------------- the probe scenarios (#384 H1)
PROBE_SCENARIOS = ("x349_unread_makecall", "x379_never_opened", "x518_403_clean_giveup", "x279_degraded_bye",
                   "x888_ws_upsert", "x370_pressure_rebuild", "x370_get_sock_shutdown")
PROBE_VERSION = "v1.5.0-fake-probe"
EM_DASH = "—"


class FakeProbeBoard(FakeBoard):
    """FakeBoard plus the probe image: /api/bench/fault in BenchProbeLogic's renderStatus
    shape (owner gate, one-shot faults, ballast), /api/moh, a 16-message pcap ring built
    from what it really sent, a media port that counts RTP, and one anchor call flow per
    mode, each logging the esp_log lines the real board would. Knobs change one thing."""

    NAMES = ("makecall_read_fail", "get_status", "get_max_attempts", "post_stream_fail", "token_age", "ws_upsert",
             "get_sock_shutdown")

    def __init__(self, mode):
        super().__init__()
        self.mode = mode
        self.knobs = {}
        self.ws_n = 0                     # ws_upsert: the n of the synthetic id, like the board's own counter
        self.ws_fired_at = []             # (case, monotonic time) of each synthetic upsert
        self._ws_stop = threading.Event()
        self.faults = {n: {"armed": False, "value": 0, "fired": 0, "emergencySkips": 0} for n in self.NAMES}
        self.ballast = {"held": False, "bytes": 0, "blocks": 0, "target": 0, "deadmanS": 0,
                        "released": {"api": 0, "deadman": 0, "emergency": 0}, "refusedEmergency": 0}
        self.emergency_live = False
        self.refused_arms = self.emergency_disarms = 0
        self.probe_image, self.owner_ok, self.ignore_disarm, self.fire_enabled = True, True, False, True
        self.on_arm = None
        self.bench_posts = []
        self.moh = {"supported": True, "loaded": False, "seconds": 0, "listeners": 0, "preview": ""}
        self.wire = collections.deque(maxlen=16)
        self.rtp_rx = 0
        self.media = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.media.bind(("127.0.0.1", 0))
        self.media.settimeout(0.1)
        self.media_port = self.media.getsockname()[1]
        threading.Thread(target=self._media_loop, daemon=True).start()
        if mode == "x888":
            threading.Thread(target=self._ws_loop, daemon=True).start()

    def stop(self):
        self._ws_stop.set()
        super().stop()
        self.media.close()

    # #888 ws_upsert: the SIP task's 1 Hz tick on the board, 20 Hz here. A case waits armed until it
    # can happen (1 and 3 with no call, 2 with an unanswered outbound leg in flight), as on the board.
    def _ws_loop(self):
        while not self._ws_stop.wait(0.05):
            with self.lock:
                f = self.faults["ws_upsert"]
                if not f["armed"] or self.knobs.get("ws_never"):
                    continue
                case = f["value"]
                live = [c for c in self.calls.values() if c.get("leg_up") and not c.get("done")]
                if bool(live) != (case == 2) or self.fire("ws_upsert") is None:
                    continue
                self.ws_n += 1
                self.ws_fired_at.append((case, time.monotonic()))
                self._ws_witness(case, "pdb-u%d-%d" % (case, self.ws_n), live[0]["leg"] if live else "")

    WS_LINES = {1: "Upset dropped, work item not queued: nin=0 pending=0 active=0 part=%s seen=1 (#888)",
                2: "Upset absorbed while an outbound is in flight: nin=1 pending=0 active=1 part=%s own=%s seen=1 (#888)",
                3: "Upset dropped as own leg with no outbound slot: nin=0 pending=0 active=0 part=%s seen=1 (#888)"}

    def _ws_witness(self, case, part, leg):
        k = self.knobs
        shown = k.get("ws_wrong_branch", {}).get(case, case)       # a case that takes another branch
        n = 0 if case in k.get("ws_no_line", ()) else 2 if case in k.get("ws_double_line", ()) else 1
        for _ in range(n):
            self.log("TelephonyAnchor: " + self.WS_LINES[shown] % ((part, leg) if shown == 2 else (part,)))
        if k.get("ws_inbound_synth"):
            self.log("TelephonyAnchor: Inbound call on DN %s: participant %s caller ''" % (self.route_dn, part))

    def _media_loop(self):
        while True:
            try:
                self.media.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            self.rtp_rx += 1

    # -- the probe API
    def counters(self):
        return {"image": "anchor-bench-probe", "emergencyLive": self.emergency_live,
                "refusedArms": self.refused_arms, "emergencyDisarms": self.emergency_disarms,
                "faults": {n: dict(f) for n, f in self.faults.items()},
                "ballast": json.loads(json.dumps(self.ballast)), "freeInternal": 65410}

    def armed(self):
        return sorted(n for n, f in self.faults.items() if f["armed"])

    def fire(self, name):
        f = self.faults[name]
        if not (f["armed"] and self.fire_enabled):
            return None
        f["armed"] = False
        f["fired"] += 1
        self.log("BenchProbe: BENCHFAULT %s fired" % name)
        return f["value"]

    def _gate(self):
        if not self.probe_image:
            return (404, {"error": "not found"})
        if not self.owner_ok:
            return (403, {"error": "owner privilege required"})
        return None

    def http_get(self, path):
        if path == "/api/moh":
            return (200, self.moh)
        if path != an.BENCH_PATH:
            return None
        return self._gate() or (200, self.counters())

    def http_post(self, path, form):
        if path != an.BENCH_PATH:
            return None
        gate = self._gate()
        if gate:
            return gate
        self.bench_posts.append(dict(form))
        fault, ballast, value = form.get("fault", ""), form.get("ballast", ""), form.get("value", "")
        if fault and not ballast:
            if fault == "disarm":
                if not self.ignore_disarm:
                    for f in self.faults.values():
                        f["armed"] = False
                return (200, self.counters())
            ok = fault in self.faults and (
                (fault == "get_status" and value.isdigit() and 400 <= int(value) <= 599) or
                (fault == "get_max_attempts" and value.isdigit() and 1 <= int(value) <= 240) or
                (fault == "ws_upsert" and value in ("1", "2", "3")) or
                (fault not in ("get_status", "get_max_attempts", "ws_upsert") and not value))
            if not ok:
                return (400, {"error": "bad request"})
            if self.emergency_live or self.knobs.get("emergency_on_arm"):
                self.refused_arms += 1
                return (409, {"error": "emergency call in progress"})
            self.faults[fault].update(armed=True, value=int(value or 0))
            self.log("BenchProbe: BENCHFAULT %s armed (value %d)" % (fault, int(value or 0)))
            if self.on_arm:
                self.on_arm(fault)
            return (200, self.counters())
        if not fault and ballast == "release":
            if self.knobs.get("release_503", 0) > 0:      # "counters busy": the release has to be repeated
                self.knobs["release_503"] -= 1
                return (503, {"error": "counters busy"})
            if self.ballast["held"]:
                self.ballast["held"] = False
                self.ballast["released"]["api"] += 1
                self.log("BenchProbe: BENCHFAULT ballast released (api): 90000 bytes")
            return (200, self.counters())
        if not fault and ballast.isdigit():
            # BenchProbe.cpp armBallast(): a floor of 8192, 409 while an emergency is live or one is held, and a
            # 200 with nothing held when the board is already at or under the target
            deadman = form.get("deadman", "")
            if int(ballast) < 8192 or (deadman and not (deadman.isdigit() and 1 <= int(deadman) <= 600)):
                return (400, {"error": "bad request"})
            if self.emergency_live or self.knobs.get("emergency_on_arm"):
                return (409, {"error": "emergency call in progress"})
            if self.ballast["held"] or self.knobs.get("ballast_409"):
                return (409, {"error": "ballast already held"})
            if not self.knobs.get("ballast_noop"):
                self.ballast.update(held=True, bytes=90000, blocks=30, target=int(ballast),
                                    deadmanS=int(deadman or 120))
                self.log("BenchProbe: BENCHFAULT ballast held: 90000 bytes in 30 blocks, free internal %s, "
                         "dead-man %s s" % (ballast, deadman or 120))
            return (200, self.counters())
        return (400, {"error": "bad request"})

    # -- status: a live anchor call is a session
    def live_calls(self):
        return [c for c in self.calls.values() if c.get("state") in ("ringing", "up", "stuck")]

    def public_status(self):
        st = super().public_status()
        st.update(version=PROBE_VERSION, sessionCount=len(self.live_calls()))
        return st

    def authed_status(self):
        st = super().authed_status()
        st["sessions"] = [{"caller": "6101", "callee": FAR, "state": "Connected", "duration": "00:01"}
                          for _ in self.live_calls()]
        return st

    # -- the pcap ring (PcapCapture.hpp's shape: LE header, Ethernet+IPv4+UDP frames)
    def _send(self, text, addr):
        self.wire.append((time.time(), (self.host, self.port), addr, text.encode("utf-8")))
        super()._send(text, addr)

    def _on_request(self, req, addr):
        raw = "\r\n".join([req.first] + ["%s: %s" % hv for hv in req.headers]) + "\r\n\r\n" + req.body
        self.wire.append((time.time(), addr, (self.host, self.port), raw.encode("utf-8")))
        super()._on_request(req, addr)

    def pcap(self):
        out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        for ts, src, dst, payload in list(self.wire):
            udp_len = 8 + len(payload)
            frame = (b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00" +
                     struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0, 0x4000, 64, 17, 0,
                                 socket.inet_aton(src[0]), socket.inet_aton(dst[0])) +
                     struct.pack("!HHHH", src[1], dst[1], udp_len, 0) + payload)
            out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame), len(frame)) + frame
        return out

    # -- SIP: the anchor call
    def media_sdp(self):
        return ("v=0\r\no=pbx 1 1 IN IP4 127.0.0.1\r\ns=fake\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                "m=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n" % self.media_port)

    def url(self, leg):
        return "https://%s/callcontrol/%s/participants/%s/stream" % (TENANT, self.route_dn, leg)

    def _on_invite(self, req, addr):
        if self.mode in ("x888", "x370", "x370s"):       # the plain ringing anchor call: CANCEL -> 487, one drop
            return FakeBoard._on_invite(self, req, addr)
        c = self.calls.get(req.call_id())
        if tag_of(req.get("to")):
            if c is None:
                return FakeBoard._on_invite(self, req, addr)
            if c["state"] == "ended" and not self.knobs.get("reinvite_ok"):
                return self._reply(req, addr, 481, "Call/Transaction Does Not Exist")
            return self._reply(req, addr, 200, "OK", body=self.media_sdp(), contact_user="anchor")
        if user_of(req.ruri) != FAR:
            return FakeBoard._on_invite(self, req, addr)
        self.invite_users.append(FAR)
        self.leg += 1
        c = {"req": req, "addr": addr, "leg": str(self.leg), "tag": rand_hex(6), "state": "ringing",
             "from": req.get("from"), "byes": 0}
        c["to"] = req.get("to") + ";tag=" + c["tag"]
        self.calls[req.call_id()] = c
        self._reply(req, addr, 100, "Trying")
        getattr(self, "_call_" + self.mode)(c)

    # #370: the rx task's GET loop on a ringing leg, under the ballast. With nothing held the open survives; held,
    # it fails x370_fails times in a row (the rebuild runs after each but the third), then the knobs say how it ends.
    def _leg_up(self, c):
        super()._leg_up(c)
        if self.mode == "x370":
            threading.Thread(target=self._pressure_loop, args=(c,), daemon=True).start()
        elif self.mode == "x370s":
            threading.Thread(target=self._sock_loop, args=(c,), daemon=True).start()

    def _pressure_loop(self, c):
        time.sleep(0.05)
        k = self.knobs
        with self.lock:
            status, budget = self.fire("get_status"), self.fire("get_max_attempts")
            n, code = budget or 240, status or 404
            fails = k.get("x370_fails", 1) if self.ballast["held"] else 0
            how = ("open failed (ESP_ERR_HTTP_CONNECT)" if k.get("x370_open_failed")
                   else "transport failure (no HTTP response, status=-1)")
            for a in range(1, fails + 1):
                self.log("TelephonyAnchor: GET stream %s, attempt %d/%d" % (how, a, n))
            if fails >= 3:
                self.log("TelephonyAnchor: GET stream: 3 consecutive transport failures %s giving up rather than "
                         "reopening a dead connection %d more times" % (EM_DASH, n - 3))
            elif fails and k.get("x370_rebuild_fail"):
                self.log("TelephonyAnchor: GET stream: could not rebuild client after transport failure %s "
                         "giving up" % EM_DASH)
            elif not (fails and k.get("x370_no_followup")):
                for b in range(fails + 1, min(n, fails + 3) + 1):
                    self.log("TelephonyAnchor: GET stream not ready (HTTP %d), attempt %d/%d" % (code, b, n))
            if k.get("x370_panic"):
                self.log("E (1) boot: Guru Meditation Error: Core 1 panic'ed (LoadProhibited)")
            if k.get("x370_orphan"):
                self.log("TelephonyAnchor: makeCall: request reached 3CX but no response and no reconcilable leg "
                         "after 3 attempts %s a call may be ORPHANED on 3CX (#349/#328)" % EM_DASH)
            if k.get("x370_deadman_early"):                     # the dead-man fired before the harness released
                self.ballast["held"] = False
                self.ballast["released"]["deadman"] += 1

    # #370/#350: the rx task's GET loop with get_sock_shutdown armed. The fault fires at the first open that
    # published a socket and shuts it down, so the header read finds no response and the loop rebuilds its handle:
    # an `applied` line, a transport failure at attempt 1, then the rebuilt handle's attempts. The knobs break one
    # thing each (sock_never, sock_rc_fail, sock_no_applied, sock_no_failure, sock_no_followup, sock_rebuild_fail).
    def _sock_loop(self, c):
        time.sleep(0.05)
        k = self.knobs
        with self.lock:
            status, budget = self.fire("get_status"), self.fire("get_max_attempts")
            n, code = budget or 240, status or 404
            shut = None if k.get("sock_never") else self.fire("get_sock_shutdown")
            if shut is None:                               # nothing was shut down: the real answers, kept connection
                for b in (1, 2, 3):
                    self.log("TelephonyAnchor: GET stream not ready (HTTP %d), attempt %d/%d" % (code, b, n))
            else:
                if not k.get("sock_no_applied"):
                    self.log("TelephonyAnchor: BENCHFAULT get_sock_shutdown applied: shutdown(SHUT_RDWR) on the "
                             "published GET socket, rc=%d" % (-1 if k.get("sock_rc_fail") else 0))
                if not k.get("sock_no_failure"):
                    self.log("TelephonyAnchor: GET stream transport failure (no HTTP response, status=-1), "
                             "attempt 1/%d" % n)
                    if k.get("sock_rebuild_fail"):
                        self.log("TelephonyAnchor: GET stream: could not rebuild client after transport failure %s "
                                 "giving up" % EM_DASH)
                    elif not k.get("sock_no_followup"):
                        for b in (2, 3):
                            self.log("TelephonyAnchor: GET stream not ready (HTTP %d), attempt %d/%d" % (code, b, n))
                else:
                    for b in (1, 2, 3):
                        self.log("TelephonyAnchor: GET stream not ready (HTTP %d), attempt %d/%d" % (code, b, n))
            if k.get("x370_panic"):
                self.log("E (1) boot: Guru Meditation Error: Core 1 panic'ed (LoadProhibited)")

    def answer(self, c):
        self._reply(c["req"], c["addr"], 180, "Ringing", to_tag=c["tag"])
        self._reply(c["req"], c["addr"], 200, "OK", to_tag=c["tag"], body=self.media_sdp(), contact_user="anchor")
        c["state"] = "up"

    def refuse(self, c, code):
        self._reply(c["req"], c["addr"], code, "Service Unavailable", to_tag=c["tag"])
        c["state"] = "ended"

    def drop(self, c):
        for _ in range(2 if self.knobs.get("double_drop") else 1):
            self.log("TelephonyAnchor: Successfully dropped participant %s" % c["leg"])

    def endcall(self, c, reason):
        self.log("pbx: endCall Call-ID: %s reason=%s" % (c["req"].call_id(), reason))   # the real board logs the header line

    def bye_handset(self, c):
        b = self.bindings.get("6101")
        if b is None:
            return
        ruri = b["uri"].split(";")[0] if self.knobs.get("bare_ruri") else b["uri"]
        frm = c["to"].rsplit(";tag=", 1)[0] + ";tag=wrong" if self.knobs.get("wrong_tag") else c["to"]
        for _ in range(2 if self.knobs.get("double_bye") else 1):
            c["byes"] += 1
            self._request("BYE", ruri, frm, c["from"], c["req"].call_id(), 100 + c["byes"], b["addr"],
                          on_response=lambda r: None)

    def _on_bye(self, req, addr):
        c = self.calls.get(req.call_id())
        if c is None:
            return FakeBoard._on_bye(self, req, addr)
        if c["state"] not in ("up", "stuck"):
            return self._reply(req, addr, 481, "Call/Transaction Does Not Exist")
        self._reply(req, addr, 200, "OK")
        c["state"] = "ended"
        self.endcall(c, "handset hung up")
        if not c.get("released"):
            self.log("MediaBridge: stopBridge call=%s part=%s" % (req.call_id(), c["leg"]))
            self.drop(c)

    def phantom(self):
        with self.lock:
            b = self.bindings.get("6104")
            if b:
                self._request("INVITE", b["uri"], '"%s" <sip:%s@%s:%d>;tag=ph' % (FAR, self.route_dn, self.host,
                                                                               self.port),
                              "<sip:%s@%s>" % (self.route_dn, self.host), "ph-" + rand_hex(6), 1, b["addr"],
                              on_response=lambda r: None)

    def initiated(self, c):
        self.log("TelephonyAnchor: Successfully initiated call to %s (own leg %s)" % (FAR, c["leg"]))
        self.log("TelephonyAnchor: Rx stream task started for participant %s" % c["leg"])

    # #349: makeCall() with makecall_read_fail armed
    def _call_x349(self, c):
        k, cid = self.knobs, c["req"].call_id()
        fired = self.fire("makecall_read_fail") is not None
        if fired and k.get("bug"):                      # the old code: an unread response is a failure
            self.log("TelephonyAnchor: makeCall request failed (status=-1)")
            self.log("pbx: endCall Call-ID: %s reason=anchor call fail" % cid)
            self.refuse(c, 503)
            if k.get("phantom"):
                threading.Timer(0.2, self.phantom).start()
            return
        if fired and k.get("orphan"):
            self.log("TelephonyAnchor: makeCall: request reached 3CX but no response and no reconcilable leg "
                     "after 3 attempts %s a call may be ORPHANED on 3CX (#349/#328)" % EM_DASH)
            self.log("TelephonyAnchor: makeCall request failed (status=-1)")
            return self.refuse(c, 503)
        if fired and not k.get("no_adopt_line"):
            self.log("TelephonyAnchor: makeCall: no response read (status=-1) but 3CX has our leg %s %s adopting "
                     "the call instead of failing it (#349)" % (c["leg"], EM_DASH))
        self.initiated(c)
        self.answer(c)
        if k.get("phantom"):
            threading.Timer(0.2, self.phantom).start()

    # #379/#518: the GET loop with get_status / get_max_attempts
    def _call_x379(self, c):
        self.initiated(c)
        if self.knobs.get("pre_answer"):                # #937: the far end has not answered yet
            self._reply(c["req"], c["addr"], 180, "Ringing", to_tag=c["tag"])
        else:
            self.answer(c)
        status, budget = self.fire("get_status"), self.fire("get_max_attempts")
        threading.Thread(target=self._get_loop, args=(c, status, budget), daemon=True).start()

    def _get_loop(self, c, status, budget):
        time.sleep(0.05)
        k, leg, cid = self.knobs, c["leg"], c["req"].call_id()
        with self.lock:
            if not status and not budget:
                self.log("TelephonyAnchor: GET open 900 ms -> FULL handshake")
                self.log("TelephonyAnchor: GET (Telephony->device) audio stream OPEN: %s" % self.url(leg))
                return
            n = k.get("log_budget", budget or 240)
            code = k.get("refused_status", status or 404)
            self.log("TelephonyAnchor: GET stream refused (HTTP %d) for %s: {\"message\":\"forbidden %s\"}"
                     % (code, self.url(leg), FAR))
            branch = k.get("branch", "budget")
            # #902: 6 consecutive 403s give up, before or after the answer; any other status keeps the budget.
            failfast = (branch == "budget" and n != 240 and not k.get("failfast_off")
                        and (code == 403 or k.get("failfast_always")))
            last = 3 if branch != "budget" or n == 240 else (an.GET_FORBIDDEN_FAILFAST if failfast else n)
            for a in range(1, last + 1):
                self.log("TelephonyAnchor: GET stream not ready (HTTP %d), attempt %d/%d" % (code, a, n))
            if failfast:
                self.log("TelephonyAnchor: GET stream: HTTP 403 on %d consecutive attempts for "
                         "/callcontrol/<dn>/participants/%s/stream -- giving up now, not at attempt %d (#902)"
                         % (last, leg, n))
            if branch == "transport":
                for a in range(last + 1, last + 4):
                    self.log("TelephonyAnchor: GET stream transport failure (no HTTP response, status=-1), "
                             "attempt %d/%d" % (a, n))
                self.log("TelephonyAnchor: GET stream: 3 consecutive transport failures %s giving up rather than "
                         "reopening a dead connection %d more times" % (EM_DASH, n - last - 3))
            elif branch == "rebuild":
                self.log("TelephonyAnchor: GET stream transport failure (no HTTP response, status=-1), "
                         "attempt %d/%d" % (last + 1, n))
                self.log("TelephonyAnchor: GET stream: could not rebuild client after transport failure %s "
                         "giving up" % EM_DASH)
            self.log("TelephonyAnchor: GET (Telephony->device) stream never opened %s no inbound audio" % EM_DASH)
            if k.get("pre_answer"):
                # #937/#880: MediaNeverOpened on a ringing leg: the drop, 3CX's Remove, endCall, and a final
                # 503 to the caller with no BYE (there is no dialog).
                c["released"] = True
                self.drop(c)
                self.endcall(c, "anchor dropped the leg before it connected")
                if not k.get("no_880_line"):
                    self.log("pbx: anchor dropped a ringing outbound leg: final 503 to the caller, no BYE (#880)")
                self.refuse(c, 503)
                return
            if branch != "budget" or n == 240 or k.get("no_board_drop"):
                return
            # MediaNeverOpened: RequestsHandler stops the bridge and drops the leg (no endCall);
            # its "no rx audio, dropping leg" line is queueLog, so it is not sent here.
            c["released"] = True
            self.log("MediaBridge: stopBridge call=%s part=%s" % (cid, leg))
            if not k.get("remove_first"):
                self.drop(c)                            # the tel_drop worker, after the POST's answer
            if k.get("no_bye"):
                return
            self.bye_handset(c)                         # 3CX's Remove: the Dropped branch
            self.endcall(c, "anchor hangup")
            c["state"] = "ended"
            if k.get("remove_first"):
                self.drop(c)

    # #279: post_stream_fail on an answered call with handset RTP
    def _call_x279(self, c):
        self.initiated(c)
        self.answer(c)
        if not self.knobs.get("no_post_open"):
            self.log("TelephonyAnchor: POST (device->Telephony) audio stream OPEN: %s" % self.url(c["leg"]))
        threading.Thread(target=self._degrade_watch, args=(c,), daemon=True).start()

    def _degrade_watch(self, c):
        while True:
            time.sleep(0.02)
            with self.lock:
                if c["state"] != "up":
                    return
                if not (self.faults["post_stream_fail"]["armed"] and self.rtp_rx > 0) \
                        or self.fire("post_stream_fail") is None:
                    continue
            break
        time.sleep(0.3)                                 # 25 failed writes, then the SIP tick's sweep
        with self.lock:
            k = self.knobs
            if c["state"] != "up" or k.get("no_teardown"):
                return
            self.log("MediaBridge: stopBridge call=%s part=%s" % (c["req"].call_id(), c["leg"]))
            c["released"] = True
            self.endcall(c, "anchor audio write failure")
            self.drop(c)
            if not k.get("no_bye"):
                self.bye_handset(c)
            c["state"] = "stuck" if k.get("stuck") else "ended"

    # #952: a held, answered call; token_age fires on the next tick once it is armed. Knobs:
    # origination_lines (logged before any stream), token_lines (logged right after the fire),
    # far_hangs_up_s (the far side ends the call that long after the fire), refuse, no_post_open,
    # post_open_delay_s (the POST stream opens that long after the answer).
    def _call_x952(self, c):
        k = self.knobs
        for line in k.get("origination_lines", ()):
            self.log(line)
        if k.get("refuse"):                             # the makecall failed: no leg was ever created
            return self.refuse(c, 503)
        self.initiated(c)
        self.answer(c)

        def open_stream():
            c["stream_open"] = True
            self.log("TelephonyAnchor: POST (device->Telephony) audio stream OPEN: %s" % self.url(c["leg"]))
        if k.get("post_open_delay_s"):
            threading.Timer(k["post_open_delay_s"], open_stream).start()
        elif not k.get("no_post_open"):
            open_stream()
        threading.Thread(target=self._age_watch, args=(c,), daemon=True).start()

    def _age_watch(self, c):
        while True:
            time.sleep(0.02)
            with self.lock:
                if c["state"] != "up":
                    return
                if self.faults["token_age"]["armed"] and self.fire("token_age") is not None:
                    for line in self.knobs.get("token_lines", ()):
                        self.log(line)
                    break
        hang = self.knobs.get("far_hangs_up_s")
        if hang is None:
            return
        time.sleep(hang)
        with self.lock:
            if c["state"] != "up":
                return
            self.log("MediaBridge: stopBridge call=%s part=%s" % (c["req"].call_id(), c["leg"]))
            c["released"] = True
            self.endcall(c, "anchor hangup")
            self.drop(c)
            self.bye_handset(c)
            c["state"] = "ended"


class ProbeRunCase(unittest.TestCase):
    MODE = "x349"
    SCENARIO = "x349_unread_makecall"
    FAST = {"hold_s": 0.6, "phantom_watch_s": 0.5, "settle_s": 0.6}

    def setUp(self):
        self.board = FakeProbeBoard(self.MODE).start()
        self.http_port = self.board.serve_http()
        self.addCleanup(self.board.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def go(self, scenario=None, overrides=None, env=None, version=PROBE_VERSION, fast_cap=None, pin_check="0.05",
           extra=()):
        def start_logger(argv, out_path):
            return FakeLogger(self.board, argv, out_path)
        argv = cli("--port", str(self.board.port), "--http-port", str(self.http_port), "--local-ip", "127.0.0.1",
                   "--syslog-port", "0", "--set-syslog", "--pin-check-s", pin_check, "--out", self.tmp.name,
                   "--expect-version", version, *extra, scenario=scenario or self.SCENARIO)
        ov = dict(self.FAST, **(overrides or {}))
        with contextlib.ExitStack() as stack:
            if fast_cap is not None:     # a harness hangup at the cap, without a 30 s test
                ov["call_cap_s"] = fast_cap
                stack.enter_context(mock.patch.object(an, "get_giveup_worst_s", lambda n: 0.5))
            rc, out = run_main(argv, env or base_env(), start_logger=start_logger, overrides=ov,
                               run_defaults=FAST_RUN)
        dirs = [d for d in os.listdir(self.tmp.name) if os.path.isdir(os.path.join(self.tmp.name, d))]
        self.assertEqual(len(dirs), 1, out)
        self.res = os.path.join(self.tmp.name, dirs[0])
        with open(os.path.join(self.res, "manifest.json"), encoding="utf-8") as f:
            self.manifest = json.load(f)
        with open(os.path.join(self.res, "calls.json"), encoding="utf-8") as f:
            self.calls = json.load(f)
        return rc, out

    def assert_clean_probe(self, out):
        """Disarmed and released at the end, read back, and no planted secret anywhere."""
        self.assertEqual(self.board.armed(), [], "a fault is still armed on the board")
        self.assertFalse(self.board.ballast["held"])
        self.assertIn({"fault": "disarm"}, self.board.bench_posts)
        self.assertIn({"ballast": "release"}, self.board.bench_posts)
        self.assertIn("every fault disarmed and the ballast released (read back)", out)
        planted = (FAR, FAR[-10:], PIN, TENANT, CLIENT_ID) + tuple(self.board.sessions) + \
            tuple(self.board.sessions.values())
        for s in planted:
            self.assertNotIn(s, out)
        for d, _, files in os.walk(self.tmp.name):
            for n in files:
                if not n.endswith(".tar.gz"):
                    with open(os.path.join(d, n), "rb") as f:
                        data = f.read()
                    for s in planted:
                        self.assertNotIn(s.encode(), data, "%s holds a planted secret" % n)

    def arms(self):
        return [p["fault"] for p in self.board.bench_posts if p.get("fault") not in (None, "disarm")]


class ProbeRefusalTest(unittest.TestCase):
    def refused(self, argv, env, needle, **kw):
        rc, out = run_main(argv, env, http=NoNetwork(), **kw)
        self.assertEqual(rc, an.REFUSED, out)
        self.assertIn(needle, out)
        self.assertNotIn(FAR, out)
        return out

    def test_the_probe_scenarios_are_registered_with_their_counters_and_faults(self):
        want = {"x349_unread_makecall": ("bench_makecall_read_fail", ("makecall_read_fail",)),
                "x379_never_opened": ("get_budget_spent", ("get_status", "get_max_attempts")),
                "x518_403_clean_giveup": ("get_403_failfast_902", ("get_status", "get_max_attempts")),
                "x279_degraded_bye": ("degraded_endcall", ("post_stream_fail",))}
        for name, (counter, faults) in want.items():
            sc = an.SCENARIOS[name]
            self.assertEqual((sc["path_counter"], tuple(sc["faults"]), sc["probe"]), (counter, faults, True), name)
            self.assertEqual(sc["uas"], {"caller": "6101", "detector": "6104"}, name)
            self.assertEqual(an.scenario_problems(sc), [], name)
        self.assertEqual((an.SCENARIOS["x379_never_opened"]["get_status"],
                          an.SCENARIOS["x379_never_opened"]["get_max_attempts"]), (404, 12))
        self.assertEqual((an.SCENARIOS["x518_403_clean_giveup"]["get_status"],
                          an.SCENARIOS["x518_403_clean_giveup"]["get_max_attempts"]), (403, 12))
        self.assertNotIn("x350_get_pressure", an.SCENARIOS)
        self.assertNotIn("x336_ws_reauth", an.SCENARIOS)

    def test_each_probe_scenario_refuses_without_the_inherited_preconditions(self):
        ver = ("--expect-version", PROBE_VERSION)
        for name in PROBE_SCENARIOS:
            with self.subTest(name):
                self.refused(cli(*ver, scenario=name, checkout=None), base_env(), "no CHECK-OUT")
                self.refused(cli(*ver, scenario=name, exp=expiry(60)), base_env(), "before this run would end")
                self.refused(cli(*ver, scenario=name, approval=None), base_env(), "no --approval-url")
                self.refused(cli(*ver, scenario=name, approval=an.APPROVALS[0] + "x"), base_env(),
                             "not a recorded approval")
                self.refused(cli("--far-end", FAR, *ver, scenario=name), base_env(), "never goes on an argv")
                self.refused(cli(*ver, scenario=name), base_env(PD_ANCHOR_FAR_END=None), "no far end")
                for num in ("911", "933", "9911", "112", "15559330000"):
                    self.refused(cli(*ver, scenario=name), base_env(PD_ANCHOR_FAR_END=num), "emergency or never-dial")
                self.refused(cli(*ver, scenario=name), base_env(PD_ANCHOR_FAR_END="1002"), "owner extension")
                self.refused(cli(*ver, scenario=name), base_env(PD_ANCHOR_FAR_END="6104"), "this PBX owns")
                self.refused(cli(*ver, scenario=name), base_env(PD_BOARD_ADMIN_PIN=None), "PD_BOARD_ADMIN_PIN")
                self.refused(cli("--pin", PIN, *ver, scenario=name), base_env(), "holds a secret")
                self.refused(cli(*ver, scenario=name, host="192.168.12.110"), base_env(), "not an approved rig")
                self.refused(cli(scenario=name), base_env(), "no --expect-version")
                self.refused(cli(*ver, scenario=name), base_env(), "not a test UA",
                             overrides={"uas": {"caller": "1001", "detector": "6104"}})
                self.refused(cli(*ver, scenario=name), base_env(), "must be 6104",
                             overrides={"uas": {"caller": "6101", "detector": "6103"}})
                self.refused(cli(*ver, scenario=name), base_env(), "calls must be 1-", overrides={"calls": 31})

    def test_a_probe_scenario_needs_a_probe_stamp(self):
        for name in PROBE_SCENARIOS:
            self.refused(cli("--expect-version", "v1.5.0", scenario=name), base_env(), "not a -probe stamp")
            rc, out = run_main(cli("--dry-run", scenario=name), base_env(), http=NoNetwork())
            self.assertEqual(rc, 0, out)
            self.assertIn("PROBE IMAGE", out)
            self.assertIn("disarms every fault and releases the ballast in a finally", out)
            self.assertNotIn(FAR, out)
        rc, out = run_main(cli("--dry-run", "--expect-version", "v1.5.0"), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)
        self.assertNotIn("PROBE IMAGE", out, "x4 is not a probe scenario")

    def test_the_get_budget_must_fit_the_call_cap(self):
        sc = an.SCENARIOS["x379_never_opened"]
        self.assertLessEqual(an.get_giveup_worst_s(12), sc["call_cap_s"] - an.HANGUP_MARGIN_S)
        for n in (14, 20, 40, 240):        # 40 was the scope's choice: ~76 s worst case
            self.assertTrue(any("past the" in p for p in an.scenario_problems(dict(sc, get_max_attempts=n))), n)
        self.assertTrue(an.scenario_problems(dict(sc, get_max_attempts=0)))
        self.assertTrue(an.scenario_problems(dict(sc, get_status=200)))
        self.assertTrue(an.scenario_problems(dict(sc, faults=("ws_drop",))))
        self.assertTrue(an.scenario_problems(dict(an.SCENARIOS["x349_unread_makecall"], hold_s=19)))
        self.refused(cli("--expect-version", PROBE_VERSION, scenario="x518_403_clean_giveup"), base_env(),
                     "past the", overrides={"get_max_attempts": 40})

    def test_the_harness_never_arms_for_an_emergency_far_end(self):
        for ends in (("911",), ("933",), ("9911",), ("112",), ("113",), ("15559110000",), ("+19335550100",),
                     (FAR, "911")):    # #893: the second line is checked too
            run = mock.Mock(sc={"name": "x", "faults": ("makecall_read_fail",)}, far_end=ends[0], far_ends=ends,
                            probe=NoNetwork())
            with self.assertRaises(an.run_soak.Abort) as cm:
                an.AnchorRun.arm(run, "makecall_read_fail")
            self.assertEqual(cm.exception.verdict, "INVALID")
            self.assertIn("rule 5", cm.exception.reason)
        run = mock.Mock(sc={"name": "x", "faults": ("get_status",)}, far_end=FAR, far_ends=(FAR,), probe=NoNetwork())
        with self.assertRaises(an.run_soak.Abort) as cm:
            an.AnchorRun.arm(run, "post_stream_fail")
        self.assertIn("did not pre-register", cm.exception.reason)

    def test_the_probe_client_tells_the_answers_apart(self):
        def probe(*answers):
            http = mock.Mock()
            http.request_json.side_effect = list(answers)
            return an.BenchProbe(http, pause_s=0), http
        ok = {"image": "anchor-bench-probe", "faults": {"get_status": {"armed": True, "value": 403}}}
        for st, needle in ((404, "not running the probe image"), (403, "PD_BOARD_ADMIN_USER"),
                           (409, "emergency call is live"), (400, "malformed"), (None, "no answer"),
                           (200, "without the probe's counters")):
            p, _ = probe((st, {"image": "release"} if st == 200 else None))
            with self.assertRaises(an.run_soak.Abort) as cm:
                p.counters()
            self.assertIn(needle, cm.exception.reason)
        p, http = probe((503, None), (200, ok))
        self.assertEqual(p.arm("get_status", 403), ok)
        self.assertEqual(http.request_json.call_args[0],
                         ("POST", an.BENCH_PATH, {"fault": "get_status", "value": "403"}))
        p, http = probe((409, None), (200, ok))
        with self.assertRaises(an.run_soak.Abort):
            p.arm("get_status", 403)
        self.assertEqual(http.request_json.call_count, 1, "a 409 is never retried")
        p, _ = probe((200, ok))
        with self.assertRaises(an.run_soak.Abort) as cm:
            p.arm("get_status", 404)
        self.assertIn("do not show it armed with value 404", cm.exception.reason)

    def test_the_held_variant_preflight_reads_api_moh(self):
        http = mock.Mock()
        for moh, needle in ((None, "GET /api/moh failed"), ({"supported": False}, "no SD card"),
                            ({"supported": True, "loaded": False}, "no hold clip is loaded")):
            http.get_json.return_value = moh
            self.assertIn(needle, " ".join(an.moh_problems(http)))
        http.get_json.return_value = {"supported": True, "loaded": True, "seconds": 30}
        self.assertEqual(an.moh_problems(http), [])
        self.assertEqual(http.get_json.call_args[0], ("/api/moh",))

    def test_pcap_frames_and_the_rule_1_request_uri(self):
        board = FakeProbeBoard("x279")
        try:
            board.wire.append((1.5, ("127.0.0.1", 5060), ("127.0.0.1", 40001),
                               b"BYE sip:6101@127.0.0.1:40001;line=pd6101 SIP/2.0\r\nCall-ID: c1\r\n"
                               b"Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKa\r\nCSeq: 2 BYE\r\n\r\n"))
            got = an.pcap_sip(board.pcap())
        finally:
            board.stop()
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["src"], got[0]["dst"], got[0]["msg"].method, got[0]["msg"].call_id()),
                         (("127.0.0.1", 5060), ("127.0.0.1", 40001), "BYE", "c1"))
        self.assertEqual(got[0]["ts_us"], 1500000)
        self.assertEqual(an.pcap_sip(b"not a pcap"), [])
        contact = "sip:6101@10.0.0.5:5062;line=pd6101"
        self.assertTrue(an.ruri_keeps_contact(contact, contact))
        self.assertTrue(an.ruri_keeps_contact("sip:6101@10.0.0.5:5062;transport=udp;line=pd6101", contact))
        for bad in ("sip:6101@10.0.0.5:5062", "sip:6101@10.0.0.5:5062;line=pd6102", "sip:6101@10.0.0.5",
                    "sip:6102@10.0.0.5:5062;line=pd6101"):
            self.assertFalse(an.ruri_keeps_contact(bad, contact), bad)


class X349Test(ProbeRunCase):
    def test_pass(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        self.assertEqual(self.arms(), ["makecall_read_fail"])
        self.assertEqual(self.manifest["probe"]["fired"], {"makecall_read_fail": 1})
        self.assertEqual(self.manifest["probe"]["fired_lines"], {"makecall_read_fail": 1})
        c = self.calls[0]
        self.assertEqual((c["final"], c["hangup_bye"], c["log"]["adopted"], c["log"]["pcap_phantom_invites"]),
                         (200, 200, 1, 0))
        self.assertEqual(self.manifest["log_counters"]["dropped"], 1)
        self.assertEqual(c["sessions"], {"baseline": 0, "after": 0, "test_ua_sessions": 0})
        self.assertNotIn("_call_id", c, "Call-IDs (LAN addresses) stay out of calls.json")
        self.assertIn("syslog only (S2)", json.dumps(self.manifest["summary"]))
        self.assert_clean_probe(out)

    def test_fail_on_a_phantom_inbound_at_6104_and_the_call_is_stopped(self):
        self.board.knobs["phantom"] = True
        rc, out = self.go(overrides={"hold_s": 8.0}, pin_check="6")   # only the call's own watch can stop it
        self.assertEqual(rc, 1, out)
        self.assertIn("a phantom inbound reached a test UA during the call: the run stops", out)
        self.assertLess(self.calls[0]["duration_s"], 4.0, "the call was hung up at the phantom, not held")
        self.assertEqual(self.calls[0].get("hangup_bye"), 200)
        self.assert_clean_probe(out)

    def test_fail_when_the_unread_response_fails_the_call(self):
        self.board.knobs.update(bug=True, phantom=True)
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("the #349 bug", out)
        self.assertIn("phantom inbound", out)
        self.assert_clean_probe(out)

    def test_fail_and_a_loud_note_on_a_possible_orphan(self):
        self.board.knobs["orphan"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("ORPHAN", out)
        self.assertTrue(any("ORPHAN WARNING" in n for n in self.manifest["notes"]))

    def test_invalid_when_the_fault_never_fires(self):
        self.board.fire_enabled = False
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the fault makecall_read_fail fired 0 times", out)
        self.assertIn("bench_makecall_read_fail is 0", out)
        self.assert_clean_probe(out)

    def test_invalid_when_no_adopt_line_arrives(self):
        self.board.knobs["no_adopt_line"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no adopt line (#349)", out)


class NeverOpenedTest(ProbeRunCase):
    MODE = "x379"
    SCENARIO = "x379_never_opened"
    FAST = {"dup_wait_s": 0.3, "settle_s": 0.6}

    def test_x379_pass(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.arms(), ["get_status", "get_max_attempts"])
        self.assertEqual(self.manifest["probe"]["fired"], {"get_status": 1, "get_max_attempts": 1})
        ev = self.calls[0]["log"]
        self.assertEqual((ev["branch"], ev["budgets"], ev["max_attempt"], ev["drops"]), ("budget", [12], 12, 1))
        self.assertTrue(ev["dropped_by_the_board_on_its_own"])
        self.assertEqual(ev["rh_never_opened_line"], 0, "queueLog never reaches syslog")
        self.assertEqual((self.calls[0]["pbx_byes"], self.calls[0]["pcap_byes"]), (1, 1))
        self.assertEqual(self.calls[0]["bye_ruri_keeps_contact"], [True])
        self.assertNotIn("hangup_ms", self.calls[0])
        self.assert_clean_probe(out)

    def test_x379_pass_when_3cx_removes_the_leg_before_the_drop_answers(self):
        self.board.knobs["remove_first"] = True     # stopBridge, endCall, BYE, then the drop line
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        ev = self.calls[0]["log"]
        self.assertEqual((ev["drops"], ev["endcall_reasons"]), (1, ["anchor hangup"]))
        self.assertTrue(ev["dropped_by_the_board_on_its_own"])

    def test_x518_pass_needs_the_403_line_and_gives_up_by_the_fail_fast(self):
        rc, out = self.go(scenario="x518_403_clean_giveup")
        self.assertEqual(rc, 0, out)
        ev = self.calls[0]["log"]
        self.assertEqual(ev["refused_403_this_leg"], 1)
        self.assertEqual((ev["branch"], ev["max_attempt"], ev["failfast_lines"], ev["drops"]),
                         ("failfast", an.GET_FORBIDDEN_FAILFAST, 1, 1))
        self.assertTrue(ev["dropped_by_the_board_on_its_own"])
        self.assert_clean_probe(out)

    def test_x518_pass_when_the_give_up_comes_before_the_answer(self):
        # #937: the 403 fail-fast fires about 3 s after dial, before the far end answers: a final 503
        # to the caller, no BYE, one drop, the ringing-leg drop line.
        self.board.knobs["pre_answer"] = True
        rc, out = self.go(scenario="x518_403_clean_giveup")
        self.assertEqual(rc, 0, out)
        ev = self.calls[0]["log"]
        self.assertTrue(ev["pre_answer"])
        self.assertEqual((ev["branch"], ev["max_attempt"], ev["failfast_lines"], ev["drops"]),
                         ("failfast", an.GET_FORBIDDEN_FAILFAST, 1, 1))
        self.assertEqual(ev["anchor_drop_880_lines"], 1)
        self.assertEqual(self.calls[0]["final"], 503)
        self.assertFalse(self.calls[0].get("pbx_byes"))
        self.assert_clean_probe(out)

    def test_x518_fails_before_the_answer_without_the_ringing_drop_line(self):
        self.board.knobs["pre_answer"] = True
        self.board.knobs["no_880_line"] = True
        rc, out = self.go(scenario="x518_403_clean_giveup")
        self.assertEqual(rc, 1, out)
        self.assertIn("ringing-leg drop line is missing", out)

    def test_x379_is_still_invalid_when_the_far_end_does_not_answer(self):
        # the 404 scenario never takes the pre-answer branch: only the 403 fail-fast can end a ringing leg this way
        self.board.knobs["pre_answer"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the far end did not answer", out)

    def test_x518_invalid_when_the_budget_was_spent_instead_of_the_fail_fast(self):
        self.board.knobs["refused_status"] = 403
        self.board.knobs["failfast_off"] = True
        rc, out = self.go(scenario="x518_403_clean_giveup")
        self.assertEqual(rc, 3, out)
        self.assertIn("no 403 fail-fast line", out)

    def test_x379_fails_if_a_404_run_gives_up_early(self):
        self.board.knobs["failfast_always"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("the 403 fail-fast fired on a run that forces a 404", out)

    def test_x518_invalid_without_the_403_line(self):
        self.board.knobs["refused_status"] = 404
        rc, out = self.go(scenario="x518_403_clean_giveup")
        self.assertEqual(rc, 3, out)
        self.assertIn("get_403_failfast_902 is 0", out)
        self.assertIn("no 'GET stream refused (HTTP 403)' line", out)

    def test_fail_when_no_bye_reaches_the_handset(self):
        self.board.knobs["no_bye"] = True
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 1, out)
        self.assertIn("no BYE reached 6101", out)
        self.assertEqual(self.calls[0]["hangup_bye"], 200)
        self.assert_clean_probe(out)

    def test_fail_on_a_second_bye(self):
        self.board.knobs["double_bye"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("got 2 BYE(s)", out)

    def test_fail_on_a_bye_with_the_wrong_tags(self):
        self.board.knobs["wrong_tag"] = True
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 1, out)
        self.assertIn("wrong tags", out)

    def test_fail_on_a_bye_without_the_contact_parameters(self):
        self.board.knobs["bare_ruri"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("rule 1", out)

    def test_fail_on_a_double_drop(self):
        self.board.knobs["double_drop"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("dropped 2 times", out)

    def test_fail_when_only_the_hangup_drops_the_leg(self):
        self.board.knobs["no_board_drop"] = True
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 1, out)
        self.assertIn("not by the board on its own", out)

    def test_invalid_on_the_transport_failure_branch_with_the_s6_note(self):
        self.board.knobs["branch"] = "transport"
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 3, out)
        self.assertIn("S6: the GET loop gave up by the transport branch", out)
        self.assertIn("only after the harness hung up", out)

    def test_invalid_when_the_budget_override_missed_the_leg(self):
        self.board.knobs["log_budget"] = 240
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 3, out)
        self.assertIn("get_max_attempts did not reach this leg", out)

    def test_invalid_when_the_faults_never_fire(self):
        self.board.fire_enabled = False
        rc, out = self.go(fast_cap=3.0)
        self.assertEqual(rc, 3, out)
        self.assertIn("the fault get_status fired 0 times", out)
        self.assert_clean_probe(out)


class X279Test(ProbeRunCase):
    MODE = "x279"
    SCENARIO = "x279_degraded_bye"
    FAST = {"post_open_wait_s": 2.0, "write_settle_s": 0.4, "bye_wait_s": 1.5, "dup_wait_s": 0.3, "settle_s": 0.6}

    def test_pass(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        c = self.calls[0]
        self.assertGreater(c["rtp_sent_before_arm"], 0)
        self.assertEqual((c["pbx_byes"], c["bye_answers"], c["bye_ruri_keeps_contact"], c["reinvite"]),
                         (1, [200], [True], 481))
        self.assertEqual(c["contact_params"], "line=pd6101")
        self.assertEqual((c["log"]["degraded_endcalls"], c["log"]["drops"], c["log"]["rh_teardown_line"]), (1, 1, 0))
        self.assertEqual(c["sessions"]["after"], 0)
        self.assertEqual(self.board.bindings, {})
        self.assert_clean_probe(out)

    def test_fail_on_a_bye_without_the_contact_parameters(self):
        self.board.knobs["bare_ruri"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("rule 1", out)

    def test_fail_when_the_dead_dialog_takes_a_reinvite(self):
        self.board.knobs["reinvite_ok"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("got 200, not 481", out)

    def test_fail_when_no_bye_reaches_the_handset(self):
        self.board.knobs["no_bye"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("no BYE reached 6101 within 1.5 s of the fault", out)
        self.assert_clean_probe(out)

    def test_fail_when_the_session_stays_up(self):
        self.board.knobs["stuck"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("still up after the call ended", out)

    def test_invalid_without_handset_rtp(self):
        rc, out = self.go(overrides={"agent_opts": {"caller": {"contact_params": ";line=pd6101"}}})
        self.assertEqual(rc, 3, out)
        self.assertIn("no handset RTP before the fault", out)
        self.assertEqual(self.arms(), [], "nothing is armed without a good write to degrade from")
        self.assert_clean_probe(out)

    def test_invalid_when_the_teardown_line_is_absent(self):
        self.board.knobs["no_teardown"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("degraded_endcall is 0", out)


class X888Test(ProbeRunCase):
    """x888_ws_upsert against a fake board whose ws_upsert fires the way the probe does: one
    synthetic upsert per arm, a witness line for the branch it reaches (#888)."""
    MODE = "x888"
    SCENARIO = "x888_ws_upsert"
    FAST = {"fire_wait_s": 1.5, "call_fire_wait_s": 2.5, "cancel_after_fire_s": 0.2, "settle_s": 0.4,
            "drop_wait_s": 1.0}

    def test_pass_runs_the_three_cases_in_order_with_one_call(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        self.assertEqual([(p["fault"], p["value"]) for p in self.board.bench_posts
                          if p.get("fault") not in (None, "disarm")],
                         [("ws_upsert", "1"), ("ws_upsert", "2"), ("ws_upsert", "3")])
        self.assertEqual(self.manifest["probe"]["fired"], {"ws_upsert": 3})
        for line in ("case 1 unqueued: PASS (1 line: Upset dropped, work item not queued)",
                     "case 2 absorbed: PASS (1 line: Upset absorbed while an outbound is in flight)",
                     "case 3 own-leg: PASS (1 line: Upset dropped as own leg with no outbound slot)",
                     "x888 summary: unqueued=1 absorbed=1 own-leg=1: 3 PASS, 0 FAIL, 0 INVALID -> PASS"):
            self.assertEqual(sum(1 for ln in out.splitlines() if ln.endswith(line)), 1, line + "\n" + out)
        self.assertEqual(len(self.calls), 1, "only case 2 places a call")
        c = self.calls[0]
        self.assertEqual((c["final"], c["cancel_status"], self.board.invite_users), (487, 200, [FAR]))
        self.assertEqual(len(self.board.cancels), 1)
        self.assertEqual(self.manifest["log_counters"]["dropped"], 1)
        self.assertEqual(self.manifest["log_counters"]["bench_ws_upsert"], 3)
        self.assertEqual(self.manifest["summary"]["cases"], {"unqueued": "PASS", "absorbed": "PASS", "own-leg": "PASS"})
        self.assertNotIn("_call_id", c)
        self.assert_clean_probe(out)

    def test_the_case_2_call_is_cancelled_after_the_fire_not_before_it(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        at = dict(self.board.ws_fired_at)
        self.assertEqual(sorted(at), [1, 2, 3])
        self.assertGreaterEqual(self.board.cancels[0] - at[2], self.FAST["cancel_after_fire_s"],
                                "the CANCEL waits for the injected upsert to be handled")
        self.assertGreater(at[3], self.board.cancels[0], "case 3 runs after the call is over")

    def test_invalid_when_a_branch_never_logs_its_line(self):
        self.board.knobs["ws_no_line"] = {2}
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("case 2 absorbed: INVALID (0 lines: Upset absorbed while an outbound is in flight)", out)
        self.assertIn("case 1 unqueued: PASS", out)
        self.assertIn("-> INVALID", out)
        self.assert_clean_probe(out)

    def test_invalid_when_the_fault_never_fires(self):
        self.board.fire_enabled = False
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the fault ws_upsert fired 0 times", out)
        self.assertIn("case 1 unqueued: INVALID (0 lines", out)
        self.assertIn("x888 summary: unqueued=0 absorbed=0 own-leg=0: 0 PASS, 0 FAIL, 3 INVALID -> INVALID", out)
        self.assertEqual(self.calls[0]["final"], 487, "the call is still CANCELled at its wait, not left ringing")
        self.assert_clean_probe(out)

    def test_fail_on_a_second_witness_line_for_one_upsert(self):
        self.board.knobs["ws_double_line"] = {1}
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("case 1 unqueued: FAIL (2 lines", out)

    def test_a_case_that_took_another_branch_is_not_a_pass(self):
        self.board.knobs["ws_wrong_branch"] = {2: 1}          # the in-flight upsert logged "not queued"
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("case 2 absorbed: INVALID (0 lines: Upset absorbed while an outbound is in flight; "
                      "other branches: unqueued=1)", out)

    def test_fail_when_a_synthetic_participant_is_announced_as_an_inbound_call(self):
        self.board.knobs["ws_inbound_synth"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("announced as an inbound call", out)

    def test_invalid_when_the_call_never_rings(self):
        self.board.refuse_calls = {0}                         # 180, then a 503 before any leg exists
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the call did not ring (final 503)", out)
        self.assertIn("case 2 absorbed: INVALID (0 lines", out)

    def test_a_409_at_arm_time_stops_before_the_first_upsert(self):
        self.board.knobs["emergency_on_arm"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("arming ws_upsert: 409", out)
        self.assertEqual(self.board.invite_users, [])
        self.assertIn("emergency call touched the probe", out)
        self.assert_clean_probe(out)

    def test_an_unmet_precondition_waits_armed_and_is_disarmed_at_the_end(self):
        self.board.knobs["ws_never"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.board.armed(), [])
        self.assertIn("did NOT fire within", out)


class X370Test(ProbeRunCase):
    """x370_pressure_rebuild against a fake board whose GET loop fails its open while the ballast is held, the
    way the log of a squeezed board reads (#370): the rebuild witness is the board's own lines."""
    MODE = "x370"
    SCENARIO = "x370_pressure_rebuild"
    FAST = {"call_fire_wait_s": 3.0, "cancel_after_fire_s": 0.3, "recover_wait_s": 3.0, "settle_s": 0.4,
            "drop_wait_s": 1.0}

    def posts(self):
        return self.board.bench_posts

    def test_pass_a_rebuild_whose_fresh_handshake_was_answered_under_one_ring(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        self.assertEqual(self.manifest["summary"]["outcome"], "rebuilt, the fresh handshake was answered")
        self.assertEqual(self.manifest["summary"]["witness"],
                         {"attempts": 1, "rebuilt": 1, "answered": 1, "failed": 0, "giveups": 0})
        self.assertEqual(self.manifest["probe"]["fired"], {"get_status": 1, "get_max_attempts": 1})
        self.assertEqual(self.manifest["probe"]["ballast"]["target"], 8192)
        self.assertEqual(self.manifest["probe"]["ballast"]["deadman_s"], 35)
        self.assertEqual(len(self.calls), 1)
        c = self.calls[0]
        self.assertEqual((c["final"], c["cancel_status"], self.board.invite_users), (487, 200, [FAR]))
        self.assertFalse(c["cancel_when_expired"], "the CANCEL followed the failure line, not the wait bound")
        self.assertEqual(len(self.board.cancels), 1, "one ring")
        self.assertEqual(c["alive_problems"], [])
        self.assertNotIn("_call_id", c)
        self.assertFalse(os.path.exists(os.path.join(self.res, "status.jsonl")), "no second poller on a squeezed board")
        self.assert_clean_probe(out)

    def test_the_arms_hold_and_release_go_in_order_and_the_release_precedes_the_disarm(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        p = self.posts()
        self.assertEqual(p[:3], [{"fault": "get_status", "value": "404"}, {"fault": "get_max_attempts", "value": "8"},
                                 {"ballast": "8192", "deadman": "35"}])
        self.assertLess(p.index({"ballast": "8192", "deadman": "35"}), p.index({"ballast": "release"}))
        self.assertLess(p.index({"ballast": "release"}), p.index({"fault": "disarm"}))
        self.assertEqual(self.board.ballast["released"]["api"], 1)

    def test_pass_when_the_next_open_fails_again_and_the_third_in_a_row_gives_up(self):
        self.board.knobs["x370_fails"] = 3
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["summary"]["outcome"], "rebuilt, the open after it failed again")
        self.assertEqual(self.manifest["summary"]["witness"]["giveups"], 1)

    def test_an_open_failed_line_is_a_transport_failure_too(self):
        self.board.knobs["x370_open_failed"] = True
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["summary"]["witness"]["attempts"], 1)

    def test_invalid_when_the_rebuild_returned_false_it_may_be_a_teardown(self):
        self.board.knobs["x370_rebuild_fail"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("recreateGetClient() returned false", out)
        self.assertIn("the log cannot tell which", out)
        self.assertIsNone(self.manifest["summary"]["outcome"])
        self.assertEqual(self.manifest["summary"]["witness"]["failed"], 1, "the count stays in the summary")
        self.assertEqual(self.manifest["log_counters"]["get_rebuild_giveup"], 1)

    def test_invalid_when_the_ballast_never_made_the_open_fail(self):
        self.board.knobs["x370_fails"] = 0
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("0 'transport failure' or 'open failed' lines", out)
        self.assertIn("get_transport_fail is 0", out)
        self.assertTrue(self.calls[0]["cancel_when_expired"], "no failure line: the CANCEL went at the wait bound")
        self.assertEqual(self.calls[0]["final"], 487, "and the far end is not left ringing")
        self.assert_clean_probe(out)

    def test_invalid_when_a_failure_has_no_next_attempt_and_no_giveup(self):
        self.board.knobs["x370_no_followup"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no next attempt after one and no 'could not rebuild' line", out)

    def test_invalid_when_the_call_never_rings(self):
        self.board.refuse_calls = {0}                          # 180, then a 503 before any leg exists
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("0 anchored legs started during the call, not 1", out)
        self.assertEqual(self.board.ballast["released"]["api"], 1, "the ballast was held across it and released")
        self.assert_clean_probe(out)

    def test_invalid_when_the_ballast_did_not_take(self):
        self.board.knobs["ballast_noop"] = True               # already at or under the target
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("do not show it held", out)
        self.assertEqual(self.board.invite_users, [])
        self.assert_clean_probe(out)

    def test_a_409_on_the_hold_stops_before_the_call_and_the_finally_releases(self):
        self.board.knobs["ballast_409"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("holding the ballast: 409", out)
        self.assertEqual(self.board.invite_users, [])
        self.assertIn({"ballast": "release"}, self.posts())
        self.assert_clean_probe(out)

    def test_a_409_on_a_fault_arm_stops_before_the_hold_and_the_call(self):
        self.board.knobs["emergency_on_arm"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("arming get_status: 409", out)
        self.assertNotIn("ballast held", out)
        self.assertEqual(self.board.invite_users, [])
        self.assertIn({"ballast": "release"}, self.posts(), "the scenario's own finally releases whatever it may hold")

    def test_the_ballast_is_released_when_the_call_raises(self):
        def boom(*a, **kw):
            raise RuntimeError("the UA blew up mid-call")
        with mock.patch.object(sip_agent.Agent, "invite", boom):
            rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("harness exception", out)
        self.assertEqual(self.board.ballast["released"]["api"], 1)
        self.assertLess(self.posts().index({"ballast": "8192", "deadman": "35"}), self.posts().index({"ballast": "release"}))
        self.assert_clean_probe(out)

    def test_a_release_the_board_answers_busy_is_repeated(self):
        self.board.knobs["release_503"] = 2
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertGreaterEqual(self.posts().count({"ballast": "release"}), 3, "two busy answers, then the 200")
        self.assertEqual(self.board.ballast["released"]["api"], 1)

    def test_fail_on_a_panic_line(self):
        self.board.knobs["x370_panic"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("a panic line reached the syslog", out)

    def test_fail_when_the_board_rebooted(self):
        self.board.reboot_after_call = 0                       # its uptime goes back after the CANCEL
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("the board rebooted", out)

    def test_fail_on_a_possible_orphan_under_the_ballast(self):
        self.board.knobs["x370_orphan"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("possible ORPHAN", out)
        self.assertTrue(any("ORPHAN WARNING" in n for n in self.manifest["notes"]))

    def test_invalid_when_the_dead_man_released_the_ballast_first(self):
        self.board.knobs["x370_deadman_early"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the dead-man released the ballast before the harness did", out)

    def test_no_http_request_reaches_the_board_while_the_ballast_is_held(self):
        # between the hold and the release the harness sends SIP and reads its own syslog; the one request
        # the board may get is the release itself
        calls, orig = [], an.BoardHttp._req

        def spy(http, method, path, fields=None, auth=False, csrf=False):
            calls.append((method, path, dict(fields or {}), self.board.ballast["held"]))
            return orig(http, method, path, fields, auth, csrf)
        with mock.patch.object(an.BoardHttp, "_req", spy):
            rc, out = self.go()
        self.assertEqual(rc, 0, out)
        during = [(m, p, f) for m, p, f, held in calls if held]
        self.assertEqual(during, [("POST", an.BENCH_PATH, {"ballast": "release"})])
        self.assertTrue(any(p == "/api/status" and not held for _, p, _, held in calls), "read after the release")


class X370SockShutdownTest(ProbeRunCase):
    """x370_get_sock_shutdown against a fake board whose GET loop logs what the probe image logs when the fault
    shuts the rx task's socket down: the `applied` line, a transport failure, then the rebuilt handle's attempts.
    No ballast by default, so the board's HTTP answers throughout. The verdict is the board's own lines (#370)."""
    MODE = "x370s"
    SCENARIO = "x370_get_sock_shutdown"
    FAST = {"call_fire_wait_s": 3.0, "cancel_after_fire_s": 0.3, "recover_wait_s": 3.0, "settle_s": 0.4,
            "drop_wait_s": 1.0}

    def posts(self):
        return self.board.bench_posts

    def test_pass_a_forced_rebuild_whose_fresh_handshake_was_answered_under_one_ring(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["verdict"], "PASS")
        self.assertEqual(self.manifest["summary"]["outcome"], "rebuilt, the fresh handshake was answered")
        self.assertEqual(self.manifest["summary"]["witness"],
                         {"attempts": 1, "rebuilt": 1, "answered": 1, "failed": 0, "giveups": 0,
                          "applied": 1, "rcs": [0]})
        self.assertEqual(self.manifest["probe"]["fired"],
                         {"get_sock_shutdown": 1, "get_status": 1, "get_max_attempts": 1})
        self.assertEqual(self.manifest["log_counters"]["get_sock_shutdown_applied"], 1)
        self.assertNotIn("ballast", self.manifest["probe"], "no ballast was held")
        self.assertEqual(len(self.calls), 1)
        c = self.calls[0]
        self.assertEqual((c["final"], c["cancel_status"], self.board.invite_users), (487, 200, [FAR]))
        self.assertFalse(c["cancel_when_expired"], "the CANCEL followed the failure line, not the wait bound")
        self.assertEqual(len(self.board.cancels), 1, "one ring")
        self.assertEqual(c["alive_problems"], [])
        self.assertFalse(os.path.exists(os.path.join(self.res, "status.jsonl")))
        self.assert_clean_probe(out)

    def test_the_three_arms_go_first_in_order_and_no_ballast_is_held(self):
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        p = self.posts()
        self.assertEqual(p[:3], [{"fault": "get_sock_shutdown"}, {"fault": "get_status", "value": "404"},
                                 {"fault": "get_max_attempts", "value": "8"}])
        self.assertEqual([x for x in p if "ballast" in x and x["ballast"] != "release"], [])
        self.assertEqual(self.board.ballast["released"]["api"], 0, "nothing was held to release")

    def test_pass_with_a_ballast_the_arms_precede_the_hold_and_the_release_precedes_the_disarm(self):
        rc, out = self.go(overrides={"ballast_bytes": 16384, "ballast_deadman_s": 35})
        self.assertEqual(rc, 0, out)
        p = self.posts()
        self.assertEqual(p[:4], [{"fault": "get_sock_shutdown"}, {"fault": "get_status", "value": "404"},
                                 {"fault": "get_max_attempts", "value": "8"},
                                 {"ballast": "16384", "deadman": "35"}])
        self.assertLess(p.index({"ballast": "16384", "deadman": "35"}), p.index({"ballast": "release"}))
        self.assertLess(p.index({"ballast": "release"}), p.index({"fault": "disarm"}))
        self.assertEqual(self.manifest["probe"]["ballast"]["target"], 16384)

    def test_invalid_when_the_shutdown_returned_minus_one(self):
        self.board.knobs["sock_rc_fail"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("rc=-1", out)
        self.assertIsNone(self.manifest["summary"]["outcome"])
        self.assertEqual(self.manifest["summary"]["witness"]["rcs"], [-1])
        self.assert_clean_probe(out)

    def test_invalid_when_the_fault_fired_but_no_applied_line_reached_the_log(self):
        self.board.knobs["sock_no_applied"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("0 'applied' lines", out)
        self.assertIn("get_sock_shutdown_applied is 0", out)

    def test_invalid_when_the_shutdown_was_issued_but_no_failure_followed(self):
        self.board.knobs["sock_no_failure"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no transport failure followed", out)
        self.assertTrue(self.calls[0]["cancel_when_expired"], "no failure line: the CANCEL went at the wait bound")
        self.assertEqual(self.calls[0]["final"], 487, "and the far end is not left ringing")

    def test_invalid_when_a_failure_has_no_next_attempt(self):
        self.board.knobs["sock_no_followup"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no next attempt after one and no 'could not rebuild' line", out)

    def test_invalid_when_the_rebuild_returned_false(self):
        self.board.knobs["sock_rebuild_fail"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the log cannot tell which", out)
        self.assertEqual(self.manifest["summary"]["witness"]["failed"], 1)

    def test_invalid_when_the_fault_never_fired(self):
        self.board.knobs["sock_never"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the fault get_sock_shutdown fired 0 times", out)
        self.assertEqual(self.manifest["probe"]["fired"]["get_sock_shutdown"], 0)
        self.assert_clean_probe(out)

    def test_invalid_when_the_call_never_rings_and_the_reason_names_no_ballast(self):
        self.board.refuse_calls = {0}
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("0 anchored legs started during the call, not 1", out)
        self.assertNotIn("with the ballast held across", out)
        self.assert_clean_probe(out)

    def test_a_409_on_the_first_arm_stops_before_the_call(self):
        self.board.knobs["emergency_on_arm"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("arming get_sock_shutdown: 409", out)
        self.assertEqual(self.board.invite_users, [])
        self.assert_clean_probe(out)

    def test_fail_on_a_panic_line(self):
        self.board.knobs["x370_panic"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("a panic line reached the syslog", out)

    def test_fail_when_the_board_rebooted(self):
        self.board.reboot_after_call = 0
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("the board rebooted", out)


class ProbeSafetyTest(ProbeRunCase):
    def test_a_release_image_is_invalid_before_any_sip(self):
        self.board.probe_image = False
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("not running the probe image", out)
        self.assertEqual((self.board.invite_users, self.board.bench_posts, self.board.bindings), ([], [], {}))

    def test_the_owner_gate_is_named(self):
        self.board.owner_ok = False
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("PD_BOARD_ADMIN_USER must name the owner login", out)
        self.assertEqual(self.board.invite_users, [])

    def test_an_emergency_live_arms_nothing_and_places_no_call(self):
        self.board.emergency_live = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("emergency call live (rule 5)", out)
        self.assertEqual((self.arms(), self.board.invite_users), ([], []))

    def test_a_409_at_arm_time_stops_before_the_call(self):
        self.board.knobs["emergency_on_arm"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("arming makecall_read_fail: 409", out)
        self.assertEqual(self.board.invite_users, [])
        self.assertIn("emergency call touched the probe", out)

    def test_a_stale_arm_is_invalid_and_disarmed(self):
        self.board.faults["get_status"].update(armed=True, value=403)
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("get_status already armed before this run", out)
        self.assertEqual((self.arms(), self.board.invite_users), ([], []))
        self.assert_clean_probe(out)

    def test_every_fault_is_disarmed_when_the_scenario_raises(self):
        def boom(*a, **kw):
            raise RuntimeError("the UA blew up mid-call")
        with mock.patch.object(sip_agent.Agent, "invite", boom):
            rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("harness exception", out)
        self.assertEqual(self.arms(), ["makecall_read_fail"])
        self.assertEqual(self.board.faults["makecall_read_fail"]["fired"], 0)
        self.assertFalse(self.manifest["probe"]["after"]["faults"]["makecall_read_fail"]["armed"])
        self.assert_clean_probe(out)

    def test_a_disarm_the_board_ignores_is_invalid_and_said(self):
        self.board.ignore_disarm = True
        self.board.fire_enabled = False
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("still armed: makecall_read_fail", out)
        self.assertIn("disarm it by hand", out)

    def test_a_ballast_found_held_is_released_in_the_finally(self):
        def hold(fault):
            self.board.ballast.update(held=True, bytes=204800, blocks=50, target=65536, deadmanS=120)
        self.board.on_arm = hold
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.board.ballast["released"]["api"], 1)
        self.assert_clean_probe(out)


# ---------------------------------------------------------------- x952_token_age_held (#952, #945)
X952 = "x952_token_age_held"
X952_FAST = {"hold_s": 1.0, "margin_s": 0.4, "arm_wait_s": 2.0, "post_open_wait_s": 2.0, "settle_s": 0.6,
             "gap_s": 0.2}
DEFER = "TelephonyAnchor: Token near expiry but media streams active — deferring refresh"
RETRIEVED = "TelephonyAnchor: Retrieved access token (len=900, lifetime=3600s)"
MAINT_REFRESH = ("anchor: token_maint_refresh_862: the background refresh fetches a new token, the one it "
                 "replaces is 3500 s old (#862)")
MAINT_SKIP = "anchor: token_maint_skip_862: the background token refresh is skipped: a call is up (#862)"
WS_RESTART = ("TelephonyAnchor: WS disconnected/errored with an expiring token — requesting anchor restart to "
              "refresh it")


def allow_held(test, approvals=None):
    """A held call needs a recorded approval of its own: the test supplies one, so it does not depend on the
    recorded LONG_HOLD_APPROVALS (X952RecordedApprovalTest pins those)."""
    p = mock.patch.object(an, "LONG_HOLD_APPROVALS", (an.APPROVALS[0],) if approvals is None else approvals)
    p.start()
    test.addCleanup(p.stop)


class X952RefusalTest(unittest.TestCase):
    VER = ("--expect-version", PROBE_VERSION)

    def setUp(self):
        allow_held(self)

    def go(self, *extra, **kw):
        return cli(*self.VER, *extra, scenario=X952, **kw)

    def refused(self, argv, env, *needles):
        rc, out = run_main(argv, env, http=NoNetwork())
        self.assertEqual(rc, an.REFUSED, out)
        for n in needles:
            self.assertIn(n, out)
        self.assertNotIn(FAR, out)
        self.assertNotIn(FAR[-10:], out)
        return out

    def accepted(self, *extra, **kw):
        rc, out = run_main(self.go("--dry-run", *extra, **kw), base_env(), http=NoNetwork())
        self.assertEqual(rc, 0, out)
        self.assertNotIn(FAR, out)
        return out

    def test_it_is_one_probe_scenario_that_arms_token_age_and_holds_a_call(self):
        sc = an.SCENARIOS[X952]
        self.assertEqual((sc["probe"], tuple(sc["faults"]), sc["held"], sc["path_counter"]),
                         (True, ("token_age",), True, "bench_token_age"))
        self.assertEqual((sc["calls"], sc["max_calls"], sc["arm_at"]), (1, 1, "mid-call"))
        self.assertEqual(sc["agent_opts"]["caller"], {"rtp": True, "contact_params": ";line=pd6101",
                                                      "invite_timeout": 45.0})
        self.assertGreater(sc["agent_opts"]["caller"]["invite_timeout"], an.AGENT_INVITE_TIMEOUT_S,
                           "the default 16 s would CANCEL a far end still ringing toward its voicemail")
        self.assertEqual(an.OLD_TOKEN_MARGIN_S, 300)
        self.assertGreater(sc["hold_s"], an.OLD_TOKEN_MARGIN_S)
        self.assertEqual(an.scenario_problems(sc), [])
        self.assertNotIn("x336_ws_reauth", an.SCENARIOS, "the ws_drop scenario stays unregistered")

    def test_the_forbidden_destinations_are_refused_before_anything_is_sent(self):
        owner = an.owner_set(None, None)
        for num, why in (("911", "emergency or never-dial"), ("933", "emergency or never-dial"),
                         ("113", "emergency or never-dial"), ("1001", "owner extension")):
            with self.subTest(num=num):
                self.assertTrue(an.far_end_problems(num, owner), num)
                for far in (num, "+" + num):
                    rc, out = run_main(self.go(), base_env(PD_ANCHOR_FAR_END=far), http=NoNetwork())
                    self.assertEqual(rc, an.REFUSED, out)
                    self.assertIn(why, out)
                    self.assertIn("nothing was sent", out)
        self.assertEqual(an.far_end_problems(FAR, owner), [], "a far end that is none of them is accepted")
        self.accepted()

    def test_a_second_run_is_refused_when_the_cap_is_one(self):
        self.refused(self.go("--runs", "2"), base_env(), "calls must be 1-1")
        self.refused(self.go("--runs", "2", "--run-cap", "1"), base_env(), "calls must be 1-1")
        self.refused(self.go("--runs", "0"), base_env(), "calls must be 1-1")
        self.refused(self.go("--runs", "4", "--run-cap", "3"), base_env(), "calls must be 1-3")
        self.refused(self.go("--run-cap", "4"), base_env(), "the run cap (max_calls) must be 1-3")
        self.refused(self.go("--run-cap", "0"), base_env(), "the run cap (max_calls) must be 1-3")
        self.assertIn("1 run(s), run cap 1", self.accepted())
        self.assertIn("2 run(s), run cap 2", self.accepted("--runs", "2", "--run-cap", "2"))

    def test_the_hold_must_outlast_the_old_margin_and_stay_under_the_ceiling(self):
        for bad in ("300", "299", "0", "-5", "901"):
            self.refused(self.go("--hold-s", bad), base_env(), "hold_s must be longer than the old 300 s")
        for bad in ("nan", "inf"):
            self.refused(self.go("--hold-s", bad), base_env(), "--hold-s must be a finite number")
        self.assertIn("each <= 331 s", self.accepted("--hold-s", "301"))
        self.assertIn("each <= 930 s", self.accepted("--hold-s", "900"))
        self.assertIn("held      330 s after token_age is armed once the call's streams are open (the old margin "
                      "is 300 s)", self.accepted())

    def test_the_new_flags_are_numeric_but_the_far_end_is_still_never_an_argument(self):
        self.accepted("--hold-s", "330", "--runs", "1", "--run-cap", "1", "--arm-at", "before-call")
        self.accepted("--hold-s=330", "--run-cap=1")
        self.refused(self.go("330"), base_env(), "number-shaped")
        self.refused(self.go("--hold-s", FAR), base_env(), "holds a secret")
        self.refused(self.go("--hold-s=" + FAR), base_env(), "holds a secret")
        self.refused(self.go("--arm-at", "tomorrow"), base_env(), "invalid choice")

    def test_the_flags_apply_to_the_held_scenario_alone(self):
        for flag in (("--hold-s", "60"), ("--runs", "1"), ("--run-cap", "1"), ("--arm-at", "mid-call")):
            self.refused(cli(*flag, scenario="x349_unread_makecall"), base_env(), "apply only to a held scenario")

    def test_a_held_call_needs_an_approval_recorded_for_it(self):
        for approvals in ((), ("https://github.com/GlomarGadaffi/pocket-dial/issues/952#issuecomment-1",)):
            with mock.patch.object(an, "LONG_HOLD_APPROVALS", approvals):
                for url in an.APPROVALS:
                    self.refused(self.go(approval=url), base_env(), "not a recorded approval of a held call")
        held = "https://github.com/GlomarGadaffi/pocket-dial/issues/952#issuecomment-1"
        with mock.patch.object(an, "LONG_HOLD_APPROVALS", (held,)):
            self.accepted(approval=held)
            # the held approval is not an approval of the 30-second scenarios, nor theirs of this one
            self.refused(cli(approval=held), base_env(), "not a recorded approval")
            self.refused(self.go(), base_env(), "not a recorded approval of a held call")

    def test_the_30_second_ceiling_is_unchanged_for_every_other_scenario(self):
        self.assertEqual(an.MAX_CALL_S, 30)
        other = an.SCENARIOS["x349_unread_makecall"]
        held = an.SCENARIOS[X952]
        for sc in (dict(other, call_cap_s=360), dict(held, held=False)):
            self.assertTrue(any("call_cap_s must be 1-30" in p for p in an.scenario_problems(sc)), sc["name"])
        self.assertTrue(any("call_cap_s must be 1-930" in p
                            for p in an.scenario_problems(dict(held, call_cap_s=931))))
        self.assertTrue(any("hold_s must be longer" in p for p in an.scenario_problems(dict(held, hold_s=901))))

    def test_it_inherits_the_probe_scenarios_preconditions(self):
        self.refused(self.go(checkout=None), base_env(), "no CHECK-OUT")
        self.refused(self.go(exp=expiry(60)), base_env(), "before this run would end")
        self.refused(self.go(approval=None), base_env(), "no --approval-url")
        self.refused(self.go("--far-end", FAR), base_env(), "never goes on an argv")
        self.refused(self.go(), base_env(PD_ANCHOR_FAR_END=None), "no far end")
        self.refused(self.go(), base_env(PD_BOARD_ADMIN_PIN=None), "PD_BOARD_ADMIN_PIN")
        self.refused(self.go(host="192.168.12.110"), base_env(), "not an approved rig")
        self.refused(self.go(), base_env(PD_ANCHOR_FAR_END="6104"), "this PBX owns")
        self.refused(cli(scenario=X952), base_env(), "no --expect-version")
        self.refused(cli("--expect-version", "v1.5.0", scenario=X952), base_env(), "not a -probe stamp")
        out = self.accepted()
        for needle in ("RING-REQUIRED", "PROBE IMAGE", "bench_token_age"):
            self.assertIn(needle, out)


class X952RecordedApprovalTest(unittest.TestCase):
    """desmo's recorded 330 s OK (a comment on PR #958) is the one LONG_HOLD_APPROVALS entry."""
    URL = "https://github.com/GlomarGadaffi/pocket-dial/pull/958#issuecomment-6094652997"

    def test_the_recorded_approval_is_in_the_list_and_accepted_for_the_held_scenario(self):
        self.assertEqual(an.LONG_HOLD_APPROVALS, (self.URL,))
        self.assertEqual(an.approval_problems(self.URL, an.SCENARIOS[X952]), [])

    def test_it_covers_no_other_scenario(self):
        for name in ("x349_unread_makecall", "x4_cancel_ringing"):
            self.assertIn("not a recorded approval", " ".join(an.approval_problems(self.URL, an.SCENARIOS[name])))

    def test_an_unrecorded_or_911_style_url_is_refused_for_the_held_scenario(self):
        base = "https://github.com/GlomarGadaffi/pocket-dial/"
        for url in (base + "pull/958#issuecomment-1", base + "issues/911#issuecomment-6094652997",
                    base + "issues/933", self.URL + "0", self.URL.replace("pull/958", "pull/959"), "911"):
            with self.subTest(url=url):
                self.assertIn("not a recorded approval of a held call",
                              " ".join(an.approval_problems(url, an.SCENARIOS[X952])))
        for old in an.APPROVALS:                        # the ~30 s approvals never cover a held call
            self.assertTrue(an.approval_problems(old, an.SCENARIOS[X952]))

    def test_main_takes_the_recorded_approval_unpatched_and_refuses_an_old_one(self):
        for url, want in ((self.URL, 0), (an.APPROVALS[0], an.REFUSED)):
            rc, out = run_main(cli("--dry-run", "--expect-version", PROBE_VERSION, scenario=X952, approval=url),
                               base_env(), http=NoNetwork())
            self.assertEqual(rc, want, out)


class X952WitnessTest(unittest.TestCase):
    LOG = ["W (1) BenchProbe: BENCHFAULT token_age fired",
           "W (2) " + DEFER,
           "W (3) " + DEFER,
           "I (4) " + RETRIEVED,
           "E (5) TelephonyAnchor: Token request returned HTTP 401",
           "I (6) TelephonyAnchor: Successfully dropped participant 41"]
    ZERO = {"bench_token_age": 0, "token_refresh_near_expiry": 0, "token_refresh_deferred_live": 0,
            "token_retrieved": 0, "token_fetch_failed": 0, "ws_restart_stale_token": 0,
            "token_maint_refresh_862": 0, "token_maint_skip_862": 0, "token_sos_live_fetch_862": 0,
            "token_sos_401_fetch_862": 0}
    NEW_862 = ("token_maint_refresh_862", "token_maint_skip_862", "token_sos_live_fetch_862",
               "token_sos_401_fetch_862")

    def test_each_token_witness_counts_its_own_line_and_no_other(self):
        for name, line in sorted(WitnessSampleTest.SAMPLES.items()):
            if name not in an.TOKEN_WITNESSES:
                continue
            with self.subTest(counter=name):
                self.assertEqual(an.token_counts([line]), dict(self.ZERO, **{name: 1}))
        for near_miss in ("Access token near expiry — deferring", "Token near expiry — deferring refresh",
                          "BENCHFAULT token_age armed (value 0)", "Retrieved access token", "token_maint_skip_862",
                          "token_maint_skip: x", "token_sos_401_fetch_86: x", "maint_refresh_862: x"):
            self.assertEqual(an.token_counts([near_miss]), self.ZERO, near_miss)

    def test_the_counts_for_a_fixed_log_excerpt(self):
        self.assertEqual(an.token_counts(self.LOG), dict(self.ZERO, bench_token_age=1, token_refresh_deferred_live=2,
                                                         token_retrieved=1, token_fetch_failed=1))
        self.assertEqual(list(an.token_counts(self.LOG)), list(an.TOKEN_WITNESSES))
        self.assertEqual(an.token_counts([]), self.ZERO)

    def test_the_summary_as_json_and_as_text(self):
        sc = an.SCENARIOS[X952]
        calls = [{"call": 1, "hold_s": 331.2, "ended_early": False, "aged_ms": 4200,
                  "log": an.token_counts(self.LOG)},
                 {"call": 2, "hold_s": 120.0, "ended_early": True, "aged_ms": 3900,
                  "log": an.token_counts(self.LOG[:2])}]
        summary = an.held_summary(calls, sc)
        self.assertEqual((summary["hold_s_planned"], summary["margin_s"], summary["arm_at"]), (330.0, 300, "mid-call"))
        self.assertEqual(summary["witnesses"], dict(self.ZERO, bench_token_age=2, token_refresh_deferred_live=3,
                                                    token_retrieved=1, token_fetch_failed=1))
        self.assertEqual([(r["run"], r["hold_s"], r["ended_early"]) for r in summary["runs"]],
                         [(1, 331.2, False), (2, 120.0, True)])
        self.assertEqual(json.loads(json.dumps(summary)), summary)
        self.assertEqual(an.held_summary_text(summary), [
            "x952 token_age held: planned hold 330 s (old margin 300 s), token_age armed mid-call, 2 run(s)",
            "  run 1: held 331.2 s after the token was aged: bench_token_age=1 token_refresh_near_expiry=0 "
            "token_refresh_deferred_live=2 token_retrieved=1 token_fetch_failed=1 ws_restart_stale_token=0 "
            "token_maint_refresh_862=0 token_maint_skip_862=0 token_sos_live_fetch_862=0 token_sos_401_fetch_862=0",
            "  run 2: held 120.0 s after the token was aged, ended early: bench_token_age=1 "
            "token_refresh_near_expiry=0 token_refresh_deferred_live=1 token_retrieved=0 token_fetch_failed=0 "
            "ws_restart_stale_token=0 token_maint_refresh_862=0 token_maint_skip_862=0 "
            "token_sos_live_fetch_862=0 token_sos_401_fetch_862=0",
            "  total: bench_token_age=2 token_refresh_near_expiry=0 token_refresh_deferred_live=3 token_retrieved=1 "
            "token_fetch_failed=1 ws_restart_stale_token=0 token_maint_refresh_862=0 token_maint_skip_862=0 "
            "token_sos_live_fetch_862=0 token_sos_401_fetch_862=0"])
        bare = an.held_summary_text(an.held_summary([{"call": 1}], sc))
        self.assertEqual(bare[1], "  run 1: held n/a after the token was aged: no counts")

    def test_the_862_witnesses_end_the_list_and_each_is_counted_in_the_summary(self):
        self.assertEqual(an.TOKEN_WITNESSES[-4:], self.NEW_862)
        self.assertEqual(len(an.TOKEN_WITNESSES), 10)
        sc = an.SCENARIOS[X952]
        sample = WitnessSampleTest.SAMPLES
        calls = [{"call": 1, "hold_s": 331.0, "ended_early": False, "aged_ms": 4000,
                  "log": an.token_counts([sample[n] for n in self.NEW_862])},
                 {"call": 2, "hold_s": 331.0, "ended_early": False, "aged_ms": 4000,
                  "log": an.token_counts([sample["token_maint_skip_862"]] * 2)}]
        self.assertEqual(calls[0]["log"], dict(self.ZERO, **{n: 1 for n in self.NEW_862}))
        self.assertEqual(an.held_summary(calls, sc)["witnesses"],
                         dict(self.ZERO, token_maint_refresh_862=1, token_maint_skip_862=3,
                              token_sos_live_fetch_862=1, token_sos_401_fetch_862=1))


class X952Test(ProbeRunCase):
    MODE = "x952"
    SCENARIO = X952
    FAST = X952_FAST

    def setUp(self):
        super().setUp()
        allow_held(self)

    def test_pass_arms_after_the_streams_open_holds_and_reports(self):
        seen = []
        self.board.knobs["post_open_delay_s"] = 0.3            # the answer comes first, the stream a moment later
        self.board.on_arm = lambda fault: seen.append(any(c.get("stream_open") for c in self.board.calls.values()))
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.arms(), seen), (["token_age"], [True]), "armed once, after the POST stream opened")
        self.assertEqual(self.manifest["probe"]["fired"], {"token_age": 1})
        c = self.calls[0]
        self.assertEqual((c["final"], c["hangup_bye"], c["arm_at"], c["ended_early"]), (200, 200, "mid-call", False))
        self.assertGreaterEqual(c["hold_s"], 1.0)
        self.assertGreaterEqual(c["post_open_ms"], 300)
        self.assertGreaterEqual(c["aged_ms"], c["post_open_ms"])
        self.assertGreater(self.board.rtp_rx, 0, "the handset sends audio, so the POST stream is really live")
        s = self.manifest["summary"]
        self.assertEqual(s["witnesses"], dict(X952WitnessTest.ZERO, bench_token_age=1))
        self.assertEqual(s["runs"][0]["hold_s"], c["hold_s"])
        self.assertIn("x952 token_age held: planned hold 1 s (old margin 0.4 s), token_age armed mid-call, 1 run(s)",
                      out)
        self.assertEqual(self.manifest["log_counters"]["dropped"], 1)
        self.assertEqual(c["sessions"], {"baseline": 0, "after": 0, "test_ua_sessions": 0})
        self.assertEqual(self.board.bindings, {})
        self.assert_clean_probe(out)

    def test_the_counts_start_when_the_token_is_aged_not_at_the_dial(self):
        self.board.knobs["origination_lines"] = [RETRIEVED, MAINT_SKIP]
        self.board.knobs["token_lines"] = [DEFER, DEFER, WS_RESTART, MAINT_REFRESH]
        rc, out = self.go()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.manifest["summary"]["witnesses"],
                         dict(X952WitnessTest.ZERO, bench_token_age=1, token_refresh_deferred_live=2,
                              ws_restart_stale_token=1, token_maint_refresh_862=1))
        self.assertEqual(self.manifest["log_counters"]["token_maint_skip_862"], 1,
                         "the whole-run counter sees the line from before the token was aged")
        self.assertEqual(self.manifest["log_counters"]["token_retrieved"], 1, "the whole-run counter still sees it")

    def test_before_call_arms_before_the_invite(self):
        order = []

        def on_arm(fault):                          # the anchor's next tick fires it, after the POST is answered
            order.append(len(self.board.invite_users))

            def tick():
                with self.board.lock:
                    self.board.fire(fault)
            threading.Timer(0.1, tick).start()
        self.board.on_arm = on_arm
        rc, out = self.go(extra=("--arm-at", "before-call"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(order, [0], "armed with no INVITE yet")
        self.assertEqual(self.calls[0]["arm_at"], "before-call")
        self.assertLess(self.calls[0]["aged_ms"], 0)
        self.assertEqual(self.manifest["summary"]["witnesses"]["bench_token_age"], 1)

    def test_two_runs_when_the_cap_allows_them(self):
        self.board.knobs["token_lines"] = [DEFER]
        rc, out = self.go(extra=("--runs", "2", "--run-cap", "2"))
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.board.invite_users, [FAR, FAR])
        self.assertEqual([c["call"] for c in self.calls], [1, 2])
        self.assertEqual(self.manifest["probe"]["fired"], {"token_age": 2})
        self.assertEqual(self.manifest["summary"]["witnesses"],
                         dict(X952WitnessTest.ZERO, bench_token_age=2, token_refresh_deferred_live=2))
        self.assertEqual([r["witnesses"]["token_refresh_deferred_live"] for r in self.manifest["summary"]["runs"]],
                         [1, 1])
        self.assertEqual(self.manifest["log_counters"]["dropped"], 2)
        for n in ("call-01.pcap", "call-02.pcap"):
            self.assertTrue(os.path.exists(os.path.join(self.res, "pcap", n)), n)
        self.assert_clean_probe(out)

    def test_invalid_when_the_far_side_hangs_up_inside_the_margin(self):
        self.board.knobs["far_hangs_up_s"] = 0.02
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("not past the old 0.4 s margin", out)
        self.assertIn("endCall reasons: anchor hangup", out)
        c = self.calls[0]
        self.assertTrue(c["ended_early"])
        self.assertLess(c["hold_s"], 0.4)
        self.assertEqual(c["pbx_byes"], 1)
        self.assertNotIn("hangup_bye", c, "the PBX hung up; the harness sent no BYE")
        self.assert_clean_probe(out)

    def test_a_call_that_ends_past_the_margin_but_before_the_planned_hold_is_reported_not_invalid(self):
        self.board.knobs["far_hangs_up_s"] = 0.7
        rc, out = self.go(overrides={"hold_s": 3.0})
        self.assertEqual(rc, 0, out)
        run = self.manifest["summary"]["runs"][0]
        self.assertTrue(run["ended_early"])
        self.assertGreater(run["hold_s"], 0.4)
        self.assertEqual(self.calls[0]["pbx_byes"], 1)
        self.assertIn("ended early", out)

    def test_invalid_without_ringing_on_when_token_age_never_fires(self):
        self.board.fire_enabled = False
        rc, out = self.go(overrides={"hold_s": 30.0, "arm_wait_s": 0.5})
        self.assertEqual(rc, 3, out)
        self.assertIn("no 'BENCHFAULT token_age fired' line came within 0.5 s", out)
        self.assertIn("the fault token_age fired 0 times", out)
        self.assertLess(self.calls[0]["duration_s"], 10.0, "nothing was aged, so the call was not held for 30 s")
        self.assertEqual(self.calls[0]["hangup_bye"], 200)
        self.assert_clean_probe(out)

    def test_invalid_when_no_stream_opens_and_nothing_is_armed(self):
        self.board.knobs["no_post_open"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("no POST stream OPEN line for the call's leg", out)
        self.assertEqual(self.arms(), [])
        self.assert_clean_probe(out)

    def test_invalid_when_the_far_end_does_not_answer(self):
        self.board.knobs["refuse"] = True
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("the far end did not answer (final 503)", out)
        self.assertEqual(self.arms(), [])

    def test_an_emergency_that_appears_after_the_preflight_stops_the_run_before_the_invite(self):
        read = self.board.counters
        reads = []

        def counters():
            reads.append(1)
            if len(reads) > 1:                     # the preflight read was clear; the next one is not
                self.board.emergency_live = True
            return read()
        self.board.counters = counters
        rc, out = self.go()
        self.assertEqual(rc, 3, out)
        self.assertIn("refusing to dial: the probe reports an emergency call live", out)
        self.assertEqual((self.board.invite_users, self.arms()), ([], []))

    def test_fail_on_a_second_drop(self):
        self.board.knobs["double_drop"] = True
        rc, out = self.go()
        self.assertEqual(rc, 1, out)
        self.assertIn("dropped 2 times", out)
        self.assert_clean_probe(out)


if __name__ == "__main__":
    unittest.main()
