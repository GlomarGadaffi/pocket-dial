// CallPickup_test.cpp — Issue #68: directed (**<ext>) and group (*8) call
// pickup.
//
// Pickup groups reuse ring-group membership as-is (see PbxConfig.hpp's
// isGroupPickupCode/directedPickupTarget doc comment): two extensions are
// pickup-eligible for each other iff setRingGroup() has them in the same
// group's member list. These tests drive the whole thing through
// RequestsHandler::handle() with real SIP packets (REGISTER, INVITE, OK, BYE)
// — the same style as DtmfClassCodes_test.cpp — and capture every outbound
// message via the onHandledEvent callback so the CANCEL-the-loser and the
// swapped-SDP 200 OKs are asserted at the wire level, not just via internal
// state.

#include <gtest/gtest.h>

#include <cctype>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "RequestsHandler.hpp"
#include "SipMessage.hpp"
#include "SipMessageTypes.h"

#if defined(_WIN32) || defined(_WIN64)
#include <WinSock2.h>
#else
#include <arpa/inet.h>
#endif

namespace
{
	sockaddr_in addrFor(const std::string& ip)
	{
		sockaddr_in s{};
		s.sin_family = AF_INET;
		s.sin_addr.s_addr = inet_addr(ip.c_str());
		s.sin_port = htons(5060);
		return s;
	}

	std::shared_ptr<SipMessage> makeRegister(const std::string& ext, const std::string& ip,
		const std::string& callId)
	{
		std::string raw =
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bKr" + callId + "\r\n"
			"From: <sip:" + ext + "@server>;tag=rt" + callId + "\r\n"
			"To: <sip:" + ext + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 REGISTER\r\n"
			"Contact: <sip:" + ext + "@" + ip + ":5060>;expires=3600\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(ip));
	}

	std::string sdpBody(const std::string& mediaIp)
	{
		return
			"v=0\r\n"
			"o=- 1 1 IN IP4 " + mediaIp + "\r\n"
			"s=call\r\n"
			"c=IN IP4 " + mediaIp + "\r\n"
			"t=0 0\r\n"
			"m=audio 4000 RTP/AVP 0\r\n";
	}

	// A fresh, out-of-dialog INVITE — used both for the original caller->callee
	// call and for the picker's own **ext/*8 dial (which is, from the server's
	// point of view, just another INVITE to a virtual extension).
	std::shared_ptr<SipMessage> makeInvite(const std::string& fromExt, const std::string& toExt,
		const std::string& fromIp, const std::string& callId, const std::string& extraHeaders = "")
	{
		const std::string body = sdpBody(fromIp);
		std::string raw =
			"INVITE sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + fromIp + ":5060;branch=z9hG4bK" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=from" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:" + fromExt + "@" + fromIp + ":5060>\r\n" + extraHeaders +
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(fromIp));
	}

	// The ORIGINAL callee answering its own fork directly (used only by the
	// "target answers first" race test — everywhere else the callee never
	// answers, that's the whole point of picking it up).
	std::shared_ptr<SipMessage> makeOk(const std::string& callerExt, const std::string& calleeExt,
		const std::string& calleeIp, const std::string& callId)
	{
		const std::string body = sdpBody(calleeIp);
		std::string raw =
			"SIP/2.0 200 OK\r\n"
			"Via: SIP/2.0/UDP 192.168.9.1:5060;branch=z9hG4bK" + callId + "\r\n"
			"From: <sip:" + callerExt + "@server>;tag=from" + callId + "\r\n"
			"To: <sip:" + calleeExt + "@server>;tag=to" + callId + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:" + calleeExt + "@" + calleeIp + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(calleeIp));
	}

	std::shared_ptr<SipMessage> makeAck(const std::string& fromExt, const std::string& toExt,
		const std::string& fromIp, const std::string& callId, const std::string& branch, int cseq = 1)
	{
		std::string raw =
			"ACK sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + fromIp + ":5060;branch=z9hG4bK" + branch + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=from" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>;tag=to" + callId + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: " + std::to_string(cseq) + " ACK\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(fromIp));
	}

	std::shared_ptr<SipMessage> makeBye(const std::string& fromExt, const std::string& toExt,
		const std::string& fromIp, const std::string& callId)
	{
		std::string raw =
			"BYE sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + fromIp + ":5060;branch=z9hG4bKbye" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=byefrom" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>;tag=byeto" + callId + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 BYE\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(fromIp));
	}

	// Records every message the handler ever enqueued, keyed by destination IP,
	// so assertions can look for "was a CANCEL sent to 192.168.9.20" without
	// caring which handle() call produced it.
	struct Sent
	{
		std::string destIp;
		std::string raw;
	};

	std::string ipOf(const sockaddr_in& a)
	{
		char buf[INET_ADDRSTRLEN]{};
		inet_ntop(AF_INET, &a.sin_addr, buf, sizeof(buf));
		return buf;
	}

	bool anyTo(const std::vector<Sent>& sent, const std::string& ip,
		const std::string& needle)
	{
		for (const auto& s : sent)
		{
			if (s.destIp == ip && s.raw.find(needle) != std::string::npos) return true;
		}
		return false;
	}

	size_t countTo(const std::vector<Sent>& sent, const std::string& ip)
	{
		size_t n = 0;
		for (const auto& s : sent) if (s.destIp == ip) ++n;
		return n;
	}

	// SipMessage::getCallID() (and therefore the _sessions map key) is the
	// FULL "Call-ID: <value>" header line, not the bare value used to build
	// the raw messages above.
	std::string sessionKey(const std::string& callId)
	{
		return "Call-ID: " + callId;
	}

	// First line of `raw` that starts with `prefix` (a method or a header name),
	// without its CRLF; empty when there is none.
	std::string lineStarting(const std::string& raw, const std::string& prefix)
	{
		size_t pos = 0;
		while (pos < raw.size())
		{
			size_t eol = raw.find("\r\n", pos);
			if (eol == std::string::npos) eol = raw.size();
			if (raw.compare(pos, prefix.size(), prefix) == 0) return raw.substr(pos, eol - pos);
			pos = eol + 2;
		}
		return {};
	}
}

// ── Directed pickup ────────────────────────────────────────────────────────

TEST(CallPickup, DirectedPickupCancelsTargetAndBridgesCallerToPicker)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker"));
	handler.setRingGroup("600", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-1"));
	auto ringing = handler.getSession(sessionKey("call-1"));
	ASSERT_TRUE(ringing.has_value());
	EXPECT_EQ(ringing.value()->getState(), Session::State::Invited);

	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-1"));

	// The target's fork must be CANCELed — it never gets to answer.
	EXPECT_TRUE(anyTo(sent, "192.168.9.20", "CANCEL sip:100@"))
		<< "target's ringing fork must be cancelled once picked up";

	// The caller's original (still-open) INVITE transaction is completed with
	// the PICKER's SDP as the answer.
	bool callerGotPickerSdp = false;
	for (const auto& s : sent)
	{
		if (s.destIp == "192.168.9.10" && s.raw.rfind("SIP/2.0 200 OK", 0) == 0 &&
			s.raw.find("c=IN IP4 192.168.9.30") != std::string::npos)
		{
			callerGotPickerSdp = true;
		}
	}
	EXPECT_TRUE(callerGotPickerSdp) << "caller must be answered with the picker's SDP";

	// The picker's own INVITE is answered with the CALLER's original SDP.
	bool pickerGotCallerSdp = false;
	for (const auto& s : sent)
	{
		if (s.destIp == "192.168.9.30" && s.raw.rfind("SIP/2.0 200 OK", 0) == 0 &&
			s.raw.find("c=IN IP4 192.168.9.10") != std::string::npos)
		{
			pickerGotCallerSdp = true;
		}
	}
	EXPECT_TRUE(pickerGotCallerSdp) << "picker must be answered with the caller's original SDP";

	// Internal state: the original session is now Connected to the picker;
	// the picker's own session is Connected to the caller.
	auto orig = handler.getSession(sessionKey("call-1"));
	ASSERT_TRUE(orig.has_value());
	EXPECT_EQ(orig.value()->getState(), Session::State::Connected);
	ASSERT_NE(orig.value()->getDest(), nullptr);
	EXPECT_EQ(orig.value()->getDest()->getNumber(), "102");

	auto pickerSession = handler.getSession(sessionKey("pickup-1"));
	ASSERT_TRUE(pickerSession.has_value());
	EXPECT_EQ(pickerSession.value()->getState(), Session::State::Connected);
	ASSERT_NE(pickerSession.value()->getDest(), nullptr);
	EXPECT_EQ(pickerSession.value()->getDest()->getNumber(), "200");

	// Issue #453: the caller's and picker's ACKs complete the PBX's own 200 OK
	// transactions. Neither ACK is relayed to the cancelled target (100) or
	// answered with a stray 404.
	sent.clear();
	handler.handle(makeAck("200", "100", "192.168.9.10", "call-1", "ack-caller"));
	handler.handle(makeAck("102", "**100", "192.168.9.30", "pickup-1", "ack-picker"));
	EXPECT_TRUE(sent.empty()) << "neither pickup ACK may be relayed or draw a response";
}

// Issue #749 / RFC 3261 §9.1: the CANCEL to the picked-up target carries the
// Request-URI and To of the INVITE it cancels. A direct call relays the caller's
// INVITE as received, so the CANCEL must not recompute either from the target's
// address.
TEST(CallPickup, PickupCancelCarriesTheRequestUriAndToOfTheInviteItCancels)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller749"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target749"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker749"));
	handler.setRingGroup("600", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-749"));
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-749"));

	std::string invite, cancel;
	for (const auto& s : sent)
	{
		if (s.destIp != "192.168.9.20") continue;
		if (invite.empty() && s.raw.rfind("INVITE ", 0) == 0) invite = s.raw;
		if (cancel.empty() && s.raw.rfind("CANCEL ", 0) == 0) cancel = s.raw;
	}
	ASSERT_FALSE(invite.empty()) << "the target must have been sent the caller's INVITE";
	ASSERT_FALSE(cancel.empty()) << "the target must have been sent a CANCEL";

	const std::string inviteLine = lineStarting(invite, "INVITE ");
	const std::string cancelLine = lineStarting(cancel, "CANCEL ");
	EXPECT_EQ(cancelLine.substr(cancelLine.find(' ')), inviteLine.substr(inviteLine.find(' ')))
		<< "Request-URI must match the INVITE's";
	EXPECT_EQ(lineStarting(cancel, "To:"), lineStarting(invite, "To:"))
		<< "To must match the INVITE's";
}

namespace
{
	// 200 calls 100 (which rings and never answers) and 102 picks it up with **100,
	// both INVITEs carrying `timerLines`. `toCaller` and `toPicker` are the two
	// 200s the pickup sends, found by the other leg's SDP each carries (the
	// caller's has the picker's, the picker's has the caller's); empty when the
	// pickup did not complete. `tag` keeps Call-IDs apart.
	void pickUpWithTimerLines(RequestsHandler& handler, const std::vector<Sent>& sent,
		const std::string& tag, const std::string& timerLines,
		std::string& toCaller, std::string& toPicker)
	{
		handler.handle(makeRegister("200", "192.168.9.10", "reg-caller-" + tag));
		handler.handle(makeRegister("100", "192.168.9.20", "reg-target-" + tag));
		handler.handle(makeRegister("102", "192.168.9.30", "reg-picker-" + tag));
		handler.setRingGroup("600", "100,102", "ringall");
		handler.handle(makeInvite("200", "100", "192.168.9.10", "call-" + tag, timerLines));
		handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-" + tag, timerLines));

		toCaller.clear();
		toPicker.clear();
		for (const auto& s : sent)
		{
			if (s.raw.rfind("SIP/2.0 200 OK", 0) != 0) continue;
			if (s.destIp == "192.168.9.10" && s.raw.find("c=IN IP4 192.168.9.30") != std::string::npos) toCaller = s.raw;
			if (s.destIp == "192.168.9.30" && s.raw.find("c=IN IP4 192.168.9.10") != std::string::npos) toPicker = s.raw;
		}
	}

	// True when some Require line of `raw` (any case, any position in a list)
	// names the timer option tag.
	bool requireNamesTimer(const std::string& raw)
	{
		std::string low = raw;
		for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
		for (size_t p = low.find("\r\nrequire:"); p != std::string::npos; p = low.find("\r\nrequire:", p + 2))
		{
			const size_t eol = low.find("\r\n", p + 2);
			const std::string line = low.substr(p, eol == std::string::npos ? std::string::npos : eol - p);
			if (line.find("timer") != std::string::npos) return true;
		}
		return false;
	}
}

// Issue #739 / RFC 4028 §7.2, §9: both pickup answers are clones of an INVITE
// (the caller's original, and the picker's own **ext), so each echoed that
// phone's own Session-Expires with no refresher. A pickup splices two dialogs
// and relays a re-INVITE refresh into the peer's, so the PBX does not answer it,
// and RFC 4028 §10 says only a 2xx extends a session. A phone that merely
// SUPPORTS timer (Supported: timer and a Session-Expires, no Require) is owed
// none, so neither answer grants one: no Session-Expires, no Require.
TEST(CallPickup, BothPickupAnswersToCallersThatOnlySupportTimerCarryNone)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	std::string toCaller, toPicker;
	pickUpWithTimerLines(handler, sent, "739",
		"Supported: timer\r\nSession-Expires: 1800\r\nMin-SE: 90\r\n", toCaller, toPicker);
	// Positive control: the pickup completed and both answers were sent.
	ASSERT_FALSE(toCaller.empty()) << "the caller must be answered with the picker's SDP";
	ASSERT_FALSE(toPicker.empty()) << "the picker must be answered with the caller's SDP";

	auto expectNoTimer = [](const std::string& answer, const char* who)
	{
		EXPECT_EQ(answer.find("\r\nSession-Expires:"), std::string::npos)
			<< who << ": the phone's own Session-Expires must not be echoed with no refresher\n" << answer;
		EXPECT_EQ(answer.find("\r\nx:"), std::string::npos)
			<< who << ": nor its compact form\n" << answer;
		EXPECT_EQ(answer.find("\r\nRequire:"), std::string::npos)
			<< who << ": no timer, so no Require: timer\n" << answer;
	};
	expectNoTimer(toCaller, "caller's answer");
	expectNoTimer(toPicker, "picker's answer");
}

// Issue #739: a phone that REQUIRES timer (Require: timer) cannot be answered
// without one. RFC 4028 §9 puts Session-Expires and Require: timer in its 2xx,
// and pjsua --use-timer=2 ends the call itself (BYE, Reason cause=421 "Failed
// processing session timer response") when they are missing. So each pickup
// answer keeps what its phone sent, in each shape a Require can take: a bare tag,
// a list in any case, and a second Require line. The PBX arms no timer of its own.
TEST(CallPickup, BothPickupAnswersToCallersThatRequireTimerKeepItsSessionExpiresAndRequire)
{
	const char* const requireShapes[] = {
		"Require: timer\r\n",
		"Require: replaces, TIMER\r\n",
		"Require: replaces\r\nRequire: timer\r\n",
	};
	int n = 0;
	for (const char* require : requireShapes)
	{
		const std::string tag = "739r" + std::to_string(n++);
		SCOPED_TRACE(require);
		std::vector<Sent> sent;
		RequestsHandler handler("192.168.9.1", 5060,
			[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
				sent.push_back({ ipOf(to), msg->toString() });
			});

		std::string toCaller, toPicker;
		pickUpWithTimerLines(handler, sent, tag,
			std::string("Supported: timer\r\n") + require + "Session-Expires: 1800\r\nMin-SE: 90\r\n",
			toCaller, toPicker);
		// Positive control: the pickup completed and both answers were sent.
		ASSERT_FALSE(toCaller.empty()) << "the caller must be answered with the picker's SDP";
		ASSERT_FALSE(toPicker.empty()) << "the picker must be answered with the caller's SDP";

		for (const std::string* answer : {&toCaller, &toPicker})
		{
			EXPECT_NE(answer->find("\r\nSession-Expires: 1800"), std::string::npos)
				<< "a phone that requires a timer is owed one (RFC 4028 §9)\n" << *answer;
			EXPECT_TRUE(requireNamesTimer(*answer)) << "nor may Require: timer be dropped\n" << *answer;
		}
		for (const char* callId : {"call-", "pickup-"})
		{
			auto s = handler.getSession(sessionKey(callId + tag));
			ASSERT_TRUE(s.has_value()) << callId;
			EXPECT_EQ(s.value()->getSessionExpiresSeconds(), 0u) << callId << ": the PBX arms no expiry";
		}
	}
}

TEST(CallPickup, DirectedPickupOfNonPeerExtensionGets486AndLeavesTargetRinging)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller2"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target2"));
	handler.handle(makeRegister("104", "192.168.9.40", "reg-outsider"));
	// 104 is NOT in any ring group with 100 — no shared pickup group.

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-2"));
	sent.clear();

	handler.handle(makeInvite("104", "**100", "192.168.9.40", "pickup-2"));

	EXPECT_TRUE(anyTo(sent, "192.168.9.40", "486 Busy Here"))
		<< "a picker outside the target's pickup group must be refused";
	EXPECT_FALSE(anyTo(sent, "192.168.9.20", "CANCEL"))
		<< "an ineligible pickup attempt must not disturb the still-ringing target";

	auto s = handler.getSession(sessionKey("call-2"));
	ASSERT_TRUE(s.has_value());
	EXPECT_EQ(s.value()->getState(), Session::State::Invited);
}

// ── Group pickup ───────────────────────────────────────────────────────────

TEST(CallPickup, GroupPickupAnswersTheOldestRingingCallInTheGroup)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("201", "192.168.9.11", "reg-c1"));
	handler.handle(makeRegister("202", "192.168.9.12", "reg-c2"));
	handler.handle(makeRegister("100", "192.168.9.21", "reg-A"));
	handler.handle(makeRegister("101", "192.168.9.22", "reg-B"));
	handler.handle(makeRegister("103", "192.168.9.33", "reg-picker3"));
	handler.setRingGroup("601", "100,101,103", "ringall");

	// 100 starts ringing first (the OLDER call)...
	handler.handle(makeInvite("201", "100", "192.168.9.11", "call-old"));
	std::this_thread::sleep_for(std::chrono::milliseconds(15));
	// ...then 101 starts ringing (the NEWER call).
	handler.handle(makeInvite("202", "101", "192.168.9.12", "call-new"));
	sent.clear();

	handler.handle(makeInvite("103", "*8", "192.168.9.33", "pickup-3"));

	// The OLDER call (100 <- 201) is the one picked up: 100's fork is
	// cancelled and 201 is bridged to the picker.
	EXPECT_TRUE(anyTo(sent, "192.168.9.21", "CANCEL sip:100@"))
		<< "the older ringing member's fork must be cancelled";
	EXPECT_FALSE(anyTo(sent, "192.168.9.22", "CANCEL"))
		<< "the newer ringing call must be left alone";

	auto oldSession = handler.getSession(sessionKey("call-old"));
	ASSERT_TRUE(oldSession.has_value());
	EXPECT_EQ(oldSession.value()->getState(), Session::State::Connected);

	auto newSession = handler.getSession(sessionKey("call-new"));
	ASSERT_TRUE(newSession.has_value());
	EXPECT_EQ(newSession.value()->getState(), Session::State::Invited)
		<< "the newer call must still be ringing untouched";
}

// ── The race: whoever answers first wins, the other never both connects ────

TEST(CallPickup, RaceTargetAnswersFirst_PickupThenGets486)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller4"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target4"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker4"));
	handler.setRingGroup("602", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-4"));
	// The target answers on its own, before anyone tries to pick it up.
	handler.handle(makeOk("200", "100", "192.168.9.20", "call-4"));

	auto connected = handler.getSession(sessionKey("call-4"));
	ASSERT_TRUE(connected.has_value());
	EXPECT_EQ(connected.value()->getState(), Session::State::Connected);
	ASSERT_NE(connected.value()->getDest(), nullptr);
	EXPECT_EQ(connected.value()->getDest()->getNumber(), "100");

	sent.clear();
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-4"));

	EXPECT_TRUE(anyTo(sent, "192.168.9.30", "486 Busy Here"))
		<< "the target already answered — pickup must lose the race";
	EXPECT_FALSE(anyTo(sent, "192.168.9.20", "CANCEL"))
		<< "an already-answered call must never be cancelled";

	// dest must still be the target — the picker never took over.
	auto after = handler.getSession(sessionKey("call-4"));
	ASSERT_TRUE(after.has_value());
	ASSERT_NE(after.value()->getDest(), nullptr);
	EXPECT_EQ(after.value()->getDest()->getNumber(), "100");
}

TEST(CallPickup, RacePickupFirst_LateAnswerFromCancelledTargetIsDropped)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller5"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target5"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker5"));
	handler.setRingGroup("603", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-5"));
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-5"));

	auto afterPickup = handler.getSession(sessionKey("call-5"));
	ASSERT_TRUE(afterPickup.has_value());
	ASSERT_NE(afterPickup.value()->getDest(), nullptr);
	EXPECT_EQ(afterPickup.value()->getDest()->getNumber(), "102");

	size_t caller200MessagesBefore = countTo(sent, "192.168.9.10");

	// The target's phone answers anyway (CANCEL/200 crossed on the wire) —
	// this must be silently dropped, not resurrect/steal the session.
	handler.handle(makeOk("200", "100", "192.168.9.20", "call-5"));

	EXPECT_EQ(countTo(sent, "192.168.9.10"), caller200MessagesBefore)
		<< "a late answer from the cancelled fork must not reach the caller";

	auto stillPicker = handler.getSession(sessionKey("call-5"));
	ASSERT_TRUE(stillPicker.has_value());
	ASSERT_NE(stillPicker.value()->getDest(), nullptr);
	EXPECT_EQ(stillPicker.value()->getDest()->getNumber(), "102")
		<< "the late answer must not overwrite the pickup winner";
}

TEST(CallPickup, RacePickupFirst_CancelledTargets487IsAckedNotRelayedToTheCaller)
{
	// Issue #750: the caller's INVITE already got the pickup's 200. The cancelled
	// target answers our CANCEL with a 487; relayed, that is a second final
	// response on one INVITE transaction. The PBX must ACK it and drop it.
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller6"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target6"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker6"));
	handler.setRingGroup("603", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-6"));
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-6"));

	const size_t callerMessagesBefore = countTo(sent, "192.168.9.10");

	const std::string raw487 =
		"SIP/2.0 487 Request Terminated\r\n"
		"Via: SIP/2.0/UDP 192.168.9.10:5060;branch=z9hG4bKcall-6\r\n"
		"From: <sip:200@server>;tag=fromcall-6\r\n"
		"To: <sip:100@server>;tag=tocall-6\r\n"
		"Call-ID: call-6\r\n"
		"CSeq: 1 INVITE\r\n"
		"Content-Length: 0\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(raw487, addrFor("192.168.9.20")));

	EXPECT_EQ(countTo(sent, "192.168.9.10"), callerMessagesBefore)
		<< "the cancelled target's 487 must not reach a caller already answered 200";
	EXPECT_TRUE(anyTo(sent, "192.168.9.20", "ACK sip:100@192.168.9.20:5060 SIP/2.0"))
		<< "the PBX must ACK the cancelled target's 487 itself, on the Request-URI of the INVITE the target saw (RFC 3261 s17.1.1.3), not one it made up";

	auto stillPicker = handler.getSession(sessionKey("call-6"));
	ASSERT_TRUE(stillPicker.has_value());
	EXPECT_EQ(stillPicker.value()->getState(), Session::State::Connected);
}

// ── Bridge teardown ──────────────────────────────────────────────────────

TEST(CallPickup, CallerHangupTearsDownBothBridgedDialogsViaPeerCallId)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller6"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target6"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker6"));
	handler.setRingGroup("604", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-6"));
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-6"));
	ASSERT_TRUE(handler.getSession(sessionKey("call-6")).has_value());
	ASSERT_TRUE(handler.getSession(sessionKey("pickup-6")).has_value());

	sent.clear();
	handler.handle(makeBye("200", "100", "192.168.9.10", "call-6"));

	// The picker's phone must receive a BYE — but addressed within ITS OWN
	// dialog (pickup-6's Call-ID), never the caller's (call-6): a raw relay
	// of the caller's own BYE would carry the wrong Call-ID and the picker's
	// phone would reject it 481.
	bool pickerGotOwnDialogBye = false;
	bool pickerGotWrongCallId = false;
	for (const auto& s : sent)
	{
		if (s.destIp != "192.168.9.30") continue;
		if (s.raw.rfind("BYE sip:", 0) != 0) continue;
		if (s.raw.find("Call-ID: pickup-6") != std::string::npos) pickerGotOwnDialogBye = true;
		if (s.raw.find("Call-ID: call-6\r\n") != std::string::npos) pickerGotWrongCallId = true;
	}
	EXPECT_TRUE(pickerGotOwnDialogBye) << "picker's teardown BYE must use its own Call-ID";
	EXPECT_FALSE(pickerGotWrongCallId) << "the caller's Call-ID must never be relayed to the picker";

	// Both legs are gone.
	EXPECT_FALSE(handler.getSession(sessionKey("call-6")).has_value());
	EXPECT_FALSE(handler.getSession(sessionKey("pickup-6")).has_value());
}

// onBye's new peerCallID branch also fires for ParkOrbit's retrieve bridge
// (it sets peerCallID too), which never calls setDialogHeaders(). This pins
// the #72-style guard: such a leg must get session cleanup WITHOUT emitting
// the malformed "From: \r\nTo: \r\n" BYE that guard exists to prevent.
TEST(CallPickup, ParkRetrieveBridgeByeGetsCleanupWithoutMalformedBye)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("100", "192.168.9.50", "reg-parked"));
	handler.handle(makeRegister("101", "192.168.9.51", "reg-retriever"));

	// 100 parks itself on orbit 700.
	handler.handle(makeInvite("100", "700", "192.168.9.50", "park-call"));
	ASSERT_TRUE(handler.getSession(sessionKey("park-call")).has_value());

	// 101 retrieves it from the same orbit — this bridges park-call and
	// retrieve-call via peerCallID, exactly like a pickup, but WITHOUT ever
	// calling setDialogHeaders() on either session.
	handler.handle(makeInvite("101", "700", "192.168.9.51", "retrieve-call"));
	ASSERT_TRUE(handler.getSession(sessionKey("retrieve-call")).has_value());

	sent.clear();
	handler.handle(makeBye("101", "700", "192.168.9.51", "retrieve-call"));

	for (const auto& s : sent)
	{
		EXPECT_EQ(s.raw.find("From: \r\n"), std::string::npos)
			<< "empty-header BYE (Issue #72 class) must never be sent:\n" << s.raw;
		EXPECT_EQ(s.raw.find("To: \r\n"), std::string::npos)
			<< "empty-header BYE (Issue #72 class) must never be sent:\n" << s.raw;
	}

	// Both sessions are still cleaned up (CDR + pool slot) even though no
	// peer-phone BYE could be built for the park leg.
	EXPECT_FALSE(handler.getSession(sessionKey("retrieve-call")).has_value());
	EXPECT_FALSE(handler.getSession(sessionKey("park-call")).has_value());
}

// Issue #389: when the retriever hangs up, the BYE relayed to the PARKER goes on
// the same dialog as the server's retrieve re-INVITE, so its CSeq must be higher.
// Reusing it (both were a hardcoded 2) got pjsua's "500 Invalid CSeq" on every
// interop run and left the parker's leg up. Counted, not just found: exactly one.
TEST(CallPickup, ParkRetrieveByeToParkerGoesAboveTheReinviteCSeq)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("100", "192.168.9.52", "reg-parked-389"));
	handler.handle(makeRegister("101", "192.168.9.53", "reg-retriever-389"));

	handler.handle(makeInvite("100", "700", "192.168.9.52", "park-call-389"));
	handler.handle(makeInvite("101", "700", "192.168.9.53", "retrieve-call-389"));

	auto cseqOf = [](const std::string& raw) -> long {
		const auto at = raw.find("CSeq: ");
		return at == std::string::npos ? -1 : std::stol(raw.substr(at + 6));
	};
	long reinviteCSeq = -1;
	for (const auto& s : sent)
	{
		if (s.destIp == "192.168.9.52" && s.raw.rfind("INVITE sip:", 0) == 0 &&
			s.raw.find("Call-ID: park-call-389\r\n") != std::string::npos)
		{
			reinviteCSeq = cseqOf(s.raw);
		}
	}
	ASSERT_GT(reinviteCSeq, 0) << "retrieve must re-INVITE the parker on its own dialog";

	sent.clear();
	handler.handle(makeBye("101", "700", "192.168.9.53", "retrieve-call-389"));

	std::vector<long> byeCSeqs;
	for (const auto& s : sent)
	{
		if (s.destIp == "192.168.9.52" && s.raw.rfind("BYE sip:", 0) == 0 &&
			s.raw.find("Call-ID: park-call-389\r\n") != std::string::npos)
		{
			byeCSeqs.push_back(cseqOf(s.raw));
		}
	}
	ASSERT_EQ(byeCSeqs.size(), 1u) << "exactly one BYE to the parker";
	EXPECT_GT(byeCSeqs[0], reinviteCSeq)
		<< "BYE CSeq " << byeCSeqs[0] << " must exceed the re-INVITE's " << reinviteCSeq;
}

// #439 review (Globox, #453 audit): a bodiless UPDATE is a session-timer
// refresh (RFC 4028). #439 forwards it on an ordinary relay dialog, where both
// legs share one Call-ID. A picked-up call is NOT that: the picker's dialog
// (pickup-7) and the caller's (call-7) have different Call-IDs, linked only by
// peerCallID, and src/dest point across them. Forwarded verbatim, the refresh
// lands in the other phone under a Call-ID and tags it has never seen, draws a
// 481, and a 481 to a refresh ends the session (RFC 4028 §10). Until #453 adds
// real cross-dialog translation, the PBX answers the refresh locally, as main
// did, with a Contact that points at the PBX (#425), and relays nothing.
TEST(CallPickup, BodilessRefreshOnAPickedUpCallIsAnsweredLocallyNotRelayedAcrossCallIds)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller7"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target7"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker7"));
	handler.setRingGroup("607", "100,102", "ringall");

	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-7"));
	handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-7"));

	// Preconditions: both halves are Connected and spliced. Without them the
	// refresh would take the no-peer branch and be answered locally for a
	// reason that has nothing to do with the splice.
	struct Leg { const char* callId; const char* fromExt; const char* toUser; const char* fromIp; const char* otherIp; };
	const Leg legs[] = {
		{ "pickup-7", "102", "**100", "192.168.9.30", "192.168.9.10" },   // picker refreshes
		{ "call-7",   "200", "100",   "192.168.9.10", "192.168.9.30" },   // caller refreshes
	};
	for (const auto& leg : legs)
	{
		auto s = handler.getSession(sessionKey(leg.callId));
		ASSERT_TRUE(s.has_value()) << leg.callId;
		ASSERT_EQ(s.value()->getState(), Session::State::Connected) << leg.callId;
		ASSERT_FALSE(s.value()->getPeerCallID().empty()) << leg.callId << " precondition: spliced";
		ASSERT_NE(s.value()->getSrc(), nullptr);
		ASSERT_NE(s.value()->getDest(), nullptr);
	}

	for (const auto& leg : legs)
	{
		sent.clear();
		std::string raw =
			std::string("UPDATE sip:") + leg.toUser + "@192.168.9.1:5060 SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + leg.fromIp + ":5060;branch=z9hG4bKupd" + leg.callId + "\r\n"
			"From: <sip:" + leg.fromExt + "@server>;tag=from" + leg.callId + "\r\n"
			"To: <sip:" + leg.toUser + "@server>;tag=pbx" + leg.callId + "\r\n"
			"Call-ID: " + leg.callId + "\r\n"
			"CSeq: 2 UPDATE\r\n"
			"Session-Expires: 90;refresher=uac\r\n"
			"Contact: <sip:" + leg.fromExt + "@" + leg.fromIp + ":5060>\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, addrFor(leg.fromIp)));

		EXPECT_EQ(countTo(sent, leg.otherIp), 0u)
			<< leg.callId << ": the refresh must not cross into the other dialog";

		size_t answers = 0;
		std::string answer;
		for (const auto& s : sent)
		{
			if (s.destIp == leg.fromIp && s.raw.find("CSeq: 2 UPDATE") != std::string::npos &&
				s.raw.rfind("SIP/2.0 ", 0) == 0)
			{
				++answers;
				answer = s.raw;
			}
		}
		ASSERT_EQ(answers, 1u) << leg.callId << ": exactly one answer to the refreshing phone";
		EXPECT_EQ(answer.rfind("SIP/2.0 200 OK\r\n", 0), 0u) << leg.callId;
		EXPECT_NE(answer.find("Contact: <sip:"), std::string::npos);
		EXPECT_NE(answer.find("@192.168.9.1:5060"), std::string::npos)
			<< leg.callId << ": the 200's Contact points at the PBX (#425)";
		EXPECT_EQ(answer.find("Contact: <sip:" + std::string(leg.fromExt) + "@" + leg.fromIp),
			std::string::npos) << leg.callId << ": never the phone's own Contact";

		auto s = handler.getSession(sessionKey(leg.callId));
		ASSERT_TRUE(s.has_value());
		EXPECT_EQ(s.value()->getState(), Session::State::Connected) << leg.callId;
	}
}

// #804: a parked party that hangs up has To = the orbit and no peerCallID until a
// retrieve, so its BYE fell through to the 404 path and nothing was torn down: the
// orbit stayed Parked (music on hold streaming to a dead phone) and the Session
// and its CDR leaked.
TEST(CallPickup, ParkedPartyByeIsAnsweredAndFreesTheOrbitAndSession)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});

	handler.handle(makeRegister("100", "192.168.9.50", "reg-parked-804"));
	handler.handle(makeRegister("101", "192.168.9.51", "reg-other-804"));
	handler.handle(makeInvite("100", "700", "192.168.9.50", "park-call-804"));
	ASSERT_TRUE(handler.getSession(sessionKey("park-call-804")).has_value()) << "precondition: parked";

	sent.clear();
	handler.handle(makeBye("100", "700", "192.168.9.50", "park-call-804"));

	EXPECT_TRUE(anyTo(sent, "192.168.9.50", "SIP/2.0 200 OK")) << "the parked party's BYE must be answered 200";
	EXPECT_FALSE(anyTo(sent, "192.168.9.50", "404")) << "not 404";
	EXPECT_FALSE(handler.getSession(sessionKey("park-call-804")).has_value())
		<< "the parked session must be ended";

	// The orbit is free again: the next INVITE to 700 parks instead of retrieving
	// (a retrieve would re-INVITE the phone that just hung up).
	sent.clear();
	handler.handle(makeInvite("101", "700", "192.168.9.51", "park-call-804b"));
	EXPECT_FALSE(anyTo(sent, "192.168.9.50", "INVITE sip:"))
		<< "the orbit must be free: nothing may be retrieved from a party that hung up";
	EXPECT_TRUE(handler.getSession(sessionKey("park-call-804b")).has_value());
}

// ── #1123: an admin kill or a session-timer reap of a picked-up call ──────────
// A pickup is two sessions on two dialogs: call-1 (caller 200, answered by the
// picker) and pickup-1 (the picker's own INVITE). Each phone is told on the
// dialog it holds, and both sessions end.
namespace
{
	size_t byesOn(const std::vector<Sent>& sent, const std::string& ip, const std::string& callId)
	{
		size_t n = 0;
		for (const auto& s : sent)
		{
			if (s.destIp == ip && s.raw.rfind("BYE ", 0) == 0 &&
				s.raw.find("Call-ID: " + callId + "\r\n") != std::string::npos) ++n;
		}
		return n;
	}

	void flushAsync(RequestsHandler& handler)
	{
		handler.handle(RequestsHandler::getMessageFromPool(
			"OPTIONS sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.9.99:5060;branch=z9hG4bKflush1123\r\n"
			"From: <sip:probe@server>;tag=probetag\r\n"
			"To: <sip:server@server>\r\n"
			"Call-ID: flush-1123\r\n"
			"CSeq: 1 OPTIONS\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n", addrFor("192.168.9.99")));
	}

	struct PickupRig
	{
		std::vector<Sent> sent;
		RequestsHandler handler;
		PickupRig() : handler("192.168.9.1", 5060,
			[this](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
				sent.push_back({ ipOf(to), msg->toString() });
			})
		{
			handler.handle(makeRegister("200", "192.168.9.10", "reg-caller"));
			handler.handle(makeRegister("100", "192.168.9.20", "reg-target"));
			handler.handle(makeRegister("102", "192.168.9.30", "reg-picker"));
			handler.setRingGroup("600", "100,102", "ringall");
			handler.handle(makeInvite("200", "100", "192.168.9.10", "call-1"));
			handler.handle(makeInvite("102", "**100", "192.168.9.30", "pickup-1"));
		}
	};
}

TEST(CallPickup, KillingThePickedUpCallerByesEachPhoneOnItsOwnDialog)
{
	PickupRig r;
	ASSERT_TRUE(r.handler.getSession(sessionKey("pickup-1")).has_value());
	r.sent.clear();
	ASSERT_TRUE(r.handler.forceDisconnect("200"));
	flushAsync(r.handler);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "call-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "pickup-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "call-1"), 0u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "pickup-1"), 0u);
	EXPECT_FALSE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_FALSE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

TEST(CallPickup, KillingThePickerEndsTheCallersDialogToo)
{
	PickupRig r;
	r.sent.clear();
	ASSERT_TRUE(r.handler.forceDisconnect("102"));
	flushAsync(r.handler);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "pickup-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "call-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "call-1"), 0u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "pickup-1"), 0u);
	EXPECT_FALSE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_FALSE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

TEST(CallPickup, AnExpiredPickerTimerByesEachPhoneOnItsOwnDialogAndEndsBoth)
{
	PickupRig r;
	auto picker = r.handler.getSession(sessionKey("pickup-1"));
	ASSERT_TRUE(picker.has_value());
	picker.value()->armSessionTimer(1800, false, std::chrono::steady_clock::now() - std::chrono::hours(2));
	r.sent.clear();
	r.handler.forceNextTickForTest();
	r.handler.tick();
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "pickup-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "call-1"), 1u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.10", "pickup-1"), 0u);
	EXPECT_EQ(byesOn(r.sent, "192.168.9.30", "call-1"), 0u);
	EXPECT_FALSE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_FALSE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

// Rule 5: a spliced pair with an emergency session in it is not reaped from either
// leg. A PSAP callback (call-1) that was picked up (pickup-1): the picker's timer
// expiring must send nothing on either dialog and leave both sessions up.
TEST(CallPickup, AnExpiredPickerTimerLeavesAnEmergencyCallbackPairUntouched)
{
	PickupRig r;
	auto callback = r.handler.getSession(sessionKey("call-1"));
	auto picker   = r.handler.getSession(sessionKey("pickup-1"));
	ASSERT_TRUE(callback.has_value());
	ASSERT_TRUE(picker.has_value());
	callback.value()->setEmergency(true);
	picker.value()->armSessionTimer(1800, false, std::chrono::steady_clock::now() - std::chrono::hours(2));
	r.sent.clear();
	r.handler.forceNextTickForTest();
	r.handler.tick();
	for (const char* ip : { "192.168.9.10", "192.168.9.30" })
		for (const char* id : { "call-1", "pickup-1" })
			EXPECT_EQ(byesOn(r.sent, ip, id), 0u) << ip << " " << id;
	EXPECT_TRUE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_TRUE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

// The mirror: the EXPIRING session is the emergency one; its non-emergency peer must
// not be torn down by it either.
TEST(CallPickup, AnExpiredEmergencyLegTimerLeavesItsNonEmergencyPeerUp)
{
	PickupRig r;
	auto callback = r.handler.getSession(sessionKey("call-1"));
	auto picker   = r.handler.getSession(sessionKey("pickup-1"));
	ASSERT_TRUE(callback.has_value());
	ASSERT_TRUE(picker.has_value());
	picker.value()->setEmergency(true);
	picker.value()->armSessionTimer(1800, false, std::chrono::steady_clock::now() - std::chrono::hours(2));
	r.sent.clear();
	r.handler.forceNextTickForTest();
	r.handler.tick();
	for (const char* ip : { "192.168.9.10", "192.168.9.30" })
		for (const char* id : { "call-1", "pickup-1" })
			EXPECT_EQ(byesOn(r.sent, ip, id), 0u) << ip << " " << id;
	EXPECT_TRUE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_TRUE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

// #1148: the refusal above is said out loud, once per Call-ID per interval and not once
// per sweep, and only when a timer has really run out.
TEST(CallPickup, AnEmergencyPairKeptPastItsTimerIsLoggedOnceNotEverySweep)
{
	PickupRig r;
	auto callback = r.handler.getSession(sessionKey("call-1"));
	auto picker   = r.handler.getSession(sessionKey("pickup-1"));
	ASSERT_TRUE(callback.has_value());
	ASSERT_TRUE(picker.has_value());
	callback.value()->setEmergency(true);

	const std::string line =
		"[session timer] expired, not reaped (emergency pair kept up): " + sessionKey("pickup-1");
	auto linesAfterSweeps = [&](int sweeps) {
		testing::internal::CaptureStderr();
		for (int i = 0; i < sweeps; ++i)
		{
			r.handler.forceNextTickForTest();
			r.handler.tick();
		}
		const std::string err = testing::internal::GetCapturedStderr();
		size_t n = 0;
		for (size_t at = err.find(line); at != std::string::npos; at = err.find(line, at + line.size())) ++n;
		return n;
	};

	r.sent.clear();
	picker.value()->armSessionTimer(1800, false, std::chrono::steady_clock::now());
	EXPECT_EQ(linesAfterSweeps(1), 0u) << "the timer still runs: nothing was refused";

	picker.value()->armSessionTimer(1800, false, std::chrono::steady_clock::now() - std::chrono::hours(2));
	EXPECT_EQ(linesAfterSweeps(3), 1u) << "three sweeps inside one interval";

	for (const char* ip : { "192.168.9.10", "192.168.9.30" })
		for (const char* id : { "call-1", "pickup-1" })
			EXPECT_EQ(byesOn(r.sent, ip, id), 0u) << ip << " " << id;
	EXPECT_TRUE(r.handler.getSession(sessionKey("call-1")).has_value());
	EXPECT_TRUE(r.handler.getSession(sessionKey("pickup-1")).has_value());
}

// An answered call is one session (no peer): the pair rule must not touch it.
TEST(CallPickup, KillingAnOrdinaryAnsweredCallStillByesBothPhonesOnTheCallsOwnDialog)
{
	std::vector<Sent> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&](const sockaddr_in& to, std::shared_ptr<SipMessage> msg) {
			sent.push_back({ ipOf(to), msg->toString() });
		});
	handler.handle(makeRegister("200", "192.168.9.10", "reg-caller"));
	handler.handle(makeRegister("100", "192.168.9.20", "reg-target"));
	handler.handle(makeRegister("102", "192.168.9.30", "reg-picker"));
	handler.handle(makeInvite("200", "100", "192.168.9.10", "call-ra"));
	handler.handle(makeOk("200", "100", "192.168.9.20", "call-ra"));
	auto s = handler.getSession(sessionKey("call-ra"));
	ASSERT_TRUE(s.has_value());
	ASSERT_TRUE(s.value()->getPeerCallID().empty());
	sent.clear();
	ASSERT_TRUE(handler.forceDisconnect("200"));
	flushAsync(handler);
	EXPECT_EQ(byesOn(sent, "192.168.9.10", "call-ra"), 1u);
	EXPECT_EQ(byesOn(sent, "192.168.9.20", "call-ra"), 1u);
	EXPECT_EQ(byesOn(sent, "192.168.9.30", "call-ra"), 0u);
	EXPECT_FALSE(handler.getSession(sessionKey("call-ra")).has_value());
}
