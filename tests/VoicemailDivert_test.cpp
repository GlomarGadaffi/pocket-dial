// VoicemailDivert_test.cpp — Issue #246 (voicemail Stage 3 of #194), the SIP
// divert-hook slice: CFNA/CFB falling back to a locally-terminated voicemail
// leg when an extension has voicemail enabled but no explicit forward
// target. Driven end to end through RequestsHandler::handle()/tick(), the
// same style AnchorRouting_test.cpp and DtmfClassCodes_test.cpp use.

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "RequestsHandler.hpp"
#include "VoicemailArchive.hpp"
#include "ResetGuard.hpp"

#if defined(_WIN32) || defined(_WIN64)
#include <WinSock2.h>
#else
#include <arpa/inet.h>
#endif

namespace
{
	using SentList = std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>;

	sockaddr_in addrFor(const std::string& ip)
	{
		sockaddr_in s{};
		s.sin_family = AF_INET;
		s.sin_addr.s_addr = inet_addr(ip.c_str());
		s.sin_port = htons(5060);
		return s;
	}

	std::shared_ptr<SipMessage> makeRegister(const std::string& ext, const std::string& srcIp,
		const std::string& callId)
	{
		std::string raw =
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKr" + callId + "\r\n"
			"From: <sip:" + ext + "@server>;tag=rt" + callId + "\r\n"
			"To: <sip:" + ext + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 REGISTER\r\n"
			"Contact: <sip:" + ext + "@" + srcIp + ":5060>;expires=3600\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	std::shared_ptr<SipMessage> makeInvite(const std::string& fromExt, const std::string& toExt,
		const std::string& srcIp, const std::string& callId, const std::string& branch,
		int rtpPort = 10000)
	{
		std::string body =
			"v=0\r\n"
			"o=- 0 0 IN IP4 " + srcIp + "\r\n"
			"s=-\r\n"
			"c=IN IP4 " + srcIp + "\r\n"
			"t=0 0\r\n"
			"m=audio " + std::to_string(rtpPort) + " RTP/AVP 0\r\n"
			"a=rtpmap:0 PCMU/8000\r\n";
		std::string raw =
			"INVITE sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=" + branch + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:" + fromExt + "@" + srcIp + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	std::shared_ptr<SipMessage> makeBusy(const std::string& fromExt, const std::string& toExt,
		const std::string& srcIp, const std::string& callId, const std::string& branch)
	{
		// A 486 response echoes the ORIGINAL request's From/To (RFC 3261): From
		// is still the caller, To is still the callee -- onBusy() reads
		// data->getToNumber() for the busy party (issue #256; it used to read
		// getFromNumber(), which named the caller instead).
		std::string raw =
			"SIP/2.0 486 Busy Here\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=" + branch + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>;tag=bt" + callId + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	// `toValue` is the FULL captured "To:" header value from the 200 OK
	// (e.g. "<sip:303@server>;tag=d7iFV4UhN"), not just the tag -- it already
	// carries the URI, so the caller must not also prepend one.
	std::shared_ptr<SipMessage> makeBye(const std::string& fromExt, const std::string& toValue,
		const std::string& srcIp, const std::string& callId)
	{
		std::string raw =
			"BYE sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKbye" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: " + toValue + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 BYE\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	std::string findSentTo(const SentList& sent, const sockaddr_in& addr, const std::string& needle)
	{
		for (auto it = sent.rbegin(); it != sent.rend(); ++it)
		{
			if (it->first.sin_addr.s_addr != addr.sin_addr.s_addr) continue;
			if (it->first.sin_port != addr.sin_port) continue;
			if (!it->second) continue;
			std::string raw = it->second->toString();
			if (raw.find(needle) != std::string::npos) return raw;
		}
		return {};
	}

	std::string extractHeaderLine(const std::string& raw, const std::string& name)
	{
		size_t pos = 0;
		while (pos < raw.size())
		{
			size_t eol = raw.find("\r\n", pos);
			if (eol == std::string::npos) eol = raw.size();
			std::string line = raw.substr(pos, eol - pos);
			if (line.size() > name.size() && line.compare(0, name.size(), name) == 0)
			{
				return line;
			}
			pos = eol + 2;
		}
		return {};
	}

	// A final response to `invite` (a request the PBX sent, as captured), the way the
	// phone that received it would answer: its Via/From/Call-ID/CSeq, To with a tag.
	std::shared_ptr<SipMessage> responseTo(const std::string& invite, const std::string& status,
		const std::string& toTag, const std::string& fromIp)
	{
		std::string out = "SIP/2.0 " + status + "\r\n";
		size_t pos = invite.find("\r\n") + 2;
		while (pos < invite.size())
		{
			size_t eol = invite.find("\r\n", pos);
			if (eol == std::string::npos || eol == pos) break;
			const std::string line = invite.substr(pos, eol - pos);
			if (line.rfind("Via:", 0) == 0 || line.rfind("From:", 0) == 0 ||
				line.rfind("Call-ID:", 0) == 0 || line.rfind("CSeq:", 0) == 0)
				out += line + "\r\n";
			else if (line.rfind("To:", 0) == 0)
				out += line + ";tag=" + toTag + "\r\n";
			pos = eol + 2;
		}
		out += "Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(out, addrFor(fromIp));
	}

	int countFinalsTo(const SentList& sent, const sockaddr_in& addr, const std::string& code, size_t from = 0)
	{
		int n = 0;
		for (size_t i = from; i < sent.size(); ++i)
		{
			const auto& [a, msg] = sent[i];
			if (!msg || a.sin_addr.s_addr != addr.sin_addr.s_addr || a.sin_port != addr.sin_port) continue;
			if (msg->toString().rfind("SIP/2.0 " + code, 0) == 0) ++n;
		}
		return n;
	}

	class FakeSink : public vmarchive::Sink
	{
	public:
		struct Call
		{
			vmarchive::QueuedRecording rec;
			std::vector<uint8_t> mulaw;
		};
		std::vector<Call> calls;

		void write(const vmarchive::QueuedRecording& rec, const uint8_t* mulaw) override
		{
			Call c;
			c.rec = rec;
			c.mulaw.assign(mulaw, mulaw + rec.length);
			calls.push_back(std::move(c));
		}
		int wipes = 0;
		void wipe() override { ++wipes; }
	};
}

// CFNA fallback: no explicit no-answer forward, voicemail enabled. The
// still-ringing callee must be CANCELed (the forked-dialog hazard) BEFORE
// the caller gets a local 200 OK.
TEST(VoicemailDivert, CfnaFallsBackToVoicemailAndCancelsTheRingingCallee)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.10");  // 301
	const sockaddr_in callerAddr = addrFor("192.168.40.20");  // 302

	handler.handle(makeRegister("301", "192.168.40.10", "reg-301-a"));
	handler.handle(makeRegister("302", "192.168.40.20", "reg-302-a"));
	handler.setVoicemail("301", true);

	const std::string callId = "vm-cfna-1";
	const std::string branch = "z9hG4bKvmcfna1";
	handler.handle(makeInvite("302", "301", "192.168.40.20", callId, branch));

	// The callee is a real registered extension, so the INVITE is relayed
	// (proxied) to it untouched -- confirms the divert hook's premise before
	// forcing the timeout. Search by Call-ID, not just "INVITE sip:301@" --
	// the register-beep sends its OWN INVITE to 301 on registration
	// (RegisterBeeper.cpp) that would otherwise false-positive the same needle.
	ASSERT_FALSE(findSentTo(sent, calleeAddr, "Call-ID: " + callId).empty());

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	std::string cancelToCallee = findSentTo(sent, calleeAddr, "CANCEL sip:");
	EXPECT_FALSE(cancelToCallee.empty())
		<< "the still-ringing callee must be CANCELed -- RFC 3261 S13.2.2.4 forked-dialog hazard";
	if (!cancelToCallee.empty())
	{
		EXPECT_NE(cancelToCallee.find("Call-ID: " + callId), std::string::npos) << cancelToCallee;
	}

	std::string okToCaller = findSentTo(sent, callerAddr, "SIP/2.0 200 OK");
	ASSERT_FALSE(okToCaller.empty()) << "the caller must be answered locally, not left hanging";
	EXPECT_NE(okToCaller.find("v=0"), std::string::npos) << "the 200 OK must carry an SDP answer";
	EXPECT_NE(extractHeaderLine(okToCaller, "To:").find("tag="), std::string::npos)
		<< "the 200 OK needs the board's own To-tag: " << okToCaller;
}

// Issue #1011 follow-up: a plain direct call (no forward, no voicemail) had no ring bound.
// Nothing armed its timer, so a caller that vanished left the callee ringing on a session
// that never ended. The sweep now CANCELs the callee and answers the caller 480.
TEST(VoicemailDivert, PlainDirectCallNoAnswerCancelsTheCalleeAndAnswersTheCaller)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.10");  // 301
	const sockaddr_in callerAddr = addrFor("192.168.40.20");  // 302

	handler.handle(makeRegister("301", "192.168.40.10", "reg-301-p"));
	handler.handle(makeRegister("302", "192.168.40.20", "reg-302-p"));

	const std::string callId = "plain-noanswer-1";
	handler.handle(makeInvite("302", "301", "192.168.40.20", callId, "z9hG4bKplain1"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	std::string cancelToCallee = findSentTo(sent, calleeAddr, "CANCEL sip:");
	EXPECT_NE(cancelToCallee.find("Call-ID: " + callId), std::string::npos)
		<< "the still-ringing callee must be CANCELed: " << cancelToCallee;
	EXPECT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 480").empty())
		<< "the caller must get a final response, not wait on a session that is gone";
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the no-answer session must be ended";
}

// The callee answers the CANCEL the plain no-answer sweep sent with 487. The session is
// already gone, so nothing may relay it to the caller (a second final after the 480),
// and the PBX must ACK it or the callee retransmits it until Timer H.
TEST(VoicemailDivert, PlainNoAnswerCalleeFinalIsAckedAndKeptFromTheCaller)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.12");  // 311
	const sockaddr_in callerAddr = addrFor("192.168.40.22");  // 312
	handler.handle(makeRegister("311", "192.168.40.12", "reg-311-p"));
	handler.handle(makeRegister("312", "192.168.40.22", "reg-312-p"));

	const std::string callId = "plain-noanswer-487";
	handler.handle(makeInvite("312", "311", "192.168.40.22", callId, "z9hG4bKplain487"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();
	ASSERT_FALSE(handler.getSession("Call-ID: " + callId).has_value());

	const size_t mark = sent.size();
	handler.handle(responseTo(inviteToCallee, "487 Request Terminated", "t311", "192.168.40.12"));

	EXPECT_EQ(countFinalsTo(sent, callerAddr, "487", mark), 0)
		<< "the callee's 487 answers our CANCEL; the caller already has its 480";
	bool acked = false;
	for (size_t i = mark; i < sent.size(); ++i)
	{
		const auto& [a, msg] = sent[i];
		if (!msg || a.sin_addr.s_addr != calleeAddr.sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("ACK ", 0) == 0 && raw.find("Call-ID: " + callId) != std::string::npos) acked = true;
	}
	EXPECT_TRUE(acked) << "the PBX must ACK the 487 to its own CANCELled INVITE (RFC 3261 s17.1.1.3)";
}

// #1024: a call forwarded unconditionally (CFU) rings the forward target on a leg of its
// own. That leg is bounded by the ring time too: with the caller gone, the target gets a
// CANCEL for this Call-ID, the caller gets a 480 and the session is released.
TEST(VoicemailDivert, ForwardedLegNoAnswerCancelsTheTargetAndAnswersTheCaller)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in targetAddr = addrFor("192.168.40.13");  // 322, the forward target
	const sockaddr_in callerAddr = addrFor("192.168.40.23");  // 323
	handler.handle(makeRegister("321", "192.168.40.14", "reg-321-f"));
	handler.handle(makeRegister("322", "192.168.40.13", "reg-322-f"));
	handler.handle(makeRegister("323", "192.168.40.23", "reg-323-f"));
	handler.setForward("321", "always", "322");

	const std::string callId = "cfu-noanswer-1024";
	handler.handle(makeInvite("323", "321", "192.168.40.23", callId, "z9hG4bKcfu1024"));
	const std::string inviteToTarget = findSentTo(sent, targetAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToTarget.empty()) << "the call must be forwarded to 322";
	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	EXPECT_TRUE(session.value()->hasRingTimer()) << "a forwarded leg must be bounded by the ring time";
	session.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string cancel = findSentTo(sent, targetAddr, "CANCEL sip:322@");
	EXPECT_NE(cancel.find("Call-ID: " + callId), std::string::npos)
		<< "the forward target must be CANCELed, not 321: " << cancel;
	EXPECT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 480").empty())
		<< "the caller must get a final response";
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the forwarded leg's session must be ended";
}

// #232 regression: a BYE against the locally-answered voicemail leg must
// actually be matched and torn down, not silently ignored the way 777/888
// legs were before setDialogHeaders() was added here.
TEST(VoicemailDivert, ByeAfterVoicemailAnswerIsHandledAndEndsTheCall)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.21");

	handler.handle(makeRegister("303", "192.168.40.11", "reg-303-b"));
	handler.handle(makeRegister("304", "192.168.40.21", "reg-304-b"));
	handler.setVoicemail("303", true);

	const std::string callId = "vm-cfna-bye";
	handler.handle(makeInvite("304", "303", "192.168.40.21", callId, "z9hG4bKvmbye"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	std::string okToCaller = findSentTo(sent, callerAddr, "SIP/2.0 200 OK");
	ASSERT_FALSE(okToCaller.empty());
	std::string toLine = extractHeaderLine(okToCaller, "To:");
	ASSERT_NE(toLine.find("tag="), std::string::npos) << toLine;

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the voicemail session must still be live, waiting for the caller to hang up";

	handler.handle(makeBye("304", toLine.substr(4), "192.168.40.21", callId));

	std::string okToBye = findSentTo(sent, callerAddr, "SIP/2.0 200 OK");
	EXPECT_NE(okToBye.find("CSeq: 2 BYE"), std::string::npos)
		<< "the BYE must be answered with its own 200 OK: " << okToBye;
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the session must be torn down once the depositor hangs up -- this is the #232 class "
		   "of bug (777/888 legs never matching a BYE) that setDialogHeaders() exists to avoid";
}

// Explicit forward wins over the voicemail fallback -- deciding this once at
// arm time (the sentinel), not re-derived at sweep time, is what makes this
// deterministic regardless of when the timer actually fires.
TEST(VoicemailDivert, ExplicitCfnaTargetWinsOverVoicemailFallback)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("305", "192.168.40.12", "reg-305-c"));
	handler.handle(makeRegister("306", "192.168.40.22", "reg-306-c"));
	handler.handle(makeRegister("307", "192.168.40.13", "reg-307-c"));
	handler.setVoicemail("305", true);
	handler.setForward("305", "noanswer", "307");

	const std::string callId = "vm-cfna-explicit";
	handler.handle(makeInvite("306", "305", "192.168.40.22", callId, "z9hG4bKvmexplicit"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	EXPECT_FALSE(findSentTo(sent, addrFor("192.168.40.13"), "INVITE sip:307@").empty())
		<< "an explicit CFNA target must still be used, not overridden by the voicemail fallback";
}

// Issue #1011: a CFNA to a REGISTERED target must CANCEL the still-ringing callee.
// `dest` is null on the plain INVITE path, so the old `if (dest)` CANCEL never ran:
// the callee kept ringing after the call was forwarded, and answering it gave the
// caller a second 2xx for one INVITE (RFC 3261 S13.2.2.4).
TEST(VoicemailDivert, CfnaToRegisteredTargetCancelsTheRingingCallee)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.17");
	handler.handle(makeRegister("340", "192.168.40.17", "reg-340-f"));
	handler.handle(makeRegister("341", "192.168.40.27", "reg-341-f"));
	handler.handle(makeRegister("342", "192.168.40.18", "reg-342-f"));
	handler.setForward("340", "noanswer", "342");

	const std::string callId = "cfna-cancel-1011";
	handler.handle(makeInvite("341", "340", "192.168.40.27", callId, "z9hG4bKcfna1011"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	ASSERT_FALSE(findSentTo(sent, addrFor("192.168.40.18"), "INVITE sip:342@").empty())
		<< "precondition: the call was forwarded to the registered target";
	int cancels = 0;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg || addr.sin_addr.s_addr != calleeAddr.sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("CANCEL ", 0) == 0 && raw.find("Call-ID: " + callId) != std::string::npos) ++cancels;
	}
	EXPECT_EQ(cancels, 1) << "the original callee must be CANCELled once, not left ringing";
}

// #1011: the cancelled callee answers our CANCEL with 487. That 487 belongs to the
// leg we abandoned, not to the forwarded call: relayed, it ended every CFNA forward
// with 487 on .195. It must be ACKed by the PBX and kept from the caller, and the
// forward to the target must still stand.
TEST(VoicemailDivert, TheCancelledCalleesFinalIsAbsorbedAndTheForwardStands)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.19");
	const sockaddr_in callerAddr = addrFor("192.168.40.29");
	handler.handle(makeRegister("350", "192.168.40.19", "reg-350-g"));
	handler.handle(makeRegister("351", "192.168.40.29", "reg-351-g"));
	handler.handle(makeRegister("352", "192.168.40.39", "reg-352-g"));
	handler.setForward("350", "noanswer", "352");

	const std::string callId = "cfna-487-1011";
	handler.handle(makeInvite("351", "350", "192.168.40.29", callId, "z9hG4bKcfna487"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();
	ASSERT_FALSE(findSentTo(sent, addrFor("192.168.40.39"), "INVITE sip:352@").empty());

	const size_t mark = sent.size();
	handler.handle(responseTo(inviteToCallee, "487 Request Terminated", "t350", "192.168.40.19"));

	EXPECT_EQ(countFinalsTo(sent, callerAddr, "487", mark), 0)
		<< "the abandoned leg's 487 must not reach the caller";
	bool acked = false;
	for (size_t i = mark; i < sent.size(); ++i)
	{
		const auto& [a, msg] = sent[i];
		if (!msg || a.sin_addr.s_addr != calleeAddr.sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("ACK ", 0) == 0 && raw.find("Call-ID: " + callId) != std::string::npos) acked = true;
	}
	EXPECT_TRUE(acked) << "the PBX must ACK the 487 to its own CANCELled INVITE (RFC 3261 s17.1.1.3)";
	EXPECT_TRUE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the forwarded call to 352 must still stand";
}

// The other side of the same rule: the forward TARGET's own 487 (the caller hung up
// while it rang) is a real final for the caller and must still reach it.
TEST(VoicemailDivert, TheForwardTargetsOwnFinalStillReachesTheCaller)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.28");
	const sockaddr_in targetAddr = addrFor("192.168.40.38");
	handler.handle(makeRegister("360", "192.168.40.14", "reg-360-h"));
	handler.handle(makeRegister("361", "192.168.40.28", "reg-361-h"));
	handler.handle(makeRegister("362", "192.168.40.38", "reg-362-h"));
	handler.setForward("360", "noanswer", "362");

	const std::string callId = "cfna-target-487";
	handler.handle(makeInvite("361", "360", "192.168.40.28", callId, "z9hG4bKcfnatgt"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();
	const std::string inviteToTarget = findSentTo(sent, targetAddr, "INVITE sip:362@");
	ASSERT_FALSE(inviteToTarget.empty());

	const size_t mark = sent.size();
	handler.handle(responseTo(inviteToTarget, "487 Request Terminated", "t362", "192.168.40.38"));
	EXPECT_EQ(countFinalsTo(sent, callerAddr, "487", mark), 1)
		<< "the target's own 487 is the caller's final and must be relayed";
}

// The voicemail branch has CANCELled the callee since #246: its 487 arrives after the
// caller already has the voicemail leg's 200 and must not reach the caller either.
TEST(VoicemailDivert, TheCancelledCalleesFinalNeverFollowsTheVoicemailAnswer)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.40.15");
	const sockaddr_in callerAddr = addrFor("192.168.40.25");
	handler.handle(makeRegister("370", "192.168.40.15", "reg-370-i"));
	handler.handle(makeRegister("371", "192.168.40.25", "reg-371-i"));
	handler.setVoicemail("370", true);

	const std::string callId = "vm-487-1011";
	handler.handle(makeInvite("371", "370", "192.168.40.25", callId, "z9hG4bKvm487"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	const size_t beforeTick = sent.size();
	handler.tick();
	ASSERT_EQ(countFinalsTo(sent, callerAddr, "200", beforeTick), 1) << "precondition: voicemail answered the caller";

	const size_t mark = sent.size();
	handler.handle(responseTo(inviteToCallee, "487 Request Terminated", "t370", "192.168.40.15"));
	EXPECT_EQ(countFinalsTo(sent, callerAddr, "487", mark), 0)
		<< "a 487 after the caller's 200 would be a second final on one INVITE";
}

// Issue #716: an explicit CFNA target that is not registered. redirectInvite()
// sends nothing and returns false; the caller must still get a final response
// and the still-ringing callee must be CANCELled.
TEST(VoicemailDivert, CfnaToUnregisteredTargetAnswersCallerAndCancelsCallee)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.26");
	const sockaddr_in calleeAddr = addrFor("192.168.40.16");

	handler.handle(makeRegister("330", "192.168.40.16", "reg-330-e"));
	handler.handle(makeRegister("331", "192.168.40.26", "reg-331-e"));
	handler.setForward("330", "noanswer", "332");   // 332 never registers

	const std::string callId = "cfna-unreg-1";
	handler.handle(makeInvite("331", "330", "192.168.40.26", callId, "z9hG4bKcfnaunreg"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	sent.clear();
	handler.tick();

	EXPECT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 480").empty())
		<< "the caller must get a final response when the CFNA target is unregistered";
	EXPECT_FALSE(findSentTo(sent, calleeAddr, "CANCEL sip:330@").empty())
		<< "the ringing callee must be CANCELled, not left ringing";
}

// CFB fallback: the callee already sent a final 486, so there is nothing
// ringing left to CANCEL -- unlike CFNA, this path answers straight away.
TEST(VoicemailDivert, CfbFallsBackToVoicemailWithNoCancelNeeded)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.23");

	handler.handle(makeRegister("308", "192.168.40.14", "reg-308-d"));
	handler.handle(makeRegister("309", "192.168.40.23", "reg-309-d"));
	handler.setVoicemail("308", true);

	const std::string callId = "vm-cfb-1";
	const std::string branch = "z9hG4bKvmcfb1";
	handler.handle(makeInvite("309", "308", "192.168.40.23", callId, branch));
	handler.handle(makeBusy("309", "308", "192.168.40.14", callId, branch));

	std::string okToCaller = findSentTo(sent, callerAddr, "SIP/2.0 200 OK");
	ASSERT_FALSE(okToCaller.empty()) << "busy must fall back to voicemail, not fail the call";
	EXPECT_NE(okToCaller.find("v=0"), std::string::npos);

	EXPECT_TRUE(findSentTo(sent, callerAddr, "SIP/2.0 486").empty())
		<< "the caller must never see the bare 486 once voicemail is enabled";
}

TEST(VoicemailDivert, PcmaOnlyCallerFallingBackToVoicemailGets488NotASilentRecording)
{
	// Issue #304: onCallerRtp() below the RTP receiver is fed raw mu-law bytes
	// -- RtpReceiver.cpp only recognizes PAYLOAD_TYPE_PCMU as audio, so a
	// PCMA-only caller's deposit would record as silence rather than fail
	// loudly. answerVoicemailDeposit() uses the RETAINED original INVITE, so
	// the PCMA-only offer has to be on THAT invite, not on the busy response.
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.24");

	handler.handle(makeRegister("318", "192.168.40.15", "reg-318-d"));
	handler.handle(makeRegister("319", "192.168.40.24", "reg-319-d"));
	handler.setVoicemail("318", true);
	sent.clear();   // else findSentTo's reverse scan matches 319's own REGISTER 200 OK

	const std::string callId = "vm-cfb-pcma";
	const std::string branch = "z9hG4bKvmcfbpcma";
	std::string body =
		"v=0\r\n"
		"o=- 0 0 IN IP4 192.168.40.24\r\n"
		"s=-\r\n"
		"c=IN IP4 192.168.40.24\r\n"
		"t=0 0\r\n"
		"m=audio 10000 RTP/AVP 8\r\n"
		"a=rtpmap:8 PCMA/8000\r\n";
	std::string raw =
		"INVITE sip:318@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.40.24:5060;branch=" + branch + "\r\n"
		"From: <sip:319@server>;tag=ft" + callId + "\r\n"
		"To: <sip:318@server>\r\n"
		"Call-ID: " + callId + "\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Contact: <sip:319@192.168.40.24:5060>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
	handler.handle(RequestsHandler::getMessageFromPool(raw, callerAddr));
	handler.handle(makeBusy("319", "318", "192.168.40.15", callId, branch));

	std::string okToCaller = findSentTo(sent, callerAddr, "SIP/2.0 200 OK");
	EXPECT_TRUE(okToCaller.empty())
		<< "a PCMA-only caller must not be answered into a deposit it can't be recorded from";
	EXPECT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 488").empty())
		<< "PCMA-only fallback to voicemail should be refused with 488";
}

// Neither an explicit CFB target nor voicemail configured: the existing,
// unmodified behaviour (the bare 486 reaches the caller) must be unchanged.
TEST(VoicemailDivert, NoForwardNoVoicemailStillFailsPlainly)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.40.24");

	handler.handle(makeRegister("310", "192.168.40.15", "reg-310-e"));
	handler.handle(makeRegister("311", "192.168.40.24", "reg-311-e"));

	const std::string callId = "vm-none-1";
	const std::string branch = "z9hG4bKvmnone1";
	handler.handle(makeInvite("311", "310", "192.168.40.24", callId, branch));
	handler.handle(makeBusy("311", "310", "192.168.40.15", callId, branch));

	EXPECT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 486").empty())
		<< "with no forward configured and voicemail off, the caller must still see 486";
}

// Found in review: the free-slot scan used to key off VoicemailLeg's own
// state, which this slice never advances past Idle (startRecording() isn't
// wired yet), so every deposit picked slot 0 regardless of how many were
// already active. Two genuinely concurrent deposits must land on two
// distinct legs, and a third (with POCKETDIAL_MAX_VOICEMAIL_LEGS == 2) must
// be refused rather than clobber an active one.
TEST(VoicemailDivert, TwoConcurrentDepositsUseDistinctSlotsAndAThirdIsRefused)
{
	SentList sent;
	RequestsHandler handler("192.168.41.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in caller1Addr = addrFor("192.168.41.21");
	const sockaddr_in caller2Addr = addrFor("192.168.41.22");
	const sockaddr_in caller3Addr = addrFor("192.168.41.23");

	handler.handle(makeRegister("401", "192.168.41.11", "reg-401"));
	handler.handle(makeRegister("402", "192.168.41.12", "reg-402"));
	handler.handle(makeRegister("403", "192.168.41.13", "reg-403"));
	handler.handle(makeRegister("411", "192.168.41.21", "reg-411"));
	handler.handle(makeRegister("412", "192.168.41.22", "reg-412"));
	handler.handle(makeRegister("413", "192.168.41.23", "reg-413"));
	handler.setVoicemail("401", true);
	handler.setVoicemail("402", true);
	handler.setVoicemail("403", true);

	handler.handle(makeInvite("411", "401", "192.168.41.21", "vm-slot-1", "z9hG4bKvmslot1"));
	handler.handle(makeBusy("411", "401", "192.168.41.11", "vm-slot-1", "z9hG4bKvmslot1"));
	handler.handle(makeInvite("412", "402", "192.168.41.22", "vm-slot-2", "z9hG4bKvmslot2"));
	handler.handle(makeBusy("412", "402", "192.168.41.12", "vm-slot-2", "z9hG4bKvmslot2"));

	EXPECT_NE(findSentTo(sent, caller1Addr, "SIP/2.0 200 OK").find("v=0"), std::string::npos)
		<< "first deposit must be answered locally";
	EXPECT_NE(findSentTo(sent, caller2Addr, "SIP/2.0 200 OK").find("v=0"), std::string::npos)
		<< "second, CONCURRENT deposit must land on the OTHER slot, not be refused or "
		   "silently drop the first leg's still-active RTP receiver";

	// A third deposit, with both legs still active, must be refused rather
	// than corrupt whichever slot the scan mistakenly thinks is free.
	handler.handle(makeInvite("413", "403", "192.168.41.23", "vm-slot-3", "z9hG4bKvmslot3"));
	handler.handle(makeBusy("413", "403", "192.168.41.13", "vm-slot-3", "z9hG4bKvmslot3"));

	EXPECT_FALSE(findSentTo(sent, caller3Addr, "Call-ID: vm-slot-3").empty())
		<< "the third deposit's own transaction must at least be answered somehow";
	std::string thirdResponse = findSentTo(sent, caller3Addr, "Call-ID: vm-slot-3");
	EXPECT_NE(thirdResponse.find("486"), std::string::npos)
		<< "every leg busy must refuse the third deposit with 486, not fail some other way -- "
		   "got: " << thirdResponse;
	EXPECT_EQ(thirdResponse.find("v=0"), std::string::npos)
		<< "the third deposit must not be silently answered with SDP on top of an active leg -- "
		   "got: " << thirdResponse;
}

// Found in review: releaseVoicemailLeg() used to be called only from onBye(),
// so any OTHER teardown path reaching endCall() (session-timer expiry,
// forceDisconnect/admin hangup, the orphan sweep) left the RTP receiver/
// sender running and the slot claimed forever. Proven black-box: fill both
// legs, forceDisconnect one of them, then confirm a THIRD deposit can still
// be answered -- which is only possible if the slot actually came back.
TEST(VoicemailDivert, EndCallViaNonByePathReleasesTheVoicemailLegSlot)
{
	SentList sent;
	RequestsHandler handler("192.168.42.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in caller3Addr = addrFor("192.168.42.23");

	handler.handle(makeRegister("501", "192.168.42.11", "reg-501"));
	handler.handle(makeRegister("502", "192.168.42.12", "reg-502"));
	handler.handle(makeRegister("503", "192.168.42.13", "reg-503"));
	handler.handle(makeRegister("511", "192.168.42.21", "reg-511"));
	handler.handle(makeRegister("512", "192.168.42.22", "reg-512"));
	handler.handle(makeRegister("513", "192.168.42.23", "reg-513"));
	handler.setVoicemail("501", true);
	handler.setVoicemail("502", true);
	handler.setVoicemail("503", true);

	handler.handle(makeInvite("511", "501", "192.168.42.21", "vm-fd-1", "z9hG4bKvmfd1"));
	handler.handle(makeBusy("511", "501", "192.168.42.11", "vm-fd-1", "z9hG4bKvmfd1"));
	handler.handle(makeInvite("512", "502", "192.168.42.22", "vm-fd-2", "z9hG4bKvmfd2"));
	handler.handle(makeBusy("512", "502", "192.168.42.12", "vm-fd-2", "z9hG4bKvmfd2"));

	ASSERT_TRUE(handler.getSession("Call-ID: vm-fd-1").has_value());
	ASSERT_TRUE(handler.getSession("Call-ID: vm-fd-2").has_value());

	// Tear down the first depositor by a path OTHER than its own BYE --
	// forceDisconnect() is what /api/kill uses, and it reaches endCall() the
	// same way session-timer expiry and the orphan sweep do.
	handler.forceDisconnect("511");
	EXPECT_FALSE(handler.getSession("Call-ID: vm-fd-1").has_value())
		<< "forceDisconnect must actually tear the voicemail session down";

	// A third deposit only succeeds if slot 1's RTP receiver/sender were
	// actually stopped -- otherwise this hits the same single-stream-cap
	// failure the leaked slot would cause.
	handler.handle(makeInvite("513", "503", "192.168.42.23", "vm-fd-3", "z9hG4bKvmfd3"));
	handler.handle(makeBusy("513", "503", "192.168.42.13", "vm-fd-3", "z9hG4bKvmfd3"));

	EXPECT_NE(findSentTo(sent, caller3Addr, "SIP/2.0 200 OK").find("v=0"), std::string::npos)
		<< "the slot forceDisconnect freed must be reusable by a new deposit";
}

// End-to-end: deposit, caller audio actually recorded (injected via the
// dispatchDtmf()-style test seam, since RtpReceiver::start() is a no-op stub
// on host), BYE, and the finished message reaches the flush queue with the
// right identity and the exact bytes recorded -- not just "some 200 OK went
// out", but the whole record -> finalize -> stage -> queue pipeline.
TEST(VoicemailDivert, RecordedAudioReachesTheFlushQueueAfterBye)
{
	SentList sent;
	RequestsHandler handler("192.168.43.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("601", "192.168.43.11", "reg-601"));
	handler.handle(makeRegister("611", "192.168.43.21", "reg-611"));
	handler.setVoicemail("601", true);

	const std::string callId = "vm-audio-1";
	const std::string branch = "z9hG4bKvmaudio1";
	handler.handle(makeInvite("611", "601", "192.168.43.21", callId, branch));
	handler.handle(makeBusy("611", "601", "192.168.43.11", callId, branch));

	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	const int slot = session.value()->getVoicemailLegSlot();
	ASSERT_GE(slot, 0);

	const uint8_t frame1[] = {10, 20, 30, 40};
	const uint8_t frame2[] = {50, 60};
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slot, frame1, sizeof(frame1)));
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slot, frame2, sizeof(frame2)));

	// forceDisconnect rather than a real BYE: ByeAfterVoicemail... already
	// pins the exact-dialog-tag-matching requirement for a real BYE, and
	// endCall()'s voicemail safety net fires on ANY teardown reaching it --
	// this test's interest is the flush pipeline, not dialog matching.
	handler.forceDisconnect("611");

	FakeSink sink;
	handler.drainVoicemailFlush(sink);

	ASSERT_EQ(sink.calls.size(), 1u);
	EXPECT_STREQ(sink.calls[0].rec.extension, "601");
	// VoicemailLeg::callId() stores whatever SipMessage::getCallID() returns
	// verbatim -- the FULL "Call-ID: <value>" header line, same convention
	// _sessions' map key and every getSession() caller in this file already
	// account for, not just the bare value.
	EXPECT_STREQ(sink.calls[0].rec.callId, ("Call-ID: " + callId).c_str());
	EXPECT_EQ(sink.calls[0].rec.length, 6u);
	EXPECT_EQ(sink.calls[0].mulaw, std::vector<uint8_t>({10, 20, 30, 40, 50, 60}));
}

// #450: both reset doors raise resetguard, then wipe the SD voicemail archive,
// and the board runs on until its restart: at least a second, and the whole of
// a 911 call that holds it (#652). A message finished in that window must not
// be written to the card after the wipe, and its staging slot must still come
// free, so a held restart does not cost the board its voicemail legs.
TEST(VoicemailDivert, AMessageLeftAfterAFactoryResetWipeNeverReachesTheCard)
{
	struct ClearGuard { ~ClearGuard() { resetguard::resetForTest(); } } clearGuard;   // also on a failed ASSERT
	FakeSink sink;
	SentList sent;
	RequestsHandler handler("192.168.44.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.setVoicemailSinkForTest(&sink);

	handler.handle(makeRegister("621", "192.168.44.11", "reg-621"));
	handler.handle(makeRegister("622", "192.168.44.12", "reg-622"));
	handler.handle(makeRegister("631", "192.168.44.21", "reg-631"));
	handler.handle(makeRegister("632", "192.168.44.22", "reg-632"));
	handler.handle(makeRegister("633", "192.168.44.23", "reg-633"));   // forceDisconnect releases 631/632's registrations
	handler.handle(makeRegister("634", "192.168.44.24", "reg-634"));
	handler.setVoicemail("621", true);
	handler.setVoicemail("622", true);

	// Two deposits in progress, one on each voicemail leg.
	handler.handle(makeInvite("631", "621", "192.168.44.21", "vm-rst-1", "z9hG4bKvmrst1"));
	handler.handle(makeBusy("631", "621", "192.168.44.11", "vm-rst-1", "z9hG4bKvmrst1"));
	handler.handle(makeInvite("632", "622", "192.168.44.22", "vm-rst-2", "z9hG4bKvmrst2"));
	handler.handle(makeBusy("632", "622", "192.168.44.12", "vm-rst-2", "z9hG4bKvmrst2"));
	auto s1 = handler.getSession("Call-ID: vm-rst-1");
	auto s2 = handler.getSession("Call-ID: vm-rst-2");
	ASSERT_TRUE(s1.has_value() && s2.has_value());
	const int slot1 = s1.value()->getVoicemailLegSlot();
	const int slot2 = s2.value()->getVoicemailLegSlot();
	ASSERT_GE(slot1, 0);
	ASSERT_GE(slot2, 0);

	resetguard::begin();          // what both doors do first ...
	handler.wipeAllVoicemail();   // ... then the SD voicemail wipe
	ASSERT_EQ(sink.wipes, 1);

	const uint8_t frame[] = {1, 2, 3, 4};
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slot1, frame, sizeof(frame)));
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slot2, frame, sizeof(frame)));
	handler.forceDisconnect("631");
	handler.forceDisconnect("632");
	ASSERT_EQ(handler.voicemailFlushQueueDepthForTest(), 2u) << "precondition: both messages were queued";

	handler.drainVoicemailFlush(sink);
	EXPECT_TRUE(sink.calls.empty()) << "a voicemail reached the card after the factory-reset wipe";
	EXPECT_EQ(handler.voicemailFlushQueueDepthForTest(), 0u);

	// Both staging slots are free again: two new deposits are both answered.
	sent.clear();
	handler.handle(makeInvite("633", "621", "192.168.44.23", "vm-rst-3", "z9hG4bKvmrst3"));
	handler.handle(makeBusy("633", "621", "192.168.44.11", "vm-rst-3", "z9hG4bKvmrst3"));
	handler.handle(makeInvite("634", "622", "192.168.44.24", "vm-rst-4", "z9hG4bKvmrst4"));
	handler.handle(makeBusy("634", "622", "192.168.44.12", "vm-rst-4", "z9hG4bKvmrst4"));
	EXPECT_NE(findSentTo(sent, addrFor("192.168.44.23"), "SIP/2.0 200 OK").find("v=0"), std::string::npos)
		<< "a dropped message left its staging slot busy";
	EXPECT_NE(findSentTo(sent, addrFor("192.168.44.24"), "SIP/2.0 200 OK").find("v=0"), std::string::npos)
		<< "a dropped message left its staging slot busy";
	handler.setVoicemailSinkForTest(nullptr);
}

// A caller who hangs up without saying anything must not produce a flushed
// message at all -- enqueueVoicemailFlush() drops a zero-length recording.
TEST(VoicemailDivert, HangingUpWithNoAudioProducesNoFlushedMessage)
{
	SentList sent;
	RequestsHandler handler("192.168.44.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("602", "192.168.44.11", "reg-602"));
	handler.handle(makeRegister("612", "192.168.44.21", "reg-612"));
	handler.setVoicemail("602", true);

	const std::string callId = "vm-empty-1";
	const std::string branch = "z9hG4bKvmempty1";
	handler.handle(makeInvite("612", "602", "192.168.44.21", callId, branch));
	handler.handle(makeBusy("612", "602", "192.168.44.11", callId, branch));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());

	handler.forceDisconnect("612");

	FakeSink sink;
	handler.drainVoicemailFlush(sink);
	EXPECT_TRUE(sink.calls.empty())
		<< "nobody said anything -- nothing should reach the flush queue";
}

// With a greeting loaded, a deposit must play it BEFORE recording -- not
// record immediately (dead silence to the caller, the pre-greeting
// behavior). tick() is what advances Playing -> PlaybackDone -> Recording;
// nothing else polls playbackDone().
TEST(VoicemailDivert, DepositPlaysGreetingBeforeRecordingWhenOneIsLoaded)
{
	SentList sent;
	RequestsHandler handler("192.168.45.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const uint8_t greeting[] = {77, 78, 79};
	handler.setVoicemailGreetingForTest(greeting, sizeof(greeting));

	handler.handle(makeRegister("801", "192.168.45.11", "reg-701"));
	handler.handle(makeRegister("811", "192.168.45.21", "reg-711"));
	handler.setVoicemail("801", true);

	const std::string callId = "vm-greet-1";
	const std::string branch = "z9hG4bKvmgreet1";
	handler.handle(makeInvite("811", "801", "192.168.45.21", callId, branch));
	handler.handle(makeBusy("811", "801", "192.168.45.11", callId, branch));

	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	const int slot = session.value()->getVoicemailLegSlot();
	ASSERT_GE(slot, 0);

	// Immediately after answer: playing the greeting, NOT recording yet. Feed
	// audio now and it must be silently dropped (leg is Playing, not
	// Recording) -- proves the greeting-first ordering, not just that a
	// greeting CAN play.
	const uint8_t earlyAudio[] = {1, 2, 3};
	EXPECT_FALSE(handler.feedVoicemailAudioForTest(slot, earlyAudio, sizeof(earlyAudio)))
		<< "must still be playing the greeting, not recording, right after answer";

	// RtpSender is REAL on a WSL/Linux host build (#82's Linux media path:
	// an actual std::thread pacer, not a stub) and starts pulling frames
	// from this leg via fillTx() on its own schedule the instant
	// answerVoicemailDeposit() calls _vmRtpSenders[slot].start() -- often
	// before this test's own thread reaches its next line. Asserting that
	// THIS thread's own readVoicemailPlaybackForTest() call is the one that
	// drains the clip is a race this test lost ~20% of the time. The exact
	// bytes a clip delivers are already unit-tested with no threading
	// involved (VoicemailLeg.StartPlayingFillsFromClipSequentially,
	// PlaybackIsOneShotNotALoop); this test's job is proving the
	// greeting-before-recording ORDERING, so poll for PlaybackDone instead
	// of racing the sender thread for the first fillTx() call.
	//
	// Found in review (Fable-Low): on the MSVC host stub (RtpSender's plain
	// `#else` branch), no sender thread exists at all -- the provider is
	// stored and never called, so nothing would ever drain the clip and
	// this loop would spin to its budget and fail deterministically on that
	// build. Draining a frame ourselves each iteration (ignoring the
	// return) makes this correct on BOTH builds: on Linux whichever thread
	// wins drains it, on the stub this call is the only drain there is
	// either way -- the assertion is "reached PlaybackDone", never "my
	// read won the race".
	bool reachedPlaybackDone = false;
	for (int i = 0; i < 1000; ++i)
	{
		if (handler.voicemailLegStateForTest(slot) == VoicemailLeg::State::PlaybackDone)
		{
			reachedPlaybackDone = true;
			break;
		}
		uint8_t discard[3];
		handler.readVoicemailPlaybackForTest(slot, discard, sizeof(discard));
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	ASSERT_TRUE(reachedPlaybackDone) << "greeting never finished playing within 1s";

	// The greeting is now fully delivered -> PlaybackDone. tick() is the
	// only thing that advances this to Recording.
	handler.tick();

	const uint8_t frame[] = {10, 20};
	EXPECT_TRUE(handler.feedVoicemailAudioForTest(slot, frame, sizeof(frame)))
		<< "tick() must have advanced the leg to Recording once the greeting finished";

	handler.forceDisconnect("811");
	FakeSink sink;
	handler.drainVoicemailFlush(sink);
	ASSERT_EQ(sink.calls.size(), 1u);
	EXPECT_EQ(sink.calls[0].mulaw, std::vector<uint8_t>({10, 20}))
		<< "only the post-greeting audio should have been recorded";
}

// #1112: the sweep ignored startRecording()'s answer. On a failure the leg stayed
// PlaybackDone and was tried again every tick, the caller talking to nobody, until
// the wall-clock deadline. The call now ends on the tick that finds out.
TEST(VoicemailDivert, ARecordingThatCannotStartEndsTheCallInsteadOfRetrying)
{
	SentList sent;
	RequestsHandler handler("192.168.45.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const uint8_t greeting[] = {77, 78, 79};
	handler.setVoicemailGreetingForTest(greeting, sizeof(greeting));
	handler.handle(makeRegister("801", "192.168.45.11", "reg-701"));
	handler.handle(makeRegister("811", "192.168.45.21", "reg-711"));
	handler.setVoicemail("801", true);

	const std::string callId = "vm-norec-1112";
	const std::string branch = "z9hG4bKvmnorec1112";
	handler.handle(makeInvite("811", "801", "192.168.45.21", callId, branch));
	handler.handle(makeBusy("811", "801", "192.168.45.11", callId, branch));
	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	const int slot = session.value()->getVoicemailLegSlot();
	ASSERT_GE(slot, 0);

	// Drained here or by the sender thread, whichever wins (see the test above).
	for (int i = 0; i < 1000 &&
		handler.voicemailLegStateForTest(slot) != VoicemailLeg::State::PlaybackDone; ++i)
	{
		uint8_t discard[3];
		handler.readVoicemailPlaybackForTest(slot, discard, sizeof(discard));
		std::this_thread::sleep_for(std::chrono::milliseconds(1));
	}
	ASSERT_EQ(handler.voicemailLegStateForTest(slot), VoicemailLeg::State::PlaybackDone);

	std::free(handler.takeVoicemailRecordBufForTest(slot));
	sent.clear();
	testing::internal::CaptureStderr();
	handler.sweepVoicemailLegsForTest();
	const std::string log = testing::internal::GetCapturedStderr();

	EXPECT_NE(log.find("Voicemail: recording could not start for 801, ending the call"),
		std::string::npos) << log;
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
	EXPECT_EQ(handler.voicemailLegStateForTest(slot), VoicemailLeg::State::Idle) << "the leg is free again";
	int byes = 0;
	for (const auto& [addr, msg] : sent)
	{
		if (msg && addr.sin_addr.s_addr == addrFor("192.168.45.21").sin_addr.s_addr &&
			msg->toString().rfind("BYE ", 0) == 0) ++byes;
	}
	EXPECT_EQ(byes, 1) << "the caller is told once";
}

// Regression: with no greeting loaded (the default, and every other test in
// this file), a deposit must still record immediately -- the behavior every
// earlier test already relies on, pinned explicitly here.
TEST(VoicemailDivert, DepositRecordsImmediatelyWithNoGreetingLoaded)
{
	SentList sent;
	RequestsHandler handler("192.168.45.2", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("802", "192.168.45.12", "reg-702"));
	handler.handle(makeRegister("812", "192.168.45.22", "reg-712"));
	handler.setVoicemail("802", true);

	const std::string callId = "vm-nogreet-1";
	const std::string branch = "z9hG4bKvmnogreet1";
	handler.handle(makeInvite("812", "802", "192.168.45.22", callId, branch));
	handler.handle(makeBusy("812", "802", "192.168.45.12", callId, branch));

	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	const int slot = session.value()->getVoicemailLegSlot();
	ASSERT_GE(slot, 0);

	const uint8_t frame[] = {5, 6, 7};
	EXPECT_TRUE(handler.feedVoicemailAudioForTest(slot, frame, sizeof(frame)))
		<< "no greeting loaded -- must record from the start, no tick() needed";
}

// Wall-clock safety net: a session whose voicemail deadline has passed must
// be BYEd and torn down even if onCallerRtp()'s byte-cap was never hit (a
// caller whose audio silently stopped arriving).
TEST(VoicemailDivert, ExpiredVoicemailDeadlineByesAndTearsDownTheSession)
{
	SentList sent;
	RequestsHandler handler("192.168.45.3", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.45.23");

	handler.handle(makeRegister("803", "192.168.45.13", "reg-703"));
	handler.handle(makeRegister("813", "192.168.45.23", "reg-713"));
	handler.setVoicemail("803", true);

	const std::string callId = "vm-deadline-1";
	const std::string branch = "z9hG4bKvmdeadline1";
	handler.handle(makeInvite("813", "803", "192.168.45.23", callId, branch));
	handler.handle(makeBusy("813", "803", "192.168.45.13", callId, branch));

	auto session = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	session.value()->armVoicemailDeadline(std::chrono::steady_clock::now() - std::chrono::seconds(1));

	handler.tick();

	EXPECT_FALSE(findSentTo(sent, callerAddr, "BYE sip:").empty())
		<< "an expired voicemail deadline must BYE the caller, not just silently drop the session";
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
}

// Found in review (Fable-Low, during the retrieval slice's design pass): a
// slot whose deposit just hung up looks RTP-free immediately, but its
// staging buffer may still be mid-fwrite on the (not-yet-run, in a host
// test) writer task. Before the fix this test pins, a THIRD deposit could
// have reused either slot and corrupted the FIRST message still awaiting
// its flush. Assumes POCKETDIAL_MAX_VOICEMAIL_LEGS == 2 (current default).
TEST(VoicemailDivert, ASecondSlotWithAPendingFlushCannotBeReusedByAThirdDeposit)
{
	SentList sent;
	RequestsHandler handler("192.168.46.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("801", "192.168.46.11", "reg-fa1"));
	handler.handle(makeRegister("811", "192.168.46.21", "reg-fa2"));
	handler.handle(makeRegister("802", "192.168.46.12", "reg-fb1"));
	handler.handle(makeRegister("812", "192.168.46.22", "reg-fb2"));
	handler.handle(makeRegister("803", "192.168.46.13", "reg-fc1"));
	handler.handle(makeRegister("813", "192.168.46.23", "reg-fc2"));
	handler.setVoicemail("801", true);
	handler.setVoicemail("802", true);
	handler.setVoicemail("803", true);

	// Deposit A: 811 -> 801.
	handler.handle(makeInvite("811", "801", "192.168.46.21", "vm-flush-a", "z9hG4bKvmfa"));
	handler.handle(makeBusy("811", "801", "192.168.46.11", "vm-flush-a", "z9hG4bKvmfa"));
	auto sessA = handler.getSession("Call-ID: vm-flush-a");
	ASSERT_TRUE(sessA.has_value());
	const int slotA = sessA.value()->getVoicemailLegSlot();
	ASSERT_GE(slotA, 0);
	const uint8_t audioA[] = {1, 2, 3};
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slotA, audioA, sizeof(audioA)));
	handler.forceDisconnect("811");   // queues A's flush, marks slot A busy

	// Deposit B: 812 -> 802 -- must land on the OTHER slot, since A's is
	// still awaiting its flush.
	handler.handle(makeInvite("812", "802", "192.168.46.22", "vm-flush-b", "z9hG4bKvmfb"));
	handler.handle(makeBusy("812", "802", "192.168.46.12", "vm-flush-b", "z9hG4bKvmfb"));
	auto sessB = handler.getSession("Call-ID: vm-flush-b");
	ASSERT_TRUE(sessB.has_value());
	const int slotB = sessB.value()->getVoicemailLegSlot();
	ASSERT_GE(slotB, 0);
	ASSERT_NE(slotB, slotA) << "slot A's flush is still pending, must not be reused yet";
	const uint8_t audioB[] = {4, 5, 6, 7};
	ASSERT_TRUE(handler.feedVoicemailAudioForTest(slotB, audioB, sizeof(audioB)));
	handler.forceDisconnect("812");   // queues B's flush, marks slot B busy

	// Both slots now look RTP-free but each has a flush still pending -- a
	// THIRD deposit must be refused outright, not silently corrupt either
	// staging buffer.
	sent.clear();
	handler.handle(makeInvite("813", "803", "192.168.46.23", "vm-flush-c", "z9hG4bKvmfc"));
	handler.handle(makeBusy("813", "803", "192.168.46.13", "vm-flush-c", "z9hG4bKvmfc"));
	EXPECT_FALSE(handler.getSession("Call-ID: vm-flush-c").has_value())
		<< "must refuse -- every slot's staging buffer is still awaiting its flush";
	const sockaddr_in callerCAddr = addrFor("192.168.46.23");
	EXPECT_FALSE(findSentTo(sent, callerCAddr, "486 Busy Here").empty())
		<< "the caller must see a real refusal, not silence";

	// Drain both pending flushes -- NOW a slot is safe to reuse.
	FakeSink sink;
	handler.drainVoicemailFlush(sink);
	ASSERT_EQ(sink.calls.size(), 2u);
	// FIFO -- A was queued first.
	EXPECT_EQ(sink.calls[0].mulaw, std::vector<uint8_t>({1, 2, 3}))
		<< "A's bytes must be intact -- exactly what the pre-fix bug could have corrupted";
	EXPECT_EQ(sink.calls[1].mulaw, std::vector<uint8_t>({4, 5, 6, 7}));

	sent.clear();
	handler.handle(makeInvite("813", "803", "192.168.46.23", "vm-flush-c2", "z9hG4bKvmfc2"));
	handler.handle(makeBusy("813", "803", "192.168.46.13", "vm-flush-c2", "z9hG4bKvmfc2"));
	EXPECT_TRUE(handler.getSession("Call-ID: vm-flush-c2").has_value())
		<< "both staging buffers are drained now -- a deposit must succeed";
}

// ── Issue #1023 ─────────────────────────────────────────────────────────────
// A 480 the PBX answers a caller with itself is a UAS final response, so its To
// carries a tag (RFC 3261 s8.2.6.2). It was cloned from the caller's INVITE with
// the status line swapped, so it went out with the INVITE's bare To. When a
// provisional already gave the caller a tag (the callee's relayed 180, or the
// PBX's own hunt 180) the 480 reuses it, so the final stays in that early dialog.

namespace
{
	// The tag parameter of a raw message's To header, or empty.
	std::string toTagOf(const std::string& raw)
	{
		const std::string to = extractHeaderLine(raw, "To:");
		const size_t at = to.find(";tag=");
		if (at == std::string::npos) return {};
		const size_t start = at + 5;
		const size_t end = to.find_first_of(";> \r", start);
		return to.substr(start, end == std::string::npos ? std::string::npos : end - start);
	}
}

// DND: no session exists, so the tag is a fresh one.
TEST(UnavailableToTag, DndRefusalCarriesAToTag)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.47.20");  // 402
	handler.handle(makeRegister("401", "192.168.47.10", "reg-401-t"));
	handler.handle(makeRegister("402", "192.168.47.20", "reg-402-t"));
	handler.setDnd("401", true);

	handler.handle(makeInvite("402", "401", "192.168.47.20", "tag-dnd-1", "z9hG4bKtagdnd1"));

	const std::string refusal = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(refusal.empty()) << "a DND extension answers the caller 480";
	EXPECT_FALSE(toTagOf(refusal).empty())
		<< "a UAS final response carries a To tag (RFC 3261 s8.2.6.2): " << refusal;
}

// The plain no-answer sweep (#1022), the callee never sent a 180: a fresh tag.
TEST(UnavailableToTag, PlainNoAnswerCarriesAToTag)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.47.21");  // 412
	handler.handle(makeRegister("411", "192.168.47.11", "reg-411-t"));
	handler.handle(makeRegister("412", "192.168.47.21", "reg-412-t"));

	const std::string callId = "tag-plain-1";
	handler.handle(makeInvite("412", "411", "192.168.47.21", callId, "z9hG4bKtagplain1"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the no-answer sweep answers the caller 480";
	EXPECT_FALSE(toTagOf(unavailable).empty())
		<< "a UAS final response carries a To tag (RFC 3261 s8.2.6.2): " << unavailable;
}

// The callee rang with a tag of its own, which the PBX relayed to the caller. The 480 that
// follows stays in that early dialog: same tag, not a second one.
TEST(UnavailableToTag, PlainNoAnswerReusesTheTagOfTheCalleesRinging)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.47.12");  // 421
	const sockaddr_in callerAddr = addrFor("192.168.47.22");  // 422
	handler.handle(makeRegister("421", "192.168.47.12", "reg-421-t"));
	handler.handle(makeRegister("422", "192.168.47.22", "reg-422-t"));

	const std::string callId = "tag-plain-180";
	handler.handle(makeInvite("422", "421", "192.168.47.22", callId, "z9hG4bKtagplain180"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());

	handler.handle(responseTo(inviteToCallee, "180 Ringing", "ring421", "192.168.47.12"));
	ASSERT_EQ(toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180")), "ring421")
		<< "precondition: the callee's 180 reaches the caller with the callee's own tag";

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the no-answer sweep answers the caller 480";
	EXPECT_EQ(toTagOf(unavailable), "ring421")
		<< "the 480 must carry the tag the caller's 180 carried: " << unavailable;
}

// A CFU-forwarded leg (#1024): the forward target's 180 is the one the caller saw.
TEST(UnavailableToTag, ForwardedLegNoAnswerReusesTheTagOfTheTargetsRinging)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in targetAddr = addrFor("192.168.47.13");  // 432, the forward target
	const sockaddr_in callerAddr = addrFor("192.168.47.23");  // 433
	handler.handle(makeRegister("431", "192.168.47.14", "reg-431-t"));
	handler.handle(makeRegister("432", "192.168.47.13", "reg-432-t"));
	handler.handle(makeRegister("433", "192.168.47.23", "reg-433-t"));
	handler.setForward("431", "always", "432");

	const std::string callId = "tag-cfu-180";
	handler.handle(makeInvite("433", "431", "192.168.47.23", callId, "z9hG4bKtagcfu180"));
	const std::string inviteToTarget = findSentTo(sent, targetAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToTarget.empty()) << "the call must be forwarded to 432";

	handler.handle(responseTo(inviteToTarget, "180 Ringing", "ring432", "192.168.47.13"));
	ASSERT_EQ(toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180")), "ring432")
		<< "precondition: the target's 180 reaches the caller with the target's own tag";

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the forwarded leg's sweep answers the caller 480";
	EXPECT_EQ(toTagOf(unavailable), "ring432")
		<< "the 480 must carry the tag the caller's 180 carried: " << unavailable;
}

// CFNA to a target that is not registered (#716): the callee rang, then nobody answered and
// there is nowhere to forward to. The 480 follows the callee's 180 tag.
TEST(UnavailableToTag, CfnaFailureReusesTheTagOfTheCalleesRinging)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.47.15");  // 441
	const sockaddr_in callerAddr = addrFor("192.168.47.25");  // 442
	handler.handle(makeRegister("441", "192.168.47.15", "reg-441-t"));
	handler.handle(makeRegister("442", "192.168.47.25", "reg-442-t"));
	handler.setForward("441", "noanswer", "449");   // 449 never registers

	const std::string callId = "tag-cfna-fail";
	handler.handle(makeInvite("442", "441", "192.168.47.25", callId, "z9hG4bKtagcfnafail"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());

	handler.handle(responseTo(inviteToCallee, "180 Ringing", "ring441", "192.168.47.15"));
	ASSERT_EQ(toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180")), "ring441")
		<< "precondition: the callee's 180 reaches the caller with the callee's own tag";

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the caller must get a final response when the CFNA target is unregistered";
	EXPECT_EQ(toTagOf(unavailable), "ring441")
		<< "the 480 must carry the tag the caller's 180 carried: " << unavailable;
}

// A spent hunt group: the 180 the PBX itself sent the caller is the tag to keep.
TEST(UnavailableToTag, ExhaustedHuntReusesTheTagOfItsOwnRinging)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.47.26");  // 452
	handler.handle(makeRegister("451", "192.168.47.16", "reg-451-t"));
	handler.handle(makeRegister("452", "192.168.47.26", "reg-452-t"));
	handler.setRingGroup("620", "451", "hunt");

	const std::string callId = "tag-hunt-1";
	handler.handle(makeInvite("452", "620", "192.168.47.26", callId, "z9hG4bKtaghunt1"));
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value()) << "the hunt must start";
	const std::string ringTag = toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180"));
	ASSERT_FALSE(ringTag.empty()) << "precondition: the PBX's own 180 carries a tag";

	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "a spent hunt answers the caller 480";
	EXPECT_EQ(toTagOf(unavailable), ringTag)
		<< "the 480 must carry the tag the caller's 180 carried: " << unavailable;
}

// A ring group with nobody registered: no session, no 180, a fresh tag.
TEST(UnavailableToTag, RingGroupWithNoMemberOnlineCarriesAToTag)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.47.27");  // 461
	handler.handle(makeRegister("461", "192.168.47.27", "reg-461-t"));
	handler.setRingGroup("610", "468,469", "ringall");   // never-registered members

	handler.handle(makeInvite("461", "610", "192.168.47.27", "tag-group-1", "z9hG4bKtaggroup1"));

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "a group with no member online answers the caller 480";
	EXPECT_FALSE(toTagOf(unavailable).empty())
		<< "a UAS final response carries a To tag (RFC 3261 s8.2.6.2): " << unavailable;
}

// A page zone whose only member is the caller: nobody to page, no session, a fresh tag.
TEST(UnavailableToTag, PageZoneWithNobodyToPageCarriesAToTag)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr = addrFor("192.168.47.28");  // 471
	handler.handle(makeRegister("471", "192.168.47.28", "reg-471-t"));
	handler.setPageZone("980", "471");

	handler.handle(makeInvite("471", "980", "192.168.47.28", "tag-zone-1", "z9hG4bKtagzone1"));

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "a zone with nobody to page answers the caller 480";
	EXPECT_FALSE(toTagOf(unavailable).empty())
		<< "a UAS final response carries a To tag (RFC 3261 s8.2.6.2): " << unavailable;
}

// The callee chooses its tag, and the PBX keeps it only when it fits a std::string's inline
// buffer (15 characters), so storing it never allocates on the SIP receive path. A longer one
// is not kept: the 480 carries a tag the PBX mints, not the callee's.
TEST(UnavailableToTag, ACalleeTagTooLongToStoreIsNotReusedByThe480)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.47.31");  // 481
	const sockaddr_in callerAddr = addrFor("192.168.47.32");  // 482
	handler.handle(makeRegister("481", "192.168.47.31", "reg-481-t"));
	handler.handle(makeRegister("482", "192.168.47.32", "reg-482-t"));

	const std::string longTag(40, 'L');
	const std::string callId = "tag-plain-long";
	handler.handle(makeInvite("482", "481", "192.168.47.32", callId, "z9hG4bKtagplainlong"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());

	handler.handle(responseTo(inviteToCallee, "180 Ringing", longTag, "192.168.47.31"));
	ASSERT_EQ(toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180")), longTag)
		<< "precondition: the callee's 180 reaches the caller with its 40-character tag";

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the no-answer sweep answers the caller 480";
	const std::string tag = toTagOf(unavailable);
	EXPECT_FALSE(tag.empty()) << "the 480 still carries a To tag: " << unavailable;
	EXPECT_LE(tag.size(), 15u) << "a tag that long is not the one the PBX stored: " << unavailable;
	EXPECT_NE(tag, longTag) << "the callee's over-long tag must not be reused: " << unavailable;
}

// Positive control: a tag of 12 characters fits, so it is kept and reused exactly.
TEST(UnavailableToTag, AShortCalleeTagIsStillReusedByThe480)
{
	SentList sent;
	RequestsHandler handler("192.168.47.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in calleeAddr = addrFor("192.168.47.33");  // 491
	const sockaddr_in callerAddr = addrFor("192.168.47.34");  // 492
	handler.handle(makeRegister("491", "192.168.47.33", "reg-491-t"));
	handler.handle(makeRegister("492", "192.168.47.34", "reg-492-t"));

	const std::string shortTag(12, 'S');
	const std::string callId = "tag-plain-short";
	handler.handle(makeInvite("492", "491", "192.168.47.34", callId, "z9hG4bKtagplainshort"));
	const std::string inviteToCallee = findSentTo(sent, calleeAddr, "Call-ID: " + callId);
	ASSERT_FALSE(inviteToCallee.empty());

	handler.handle(responseTo(inviteToCallee, "180 Ringing", shortTag, "192.168.47.33"));
	ASSERT_EQ(toTagOf(findSentTo(sent, callerAddr, "SIP/2.0 180")), shortTag)
		<< "precondition: the callee's 180 reaches the caller with its 12-character tag";

	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();

	const std::string unavailable = findSentTo(sent, callerAddr, "SIP/2.0 480");
	ASSERT_FALSE(unavailable.empty()) << "the no-answer sweep answers the caller 480";
	EXPECT_EQ(toTagOf(unavailable), shortTag)
		<< "the 480 must carry the tag the caller's 180 carried: " << unavailable;
}

// #1089: the voicemail deposit's dest is a stand-in "700" carrying the CALLER's own
// address, so a lease lapsing on the depositor must not BYE that address with the tags
// reversed. The session still ends.
TEST(VoicemailDivert, AnExpiredLeaseOnTheDepositorEndsTheCallWithoutAByeToItself)
{
	SentList sent;
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const sockaddr_in callerAddr = addrFor("192.168.40.22");
	handler.handle(makeRegister("305", "192.168.40.12", "reg-305-d"));
	handler.handle(makeRegister("306", "192.168.40.22", "reg-306-d"));
	handler.setVoicemail("305", true);
	const std::string callId = "vm-1089-lease";
	handler.handle(makeInvite("306", "305", "192.168.40.22", callId, "z9hG4bKvm1089"));
	handler.getSession("Call-ID: " + callId).value()->armRingTimer(
		std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.tick();
	ASSERT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 200 OK").empty()) << "precondition: deposit answered";
	ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value());
	sent.clear();

	handler.expireLeaseAndSweepForTest("306");

	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
	EXPECT_TRUE(findSentTo(sent, callerAddr, "BYE sip:").empty()) << "the departing phone was BYEd";
}
