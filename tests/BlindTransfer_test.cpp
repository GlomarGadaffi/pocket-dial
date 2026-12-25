// BlindTransfer_test.cpp — blind-transfer topology and teardown coverage
// (issues #128, #197, #203).
//
// What a blind transfer is, since this file used to assert the opposite
// (RFC 3515 §2, RFC 5359 §2.4): A and B are talking, A sends REFER with
// Refer-To: C inside the A-B dialog. B — the TRANSFEREE — ends up talking to C.
// A, the transferor, drops out. The referred request goes to the referee, never
// back to the referrer.
//
// Until #197 this PBX did the reverse: it BYEd B and re-INVITEd A to C, so a
// receptionist transferring an inbound caller hung up on the customer and was
// dialled through to the target themselves — reported as 200 OK by the sipfrag
// NOTIFY, so the lost call was invisible. These tests pinned that inversion in
// place, comments and all; they are rewritten here rather than merely flipped,
// because the topology they describe is what changed.
//
// Because media is peer-to-peer (the board relays SDP and never carries audio),
// "B ends up talking to C" is a two-dialog B2BUA operation, and the tests below
// cover both halves of it:
//
//   at REFER time — a NEW leg carries B's media to C, A is BYEd off the A-B
//                   dialog, and that dialog SURVIVES as B's half of a bridge;
//   at answer     — C's 200 OK is ACKed by the server (it is the UAC there) and
//                   turned into a re-INVITE of B, inside B's own untouched
//                   dialog, carrying C's SDP.
//
// #128's contribution survives intact, just pointed at the other party: whoever
// the transfer drops gets a real BYE on the wire with correctly-placed tags,
// because endCall() is pure local bookkeeping and never tells a phone anything.
//
// Everything drives a real RequestsHandler through handle() end-to-end, the same
// pattern as BroadcastHoldResume_test.cpp.

#include <gtest/gtest.h>

#include <chrono>
#include <cstdlib>
#include <string>
#include <vector>

#include "RequestsHandler.hpp"

#if defined(_WIN32) || defined(_WIN64)
#include <WinSock2.h>
#else
#include <arpa/inet.h>
#endif

namespace
{
	using SentList = std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>;

	sockaddr_in addrFor(const std::string& ip, uint16_t port = 5060)
	{
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = inet_addr(ip.c_str());
		a.sin_port = htons(port);
		return a;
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

	// Per-party SDP. The media half of #197 is a SWAP — the target is offered the
	// transferee's media and the transferee is re-offered the target's — and a
	// shared, identical body (which is what this file used to use) cannot tell a
	// correct swap from a body that was simply copied along, or from no swap at
	// all. Every party here gets its own address, port and direction.
	std::string sdpBodyFor(const std::string& ip, int port,
	                       const std::string& direction = "sendrecv")
	{
		return
			"v=0\r\n"
			"o=- 0 0 IN IP4 " + ip + "\r\n"
			"s=-\r\n"
			"c=IN IP4 " + ip + "\r\n"
			"t=0 0\r\n"
			"m=audio " + std::to_string(port) + " RTP/AVP 0\r\n"
			"a=rtpmap:0 PCMU/8000\r\n"
			"a=" + direction + "\r\n";
	}

	std::string sdpBody()
	{
		return sdpBodyFor("10.0.0.1", 10000);
	}

	std::string findSentTo(const SentList& sent,
	                       const sockaddr_in& addr, const std::string& needle)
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
			if (line.size() > name.size() &&
				line.compare(0, name.size(), name) == 0)
			{
				return line;
			}
			pos = eol + 2;
		}
		return {};
	}

	// ";branch=..." of a Via line, so an ACK can be checked against the very
	// INVITE it belongs to (RFC 3261 §17.1.1.3 requires the same branch for a
	// non-2xx ACK — a fresh one puts the ACK in a different transaction, which
	// the far end ignores while it keeps retransmitting).
	std::string branchOf(const std::string& viaLine)
	{
		size_t b = viaLine.find(";branch=");
		if (b == std::string::npos) return {};
		size_t s = b + 8;
		size_t e = viaLine.find_first_of(";\r\n", s);
		return viaLine.substr(s, (e == std::string::npos) ? std::string::npos : e - s);
	}

	// Place caller -> callee and answer it, each side offering its own media.
	// Leaves a Connected session under `callId`, exactly as a real call would.
	void connectCall(RequestsHandler& handler, SentList& sent, const std::string& callId,
		const std::string& callerExt, const sockaddr_in& callerAddr, const std::string& callerTag,
		const std::string& callerSdp,
		const std::string& calleeExt, const sockaddr_in& calleeAddr, const std::string& calleeTag,
		const std::string& calleeSdp)
	{
		{
			std::string raw =
				"INVITE sip:" + calleeExt + "@server SIP/2.0\r\n"
				"Via: SIP/2.0/UDP " + std::string(inet_ntoa(callerAddr.sin_addr)) +
					":5060;branch=z9hG4bKi" + callId + "\r\n"
				"From: <sip:" + callerExt + "@server>;tag=" + callerTag + "\r\n"
				"To: <sip:" + calleeExt + "@server>\r\n"
				"Call-ID: " + callId + "\r\n"
				"CSeq: 1 INVITE\r\n"
				"Max-Forwards: 70\r\n"
				"Contact: <sip:" + callerExt + "@" + inet_ntoa(callerAddr.sin_addr) + ":5060>\r\n"
				"Content-Type: application/sdp\r\n"
				"Content-Length: " + std::to_string(callerSdp.size()) + "\r\n\r\n" + callerSdp;
			handler.handle(RequestsHandler::getMessageFromPool(raw, callerAddr));
		}
		std::string fork = findSentTo(sent, calleeAddr, "INVITE sip:" + calleeExt + "@");
		ASSERT_FALSE(fork.empty()) << "call must reach the callee";

		std::string fromLine = extractHeaderLine(fork, "From:");
		std::string via = extractHeaderLine(fork, "Via:");
		ASSERT_FALSE(fromLine.empty());
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			via + "\r\n" +
			fromLine + "\r\n"
			"To: <sip:" + calleeExt + "@server>;tag=" + calleeTag + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:" + calleeExt + "@" + inet_ntoa(calleeAddr.sin_addr) + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(calleeSdp.size()) + "\r\n\r\n" + calleeSdp;
		handler.handle(RequestsHandler::getMessageFromPool(raw, calleeAddr));
		ASSERT_FALSE(findSentTo(sent, callerAddr, "SIP/2.0 200 OK").empty())
			<< "the caller must see the answer relayed";
	}

	// A blind-transfer REFER sent in-dialog by `transferorExt`.
	std::shared_ptr<SipMessage> makeRefer(const std::string& callId,
		const std::string& transferorExt, const sockaddr_in& transferorAddr, const std::string& transferorTag,
		const std::string& peerExt, const std::string& peerTag,
		const std::string& target)
	{
		std::string raw =
			"REFER sip:" + peerExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + std::string(inet_ntoa(transferorAddr.sin_addr)) +
				":5060;branch=z9hG4bKref" + callId + "\r\n"
			"From: <sip:" + transferorExt + "@server>;tag=" + transferorTag + "\r\n"
			"To: <sip:" + peerExt + "@server>;tag=" + peerTag + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 REFER\r\n"
			"Max-Forwards: 70\r\n"
			"Refer-To: <sip:" + target + "@server>\r\n"
			"Contact: <sip:" + transferorExt + "@" + inet_ntoa(transferorAddr.sin_addr) + ":5060>\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, transferorAddr);
	}
}

// ── #197: the caller transfers ───────────────────────────────────────────────
// A calls B, then transfers B to C. The party that MOVES is B; the party that
// leaves is A. Every assertion here was the other way round before #197: the
// BYE went to B (the party a transfer exists to keep) and the INVITE named A.
TEST(BlindTransfer, TransferorIsDroppedAndTheTransfereeIsMovedToTheTarget)
{
	SentList sent;
	RequestsHandler handler("192.168.30.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.30.10"); // A: 100, does the REFER
	const sockaddr_in transfereeAddr = addrFor("192.168.30.20"); // B: 106, the moved party
	const sockaddr_in targetAddr     = addrFor("192.168.30.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.30.10", "reg-100"));
	handler.handle(makeRegister("106", "192.168.30.20", "reg-106"));
	handler.handle(makeRegister("107", "192.168.30.30", "reg-107"));

	const std::string callId = "blindxfer-197";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));

	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	EXPECT_FALSE(findSentTo(sent, transferorAddr, "SIP/2.0 202 Accepted").empty())
		<< "REFER must be accepted";

	// #720, RFC 3261 §8.2.6.2: the REFER is in-dialog (To carries tag=btag), so
	// the 202 must echo that one tag, not append a second.
	{
		const std::string to = extractHeaderLine(
			findSentTo(sent, transferorAddr, "SIP/2.0 202 Accepted"), "To:");
		EXPECT_NE(to.find(";tag=btag"), std::string::npos) << to;
		EXPECT_EQ(to.find(";tag=", to.find(";tag=") + 1), std::string::npos)
			<< "the 202 must carry exactly one To tag: " << to;
	}

	// The BYE goes to the TRANSFEROR. A asked to leave; A leaves.
	std::string byeToA = findSentTo(sent, transferorAddr, "BYE sip:");
	ASSERT_FALSE(byeToA.empty()) << "the transferor must be dropped off the call";
	EXPECT_NE(byeToA.find("Call-ID: " + callId), std::string::npos) << byeToA;
	// Tags, #128's other half: the server sends this BYE impersonating B, so B's
	// tag is in From and A's in To — the exact reverse of the pre-#197 BYE. A
	// phone rejects a BYE whose tags do not match a dialog it holds, so wrong
	// slots here mean the transferor's phone stays on a call nobody is on.
	EXPECT_NE(extractHeaderLine(byeToA, "From:").find("tag=btag"), std::string::npos) << byeToA;
	EXPECT_NE(extractHeaderLine(byeToA, "To:").find("tag=atag"), std::string::npos) << byeToA;

	// And NOT to the transferee. This single assertion is the issue: B is the
	// customer on the other end of a receptionist's transfer.
	EXPECT_TRUE(findSentTo(sent, transfereeAddr, "BYE sip:").empty())
		<< "the transferee must NOT be hung up on — it is the party being transferred";

	// C is invited on a NEW dialog that stands in for B: B's identity, B's media.
	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty()) << "the transfer target must receive an INVITE";
	EXPECT_EQ(extractHeaderLine(inviteToC, "Call-ID:").find("Call-ID: " + callId), std::string::npos)
		<< "the new leg must be its own dialog, not a reuse of the A-B Call-ID:\n" << inviteToC;
	EXPECT_NE(extractHeaderLine(inviteToC, "From:").find("sip:106@"), std::string::npos)
		<< "C's phone must announce the transferee, not the extension that pressed Transfer:\n"
		<< inviteToC;
	EXPECT_NE(inviteToC.find("c=IN IP4 10.2.2.2"), std::string::npos)
		<< "C must be offered the TRANSFEREE's media (10.2.2.2), not the transferor's:\n" << inviteToC;
	EXPECT_NE(inviteToC.find("m=audio 20002"), std::string::npos) << inviteToC;
	EXPECT_NE(inviteToC.find("Referred-By:"), std::string::npos)
		<< "RFC 3892: the target should be told who caused this call";

	// The A-B session SURVIVES — it is B's dialog and B is staying on it.
	auto surviving = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(surviving.has_value())
		<< "the transferee's dialog must not be torn down by the transfer";
	EXPECT_TRUE(surviving.value()->isTransferBridge())
		<< "it must be linked to the new leg so a later BYE reaches the right party";
}

// ── #197: the receptionist orientation ───────────────────────────────────────
// The transferor can be either side of the call, and the common real shape has
// them as the CALLEE: a customer rings in, reception answers, reception presses
// Transfer. The party that must survive is then the original CALLER. #128's
// repro was exactly this orientation, and the old code's other/src/dest ternary
// was written to BYE the caller here — which is the customer.
TEST(BlindTransfer, ReceptionistTransferMovesTheInboundCallerNotTheReceptionist)
{
	SentList sent;
	RequestsHandler handler("192.168.31.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in callerAddr     = addrFor("192.168.31.10"); // A: 100, inbound caller (moved)
	const sockaddr_in transferorAddr = addrFor("192.168.31.20"); // B: 106, receptionist (drops out)
	const sockaddr_in targetAddr     = addrFor("192.168.31.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.31.10", "reg-100b"));
	handler.handle(makeRegister("106", "192.168.31.20", "reg-106b"));
	handler.handle(makeRegister("107", "192.168.31.30", "reg-107b"));

	const std::string callId = "blindxfer-197b";
	connectCall(handler, sent, callId,
		"100", callerAddr, "atagb", sdpBodyFor("10.1.1.1", 10001),
		"106", transferorAddr, "btagb", sdpBodyFor("10.2.2.2", 20002));

	handler.handle(makeRefer(callId, "106", transferorAddr, "btagb", "100", "atagb", "107"));

	EXPECT_FALSE(findSentTo(sent, transferorAddr, "SIP/2.0 202 Accepted").empty())
		<< "REFER must be accepted";

	// The receptionist leaves; the customer does not.
	std::string byeToB = findSentTo(sent, transferorAddr, "BYE sip:");
	ASSERT_FALSE(byeToB.empty()) << "the receptionist (transferor) must be dropped";
	EXPECT_NE(byeToB.find("Call-ID: " + callId), std::string::npos) << byeToB;
	EXPECT_NE(extractHeaderLine(byeToB, "From:").find("tag=atagb"), std::string::npos) << byeToB;
	EXPECT_NE(extractHeaderLine(byeToB, "To:").find("tag=btagb"), std::string::npos) << byeToB;

	EXPECT_TRUE(findSentTo(sent, callerAddr, "BYE sip:").empty())
		<< "the inbound caller must NOT be hung up on — that is the whole bug";

	// The transferee here is the CALLER, so its media comes off the stored INVITE
	// (getRemoteSdp() is always the callee's SDP, which in this orientation is the
	// transferor's own answer). Reading the wrong one ships the receptionist's
	// media to the target and the audio never lands.
	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty()) << "the transfer target must receive an INVITE";
	EXPECT_NE(extractHeaderLine(inviteToC, "From:").find("sip:100@"), std::string::npos)
		<< "C must be told it is being connected to the inbound caller:\n" << inviteToC;
	EXPECT_NE(inviteToC.find("c=IN IP4 10.1.1.1"), std::string::npos)
		<< "C must be offered the CALLER's media (10.1.1.1):\n" << inviteToC;
	EXPECT_NE(inviteToC.find("m=audio 10001"), std::string::npos) << inviteToC;

	EXPECT_TRUE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the inbound caller's dialog must survive the transfer";
}

// Issue #203 — the failure case the two tests above never reach, because both
// transfer to a REGISTERED target.
//
// A transfer that cannot be completed must DECLINE, not destroy. Previously
// onRefer() sent the dropped party's BYE and ran endCall() unconditionally, and
// only afterwards asked whether the target resolved — so REFERing to anything
// unresolvable hung up on the other party and erased the session before
// reporting 404. The transferor was told the truth and still lost the call.
//
// The target here is a park orbit (701), which is #203's actual repro:
// "transfer to 701" is how a call gets parked on any real PBX, and orbits live
// in _virtualPeerPool, not _clientPool, so findClient() misses them. But the
// contract under test is general — an unregistered extension, a typo, or a
// phone that just dropped its registration must all land here.
//
// Making 701 a *workable* transfer target is still a different job: #197 has
// since landed (the transfer now moves the transferee, so a resolvable orbit
// would park the right party), but #202 has not — virtual endpoints are still
// invisible to findClient(), so 701 does not resolve and the correct answer
// remains the one asserted below: decline, and leave the call up.
TEST(BlindTransfer, TransferToUnresolvableTargetDeclinesWithoutDestroyingTheCall)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.32.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.32.10"); // A: 100
	const sockaddr_in peerAddr       = addrFor("192.168.32.20"); // B: 106

	handler.handle(makeRegister("100", "192.168.32.10", "reg-100c"));
	handler.handle(makeRegister("106", "192.168.32.20", "reg-106c"));

	const std::string callId = "blindxfer-203";
	{
		std::string body = sdpBody();
		std::string raw =
			"INVITE sip:106@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.32.10:5060;branch=z9hG4bKinvc\r\n"
			"From: <sip:100@server>;tag=atagc\r\n"
			"To: <sip:106@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:100@192.168.32.10:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, transferorAddr));
	}
	std::string forkToB = findSentTo(sent, peerAddr, "INVITE sip:106@");
	ASSERT_FALSE(forkToB.empty()) << "direct call must reach B";

	{
		std::string fromLine = extractHeaderLine(forkToB, "From:");
		std::string via = extractHeaderLine(forkToB, "Via:");
		ASSERT_FALSE(fromLine.empty());
		std::string body = sdpBody();
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			via + "\r\n" +
			fromLine + "\r\n"
			"To: <sip:106@server>;tag=btagc\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:106@192.168.32.20:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, peerAddr));
	}

	auto before = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(before.has_value());
	ASSERT_EQ(before.value()->getState(), Session::State::Connected);

	const size_t sentBeforeRefer = sent.size();

	// ── A blind-transfers to a park orbit, which findClient() cannot resolve ──
	{
		std::string raw =
			"REFER sip:106@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.32.10:5060;branch=z9hG4bKrefc\r\n"
			"From: <sip:100@server>;tag=atagc\r\n"
			"To: <sip:106@server>;tag=btagc\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 REFER\r\n"
			"Max-Forwards: 70\r\n"
			"Refer-To: <sip:701@server>\r\n"
			"Contact: <sip:100@192.168.32.10:5060>\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transferorAddr));
	}

	// The REFER is still accepted and still answered honestly — that part was
	// never wrong, and the transferor's phone already handles it.
	EXPECT_FALSE(findSentTo(sent, transferorAddr, "SIP/2.0 202 Accepted").empty())
		<< "REFER must still be accepted";
	std::string notify = findSentTo(sent, transferorAddr, "NOTIFY sip:");
	ASSERT_FALSE(notify.empty()) << "transferor must be NOTIFYed of the outcome";
	EXPECT_NE(notify.find("SIP/2.0 404 Not Found"), std::string::npos)
		<< "sipfrag must report the transfer failed:\n" << notify;

	// THE FIX: nothing was torn down. B keeps its call.
	EXPECT_TRUE(findSentTo(sent, peerAddr, "BYE sip:").empty())
		<< "B must NOT be hung up on for a transfer that never happened";

	auto after = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(after.has_value()) << "the A-B session must survive a declined transfer";
	EXPECT_EQ(after.value()->getState(), Session::State::Connected)
		<< "and must still be connected, not left in a torn-down state";

	// Belt and braces: the ONLY things that went out because of the REFER are
	// the 202 and the NOTIFY. Anything else means some other teardown leaked.
	size_t emittedByRefer = sent.size() - sentBeforeRefer;
	EXPECT_EQ(emittedByRefer, 2u)
		<< "a declined transfer should emit exactly 202 + NOTIFY, got "
		<< emittedByRefer;
}

// ── #197: the media half ─────────────────────────────────────────────────────
// Everything above stops at "C was invited". This is the part that makes the
// transfer real: media here is peer-to-peer, so B and C have to be handed each
// other's SDP or the call completes silent. The server is the UAC on the leg
// toward C, so C's 200 OK is ours to ACK — relaying it at B (whose dialog it
// does not belong to) would leave both phones pointed at a party that has gone.
//
// This is ParkOrbit's retrieve swap arriving one round-trip late: park answers
// the retriever with the parked party's SDP and re-INVITEs the parked party with
// the retriever's, all inside one handler call, because both offers already
// exist. Here C has to be rung before it has an answer to swap in.
TEST(BlindTransfer, TargetAnswerIsAckedAndSwappedIntoTheTransfereesOwnDialog)
{
	SentList sent;
	RequestsHandler handler("192.168.33.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.33.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.33.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.33.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.33.10", "reg-100d"));
	handler.handle(makeRegister("106", "192.168.33.20", "reg-106d"));
	handler.handle(makeRegister("107", "192.168.33.30", "reg-107d"));

	const std::string callId = "blindxfer-197-media";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId = extractHeaderLine(inviteToC, "Call-ID:");
	const std::string legVia    = extractHeaderLine(inviteToC, "Via:");
	const std::string legFrom   = extractHeaderLine(inviteToC, "From:");
	ASSERT_FALSE(legCallId.empty());

	// ── C answers with its own media ──────────────────────────────────────────
	const size_t beforeAnswer = sent.size();
	{
		std::string body = sdpBodyFor("10.3.3.3", 30003);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			legVia + "\r\n" +
			legFrom + "\r\n"
			"To: <sip:107@192.168.33.1:5060>;tag=ctag\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:107@192.168.33.30:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}

	// The server owns that dialog, so it owes C the ACK. Nobody else would send
	// one and C retransmits its 200 OK until somebody does.
	std::string ackToC = findSentTo(sent, targetAddr, "ACK sip:");
	ASSERT_FALSE(ackToC.empty()) << "the target's answer must be ACKed by the server";
	EXPECT_NE(ackToC.find(legCallId), std::string::npos) << ackToC;

	// And B is re-INVITEd — inside its OWN dialog, untouched since the call began
	// (same Call-ID, same tags) — with C's media.
	std::string reinviteToB = findSentTo(sent, transfereeAddr, "INVITE sip:106@");
	ASSERT_FALSE(reinviteToB.empty()) << "the transferee must be re-INVITEd with the target's SDP";
	EXPECT_NE(reinviteToB.find("Call-ID: " + callId), std::string::npos)
		<< "the transferee must stay in its own dialog — no reconnect, no new Call-ID:\n"
		<< reinviteToB;
	EXPECT_NE(reinviteToB.find("c=IN IP4 10.3.3.3"), std::string::npos)
		<< "B must be re-pointed at C's media (10.3.3.3):\n" << reinviteToB;
	EXPECT_NE(reinviteToB.find("m=audio 30003"), std::string::npos) << reinviteToB;
	// Impersonating the departed transferor: A's tag in From, B's in To. These are
	// the only tags B's dialog will accept.
	EXPECT_NE(extractHeaderLine(reinviteToB, "From:").find("tag=atag"), std::string::npos)
		<< reinviteToB;
	EXPECT_NE(extractHeaderLine(reinviteToB, "To:").find("tag=btag"), std::string::npos)
		<< reinviteToB;

	// Nothing went to the transferor: it left the call at REFER time.
	for (size_t i = beforeAnswer; i < sent.size(); ++i)
	{
		EXPECT_NE(sent[i].first.sin_addr.s_addr, transferorAddr.sin_addr.s_addr)
			<< "the transferor must receive nothing once it has been dropped: "
			<< sent[i].second->toString();
	}

	// ── B answers the re-INVITE: the server ACKs it and does NOT relay it ──────
	const size_t beforeBAnswer = sent.size();
	{
		std::string body = sdpBodyFor("10.2.2.2", 20002);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			extractHeaderLine(reinviteToB, "Via:") + "\r\n" +
			extractHeaderLine(reinviteToB, "From:") + "\r\n" +
			extractHeaderLine(reinviteToB, "To:") + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 100 INVITE\r\n"
			"Contact: <sip:106@192.168.33.20:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, transfereeAddr));
	}
	std::string ackToB = findSentTo(sent, transfereeAddr, "ACK sip:");
	ASSERT_FALSE(ackToB.empty()) << "the transferee's answer to our re-INVITE must be ACKed";
	for (size_t i = beforeBAnswer; i < sent.size(); ++i)
	{
		EXPECT_NE(sent[i].first.sin_addr.s_addr, transferorAddr.sin_addr.s_addr)
			<< "B's answer must not be relayed to the transferor";
	}

	// Both halves of the bridge are live and linked.
	auto bLeg = handler.getSession("Call-ID: " + callId);
	auto cLeg = handler.getSession(legCallId);
	ASSERT_TRUE(bLeg.has_value());
	ASSERT_TRUE(cLeg.has_value());
	EXPECT_EQ(cLeg.value()->getState(), Session::State::Connected);
	EXPECT_EQ(bLeg.value()->getPeerCallID(), legCallId);
	EXPECT_EQ(cLeg.value()->getPeerCallID(), "Call-ID: " + callId);
}

// The swap re-INVITE is the PBX's own request, so the transferee can refuse it
// (488: it cannot take the target's codec). The PBX ACKs the refusal and ends the
// bridge, and both phones must hear about it: the target, whose call will never
// happen, and the transferee, who keeps the dialog it just refused the re-INVITE in
// (RFC 3261 §14.1) while the PBX forgets it. BYEd as the departed transferor.
TEST(BlindTransfer, TransfereeRefusingTheSwapIsAckedAndByedWithTheTarget)
{
	SentList sent;
	RequestsHandler handler("192.168.36.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.36.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.36.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.36.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.36.10", "reg-100g"));
	handler.handle(makeRegister("106", "192.168.36.20", "reg-106g"));
	handler.handle(makeRegister("107", "192.168.36.30", "reg-107g"));

	const std::string callId = "blindxfer-swap-refused";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	const std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId = extractHeaderLine(inviteToC, "Call-ID:");
	{
		std::string body = sdpBodyFor("10.3.3.3", 30003);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			extractHeaderLine(inviteToC, "Via:") + "\r\n" +
			extractHeaderLine(inviteToC, "From:") + "\r\n"
			"To: <sip:107@192.168.36.1:5060>;tag=ctag\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:107@192.168.36.30:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}
	const std::string reinviteToB = findSentTo(sent, transfereeAddr, "INVITE sip:106@");
	ASSERT_FALSE(reinviteToB.empty()) << "the transferee must be re-INVITEd with the target's SDP";

	sent.clear();
	{
		std::string raw =
			"SIP/2.0 488 Not Acceptable Here\r\n" +
			extractHeaderLine(reinviteToB, "Via:") + "\r\n" +
			extractHeaderLine(reinviteToB, "From:") + "\r\n" +
			extractHeaderLine(reinviteToB, "To:") + "\r\n"
			"Call-ID: " + callId + "\r\n" +
			extractHeaderLine(reinviteToB, "CSeq:") + "\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transfereeAddr));
	}

	EXPECT_FALSE(findSentTo(sent, transfereeAddr, "ACK sip:").empty())
		<< "the transferee's refusal must be ACKed or it retransmits until Timer H";
	EXPECT_FALSE(findSentTo(sent, targetAddr, "BYE sip:").empty())
		<< "the target is released";
	const std::string byeToB = findSentTo(sent, transfereeAddr, "BYE sip:");
	ASSERT_FALSE(byeToB.empty()) << "the transferee refused the re-INVITE but is still in its dialog: it must be BYEd";
	EXPECT_NE(byeToB.find("Call-ID: " + callId), std::string::npos) << byeToB;
	EXPECT_NE(extractHeaderLine(byeToB, "From:").find("tag=atag"), std::string::npos)
		<< "the server speaks as the departed transferor:\n" << byeToB;
	EXPECT_NE(extractHeaderLine(byeToB, "To:").find("tag=btag"), std::string::npos) << byeToB;
	for (const auto& [addr, msg] : sent)
	{
		EXPECT_NE(addr.sin_addr.s_addr, transferorAddr.sin_addr.s_addr)
			<< "the transferor left at REFER time and must receive nothing: " << msg->toString();
	}
}

// A phone's Transfer softkey holds the call before it REFERs, so the last SDP
// the PBX captured for the transferee is routinely a HOLD answer (a=recvonly /
// a=inactive / a=sendonly). Relaying that direction into the new leg completes
// the transfer with one-way audio — a failure that never shows up in a
// signalling trace, only on the handsets. The offer to the target is normalised
// to sendrecv (RFC 3264 §6.1: a new offer renegotiates direction, and this
// re-INVITE is precisely what ends the hold).
TEST(BlindTransfer, HoldBeforeReferStillOffersTheTargetTwoWayMedia)
{
	SentList sent;
	RequestsHandler handler("192.168.34.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.34.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.34.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.34.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.34.10", "reg-100e"));
	handler.handle(makeRegister("106", "192.168.34.20", "reg-106e"));
	handler.handle(makeRegister("107", "192.168.34.30", "reg-107e"));

	const std::string callId = "blindxfer-197-hold";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));

	// ── A puts B on hold, exactly as a phone does before offering a transfer ───
	const std::string holdVia = "Via: SIP/2.0/UDP 192.168.34.10:5060;branch=z9hG4bKhold";
	{
		std::string body = sdpBodyFor("10.1.1.1", 10001, "sendonly");
		std::string raw =
			"INVITE sip:106@server SIP/2.0\r\n" +
			holdVia + "\r\n"
			"From: <sip:100@server>;tag=atag\r\n"
			"To: <sip:106@server>;tag=btag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:100@192.168.34.10:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, transferorAddr));
	}
	{
		std::string body = sdpBodyFor("10.2.2.2", 20002, "recvonly");
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			holdVia + "\r\n"
			"From: <sip:100@server>;tag=atag\r\n"
			"To: <sip:106@server>;tag=btag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 INVITE\r\n"
			"Contact: <sip:106@192.168.34.20:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, transfereeAddr));
	}

	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty()) << "the transfer must still reach the target";
	EXPECT_EQ(inviteToC.find("a=recvonly"), std::string::npos)
		<< "the held direction must not be relayed into the new leg — that is one-way audio:\n"
		<< inviteToC;
	EXPECT_EQ(inviteToC.find("a=inactive"), std::string::npos) << inviteToC;
	EXPECT_NE(inviteToC.find("a=sendrecv"), std::string::npos) << inviteToC;
	// The address/port are the transferee's own and are NOT invented for it.
	EXPECT_NE(inviteToC.find("c=IN IP4 10.2.2.2"), std::string::npos) << inviteToC;
}

// RFC 5589 §6.1: a transferor's phone commonly hangs up its own leg the moment
// it sees the sipfrag NOTIFY rather than waiting for the server's BYE — so that
// BYE crosses ours on the wire and lands on a dialog the server has already
// re-purposed as the transferee's half of the bridge. Relaying it (which the
// bridge-teardown branch does for a BYE from the party still ON the dialog)
// would tear down the transfer a beat after it completed.
TEST(BlindTransfer, TransferorsOwnByeDoesNotTearDownTheCompletedTransfer)
{
	SentList sent;
	RequestsHandler handler("192.168.35.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.35.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.35.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.35.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.35.10", "reg-100f"));
	handler.handle(makeRegister("106", "192.168.35.20", "reg-106f"));
	handler.handle(makeRegister("107", "192.168.35.30", "reg-107f"));

	const std::string callId = "blindxfer-197-race";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId = extractHeaderLine(inviteToC, "Call-ID:");
	{
		std::string body = sdpBodyFor("10.3.3.3", 30003);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			extractHeaderLine(inviteToC, "Via:") + "\r\n" +
			extractHeaderLine(inviteToC, "From:") + "\r\n"
			"To: <sip:107@192.168.35.1:5060>;tag=ctag\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:107@192.168.35.30:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}
	ASSERT_TRUE(handler.getSession(legCallId).has_value());

	// ── The transferor hangs up its own (already BYEd) leg ────────────────────
	const size_t beforeRaceBye = sent.size();
	{
		std::string raw =
			"BYE sip:106@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.35.10:5060;branch=z9hG4bKrace\r\n"
			"From: <sip:100@server>;tag=atag\r\n"
			"To: <sip:106@server>;tag=btag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 3 BYE\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transferorAddr));
	}

	EXPECT_FALSE(findSentTo(sent, transferorAddr, "SIP/2.0 200 OK").empty())
		<< "the stale BYE must still be answered — it is a well-formed request";
	for (size_t i = beforeRaceBye; i < sent.size(); ++i)
	{
		if (!sent[i].second) continue;
		EXPECT_TRUE(sent[i].second->toString().compare(0, 4, "BYE ") != 0)
			<< "nobody may be hung up on by the transferor's own stale BYE: "
			<< sent[i].second->toString();
	}
	EXPECT_TRUE(handler.getSession("Call-ID: " + callId).has_value())
		<< "the transferee's half of the bridge must survive";
	EXPECT_TRUE(handler.getSession(legCallId).has_value())
		<< "the target's half of the bridge must survive";
}

// The target can refuse. The transferor is already gone by then, so nothing can
// recover the call — but the leg is a server-originated INVITE, which means the
// 486 is OURS to ACK (RFC 3261 §17.1.1.3, in the INVITE's own branch) and the
// transferee is ours to release. Left alone, the target retransmits its 486
// until Timer H and the transferee sits on a dialog with nobody on either end.
TEST(BlindTransfer, TargetRefusalIsAckedAndTheTransfereeIsReleased)
{
	SentList sent;
	RequestsHandler handler("192.168.36.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.36.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.36.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.36.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.36.10", "reg-100g"));
	handler.handle(makeRegister("106", "192.168.36.20", "reg-106g"));
	handler.handle(makeRegister("107", "192.168.36.30", "reg-107g"));

	const std::string callId = "blindxfer-197-busy";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId  = extractHeaderLine(inviteToC, "Call-ID:");
	const std::string legVia     = extractHeaderLine(inviteToC, "Via:");
	const std::string inviteBranch = branchOf(legVia);
	ASSERT_FALSE(inviteBranch.empty());

	{
		std::string raw =
			"SIP/2.0 486 Busy Here\r\n" +
			legVia + "\r\n" +
			extractHeaderLine(inviteToC, "From:") + "\r\n"
			"To: <sip:107@192.168.36.1:5060>;tag=ctag\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}

	std::string ackToC = findSentTo(sent, targetAddr, "ACK sip:");
	ASSERT_FALSE(ackToC.empty()) << "a non-2xx final to OUR INVITE must be ACKed";
	// §17.1.1.3 also fixes the identities: the ACK repeats the INVITE's own From
	// (the transferee the server stood in for) and carries the To as the target
	// returned it, tag included.
	EXPECT_NE(extractHeaderLine(ackToC, "From:").find("sip:106@"), std::string::npos)
		<< ackToC;
	EXPECT_NE(extractHeaderLine(ackToC, "To:").find("tag=ctag"), std::string::npos)
		<< ackToC;
	EXPECT_EQ(branchOf(extractHeaderLine(ackToC, "Via:")), inviteBranch)
		<< "the ACK must travel in the INVITE's own transaction (same branch), or the "
		   "target keeps retransmitting:\n" << ackToC;

	std::string byeToB = findSentTo(sent, transfereeAddr, "BYE sip:");
	ASSERT_FALSE(byeToB.empty())
		<< "the transferee has nobody left on either side — it must not be abandoned there";
	EXPECT_NE(byeToB.find("Call-ID: " + callId), std::string::npos) << byeToB;

	EXPECT_FALSE(handler.getSession(legCallId).has_value());
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
}

// The transferee can give up while the target is still ringing. There is no
// dialog to BYE at that point — the target has sent no To-tag — so the only
// correct teardown is a CANCEL of the INVITE the server still has outstanding
// (RFC 3261 §9.1). Without it the target rings on after everyone has gone.
TEST(BlindTransfer, TransfereeHangingUpWhileTheTargetRingsCancelsTheLeg)
{
	SentList sent;
	RequestsHandler handler("192.168.37.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.37.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.37.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.37.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.37.10", "reg-100h"));
	handler.handle(makeRegister("106", "192.168.37.20", "reg-106h"));
	handler.handle(makeRegister("107", "192.168.37.30", "reg-107h"));

	const std::string callId = "blindxfer-197-giveup";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));
	ASSERT_FALSE(findSentTo(sent, targetAddr, "INVITE sip:107@").empty());

	{
		std::string raw =
			"BYE sip:100@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.37.20:5060;branch=z9hG4bKgiveup\r\n"
			"From: <sip:106@server>;tag=btag\r\n"
			"To: <sip:100@server>;tag=atag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 5 BYE\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transfereeAddr));
	}

	EXPECT_FALSE(findSentTo(sent, targetAddr, "CANCEL sip:107@").empty())
		<< "the still-ringing target must be CANCELled, not left ringing";
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
}

// Once the bridge is up, a BYE from either survivor must reach the other — they
// are on two separate dialogs that only the server's bookkeeping links, so the
// raw BYE cannot simply be forwarded (the far phone would 481 a Call-ID it has
// never held). Same contract the attended splice has, now exercised for blind.
TEST(BlindTransfer, PostTransferByeFromTheTransfereeReachesTheTarget)
{
	SentList sent;
	RequestsHandler handler("192.168.38.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.38.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.38.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.38.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.38.10", "reg-100i"));
	handler.handle(makeRegister("106", "192.168.38.20", "reg-106i"));
	handler.handle(makeRegister("107", "192.168.38.30", "reg-107i"));

	const std::string callId = "blindxfer-197-teardown";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId = extractHeaderLine(inviteToC, "Call-ID:");
	{
		std::string body = sdpBodyFor("10.3.3.3", 30003);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			extractHeaderLine(inviteToC, "Via:") + "\r\n" +
			extractHeaderLine(inviteToC, "From:") + "\r\n"
			"To: <sip:107@192.168.38.1:5060>;tag=ctag\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:107@192.168.38.30:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}
	ASSERT_TRUE(handler.getSession(legCallId).has_value());

	{
		std::string raw =
			"BYE sip:100@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.38.20:5060;branch=z9hG4bKbye2\r\n"
			"From: <sip:106@server>;tag=btag\r\n"
			"To: <sip:100@server>;tag=atag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 6 BYE\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transfereeAddr));
	}

	std::string byeToC = findSentTo(sent, targetAddr, "BYE sip:");
	ASSERT_FALSE(byeToC.empty()) << "the target must be told the call ended";
	EXPECT_NE(byeToC.find(legCallId), std::string::npos)
		<< "and told inside ITS OWN dialog, not the transferee's:\n" << byeToC;
	// ...with that dialog's real identities in the right slots: From is the side
	// the server impersonates (the transferee it stood in for), To is C's own
	// tagged address. A phone drops a BYE whose From/To it does not recognise, so
	// a Call-ID check alone would pass over a BYE C simply ignores.
	EXPECT_NE(extractHeaderLine(byeToC, "From:").find("sip:106@"), std::string::npos)
		<< byeToC;
	EXPECT_NE(extractHeaderLine(byeToC, "To:").find("tag=ctag"), std::string::npos)
		<< byeToC;
	EXPECT_FALSE(handler.getSession(legCallId).has_value());
	EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value());
}

// A REFER retransmit (the transferor's 202 was lost — UDP, and a phone retries
// until it sees one) must not run the transfer a second time. The A-B dialog is
// by then the transferee's half of a bridge, so a second pass would invite the
// target again, BYE a transferor already gone, and overwrite the bridge link,
// leaving the FIRST leg orphaned: ringing, with nothing left pointing at it.
TEST(BlindTransfer, ReferRetransmitIsAcceptedWithoutStartingASecondTransfer)
{
	SentList sent;
	RequestsHandler handler("192.168.39.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.39.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.39.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.39.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.39.10", "reg-100j"));
	handler.handle(makeRegister("106", "192.168.39.20", "reg-106j"));
	handler.handle(makeRegister("107", "192.168.39.30", "reg-107j"));

	const std::string callId = "blindxfer-197-retx";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));

	const size_t beforeRefer = sent.size();
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	int invitesToTarget = 0, byesToTransferor = 0, acceptedToTransferor = 0;
	for (size_t i = beforeRefer; i < sent.size(); ++i)
	{
		if (!sent[i].second) continue;
		const std::string raw = sent[i].second->toString();
		if (sent[i].first.sin_addr.s_addr == targetAddr.sin_addr.s_addr &&
			raw.rfind("INVITE sip:107@", 0) == 0) ++invitesToTarget;
		if (sent[i].first.sin_addr.s_addr == transferorAddr.sin_addr.s_addr)
		{
			if (raw.rfind("BYE ", 0) == 0) ++byesToTransferor;
			if (raw.rfind("SIP/2.0 202", 0) == 0) ++acceptedToTransferor;
		}
	}
	EXPECT_EQ(invitesToTarget, 1) << "the target must be invited exactly once";
	EXPECT_EQ(byesToTransferor, 1) << "the transferor must be dropped exactly once";
	// The retransmit is still answered — that is what stops the phone retrying.
	EXPECT_EQ(acceptedToTransferor, 2) << "every REFER must get its own 202";

	// Exactly one transfer leg exists, and it is still the one the bridge names.
	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	auto bLeg = handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(bLeg.has_value());
	EXPECT_EQ(bLeg.value()->getPeerCallID(), extractHeaderLine(inviteToC, "Call-ID:"))
		<< "the bridge must still point at the leg that was actually created";
}

// Issue #257. Reproduces the exact interop-harness failure: a real UA's own
// dialog CSeq has nothing to do with how many requests the PBX has relayed on
// it, and nothing requires it to start anywhere near 1. pjsua's did not --
// the REFER that started this class of failure carried CSeq 15353. A swap
// re-INVITE minted with a hardcoded low CSeq (previously 100) is, from that
// real dialog's point of view, an out-of-order request: RFC 3261 s12.2.2
// requires the transferee's own UA to reject it with 500 Invalid CSeq, which
// is exactly what the interop harness's pjsua target did, and the transferee
// never got the swap and eventually gave up -- "transferee survived=False".
TEST(BlindTransfer, SwapReinviteUsesACseqHigherThanTheDialogsRealOne)
{
	SentList sent;
	RequestsHandler handler("192.168.34.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.34.10"); // A: 100
	const sockaddr_in transfereeAddr = addrFor("192.168.34.20"); // B: 106
	const sockaddr_in targetAddr     = addrFor("192.168.34.30"); // C: 107

	handler.handle(makeRegister("100", "192.168.34.10", "reg-100e"));
	handler.handle(makeRegister("106", "192.168.34.20", "reg-106e"));
	handler.handle(makeRegister("107", "192.168.34.30", "reg-107e"));

	const std::string callId = "blindxfer-257-highcseq";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag257", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag257", sdpBodyFor("10.2.2.2", 20002));

	// A REFER with a CSeq well past the old hardcoded 100 -- the exact shape a
	// real, already-established call from a real UA produces. Built directly
	// (not via makeRefer(), which hardcodes CSeq 2) since this test's whole
	// point is a high one.
	{
		std::string raw =
			"REFER sip:106@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.34.10:5060;branch=z9hG4bKref" + callId + "\r\n"
			"From: <sip:100@server>;tag=atag257\r\n"
			"To: <sip:106@server>;tag=btag257\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 15353 REFER\r\n"
			"Max-Forwards: 70\r\n"
			"Refer-To: <sip:107@server>\r\n"
			"Contact: <sip:100@192.168.34.10:5060>\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, transferorAddr));
	}

	// C answers, which is what triggers the swap re-INVITE toward B.
	std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
	ASSERT_FALSE(inviteToC.empty());
	const std::string legCallId = extractHeaderLine(inviteToC, "Call-ID:");
	const std::string legVia    = extractHeaderLine(inviteToC, "Via:");
	const std::string legFrom   = extractHeaderLine(inviteToC, "From:");
	{
		std::string body = sdpBodyFor("10.3.3.3", 30003);
		std::string raw =
			"SIP/2.0 200 OK\r\n" +
			legVia + "\r\n" +
			legFrom + "\r\n"
			"To: <sip:107@192.168.34.1:5060>;tag=ctag257\r\n" +
			legCallId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Contact: <sip:107@192.168.34.30:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
	}

	std::string reinviteToB = findSentTo(sent, transfereeAddr, "INVITE sip:106@");
	ASSERT_FALSE(reinviteToB.empty()) << "the transferee must still be re-INVITEd";

	std::string cseqLine = extractHeaderLine(reinviteToB, "CSeq:");
	ASSERT_FALSE(cseqLine.empty()) << reinviteToB;
	long cseqNum = std::strtol(cseqLine.c_str() + cseqLine.find(':') + 1, nullptr, 10);
	EXPECT_GT(cseqNum, 15353)
		<< "the swap re-INVITE's CSeq must be higher than the REFER's own "
		   "(15353) -- a real UA's dialog layer rejects anything lower or equal "
		   "as out of order (RFC 3261 s12.2.2), which is the exact bug this "
		   "test reproduces:\n" << reinviteToB;

	// The rest of the swap still behaves exactly as the CSeq-100 test above
	// proves in detail -- this test is narrowly about the CSeq, not a repeat
	// of that coverage.
	EXPECT_NE(reinviteToB.find("c=IN IP4 10.3.3.3"), std::string::npos) << reinviteToB;
}

// Issue #402: the refer NOTIFY and the BYE both go to the transferor on the
// REFER's own dialog. They shared a hardcoded CSeq 2, so a real UA accepted the
// NOTIFY and answered the BYE 500 Invalid CSeq -- the transferor was never
// dropped by it. Each must be above everything the dialog carried (INVITE 1,
// REFER 2), and the BYE above the NOTIFY sent just before it.
TEST(BlindTransfer, NotifyAndByeToTheTransferorGetDistinctIncreasingCSeqs)
{
	SentList sent;
	RequestsHandler handler("192.168.30.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.30.10");
	const sockaddr_in transfereeAddr = addrFor("192.168.30.20");

	handler.handle(makeRegister("100", "192.168.30.10", "reg-100-402"));
	handler.handle(makeRegister("106", "192.168.30.20", "reg-106-402"));
	handler.handle(makeRegister("107", "192.168.30.30", "reg-107-402"));

	const std::string callId = "blindxfer-402";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	sent.clear();

	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	auto cseqOf = [](const std::string& raw) -> long {
		const auto at = raw.find("CSeq: ");
		return at == std::string::npos ? -1 : std::stol(raw.substr(at + 6));
	};
	std::vector<long> notifies, byes;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg || addr.sin_addr.s_addr != transferorAddr.sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.find("Call-ID: " + callId + "\r\n") == std::string::npos) continue;
		if (raw.rfind("NOTIFY sip:", 0) == 0) notifies.push_back(cseqOf(raw));
		if (raw.rfind("BYE sip:", 0) == 0) byes.push_back(cseqOf(raw));
	}
	ASSERT_EQ(notifies.size(), 1u) << "exactly one refer NOTIFY to the transferor";
	ASSERT_EQ(byes.size(), 1u) << "exactly one BYE to the transferor";
	EXPECT_GT(notifies[0], 2) << "NOTIFY must go above the REFER's CSeq (2) on this dialog";
	EXPECT_GT(byes[0], notifies[0])
		<< "BYE CSeq " << byes[0] << " must exceed the NOTIFY's " << notifies[0]
		<< " sent just before it on the same dialog";
}

// #402 review: every inbound request's CSeq feeds the dialog's floor, so a forged
// one must not be able to poison it. Two forgeries on the A-B dialog before the
// REFER: one from A's own address carrying CSeq 4294967295 (>= 2^31, illegal per
// RFC 3261 s8.1.1.5 -- would have wrapped the server's next CSeq to 0), and one
// with a LEGAL but huge CSeq from an address that is not a party to the dialog.
// Neither may move the NOTIFY/BYE the server then sends the transferor.
TEST(BlindTransfer, ForgedInDialogCSeqsCannotPoisonTheServersNextCSeq)
{
	SentList sent;
	RequestsHandler handler("192.168.30.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	const sockaddr_in transferorAddr = addrFor("192.168.30.10");
	const sockaddr_in transfereeAddr = addrFor("192.168.30.20");
	const sockaddr_in strangerAddr   = addrFor("192.168.30.99");

	handler.handle(makeRegister("100", "192.168.30.10", "reg-100-402f"));
	handler.handle(makeRegister("106", "192.168.30.20", "reg-106-402f"));
	handler.handle(makeRegister("107", "192.168.30.30", "reg-107-402f"));

	const std::string callId = "blindxfer-402-forged";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));

	auto forgedInfo = [&](const sockaddr_in& from, const std::string& cseq) {
		std::string raw =
			"INFO sip:106@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + std::string(inet_ntoa(from.sin_addr)) + ":5060;branch=z9hG4bKforge" + cseq + "\r\n"
			"From: <sip:100@server>;tag=atag\r\n"
			"To: <sip:106@server>;tag=btag\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: " + cseq + " INFO\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, from));
	};
	forgedInfo(transferorAddr, "4294967295");   // illegal value, plausible source
	forgedInfo(strangerAddr,   "1000000");      // legal value, not a dialog party
	sent.clear();

	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));

	auto cseqOf = [](const std::string& raw) -> long long {
		const auto at = raw.find("CSeq: ");
		return at == std::string::npos ? -1 : std::stoll(raw.substr(at + 6));
	};
	long long notifyCSeq = -1, byeCSeq = -1;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg || addr.sin_addr.s_addr != transferorAddr.sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.find("Call-ID: " + callId + "\r\n") == std::string::npos) continue;
		if (raw.rfind("NOTIFY sip:", 0) == 0) notifyCSeq = cseqOf(raw);
		if (raw.rfind("BYE sip:", 0) == 0) byeCSeq = cseqOf(raw);
	}
	const long long limit = 2147483648LL;   // 2^31
	ASSERT_GT(notifyCSeq, 2) << "NOTIFY must still go above the REFER's CSeq";
	EXPECT_LT(notifyCSeq, 1000000) << "a non-party's CSeq must not move the dialog's floor";
	EXPECT_GT(byeCSeq, notifyCSeq);
	EXPECT_LT(byeCSeq, limit) << "never 2^31 or more (RFC 3261 s8.1.1.5), and in particular never wrapped";
}

// ── #715: a pool refusal must not leave a session half-done ────────────────────
// The message pool is a fixed static array (no heap fallback since #409), so
// holding slots is how these tests starve exactly the draw they target. Each
// test releases what it holds before it ends: the pool is shared process-wide.
namespace
{
	// Take every free pool slot except `spare`, and return what was taken.
	std::vector<std::shared_ptr<SipMessage>> holdAllButSpare(size_t spare)
	{
		std::vector<std::shared_ptr<SipMessage>> held;
		for (size_t i = 0;; ++i)
		{
			auto m = makeRegister("199", "192.168.30.99", "hold715-" + std::to_string(i));
			if (!m) break;
			held.push_back(std::move(m));
		}
		for (size_t i = 0; i < spare && !held.empty(); ++i) held.pop_back();
		return held;
	}

	std::string inviteRaw(const std::string& callId, const std::string& fromExt, const std::string& fromIp,
		const std::string& toExt)
	{
		const std::string sdp = sdpBodyFor(fromIp, 10001);
		return
			"INVITE sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + fromIp + ":5060;branch=z9hG4bKi" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:" + fromExt + "@" + fromIp + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp;
	}
}

// onInvite drew the relay message AFTER publishing the session, so a refused
// draw left an Invited session with no ring timer and nothing on the wire, and
// the caller's retransmit was then dropped as a duplicate of that session.
TEST(PoolRefusalAfterCommit, AnInviteWhoseRelayCannotBeDrawnPublishesNoSession)
{
	SentList sent;
	RequestsHandler handler("192.168.30.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const sockaddr_in callerAddr = addrFor("192.168.30.10");
	const sockaddr_in calleeAddr = addrFor("192.168.30.20");
	handler.handle(makeRegister("100", "192.168.30.10", "reg-100"));
	handler.handle(makeRegister("106", "192.168.30.20", "reg-106"));

	const std::string callId = "pool715-invite";
	const std::string raw = inviteRaw(callId, "100", "192.168.30.10", "106");
	{
		auto held = holdAllButSpare(1);   // one slot left: the INVITE datagram itself
		auto invite = RequestsHandler::getMessageFromPool(raw, callerAddr);
		ASSERT_NE(invite, nullptr) << "the datagram takes the last free slot";
		handler.handle(invite);
		EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value())
			<< "a refused relay draw must publish no session";
		EXPECT_TRUE(findSentTo(sent, calleeAddr, "Call-ID: " + callId).empty())
			<< "and nothing reaches the callee";
	}

	// Positive control, and the point of the fix: the caller's retransmit is a
	// fresh INVITE, not a duplicate of a leaked session.
	handler.handle(RequestsHandler::getMessageFromPool(raw, callerAddr));
	EXPECT_TRUE(handler.getSession("Call-ID: " + callId).has_value())
		<< "with capacity back, the retransmit creates the session";
	EXPECT_FALSE(findSentTo(sent, calleeAddr, "Call-ID: " + callId).empty())
		<< "and is relayed to the callee";
}

// tick() skipped endCall() when the hunt's 480 could not be drawn. The ring timer
// is already cleared by then, so nothing reaped the Invited session again.
TEST(PoolRefusalAfterCommit, ExhaustedHuntEndsTheSessionEvenWhenTheFinalCannotBeDrawn)
{
	auto run = [](bool starve, const std::string& callId, bool& gone, bool& got480) {
		SentList sent;
		RequestsHandler handler("192.168.30.1", 5060,
			[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			});
		const sockaddr_in callerAddr = addrFor("192.168.30.10");
		handler.handle(makeRegister("100", "192.168.30.10", "reg-100"));
		handler.handle(makeRegister("106", "192.168.30.20", "reg-106"));
		handler.setRingGroup("620", "106", "hunt");

		handler.handle(RequestsHandler::getMessageFromPool(
			inviteRaw(callId, "100", "192.168.30.10", "620"), callerAddr));
		ASSERT_TRUE(handler.getSession("Call-ID: " + callId).has_value()) << "the hunt must start";
		handler.getSession("Call-ID: " + callId).value()->armRingTimer(
			std::chrono::steady_clock::now() - std::chrono::seconds(1));
		{
			std::vector<std::shared_ptr<SipMessage>> held;
			if (starve) held = holdAllButSpare(0);
			handler.tick();
		}
		gone = !handler.getSession("Call-ID: " + callId).has_value();
		got480 = !findSentTo(sent, callerAddr, "SIP/2.0 480").empty();
	};

	bool gone = false, got480 = false;
	run(/*starve=*/true, "pool715-hunt-starved", gone, got480);
	EXPECT_TRUE(gone) << "the exhausted hunt's session must end even though its 480 was refused";
	EXPECT_FALSE(got480) << "no 480 was drawn, so none was sent";

	// Positive control: with a free pool the same flow answers 480 and ends the session.
	run(/*starve=*/false, "pool715-hunt-free", gone, got480);
	EXPECT_TRUE(gone);
	EXPECT_TRUE(got480) << "with capacity, the caller gets its 480";
}

// onRefer queued the 202 before drawing the messages the transfer needs. A 202
// ends the transferor's non-INVITE transaction, so a later refusal could not be
// retried by a REFER retransmit. Now the refusal is answered 503 instead.
TEST(PoolRefusalAfterCommit, ABlindReferWhoseTransferCannotBeDrawnAnswers503Not202)
{
	auto run = [](size_t spare, const std::string& callId, bool& got202, bool& got503,
		bool& stillConnected, bool& isBridge) {
		SentList sent;
		RequestsHandler handler("192.168.30.1", 5060,
			[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			});
		const sockaddr_in transferorAddr = addrFor("192.168.30.10");
		const sockaddr_in transfereeAddr = addrFor("192.168.30.20");
		handler.handle(makeRegister("100", "192.168.30.10", "reg-100"));
		handler.handle(makeRegister("106", "192.168.30.20", "reg-106"));
		handler.handle(makeRegister("107", "192.168.30.30", "reg-107"));
		connectCall(handler, sent, callId,
			"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
			"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
		{
			auto held = holdAllButSpare(spare);
			handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));
		}
		got202 = !findSentTo(sent, transferorAddr, "SIP/2.0 202 Accepted").empty();
		got503 = !findSentTo(sent, transferorAddr, "SIP/2.0 503").empty();
		auto s = handler.getSession("Call-ID: " + callId);
		stillConnected = s.has_value();
		isBridge = s.has_value() && s.value()->isTransferBridge();
	};

	bool got202 = false, got503 = false, connected = false, bridge = false;
	run(/*spare=*/2, "pool715-refer-starved", got202, got503, connected, bridge);   // the datagram + the 202's slot
	EXPECT_FALSE(got202) << "a REFER whose transfer cannot be built must not be answered 202";
	EXPECT_TRUE(got503) << "it is refused with a 503 the transferor can act on";
	EXPECT_TRUE(connected) << "the call it tried to transfer is untouched";
	EXPECT_FALSE(bridge) << "and was not turned into a transfer bridge";

	// Positive control: with capacity the same REFER is accepted and the transfer starts.
	run(/*spare=*/1000, "pool715-refer-free", got202, got503, connected, bridge);
	EXPECT_TRUE(got202);
	EXPECT_FALSE(got503);
	EXPECT_TRUE(bridge);
}

// ── #1124: a provisional from the blind-transfer target is the PBX's ─────────
namespace
{
	size_t countTo(const SentList& sent, size_t from, const sockaddr_in& addr)
	{
		size_t n = 0;
		for (size_t i = from; i < sent.size(); ++i)
		{
			if (sent[i].first.sin_addr.s_addr == addr.sin_addr.s_addr &&
				sent[i].first.sin_port == addr.sin_port) ++n;
		}
		return n;
	}

	// 100 and 106 connected, 100 REFERs 106 to 107, 107 answers the PBX's INVITE
	// with `status`. Returns how many messages went to 106 after that answer.
	size_t targetProvisionalReachesTransferee(const std::string& status)
	{
		SentList sent;
		RequestsHandler handler("192.168.33.1", 5060,
			[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			});
		const sockaddr_in transferorAddr = addrFor("192.168.33.10");
		const sockaddr_in transfereeAddr = addrFor("192.168.33.20");
		const sockaddr_in targetAddr     = addrFor("192.168.33.30");
		handler.handle(makeRegister("100", "192.168.33.10", "reg-100p"));
		handler.handle(makeRegister("106", "192.168.33.20", "reg-106p"));
		handler.handle(makeRegister("107", "192.168.33.30", "reg-107p"));
		const std::string callId = "blindxfer-1124";
		connectCall(handler, sent, callId,
			"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
			"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
		handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));
		const std::string inviteToC = findSentTo(sent, targetAddr, "INVITE sip:107@");
		EXPECT_FALSE(inviteToC.empty());
		if (inviteToC.empty()) return 9999;
		const size_t before = sent.size();
		std::string raw =
			"SIP/2.0 " + status + "\r\n" +
			extractHeaderLine(inviteToC, "Via:") + "\r\n" +
			extractHeaderLine(inviteToC, "From:") + "\r\n"
			"To: <sip:107@192.168.33.1:5060>;tag=ctag\r\n" +
			extractHeaderLine(inviteToC, "Call-ID:") + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Content-Length: 0\r\n\r\n";
		handler.handle(RequestsHandler::getMessageFromPool(raw, targetAddr));
		return countTo(sent, before, transfereeAddr);
	}
}

TEST(BlindTransfer, TheTargets100TryingIsNotRelayedToTheTransferee)
{
	EXPECT_EQ(targetProvisionalReachesTransferee("100 Trying"), 0u);
}

TEST(BlindTransfer, TheTargets180IsStillNotRelayedToTheTransferee)
{
	EXPECT_EQ(targetProvisionalReachesTransferee("180 Ringing"), 0u);
}

TEST(Trying, AnOrdinaryCalleesHundredTryingStillReachesTheCaller)
{
	SentList sent;
	RequestsHandler handler("192.168.33.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const sockaddr_in callerAddr = addrFor("192.168.33.10");
	const sockaddr_in calleeAddr = addrFor("192.168.33.20");
	handler.handle(makeRegister("100", "192.168.33.10", "reg-100q"));
	handler.handle(makeRegister("106", "192.168.33.20", "reg-106q"));
	const std::string sdp = sdpBodyFor("10.1.1.1", 10001);
	std::string inv =
		"INVITE sip:106@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.33.10:5060;branch=z9hG4bKitry\r\n"
		"From: <sip:100@server>;tag=atag\r\n"
		"To: <sip:106@server>\r\n"
		"Call-ID: trying-1124\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Contact: <sip:100@192.168.33.10:5060>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp;
	handler.handle(RequestsHandler::getMessageFromPool(inv, callerAddr));
	const std::string fork = findSentTo(sent, calleeAddr, "INVITE sip:106@");
	ASSERT_FALSE(fork.empty());
	const size_t before = sent.size();
	std::string raw =
		"SIP/2.0 100 Trying\r\n" +
		extractHeaderLine(fork, "Via:") + "\r\n" +
		extractHeaderLine(fork, "From:") + "\r\n"
		"To: <sip:106@server>\r\n"
		"Call-ID: trying-1124\r\n"
		"CSeq: 1 INVITE\r\n"
		"Content-Length: 0\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(raw, calleeAddr));
	size_t n = 0;
	for (size_t i = before; i < sent.size(); ++i)
	{
		if (sent[i].first.sin_addr.s_addr == callerAddr.sin_addr.s_addr &&
			sent[i].second->toString().find("SIP/2.0 100") == 0) ++n;
	}
	EXPECT_EQ(n, 1u);
}

// ── #1124, Rule 5: a 911 call's provisionals are untouched by the new claims ──
// The claims match a blind-transfer leg or a Call-ID pending a transfer splice.
// An emergency-flagged session is neither, even while an unrelated blind transfer
// is in flight: its callee's 100 and 180 reach the caller exactly once each.
TEST(BlindTransfer, AnEmergencyCallsProvisionalsStillReachTheCallerDuringAnUnrelatedTransfer)
{
	SentList sent;
	RequestsHandler handler("192.168.33.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const sockaddr_in callerAddr = addrFor("192.168.33.10");
	const sockaddr_in calleeAddr = addrFor("192.168.33.20");
	const sockaddr_in xferorAddr = addrFor("192.168.33.40");
	const sockaddr_in xfereeAddr = addrFor("192.168.33.50");
	const sockaddr_in targetAddr = addrFor("192.168.33.30");
	handler.handle(makeRegister("100", "192.168.33.10", "reg-100e"));
	handler.handle(makeRegister("106", "192.168.33.20", "reg-106e"));
	handler.handle(makeRegister("108", "192.168.33.40", "reg-108e"));
	handler.handle(makeRegister("109", "192.168.33.50", "reg-109e"));
	handler.handle(makeRegister("107", "192.168.33.30", "reg-107e"));

	// An unrelated blind transfer in flight (108 moves 109 to 107).
	connectCall(handler, sent, "xfer-unrelated-1124",
		"108", xferorAddr, "xtag", sdpBodyFor("10.4.4.4", 40004),
		"109", xfereeAddr, "ytag", sdpBodyFor("10.5.5.5", 50005));
	const size_t beforeRefer = sent.size();
	handler.handle(makeRefer("xfer-unrelated-1124", "108", xferorAddr, "xtag", "109", "ytag", "107"));
	// #1150: the transfer really started, or the rest of this test proves nothing.
	size_t invitesToTarget = 0;
	for (size_t i = beforeRefer; i < sent.size(); ++i)
	{
		if (sent[i].first.sin_addr.s_addr == targetAddr.sin_addr.s_addr &&
			sent[i].second->toString().rfind("INVITE sip:107@", 0) == 0) ++invitesToTarget;
	}
	ASSERT_EQ(invitesToTarget, 1u) << "the unrelated transfer must be in flight";

	// The emergency-flagged call, still ringing.
	const std::string sdp = sdpBodyFor("10.1.1.1", 10001);
	const std::string inv =
		"INVITE sip:106@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.33.10:5060;branch=z9hG4bKiemg\r\n"
		"From: <sip:100@server>;tag=etag\r\n"
		"To: <sip:106@server>\r\n"
		"Call-ID: emergency-1124\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Contact: <sip:100@192.168.33.10:5060>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp;
	handler.handle(RequestsHandler::getMessageFromPool(inv, callerAddr));
	const std::string fork = findSentTo(sent, calleeAddr, "INVITE sip:106@");
	ASSERT_FALSE(fork.empty());
	auto sess = handler.getSession("Call-ID: emergency-1124");
	ASSERT_TRUE(sess.has_value());
	sess.value()->setEmergency(true);

	const std::string head =
		extractHeaderLine(fork, "Via:") + "\r\n" + extractHeaderLine(fork, "From:") + "\r\n"
		"To: <sip:106@server>\r\nCall-ID: emergency-1124\r\nCSeq: 1 INVITE\r\n"
		"Content-Length: 0\r\n\r\n";
	const size_t before = sent.size();
	handler.handle(RequestsHandler::getMessageFromPool("SIP/2.0 100 Trying\r\n" + head, calleeAddr));
	handler.handle(RequestsHandler::getMessageFromPool("SIP/2.0 180 Ringing\r\n" + head, calleeAddr));
	size_t trying = 0, ringing = 0, other = 0;
	for (size_t i = before; i < sent.size(); ++i)
	{
		if (sent[i].first.sin_addr.s_addr != callerAddr.sin_addr.s_addr) continue;
		const std::string raw = sent[i].second->toString();
		if (raw.rfind("SIP/2.0 100", 0) == 0) ++trying;
		else if (raw.rfind("SIP/2.0 180", 0) == 0) ++ringing;
		else ++other;
	}
	EXPECT_EQ(trying, 1u);
	EXPECT_EQ(ringing, 1u);
	EXPECT_EQ(other, 0u);
}

// #1123: a blind transfer's dialogs are linked by peerCallID but are not a splice
// pair; an admin kill of the transferee still BYEs it on its own dialog.
TEST(BlindTransfer, KillingTheTransfereeStillByesItOnItsOwnDialog)
{
	SentList sent;
	RequestsHandler handler("192.168.33.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	const sockaddr_in transferorAddr = addrFor("192.168.33.10");
	const sockaddr_in transfereeAddr = addrFor("192.168.33.20");
	handler.handle(makeRegister("100", "192.168.33.10", "reg-100k"));
	handler.handle(makeRegister("106", "192.168.33.20", "reg-106k"));
	handler.handle(makeRegister("107", "192.168.33.30", "reg-107k"));
	const std::string callId = "blindxfer-1123";
	connectCall(handler, sent, callId,
		"100", transferorAddr, "atag", sdpBodyFor("10.1.1.1", 10001),
		"106", transfereeAddr, "btag", sdpBodyFor("10.2.2.2", 20002));
	handler.handle(makeRefer(callId, "100", transferorAddr, "atag", "106", "btag", "107"));
	sent.clear();
	ASSERT_TRUE(handler.forceDisconnect("106"));
	handler.handle(RequestsHandler::getMessageFromPool(
		"OPTIONS sip:server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.33.99:5060;branch=z9hG4bKflushk\r\n"
		"From: <sip:probe@server>;tag=probetag\r\n"
		"To: <sip:server@server>\r\n"
		"Call-ID: flush-1123\r\n"
		"CSeq: 1 OPTIONS\r\n"
		"Max-Forwards: 70\r\n"
		"Content-Length: 0\r\n\r\n", addrFor("192.168.33.99")));
	size_t onOwn = 0, other = 0;
	for (const auto& [a, m] : sent)
	{
		if (!m || a.sin_addr.s_addr != transfereeAddr.sin_addr.s_addr) continue;
		const std::string raw = m->toString();
		if (raw.rfind("BYE ", 0) != 0) continue;
		if (raw.find("Call-ID: " + callId) != std::string::npos) ++onOwn; else ++other;
	}
	EXPECT_EQ(onOwn, 1u);
	EXPECT_EQ(other, 0u);
}
