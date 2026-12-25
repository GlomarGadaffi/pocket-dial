// AnchorRouting_test.cpp — wiring the AnchorClient/MediaBridge/TelephonyProvider
// extension point (docs/FEATURE_ROADMAP.md's "Anchored media") into call routing.
//
// AnchorClient_test.cpp already proves LoopbackAnchorClient's own contract in
// isolation, and MediaBridge_test.cpp already proves the AnchorClient <-> MediaBridge
// <-> PlayoutBuffer rx-fanout wiring a caller (RequestsHandler) is expected to do.
// What was missing, and what this file covers, is RequestsHandler actually doing
// that wiring at boot and routing a real dial to it: virtual extension 555 bridges
// a registered caller to whichever AnchorClient the provider registry selected
// (Loopback here, for deterministic, no-network testing — a second real
// implementation, TelephonyAnchorClient, exists but isn't exercised by this
// host suite) — driven end to end through RequestsHandler::handle(), the same
// style ConferenceRoom_test.cpp uses for the 888 intercept.
//
// Deliberately NOT asserted here: PlayoutBuffer contents. ConferenceRoom_test.cpp's
// file comment explains why -- RtpSender.cpp's "Linux desktop" branch spawns a REAL
// background pacer thread the moment startBridge() succeeds, racing any test that
// reads the playout buffer directly, and this test has no handle on the anchor
// bridges' senders to stop it first. The anchor-audio rx-fanout itself is already
// proven, thread-free, by MediaBridge_test.cpp's
// AnchorAudioReachesPlayoutBufferThroughRxFanout.

#include <algorithm>
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "AlertCapture.hpp"
#include "LoopbackAnchorClient.hpp"
#include "PoolConfig.hpp"
#include "RequestsHandler.hpp"
#include "Witness.hpp"
#include "support/AllocCounter.hpp"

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
		const std::string& srcIp, const std::string& callId, int rtpPort = 10000)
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
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKi" + callId + "\r\n"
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

	std::shared_ptr<SipMessage> makeBye(const std::string& fromExt, const std::string& toExt,
		const std::string& srcIp, const std::string& callId)
	{
		std::string raw =
			"BYE sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKb" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>;tag=srv" + callId + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 2 BYE\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	// A phone's in-dialog re-INVITE — issue #218. `toHeaderLine` is the exact
	// FULL "To: ...;tag=..." line the ORIGINAL 200 OK carried, straight from
	// toHeaderOf() below — not a fresh one, since this is a request on an
	// already-established dialog. `direction` is the SDP attribute line to
	// offer ("a=sendonly\r\n" for hold, "a=sendrecv\r\n" for resume).
	// The CANCEL for makeInvite()'s INVITE: same Request-URI, Via branch, From,
	// To (no tag), Call-ID and CSeq number (RFC 3261 §9.1).
	std::shared_ptr<SipMessage> makeCancel(const std::string& fromExt, const std::string& toExt,
		const std::string& srcIp, const std::string& callId)
	{
		std::string raw =
			"CANCEL sip:" + toExt + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKi" + callId + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			"To: <sip:" + toExt + "@server>\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: 1 CANCEL\r\n"
			"Max-Forwards: 70\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	std::shared_ptr<SipMessage> makeHoldReinvite(const std::string& fromExt,
		const std::string& toHeaderLine, const std::string& srcIp, const std::string& callId,
		int cseq, const std::string& direction, int rtpPort = 10000)
	{
		std::string body =
			"v=0\r\n"
			"o=- 0 0 IN IP4 " + srcIp + "\r\n"
			"s=-\r\n"
			"c=IN IP4 " + srcIp + "\r\n"
			"t=0 0\r\n"
			"m=audio " + std::to_string(rtpPort) + " RTP/AVP 0\r\n"
			"a=rtpmap:0 PCMU/8000\r\n" + direction;
		std::string raw =
			"INVITE sip:555@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKih" + callId + std::to_string(cseq) + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			+ toHeaderLine + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: " + std::to_string(cseq) + " INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:" + fromExt + "@" + srcIp + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	// Issue #263: the legacy RFC 2543 hold shape -- session level says
	// "a=sendrecv" (an explicit, unambiguous "not holding" by direction alone)
	// while the AUDIO section's own connection address is blackholed. Same
	// request shape as makeHoldReinvite() above; the only difference is the
	// body, which needs a session-level line makeHoldReinvite()'s single
	// trailing `direction` parameter cannot express.
	std::shared_ptr<SipMessage> makeLegacyHoldReinvite(const std::string& fromExt,
		const std::string& toHeaderLine, const std::string& srcIp, const std::string& callId,
		int cseq, int rtpPort = 10000)
	{
		std::string body =
			"v=0\r\n"
			"o=- 0 0 IN IP4 " + srcIp + "\r\n"
			"s=-\r\n"
			"c=IN IP4 " + srcIp + "\r\n"
			"t=0 0\r\n"
			"a=sendrecv\r\n"
			"m=audio " + std::to_string(rtpPort) + " RTP/AVP 0\r\n"
			"c=IN IP4 0.0.0.0\r\n"
			"a=rtpmap:0 PCMU/8000\r\n";
		std::string raw =
			"INVITE sip:555@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + srcIp + ":5060;branch=z9hG4bKih" + callId + std::to_string(cseq) + "\r\n"
			"From: <sip:" + fromExt + "@server>;tag=ft" + callId + "\r\n"
			+ toHeaderLine + "\r\n"
			"Call-ID: " + callId + "\r\n"
			"CSeq: " + std::to_string(cseq) + " INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:" + fromExt + "@" + srcIp + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(srcIp));
	}

	// Pulls the FULL "To: ...;tag=..." line out of a sent SipMessage
	// (SipMessage::getTo() already returns the complete raw header line, not
	// just its value — see setTo()'s symmetric contract), for building the
	// next in-dialog request in a test.
	std::string toHeaderOf(const std::shared_ptr<SipMessage>& msg)
	{
		return std::string(msg->getTo());
	}
}

// ── RequestsHandler's 555 intercept: dial -> anchor -> bridge ────────────────────

TEST(AnchorRouting, DialingReservedExtensionReachesAnchorAndBridgeAttaches)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-1"));

	ASSERT_FALSE(sent.empty()) << "501 got no answer from 555";
	const std::string raw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(raw.find("SIP/2.0 200 OK"), std::string::npos)
		<< "dialing the anchor extension should be answered 200 OK, got:\n" << raw;
	EXPECT_NE(raw.find("a=sendrecv"), std::string::npos)
		<< "an anchor leg must be two-way or the bridged audio never reaches the anchor";
	EXPECT_NE(raw.find("RTP/AVP 0"), std::string::npos) << "PCMU only";
	EXPECT_NE(raw.find("Contact: <sip:555"), std::string::npos)
		<< "the answer must come from the anchor extension";

	// A real SIP session was actually allocated for this dialog...
	EXPECT_TRUE(handler.getSession("Call-ID: anchor-1").has_value());

	// ...and — the load-bearing assertion — a MediaBridge really attached and the
	// anchor's makeCall() was really invoked: LoopbackAnchorClient::makeCall()
	// hands back its fixed mock participant id ("mock-part-123") only when it was
	// actually called and that id was actually threaded through to startBridge().
	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-1");
	ASSERT_NE(bridge, nullptr) << "no anchor MediaBridge is bridging this call";
	EXPECT_TRUE(bridge->isActive());
	EXPECT_EQ(bridge->participantId(), "mock-part-123");
	EXPECT_EQ(bridge->callId(), "Call-ID: anchor-1");
}

TEST(AnchorRouting, BindOutboundParticipantReportsAMissingSession)
{
	// Issue #379: the asyncMakeCall() worker's success branch used to call
	// bindOutboundParticipant() and discard the outcome. When the handset
	// CANCELled during the makeCall() round trip, endCall() had already erased
	// the session, the bind silently did nothing, and the freshly created 3CX
	// leg lived on with no local party. The worker now drops the leg whenever
	// the bind reports a miss -- so the miss must actually be reported.
	//
	// The worker itself cannot run in a host test (Loopback is synchronous, so
	// asyncMakeCall() is never dispatched); this pins the signal it acts on.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	// No such session at all: the CANCEL-before-makeCall-returns case.
	EXPECT_FALSE(handler.bindOutboundParticipantForTest("Call-ID: never-existed", "leg-379"))
		<< "a bind onto a torn-down session must report the miss so the caller drops the leg";
	EXPECT_FALSE(handler.bindOutboundParticipantForTest("Call-ID: never-existed", ""))
		<< "an empty leg is nothing to bind (and nothing to drop)";

	// A live anchor session binds normally and says so.
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-379"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-379").has_value());
	EXPECT_TRUE(handler.bindOutboundParticipantForTest("Call-ID: anchor-379", "leg-379"));
	EXPECT_EQ(handler.getSession("Call-ID: anchor-379").value()->getAnchorParticipantId(), "leg-379");
}

TEST(AnchorRouting, EndCallDropsTheOrphanedLegWhenTornDownBeforeAnyBridgeExisted)
{
	// Issue #379 Case B. The test above pins Case A (CANCEL before makeCall()
	// returns -- no session at all). This is the other ordering, reproduced
	// live: makeCall() returns and BINDS successfully, then teardown races in
	// before media ever bridges. endCall()'s existing anchor-drop block only
	// scans _mediaBridges for a slot bound to this Call-ID -- and a
	// MediaBridge is created only once media actually starts, so a call torn
	// down while still ringing finds none. The block used to do nothing in
	// that case: the freshly placed 3CX leg was left live, ringable and
	// billed, with nobody local and nobody left to drop it. Reproduced on
	// hardware: hanging up during setup left the far end ringing, answerable,
	// and up ~40 s with no local party.
	//
	// This cannot go through asyncMakeCall()'s real worker (ESP-only; Loopback
	// is synchronous so it never dispatches on host -- see the Case A test's
	// own comment). It instead constructs the exact STATE endCall() branches
	// on: a session that isAnchor() with its participant id already bound
	// (originateAnchorCall()'s sync path sets both before ANY bridge exists;
	// same "bind lands before the bridge" ordering as the async worker,
	// verified against RequestsHandler.cpp directly), and NO active bridge
	// for its Call-ID -- by stopping the one the sync dial-in path creates
	// alongside it, so this exercises the fallback rather than the primary
	// bridge-found path it sits beside.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-379b"));
	ASSERT_FALSE(sent.empty());
	ASSERT_NE(sent.front().second->toString().find("SIP/2.0 200 OK"), std::string::npos);
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-379b").has_value());
	EXPECT_EQ(handler.getSession("Call-ID: anchor-379b").value()->getAnchorParticipantId(),
		"mock-part-123") << "originateAnchorCall()'s sync path must have bound the leg id "
		"onto the session already, same as the async worker does before any bridge exists";

	// Simulate "torn down before it bridged": stop the bridge the dial-in
	// flow created, WITHOUT going through BYE/CANCEL (which would call
	// endCall() itself and erase the session before this test gets to
	// exercise it). This leaves isForCallId() false for every slot, exactly
	// the state a CANCEL arriving before Answered would find -- while the
	// session, its anchor flag and its participant id are all untouched,
	// exactly as endCall() finds them for a session it has not yet erased.
	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-379b");
	ASSERT_NE(bridge, nullptr);
	bridge->stopBridge();
	ASSERT_FALSE(bridge->isActive());

	// LoopbackAnchorClient::dropCall() delivers its Dropped event on a spawned
	// thread (LoopbackAnchorClient.cpp) -- same poll-with-deadline pattern as
	// AnchorClient_test.cpp's DropCallDeliversDroppedEvent. This OVERWRITES
	// the handler's own anchor event callback (set in its constructor), which
	// is fine here: everything that callback would have routed for this test
	// already happened above (the dial-in's own Answered-equivalent), and the
	// only anchor event left to observe is the one this test triggers.
	std::atomic<bool> gotDrop{false};
	std::string droppedParticipantId;
	handler.anchorClientForTest()->setEventCallback(
		[&gotDrop, &droppedParticipantId](const AnchorClient::CallEvent& ev) {
			if (ev.type == AnchorClient::CallEvent::Dropped)
			{
				droppedParticipantId = ev.participantId;
				gotDrop = true;
			}
		});

	// The teardown that races in before the leg ever bridged. A real CANCEL
	// mid-ring would arrive as onCancel(); a BYE exercises the identical
	// endCall() code path this test targets, and is what ByeReleasesTheBridge...
	// above already uses for the ordinary case.
	sent.clear();
	handler.handle(makeBye("501", "555", "192.168.9.51", "anchor-379b"));

	bool sawOk = false;
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		if (msg && msg->toString().find("SIP/2.0 200 OK") != std::string::npos) sawOk = true;
	}
	EXPECT_TRUE(sawOk) << "the teardown request itself must still be answered";
	EXPECT_FALSE(handler.getSession("Call-ID: anchor-379b").has_value());

	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
	while (!gotDrop.load() && std::chrono::steady_clock::now() < deadline)
		std::this_thread::sleep_for(std::chrono::milliseconds(5));

	EXPECT_TRUE(gotDrop.load())
		<< "endCall() found no active bridge and must have fallen back to the "
		"session's own getAnchorParticipantId() to drop the orphaned leg (#379 "
		"Case B) -- without that fallback nothing here ever calls dropCall(), "
		"and the leg is exactly the one left live on hardware";
	if (gotDrop.load())
	{
		EXPECT_EQ(droppedParticipantId, "mock-part-123")
			<< "must drop the SAME leg the sync path bound, not a stale or empty id";
	}
}

TEST(AnchorRouting, TeardownThatAlreadyDroppedTheLegDoesNotDropItAgain)
{
	// Issue #379 follow-up. The test above pins that endCall() drops a leg no
	// bridge dropped. The converse must hold too: a teardown path that has
	// ALREADY dropped the leg itself must not have endCall() drop it again.
	// Several anchor teardowns (this degraded-audio sweep, the no-answer
	// reaps, inbound all-busy, and the CallEvent::Dropped handler for every
	// far-end hangup) stop the bridge, drop the leg or learn 3CX already did,
	// THEN call endCall(). With the bridge already stopped, endCall()'s bridge
	// loop matches nothing, so a fallback keyed only on "no bridge dropped"
	// drops the same leg a second time: on hardware a second 12 KB worker plus
	// a TLS round trip, under the heap pressure these bugs live in (#328).
	//
	// The Dropped handler itself cannot run here (it is wired only for a
	// non-synchronous anchor -- see RequestsHandler's constructor), so this
	// drives the degraded-audio sweep, which is reachable on host and shares
	// the exact shape: stopBridge(); asyncDropCall(part); endCall().
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-379c"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-379c",
		/*cseq=*/2, "a=sendonly\r\n"));

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-379c");
	ASSERT_NE(bridge, nullptr);
	ASSERT_TRUE(bridge->isHeld());
	const std::vector<uint8_t> tick(160, 0xFF);
	bridge->feedMohTick(tick.data(), tick.size());   // "has worked at least once"

	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr) << "host suite is expected to boot the Loopback anchor";
	loop->stop();   // dead anchor connection -> writes fail -> degraded
	for (int i = 0; i < 30; ++i) bridge->feedMohTick(tick.data(), tick.size());
	ASSERT_TRUE(bridge->isAudioDegraded());

	const unsigned before = loop->dropCallCount();
	handler.tick();
	ASSERT_FALSE(handler.getSession("Call-ID: anchor-379c").has_value());

	// The sweep's own drop runs on a host anchor worker thread; give it, and
	// any (wrong) second drop, time to land before counting.
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
	EXPECT_EQ(loop->dropCallCount(), before + 1)
		<< "the sweep dropped the leg, then endCall()'s fallback dropped it again";
}

TEST(AnchorRouting, LegWhoseStreamNeverOpenedIsDroppedOnce)
{
	// Issue #379: TelephonyAnchorClient::runRxLoop() reports MediaNeverOpened when
	// 3CX refused the leg's GET stream for its whole retry budget. Nothing dropped
	// that leg; on .244 one was still up at 3CX ~25 min later. The handler must
	// drop it, and a later hangup must not drop it a second time. The event
	// callback is wired only for a real anchor, so this drives its handler.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-379d"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-379d").has_value());
	const std::string leg = handler.getSession("Call-ID: anchor-379d").value()->getAnchorParticipantId();
	ASSERT_FALSE(leg.empty());
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);

	const unsigned before = loop->dropCallCount();
	handler.anchorMediaNeverOpenedForTest(leg);
	std::this_thread::sleep_for(std::chrono::milliseconds(200));   // host drop runs on a worker
	EXPECT_EQ(loop->dropCallCount(), before + 1) << "a leg with no inbound audio must be dropped";

	handler.handle(makeBye("501", "555", "192.168.9.51", "anchor-379d"));
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
	EXPECT_EQ(loop->dropCallCount(), before + 1) << "the hangup dropped the same leg again";
}

TEST(AnchorRouting, OrphanLegWhoseStreamNeverOpenedIsDropped)
{
	// Issue #379, the .244 case: the leg's session was already gone, so no
	// teardown would ever drop it.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);

	const unsigned before = loop->dropCallCount();
	handler.anchorMediaNeverOpenedForTest("leg-orphan-379");
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
	EXPECT_EQ(loop->dropCallCount(), before + 1) << "an orphaned leg must be dropped";
}

TEST(AnchorRouting, EmergencyLegWhoseStreamNeverOpenedIsKept)
{
	// Issue #379 + #604: no automated teardown hangs up a 911/933. With no inbound
	// audio the PSAP may still hear the caller. Absence-only, so the same leg
	// without the flag is the positive control at the end.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-379e"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-379e").has_value());
	auto session = handler.getSession("Call-ID: anchor-379e").value();
	const std::string leg = session->getAnchorParticipantId();
	ASSERT_FALSE(leg.empty());
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);

	session->setEmergency(true);
	const unsigned before = loop->dropCallCount();
	handler.anchorMediaNeverOpenedForTest(leg);
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
	EXPECT_EQ(loop->dropCallCount(), before) << "a 911 leg was dropped for missing inbound audio";
	EXPECT_FALSE(session->isAnchorLegReleased());
	EXPECT_NE(handler.anchorBridgeForCallIdForTest("Call-ID: anchor-379e"), nullptr)
		<< "a 911 call's bridge must keep running";

	session->setEmergency(false);   // positive control
	handler.anchorMediaNeverOpenedForTest(leg);
	std::this_thread::sleep_for(std::chrono::milliseconds(200));
	EXPECT_EQ(loop->dropCallCount(), before + 1) << "positive control: the same leg, not a 911, is dropped";
}

TEST(AnchorRouting, PcmaOnlyOfferGets488NotABridgeItCannotDecode)
{
	// Issue #304: MediaBridge::onHandsetRtp only mu-law-decodes, and
	// buildMediaSdp's answer is PCMU-only regardless of what was offered,
	// so a PCMA-only offer must be refused rather than bridged into silence.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("505", "192.168.9.55", "reg-505"));

	sent.clear();
	sockaddr_in s = addrFor("192.168.9.55");
	std::string body =
		"v=0\r\n"
		"o=- 0 0 IN IP4 192.168.9.55\r\n"
		"s=-\r\n"
		"c=IN IP4 192.168.9.55\r\n"
		"t=0 0\r\n"
		"m=audio 10000 RTP/AVP 8\r\n"
		"a=rtpmap:8 PCMA/8000\r\n";
	std::string raw =
		"INVITE sip:555@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.9.55:5060;branch=z9hG4bKanchorpcma\r\n"
		"From: <sip:505@server>;tag=ftanchorpcma\r\n"
		"To: <sip:555@server>\r\n"
		"Call-ID: anchor-pcma\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Contact: <sip:505@192.168.9.55:5060>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
	handler.handle(RequestsHandler::getMessageFromPool(raw, s));

	ASSERT_FALSE(sent.empty()) << "PCMA-only offer to 555 got no response at all";
	const std::string respRaw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(respRaw.find("SIP/2.0 488"), std::string::npos)
		<< "PCMA-only offer should be refused with 488, got:\n" << respRaw;
	EXPECT_FALSE(handler.getSession("Call-ID: anchor-pcma").has_value())
		<< "must refuse before claiming a session";
}

TEST(AnchorRouting, DialPastCapacityIsRefusedWithoutConsumingASession)
{
	// Generalized over the EFFECTIVE limit, not the array size. Those are two
	// different numbers and conflating them is the bug this guards:
	//
	//   * POCKETDIAL_MAX_ANCHOR_CALLS sizes _mediaBridges — the machinery.
	//   * AnchorClient::maxConcurrentCalls() is what the plugged-in provider can
	//     actually drive.
	//
	// This test runs against LoopbackAnchorClient, which hands back the CONSTANT
	// participant id "mock-part-123" (asserted a few tests above). The engine keys
	// its rx-audio fan-out on that id via bridgeForParticipant(), which returns the
	// FIRST match — so a second concurrent loopback call would be signalled fine
	// and then have its audio fed to the first call's bridge. Signalling-only
	// assertions cannot see that, which is exactly why the limit has to be the
	// provider's, and why the loopback reports 1 however large the array grows.
	//
	// Mirrors ConferenceRoom_test.cpp's ConferenceDialIsRefusedWhenTheRoomIsFull.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	ASSERT_NE(handler.anchorClientForTest(), nullptr);
	const int kLimit = static_cast<int>(
		std::min<unsigned>(handler.anchorClientForTest()->maxConcurrentCalls(),
		                   static_cast<unsigned>(POCKETDIAL_MAX_ANCHOR_CALLS)));
	ASSERT_GE(kLimit, 1);
	ASSERT_LE(kLimit + 1, POCKETDIAL_MAX_SESSIONS)
		<< "test assumes the anchor-bridge capacity fills before the session pool does";

	for (int i = 0; i <= kLimit; ++i)
	{
		const std::string ext = "6" + std::to_string(10 + i);
		const std::string ip = "192.168.9." + std::to_string(100 + i);
		const std::string callId = "anchor-busy-" + ext;
		handler.handle(makeRegister(ext, ip, "reg-" + ext));

		sent.clear();
		handler.handle(makeInvite(ext, "555", ip, callId));
		ASSERT_FALSE(sent.empty());
		const std::string raw = sent.front().second ? sent.front().second->toString() : std::string{};

		if (i < kLimit)
		{
			EXPECT_NE(raw.find("SIP/2.0 200 OK"), std::string::npos)
				<< "call " << i << " should have gotten a free bridge slot, got:\n" << raw;
		}
		else
		{
			EXPECT_NE(raw.find("503 Service Unavailable"), std::string::npos)
				<< "a dial past the anchor-bridge capacity must degrade to 503, got:\n" << raw;
			EXPECT_EQ(raw.find("SIP/2.0 200 OK"), std::string::npos)
				<< "never a false 200 for a caller that got no bridge";
			EXPECT_FALSE(handler.getSession("Call-ID: " + callId).has_value())
				<< "a refused anchor dial must not consume a session slot";
		}
	}
}

TEST(AnchorRouting, ByeReleasesTheBridgeAndEndsTheSessionThenTheSlotCanBeReused)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-bye"));
	ASSERT_FALSE(sent.empty());
	ASSERT_NE(sent.front().second->toString().find("SIP/2.0 200 OK"), std::string::npos);
	ASSERT_NE(handler.anchorBridgeForCallIdForTest("Call-ID: anchor-bye"), nullptr);

	sent.clear();
	handler.handle(makeBye("501", "555", "192.168.9.51", "anchor-bye"));

	bool sawOk = false;
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		if (msg && msg->toString().find("SIP/2.0 200 OK") != std::string::npos) sawOk = true;
	}
	EXPECT_TRUE(sawOk) << "the BYE must be answered";
	EXPECT_FALSE(handler.getSession("Call-ID: anchor-bye").has_value());
	EXPECT_EQ(handler.anchorBridgeForCallIdForTest("Call-ID: anchor-bye"), nullptr)
		<< "endCall() must release the bridge, not just the session";

	// The freed slot is really free: a fresh dial succeeds rather than 503ing.
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-after-bye"));
	ASSERT_FALSE(sent.empty());
	EXPECT_NE(sent.front().second->toString().find("SIP/2.0 200 OK"), std::string::npos)
		<< "the slot the first call released must be usable by the next call";
}

// ── Reserved-extension hygiene (mirrors ConferenceRoom_test.cpp's ─────────────────
// ── ConferenceExtensionIsReservedFromForwardsAndRingGroups) ────────────────────────

TEST(AnchorRouting, AnchorExtensionIsReservedFromForwardsRingGroupsAndDialPlan)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeRegister("502", "192.168.9.52", "reg-502"));

	// None of these may take: 555 is a virtual extension, exactly like 777/999/888,
	// so it must never be shadowed by a forward, a ring group, or a dial-plan rule.
	handler.setForward("555", "always", "502");
	handler.setRingGroup("555", "501,502", "ringall");
	handler.setDialRule("555", "group", "600");

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-reserved"));
	ASSERT_FALSE(sent.empty());
	const std::string raw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(raw.find("SIP/2.0 200 OK"), std::string::npos)
		<< "the anchor intercept must still win over any forward/ring-group/dial-plan "
		<< "config for 555, got:\n" << raw;
	EXPECT_NE(raw.find("Contact: <sip:555"), std::string::npos)
		<< "must still be answered as the anchor extension, not redirected to 502";
}

// ── Hold/resume on an anchored leg (issue #218) ──────────────────────────────
//
// Before this fix, onReinvite()/onUpdate() refused a re-INVITE on the anchor
// extension with the same 488 the two genuinely peer-less virtual legs
// (777/888) get — confirmed on hardware: a phone could never hold an
// anchored/trunk call at all, so the far end heard silence (from the phone's
// own local mute), never hold music. These tests drive the fix end to end
// through RequestsHandler::handle() -- the same style the rest of this file
// already uses for the anchor intercept itself.

TEST(AnchorRouting, HoldOnTheAnchorLegIsAnsweredNotRefused)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-hold"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);
	ASSERT_NE(toLine.find(";tag="), std::string::npos)
		<< "the original 200 OK must have minted a to-tag, got: " << toLine;

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-hold");
	ASSERT_NE(bridge, nullptr);
	ASSERT_FALSE(bridge->isHeld());

	sent.clear();
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-hold",
		/*cseq=*/2, "a=sendonly\r\n"));

	ASSERT_FALSE(sent.empty()) << "the hold re-INVITE got no answer at all";
	const std::string holdRaw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(holdRaw.find("SIP/2.0 200 OK"), std::string::npos)
		<< "a hold on the anchor leg must be ANSWERED, not refused with 488 -- "
		<< "this is the exact bug (#218): the caller never actually put the "
		<< "call on hold, so the far end heard silence instead of hold music. Got:\n"
		<< holdRaw;
	EXPECT_EQ(holdRaw.find("SIP/2.0 488"), std::string::npos) << holdRaw;

	EXPECT_TRUE(bridge->isHeld())
		<< "the bridge must switch to held mode so the anchor hears hold music "
		<< "instead of the handset";

	auto session = handler.getSession("Call-ID: anchor-hold");
	ASSERT_TRUE(session.has_value());
	EXPECT_EQ(session.value()->getState(), Session::State::Held);
}

// Issue #445 (the #425 rule): the hold answer is a 2xx to a target-refresh
// request, so its Contact becomes the phone's new remote target.
// answerAnchorReinvite() built it by cloning the request, which carried the
// PHONE's own Contact: after one hold the phone targeted itself and its BYE
// looped back to its own socket. It must present the board exactly as the
// setup 200 did.
TEST(AnchorRouting, HoldAnswerOnTheAnchorLegPresentsTheBoardNotThePhone)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	auto contactOf = [](const std::shared_ptr<SipMessage>& m) {
		const std::string raw = m ? m->toString() : std::string{};
		const size_t at = raw.find("\r\nContact:");
		if (at == std::string::npos) return std::string{};
		const size_t eol = raw.find("\r\n", at + 2);
		return raw.substr(at + 2, eol - (at + 2));
	};

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-contact"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);
	const std::string setupContact = contactOf(sent.front().second);
	ASSERT_NE(setupContact.find("192.168.9.1:5060"), std::string::npos)
		<< "precondition: the setup 200 presents the board, got: " << setupContact;

	sent.clear();
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-contact",
		/*cseq=*/2, "a=sendonly\r\n"));
	ASSERT_FALSE(sent.empty());
	const std::string holdContact = contactOf(sent.front().second);
	EXPECT_EQ(holdContact, setupContact)
		<< "#445: the hold answer must present the board with the setup identity";
	EXPECT_EQ(holdContact.find("192.168.9.51"), std::string::npos)
		<< "#445: echoing the phone's own Contact repoints the phone's dialog at itself";
}

TEST(AnchorRouting, ResumingTheAnchorLegClearsHeldStateAndRestoresTheHandsetPath)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-resume"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);

	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-resume",
		/*cseq=*/2, "a=sendonly\r\n"));

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-resume");
	ASSERT_NE(bridge, nullptr);
	ASSERT_TRUE(bridge->isHeld()) << "setup: the hold must have taken for this test to mean anything";

	sent.clear();
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-resume",
		/*cseq=*/3, "a=sendrecv\r\n"));

	ASSERT_FALSE(sent.empty());
	const std::string resumeRaw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(resumeRaw.find("SIP/2.0 200 OK"), std::string::npos) << resumeRaw;
	EXPECT_FALSE(bridge->isHeld())
		<< "resuming must switch the bridge back to forwarding the handset's own audio";

	auto session = handler.getSession("Call-ID: anchor-resume");
	ASSERT_TRUE(session.has_value());
	EXPECT_EQ(session.value()->getState(), Session::State::Connected);
}

// Issue #751: the hold answer mirrors the offer's direction (RFC 3264 s6.1).
// It used to be sendrecv for every offer, which a strict phone rejects when
// the offer was sendonly/recvonly/inactive. Resume (sendrecv) stays sendrecv.
TEST(AnchorRouting, HoldAnswerOnTheAnchorLegMirrorsTheOfferedDirection)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	auto answerDirection = [](const std::shared_ptr<SipMessage>& m) {
		const std::string raw = m ? m->toString() : std::string{};
		for (const char* d : { "a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive" })
			if (raw.find(std::string("\r\n") + d + "\r\n") != std::string::npos) return std::string(d);
		return std::string{};
	};

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-751"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);

	struct Case { const char* offer; const char* expect; };
	int cseq = 2;
	for (const Case& c : { Case{ "a=sendonly", "a=recvonly" }, Case{ "a=inactive", "a=inactive" },
	                       Case{ "a=recvonly", "a=sendonly" }, Case{ "a=sendrecv", "a=sendrecv" } })
	{
		sent.clear();
		handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-751",
			cseq++, std::string(c.offer) + "\r\n"));
		ASSERT_FALSE(sent.empty()) << "no answer to an offer of " << c.offer;
		EXPECT_EQ(answerDirection(sent.front().second), c.expect)
			<< "#751: the answer to " << c.offer << " must be " << c.expect;
	}
}

// Issue #263: sdp::isHold() had zero production callers, so the legacy RFC
// 2543 hold shape (session-level a=sendrecv, the AUDIO section's OWN
// connection blackholed) was never detected on the anchor leg either --
// answerAnchorReinvite() called getSdpDirection(), which never looks at the
// connection address at all. Same end-to-end style as
// HoldOnTheAnchorLegIsAnsweredNotRefused above, legacy body instead.
TEST(AnchorRouting, HoldOnTheAnchorLegDetectsTheLegacyZeroAddressSignal)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-legacy-hold"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-legacy-hold");
	ASSERT_NE(bridge, nullptr);
	ASSERT_FALSE(bridge->isHeld());

	sent.clear();
	handler.handle(makeLegacyHoldReinvite("501", toLine, "192.168.9.51", "anchor-legacy-hold",
		/*cseq=*/2));

	ASSERT_FALSE(sent.empty()) << "the legacy-hold re-INVITE got no answer at all";
	const std::string holdRaw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(holdRaw.find("SIP/2.0 200 OK"), std::string::npos) << holdRaw;

	EXPECT_TRUE(bridge->isHeld())
		<< "a=sendrecv at session level with the audio section's connection "
		   "blackholed (c=IN IP4 0.0.0.0) is the legacy hold signal -- "
		   "getSdpDirection() alone (pre-#263) reads this as an active call "
		   "and the anchor would never hear hold music";

	auto session = handler.getSession("Call-ID: anchor-legacy-hold");
	ASSERT_TRUE(session.has_value());
	EXPECT_EQ(session.value()->getState(), Session::State::Held);
}

TEST(AnchorRouting, HoldOnAVirtualLegIsStillRefused)
{
	// Issue #218's fix is scoped to 555 specifically -- 777 (echo) and 888
	// (conference) genuinely have no second party's media to hand back on
	// resume, so they must keep the pre-existing 488 refusal. This is the
	// regression guard for that boundary.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "777", "192.168.9.51", "echo-hold"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);

	sent.clear();
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "echo-hold",
		/*cseq=*/2, "a=sendonly\r\n"));

	ASSERT_FALSE(sent.empty());
	const std::string raw = sent.front().second ? sent.front().second->toString() : std::string{};
	EXPECT_NE(raw.find("SIP/2.0 488"), std::string::npos)
		<< "777 has no real peer and must still be refused, got:\n" << raw;
}

TEST(AnchorRouting, TickTearsDownAnAnchorCallAfterRepeatedWriteAudioFailures)
{
	// Issue #280 end-to-end: writeAudio() failures used to be logged and
	// discarded, so a genuinely broken anchor connection pumped handset audio
	// (or hold music) into nowhere for the rest of the call. This drives a
	// real 555 dial through RequestsHandler, breaks the anchor connection the
	// same way a real failed POST write would (LoopbackAnchorClient::
	// writeAudio() refuses once disconnected -- same observable shape as
	// TelephonyAnchorClient's real short/failed write), and asserts tick()'s
	// new sweep actually tears the call down instead of leaving it degraded
	// forever.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-280"));
	ASSERT_FALSE(sent.empty());

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-280");
	ASSERT_NE(bridge, nullptr);
	ASSERT_TRUE(bridge->isActive());
	ASSERT_FALSE(bridge->isAudioDegraded()) << "must start healthy";

	// One real G.711 20ms frame's worth of mu-law bytes (8 kHz * 20 ms), fed
	// repeatedly the way the RTP receive task would for a live handset stream.
	const std::vector<uint8_t> frame(160, 0xFF);
	bridge->onHandsetRtp(frame.data(), frame.size());   // establish "has worked at least once"
	ASSERT_FALSE(bridge->isAudioDegraded());

	ASSERT_NE(handler.anchorClientForTest(), nullptr);
	handler.anchorClientForTest()->stop();   // simulate a dead anchor connection

	for (int i = 0; i < 30; ++i)
	{
		bridge->onHandsetRtp(frame.data(), frame.size());
	}
	ASSERT_TRUE(bridge->isAudioDegraded())
		<< "30 writes against a disconnected anchor must cross the failure threshold";

	sent.clear();   // isolate this tick()'s own output, see the Held sibling test
	handler.tick();

	EXPECT_FALSE(handler.getSession("Call-ID: anchor-280").has_value())
		<< "a degraded anchor leg must be torn down by tick(), not left "
		   "pumping audio into a dead connection for the rest of the call";
	EXPECT_FALSE(bridge->isActive())
		<< "tick() must have released the bridge along with the session";

	// Issue #279: same BYE-to-handset assertion as the Held sibling test
	// below, here for the CONNECTED (not Held) case -- confirms the fix
	// isn't accidentally Held-state-specific. See that test's comment for
	// why sent.size() isn't asserted directly (ext 501's keepalive OPTIONS
	// legitimately shares this same tick() pass).
	std::vector<std::string> byesToHandset;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg) continue;
		if (addr.sin_addr.s_addr != addrFor("192.168.9.51").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("BYE ", 0) == 0) byesToHandset.push_back(raw);
	}
	ASSERT_EQ(byesToHandset.size(), 1u)
		<< "expected exactly one BYE addressed to the handset among "
		<< sent.size() << " total message(s) this tick() sent";
	EXPECT_NE(byesToHandset.front().find("Call-ID: anchor-280"), std::string::npos)
		<< "the BYE must carry the SAME Call-ID as the torn-down session";
}

// #901: on .244 the degraded teardown's CDR row read callee "517", the 3CX
// participant id, for a call to a real number. The callee is the number the
// handset dialed, on every teardown of an outbound anchored call; for a 911
// too (Rule 5: its CDR must not misreport the dialed 911).
namespace
{
	struct CdrRig
	{
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
		RequestsHandler handler{"192.168.9.1", 5060,
			[this](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			}};

		explicit CdrRig(const std::string& dialed, const std::string& callId)
		{
			handler.setAnchorPlacesRealCallsForTest(true);   // the loopback otherwise refuses 911 (#521)
			handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
			handler.handle(makeInvite("501", dialed, "192.168.9.51", callId));
		}

		std::string leg(const std::string& callId)
		{
			const auto s = handler.getSession("Call-ID: " + callId);
			return s.has_value() && s.value() ? s.value()->getAnchorParticipantId() : std::string();
		}

		void expectOneCdr(const std::string& callee)
		{
			const auto cdr = handler.cdrSnapshotForTest();
			ASSERT_EQ(cdr.size(), 1u);
			EXPECT_EQ(cdr[0].caller, "501");
			EXPECT_EQ(cdr[0].callee, callee) << "the dialed number, never the 3CX participant id";
		}
	};
}

TEST(AnchorRouting, ADegradedTeardownWritesTheDialedNumberAsTheCdrCallee)
{
	// #906: a connected 911/933 is no longer torn down by the degraded sweep (its
	// CDR is covered by the Participant Remove case below).
	for (const std::string dialed : { "555" })
	{
		SCOPED_TRACE(dialed);
		CdrRig rig(dialed, "anchor-901-" + dialed);
		MediaBridge* bridge = rig.handler.anchorBridgeForCallIdForTest("Call-ID: anchor-901-" + dialed);
		ASSERT_NE(bridge, nullptr);
		ASSERT_FALSE(rig.leg("anchor-901-" + dialed).empty());
		const std::vector<uint8_t> frame(160, 0xFF);
		bridge->onHandsetRtp(frame.data(), frame.size());
		rig.handler.anchorClientForTest()->stop();
		for (int i = 0; i < 30; ++i) bridge->onHandsetRtp(frame.data(), frame.size());
		ASSERT_TRUE(bridge->isAudioDegraded());

		rig.handler.tick();

		ASSERT_FALSE(rig.handler.getSession("Call-ID: anchor-901-" + dialed).has_value());
		rig.expectOneCdr(dialed);
	}
}

// #906 (Rule 5, desmo's default): the degraded-audio sweep must not hang up a
// connected 911/933, as the RTP-inactivity reap does not (#604, #712). The failure
// is reported once to the notify list ("CALL STILL UP, AUDIO DEGRADED") and
// witnessed; an ordinary call is torn down exactly as before.
namespace
{
	struct DegradedRig
	{
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
		RequestsHandler handler{"192.168.9.1", 5060,
			[this](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			}};
		MediaBridge* bridge = nullptr;

		DegradedRig(const std::string& dialed, const std::string& callId,
			const std::string& inviteIp = "192.168.9.51")
		{
			handler.setAnchorPlacesRealCallsForTest(true);
			handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
			handler.handle(makeRegister("200", "192.168.9.20", "reg-200"));
			handler.setE911Config("200", "", "");
			handler.handle(makeInvite("501", dialed, inviteIp, callId));
			bridge = handler.anchorBridgeForCallIdForTest("Call-ID: " + callId);
		}

		// Breaks the anchor connection and feeds handset RTP until the bridge reads degraded.
		bool degrade()
		{
			if (!bridge) return false;
			const std::vector<uint8_t> frame(160, 0xFF);
			bridge->onHandsetRtp(frame.data(), frame.size());
			handler.anchorClientForTest()->stop();
			for (int i = 0; i < 30; ++i) bridge->onHandsetRtp(frame.data(), frame.size());
			return bridge->isAudioDegraded();
		}

		int countTo(const char* ip, const std::string& prefix) const
		{
			int n = 0;
			for (const auto& [addr, msg] : sent)
			{
				if (!msg || addr.sin_addr.s_addr != addrFor(ip).sin_addr.s_addr) continue;
				if (msg->toString().rfind(prefix, 0) == 0) ++n;
			}
			return n;
		}
		int countContaining(const char* ip, const std::string& needle) const
		{
			int n = 0;
			for (const auto& [addr, msg] : sent)
			{
				if (!msg || addr.sin_addr.s_addr != addrFor(ip).sin_addr.s_addr) continue;
				if (msg->toString().find(needle) != std::string::npos) ++n;
			}
			return n;
		}
	};
}

TEST(AnchorRouting, ADegradedUnverified911ReportCarriesTheSameMarkerAsItsDispatch)
{
	// #1127: 501 registered from .51, the 911 came from .99.
	DegradedRig rig("911", "anchor-1127-deg", "192.168.9.99");
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	rig.sent.clear();
	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	EXPECT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 1);
	EXPECT_EQ(rig.countContaining("192.168.9.20",
		"[CALLER UNVERIFIED: claimed ext 501, source 192.168.9.99:5060]"), 1);
}

TEST(AnchorRouting, ADegradedVerified911ReportIsByteIdenticalToToday)
{
	DegradedRig rig("911", "anchor-1127-ver");
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	rig.sent.clear();
	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	std::string body;
	for (const auto& [addr, msg] : rig.sent)
	{
		if (!msg || addr.sin_addr.s_addr != addrFor("192.168.9.20").sin_addr.s_addr) continue;
		const std::string t = msg->toString();
		if (t.find("AUDIO DEGRADED") != std::string::npos) body = t.substr(t.find("\r\n\r\n") + 4);
	}
	EXPECT_EQ(body, "EMERGENCY: 911 dialed by ext 501 - CALL STILL UP, AUDIO DEGRADED (the audio to the "
		"anchor keeps failing; the call was not hung up) - callback not configured");
}

TEST(AnchorRouting, ADegradedConnected911Or933IsKeptUpAndReportedOnce)
{
	for (const std::string dialed : { "911", "933" })
	{
		SCOPED_TRACE(dialed);
		const std::string callId = "anchor-906-" + dialed;
		DegradedRig rig(dialed, callId);
		ASSERT_NE(rig.bridge, nullptr);
		ASSERT_TRUE(rig.handler.getSession("Call-ID: " + callId).has_value());
		ASSERT_TRUE(rig.degrade());
		rig.sent.clear();
		pdwitness::clear();

		rig.handler.forceNextTickForTest();
		rig.handler.tick();

		EXPECT_EQ(pdwitness::count("audio to the anchor keeps failing on a connected 911/933: kept up"), 1u);
		EXPECT_TRUE(rig.handler.getSession("Call-ID: " + callId).has_value())
			<< "the degraded-audio sweep hung up a connected " << dialed;
		EXPECT_TRUE(rig.bridge->isActive()) << "its bridge was stopped";
		EXPECT_EQ(rig.countTo("192.168.9.51", "BYE "), 0) << "no BYE to the caller";
		EXPECT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 1)
			<< "the notify list is told once that the call is up with degraded audio";
		EXPECT_EQ(rig.countContaining("192.168.9.20", "NOT ROUTED"), 0) << "it is not a routing failure";
		EXPECT_TRUE(rig.handler.cdrSnapshotForTest().empty()) << "the call is still up: no CDR row";

		rig.sent.clear();
		rig.handler.forceNextTickForTest();
		rig.handler.tick();
		EXPECT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 0)
			<< "reported once per call, not on every sweep";
		EXPECT_TRUE(rig.handler.getSession("Call-ID: " + callId).has_value());

		// The caller's own hangup still ends it.
		rig.handler.handle(makeBye("501", dialed, "192.168.9.51", callId));
		EXPECT_FALSE(rig.handler.getSession("Call-ID: " + callId).has_value());
	}
}

// #1112: the call stays up and degraded, so the sweep finds it again on every tick.
// It used to copy the Call-ID into a list each time, under the engine lock, for as
// long as the 911 lasted. The Call-ID here has a length no other string on a quiet
// tick has, so counting allocations of its size counts exactly those copies.
TEST(AnchorRouting, ADegradedConnected911IsNotCopiedOnEveryTickItStaysUp)
{
	const std::string callId = "anchor-1112-" + std::string(80, 'e');
	DegradedRig rig("911", callId);
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	rig.handler.forceNextTickForTest();
	rig.handler.tick();   // the one report
	ASSERT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 1);
	rig.handler.forceNextTickForTest();
	rig.handler.tick();

	const std::string probe("Call-ID: " + callId);
	const std::string copy(probe.data(), probe.size());
	std::size_t copies = 0;
	{
		SizedAllocGuard guard(copy.capacity() + 1);
		rig.handler.forceNextTickForTest();
		rig.handler.tick();
		copies = guard.delta();
	}
	EXPECT_TRUE(rig.bridge->isAudioDegraded()) << "positive control: the sweep still had it to find";
	EXPECT_TRUE(rig.handler.getSession("Call-ID: " + callId).has_value());
	EXPECT_EQ(copies, 0u);
}

// The header gate lets a 911 through with a Call-ID longer than any other call may
// have. Once abandoned it must still be reaped, or its session is lost to the pool.
TEST(AnchorRouting, AnAbandoned911WithAnOverlongCallIdIsStillReaped)
{
	const std::string callId(200, 'k');
	DegradedRig rig("911", callId);
	auto session = rig.handler.getSession("Call-ID: " + callId);
	ASSERT_TRUE(session.has_value());
	ASSERT_EQ(session.value()->getState(), Session::State::Connected);
	session.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	EXPECT_FALSE(rig.handler.getSession("Call-ID: " + callId).has_value());
}

// #1122: Session::reset() left _degradedReported set, so the next degraded 911 on the same
// pooled slot was never reported. Rule 5: it is reported again, and still kept up.
TEST(AnchorRouting, ADegradedConnected911OnARecycledSlotIsReportedAgain)
{
	DegradedRig rig("911", "anchor-1122-a");
	ASSERT_NE(rig.bridge, nullptr);
	auto first = rig.handler.getSession("Call-ID: anchor-1122-a");
	ASSERT_TRUE(first.has_value());
	Session* slot = first.value().get();
	first.reset();
	ASSERT_TRUE(rig.degrade());
	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	ASSERT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 1);
	rig.handler.handle(makeBye("501", "911", "192.168.9.51", "anchor-1122-a"));
	ASSERT_FALSE(rig.handler.getSession("Call-ID: anchor-1122-a").has_value());

	ASSERT_TRUE(rig.handler.anchorClientForTest()->start());   // degrade() stopped it
	rig.handler.handle(makeInvite("501", "911", "192.168.9.51", "anchor-1122-b"));
	auto second = rig.handler.getSession("Call-ID: anchor-1122-b");
	ASSERT_TRUE(second.has_value());
	ASSERT_EQ(second.value().get(), slot) << "the second call must land on the recycled slot";
	second.reset();
	rig.bridge = rig.handler.anchorBridgeForCallIdForTest("Call-ID: anchor-1122-b");
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	const int byesBefore = rig.countContaining("192.168.9.51", "BYE ");
	rig.handler.forceNextTickForTest();
	rig.handler.tick();

	EXPECT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 2) << "one report per call";
	auto live = rig.handler.getSession("Call-ID: anchor-1122-b");
	ASSERT_TRUE(live.has_value()) << "the second 911 was torn down by the degraded sweep";
	EXPECT_EQ(live.value()->getState(), Session::State::Connected) << "the second 911 must stay Connected";
	EXPECT_EQ(rig.countContaining("192.168.9.51", "BYE "), byesBefore) << "no BYE to the caller";
	EXPECT_EQ(rig.countContaining("192.168.9.20", "BYE "), 0) << "no BYE to the other leg";
}

// #986: this notify runs inside tick(), not handle(): its pbx-911 Alert must leave
// on tick()'s own flushPass(), unlocked, and exactly once.
TEST(AnchorRouting, ADegradedConnected911SendsItsPbx911AlertOnTheTickPassOnce)
{
	DegradedRig rig("911", "anchor-986-tick");
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	AlertCapture cap;
	EngineLockProbe probe(rig.handler);
	AlertCapture::onSend() = [&] { probe.run(); };

	rig.handler.forceNextTickForTest();
	rig.handler.tick();

	ASSERT_EQ(AlertCapture::frames().size(), 1u);
	EXPECT_NE(AlertCapture::frames()[0].find("CALL STILL UP, AUDIO DEGRADED"), std::string::npos);
	EXPECT_TRUE(probe.freeAtRun()) << "tick() sent the Alert with the engine lock held";

	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	EXPECT_EQ(AlertCapture::frames().size(), 1u) << "a later tick re-sent a stale Alert";
}

TEST(AnchorRouting, ADegradedOrdinaryCallIsStillHungUpAndNotReported)
{
	DegradedRig rig("555", "anchor-906-555");
	ASSERT_NE(rig.bridge, nullptr);
	ASSERT_TRUE(rig.degrade());
	rig.sent.clear();

	rig.handler.forceNextTickForTest();
	rig.handler.tick();

	EXPECT_FALSE(rig.handler.getSession("Call-ID: anchor-906-555").has_value());
	EXPECT_EQ(rig.countTo("192.168.9.51", "BYE "), 1) << "the ordinary teardown is unchanged: one BYE";
	EXPECT_EQ(rig.countContaining("192.168.9.20", "AUDIO DEGRADED"), 0) << "nobody is notified of a 555";
	EXPECT_EQ(rig.handler.cdrSnapshotForTest().size(), 1u);
}

TEST(AnchorRouting, AnAckDeadlineReapWritesTheDialedNumberAsTheCdrCallee)
{
	CdrRig rig("555", "anchor-901-reap");
	auto session = rig.handler.getSession("Call-ID: anchor-901-reap");
	ASSERT_TRUE(session.has_value());
	session.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	rig.handler.forceNextTickForTest();
	rig.handler.tick();
	ASSERT_FALSE(rig.handler.getSession("Call-ID: anchor-901-reap").has_value());
	rig.expectOneCdr("555");
}

TEST(AnchorRouting, AParticipantRemoveAndAHandsetByeAlreadyWriteTheDialedNumber)
{
	for (const std::string dialed : { "555", "911" })
	{
		SCOPED_TRACE(dialed);
		{
			CdrRig rig(dialed, "anchor-901-rm");
			const std::string leg = rig.leg("anchor-901-rm");
			ASSERT_FALSE(leg.empty());
			rig.handler.anchorDroppedForTest(leg);   // 3CX's Participant Remove on a connected call
			ASSERT_FALSE(rig.handler.getSession("Call-ID: anchor-901-rm").has_value());
			rig.expectOneCdr(dialed);
		}
		{
			CdrRig rig(dialed, "anchor-901-bye");
			rig.handler.handle(makeBye("501", dialed, "192.168.9.51", "anchor-901-bye"));
			ASSERT_FALSE(rig.handler.getSession("Call-ID: anchor-901-bye").has_value());
			rig.expectOneCdr(dialed);
		}
	}
}

TEST(AnchorRouting, ForceDisconnectByesTheHandsetOnASynchronousAnchorCall)
{
	// Advisor's ask while reviewing #279: the missing setDialogHeaders() on
	// the synchronous anchor-answer path (fixed alongside #279's own change)
	// silently broke every OTHER teardown path that relies on
	// getDialogFrom()/getDialogTo(), not just the new one -- forceDisconnect()
	// (/api/kill's engine, #228) is the other one already shipping. Confirms
	// that fix's blast radius directly rather than asserting it.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-228"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-228").has_value());

	sent.clear();
	handler.forceDisconnect("501");

	// forceDisconnect() queues to _asyncOutbox, not _outbox directly (the
	// HTTP-thread rule -- see ForceDisconnect_test.cpp's own header comment
	// for why) -- flushed by the next SIP-thread pass, same technique that
	// file already uses: a benign OPTIONS from an address unrelated to this
	// call.
	EXPECT_TRUE(sent.empty())
		<< "forceDisconnect() must not write _outbox directly";
	std::string flushRaw =
		"OPTIONS sip:server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.9.99:5060;branch=z9hG4bKflush279\r\n"
		"From: <sip:probe@server>;tag=probetag279\r\n"
		"To: <sip:server@server>\r\n"
		"Call-ID: flush-279\r\n"
		"CSeq: 1 OPTIONS\r\n"
		"Max-Forwards: 70\r\n"
		"Content-Length: 0\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(flushRaw, addrFor("192.168.9.99")));

	EXPECT_FALSE(handler.getSession("Call-ID: anchor-228").has_value());

	std::vector<std::string> byesToHandset;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg) continue;
		if (addr.sin_addr.s_addr != addrFor("192.168.9.51").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("BYE ", 0) == 0) byesToHandset.push_back(raw);
	}
	ASSERT_EQ(byesToHandset.size(), 1u)
		<< "forceDisconnect() on a synchronous anchor call must BYE the "
		   "handset now that dialog headers are actually captured for it";
	EXPECT_NE(byesToHandset.front().find("Call-ID: anchor-228"), std::string::npos)
		<< byesToHandset.front();
}

TEST(AnchorRouting, TickTearsDownAHeldAnchorCallAfterRepeatedMohWriteFailures)
{
	// Issue #279's actual shape: the call desmo found stuck was ON HOLD,
	// MoH playing into a dead anchor connection, no crash and no remote BYE
	// to notice by. Session::State::Held is NOT Session::State::Connected --
	// a sweep that only checked Connected (the no-answer/ACK-deadline reap's
	// own condition, copied without rechecking it here first) would silently
	// never fire for exactly this case. This is the regression guard for that.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-279"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);

	sent.clear();
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-279",
		/*cseq=*/2, "a=sendonly\r\n"));
	ASSERT_FALSE(sent.empty());

	auto heldSession = handler.getSession("Call-ID: anchor-279");
	ASSERT_TRUE(heldSession.has_value());
	ASSERT_EQ(heldSession.value()->getState(), Session::State::Held);

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-279");
	ASSERT_NE(bridge, nullptr);
	ASSERT_TRUE(bridge->isHeld());

	// While held, MoH ticks (not handset RTP) are what drive writeAudio().
	const std::vector<uint8_t> tick(160, 0xFF);
	bridge->feedMohTick(tick.data(), tick.size());   // establish "has worked at least once"
	ASSERT_FALSE(bridge->isAudioDegraded());

	ASSERT_NE(handler.anchorClientForTest(), nullptr);
	handler.anchorClientForTest()->stop();   // simulate the dead anchor connection

	for (int i = 0; i < 30; ++i)
	{
		bridge->feedMohTick(tick.data(), tick.size());
	}
	ASSERT_TRUE(bridge->isAudioDegraded());

	// #279's own gap: local bookkeeping getting torn down (asserted below) was
	// already true before this fix. What was MISSING is the thing that
	// actually matters to the caller holding a Yealink -- nobody ever told
	// the handset the call ended. Clear here so only THIS tick()'s output is
	// under test, matching this file's own idiom before every handle()/tick()
	// whose output is checked.
	sent.clear();
	handler.tick();

	EXPECT_FALSE(handler.getSession("Call-ID: anchor-279").has_value())
		<< "a degraded HELD anchor leg must also be torn down -- this is "
		   "exactly the #279 shape (MoH into a dead connection, no crash, "
		   "no remote BYE to notice by)";
	EXPECT_FALSE(bridge->isActive());

	// The fix under test: extension 501 (the handset) must actually be BYE'd,
	// not just silently forgotten. Before this change, tearing down a
	// degraded anchor leg dropped the anchor side (asyncDropCall) and erased
	// the session, but never queued anything toward the local phone -- so the
	// Yealink kept believing the call was live and a later resume attempt
	// drew a 481, which is precisely desmo's live repro.
	//
	// NOT asserting sent.size() == 1: this tick() pass also drives ext 501's
	// registration keepalive (RequestsHandler.cpp's OPTIONS-ping sweep, ~5 s
	// idle threshold), which is real, correct, unrelated behaviour -- this
	// test's job is to find ITS BYE among whatever else legitimately fired,
	// not to assume it is alone. Learned by running this exact assertion
	// with size()==1 first and watching it fail with size()==2, rather than
	// assumed.
	std::vector<std::string> byesToHandset;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg) continue;
		// Inline rather than a new sameAddr()-style helper -- this file's own
		// addrFor() is the same function that generated the registered
		// handset's address in the first place, so comparing the IP it
		// produces is exact, not approximate. 3CX/the anchor leg is not a
		// SIP endpoint this board dialogues with directly (reached via
		// asyncDropCall(), already asserted above via the bridge/anchor-
		// client state), so any BYE here can only be handset-addressed.
		if (addr.sin_addr.s_addr != addrFor("192.168.9.51").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("BYE ", 0) == 0) byesToHandset.push_back(raw);
	}
	ASSERT_EQ(byesToHandset.size(), 1u)
		<< "expected exactly one BYE addressed to the handset among "
		<< sent.size() << " total message(s) this tick() sent";
	EXPECT_NE(byesToHandset.front().find("Call-ID: anchor-279"), std::string::npos)
		<< "the BYE must carry the SAME Call-ID as the torn-down session, "
		   "or the handset has no way to match it to the dead call";
}

TEST(AnchorRouting, TickDoesNotTearDownAnAnchorCallThatHasNeverWrittenSuccessfully)
{
	// Advisor caught this before it shipped: a call whose writeAudio() has
	// NEVER succeeded yet is "still starting" (e.g. the real anchor client's
	// pre-warm fallback window while a TLS handshake completes), not
	// "degraded" -- tick()'s sweep must not tear it down just because its
	// first N frames arrived before the connection was ready. Same 555 dial
	// as the sibling test above, except the anchor is broken BEFORE any
	// frame gets a chance to succeed.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});

	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-280-nevergood"));
	ASSERT_FALSE(sent.empty());

	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-280-nevergood");
	ASSERT_NE(bridge, nullptr);

	ASSERT_NE(handler.anchorClientForTest(), nullptr);
	handler.anchorClientForTest()->stop();   // broken from the very first frame -- no prior success

	const std::vector<uint8_t> frame(160, 0xFF);
	for (int i = 0; i < 100; ++i)   // far past the failure threshold
	{
		bridge->onHandsetRtp(frame.data(), frame.size());
	}
	ASSERT_FALSE(bridge->isAudioDegraded())
		<< "never having succeeded once must never read as degraded, no matter "
		   "how many failed frames arrive";

	handler.tick();

	EXPECT_TRUE(handler.getSession("Call-ID: anchor-280-nevergood").has_value())
		<< "tick() must not tear down a call that is still starting, only one "
		   "that was genuinely working and then broke";
	EXPECT_TRUE(bridge->isActive());
}

TEST(AnchorRouting, ACancelWhileTheAnchorLegRingsAnswersTheInvite487)
{
	// Issue #548 (#451 X4): after a CANCEL mid-ring the board answered the
	// CANCEL 200 and then sent NOTHING for the INVITE, leaving the phone's
	// INVITE transaction in Proceeding. RFC 3261 §9.2 wants a 487.
	//
	// The host anchor is Loopback, which answers synchronously, so the ringing
	// window a real (async) anchor has is recreated on the session itself: back
	// to Invited, with the To-tag the async path's 180 Ringing would carry.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-548"));
	auto session = handler.getSession("Call-ID: anchor-548");
	ASSERT_TRUE(session.has_value());
	session.value()->setState(Session::State::Invited);
	session.value()->setLocalTag("ring548");

	sent.clear();
	handler.handle(makeCancel("501", "555", "192.168.9.51", "anchor-548"));

	std::string cancelOk, terminated;
	size_t n487 = 0;
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		const std::string raw = msg ? msg->toString() : std::string();
		if (raw.rfind("SIP/2.0 200 OK", 0) == 0 && raw.find("CSeq: 1 CANCEL") != std::string::npos) cancelOk = raw;
		if (raw.rfind("SIP/2.0 487 Request Terminated", 0) == 0) { terminated = raw; ++n487; }
	}
	EXPECT_EQ(n487, 1u) << "exactly one 487";
	EXPECT_FALSE(cancelOk.empty()) << "the CANCEL itself is answered 200";
	ASSERT_FALSE(terminated.empty()) << "the INVITE must be answered 487";
	EXPECT_NE(terminated.find("CSeq: 1 INVITE"), std::string::npos) << terminated;
	EXPECT_NE(terminated.find("branch=z9hG4bKianchor-548"), std::string::npos)
		<< "the INVITE's own transaction:\n" << terminated;
	EXPECT_NE(terminated.find("tag=ring548"), std::string::npos)
		<< "the To-tag the 180 Ringing carried:\n" << terminated;
	EXPECT_FALSE(handler.getSession("Call-ID: anchor-548").has_value());

	// A retransmitted CANCEL is answered again, but the INVITE is not re-terminated.
	sent.clear();
	handler.handle(makeCancel("501", "555", "192.168.9.51", "anchor-548"));
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		EXPECT_NE(msg ? msg->toString().rfind("SIP/2.0 487", 0) : 1u, 0u) << "no second 487";
	}
}

TEST(AnchorRouting, ACancelAfterTheAnchorAnsweredSendsNo487)
{
	// §9.2: once the INVITE has its final response a CANCEL has no effect on
	// it. The (synchronous) Loopback answered 200 before the CANCEL arrived.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-548b"));
	ASSERT_EQ(handler.getSession("Call-ID: anchor-548b").value()->getState(), Session::State::Connected);

	sent.clear();
	handler.handle(makeCancel("501", "555", "192.168.9.51", "anchor-548b"));
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		EXPECT_NE(msg ? msg->toString().rfind("SIP/2.0 487", 0) : 1u, 0u)
			<< "an answered INVITE gets no 487";
	}
}

TEST(AnchorRouting, AnAckDeadlineReapOfAConnectedAnchorCallByesTheHandset)
{
	// Issue #533 (#451 X1): tick()'s ACK-deadline reap of a CONNECTED outbound
	// anchor call dropped the anchor leg and ended the session but never told
	// the handset, on the theory that a phone that never ACKed is gone. The
	// phone was not gone: it showed a live call with dead air, and its own BYE
	// later drew 404. The reap now BYEs it, like every other server teardown.
	//
	// Loopback answers synchronously and never arms the ACK deadline, so the
	// expired deadline a real (async) anchor's Answered handler arms is set on
	// the session directly.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-533"));
	auto session = handler.getSession("Call-ID: anchor-533");
	ASSERT_TRUE(session.has_value());
	ASSERT_EQ(session.value()->getState(), Session::State::Connected);
	session.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));

	sent.clear();
	handler.forceNextTickForTest();
	handler.tick();

	EXPECT_FALSE(handler.getSession("Call-ID: anchor-533").has_value()) << "the reap still ends the call";
	std::vector<std::string> byesToHandset;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg) continue;
		if (addr.sin_addr.s_addr != addrFor("192.168.9.51").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("BYE ", 0) == 0) byesToHandset.push_back(raw);
	}
	ASSERT_EQ(byesToHandset.size(), 1u) << "the handset must be told the call is over";
	EXPECT_NE(byesToHandset.front().find("Call-ID: anchor-533"), std::string::npos);
}

TEST(AnchorRouting, TheHandsetsAckDisarmsTheAnchorAckDeadline)
{
	// Issue #533 root cause: a healthy anchored call whose handset ACKed the 2xx
	// must not be reaped by the ACK deadline. The deadline is armed already
	// expired (as a real anchor's Answered handler arms it, 15 s on), the handset
	// ACKs as a real UA does (Request-URI = the 200's Contact, To carries our tag,
	// fresh branch), then tick() runs past it.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-533a"));
	auto session = handler.getSession("Call-ID: anchor-533a");
	ASSERT_TRUE(session.has_value());
	ASSERT_EQ(session.value()->getState(), Session::State::Connected);

	std::string ok;
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		const std::string raw = msg ? msg->toString() : std::string();
		if (raw.rfind("SIP/2.0 200 OK", 0) == 0 && raw.find("CSeq: 1 INVITE") != std::string::npos) ok = raw;
	}
	ASSERT_FALSE(ok.empty()) << "the anchor answered 200";
	auto line = [&ok](const char* name) {
		const size_t at = ok.find(std::string("\r\n") + name);
		if (at == std::string::npos) return std::string();
		const size_t start = at + 2;
		return ok.substr(start, ok.find("\r\n", start) - start);
	};
	const std::string to = line("To:");
	const std::string contact = line("Contact:");
	ASSERT_NE(to.find(";tag="), std::string::npos) << ok;
	std::string ruri = "sip:555@192.168.9.1:5060";
	const size_t lt = contact.find('<'), gt = contact.find('>');
	if (lt != std::string::npos && gt != std::string::npos) ruri = contact.substr(lt + 1, gt - lt - 1);

	session.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	const std::string ack =
		"ACK " + ruri + " SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.9.51:5060;branch=z9hG4bKack533a\r\n"
		"From: <sip:501@server>;tag=ftanchor-533a\r\n"
		+ to + "\r\n"
		"Call-ID: anchor-533a\r\n"
		"CSeq: 1 ACK\r\n"
		"Max-Forwards: 70\r\n"
		"Content-Length: 0\r\n\r\n";
	auto ackMsg = RequestsHandler::getMessageFromPool(ack, addrFor("192.168.9.51"));
	ASSERT_TRUE(ackMsg);
	handler.handle(ackMsg);

	sent.clear();
	handler.forceNextTickForTest();
	handler.tick();

	auto after = handler.getSession("Call-ID: anchor-533a");
	ASSERT_TRUE(after.has_value()) << "an ACKed anchor call must not be reaped";
	EXPECT_EQ(after.value()->getState(), Session::State::Connected);
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		EXPECT_NE(msg ? msg->toString().rfind("BYE ", 0) : 1u, 0u) << "no BYE on a healthy call";
	}
}

TEST(AnchorRouting, AMissedKeepaliveDoesNotPruneAPhoneThatIsInACall)
{
	// Issue #533 (#451 X1 on .244): a handset that did not answer the board's
	// OPTIONS pings mid-call was pruned 15 s after its last SIP packet, and the
	// sweep erased its anchored call with no endCall() and no BYE. The orphan
	// reaper then dropped the leg; the phone kept a dead call and its BYE drew
	// 404. RTP is not SIP activity, so a live call must not be swept this way.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeRegister("502", "192.168.9.52", "reg-502"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-533-ka"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-533-ka").has_value());

	handler.idleClientAndSweepForTest("501", std::chrono::seconds(20));
	EXPECT_TRUE(handler.getSession("Call-ID: anchor-533-ka").has_value())
		<< "a phone in a call must not be pruned for a missed keepalive";

	// Positive control: a silent phone with no call is still pruned.
	handler.idleClientAndSweepForTest("502", std::chrono::seconds(20));
	handler.forceNextTickForTest();   // getActiveClients() reads the tick snapshot
	handler.tick();
	bool still502 = false;
	for (const auto& [number, address] : handler.getActiveClients())
	{
		(void)address;
		if (number == "502") still502 = true;
	}
	EXPECT_FALSE(still502) << "an idle phone with no call is still swept";
}

TEST(AnchorRouting, AnAnchorCallWhoseHandsetGoesSilentIsEndedButNeverWhileHeld)
{
	// Issue #604: with no BYE and (after #603) no keepalive prune, a dead phone
	// held its anchor leg until the lease ran out. Held is exempt: a sendonly or
	// inactive leg legitimately sends nothing.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-604"));
	ASSERT_FALSE(sent.empty());
	const std::string toLine = toHeaderOf(sent.front().second);
	const std::string id = "Call-ID: anchor-604";
	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest(id);
	ASSERT_NE(bridge, nullptr);
	auto session = handler.getSession(id);
	ASSERT_TRUE(session.has_value());
	handler.tick();   // arms the watch

	// Held and silent well past the timeout: kept.
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-604", 2, "a=sendonly\r\n"));
	ASSERT_EQ(session.value()->getState(), Session::State::Held);
	session.value()->ageRtpWatchForTest(std::chrono::seconds(61));
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_TRUE(handler.getSession(id).has_value()) << "a held call is never ended for silence";

	// Resumed: the watch starts over rather than firing at once.
	handler.handle(makeHoldReinvite("501", toLine, "192.168.9.51", "anchor-604", 3, "a=sendrecv\r\n"));
	ASSERT_EQ(session.value()->getState(), Session::State::Connected);
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_TRUE(handler.getSession(id).has_value()) << "resume restarts the clock";

	// Control: handset audio still arriving 61 s on keeps the call.
	const std::vector<uint8_t> frame(160, 0xFF);
	session.value()->ageRtpWatchForTest(std::chrono::seconds(61));
	bridge->onHandsetRtp(frame.data(), frame.size());
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_TRUE(handler.getSession(id).has_value()) << "a talking handset is live";

	// CaveJay on #612: a silent handset whose anchor side still talks (a
	// VAD-silent listener) is live too -- only both legs silent ends it.
	const int16_t pcm[160] = {};
	session.value()->ageRtpWatchForTest(std::chrono::seconds(61));
	ASSERT_TRUE(bridge->feedRx(bridge->participantId(), pcm, 160));
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_TRUE(handler.getSession(id).has_value()) << "anchor audio alone keeps the call";

	// The handset goes silent for 61 s: ended, bridge released, handset BYEd.
	session.value()->ageRtpWatchForTest(std::chrono::seconds(61));
	handler.forceNextTickForTest();
	sent.clear();
	handler.tick();
	EXPECT_FALSE(handler.getSession(id).has_value());
	EXPECT_FALSE(bridge->isActive());
	size_t byes = 0;
	for (const auto& [addr, msg] : sent)
	{
		if (!msg || addr.sin_addr.s_addr != addrFor("192.168.9.51").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("BYE ", 0) == 0 && raw.find("Call-ID: anchor-604") != std::string::npos) ++byes;
	}
	EXPECT_EQ(byes, 1u);
}

// #1089: the shared teardown helper hangs up a phone peer; an anchor leg is dropped
// by endCall() through its bridge, so the helper must not BYE it as well.
TEST(AnchorRouting, AnExpiredLeaseOnAnAnchoredCallSendsTheHandsetNoByeOfItsOwn)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.setAnchorPlacesRealCallsForTest(true);
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-1089"));
	ASSERT_TRUE(handler.getSession("Call-ID: anchor-1089").has_value()) << "precondition: anchored call up";
	MediaBridge* bridge = handler.anchorBridgeForCallIdForTest("Call-ID: anchor-1089");
	ASSERT_NE(bridge, nullptr) << "precondition: a bridge backs the call";
	ASSERT_TRUE(bridge->isActive()) << "precondition: and it is active";
	sent.clear();

	handler.expireLeaseAndSweepForTest("501");

	EXPECT_FALSE(handler.getSession("Call-ID: anchor-1089").has_value());
	EXPECT_FALSE(bridge->isActive()) << "endCall() dropped the anchor leg through its bridge";
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		EXPECT_NE(msg ? msg->toString().rfind("BYE ", 0) : 1u, 0u) << "a BYE went out";
	}
}

TEST(AnchorRouting, ARingingEmergencyAnchorCallIsNeverReapedForNoAnswer)
{
	// #712 (desmo): a 911/933 still ringing on the anchor gets no PBX-side
	// no-answer bound (ANCHOR_NO_ANSWER_TIMEOUT); a PSAP may queue it past
	// 60 s, and the caller's own CANCEL still ends it. The host anchor is
	// Loopback, which answers synchronously, so the ringing window is recreated
	// on each session (back to Invited, ring timer expired), as in the #548
	// test above. Control first: an ordinary anchored call in the same state IS
	// reaped, so the reap really ran.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.setAnchorPlacesRealCallsForTest(true);   // loopback stands in for a real provider
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));

	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-712c"));
	auto plain = handler.getSession("Call-ID: anchor-712c");
	ASSERT_TRUE(plain.has_value());
	ASSERT_FALSE(plain.value()->isEmergency());
	plain.value()->setState(Session::State::Invited);
	plain.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_FALSE(handler.getSession("Call-ID: anchor-712c").has_value())
		<< "control: an ordinary ringing anchor call past its no-answer bound is reaped";

	handler.handle(makeInvite("501", "911", "192.168.9.51", "anchor-712e"));
	auto e911 = handler.getSession("Call-ID: anchor-712e");
	ASSERT_TRUE(e911.has_value()) << "precondition: 911 was routed to the anchor";
	ASSERT_TRUE(e911.value()->isEmergency()) << "precondition: routeEmergencyCall flagged it";
	e911.value()->setState(Session::State::Invited);
	e911.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	sent.clear();
	handler.forceNextTickForTest();
	handler.tick();

	EXPECT_TRUE(handler.getSession("Call-ID: anchor-712e").has_value())
		<< "a ringing 911 was reaped for no answer";
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		const std::string raw = msg ? msg->toString() : std::string();
		EXPECT_NE(raw.rfind("SIP/2.0 4", 0), 0u) << "the 911 caller got a failure:\n" << raw;
		EXPECT_NE(raw.rfind("SIP/2.0 5", 0), 0u) << "the 911 caller got a failure:\n" << raw;
	}
}

// #691 step 0: how an outbound anchored call's far leg is released. Both paths below leave the
// leg dropped exactly once (or not at all, when 3CX dropped it): the session is marked released,
// so endCall()'s no-bridge fallback does not drop it a second time (#379). The mark is not
// readable afterwards (endCall() recycles the Session), so a missing mark shows as a second drop.
// Pins of today's behaviour: they pass on the sources from before releaseFarLeg() too.
TEST(FarLegReleasePin, ALegThe3cxDroppedIsNotDroppedAgain)
{
	CdrRig rig("555", "anchor-691-rm");
	const std::string leg = rig.leg("anchor-691-rm");
	ASSERT_FALSE(leg.empty());
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(rig.handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr) << "host suite is expected to boot the Loopback anchor";
	const unsigned before = loop->dropCallCount();

	rig.handler.anchorDroppedForTest(leg);   // 3CX's Participant Remove on a connected call

	EXPECT_FALSE(rig.handler.getSession("Call-ID: anchor-691-rm").has_value()) << "the call ended";
	EXPECT_EQ(loop->dropCallCount(), before) << "3CX already dropped the leg: the PBX drops nothing";
}

TEST(FarLegReleasePin, AnAckDeadlineReapOfAnOutboundCallDropsTheLegOnce)
{
	CdrRig rig("555", "anchor-691-reap");
	auto found = rig.handler.getSession("Call-ID: anchor-691-reap");
	ASSERT_TRUE(found.has_value());
	const std::shared_ptr<Session> session = found.value();
	ASSERT_FALSE(session->getAnchorParticipantId().empty());
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(rig.handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr) << "host suite is expected to boot the Loopback anchor";
	const unsigned before = loop->dropCallCount();

	session->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	rig.handler.forceNextTickForTest();
	rig.handler.tick();

	EXPECT_FALSE(rig.handler.getSession("Call-ID: anchor-691-reap").has_value()) << "the call ended";
	EXPECT_EQ(loop->dropCallCount(), before + 1) << "the leg is dropped exactly once, not again by endCall()";
}

// #1029 (last #1023 site): the ring-expiry reap of an outbound anchor call answers the caller
// 480, and that 480 must carry the To tag the call's 180 already carried (RFC 3261 s8.2.6.2).
TEST(AnchorRouting, TheRingExpiryReapsFourEightyCarriesTheTagOfTheOneEightyTheCallerSaw)
{
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> sent;
	RequestsHandler handler("192.168.9.1", 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.forceAsyncAnchorForTest(true);   // a real anchor's async branch: 180 now, no answer ever
	handler.handle(makeRegister("501", "192.168.9.51", "reg-501"));
	sent.clear();
	handler.handle(makeInvite("501", "555", "192.168.9.51", "anchor-1029"));

	std::string ringTo;
	for (const auto& m : sent)
		if (m.second && m.second->toString().find("SIP/2.0 180") != std::string::npos)
			ringTo = std::string(m.second->getTo());
	const auto tagPos = ringTo.find(";tag=");
	ASSERT_NE(tagPos, std::string::npos) << "precondition: the 180 carried a To tag: " << ringTo;
	const std::string ringTag = ringTo.substr(tagPos);

	auto found = handler.getSession("Call-ID: anchor-1029");
	ASSERT_TRUE(found.has_value());
	ASSERT_EQ(found.value()->getState(), Session::State::Invited) << "precondition: still ringing";
	found.value()->armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	sent.clear();
	handler.forceNextTickForTest();
	handler.tick();

	int n480 = 0;
	std::string to480;
	for (const auto& m : sent)
		if (m.second && m.second->toString().find("SIP/2.0 480") != std::string::npos)
		{
			++n480;
			to480 = std::string(m.second->getTo());
		}
	ASSERT_EQ(n480, 1) << "the reap answers the caller 480 exactly once";
	EXPECT_NE(to480.find(ringTag), std::string::npos)
		<< "the 480's To must carry the 180's tag " << ringTag << ", got: " << to480;
}
