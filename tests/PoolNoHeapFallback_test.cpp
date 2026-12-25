// PoolNoHeapFallback_test.cpp -- issue #409: a spent pool refuses; it never
// falls back to the heap.
//
// #101A gave both engine pools a bounded heap fallback (8 SIP messages, 4
// virtual peers) that ran on the SIP task, in internal DRAM, exactly when that
// memory is scarcest (#328). desmo's rule is no dynamic allocation on the hot
// path, ever. These tests drain each pool and pin two things:
//   1. nothing is handed out past the pool's own depth (on main before #409 the
//      fallback added 8 / 4 more -- that is what makes these red there);
//   2. the refusal itself allocates nothing (counting operator new, #426) and is
//      counted for /api/status.
//
// The message pool is process-global and shared with every other test in this
// binary, so each test releases what it holds before it ends.

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "PoolConfig.hpp"
#include "RequestsHandler.hpp"
#include "support/AllocCounter.hpp"

#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif

namespace
{
	sockaddr_in poolAddr()
	{
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_port   = htons(5060);
		::inet_pton(AF_INET, "192.168.40.9", &a.sin_addr);
		return a;
	}

	std::string registerRaw(const std::string& callId)
	{
		return "REGISTER sip:server SIP/2.0\r\n"
		       "Via: SIP/2.0/UDP 192.168.40.9:5060;branch=z9hG4bK" + callId + "\r\n"
		       "From: <sip:101@server>;tag=t" + callId + "\r\n"
		       "To: <sip:101@server>\r\n"
		       "Call-ID: " + callId + "\r\n"
		       "CSeq: 1 REGISTER\r\n"
		       "Contact: <sip:101@192.168.40.9:5060>;expires=3600\r\n"
		       "Content-Length: 0\r\n\r\n";
	}
}

TEST(PoolNoHeapFallback, TheMessagePoolRefusesTheMomentItIsSpentAndAllocatesNothing)
{
	// A handler populates the process-global pool (see RequestsHandler_pool_test).
	RequestsHandler handler("192.168.40.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	const uint64_t refusedBefore = RequestsHandler::getMessagePoolRefusals();
	{
		std::vector<std::shared_ptr<SipMessage>> held;
		held.reserve(POCKETDIAL_MSG_POOL * 4);
		for (size_t i = 0; i < static_cast<size_t>(POCKETDIAL_MSG_POOL) * 4; ++i)
		{
			auto m = RequestsHandler::getMessageFromPool(registerRaw("h" + std::to_string(i)), poolAddr());
			if (!m) break;
			held.push_back(std::move(m));
		}
		EXPECT_LE(held.size(), static_cast<size_t>(POCKETDIAL_MSG_POOL))
			<< "nothing may be handed out past the pool: a heap fallback is back";
		ASSERT_FALSE(held.empty());

		// The first refusal pays the (rate-limited) log line; measure the next.
		const std::string raw = registerRaw("probe");
		ASSERT_EQ(RequestsHandler::getMessageFromPool(raw, poolAddr()), nullptr);
		AllocGuard guard;
		const std::shared_ptr<SipMessage> refused = RequestsHandler::getMessageFromPool(raw, poolAddr());
		const std::size_t allocations = guard.delta();
		EXPECT_EQ(refused, nullptr);
		EXPECT_EQ(allocations, 0u) << "a refusal must not touch the heap";
	}
	EXPECT_GE(RequestsHandler::getMessagePoolRefusals() - refusedBefore, 2u)
		<< "every refusal is counted for /api/status msgPoolRefusals";
}

TEST(PoolNoHeapFallback, TheVirtualPeerPoolRefusesTheMomentItIsSpentAndAllocatesNothing)
{
	RequestsHandler handler("192.168.40.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	const uint64_t refusedBefore = handler.getVirtualPeerRefusals();

	auto held = handler.exhaustVirtualPeersForTest();   // ends on one refusal
	EXPECT_LE(held.size(), static_cast<size_t>(POCKETDIAL_VIRTUAL_PEERS))
		<< "nothing may be handed out past the pool: a heap fallback is back";
	ASSERT_FALSE(held.empty());

	AllocGuard guard;
	const auto more = handler.exhaustVirtualPeersForTest();   // refuses at once
	const std::size_t allocations = guard.delta();
	EXPECT_TRUE(more.empty());
	EXPECT_EQ(allocations, 0u) << "a refusal must not touch the heap";
	EXPECT_GE(handler.getVirtualPeerRefusals() - refusedBefore, 2u)
		<< "every refusal is counted for /api/status vpeerPoolRefusals";
}

// ── #1151: a NOTIFY burst leaves slots for the next INVITE ───────────────────

namespace
{
	std::string subscribeRaw(int i, int cseq = 1, int expires = 3600, const std::string& target = "102")
	{
		const std::string id = "blf-" + std::to_string(i);
		return "SUBSCRIBE sip:" + target + "@server SIP/2.0\r\n"
		       "Via: SIP/2.0/UDP 192.168.40.9:5060;branch=z9hG4bK" + id + "-" + std::to_string(cseq) + "\r\n"
		       "From: <sip:101@server>;tag=t" + id + "\r\n"
		       "To: <sip:" + target + "@server>\r\n"
		       "Call-ID: " + id + "\r\n"
		       "CSeq: " + std::to_string(cseq) + " SUBSCRIBE\r\n"
		       "Event: dialog\r\n"
		       "Expires: " + std::to_string(expires) + "\r\n"
		       "Content-Length: 0\r\n\r\n";
	}

	std::string inviteRaw(const std::string& to, const std::string& callId)
	{
		const std::string body =
			"v=0\r\no=- 0 0 IN IP4 192.168.40.9\r\ns=-\r\nc=IN IP4 192.168.40.9\r\nt=0 0\r\n"
			"m=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
		return "INVITE sip:" + to + "@server SIP/2.0\r\n"
		       "Via: SIP/2.0/UDP 192.168.40.9:5060;branch=z9hG4bK" + callId + "\r\n"
		       "From: <sip:101@server>;tag=t" + callId + "\r\n"
		       "To: <sip:" + to + "@server>\r\n"
		       "Call-ID: " + callId + "\r\n"
		       "CSeq: 1 INVITE\r\n"
		       "Max-Forwards: 70\r\n"
		       "Contact: <sip:101@192.168.40.9:5060>\r\n"
		       "Content-Type: application/sdp\r\n"
		       "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
	}

	int notifiesIn(const std::vector<std::shared_ptr<SipMessage>>& sent)
	{
		int n = 0;
		for (const auto& m : sent)
		{
			if (m->toString().rfind("NOTIFY ", 0) == 0) ++n;
		}
		return n;
	}
}

// Every subscription watches 101, which places a call while 10 slots are free: fewer
// than the NOTIFYs that call sets off. (The caller's lamp changes on the INVITE; the
// callee's only once it answers.) The burst used to take the last slot, and
// the next INVITE off the wire (here a 911) was dropped.
TEST(PoolNoHeapFallback, ANotifyBurstLeavesSlotsForA911InviteAndIsSentLater)
{
	constexpr size_t kFreeBefore = 10;   // the call itself needs a few of them
	constexpr size_t kReserved   = 3;    // the INVITE, its 180 and its 200
	static_assert(POCKETDIAL_MAX_SUBSCRIPTIONS > kFreeBefore, "the burst must outgrow the free slots");

	std::vector<std::shared_ptr<SipMessage>> sent;   // unsent messages keep their slots
	RequestsHandler handler("192.168.40.1", 5060,
		[&sent](const sockaddr_in&, std::shared_ptr<SipMessage> m) { sent.push_back(std::move(m)); });

	const std::string raw101 = registerRaw("reg-101");
	std::string raw102 = registerRaw("reg-102");
	for (const auto& [from, to] : {std::pair<std::string, std::string>{"sip:101@", "sip:102@"},
	                               std::pair<std::string, std::string>{"192.168.40.9", "192.168.40.8"}})
	{
		for (size_t p = raw102.find(from); p != std::string::npos; p = raw102.find(from))
		{
			raw102.replace(p, from.size(), to);
		}
	}
	sockaddr_in addr102 = poolAddr();
	::inet_pton(AF_INET, "192.168.40.8", &addr102.sin_addr);
	handler.handle(RequestsHandler::getMessageFromPool(raw101, poolAddr()));
	handler.handle(RequestsHandler::getMessageFromPool(raw102, addr102));
	sent.clear();
	for (int i = 0; i < POCKETDIAL_MAX_SUBSCRIPTIONS; ++i)
	{
		handler.handle(RequestsHandler::getMessageFromPool(subscribeRaw(i, 1, 3600, "101"), poolAddr()));
		ASSERT_EQ(notifiesIn(sent), 1) << "subscription " << i << " was not set up";
		sent.clear();
	}

	auto call = RequestsHandler::getMessageFromPool(inviteRaw("102", "call-102"), poolAddr());
	ASSERT_NE(call, nullptr);
	std::vector<std::shared_ptr<SipMessage>> held;
	for (size_t i = 0; i < static_cast<size_t>(POCKETDIAL_MSG_POOL); ++i)
	{
		auto m = RequestsHandler::getMessageFromPool(raw101, poolAddr());
		if (!m) break;
		held.push_back(std::move(m));
	}
	ASSERT_GT(held.size(), kFreeBefore);
	held.resize(held.size() - kFreeBefore);

	handler.handle(std::move(call));
	const int sentAtOnce = notifiesIn(sent);
	EXPECT_GT(sentAtOnce, 0) << "the reserve must not stop every NOTIFY";

	std::vector<std::shared_ptr<SipMessage>> emergency;
	for (size_t i = 0; i < kFreeBefore; ++i)
	{
		auto m = RequestsHandler::getMessageFromWire(inviteRaw("911", "emergency"), poolAddr());
		if (!m) break;
		emergency.push_back(std::move(m));
	}
	EXPECT_EQ(emergency.size(), kReserved)
		<< "the 911 INVITE and its two answers must find a slot after the burst";

	// The pool is free again: the next packet sends the NOTIFYs that waited, once each.
	emergency.clear();
	held.clear();
	sent.clear();
	handler.handle(RequestsHandler::getMessageFromPool(registerRaw("reg-101-again"), poolAddr()));
	EXPECT_EQ(sentAtOnce + notifiesIn(sent), POCKETDIAL_MAX_SUBSCRIPTIONS)
		<< "a NOTIFY held back must still reach its watcher";
}

namespace
{
	// Subscribe, then send a second SUBSCRIBE in that dialog with exactly 5 slots free:
	// it takes one and its 202 another, so its NOTIFY is drawn with only the 3 reserved
	// slots left. Returns every NOTIFY the second SUBSCRIBE set off.
	std::vector<std::string> notifiesForSecondSubscribe(int expires)
	{
		constexpr size_t kFreeBefore = 5;
		std::vector<std::shared_ptr<SipMessage>> sent;   // unsent messages keep their slots
		RequestsHandler handler("192.168.40.1", 5060,
			[&sent](const sockaddr_in&, std::shared_ptr<SipMessage> m) { sent.push_back(std::move(m)); });
		handler.handle(RequestsHandler::getMessageFromPool(subscribeRaw(0), poolAddr()));
		EXPECT_EQ(notifiesIn(sent), 1) << "the subscription was not set up";
		sent.clear();

		std::vector<std::shared_ptr<SipMessage>> held;
		for (size_t i = 0; i < static_cast<size_t>(POCKETDIAL_MSG_POOL); ++i)
		{
			auto m = RequestsHandler::getMessageFromPool(registerRaw("hold"), poolAddr());
			if (!m) break;
			held.push_back(std::move(m));
		}
		EXPECT_GT(held.size(), kFreeBefore);
		if (held.size() <= kFreeBefore) return {};
		held.resize(held.size() - kFreeBefore);

		handler.handle(RequestsHandler::getMessageFromPool(subscribeRaw(0, 2, expires), poolAddr()));
		std::vector<std::string> notifies;
		for (const auto& m : sent)
		{
			std::string raw = m->toString();
			if (raw.rfind("NOTIFY ", 0) == 0) notifies.push_back(std::move(raw));
		}
		return notifies;
	}
}

// The unsubscribe frees the subscription at once, so a NOTIFY held back here is lost.
TEST(PoolNoHeapFallback, AnUnsubscribeGetsItsTerminatedNotifyWithOnlyTheReserveLeft)
{
	const std::vector<std::string> notifies = notifiesForSecondSubscribe(0);
	ASSERT_EQ(notifies.size(), 1u);
	EXPECT_NE(notifies[0].find("Subscription-State: terminated;reason=noresource\r\n"), std::string::npos)
		<< notifies[0];
}

// The watched state has not changed, so refresh() would never send this one later.
TEST(PoolNoHeapFallback, ARenewalGetsItsNotifyWithOnlyTheReserveLeft)
{
	const std::vector<std::string> notifies = notifiesForSecondSubscribe(3600);
	ASSERT_EQ(notifies.size(), 1u);
	EXPECT_NE(notifies[0].find("Subscription-State: active;expires="), std::string::npos)
		<< notifies[0];
}
