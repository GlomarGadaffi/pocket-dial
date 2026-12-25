// Issue #463 (#284 batch B): the idle-board allocators.
//
//   - tick()'s dashboard snapshot was rebuilt from empty and the old one freed
//     every second (~2-5 KB of internal-DRAM churn); it is now refilled in place
//     into a persistent scratch copy and swapped in.
//   - buildOptionsPing() (one per phone every 5 s) was an ostringstream plus
//     seven string temporaries; it is now one stack snprintf.
//   - setHeaderOnce()/addHeader()/syncContentLength() built std::string
//     temporaries on nearly every response; they now write in place.
//
// Found on the way: the old whole-struct snapshot move preserved `devices` and
// `pageZones` across the swap but not `voicemail`, so the dashboard's voicemail
// list was blanked one tick after every change.
//
// The ping path still allocates in the pooled re-parse and on send; those are
// #462 (batch A). The steady tick below pings nobody, so it measures this
// batch alone.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <string>
#include <vector>

#include "ConferenceRoom.hpp"
#include "PoolConfig.hpp"
#include "RequestsHandler.hpp"
#include "SipMessage.hpp"
#include "support/AllocCounter.hpp"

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

	std::shared_ptr<SipMessage> makeRegister(const std::string& ext, const std::string& ip)
	{
		std::string raw =
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bKr463" + ext + "\r\n"
			"From: <sip:" + ext + "@server>;tag=rt" + ext + "\r\n"
			"To: <sip:" + ext + "@server>\r\n"
			"Call-ID: reg-463-" + ext + "\r\n"
			"CSeq: 1 REGISTER\r\n"
			"Contact: <sip:" + ext + "@" + ip + ":5060>;expires=3600\r\n"
			"Content-Length: 0\r\n\r\n";
		return RequestsHandler::getMessageFromPool(raw, addrFor(ip));
	}

	std::string headerValue(const std::string& raw, const std::string& name)
	{
		size_t pos = 0;
		while (pos < raw.size())
		{
			size_t eol = raw.find("\r\n", pos);
			if (eol == std::string::npos) eol = raw.size();
			if (eol == pos) break;
			if (raw.compare(pos, name.size() + 1, name + ":") == 0)
			{
				size_t v = pos + name.size() + 1;
				while (v < eol && raw[v] == ' ') ++v;
				return raw.substr(v, eol - v);
			}
			pos = eol + 2;
		}
		return {};
	}

	struct Rig
	{
		SentList sent;
		RequestsHandler handler;
		Rig() : handler("192.168.63.1", 5060,
			[this](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			})
		{
			for (int i = 0; i < 4; ++i)
			{
				handler.handle(makeRegister(std::to_string(100 + i), "192.168.63." + std::to_string(10 + i)));
			}
		}
		void tickNow()
		{
			handler.forceNextTickForTest();
			handler.tick();
		}
	};
}

// The #463 gate for this batch: with four phones registered and nothing
// changing, a tick() that pings nobody allocates nothing. The first two ticks
// are warm-up: the first pings every phone (their 5 s interval starts at the
// epoch) and grows the snapshot tables; the second refills the scratch copy
// the first swapped out, which is then at full capacity too.
TEST(IdleTickAlloc, SteadyTickWithFourPhonesAllocatesNothing)
{
	Rig r;
	r.tickNow();
	r.tickNow();
	r.sent.clear();

	AllocGuard guard;
	r.tickNow();
	const size_t allocs = guard.delta();

	EXPECT_TRUE(r.sent.empty()) << "no ping is due within 5 s of the last one";
	EXPECT_EQ(allocs, 0u) << "an unchanged dashboard snapshot must be refilled in place";
	EXPECT_EQ(r.handler.getActiveClients().size(), 4u) << "the refilled snapshot must still list every phone";
}

// Found while writing #463: tick() used to move-assign a fresh snapshot over
// _snapshot, blanking `voicemail` (mirrored out of band) one tick after every
// change. The tables tick() does not rebuild must survive it.
TEST(IdleTickAlloc, VoicemailListSurvivesATick)
{
	Rig r;
	r.handler.setVoicemail("101", true);
	auto before = r.handler.getVoicemailExtensions();
	ASSERT_NE(std::find(before.begin(), before.end(), "101"), before.end())
		<< "setVoicemail must mirror into the dashboard snapshot";

	r.tickNow();
	auto after = r.handler.getVoicemailExtensions();
	EXPECT_NE(std::find(after.begin(), after.end(), "101"), after.end())
		<< "a tick must not blank the voicemail list";
}

// The rewritten ping is the same request: method line, Via with the RFC 3261
// magic cookie, To/From, CSeq, and a Call-ID of 15 random characters @ our IP.
TEST(IdleTickAlloc, OptionsPingIsWellFormed)
{
	Rig r;
	r.sent.clear();
	r.tickNow();

	std::string ping;
	for (const auto& [addr, msg] : r.sent)
	{
		if (addr.sin_addr.s_addr != addrFor("192.168.63.10").sin_addr.s_addr) continue;
		const std::string raw = msg->toString();
		if (raw.rfind("OPTIONS ", 0) == 0) ping = raw;
	}
	ASSERT_FALSE(ping.empty()) << "the first tick must ping phone 100";
	EXPECT_EQ(ping.rfind("OPTIONS sip:100@192.168.63.10:5060 SIP/2.0\r\n", 0), 0u) << ping;
	const std::string via = headerValue(ping, "Via");
	const size_t b = via.find(";branch=z9hG4bK");
	ASSERT_NE(b, std::string::npos) << via;
	EXPECT_EQ(via.size() - (b + 15), 12u) << "branch = magic cookie + 12 random chars: " << via;
	EXPECT_EQ(headerValue(ping, "To"), "<sip:100@192.168.63.10:5060>");
	EXPECT_NE(headerValue(ping, "From").find(";tag="), std::string::npos);
	EXPECT_EQ(headerValue(ping, "CSeq"), "1 OPTIONS");
	const std::string callId = headerValue(ping, "Call-ID");
	const size_t at = callId.find('@');
	ASSERT_NE(at, std::string::npos) << callId;
	EXPECT_EQ(at, 15u) << "15 random characters (SSO-sized, so IDGen does not allocate): " << callId;
	EXPECT_EQ(headerValue(ping, "Content-Length"), "0");
}

// A ping that would not fit its stack buffer is refused and counted, never sent
// clipped, and it is retried on the next tick (the interval is not stamped). No
// real board can reach this -- a 64-character AOR and a dotted-quad IP come to
// ~450 B of the 640 -- so an oversized local address stands in: it appears in
// the Via, the From and the Call-ID.
TEST(IdleTickAlloc, AnOversizedPingIsRefusedAndCountedNotSentClipped)
{
	SentList sent;
	const std::string hugeLocal(300, 'h');
	RequestsHandler handler(hugeLocal, 5060,
		[&sent](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
			sent.emplace_back(addr, std::move(msg));
		});
	handler.handle(makeRegister("100", "192.168.63.10"));
	sent.clear();

	handler.forceNextTickForTest();
	handler.tick();
	for (const auto& [addr, msg] : sent)
	{
		(void)addr;
		EXPECT_NE(msg->toString().rfind("OPTIONS ", 0), 0u) << "a clipped OPTIONS went out";
	}
	EXPECT_EQ(handler.getOptionsPingTruncated(), 1u);

	// Not stamped, so the very next tick tries again (and is refused again).
	handler.forceNextTickForTest();
	handler.tick();
	EXPECT_EQ(handler.getOptionsPingTruncated(), 2u);
}

// setHeaderOnce() over an existing line rewrites it in place, and
// syncContentLength() rewrites its line from a stack buffer: neither needs a
// new allocation when the line already has room.
TEST(IdleTickAlloc, HeaderRewritesReuseTheExistingLine)
{
	auto msg = std::make_shared<SipMessage>(std::string(
		"SIP/2.0 200 OK\r\n"
		"Via: SIP/2.0/UDP 192.168.63.10:5060;branch=z9hG4bKh463\r\n"
		"From: <sip:100@server>;tag=a\r\n"
		"To: <sip:100@server>;tag=b\r\n"
		"Call-ID: hdr-463\r\n"
		"CSeq: 1 OPTIONS\r\n"
		"Allow: INVITE, ACK, CANCEL, BYE, OPTIONS, REGISTER, INFO, MESSAGE, REFER, UPDATE, SUBSCRIBE, NOTIFY, PRACK\r\n"
		"Content-Length: 1234\r\n\r\n"), addrFor("192.168.63.10"));

	AllocGuard guard;
	msg->setHeaderOnce("Allow", "INVITE, ACK, BYE");
	msg->syncContentLength();
	const size_t allocs = guard.delta();

	const std::string raw = msg->toString();
	EXPECT_EQ(allocs, 0u);
	EXPECT_EQ(headerValue(raw, "Allow"), "INVITE, ACK, BYE");
	EXPECT_EQ(raw.find("Allow:"), raw.rfind("Allow:")) << "exactly one Allow line";
	EXPECT_EQ(headerValue(raw, "Content-Length"), "0");
}

// ── #1112: the teardown sweeps' Call-ID lists ───────────────────────────────
//
// Each sweep in tick() collects the calls it will end, then ends them. The list was
// a local std::vector<std::string>, grown from nothing under _mutex. Ending a call
// allocates for other reasons (log lines, the CDR, the BYE), so a whole teardown
// tick cannot read zero; what is measured is the list's own buffer. Five calls end
// in one tick, and allocations of exactly the size a five-element
// std::vector<std::string> ends up at are counted: one before the change, none after.
//
// Every other allocation of that size is kept out of the measured tick: the pings
// are already sent, the dashboard and CDR tables already full-size, and no leg has
// dialog headers, so no BYE grows the outbox.
namespace
{
	constexpr int kSweepCalls = 5;
	static_assert(kSweepCalls <= POCKETDIAL_MAX_SESSIONS, "the sweep tests need five sessions");

	std::size_t fiveKeyVectorBytes()
	{
		std::vector<std::string> v;
		for (int i = 0; i < kSweepCalls; ++i) v.emplace_back("x");
		return v.capacity() * sizeof(std::string);
	}

	std::string sweepIp(int i) { return "192.168.63." + std::to_string(50 + i); }
	std::string sweepId(int i) { return "sweep-1112-call-" + std::to_string(i); }

	std::shared_ptr<SipMessage> makeInvite(int i, const std::string& to)
	{
		const std::string ext = std::to_string(110 + i);
		const std::string ip = sweepIp(i);
		const std::string body =
			"v=0\r\no=- 0 0 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\n"
			"m=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
		const std::string raw =
			"INVITE sip:" + to + "@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bKi" + sweepId(i) + "\r\n"
			"From: <sip:" + ext + "@server>;tag=ft" + ext + "\r\n"
			"To: <sip:" + to + "@server>\r\n"
			"Call-ID: " + sweepId(i) + "\r\n"
			"CSeq: 1 INVITE\r\n"
			"Max-Forwards: 70\r\n"
			"Contact: <sip:" + ext + "@" + ip + ":5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		return RequestsHandler::getMessageFromPool(raw, addrFor(ip));
	}

	struct SweepRig
	{
		SentList sent;
		RequestsHandler handler{"192.168.63.1", 5060,
			[this](const sockaddr_in& addr, std::shared_ptr<SipMessage> msg) {
				sent.emplace_back(addr, std::move(msg));
			}};

		void dial(int i, const std::string& to)
		{
			handler.handle(makeRegister(std::to_string(110 + i), sweepIp(i)));
			handler.handle(makeInvite(i, to));
			sent.clear();
		}
		std::shared_ptr<Session> session(int i)
		{
			auto s = handler.getSession("Call-ID: " + sweepId(i));
			return s.has_value() ? s.value() : nullptr;
		}
		int alive(int calls = kSweepCalls)
		{
			int n = 0;
			for (int i = 0; i < calls; ++i) if (session(i)) ++n;
			return n;
		}
		void tickNow()
		{
			handler.forceNextTickForTest();
			handler.tick();
			sent.clear();
		}
		// Five connected calls, then `arm` on each, then the one measured tick.
		void expectListIsAllocationFree(const std::vector<std::string>& dests,
			const std::function<void(int, Session&)>& arm)
		{
			ASSERT_EQ(dests.size(), static_cast<size_t>(kSweepCalls));
			for (int i = 0; i < POCKETDIAL_CDR_RECORDS; ++i) handler.recordCallForTest("110", "111");
			for (int i = 0; i < kSweepCalls; ++i) dial(i, dests[i]);
			tickNow();
			tickNow();
			for (int i = 0; i < kSweepCalls; ++i)
			{
				auto s = session(i);
				ASSERT_NE(s, nullptr) << "call " << i;
				ASSERT_EQ(s->getState(), Session::State::Connected) << "call " << i;
				s->setDialogHeaders(std::string(), std::string());
				arm(i, *s);
			}
			std::size_t allocs = 0;
			{
				SizedAllocGuard guard(fiveKeyVectorBytes());
				tickNow();
				allocs = guard.delta();
			}
			EXPECT_EQ(alive(), 0) << "positive control: this tick ended all five calls";
			EXPECT_EQ(allocs, 0u) << "the sweep built its Call-ID list on the heap";
		}
	};

	const std::vector<std::string> kFiveEchoes(kSweepCalls, "777");
}

TEST(TeardownSweepAlloc, TheNoAnswerSweepsListIsNotBuiltOnTheHeap)
{
	SweepRig r;
	r.expectListIsAllocationFree(kFiveEchoes, [](int, Session& s) {
		s.setAnchor(true);   // connected, never ACKed: the reap's second trigger
		s.armRingTimer(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	});
}

TEST(TeardownSweepAlloc, TheSessionTimerSweepsListIsNotBuiltOnTheHeap)
{
	SweepRig r;
	r.expectListIsAllocationFree(kFiveEchoes, [](int, Session& s) {
		s.setDest(s.getSrc());   // a real phone: the 777 stand-in is exempt
		s.armSessionTimer(1, false, std::chrono::steady_clock::now() - std::chrono::seconds(10));
	});
}

TEST(TeardownSweepAlloc, TheVoicemailSweepsListIsNotBuiltOnTheHeap)
{
	SweepRig r;
	r.expectListIsAllocationFree(kFiveEchoes, [](int, Session& s) {
		s.setVoicemail(true);
		s.setVoicemailLegSlot(0);
		s.armVoicemailDeadline(std::chrono::steady_clock::now() - std::chrono::seconds(1));
	});
}

TEST(TeardownSweepAlloc, TheDegradedAnchorSweepsListIsNotBuiltOnTheHeap)
{
	SweepRig r;
	std::string leg;
	r.expectListIsAllocationFree({ "555", "777", "777", "777", "777" }, [&](int i, Session& s) {
		if (i == 0)
		{
			// One real anchor call whose audio breaks after it has worked.
			MediaBridge* b = r.handler.anchorBridgeForCallIdForTest("Call-ID: " + sweepId(0));
			ASSERT_NE(b, nullptr);
			const std::vector<uint8_t> frame(160, 0xFF);
			b->onHandsetRtp(frame.data(), frame.size());
			r.handler.anchorClientForTest()->stop();
			for (int n = 0; n < 30; ++n) b->onHandsetRtp(frame.data(), frame.size());
			ASSERT_TRUE(b->isAudioDegraded());
			leg = s.getAnchorParticipantId();
			ASSERT_FALSE(leg.empty());
			return;
		}
		s.setAnchor(true);   // the others read the same broken bridge
		s.setAnchorParticipantId(leg);
	});
}

#if POCKETDIAL_CONFERENCE
TEST(TeardownSweepAlloc, TheRtpSilenceSweepsListIsNotBuiltOnTheHeap)
{
	static_assert(ConferenceRoom::MAX_LEGS >= 4, "four conference legs and one anchor call");
	SweepRig r;
	r.expectListIsAllocationFree({ "555", "888", "888", "888", "888" }, [](int, Session& s) {
		s.ageRtpWatchForTest(std::chrono::seconds(61));   // the warm-up ticks armed it
	});
}
#endif

// The lists' capacity is POCKETDIAL_MAX_SESSIONS, so that has to be the most calls
// there can be: a call past it is refused, and one tick ends a full pool.
TEST(TeardownSweepAlloc, AFullSessionPoolIsTheBoundAndEndsInOneTick)
{
	SweepRig r;
	constexpr int kDialed = POCKETDIAL_MAX_SESSIONS + 2;
	for (int i = 0; i < kDialed; ++i) r.dial(i, "777");
	ASSERT_EQ(r.alive(kDialed), POCKETDIAL_MAX_SESSIONS);
	for (int i = 0; i < kDialed; ++i)
	{
		auto s = r.session(i);
		if (!s) continue;
		s->setDest(s->getSrc());
		s->armSessionTimer(1, false, std::chrono::steady_clock::now() - std::chrono::seconds(10));
	}
	r.tickNow();
	EXPECT_EQ(r.alive(kDialed), 0) << "one tick must end every expired call, not all but the last";
}
