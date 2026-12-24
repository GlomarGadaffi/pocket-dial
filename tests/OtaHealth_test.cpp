// OtaHealth_test.cpp -- T-5: an OTA image is confirmed only once it is healthy,
// and a board that is not healthy in time restarts so the bootloader rolls back.

#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <string>
#include <thread>

#include "OtaHealth.hpp"
#include "RequestsHandler.hpp"

using namespace std::chrono_literals;
using otahealth::Action;
using otahealth::Emergency;
using otahealth::Gate;
using otahealth::Snapshot;

namespace
{
	Snapshot good()
	{
		Snapshot s;
		s.sipAttached = true;
		s.sipTicks = 3;
		s.freeInternalBytes = 16384;
		return s;
	}
	Snapshot lowHeap() { Snapshot s = good(); s.freeInternalBytes = 16383; return s; }

	Emergency none() { return Emergency::None; }
	Emergency mustNotAsk()
	{
		ADD_FAILURE() << "asked about emergencies with no restart due";
		return Emergency::None;
	}

	// `n` seconds of `s`, every one of which must be Wait.
	void waits(Gate& g, const Snapshot& s, int n)
	{
		for (int i = 0; i < n; ++i) ASSERT_EQ(g.step(s, mustNotAsk), Action::Wait) << "second " << g.seconds();
	}
}

// Literal seconds and bytes throughout: a changed constant must change a test.
TEST(OtaHealth, HealthyImageIsConfirmedAtFiveSeconds)
{
	Gate g;
	waits(g, good(), 4);
	EXPECT_EQ(g.step(good(), mustNotAsk), Action::Confirm);
}

TEST(OtaHealth, EachMissingSignalBlocksConfirmation)
{
	Snapshot detached = good();  detached.sipAttached = false;
	Snapshot stalled  = good();  stalled.sipTicks = 2;
	for (const Snapshot& s : { lowHeap(), detached, stalled })
	{
		Gate g;
		waits(g, s, 59);
		EXPECT_EQ(g.step(s, none), Action::Restart);
	}
}

TEST(OtaHealth, UnprovisionedBoardNeedsOnlyTheHeap)
{
	Snapshot s;
	s.sipExpected = false;
	s.freeInternalBytes = 16384;
	Gate g;
	waits(g, s, 4);
	EXPECT_EQ(g.step(s, mustNotAsk), Action::Confirm);

	s.freeInternalBytes = 16383;
	Gate low;
	waits(low, s, 59);
	EXPECT_EQ(low.step(s, none), Action::Restart);
}

TEST(OtaHealth, RecoveryAtTheDeadlineIsStillConfirmed)
{
	Gate g;
	waits(g, lowHeap(), 59);
	EXPECT_EQ(g.step(good(), mustNotAsk), Action::Confirm);
}

TEST(OtaHealth, LiveEmergencyHoldsTheRestartForAsLongAsItLasts)
{
	Gate g;
	waits(g, lowHeap(), 59);
	for (int i = 0; i < 3600; ++i)
		ASSERT_EQ(g.step(lowHeap(), [] { return Emergency::Live; }), Action::HoldForEmergency);
	EXPECT_EQ(g.step(lowHeap(), none), Action::Restart) << "the call ended";
}

TEST(OtaHealth, ImageThatRecoversDuringTheHoldIsConfirmed)
{
	Gate g;
	waits(g, lowHeap(), 59);
	ASSERT_EQ(g.step(lowHeap(), [] { return Emergency::Live; }), Action::HoldForEmergency);
	EXPECT_EQ(g.step(good(), mustNotAsk), Action::Confirm);
}

TEST(OtaHealth, StuckEngineLockDelaysTheRestartTenSecondsNotForever)
{
	const auto busy = [] { return Emergency::LockBusy; };
	Gate g;
	waits(g, lowHeap(), 59);
	for (int i = 0; i < 9; ++i) ASSERT_EQ(g.step(lowHeap(), busy), Action::Wait);
	// A live call seen in between proves the engine is moving: the count restarts.
	ASSERT_EQ(g.step(lowHeap(), [] { return Emergency::Live; }), Action::HoldForEmergency);
	for (int i = 0; i < 9; ++i) ASSERT_EQ(g.step(lowHeap(), busy), Action::Wait);
	EXPECT_EQ(g.step(lowHeap(), busy), Action::Restart);
}

TEST(OtaHealth, BusyLockNeverForcesARestartWhileTheEngineIsTicking)
{
	Gate g;
	waits(g, lowHeap(), 59);
	Snapshot s = lowHeap();
	for (int i = 0; i < 600; ++i)
	{
		++s.sipTicks;
		ASSERT_EQ(g.step(s, [] { return Emergency::LockBusy; }), Action::Wait) << "second " << g.seconds();
	}
}

TEST(OtaHealth, TickPassCountsOnlyWhenItCompletesAndTheLockProbeNeverBlocks)
{
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.forceNextTickForTest();
	handler.tick();
	ASSERT_EQ(handler.tickPassCount(), 1u);
	ASSERT_EQ(handler.tryEmergencyCall(), Emergency::None);

	std::thread holder([&] { handler.holdMutexForTest(1500ms); });
	const auto until = std::chrono::steady_clock::now() + 1s;
	while (handler.tryEmergencyCall() != Emergency::LockBusy && std::chrono::steady_clock::now() < until)
		std::this_thread::sleep_for(1ms);
	EXPECT_EQ(handler.tryEmergencyCall(), Emergency::LockBusy);

	handler.forceNextTickForTest();
	std::future<void> pass = std::async(std::launch::async, [&] { handler.tick(); });
	EXPECT_EQ(pass.wait_for(200ms), std::future_status::timeout) << "precondition: the pass is stuck on the lock";
	EXPECT_EQ(handler.tickPassCount(), 1u) << "a pass that has not finished was counted";
	holder.join();
	pass.get();
	EXPECT_EQ(handler.tickPassCount(), 2u);
}
