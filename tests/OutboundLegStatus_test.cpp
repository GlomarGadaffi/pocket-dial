// OutboundLegStatus_test.cpp -- #949 item 1 (Rule 5): the tel_wsw worker's status read for an
// outbound leg. TelephonyAnchorClient.cpp is ESP-only, so these drive src/SIP/SosStatusGet.hpp,
// the code the worker calls. Owner ruling (#949, 2026-10-20): on an emergency slot an empty or
// failed read is UNKNOWN, not "not Connected" and not answered. Item 3's queued drop is at the end.

#include <gtest/gtest.h>

#include <mutex>
#include <string>
#include <vector>

#include "SosStatusGet.hpp"
#include "UnslottedDrop.hpp"   // #949

namespace
{
using namespace telephony;

// A scripted status source. The shared lane is "held by another caller": it reads "" (the GET
// cannot be had in time). sosReplies are handed out one per read on the sos lane; past the end, "".
struct Source
{
	std::string sharedReply;
	std::string sosReplies[4];
	int sharedReads = 0;
	int sosReads = 0;
	int pauses = 0;

	std::string read(bool sosLane)
	{
		if (!sosLane) { ++sharedReads; return sharedReply; }
		const int i = sosReads++;
		return i < 4 ? sosReplies[i] : std::string();
	}
	std::string run(bool emergency)
	{
		return readOutboundLegStatus(emergency, [this](bool lane) { return read(lane); }, [this] { ++pauses; });
	}
};

TEST(OutboundLegStatus, AnEmergencySlotReadsTheSosLaneSoASharedLockHolderCannotDelayAnswered)
{
	Source src;
	src.sharedReply = "";                 // another caller holds the shared status lock
	src.sosReplies[0] = "Connected";
	const std::string st = src.run(true);
	EXPECT_EQ(st, "Connected");
	EXPECT_EQ(src.sharedReads, 0) << "an emergency slot never touches the shared lane";
	EXPECT_EQ(src.sosReads, 1);
	EXPECT_EQ(outboundStep(st, true), OutboundStep::Answered);
}

TEST(OutboundLegStatus, AnEmptyReadOnAnEmergencySlotIsUnknownNotAnsweredNotDialing)
{
	Source src;
	const std::string st = src.run(true);     // every read empty
	EXPECT_TRUE(st.empty());
	EXPECT_EQ(outboundStep(st, true), OutboundStep::Unknown);
	EXPECT_NE(outboundStep(st, true), OutboundStep::Answered);
	EXPECT_NE(outboundStep(st, true), OutboundStep::Dialing);
}

TEST(OutboundLegStatus, AnEmergencySlotReAsksAFewTimesAndAnswersOnTheFirstGoodRead)
{
	Source src;
	src.sosReplies[2] = "Connected";         // claim held twice, then free
	const std::string st = src.run(true);
	EXPECT_EQ(st, "Connected");
	EXPECT_EQ(src.sosReads, 3);
	EXPECT_EQ(src.pauses, 2);
	EXPECT_EQ(outboundStep(st, true), OutboundStep::Answered);
}

TEST(OutboundLegStatus, TheReAskIsBoundedAtThreeReadsWithTwoPauses)
{
	Source src;
	(void)src.run(true);
	EXPECT_EQ(src.sosReads, kEmergencyStatusReads);
	EXPECT_EQ(kEmergencyStatusReads, 3);
	EXPECT_EQ(src.pauses, kEmergencyStatusReads - 1);
}

TEST(OutboundLegStatus, ANonEmptyNonConnectedReadOnAnEmergencySlotIsDialingAndIsNotReAsked)
{
	Source src;
	src.sosReplies[0] = "Dialing";
	const std::string st = src.run(true);
	EXPECT_EQ(st, "Dialing");
	EXPECT_EQ(src.sosReads, 1);
	EXPECT_EQ(src.pauses, 0);
	EXPECT_EQ(outboundStep(st, true), OutboundStep::Dialing);
}

TEST(OutboundLegStatus, ControlANonEmergencySlotIsUnchanged)
{
	Source src;
	src.sharedReply = "Connected";
	src.sosReplies[0] = "Dialing";            // must never be consulted
	EXPECT_EQ(src.run(false), "Connected");
	EXPECT_EQ(src.sharedReads, 1);
	EXPECT_EQ(src.sosReads, 0);
	EXPECT_EQ(outboundStep("Connected", false), OutboundStep::Answered);

	Source empty;                             // one shot, no re-ask, empty is Dialing as before
	EXPECT_TRUE(empty.run(false).empty());
	EXPECT_EQ(empty.sharedReads, 1);
	EXPECT_EQ(empty.pauses, 0);
	EXPECT_EQ(outboundStep("", false), OutboundStep::Dialing);
	EXPECT_EQ(outboundStep("Dialing", false), OutboundStep::Dialing);
}

// #1035: the control socket was down while a 911/933 leg ended, so its Remove never comes. `reads`
// are what each pass's list read says, one pass every kLegAbsentReaskMs; returns the pass that ends
// the call (1-based), 0 if none does.
int passThatEndsTheCall(const std::vector<LegRead>& reads, bool listedBefore, bool emergency = true)
{
	LegAbsence absence;
	int64_t now = 1'000'000;
	for (std::size_t i = 0; i < reads.size(); ++i, now += int64_t{kLegAbsentReaskMs} * 1000)
	{
		absence.note(reads[i], now);
		const std::string status = reads[i] == LegRead::Listed ? "Dialing" : "";
		if (outboundStep(status, emergency, absence.gone(listedBefore)) == OutboundStep::Gone) return static_cast<int>(i) + 1;
	}
	return 0;
}

TEST(VanishedEmergencyLeg, OffCleanListsForFiveSecondsIsGone)
{
	EXPECT_EQ(kLegGoneConfirmUs, 5'000'000);
	EXPECT_EQ(kLegAbsentReaskMs, 500);
	// Read at 0, 0.5, ... 5.0 s: the 11th is the first one five seconds after the first.
	EXPECT_EQ(passThatEndsTheCall(std::vector<LegRead>(300, LegRead::Absent), true), 11);
}

TEST(VanishedEmergencyLeg, FailedReadsNeverEndA911HoweverManyThereAre)
{
	EXPECT_EQ(passThatEndsTheCall(std::vector<LegRead>(300, LegRead::Failed), true), 0);
	std::vector<LegRead> oneOddList(300, LegRead::Failed);
	oneOddList[0] = LegRead::Absent;
	EXPECT_EQ(passThatEndsTheCall(oneOddList, true), 0) << "time that passed without a clean list is no evidence";
}

TEST(VanishedEmergencyLeg, ALegThatIsListedAgainStartsOver)
{
	std::vector<LegRead> reads(10, LegRead::Absent);
	reads.push_back(LegRead::Listed);
	reads.insert(reads.end(), 10, LegRead::Absent);
	EXPECT_EQ(passThatEndsTheCall(reads, true), 0);
	reads.push_back(LegRead::Absent);
	EXPECT_EQ(passThatEndsTheCall(reads, true), 22);
}

TEST(VanishedEmergencyLeg, ALegNeverListedOrNotA911IsNotEndedHere)
{
	const std::vector<LegRead> absent(300, LegRead::Absent);
	EXPECT_EQ(passThatEndsTheCall(absent, false), 0) << "the list may lag a new makecall";
	EXPECT_EQ(passThatEndsTheCall(absent, true, false), 0) << "the engine's no-answer timer ends an ordinary call";
	EXPECT_EQ(outboundStep("Connected", true, true), OutboundStep::Answered);
}

TEST(VanishedEmergencyLeg, ACleanListWithoutTheLegIsNotReAskedInTheSamePass)
{
	int reads = 0;
	LegRead last = LegRead::Failed;
	const auto run = [&](LegRead says) {
		reads = 0;
		(void)readOutboundLegStatus(true, [&](bool) { ++reads; last = says; return std::string(); }, [] {}, &last);
		return reads;
	};
	EXPECT_EQ(run(LegRead::Absent), 1) << "one GET a pass on the lane every 911/933 shares";
	EXPECT_EQ(run(LegRead::Failed), kEmergencyStatusReads);
}

// #949 item 3: the drop of a 911/933 leg that got no call slot, recorded by the 911's thread and
// sent by tel_sweep. `replies` are the HTTP statuses 3CX gives, one per request; past the end, none.
struct DropBench
{
	UnslottedDropQueue q;
	std::mutex m;
	int64_t now = 1'000'000;
	std::vector<int> replies;
	std::vector<std::string> posts;
	std::string removedLeg;
	bool lockHeldInPost = false;

	UnslottedDropResult pass()
	{
		return runUnslottedDrop(q, m, [this] { return now; },
			[this](const char* leg) { return removedLeg == leg; },
			[this](const char* leg) {
				if (m.try_lock()) m.unlock(); else lockHeldInPost = true;
				posts.push_back(leg);
				return posts.size() <= replies.size() ? replies[posts.size() - 1] : 0;
			});
	}
};

TEST(UnslottedSosLegDrop, AFailedDropLeavesTheLegQueuedAndTheNextPassDropsIt)
{
	DropBench b;
	b.replies = {0, -1, 503, 401, 200};
	ASSERT_TRUE(b.q.add("41", b.now));
	for (int i = 1; i <= 4; ++i)
	{
		EXPECT_EQ(b.pass().end, UnslottedDropEnd::Retry) << "attempt " << i;
		EXPECT_EQ(b.q.pending(), 1) << "forgotten after attempt " << i << ": the leg rings on at the PSAP";
	}
	const UnslottedDropResult r = b.pass();
	EXPECT_EQ(r.end, UnslottedDropEnd::Dropped);
	EXPECT_EQ(r.item.attempts, 5);
	EXPECT_EQ(b.q.pending(), 0);
	EXPECT_EQ(b.pass().end, UnslottedDropEnd::Idle);
	EXPECT_EQ(b.posts, (std::vector<std::string>(5, "41")));
	EXPECT_FALSE(b.lockHeldInPost) << "the client's lock was held across the request";
}

TEST(UnslottedSosLegDrop, A403OnTheFirstAttemptMakesExactlyOneAttempt)
{
	for (const int status : {403, 404, 410})
	{
		DropBench b;
		b.replies = {status, 200};
		ASSERT_TRUE(b.q.add("41", b.now));
		const UnslottedDropResult r = b.pass();
		EXPECT_EQ(r.end, UnslottedDropEnd::Refused) << status;
		EXPECT_EQ(r.status, status);
		EXPECT_EQ(b.pass().end, UnslottedDropEnd::Idle);
		EXPECT_EQ(b.posts.size(), 1u) << status;
	}
}

TEST(UnslottedSosLegDrop, ALeg3cxHasRemovedIsNotAskedFor)
{
	DropBench b;
	b.removedLeg = "41";
	ASSERT_TRUE(b.q.add("41", b.now));
	EXPECT_EQ(b.pass().end, UnslottedDropEnd::Removed);
	EXPECT_EQ(b.posts.size(), 0u);
	EXPECT_EQ(b.q.pending(), 0);
}

TEST(UnslottedSosLegDrop, ItGivesUpAfterTheBoundButNeverWithoutOneAttempt)
{
	DropBench b;
	ASSERT_TRUE(b.q.add("41", b.now));
	b.now += kUnslottedDropGiveUpUs;
	EXPECT_EQ(b.pass().end, UnslottedDropEnd::Retry) << "tel_sweep came late: one attempt all the same";
	const UnslottedDropResult r = b.pass();
	EXPECT_EQ(r.end, UnslottedDropEnd::GaveUp);
	EXPECT_EQ(r.item.attempts, 1);
	EXPECT_EQ(b.posts.size(), 1u);
	EXPECT_EQ(b.q.pending(), 0);

	ASSERT_TRUE(b.q.add("42", b.now));
	EXPECT_EQ(b.pass().end, UnslottedDropEnd::Retry);
	b.now += kUnslottedDropGiveUpUs - 1;
	EXPECT_EQ(b.pass().end, UnslottedDropEnd::Retry) << "control: inside the bound it goes on";
}

TEST(UnslottedSosLegDrop, ALegThatKeepsFailingDoesNotHoldBackAnother)
{
	DropBench b;
	b.replies = {0, 200, 200};
	ASSERT_TRUE(b.q.add("41", b.now));
	ASSERT_TRUE(b.q.add("42", b.now));
	b.pass();
	b.pass();
	b.pass();
	EXPECT_EQ(b.posts, (std::vector<std::string>{"41", "42", "41"}));
	EXPECT_EQ(b.q.pending(), 0);
}

TEST(UnslottedSosLegDrop, ALegThatCannotBeRecordedIsReportedSoTheCallerDropsIt)
{
	UnslottedDropQueue q;
	EXPECT_FALSE(q.add("", 0));
	EXPECT_FALSE(q.add(std::string(UnslottedDropQueue::kLegBytes, '9'), 0)) << "never a truncated id";
	for (std::size_t i = 0; i < UnslottedDropQueue::kSlots; ++i) EXPECT_TRUE(q.add(std::to_string(100 + i), 0));
	EXPECT_TRUE(q.add("100", 0)) << "already recorded";
	EXPECT_FALSE(q.add("200", 0)) << "full";
	EXPECT_EQ(q.pending(), static_cast<int>(UnslottedDropQueue::kSlots));
	q.erase(3);
	EXPECT_TRUE(q.add("200", 0));
}

}  // namespace
