// OtaHealth_test.cpp -- T-5: OTA markValid() waits on SIP tick progress and heap floor.

#include <gtest/gtest.h>

#include "OtaHealth.hpp"

TEST(OtaHealth, WaitsDuringInitialSettleWindow)
{
	otahealth::Snapshot s;
	s.settleSec = otahealth::kMinSettleSeconds - 1;
	s.sipExpected = true;
	s.sipAttached = true;
	s.sipTicks = 10;
	s.freeInternalBytes = otahealth::kMinConfirmFreeInternalBytes + 4096;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::Wait);
}

TEST(OtaHealth, ConfirmsWhenAttachedTicksAndHeapAreHealthy)
{
	otahealth::Snapshot s;
	s.settleSec = otahealth::kMinSettleSeconds;
	s.sipExpected = true;
	s.sipAttached = true;
	s.sipTicks = otahealth::kMinSipTicks;
	s.freeInternalBytes = otahealth::kMinConfirmFreeInternalBytes;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::ConfirmValid);
}

TEST(OtaHealth, HoldsOffOnLowInternalHeapAndTimesOutUnhealthy)
{
	otahealth::Snapshot s;
	s.settleSec = otahealth::kMinSettleSeconds;
	s.sipExpected = true;
	s.sipAttached = true;
	s.sipTicks = 10;
	s.freeInternalBytes = otahealth::kMinConfirmFreeInternalBytes - 1;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::Wait);

	s.settleSec = otahealth::kMaxConfirmWaitSeconds;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::TimedOutUnhealthy);
}

TEST(OtaHealth, HoldsOffOnStalledSipTicksAndAllowsUnprovisionedHold)
{
	otahealth::Snapshot s;
	s.settleSec = otahealth::kMinSettleSeconds;
	s.sipExpected = true;
	s.sipAttached = true;
	s.sipTicks = otahealth::kMinSipTicks - 1;
	s.freeInternalBytes = otahealth::kMinConfirmFreeInternalBytes + 1024;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::Wait);

	s.settleSec = otahealth::kMaxConfirmWaitSeconds;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::TimedOutUnhealthy);

	// Unprovisioned board intentionally holds SIP down until setup.
	s.settleSec = otahealth::kMinSettleSeconds;
	s.sipExpected = false;
	s.sipAttached = false;
	s.sipTicks = 0;
	EXPECT_EQ(otahealth::evaluate(s), otahealth::Verdict::ConfirmValid);
}
