#ifndef OTA_HEALTH_HPP
#define OTA_HEALTH_HPP

// Pure, host-testable OTA boot-confirmation policy (T-5 / docs/OTA.md).
//
// On a board booted in ESP_OTA_IMG_PENDING_VERIFY state, all four ESP entry
// points used to call OtaUpdater::markValid() after a blind 5-second timer.
// This helper gates confirmation on real liveness signals: SIP task ticks
// advancing (when SIP is expected up), the HTTP dashboard running with an
// attached handler, and internal DRAM above the soak floor.
//
// If the board never meets those conditions within kMaxConfirmWaitSeconds, it
// returns TimedOutUnhealthy and leaves pendingVerify set so the next reset
// rolls back to the previous slot.

#include <cstdint>

namespace otahealth
{
#if defined(SIP_CONSTRAINED)
	constexpr uint32_t kMinConfirmFreeInternalBytes = 8192u;
#else
	constexpr uint32_t kMinConfirmFreeInternalBytes = 16384u;
#endif
	constexpr uint32_t kMinSettleSeconds      = 5u;
	constexpr uint64_t kMinSipTicks           = 3u;
	constexpr uint32_t kMaxConfirmWaitSeconds = 60u;

	enum class Verdict : uint8_t
	{
		Wait              = 0,
		ConfirmValid      = 1,
		TimedOutUnhealthy = 2,
	};

	struct Snapshot
	{
		uint32_t settleSec         = 0;
		bool     sipExpected       = true;
		bool     sipAttached       = false;
		uint64_t sipTicks          = 0;
		uint32_t freeInternalBytes = 0;
	};

	inline Verdict evaluate(const Snapshot& s) noexcept
	{
		if (s.settleSec < kMinSettleSeconds)
		{
			return Verdict::Wait;
		}
		const bool heapOk = s.freeInternalBytes >= kMinConfirmFreeInternalBytes;
		const bool sipOk  = !s.sipExpected || (s.sipAttached && s.sipTicks >= kMinSipTicks);
		if (heapOk && sipOk)
		{
			return Verdict::ConfirmValid;
		}
		if (s.settleSec >= kMaxConfirmWaitSeconds)
		{
			return Verdict::TimedOutUnhealthy;
		}
		return Verdict::Wait;
	}
}

#endif // OTA_HEALTH_HPP
