#ifndef OTA_HEALTH_HPP
#define OTA_HEALTH_HPP

// Pure, host-testable OTA boot-confirmation policy (T-5 / docs/OTA.md §4).
//
// An image booted ESP_OTA_IMG_PENDING_VERIFY is confirmed only once it is seen
// healthy: SIP passes completing (when SIP is expected up), the dashboard
// attached, and internal DRAM above a floor. If that has not happened by
// kMaxConfirmWaitSeconds the board restarts, and the bootloader rolls back to
// the previous slot. A live 911/933 holds the restart until it ends.
//
// The caller asks once a second (main/ota_gate.hpp is the ESP side).

#include <cstdint>

// The constrained profile sets this lower: main/CMakeLists.txt.
#ifndef POCKETDIAL_OTA_MIN_FREE_INTERNAL
#define POCKETDIAL_OTA_MIN_FREE_INTERNAL 16384
#endif

namespace otahealth
{
	constexpr uint32_t kMinConfirmFreeInternalBytes = POCKETDIAL_OTA_MIN_FREE_INTERNAL;
	constexpr uint32_t kMinSettleSeconds      = 5u;
	constexpr uint64_t kMinSipTicks           = 3u;
	constexpr uint32_t kMaxConfirmWaitSeconds = 60u;
	// The engine lock busy at this many checks in a row, a second apart, with no
	// tick() pass completed between them: the engine is stuck, so it cannot be
	// serving a call and no longer holds the restart.
	constexpr uint32_t kMaxLockBusyChecks     = 10u;

	struct Snapshot
	{
		bool     sipExpected       = true;
		bool     sipAttached       = false;
		uint64_t sipTicks          = 0;      // tick() passes COMPLETED
		uint32_t freeInternalBytes = 0;
	};

	enum class Emergency : uint8_t { None, Live, LockBusy };

	enum class Action : uint8_t { Wait, Confirm, HoldForEmergency, Restart };

	inline bool healthy(const Snapshot& s) noexcept
	{
		return s.freeInternalBytes >= kMinConfirmFreeInternalBytes
			&& (!s.sipExpected || (s.sipAttached && s.sipTicks >= kMinSipTicks));
	}

	class Gate
	{
	public:
		// One call a second. `emergency` is asked only when a restart is due, and
		// must not block: the engine lock may be held by the task that is stuck.
		// Health is asked first, so an image that recovers late is still confirmed.
		template <class EmergencyFn>
		Action step(const Snapshot& s, EmergencyFn&& emergency)
		{
			++_seconds;
			if (s.sipTicks != _lastTicks) _lockBusy = 0;   // the engine is moving
			_lastTicks = s.sipTicks;
			if (_seconds < kMinSettleSeconds) return Action::Wait;
			if (healthy(s)) return Action::Confirm;
			if (_seconds < kMaxConfirmWaitSeconds) return Action::Wait;
			switch (emergency())
			{
				case Emergency::Live:
					_lockBusy = 0;
					return Action::HoldForEmergency;
				case Emergency::LockBusy:
					return ++_lockBusy < kMaxLockBusyChecks ? Action::Wait : Action::Restart;
				case Emergency::None:
					break;
			}
			return Action::Restart;
		}

		uint32_t seconds() const noexcept { return _seconds; }

	private:
		uint64_t _lastTicks = 0;
		uint32_t _seconds   = 0;
		uint32_t _lockBusy  = 0;
	};
}

#endif // OTA_HEALTH_HPP
