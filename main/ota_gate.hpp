#pragma once

// ESP side of the OTA health gate, shared by the four esp_main variants. The
// policy, and its host tests, are in src/Helpers/OtaHealth.hpp.

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"

#include "OtaHealth.hpp"
#include "OtaUpdater.hpp"
#include "RequestsHandler.hpp"

class OtaGate
{
public:
	// Call once a second from the dashboard task. `engine` is null until the SIP
	// task has published it. No-op unless this image is pending verify.
	void poll(const char* tag, RequestsHandler* engine, bool sipExpected, bool sipAttached)
	{
		if (_done) return;
		if (!OtaUpdater::isPendingVerify())
		{
			_done = true;
			return;
		}
		otahealth::Snapshot s;
		s.sipExpected = sipExpected;
		s.sipAttached = sipAttached;
		s.sipTicks    = engine ? engine->tickPassCount() : 0;
		// 8BIT: on the classic ESP32, INTERNAL alone also counts IRAM malloc() cannot use.
		s.freeInternalBytes = static_cast<uint32_t>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));

		switch (_gate.step(s, [engine] { return engine ? engine->tryEmergencyCall() : otahealth::Emergency::None; }))
		{
			case otahealth::Action::Wait:
				return;
			case otahealth::Action::Confirm:
				_done = OtaUpdater::markValid();   // a failed write is retried next second
				log(tag, _done ? "new image confirmed valid" : "markValid() failed, retrying", s);
				return;
			case otahealth::Action::HoldForEmergency:
				if (!_holdLogged) log(tag, "health gate timed out; restart held: emergency call in progress", s);
				_holdLogged = true;
				return;
			case otahealth::Action::Restart:
				log(tag, "health gate timed out; restarting to roll back", s);
				vTaskDelay(pdMS_TO_TICKS(100));   // let the line out
				esp_restart();
		}
	}

private:
	void log(const char* tag, const char* what, const otahealth::Snapshot& s) const
	{
		ESP_LOGW(tag, "OTA: %s (t=%us attached=%d ticks=%llu freeInt=%u)", what,
		         static_cast<unsigned>(_gate.seconds()), s.sipAttached ? 1 : 0,
		         static_cast<unsigned long long>(s.sipTicks), static_cast<unsigned>(s.freeInternalBytes));
	}

	otahealth::Gate _gate;
	bool _done       = false;
	bool _holdLogged = false;
};
