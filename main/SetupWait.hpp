#pragma once

// The wait between first power-up and the owner choosing a password. The phone engine is not started
// until then, and it is what normally announces the box by name, so the name is announced here: the
// setup page must open at http://pocketdial.local/ the first time anybody looks for it.

#include "AdminAuth.hpp"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mdns.h"

#ifndef POCKETDIAL_HOSTNAME
#define POCKETDIAL_HOSTNAME "pocketdial"
#endif

namespace setupwait
{
	// SipServer announces the same name again later and adds the phone service; both calls are safe to repeat.
	inline void announceSetupPage(const char* tag)
	{
		esp_err_t err = mdns_init();
		if (err == ESP_OK) err = mdns_hostname_set(POCKETDIAL_HOSTNAME);
		if (err == ESP_OK) err = mdns_instance_name_set("Pocket Dial setup");
		if (err == ESP_OK) err = mdns_service_add(nullptr, "_http", "_tcp", 80, nullptr, 0);
		if (err != ESP_OK)
		{
			ESP_LOGW(tag, "[boot] the box could not announce its name (%s); open it by its address", esp_err_to_name(err));
		}
	}

	// Returns once a password is set. If none comes within 30 minutes, for example because the web page
	// failed to start, it restarts the box to try again: no watchdog covers this wait.
	inline void waitForPassword(const char* tag)
	{
		constexpr int kMaxWaitSec = 1800;
		announceSetupPage(tag);
		for (int waited = 0; !AdminAuth::credentialIsSet(); waited += 2)
		{
			if (waited >= kMaxWaitSec)
			{
				ESP_LOGE(tag, "[boot] no password chosen after %d s, restarting to try again", kMaxWaitSec);
				esp_restart();
			}
			ESP_LOGI(tag, "[boot] waiting for setup: open http://" POCKETDIAL_HOSTNAME ".local/ and choose a password");
			vTaskDelay(pdMS_TO_TICKS(2000));
		}
	}
}
