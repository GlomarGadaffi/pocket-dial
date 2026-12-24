#include <cstring>
#include <string>
#include <atomic>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "bootloader_random.h"   // Issue #588: SAR ADC entropy for the pre-start PSK draw
#include "esp_event.h"
#include "esp_log.h"
#include "esp_heap_caps.h"  // #1006: internal free/largest in the task-create failure log
#include "esp_task_wdt.h"   // Issue #185: sip_server_task TWDT subscription
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/err.h"
#include "lwip/sys.h"
#include "esp_netif.h"

#include "SipServer.hpp"
#include "HttpServer.hpp"
#include "FirmwareInfo.hpp"
#include "OtaUpdater.hpp"
#include "OtaHealth.hpp"
#include "AdminAuth.hpp"
#include "DeviceConfig.hpp"
#include "LogQueue.hpp"
#include "Syslog.hpp"
#include "SmtpClient.hpp"
#include "host_compat.h"
#include "HeapLeakProbe.hpp"   // issue #273 leak probe (no-op unless CONFIG_HEAP_TRACING)

// ── Default INFRA (AP) profile settings ───────────────────────────────────────
#define EXAMPLE_ESP_WIFI_SSID      "esp32-sipserver"
// No EXAMPLE_ESP_WIFI_PASS: the SoftAP passphrase is NOT a build-time constant.
// It lives in NVS and is generated per device on first use — see DeviceConfig.hpp
// and wifi_init_softap() below. A literal here would be identical on every unit
// and published in this repo, which is no security at all.
#define EXAMPLE_ESP_WIFI_CHANNEL   1
#define EXAMPLE_MAX_STA_CONN       10

#define HTTP_DASHBOARD_PORT        80

// ── Topology constants ─────────────────────────────────────────────────────────
// Stored in NVS namespace "storage" as key "wifi_mode" (u8).
#define TOPOLOGY_CLIENT 1   // Wi-Fi STA — get DHCP from upstream router
#define TOPOLOGY_INFRA  2   // Wi-Fi AP  — run embedded DHCP server for phones

static const char *TAG = "wifi softAP";

// #1006: a boot-time task create that fails leaves the board half-booted with
// no log line. Every create in app_main goes through this on != pdPASS: log the
// internal heap (task stacks come from it), give the log a second to drain,
// then restart. Determinism over degradation: a visible boot loop beats a
// silent half-boot.
static void boot_task_create_failed(const char* name)
{
    ESP_LOGE(TAG, "[boot] xTaskCreate %s failed: internal free=%u largest=%u -- restarting",
             name, (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_restart();
}

// Global pointer so the HTTP task (Core 0) can reach the SIP engine built by the
// SIP task (Core 1). Atomic with acquire/release: a plain pointer is a cross-core
// data race on the SMP Xtensa (the reader could see a stale null or a half-built
// object, and the compiler could hoist the poll out of the loop).
static std::atomic<SipServer*> g_sipServer{nullptr};

// ── Event bits for STA connect ────────────────────────────────────────────────
#define STA_GOT_IP_BIT BIT0
static EventGroupHandle_t s_sta_event_group = nullptr;
static std::string        s_sta_ip;

// ── Wi-Fi event handler ───────────────────────────────────────────────────────
static void wifi_event_handler(void* arg, esp_event_base_t event_base,
                               int32_t event_id, void* event_data)
{
    if (event_base == WIFI_EVENT)
    {
        if (event_id == WIFI_EVENT_AP_STACONNECTED) {
            wifi_event_ap_staconnected_t* event = static_cast<wifi_event_ap_staconnected_t*>(event_data);
            ESP_LOGI(TAG, "station " MACSTR " join, AID=%d",
                     MAC2STR(event->mac), event->aid);
        } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
            wifi_event_ap_stadisconnected_t* event = static_cast<wifi_event_ap_stadisconnected_t*>(event_data);
            ESP_LOGI(TAG, "station " MACSTR " leave, AID=%d",
                     MAC2STR(event->mac), event->aid);
        } else if (event_id == WIFI_EVENT_STA_START) {
            esp_wifi_connect();
        } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
            ESP_LOGW(TAG, "STA disconnected — reconnecting...");
            esp_wifi_connect();
        }
    }
    else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP)
    {
        ip_event_got_ip_t* event = static_cast<ip_event_got_ip_t*>(event_data);
        char buf[16];
        esp_ip4addr_ntoa(&event->ip_info.ip, buf, sizeof(buf));
        s_sta_ip = buf;
        ESP_LOGI(TAG, "STA got IP: %s", buf);
        if (s_sta_event_group) {
            xEventGroupSetBits(s_sta_event_group, STA_GOT_IP_BIT);
        }
    }
}

// ── INFRA topology: Wi-Fi SoftAP + DHCP server ────────────────────────────────
static std::string wifi_init_softap(void)
{
    // Issue #588: esp_random() is only a TRNG while RF or the SAR ADC entropy
    // source runs (IDF random.rst). getApPsk() generates the passphrase on first
    // boot, and RF is not up yet, so draw it here with the ADC source on -- and
    // turn that source OFF before esp_wifi_init(): Wi-Fi uses the ADC itself.
    const bool ap_secure = DeviceConfig::isApSecure();
    bootloader_random_enable();
    const std::string psk = ap_secure ? DeviceConfig::getApPsk() : std::string();
    bootloader_random_disable();

    esp_netif_t* ap_netif = esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler,
                                                        NULL,
                                                        NULL));

    wifi_config_t wifi_config = {};
    strlcpy((char*)wifi_config.ap.ssid, EXAMPLE_ESP_WIFI_SSID, sizeof(wifi_config.ap.ssid));
    wifi_config.ap.ssid_len = strlen(EXAMPLE_ESP_WIFI_SSID);
    wifi_config.ap.channel = EXAMPLE_ESP_WIFI_CHANNEL;
    wifi_config.ap.max_connection = EXAMPLE_MAX_STA_CONN;

    // SoftAP security. Previously this copied EXAMPLE_ESP_WIFI_PASS (which is "")
    // into the config and then forced WIFI_AUTH_OPEN — the passphrase field was
    // dead code and every byte on this AP, dashboard + SIP signalling + RTP media
    // alike, went out in the clear. DeviceConfig owns the choice now; it defaults
    // to open so an already-deployed fleet is not cut off by a firmware update
    // (see DeviceConfig.hpp), and is flipped from the dashboard or at flash time.
    if (ap_secure) {
        strlcpy((char*)wifi_config.ap.password, psk.c_str(), sizeof(wifi_config.ap.password));
        wifi_config.ap.authmode = WIFI_AUTH_WPA2_PSK;
        // Yes, this logs the passphrase in the clear. This is the HEADLESS build:
        // there is no screen, so the UART console is the operator's only way to
        // learn a passphrase the device generated for itself. Anyone with a serial
        // cable is already inside the physical trust boundary (docs/THREAT_MODEL.md).
        ESP_LOGI(TAG, "INFRA: SoftAP passphrase (WPA2): %s", psk.c_str());
    } else {
        wifi_config.ap.password[0] = '\0';
        wifi_config.ap.authmode = WIFI_AUTH_OPEN;
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    // Explicitly start the embedded DHCP server so connected IP phones get leases.
    //
    // Issue #178 asked for DHCP Option 66 (provisioning-URL auto-discovery) to be
    // injected here. Investigated, not implemented: esp_netif_dhcps_option()'s
    // esp_netif_dhcp_option_id_t enum, and the dhcpserver.c switch underneath it,
    // both recognize a fixed, closed set of options that does not include 66 (or
    // the RFC 2132 TFTP_SERVER_NAME code at all) -- there is no field in the
    // dhcpserver's own struct to hold it, and the one extension hook,
    // LWIP_HOOK_DHCPS_POST_STATE, fires on the parsed INBOUND request, not the
    // OUTBOUND OFFER/ACK, so it cannot inject bytes into what actually gets sent.
    // Serving Option 66 from this SoftAP therefore requires forking the `lwip`
    // component's dhcpserver.c (e.g. via EXTRA_COMPONENT_DIRS) or replacing the
    // DHCP server outright -- both bigger than a change confined to this file.
    // See docs/PROVISIONING.md §1.1 for the full investigation and §1.1a for the
    // wired-LAN case (a site's own DHCP server), which needs no firmware change.
    esp_err_t dhcps_err = esp_netif_dhcps_start(ap_netif);
    if (dhcps_err != ESP_OK && dhcps_err != ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED) {
        ESP_LOGW(TAG, "dhcps_start returned %d — phones may not get leases", dhcps_err);
    }

    ESP_LOGI(TAG, "INFRA: SoftAP SSID:%s channel:%d auth:%s  DHCP server active",
             EXAMPLE_ESP_WIFI_SSID, EXAMPLE_ESP_WIFI_CHANNEL,
             ap_secure ? "WPA2-PSK" : "OPEN");
    return "192.168.4.1";  // Default ESP32 AP gateway / bind address
}

// ── CLIENT topology: Wi-Fi STA — get DHCP from upstream router ────────────────
// Returns the obtained IP address string, or empty string on timeout.
static std::string wifi_init_sta(void)
{
    s_sta_event_group = xEventGroupCreate();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler,
                                                        NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT,
                                                        IP_EVENT_STA_GOT_IP,
                                                        &wifi_event_handler,
                                                        NULL, NULL));

    // Read saved SSID/password from NVS.
    char ssid[64] = {};
    char pass[64] = {};
    nvs_handle_t nvs_h;
    if (nvs_open("storage", NVS_READONLY, &nvs_h) == ESP_OK) {
        size_t ssid_len = sizeof(ssid);
        size_t pass_len = sizeof(pass);
        nvs_get_str(nvs_h, "wifi_ssid", ssid, &ssid_len);
        nvs_get_str(nvs_h, "wifi_pass", pass, &pass_len);
        nvs_close(nvs_h);
    }

    if (ssid[0] == '\0') {
        ESP_LOGW(TAG, "CLIENT: no saved SSID — cannot connect in STA mode");
        return "";
    }

    wifi_config_t wifi_config = {};
    strlcpy((char*)wifi_config.sta.ssid,     ssid, sizeof(wifi_config.sta.ssid));
    strlcpy((char*)wifi_config.sta.password, pass, sizeof(wifi_config.sta.password));
    wifi_config.sta.threshold.authmode = WIFI_AUTH_OPEN;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    // WIFI_EVENT_STA_START fires wifi_event_handler which calls esp_wifi_connect().

    ESP_LOGI(TAG, "CLIENT: connecting to SSID \"%s\" (timeout 15 s)...", ssid);
    EventBits_t bits = xEventGroupWaitBits(s_sta_event_group,
                                           STA_GOT_IP_BIT,
                                           pdFALSE, pdTRUE,
                                           pdMS_TO_TICKS(15000));
    if (!(bits & STA_GOT_IP_BIT)) {
        ESP_LOGE(TAG, "CLIENT: no IP after 15 s");
        return "";
    }
    return s_sta_ip;
}

// ── Reset reason (Issue #185) ─────────────────────────────────────────────────
// Logged first thing in app_main(), below. This is a headless board's only way
// to say, after the fact, that its previous boot ended in ESP_RST_TASK_WDT --
// there is no screen and nobody was watching the UART in real time.
static const char* pdResetReasonString(esp_reset_reason_t reason)
{
    switch (reason) {
        case ESP_RST_POWERON:    return "POWERON";
        case ESP_RST_EXT:        return "EXT_PIN";
        case ESP_RST_SW:         return "SW_RESTART";
        case ESP_RST_PANIC:      return "PANIC";
        case ESP_RST_INT_WDT:    return "INT_WDT";
        case ESP_RST_TASK_WDT:   return "TASK_WDT";
        case ESP_RST_WDT:        return "OTHER_WDT";
        case ESP_RST_DEEPSLEEP:  return "DEEPSLEEP_WAKE";
        case ESP_RST_BROWNOUT:   return "BROWNOUT";
        case ESP_RST_SDIO:       return "SDIO";
        case ESP_RST_USB:        return "USB";
        case ESP_RST_JTAG:       return "JTAG";
        case ESP_RST_EFUSE:      return "EFUSE_ERROR";
        case ESP_RST_PWR_GLITCH: return "PWR_GLITCH";
        case ESP_RST_CPU_LOCKUP: return "CPU_LOCKUP";
        default:                 return "UNKNOWN";
    }
}

// ── SIP server task ────────────────────────────────────────────────────────────
static std::string s_sip_ip;  // set before task is spawned

void sip_server_task(void *pvParameters)
{
    int port = 5060;
    ESP_LOGI("SipServerTask", "Starting SipServer on %s:%d", s_sip_ip.c_str(), port);

    // Issue #185: subscribe to the Task Watchdog Timer so a tick() that never

    SipServer* srv = new SipServer(s_sip_ip, port);
    // Publish with release so the HTTP task's acquire-load sees a fully-constructed
    // object (not a half-initialised one) the moment it observes the non-null pointer.
    g_sipServer.store(srv, std::memory_order_release);

    // Issue #185: subscribe to the Task Watchdog Timer so a tick() that never
    // returns (stuck on a lock, a runaway loop) produces a logged, controlled
    // reset instead of a silently unresponsive board. esp_task_wdt_add(NULL)
    // subscribes the CALLING (this) task; only this task's own loop below may
    // feed it via esp_task_wdt_reset() -- the TWDT has no "reset on behalf of
    // another task" call, by design (see sdkconfig.defaults for the PANIC=y
    // that makes a timeout actually reset the board). A failed subscription is
    // logged and non-fatal: better an unmonitored SIP task than no SIP task.
    esp_err_t wdtErr = esp_task_wdt_add(NULL);
    if (wdtErr != ESP_OK) {
        ESP_LOGE("SipServerTask", "esp_task_wdt_add failed (%s) -- this task's stalls will go undetected",
                 esp_err_to_name(wdtErr));
    }

    while (1) {
        srv->getHandler().tick();
        srv->pollPnp();   // Issue #826: SIP PnP (no-op while PnP is off)
        // Fed once per 1 s loop, well inside the 5 s default TWDT timeout
        // (CONFIG_ESP_TASK_WDT_TIMEOUT_S). Harmless no-op if the add above failed.
        (void)esp_task_wdt_reset();
        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    vTaskDelete(NULL);
}

void http_server_task(void *pvParameters)
{
    // Start the dashboard IMMEDIATELY — do not wait for g_sipServer. On an
    // unprovisioned device the SIP stack is held dark until an admin credential
    // is committed via this web UI, so waiting here deadlocks onboarding
    // (HTTP ← SIP ← credential ← HTTP). HttpServer null-checks the handler on
    // every endpoint; the live registrar is attached in the loop below.
    ESP_LOGI("HttpTask", "Starting CGA CRT Dashboard on %s:%d", s_sip_ip.c_str(), HTTP_DASHBOARD_PORT);

    HttpServer http(s_sip_ip, HTTP_DASHBOARD_PORT, nullptr);
    http.start();
    ESP_LOGI("HttpTask", "CGA CRT Dashboard is RUNNING at http://%s:%d/", s_sip_ip.c_str(), HTTP_DASHBOARD_PORT);
    // OTA rollback confirmation: the dashboard + SIP engine are up. After a few
    // seconds of healthy operation, mark this firmware image valid so the
    // bootloader keeps it (rollback is armed by
    // CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE; a crash/boot-loop before this point
    // rolls back to the previous slot). No-op unless the image is pending verify.
    int otaSettleSec = 0;
    bool otaConfirmed = false;
    bool handlerAttached = false;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        SipServer* srv = g_sipServer.load(std::memory_order_acquire);
        if (!handlerAttached && srv != nullptr) {
            http.attachHandler(&srv->getHandler());
            // Issue #164: push the persisted ITSP trunk settings into the
            // engine now that it exists. Without this the trunk stays at
            // Config{} (disabled) until someone re-saves the form, so a
            // configured trunk would silently not survive a reboot.
            srv->getHandler().applyStoredTrunkConfig();
            handlerAttached = true;
            ESP_LOGI("HttpTask", "Dashboard: live SIP registrar attached");
        }
        if (!otaConfirmed) {
            ++otaSettleSec;
            if (!OtaUpdater::isPendingVerify()) {
                otaConfirmed = true;
            } else {
                const otahealth::Snapshot snap{
                    static_cast<uint32_t>(otaSettleSec),
                    !(srv == nullptr && AdminAuth::needsInitialSetup()),
                    handlerAttached,
                    srv ? srv->getHandler().tickPassCount() : 0,
                    static_cast<uint32_t>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL))
                };
                const auto v = otahealth::evaluate(snap);
                if (v == otahealth::Verdict::ConfirmValid) {
                    otaConfirmed = true;
                    OtaUpdater::markValid();
                    ESP_LOGI("HttpTask", "OTA: new image confirmed valid (ticks=%llu freeInt=%u)",
                             static_cast<unsigned long long>(snap.sipTicks), snap.freeInternalBytes);
                } else if (v == otahealth::Verdict::TimedOutUnhealthy) {
                    otaConfirmed = true;
                    ESP_LOGE("HttpTask", "OTA: health gate timed out; keeping pendingVerify for rollback "
                             "(attached=%d ticks=%llu freeInt=%u)",
                             snap.sipAttached ? 1 : 0,
                             static_cast<unsigned long long>(snap.sipTicks), snap.freeInternalBytes);
                }
            }
        }
    }

    vTaskDelete(NULL);
}

// ── Log drain task (Task 1B) ───────────────────────────────────────────────────
// Every drained line also goes to the remote collector, when one is configured.
// Runs on the drain task, after the line has already reached the UART -- serial
// is the sink that always works and must never wait on a network peer. Syslog's
// own send() is a fire-and-forget datagram on a connected socket, silent on
// failure by design (the RE-ENTRANCY RULE in Syslog.hpp: logging a syslog
// failure would come straight back here as another line to send).
static void log_tee_to_syslog(const char* line)
{
    if (line == nullptr || line[0] == '\0') {
        return;
    }
    Syslog::send(Syslog::Severity::Info, "pbx-log", line);
}

static void log_drain_task(void* /*arg*/)
{
    // Stack headroom is MEASURED, not assumed. This task carries drainToUart()'s
    // 256-byte line buffer plus, now, an lwip send() on the tee path; #183 sat
    // unwired precisely because nobody had numbers for that. Reported once, after
    // enough drains to have exercised the tee.
    unsigned drains = 0;
    while (1) {
        LogQueue::drainToUart();
        if (++drains == 500) {
            ESP_LOGI(TAG, "[log] drain task stack high-water: %u bytes free",
                     (unsigned)(uxTaskGetStackHighWaterMark(nullptr) * sizeof(StackType_t)));
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

extern "C" void app_main(void)
{
    // Issue #273: arms the internal-DRAM leak probe. No-op unless
    // CONFIG_HEAP_TRACING is set (sdkconfig.defaults.heap_trace only).
    // MUST be here rather than a global constructor -- constructors run
    // before the scheduler exists; see HeapLeakProbe.hpp.
    pdHeapLeakProbeStart();

    // Issue #185: log the reset cause before anything else can fail and bury
    // it. ESP_RST_TASK_WDT here means a TWDT-subscribed task (sip_server_task,
    // below) actually stalled on the PREVIOUS boot -- the only place a headless
    // unit can report that.
    ESP_LOGI(TAG, "[boot] reset reason: %s", pdResetReasonString(esp_reset_reason()));
    // #411: which build is running. tests/run.py board-provenance greps the
    // serial capture for this stamp (TEST_HARNESS.md §5.3); it must match
    // /api/status and the `git describe` of the built commit.
    ESP_LOGI(TAG, "[boot] firmware %s (IDF %s, built %s %s)",
             FirmwareInfo::version(), FirmwareInfo::idfVersion(),
             FirmwareInfo::buildDate(), FirmwareInfo::buildTime());

    // ── NVS init (keep ESP_ERROR_CHECK here — unrecoverable without flash) ──
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    // ── NVS schema version (issue #181) ─────────────────────────────────────
    // Must land BEFORE applyFlashSeed(): the seed writer CREATES the very NVS
    // namespaces the "is this a pre-versioning device?" probe looks for, so
    // running it first would make every provisioned board look freshly
    // installed and skip the migrations it actually needs. Logs its own outcome
    // — loudly, if this firmware is older than the layout on flash.
    DeviceConfig::ensureSchemaVersion();

    // ── Flash-time configuration seed ────────────────────────────────────────
    // Must run AFTER nvs_flash_init() (it writes NVS) and BEFORE anything reads
    // wifi_mode / wifi_ssid / the AP security keys below — the whole point is that
    // a board configured by the browser flasher comes up already configured on its
    // very first boot. A board with no cfgseed partition (any OTA-updated unit, or
    // the 4MB constrained layout) returns false here and is unaffected.
    if (DeviceConfig::applyFlashSeed()) {
        ESP_LOGI(TAG, "[boot] applied flash-time cfgseed");
    }

    // ── Task 1B: install non-blocking log queue + drain task ────────────────
    LogQueue::create();
    // Remote logging (#183): the tee is registered here, before the drain task starts;
    // send() returns immediately until a host is configured, so an unprovisioned board
    // pays nothing but the branch. The saved host itself is loaded further down, after
    // esp_netif_init() -- see there (#508).
    LogQueue::setTee(log_tee_to_syslog);
    // 3072, up from 2048: the tee adds an lwip send() to this task's deepest path.
    // The high-water mark logged by the task itself is what justifies this number
    // staying here or moving.
    if (xTaskCreatePinnedToCore(log_drain_task, "log_drain", 3072, nullptr, 1, nullptr, 0) != pdPASS)
        boot_task_create_failed("log_drain");

    // ── Networking stack init ────────────────────────────────────────────────
    // netif + default event loop are non-retryable boot prerequisites: if they fail the
    // Wi-Fi/lwIP stack cannot come up at all. Aborting here (matching the display build)
    // is correct — logging and continuing only defers the failure to a murkier crash
    // inside esp_wifi_init()/esp_netif_create_default_* on an uninitialized stack. The
    // recoverable, retry-with-backoff layer is the UDP socket in UdpServer, not this.
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    // Remote logging (#183, #508): load the saved syslog host only now. configure()
    // opens its UDP socket immediately, and before esp_netif_init() has started lwIP's
    // tcpip thread that socket() asserts ("Invalid mbox" in tcpip_send_msg_wait_sem):
    // every restart after a host was saved became a boot loop.
    Syslog::loadFromNvs();

    // ── Task 1D: read topology from NVS ─────────────────────────────────────
    uint8_t topology_mode = TOPOLOGY_INFRA;  // default: INFRA (AP + DHCP)
    {
        nvs_handle_t nvs_h;
        if (nvs_open("storage", NVS_READONLY, &nvs_h) == ESP_OK) {
            uint8_t mode = 0;
            if (nvs_get_u8(nvs_h, "wifi_mode", &mode) == ESP_OK && mode != 0) {
                topology_mode = mode;
            }
            nvs_close(nvs_h);
        }
    }

    std::string sip_ip;
    if (topology_mode == TOPOLOGY_CLIENT) {
        ESP_LOGI(TAG, "[boot] topology = CLIENT (STA)");
        sip_ip = wifi_init_sta();
        if (sip_ip.empty()) {
            ESP_LOGE(TAG, "[boot] CLIENT: no IP — falling back to INFRA");
            // wifi_init_sta() already called esp_wifi_init() (and possibly esp_wifi_start()).
            // Tear the driver back down before the INFRA path calls esp_wifi_init() again;
            // a second init without an intervening deinit returns ESP_ERR_WIFI_INIT_STATE
            // and the ESP_ERROR_CHECK inside wifi_init_softap() would abort → boot loop.
            esp_wifi_stop();    // returns ESP_ERR_WIFI_NOT_STARTED if STA never started; ignored
            esp_wifi_deinit();
            // Free the STA event group created by wifi_init_sta(); after deinit no
            // more Wi-Fi events fire, so it can't be referenced again (the handler
            // null-checks it). Prevents a small FreeRTOS-heap leak on this fallback.
            if (s_sta_event_group) { vEventGroupDelete(s_sta_event_group); s_sta_event_group = nullptr; }
            topology_mode = TOPOLOGY_INFRA;
        }
    }

    if (topology_mode == TOPOLOGY_INFRA) {
        ESP_LOGI(TAG, "[boot] topology = INFRA (AP + DHCP server)");
        sip_ip = wifi_init_softap();
    }

    s_sip_ip = sip_ip;

    // ── Task 1C: provisioning gate ───────────────────────────────────────────
    // Read the "provisioned" flag from NVS. If absent or 0, hold the SIP stack
    // dark until an admin credential is committed via the dashboard.
    bool is_provisioned = false;
    {
        nvs_handle_t nvs_h;
        if (nvs_open("storage", NVS_READONLY, &nvs_h) == ESP_OK) {
            uint8_t flag = 0;
            if (nvs_get_u8(nvs_h, "provisioned", &flag) == ESP_OK && flag != 0) {
                is_provisioned = true;
            }
            nvs_close(nvs_h);
        }
    }

    // ── Email (issue #159): start the SMTP worker task before the dashboard ────
    // that can queue sends into it. See the matching comment in esp_main_eth.cpp.
    SmtpClient::init();

    // ── Launch HTTP dashboard on Core 0 (always — needed to provision) ─────────
    // The HTTP dashboard must start even on an unprovisioned device so the admin
    // can submit credentials via the web interface.
    if (xTaskCreatePinnedToCore(&http_server_task, "http_server_task", 8192, NULL, 4, NULL, 0) != pdPASS)
        boot_task_create_failed("http_server_task");

    if (!is_provisioned) {
        ESP_LOGW(TAG, "[boot] device unprovisioned — SIP stack held dark until credential committed");

        // Bounded wait: poll AdminAuth every 2 s until a credential is set via the
        // HTTP dashboard. The drain task (priority 1) flushes logs during the delays.
        // If nothing arrives within the cap — e.g. the HTTP stack failed to come up —
        // reboot to retry from a clean state rather than hang here forever (no
        // watchdog covers this provisioning gate, so an unbounded spin is unrecoverable).
        constexpr int kMaxCredentialWaitSec = 1800;   // 30 minutes
        int credentialWaitSec = 0;
        while (!AdminAuth::credentialIsSet()) {
            vTaskDelay(pdMS_TO_TICKS(2000));
            credentialWaitSec += 2;
            if (credentialWaitSec >= kMaxCredentialWaitSec) {
                ESP_LOGE(TAG, "[boot] no admin credential after %d s — rebooting to retry",
                         kMaxCredentialWaitSec);
                esp_restart();
            }
            ESP_LOGI(TAG, "[boot] waiting for admin credential...");
        }

        // Persist the provisioned flag so we skip this gate on the next boot.
        nvs_handle_t nvs_h;
        if (nvs_open("storage", NVS_READWRITE, &nvs_h) == ESP_OK) {
            nvs_set_u8(nvs_h, "provisioned", 1);
            nvs_commit(nvs_h);
            nvs_close(nvs_h);
        }
        ESP_LOGI(TAG, "[boot] credential set — unblocking SIP stack");
    }

    // ── Launch SIP server on Core 1 (gated on provisioning) ─────────────────
    if (xTaskCreatePinnedToCore(&sip_server_task, "sip_server_task", 8192, NULL, 5, NULL, 1) != pdPASS)
        boot_task_create_failed("sip_server_task");
}
