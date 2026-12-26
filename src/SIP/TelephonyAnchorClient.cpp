#include "TelephonyAnchorClient.hpp"
#include "RxRestart.hpp"   // Issue #554: pure restart/tombstone decisions

#if !defined(ESP_PLATFORM) && !defined(ESP32)

// ── Host stubs: compile-compatible no-ops for host tests ──────────────────
TelephonyAnchorClient::TelephonyAnchorClient() = default;
TelephonyAnchorClient::~TelephonyAnchorClient() = default;

bool TelephonyAnchorClient::init(const std::string&, const std::string&, const std::string&, const std::string&)
{
	return false;
}

bool TelephonyAnchorClient::start()
{
	return false;
}

void TelephonyAnchorClient::stop()
{
}

bool TelephonyAnchorClient::isConnected() const
{
	return false;
}

bool TelephonyAnchorClient::controlLinkUp() const
{
	return false;
}

bool TelephonyAnchorClient::loginRefused() const
{
	return false;
}

bool TelephonyAnchorClient::isStreaming() const
{
	return false;
}

bool TelephonyAnchorClient::makeCall(const std::string&, std::string*)
{
	return false;
}

bool TelephonyAnchorClient::ownLegRemovedSinceNamed(const std::string&)
{
	return false;
}

void TelephonyAnchorClient::releaseRemovedLeg(const std::string&)
{
}

bool TelephonyAnchorClient::answerCall(const std::string&)
{
	return false;
}

bool TelephonyAnchorClient::dropCall(const std::string&)
{
	return false;
}

void TelephonyAnchorClient::setEventCallback(EventCallback)
{
}

bool TelephonyAnchorClient::writeAudio(std::string_view, const int16_t*, size_t)
{
	return false;
}

void TelephonyAnchorClient::registerAudioRxCallback(AudioRxCallback)
{
}

void TelephonyAnchorClient::tick()
{
}

void TelephonyAnchorClient::setRewarmIntervalSec(uint32_t)
{
}

#else

// ── ESP-IDF Implementation: real mTLS, WSS and chunked HTTPS streams ─────────
#include "esp_log.h"
#include "lwip/sockets.h"
#include "cJSON.h"
#include "UrlEncode.hpp"
#include "JsonEscape.hpp"
#include <sstream>
#include <cstring>
#include <cstdio>
#include <vector>
#include <cstdint>
#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "TelephonyAnchorLogic.hpp"   // host-tested entity-path tokenizer + URL builders (issue #49)
#include "PsramTask.hpp"            // #100: PSRAM-backed task stacks (off the scarce internal-RAM heap)
#include "RtpTaskSlots.hpp"         // #479: pd::rtpslots::kAnchorRxStackBytes (counted in the 72 KB budget)
#include "EmergencyCall.hpp"        // #743: an emergency makeCall() waits out a tearing-down slot
#include "SosStatusGet.hpp"         // #948: the sos lane's body arena, bounded claim and fallback witness
#include "PsramAllocator.hpp"       // #948: the arena's allocator (psram::allocPreferPsram)
#include "MediaTxStats.hpp"         // #985: the TCP_NODELAY A/B flag
#include <cerrno>
#include "esp_heap_caps.h"          // #948: start()'s heap witness
#include "esp_system.h"
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
#include "BenchProbe.hpp"           // #384 H1: bench-only anchor faults (docs/BENCH_PROBE.md)
#endif

static const char* TAG = "TelephonyAnchor";

// RAII guard: cJSON_Delete on scope exit. Shared by the WS event parser and the
// live-state reconcile/device GET helpers so every parse path frees on every return.
namespace {
struct CJsonDeleter
{
	cJSON* r;
	~CJsonDeleter() { if (r) cJSON_Delete(r); }
};
} // namespace

// Telephony Call Control WS event_type is a NUMERIC enum, not a string. From the Telephony
// call-control-examples (server/src/types.ts):
//   enum EventType { Upset, Remove, DTMFstring, PromptPlaybackFinished }
// TypeScript auto-numbers these 0..3. The earlier parser compared event_type to
// the strings "Upset"/"Remove"/"DTMFstring", but cJSON gives a number there
// (valuestring == NULL), so every event was silently dropped — the device never
// saw a call answer, so it never sent 200 OK / started media / dropped the leg.
enum TelephonyEventType {
	TEL_EV_UPSET       = 0,
	TEL_EV_REMOVE      = 1,
	TEL_EV_DTMF        = 2,
	TEL_EV_PROMPT_DONE = 3,
};

TelephonyAnchorClient::TelephonyAnchorClient()
{
	// Issue #479: each call slot's tel_media_rx stack + TCB, once, at boot (this object is a
	// RequestsHandler member), so a call allocates no task. PSRAM first (the #100 audit: the rx
	// task writes no flash), internal where there is none; a failed slot refuses its calls.
	for (auto& s : _calls)
	{
		s.rxMem.alloc("tel_media_rx", pd::rtpslots::kAnchorRxStackBytes, PD_TASK_STACK_CAPS, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
		s.rxArg = RxTaskArg{this, &s};   // constant for the slot's life, so never rewritten
		s.rxDoneSem = xSemaphoreCreateBinary();   // #479: once, never recreated per call
	}
	// #977: tel_sweep's stack + TCB, once. The sweep does socket + TLS I/O and in-memory work only (no flash write:
	// no nvs_*, esp_partition_*, esp_flash_*, esp_ota_*, no CdrRing, no endCall), like tel_ctl's makeCall and dropCall
	// on a PSRAM stack. Internal fallback if PSRAM is short; a failed allocation leaves the sweep off, logged.
	_sweepMem.alloc("tel_sweep", kSweepStackBytes, PD_TASK_STACK_CAPS, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

TelephonyAnchorClient::~TelephonyAnchorClient()
{
	shutdownImpl();   // non-virtual: never dispatch a virtual call from a destructor
	// #658: tel_maint holds `this`; it must not outlive the object.
	if (TaskHandle_t h = _maintHandle.exchange(nullptr)) vTaskDelete(h);
	if (TaskHandle_t h = _sweepHandle.exchange(nullptr)) vTaskDelete(h);   // #977
	// #100: free each slot's done-sem (a raw FreeRTOS handle — CallSlot's dtor won't reclaim it).
	for (auto& s : _calls)
	{
		if (s.rxDoneSem)
		{
			vSemaphoreDelete(s.rxDoneSem);
			s.rxDoneSem = nullptr;
		}
	}
}

bool TelephonyAnchorClient::init(const std::string& baseUrl,
                               const std::string& clientId,
                               const std::string& clientSecret,
                               const std::string& sourceDn)
{
	std::lock_guard<std::mutex> lock(_mutex);
	_baseUrl      = baseUrl;
	_clientId     = clientId;
	_clientSecret = clientSecret;
	_sourceDn     = sourceDn;
	_bearerHeader.reserve();
	return true;
}

bool TelephonyAnchorClient::start()
{
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (_running)
		{
			return false;
		}
		_running = true;
	}

	// #658: the persistent tel_maint task, once. A restart runs this start() on it, so it is
	// never recreated or deleted here. Internal stack: restart runs stop()/start() (#273 audit
	// needed before PSRAM).
	if (!_maintHandle.load(std::memory_order_acquire))
	{
		TaskHandle_t h = nullptr;
		if (xTaskCreate(&TelephonyAnchorClient::maintTaskTrampoline, "tel_maint", 6144, this, 5, &h) != pdPASS)
		{
			ESP_LOGE(TAG, "start: failed to create tel_maint (no restart/re-warm/reconcile)");
		}
		else
		{
			psram::dynamicTaskCreates().fetch_add(1, std::memory_order_relaxed);   // #479
			_maintHandle.store(h, std::memory_order_release);
		}
	}
	// #977: the orphan sweep's own task, once, beside tel_maint. Priority 4, below tel_maint (5): a restart is never
	// held up behind it. A static task on the boot-allocated stack + TCB (_sweepMem): no heap here, and the stack is
	// in PSRAM. A construction-time allocation failure leaves it off (the arm then finds no worker).
	if (!_sweepHandle.load(std::memory_order_acquire))
	{
		TaskHandle_t h = (_sweepMem.stack == nullptr) ? nullptr
			: xTaskCreateStatic(&TelephonyAnchorClient::sweepTaskTrampoline, "tel_sweep",
			                    _sweepMem.bytes, this, 4, _sweepMem.stack, _sweepMem.tcb);
		if (h == nullptr)
		{
			ESP_LOGE(TAG, "start: failed to create tel_sweep (no 911 orphan sweep)");
		}
		else
		{
			_sweepHandle.store(h, std::memory_order_release);
		}
		pd::bootTaskSlots().setWorker(pd::BootTask::TelSweep, h != nullptr);   // #1126: telSweepWorker + the one boot alert
	}

	// 1. Fetch OAuth token
	if (!fetchToken(telephony::TokenLane::Ordinary, true))
	{
		ESP_LOGE(TAG, "Failed to retrieve OAuth token");
		std::lock_guard<std::mutex> lock(_mutex);
		_running = false;
		_startRetry.noteFailed(esp_timer_get_time(), _loginRefused.load(std::memory_order_acquire));
		return false;
	}

	// 2. Connect to control WebSocket
	if (!connectWs())
	{
		ESP_LOGE(TAG, "Failed to connect control WebSocket");
		std::lock_guard<std::mutex> lock(_mutex);
		_running = false;
		_startRetry.noteFailed(esp_timer_get_time(), false);
		return false;
	}

	// 2b. Spin up the WS event worker pool (#43) so handleWsEvent can hand off the blocking
	// status-check / media-start and keep the WS task answering PINGs.
	startWsWorkers();

	// 3. Prime the control handle's TLS session ticket so the first dropCall/answerCall after
	// boot reconnects by resumption instead of a cold handshake (makeCall uses its own fresh client).
	warmCtrlConnection();
	// 3b. Same idea for the status-GET connection (getLegStatus/reconcile/caller-lookup/device
	// resolve) — without this the FIRST post-boot status check still cold-handshakes even though
	// every later one on this handle resumes. After connectWs(), so the token exists and the warm GET
	// reads HTTP 200; _connected is set exactly when it was. #948: a 911 landing while this holds the sos
	// claim (about a second) is never refused for it: its status GET fails at once, resolveDevice
	// falls back to the legacy makecall endpoint, and the call still routes.
	warmStatusConnection();

	// 4. #100: cold-prime EVERY call slot's POST TLS session (keep-alive) in the background so a
	// cold-start concurrent burst RESUMES each per-call POST open instead of paying the S3's ~1s
	// software ECDHE. One-shot, off this task. (GET stays cold per call — see prewarmAllSlots.)
	if (pd::createTaskPreferPsram(&TelephonyAnchorClient::prewarmTaskTrampoline, "tel_prewarm", 6144, this, 4, nullptr) != pdPASS)
	{
		ESP_LOGW(TAG, "start: failed to spawn slot pre-warm worker (first concurrent burst pays cold handshakes)");
	}

	// #948 witness: the heap with the sos status handle and arena built (warmStatusConnection above).
	ESP_LOGI(TAG, "start: free heap %u B, internal min free %u B, sos status arena %u B (#948)",
	         static_cast<unsigned>(esp_get_free_heap_size()),
	         static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL)),
	         static_cast<unsigned>(_sosBody.capacity()));

	return true;
}

void TelephonyAnchorClient::stop()
{
	shutdownImpl();
}

void TelephonyAnchorClient::shutdownImpl()
{
	_startRetry.cancel();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_running)
		{
			return;
		}
		_running   = false;
		_connected = false;
	}

	// #43: stop the WS client first so handleWsEvent() enqueues nothing more, then JOIN and
	// tear down the worker pool BEFORE the streams/clients its work touches (stopMediaStreams,
	// getLegStatus) — otherwise a worker could run blocking I/O against half-freed state.
	if (_wsClient)
	{
		esp_websocket_client_stop(_wsClient);
	}
	stopWsWorkers();

	stopAllMediaStreams();
	closePostClient();   // free every slot's persistent warm POST/GET handle
	closeCtrlClient();
	closeStatusClient();
	closeSosStatusClient();

	if (_wsClient)
	{
		esp_websocket_client_destroy(_wsClient);
		_wsClient = nullptr;
	}

	std::lock_guard<std::mutex> lock(_mutex);
	_eventCb = nullptr;
	_audioCb = nullptr;
}

bool TelephonyAnchorClient::isConnected() const
{
	return _connected.load(std::memory_order_acquire);
}

// #1180: after a server close _connected stays true so a call is still tried (#1035), but the socket is down.
bool TelephonyAnchorClient::controlLinkUp() const
{
	return _connected.load(std::memory_order_acquire) && _wsClose.isLoss();
}

bool TelephonyAnchorClient::loginRefused() const
{
	return _loginRefused.load(std::memory_order_acquire);
}

// #1180: a call being placed, holding a slot, or with its media up.
bool TelephonyAnchorClient::anyCallUp()
{
	if (_outboundPending.load(std::memory_order_acquire) > 0) return true;
	std::lock_guard<std::mutex> lock(_mutex);
	for (const auto& s : _calls)
	{
		if (!s.participantId.empty() || s.postLive.load(std::memory_order_acquire)) return true;
	}
	return false;
}

bool TelephonyAnchorClient::isStreaming() const
{
	// "Streaming" = ANY call slot's POST stream is live (#100), NOT merely that a persistent warm
	// handle exists (kept alive between calls for TLS resumption). postLive is atomic and the slot
	// array is fixed, so no lock is needed to scan it.
	for (const auto& s : _calls)
	{
		if (s.postLive.load(std::memory_order_acquire)) return true;
	}
	return false;
}

bool TelephonyAnchorClient::makeCall(const std::string& destination, std::string* ownLegOut)
{
	if (ownLegOut) ownLegOut->clear();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		// Gate on BOTH _running and _connected (audit #66). _connected alone lets a
		// makeCall that races stop()/disable proceed and set _outboundActive true
		// (below) after teardown began — the resurrection-critical WS-DATA path is
		// already _running-gated, so align origination with it. _running is cleared
		// first in stop(), so checking it here fails the call closed during shutdown.
		if (!_running.load(std::memory_order_acquire) ||
		    !_connected.load(std::memory_order_acquire))
		{
			ESP_LOGW(TAG, "Cannot make call: anchor not running/connected to Telephony");
			return false;
		}
	}

	const std::uint32_t wsRetriesEnded = _wsClose.retriesEnded();   // #1035: compared once the leg has a slot

	// #100: mark an outbound makecall in flight BEFORE the POST and keep it marked until our own
	// leg is keyed onto a slot below (RAII clears it on every return path). The WS classifier reads
	// this to treat an early unmatched upset as our far leg, not a new inbound (the per-slot
	// successor to the old pre-POST _outboundActive flag, which guarded the same window).
	if (_outboundPending.fetch_add(1, std::memory_order_acq_rel) == 0)
		_outboundPendingSinceUs.store(esp_timer_get_time(), std::memory_order_relaxed);   // #888
	struct PendingDec {
		std::atomic<int>& c;
		~PendingDec() { c.fetch_sub(1, std::memory_order_acq_rel); }
	} pendingDec{_outboundPending};

#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1 (rule 5): a 911/933 shuts the probe's gate before any I/O: every fault
	// disarmed, the ballast released, a token_age undone (a 911/933 refreshes nothing
	// ahead of its POST while it has a token, #862).
	const bool benchEmergency = pbx::classifyEmergencyDial(destination).isEmergency;
	pd::benchprobe::EmergencyDialScope benchEmergencyScope(benchEmergency);
#endif

	// #862 (Rule 5): a 911/933 does not refresh ahead of its POST while it has any token to send.
	// It goes out at once on the cached one, near or past expiry, and a stale one is logged
	// (token_sos_fallback_862). Only with no token at all does it fetch first, on its own arena and
	// inside kSosTokenBudgetUs; that fetch's result is not used either: nothing here refuses the call.
	// Every other call refreshes if the token is near expiry, as before. Safe here: no media streams
	// are open at call-origination time, so a re-issue can't kill a live stream.
	const bool sosDial = pbx::classifyEmergencyDial(destination).isEmergency;
	// Held to the end of makeCall(): no ordinary refresh starts while this 911/933 is pending, its
	// 401 retry included, so none can revoke the token its POST carries.
	telephony::TokenLanes::EmergencyScope sosScope(_tokenLanes, sosDial);
	if (sosDial)
	{
		// The number the #862 witnesses name this 911/933 by (token_sos_401_skip_862 and the like).
		ESP_LOGI(TAG, "911/933 makeCall: call %u (#862)", static_cast<unsigned>(sosScope.id()));
		if (telephony::sosFirstStep(haveCachedToken()) == telephony::SosFirstStep::FetchThenPost)
		{
			fetchToken(telephony::TokenLane::Emergency, false, sosScope.id());
		}
		_tokenLanes.noteSosDial(tokenExpiringSoon());
	}
	else
	{
		ensureToken();
	}

	std::string baseUrl, sourceDn, deviceId;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		baseUrl = _baseUrl;
		sourceDn = _sourceDn;
		deviceId = _deviceId;
	}

	// Prefer the device-specific makecall endpoint (the recommended Telephony transport) over the legacy
	// /callcontrol/{dn}/makecall. Resolve the device_id lazily — makeCall runs on a tel_ctl
	// worker, so the blocking GET is fine here.
	// #941: a 911/933's GETs here and in resolveOutboundLeg use the sos lane's own handle, never _statusMutex.
	const bool sosLane = pbx::classifyEmergencyDial(destination).isEmergency;
	if (deviceId.empty() && resolveDevice(sosLane))
	{
		std::lock_guard<std::mutex> lock(_mutex);
		deviceId = _deviceId;
	}

	const std::string legacyUrl = baseUrl + "/callcontrol/" + sourceDn + "/makecall";
	auto deviceUrl = [&](const std::string& id) {
		return baseUrl + "/callcontrol/" + sourceDn + "/devices/" + urlEncode(id) + "/makecall";
	};
	std::string makeCallUrl = deviceId.empty() ? legacyUrl : deviceUrl(deviceId);
	// Issue #56: JSON-escape the destination before concatenating it into the
	// control-plane POST body. Today isValidAor (RequestsHandler) rejects "/\ on the
	// SIP path, but this is the anchor's own trust boundary — any future non-SIP
	// caller (dashboard dial, automation) that reaches makeCall without that filter
	// must not be able to inject control characters or break out of the JSON string.
	const std::string postData =
		"{\"destination\":\"" + jsonEscapeString(destination) + "\"}";

	// #100: the per-call slot is keyed by the participant id, which we only learn from the makecall
	// response (result.id). So we mark "outbound in flight" on the slot AFTER resolveOutboundLeg
	// below (keyed by ownLeg), not before the POST. resolveOutboundLeg parses the POST response
	// synchronously, so the slot exists before Telephony's WS upset for it arrives.

	// Capture the makecall RESPONSE BODY (not just the status) so we can read result.id — the
	// initiator's OWN leg on our DN, which is the leg Telephony authorizes us to stream/drop. (httpPostBody
	// uses a fresh client; performCtrl's handle does not expose the body.)
	int status = 0;
	std::string respBody;
	bool requestSent = false;   // #349: did the POST body actually reach 3CX?
	// #379: a Remove received after the POST whose response names the leg may be that leg's.
	auto readPostSeq = [this] {
		std::lock_guard<std::mutex> lock(_mutex);
		return _wsSeq;
	};
	uint64_t postSeq = readPostSeq();
	std::string postedUrl = makeCallUrl;   // the URL of the latest POST: a 401 retry (#862) goes back to it
	bool success = httpPostBody(makeCallUrl, "application/json", postData, respBody, &status, &requestSent);

	// A device-path 404 means the cached device_id went stale (registration flap). Re-resolve once
	// on a fresh id and retry; if that still fails, fall back to the legacy endpoint.
	if (!success && !deviceId.empty() && status == 404)
	{
		ESP_LOGW(TAG, "makeCall: device path 404 — re-resolving device_id");
		{
			std::lock_guard<std::mutex> lock(_mutex);
			_deviceId.clear();
		}
		std::string freshId;
		if (resolveDevice(sosLane))
		{
			std::lock_guard<std::mutex> lock(_mutex);
			freshId = _deviceId;
		}
		if (!freshId.empty())
		{
			status = 0; respBody.clear(); requestSent = false;
			postSeq = readPostSeq();
			postedUrl = deviceUrl(freshId);
			success = httpPostBody(postedUrl, "application/json", postData, respBody, &status, &requestSent);
		}
		// #349: a retry whose response went unread may have placed the call, so another POST could
		// place it twice: the list reads below settle it. A 911/933 still tries every endpoint.
		if (!success && (sosLane || !telephony::makecallResponseUnread(success, requestSent, status)))
		{
			ESP_LOGW(TAG, "makeCall: falling back to legacy makecall endpoint");
			status = 0; respBody.clear(); requestSent = false;
			postSeq = readPostSeq();
			postedUrl = legacyUrl;
			success = httpPostBody(postedUrl, "application/json", postData, respBody, &status, &requestSent);
		}
	}

	// #862 (Rule 5, operator ruling on #945): a 911/933 POST answered 401 went out on a dead
	// token. Exactly one token fetch on the 911/933 arena (inside kSosTokenBudgetUs), then
	// exactly one retry of the POST, which httpPostBody() sends with _bearerHeader read again.
	// A fetch or a retry that fails leaves `success` false, and the call fails the way any failed
	// makecall does (the #880 handling is the caller's): no second retry, no refusal made here.
	// The fetch runs whether or not another 911/933 is pending or up (revised ruling 1 on #945). The
	// first lambda only counts, for #952's bench: the number of a 911/933 whose slot has media up, 0 for
	// none (a makeCall() that is merely pending has no slot and does not count). It decides nothing.
	// It never waits: an open GET handle is read under getMutex with try_lock, and a slot whose
	// getMutex is busy (its GET client is being made or torn down) is counted as up.
	if (sosDial)
	{
		const telephony::PostResult after = telephony::sosRetryOn401(
		    telephony::PostResult{success, status}, sosScope.id(),
		    [&]() -> std::uint32_t {
			    for (CallSlot& s : _calls)
			    {
				    const std::uint32_t call = s.emergency.load(std::memory_order_acquire);
				    if (call == 0) continue;
				    if (s.postLive.load(std::memory_order_acquire)) return call;
				    std::unique_lock<std::mutex> getLock(s.getMutex, std::try_to_lock);
				    if (!getLock.owns_lock() || s.getClient != nullptr) return call;
			    }
			    return 0;
		    },
		    [&] { return fetchToken(telephony::TokenLane::Emergency, false, sosScope.id()); },
		    [&] {
			    status = 0; respBody.clear(); requestSent = false;
			    postSeq = readPostSeq();
			    success = httpPostBody(postedUrl, "application/json", postData, respBody, &status, &requestSent);
			    return telephony::PostResult{success, status};
		    });
		success = after.ok;
		status = after.status;
	}

#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1 makecall_read_fail (#349's trigger): the POST reached 3CX; hand the code
	// below exactly what an unread response leaves (httpPostBody: status -1, no body).
	if (success && requestSent && pd::benchprobe::armedHint(pd::benchprobe::Fault::MakecallReadFail) &&
	    pd::benchprobe::fire(pd::benchprobe::Fault::MakecallReadFail, benchEmergency))
	{
		success = false;
		status = -1;
		respBody.clear();
	}
#endif

	// Select the leg WE control: makecall result.id, else the direct_control leg in the live
	// participant list (audit #76 — NOT a destination digit-suffix match, which selects the
	// uncontrollable far leg and re-triggers the #40 403). We deliberately do NOT adopt the
	// participant id Telephony later surfaces over the WS — that can be the far leg, on which a
	// specific-id GET/drop returns 403 (issue #40). Drop/media key off this owned id.
	std::string ownLeg;
	telephony::OwnLegSource ownLegSource = telephony::OwnLegSource::FirstControllable;   // #379
	bool adopted = false;   // #349
	if (success)
	{
		ownLeg = resolveOutboundLeg(respBody, destination, nullptr, &ownLegSource);
	}
	else if (telephony::makecallResponseUnread(success, requestSent, status))
	{
		// #349: THE REQUEST WAS SENT AND 3CX NEVER ANSWERED. That is unknown state,
		// not a declined call, and 3CX may already have set the call up from the
		// write it received — on .244 it did, creating participant 7 while this
		// function was deciding it had failed.
		//
		// telephony::makecallResponseUnread() is the precise signal, not just "!success":
		// no status line, or a 2xx whose body (and so result.id) could not be read.
		// A real error status (500/403) IS an answer — 3CX declined, and adopting a
		// leg on that would be wrong — so those still fail closed here.
		//
		// Why this matters beyond the return value: the WS classifier IGNORES an
		// unmatched upset while _outboundPending > 0 (:2549-2555), on the assumption
		// makeCall will key a slot for it. When we instead declare failure,
		// _outboundPending drops to 0 on return and the NEXT ~750ms repeat upset for
		// that same participant hits `nin==0 && pending==0` and is promoted to a NEW
		// INBOUND CALL — the board rings the handset with its own outbound leg, which
		// answers to silence. That is the "I got a call back on the yealink and
		// nothing went through" desmo hit. Keying the slot below is what prevents it.
		//
		// resolveOutboundLeg("") skips straight to its live-participant-list fallback:
		// 3CX's own state is the authority on whether the call exists, and that path
		// is already audit-#76 safe (direct_control only) and #100 safe (skips legs
		// another slot claimed). A read that shows no leg is read again until the
		// window closes (telephony::unreadMakecallStep): on .244 3CX had placed the
		// call and one such read was taken as "no call".
		int listStatus = 0;
		int listsRead = 0;   // #977: the reads that showed 3CX's list at all
		telephony::ListLegCounts counts;
		const telephony::UnreadWindow window = telephony::readOwnLegWindow(
			[&] {
				std::string leg = resolveOutboundLeg(std::string(), destination, &listStatus, &ownLegSource, &counts, /*skipOurs=*/true);
				if (counts.read) ++listsRead;
				return leg;
			},
			[] { return esp_timer_get_time(); },
			[this] { return _running.load(std::memory_order_acquire); },
			[&](int readNo) {
				ESP_LOGW(TAG, "makeCall: no leg listed yet (list status=%d, read %d: %d listed, %d direct_control, "
					"%d slot-claimed, %d an earlier call's; direct_control false %d, absent %d, not a bool %d) "
					"— reading again (#349)", listStatus, readNo, counts.listed, counts.controllable, counts.claimed,
					counts.oursAlready, counts.dcFalse, counts.dcAbsent, counts.dcNotBool);
			},
			[] { vTaskDelay(pdMS_TO_TICKS(telephony::kUnreadAdoptPollMs)); });
		ownLeg = window.ownLeg;
		const int reads = window.reads;

		// #948: the window and its outcome are host-tested (SosStatusGet.hpp). Every read failing is
		// the same refusal for a 911/933 as for any call, however the reads failed (a list over the sos
		// arena, a short read, the claim held by an overlapping 911): the operator ruled to keep the
		// 503 here. #977 (option 2) keeps it: nothing is adopted and the caller is answered no sooner
		// or later. What it adds is below, after the refusal is logged: a sweep that drops the orphan.
		const telephony::UnreadOutcome outcome = telephony::unreadOutcome(!ownLeg.empty());
		if (outcome == telephony::UnreadOutcome::Adopt)
		{
			// More than one candidate on that read: the pick may be an unrelated inbound leg.
			ESP_LOGW(TAG, "makeCall: no response read (status=%d) but 3CX has our leg %s — "
				"adopting the call instead of failing it (#349); %d candidate leg(s) on read %d",
				status, ownLeg.c_str(), counts.candidates, reads);
			ownLegSource = telephony::OwnLegSource::AdoptedAfterUnreadResponse;
			adopted = true;
			success = true;
		}
		else
		{
			// #977: the WS event number the window of ids the sweep may drop ends at.
			const uint64_t armSeq = readPostSeq();
			// Loud on purpose: 3CX may be holding a call we can no longer see or
			// control, and the next repeat upset for it can still surface as a
			// phantom inbound. The allocation failures behind this are #328's.
			ESP_LOGE(TAG, "makeCall: request reached 3CX but no response and no reconcilable "
				"leg after %d attempts (last list status=%d: %d listed, %d direct_control, %d slot-claimed, "
				"%d an earlier call's; direct_control false %d, absent %d, not a bool %d) — "
				"a call may be ORPHANED on 3CX (#349/#328)", reads, listStatus, counts.listed, counts.controllable, counts.claimed,
				counts.oursAlready, counts.dcFalse, counts.dcAbsent, counts.dcNotBool);
			// #977: no read showed the list, so 3CX may hold a live call to the PSAP that this unit cannot
			// see. Arm the sweep that drops it; the return below is unchanged. Lock-free and I/O-free.
			if (telephony::orphanSweepWanted(sosLane, outcome, reads, listsRead))
			{
				armOrphanSweep(postSeq, armSeq, destination);
			}
		}
	}

	if (success)
	{
		if (ownLegOut) *ownLegOut = ownLeg;   // #100: let the engine bind this call's session now
		if (!ownLeg.empty())
		{
			// #379: the CANCEL may already have ended this leg's session; an upsert for
			// it that finds no outbound slot is still ours, never an inbound call.
			const bool ownLegHeld = telephony::ownLegMayBeHeld(ownLegSource);
			bool removedAlready = false;   // #1095
			if (ownLegHeld)
			{
				std::lock_guard<std::mutex> lock(_mutex);
				_ownLegs.noteNamed(ownLeg, esp_timer_get_time(), postSeq);
				removedAlready = _ownLegs.removedSince(ownLeg, postSeq);
				if (removedAlready) _droppedLegs.add(ownLeg);   // #554: a late upsert cannot key it either
			}
			if (removedAlready)
			{
				// #1095: 3CX removed this leg after the makecall went out, before its response named it:
				// it refused the call. No slot, no media. The caller is answered now (runTelCtl: 503, and
				// NOT ROUTED for a 911/933, which is the truth: the call is gone), not left ringing.
				ESP_LOGW(TAG, "makeCall: 3CX removed own leg %s before the response named it -- failing the call (#1095)",
					ownLeg.c_str());
				if (ownLegOut) ownLegOut->clear();
				return false;
			}
			// Alloc THIS call's slot (startRxIfNeeded find-or-claims it for ownLeg) + prime the GET
			// loop, then mark the slot outbound-in-flight so the WS upsets for ownLeg classify as
			// ours and the tick() watchdog can detect a makecall that never produced media.
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
			// #384 H1: get_status / get_max_attempts apply to this outbound leg's GET loop only.
			pd::benchprobe::claimGetFaults(ownLeg, benchEmergency);
#endif
			bool primed = startRxIfNeeded(ownLeg);
			// #743: a 911/933 waits out a slot that is still tearing down (RxRestart.hpp). Off
			// _mutex: startRxIfNeeded() takes it, and so does the teardown that frees the slot.
			// _outboundPending is still held, so an upsert for this leg meanwhile is ignored,
			// not read as a new inbound call; the re-check below replaces it.
			const bool emergency = sosDial;
			const int64_t waitStartUs = esp_timer_get_time();
			int64_t waitedUs = 0;
			while (pd::emergencySlotRetryContinues(emergency, primed, waitedUs))
			{
				vTaskDelay(pdMS_TO_TICKS(pd::kEmergencySlotPollMs));
				primed = startRxIfNeeded(ownLeg);
				waitedUs = esp_timer_get_time() - waitStartUs;
			}
			if (primed)
			{
				std::lock_guard<std::mutex> lock(_mutex);
				CallSlot* slot = slotForLocked(ownLeg);
				if (slot)
				{
					slot->outboundActive.store(true, std::memory_order_release);
					slot->outboundAnswered.store(false, std::memory_order_release);
					slot->ringing.store(false, std::memory_order_release);
					slot->outboundActiveSetUs = esp_timer_get_time();
					slot->ownLegHeld = ownLegHeld;
					slot->getFailFast.store(!emergency, std::memory_order_release);   // #902: never for a 911/933
					slot->emergency.store(emergency ? sosScope.id() : 0, std::memory_order_release);   // #862: this 911/933's number
				}
			}
			else
			{
				ESP_LOGW(TAG, "makeCall: all %d call slots busy — no slot for %s", POCKETDIAL_MAX_ANCHOR_CALLS, ownLeg.c_str());
				if (emergency)
				{
					// #821: a 911/933 leg with no slot after the wait never comes up, and a
					// ringing 911 is never reaped (#712). Have it dropped, noted as ours while
					// _outboundPending still hides its upserts, and fail the call: the engine
					// answers the caller 503 and tells the notify list NOT ROUTED.
					// #949: the drop's I/O is tel_sweep's, so the refusal does not wait for it.
					dropUnslottedSosLeg(ownLeg, postSeq);
					if (ownLegOut) ownLegOut->clear();
					return false;
				}
			}
			// #1035: the socket came back after a server close while this leg had no slot, so
			// recheckUnansweredCalls() could not see it. Read after the slot is marked outbound:
			// a reconnect later than this read finds the slot.
			const bool wsCameBack = _wsClose.retriesEnded() != wsRetriesEnded;
			if (primed && (waitedUs > 0 || adopted || wsCameBack))
			{
				// #743: an upsert for this leg that landed during the wait was ignored, and
				// Telephony does not repeat a Connected one. Re-check the leg once, with the
				// same single-flight claim handleWsEvent() makes. #349: so were the upserts
				// during the list reads before the adopt.
				bool claimed = false;
				{
					std::lock_guard<std::mutex> lock(_mutex);
					if (CallSlot* s = slotForLocked(ownLeg))
					{
						if (s->upsetInFlight.exchange(true, std::memory_order_acq_rel))
							s->upsetPending.store(true, std::memory_order_release);
						else
							claimed = true;
					}
				}
				if (claimed)
				{
					// placement new(nothrow) returns an initialized pointer; cppcheck misparses it.
					// cppcheck-suppress legacyUninitvar
					auto* item = new (std::nothrow) WsWorkItem{};
					if (item)
					{
						item->kind       = WsWork::Upset;
						item->controlLeg = ownLeg;
						item->partId     = ownLeg;
					}
					if (!enqueueWsWork(item))   // frees the item when it is not queued
					{
						std::lock_guard<std::mutex> lock(_mutex);
						if (CallSlot* s = slotForLocked(ownLeg))
						{
							s->upsetInFlight.store(false, std::memory_order_release);
							s->upsetPending.store(false, std::memory_order_release);
						}
					}
				}
			}
			ESP_LOGI(TAG, "Successfully initiated call to %s (own leg %s)", destination.c_str(), ownLeg.c_str());
		}
		else
		{
			ESP_LOGW(TAG, "makeCall: initiated %s but could not resolve own leg id — teardown will rely on reconcile", destination.c_str());
			// #977: a live 911/933 with no slot looks like an orphan to ANY sweep, armed before or after this POST (its
			// repeat upsert is first seen inside a redial's window). Record it, sticky until reboot: the sweep is
			// disabled after this rare event, which never drops a live call. Logged once.
			if (sosLane && _unslottedEmergency.note())
			{
				ESP_LOGW(TAG, "makeCall: a 911/933 succeeded with no own leg: the orphan sweep is disabled until reboot (#977)");
			}
		}
	}
	else
	{
		ESP_LOGE(TAG, "makeCall request failed (status=%d)", status);
		// No slot was allocated (we alloc only after resolveOutboundLeg), so nothing to clear.
	}
	return success;
}

// #1095 backstop. makeCall()'s own check sees a Remove received up to the response; this one,
// asked by runTelCtl() after it has bound the leg to its session, sees one received after
// that check. The WS task records each Remove (_ownLegs.release, under _mutex) before it
// queues the Remove for the worker, so a Remove this answers false for reaches the engine
// as Dropped after the bind, and #880 fails the call there. Lock, fixed-storage lookup, no I/O.
bool TelephonyAnchorClient::ownLegRemovedSinceNamed(const std::string& ownLeg)
{
	std::lock_guard<std::mutex> lock(_mutex);
	return _ownLegs.removedSinceNamed(ownLeg);
}

// #1103: the #1095 backstop's release of a leg 3CX has already removed. dropCall() without its POST: 3CX
// no longer has the leg (a drop draws 403), and performCtrl() would hold _ctrlMutex across that round trip
// (5-7 s on a stall) while a PSAP callback's answerCall() waits on the same mutex. Tombstone first (#554 (b):
// an upsert racing the teardown cannot re-prime the slot), then free the slot makeCall() may have keyed.
// Fixed-storage rings, no I/O, never _ctrlMutex. Runs on tel_drop: stopMediaStreams() may join the rx task.
void TelephonyAnchorClient::releaseRemovedLeg(const std::string& ownLeg)
{
	if (ownLeg.empty()) return;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_droppedLegs.add(ownLeg);
		// #379: false means the leg is not held (never ours, or past its grace); there is
		// nothing to refresh then, and the tombstone above already stands.
		(void)_ownLegs.refresh(ownLeg, esp_timer_get_time());
	}
	stopMediaStreams(ownLeg);
	ESP_LOGI(TAG, "released removed leg %s locally, no drop request (#1103)", ownLeg.c_str());
}

bool TelephonyAnchorClient::dropCall(const std::string& participantId)
{
	std::string baseUrl, sourceDn;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_connected.load(std::memory_order_acquire))
		{
			return false;
		}
		baseUrl = _baseUrl;
		sourceDn = _sourceDn;
	}

	// Resolve which leg to drop. The caller passes the session's own participant id; only the
	// rare registration-miss path (no id ever correlated) falls back to asking Telephony which
	// participant is live on the DN (single-leg best effort — see reconcileParticipantId).
	std::string partId = participantId;
	if (partId.empty())
	{
		partId = reconcileParticipantId();
		if (!partId.empty())
		{
			ESP_LOGI(TAG, "dropCall: reconciled live participant %s", partId.c_str());
		}
	}
	if (partId.empty())
	{
		return false;
	}

	// #94 — free THIS call's audio-stream sockets BEFORE opening the drop connection. Each active
	// call holds 2 TLS sockets (GET + POST) over the W5500-MACRAW LWIP pool; freeing them gives
	// the drop POST room (else it fails with sock<0 / mbedtls alloc-fail and the PSTN leg lingers).
	// stopMediaStreams(partId) frees this participant's slot; its per-slot _tearingDown gate makes
	// it idempotent if the WS 'Dropped' event races us. Runs on the off-SIP tel_drop worker.
	// Issue #554 (b): tombstone the leg FIRST, so an upsert racing this teardown cannot
	// re-prime it once stopMediaStreams() has freed the slot.
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_droppedLegs.add(partId);
		_ownLegs.refresh(partId, esp_timer_get_time());   // #379: only a leg already ours
	}
	stopMediaStreams(partId);

	// Trigger drop via HTTP POST /callcontrol/{sourceDn}/participants/{participantId}/drop
	// through performCtrl: it reconnects by TLS session resumption (expected ~100-150 ms, see the
	// witness line) rather than riding an open connection or paying a cold handshake.
	std::string dropUrl = baseUrl + "/callcontrol/" + sourceDn + "/participants/" + partId + "/drop";

	int status = 0;
	// The Telephony participant-action endpoint requires an application/json body — the
	// reference client/server posts "{}" with Content-Type application/json (see the
	// call-control-examples server controlParticipant()). An empty body with no
	// Content-Type (the old call) is rejected, so the drop silently never fired and
	// the PSTN leg lingered until Telephony's own timeout. makeCall already does this right.
	bool success = performCtrl(dropUrl, "application/json", "{}", &status);
	if (success)
	{
		ESP_LOGI(TAG, "Successfully dropped participant %s", partId.c_str());
	}
	else
	{
		ESP_LOGE(TAG, "dropCall request failed for participant %s (status=%d)", partId.c_str(), status);
	}
	return success;
}

// #977: the orphan sweep's drop. dropCall() ends in performCtrl(), which holds _ctrlMutex across the whole POST (two
// attempts, about 5 to 7 s on a stall) and answerCall() waits on that mutex, so a PSAP callback would queue behind a
// sweep's drop. This POSTs on a fresh client, as makeCall() does, and takes no mutex across the I/O. The leg has no
// call slot (a slotted leg is not a candidate), so there are no media streams to stop.
bool TelephonyAnchorClient::dropOrphanLeg(const std::string& leg, int64_t budgetUs, int* statusOut)
{
	if (statusOut) *statusOut = 0;   // no response
	std::string baseUrl, sourceDn;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_connected.load(std::memory_order_acquire)) return false;
		baseUrl = _baseUrl;
		sourceDn = _sourceDn;
		if (!_droppedLegs.contains(leg)) _droppedLegs.add(leg);   // a retry (#949) takes one entry, not two
	}
	const std::string dropUrl = baseUrl + "/callcontrol/" + sourceDn + "/participants/" + leg + "/drop";
	std::string resp;
	int status = 0;
	// One overall deadline for the drop: tel_sweep is held at most about this long.
	const int64_t deadlineUs = esp_timer_get_time() + budgetUs;
	const bool ok = httpPostBody(dropUrl, "application/json", "{}", resp, &status, nullptr, deadlineUs);
	if (statusOut) *statusOut = status;
	if (!ok) ESP_LOGE(TAG, "orphan drop: request failed for participant %s (status=%d) (#977)", leg.c_str(), status);
	return ok;
}

// #949 (Rule 5): see the header. The local part is dropCall()'s: tombstone the leg (#554 (b)) and stop what a refused
// rx start may have left keyed. The leg is noted as ours first, a list pick included, as the sweep does: makeCall()
// returns before the drop goes out, and _outboundPending no longer hides the leg's repeat upserts then.
void TelephonyAnchorClient::dropUnslottedSosLeg(const std::string& leg, uint64_t postSeq)
{
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_droppedLegs.add(leg);
		_ownLegs.noteNamed(leg, esp_timer_get_time(), postSeq);
	}
	stopMediaStreams(leg);
	bool queued = false;
	if (_sweepHandle.load(std::memory_order_acquire))
	{
		std::lock_guard<std::mutex> lock(_mutex);
		queued = _unslottedDrops.add(leg, esp_timer_get_time());
	}
	if (queued)
	{
		(void)wakeSweep();   // tick() wakes it again while a leg is recorded
		ESP_LOGW(TAG, "911/933 leg %s got no call slot: its drop is queued (#949)", leg.c_str());
		return;
	}
	// No tel_sweep since boot, or no room to record it: drop it here, late, rather than leave it at the PSAP.
	ESP_LOGE(TAG, "911/933 leg %s got no call slot and its drop cannot be queued: dropping it now (#949)", leg.c_str());
	// Named by its class, so the call is direct and the stack gate can follow it.
	(void)TelephonyAnchorClient::dropCall(leg);   // logs its own result
}

// #949: one drop attempt for one leg dropUnslottedSosLeg() recorded, on tel_sweep. The decisions are
// telephony::runUnslottedDrop's (host-tested). noinline: its locals stay off the frame orphanSweepBody() runs under.
__attribute__((noinline)) void TelephonyAnchorClient::unslottedDropBody()
{
	if (_unslottedDrops.pending() == 0) return;
	const telephony::UnslottedDropResult r = telephony::runUnslottedDrop(
		_unslottedDrops, _mutex, [] { return esp_timer_get_time(); },
		[this](const char* leg) {
			(void)_ownLegs.refresh(leg, esp_timer_get_time());   // #379: still ours while it is recorded
			return _ownLegs.removedSinceNamed(leg);
		},
		[this](const char* leg) {
			int status = 0;
			try
			{
				(void)dropOrphanLeg(leg, telephony::kUnslottedDropBudgetUs, &status);   // the status decides
			}
			catch (const std::bad_alloc&)
			{
				status = 0;   // no answer: the leg stays recorded
			}
			return status;
		});
	switch (r.end)
	{
		case telephony::UnslottedDropEnd::Idle:
			return;
		case telephony::UnslottedDropEnd::Dropped:
			ESP_LOGI(TAG, "dropped 911/933 leg %s that got no call slot, attempt %d (#949)", r.item.leg, r.item.attempts);
			break;
		case telephony::UnslottedDropEnd::Refused:
			ESP_LOGW(TAG, "911/933 leg %s that got no call slot: 3CX has nothing to drop (status=%d) (#949)", r.item.leg, r.status);
			break;
		case telephony::UnslottedDropEnd::Removed:
			ESP_LOGI(TAG, "911/933 leg %s that got no call slot: 3CX removed it (#949)", r.item.leg);
			break;
		case telephony::UnslottedDropEnd::GaveUp:
			ESP_LOGE(TAG, "911/933 leg %s that got no call slot: no answer to %d drop attempts, it may still be up on 3CX (#949)",
			         r.item.leg, r.item.attempts);
			break;
		case telephony::UnslottedDropEnd::Retry:
			ESP_LOGW(TAG, "911/933 leg %s that got no call slot: drop attempt %d failed (status=%d), will retry (#949)",
			         r.item.leg, r.item.attempts, r.status);
			return;   // tick() wakes the next attempt
	}
	if (_unslottedDrops.pending() > 0) (void)wakeSweep();   // another leg: do not wait for the tick
}

bool TelephonyAnchorClient::answerCall(const std::string& participantId)
{
	std::string partId = participantId, baseUrl, sourceDn;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_connected.load(std::memory_order_acquire))
		{
			return false;
		}
		baseUrl = _baseUrl;
		sourceDn = _sourceDn;
	}
	if (partId.empty())
	{
		return false;
	}

	// Answer the inbound participant the route point is offering us: POST
	// /callcontrol/{dn}/participants/{id}/answer through performCtrl (reconnects by session resumption, see dropCall).
	// Telephony then connects the PSTN leg, flips the participant to Connected, and the
	// existing Upset→Connected path opens the PCM streams (startMediaStreams).
	//
	// NOTE: a route point configured as an *External Call Flow* app may instead expect
	// /route (route the call into the app) rather than /answer. If a deployment's
	// inbound calls never connect, this action string is the first thing to flip.
	std::string answerUrl = baseUrl + "/callcontrol/" + sourceDn + "/participants/" + partId + "/answer";

	int status = 0;
	// Same as drop: the participant-action endpoint wants an application/json "{}"
	// body (call-control-examples controlParticipant()), not an empty body.
	bool answered = performCtrl(answerUrl, "application/json", "{}", &status);
	if (answered)
	{
		ESP_LOGI(TAG, "Answered inbound participant %s", partId.c_str());
	}
	else
	{
		// A route point that auto-connects the PSTN leg can reject /answer on an
		// already-Connected participant — not fatal. The media streams below carry the audio.
		ESP_LOGW(TAG, "answerCall: /answer POST status=%d for %s (continuing to media)", status, partId.c_str());
	}

	// Media is normally already up: the inbound classifier pre-warms BOTH streams during the
	// local ring so audio cuts through at pickup. This is the FALLBACK — open them now only if
	// that pre-open hasn't taken (e.g. Telephony rejected a pre-answer stream and only accepts it now,
	// post-/answer). The startMediaStreams re-check makes a concurrent pre-warm safe. Runs on
	// a tel_ctl worker (12 KB stack, TLS-capable).
	// Open the streams only if THIS slot isn't already live (the inbound classifier pre-warms both
	// during the local ring; startMediaStreams re-checks under the slot lock, so a concurrent
	// pre-warm is safe).
	bool slotLive = false;
	{
		CallSlot* s = nullptr;
		{ std::lock_guard<std::mutex> lock(_mutex); s = slotForLocked(partId); }
		if (s) { std::lock_guard<std::mutex> pl(s->postMutex); slotLive = s->postLive.load(std::memory_order_acquire); }
	}
	if (!slotLive && !startMediaStreams(partId))
	{
		ESP_LOGE(TAG, "answerCall: startMediaStreams failed for participant %s", partId.c_str());
		return false;
	}
	return true;
}

void TelephonyAnchorClient::setEventCallback(EventCallback cb)
{
	std::lock_guard<std::mutex> lock(_mutex);
	_eventCb = cb;
}

bool TelephonyAnchorClient::writeAudio(std::string_view participantId, const int16_t* pcmSamples, size_t count)
{
	if (pcmSamples == nullptr || count == 0)
	{
		return false;
	}

	// #100: route to the call's slot. Snapshot the slot pointer under _mutex, then operate under
	// the slot's own postMutex — the slot array never moves, so the pointer stays valid; if the
	// slot was torn down meanwhile, the postLive/postClient check below catches it.
	CallSlot* slot = nullptr;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		slot = slotForLocked(participantId);
	}
	if (!slot)
	{
		return false;
	}

	std::lock_guard<std::mutex> lock(slot->postMutex);
	// Only write while THIS slot's stream is LIVE. The handle persists between calls (warm for
	// resumption) but has no open request then, so guard on postLive, not just the handle.
	if (!slot->postLive.load(std::memory_order_acquire) || !slot->postClient)
	{
		return false;
	}

#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1 post_stream_fail (#279): shut this stream's socket, so this write and
	// every later one on it fails until the bridge gives up on the call.
	if (pd::benchprobe::armedHint(pd::benchprobe::Fault::PostStreamFail) &&
	    pd::benchprobe::fire(pd::benchprobe::Fault::PostStreamFail))
	{
		shutdown(esp_http_client_get_socket(slot->postClient), SHUT_RDWR);
	}
#endif

	// esp_http_client_open(-1) sets the Transfer-Encoding: chunked header, but
	// esp_http_client_write() is a RAW passthrough to esp_transport_write() — IDF
	// does NOT add the chunk framing it promised (reads are auto-de-chunked,
	// writes are not; verified in esp_http_client.c:1887). So we frame each write
	// ourselves per RFC 9112 §7.1:   <size-hex>\r\n <payload> \r\n
	// Without this, Telephony's HTTP parser reads the first PCM bytes as a chunk-size
	// line, gets garbage, and silently discards the stream — the far end hears
	// nothing while every write reports success. One buffer + one write keeps a
	// whole chunk per TCP segment (helps the spec's "minimize jitter" note). The
	// static buffer is safe: all writers are serialized by _postMutex.
	size_t rawLen = count * sizeof(int16_t);
	// #100: STACK-local (was static) — N concurrent slots write on different postMutexes, so a
	// shared static buffer would race across calls. ~1 KB on the media-pump stack is fine.
	char chunkBuf[8 + 1024 + 2]; // "%X\r\n" header + payload (<=1024) + CRLF
	if (rawLen > 1024)
	{
		return false; // larger than any real audio frame; refuse rather than split
	}

	int hdrLen = snprintf(chunkBuf, sizeof(chunkBuf), "%X\r\n", static_cast<unsigned>(rawLen));
	std::memcpy(chunkBuf + hdrLen, pcmSamples, rawLen);
	chunkBuf[hdrLen + rawLen]     = '\r';
	chunkBuf[hdrLen + rawLen + 1] = '\n';
	const int total = hdrLen + static_cast<int>(rawLen) + 2;

	int written = esp_http_client_write(slot->postClient, chunkBuf, total);

	// #100: only the failure case logs now. The old per-frame cadence/peak log used a shared
	// `static` counter (raced across N concurrent slots) and flooded the UART at multi-call scale —
	// dropping serial lines and burning CPU on the 20 ms media pump. A short write still warns.
	if (written != total)
	{
		// %.*s, not %s: participantId is a string_view now (issue #218 follow-up)
		// and is not guaranteed null-terminated.
		ESP_LOGW(TAG, "POST writeAudio short/failed write rc=%d (want %d) for %.*s", written, total,
			static_cast<int>(participantId.size()), participantId.data());
	}
	return (written == total);
}

void TelephonyAnchorClient::registerAudioRxCallback(AudioRxCallback cb)
{
	std::lock_guard<std::mutex> lock(_mutex);
	_audioCb = cb;
}

// ── #100: per-call slot helpers (caller holds _mutex) ───────────────────────────
TelephonyAnchorClient::CallSlot* TelephonyAnchorClient::slotForLocked(std::string_view participantId)
{
	if (participantId.empty()) return nullptr;
	for (auto& s : _calls)
	{
		if (s.participantId == participantId) return &s;
	}
	return nullptr;
}

TelephonyAnchorClient::CallSlot* TelephonyAnchorClient::allocSlotLocked(const std::string& participantId)
{
	if (participantId.empty()) return nullptr;
	// Re-entrant upset for an already-tracked participant: reuse its slot.
	for (auto& s : _calls)
	{
		if (s.participantId == participantId) return &s;
	}
	for (auto& s : _calls)
	{
		// Issue #553: a slot whose old rx task is still alive (detached on a join timeout,
		// or not yet parked) is not free, whatever its participantId says.
		const pd::ReapDecision reap = s.participantId.empty() ? reapParkedRxLocked(s) : pd::ReapDecision::Wait;
		if (pd::rxSlotAllocatable(s.participantId.empty(), s.tearingDown.load(std::memory_order_acquire), reap))
		{
			s.participantId = participantId;
			return &s;
		}
	}
	return nullptr;   // all POCKETDIAL_MAX_ANCHOR_CALLS slots busy
}

pd::ReapDecision TelephonyAnchorClient::reapParkedRxLocked(CallSlot& slot)
{
	const bool haveHandle = slot.rxTaskHandle != nullptr;
	const pd::ReapDecision d = pd::reapDecision(haveHandle,
		slot.rxRunning.load(std::memory_order_acquire),
		haveHandle && eTaskGetState(slot.rxTaskHandle) == eSuspended);
	if (d == pd::ReapDecision::Reap)
	{
		// #479: a static task on slot.rxMem; plain vTaskDelete frees nothing (pd::deleteTask would
		// free the slot's memory), so the slot can host the next call's rx at once.
		vTaskDelete(slot.rxTaskHandle);   // parked: touches nothing, holds no lock
		slot.rxTaskHandle = nullptr;
		_leakedGetClients.fetch_add(pd::detachCountDeltaOnReap(slot.rxDetached), std::memory_order_relaxed);
	}
	return d;
}

void TelephonyAnchorClient::freeSlotLocked(CallSlot& slot)
{
	// #379: 3CX can still upsert our outbound leg once its slot is gone.
	if (slot.ownLegHeld)
		_ownLegs.note(slot.participantId, esp_timer_get_time());
	slot.ownLegHeld = false;
	slot.participantId.clear();
	slot.inboundSignaledPartId.clear();
	slot.farPartId.clear();
	slot.outboundActive.store(false, std::memory_order_release);
	slot.outboundAnswered.store(false, std::memory_order_release);
	slot.ringing.store(false, std::memory_order_release);
	slot.outboundActiveSetUs = 0;
	slot.upsetInFlight.store(false, std::memory_order_release);
	slot.upsetPending.store(false, std::memory_order_release);
	slot.getFailFast.store(false, std::memory_order_release);   // #902
	slot.emergency.store(0, std::memory_order_release);         // #862: the call is over, no longer a live 911/933
}

// ── Private Helper Functions ───────────────────────────────────────────────

// #862 (Rule 5): sets the HTTP client's timeout for the next operation of a 911/933 or background token
// fetch to the smaller of the client's usual 2 s (makeAuthedClient) and what is left of the fetch's budget.
// False when the budget is spent, and then the operation is not started. deadlineUs == 0: no
// deadline, the ordinary lane keeps the client's own per-operation timeout.
static bool armTokenOpTimeout(esp_http_client_handle_t client, int64_t deadlineUs)
{
	if (deadlineUs == 0) return true;
	constexpr int kOpCapMs = 2000;   // the orphan sweep's ops are shorter: their deadline (kOrphanOpBudgetUs) is under it
	const int ms = telephony::opTimeoutMs(esp_timer_get_time(), deadlineUs, kOpCapMs);
	if (ms == 0) return false;
	esp_http_client_set_timeout_ms(client, ms);
	return true;
}

// #985, the Nagle A/B lever: TCP_NODELAY on the audio POST socket. Nothing else sets it, so each
// ~195 B frame under the MSS can wait for the previous segment's ACK and arrive in one-RTT bursts.
// Called once per successful open of the audio stream (startMediaStreams) and nowhere else: the
// socket is new on every open, and the token, control, status and GET handles are not audio senders.
// Off by default (pd::MediaTx::nodelay(), runtime, never persisted); off, it does and logs nothing.
// On the open path of an anchor worker, never in the 20 ms write loop.
static void applyAudioNodelay(esp_http_client_handle_t client, int slotIdx)
{
	if (!pd::MediaTx::nodelay()) return;
	const int fd = esp_http_client_get_socket(client);
	const int one = 1;
	const int rc = fd >= 0 ? setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) : -1;
	if (rc == 0)
	{
		ESP_LOGI(TAG, "audio POST TCP_NODELAY set, slot %d", slotIdx);
	}
	else
	{
		ESP_LOGW(TAG, "audio POST TCP_NODELAY failed, slot %d, errno %d", slotIdx, fd >= 0 ? errno : EBADF);
	}
}

// #862: only a token shaped like a JWT is installed (telephony::checkToken); an empty or garbled
// one is logged with the reason and the caller keeps the token it has.
static bool acceptToken(std::string_view token)
{
	const telephony::TokenCheck check = telephony::checkToken(token);
	if (check != telephony::TokenCheck::Ok)
	{
		ESP_LOGE(TAG, "Token response rejected: access_token is %s (%u bytes), keeping the token we have",
		         telephony::tokenCheckName(check), static_cast<unsigned>(token.size()));
	}
	return check == telephony::TokenCheck::Ok;
}

bool TelephonyAnchorClient::fetchToken(telephony::TokenLane lane, bool waitForArena, std::uint32_t sosCallId)
{
	// #862: claim the lane's token arena before any I/O. A fetch on this lane already holds it,
	// and a second one would only invalidate the first one's token (Telephony drops the old token
	// the moment a new one is granted), so the loser is turned away here, before it opens a
	// connection, and carries on with the token it has. Only the ordinary lane waits, and only
	// for start(), which is off the 911 lane and would otherwise leave the anchor down after a
	// restart that raced a makeCall()'s refresh. A 911/933 has an arena of its own and never
	// waits: an ordinary fetch can be in flight beside it, and it carries on regardless. The
	// background refresh (Maintenance) has one too and never waits either: a lost claim is a skipped
	// tick, and claimWaiting() leaves the token_maint_skip_862 line for it.
	// The arena covers the body read (#945) and, from #951 slice 1, the request, the lifetime decode's
	// scratch and the WebSocket header. esp_http_client_init and TLS allocate in ESP-IDF; those stay.
	constexpr int      kClaimWaitPolls  = 50;
	constexpr uint32_t kClaimWaitPollMs = 100;
	telephony::TokenLanes::Lease lease = _tokenLanes.claimWaiting(
	    lane, waitForArena ? kClaimWaitPolls : 0, kClaimWaitPollMs,
	    [](uint32_t ms) { vTaskDelay(pdMS_TO_TICKS(ms)); }, sosCallId);
	if (!lease)
	{
		ESP_LOGW(TAG, "Token fetch skipped: another %s fetch is running", telephony::laneName(lane));
		return false;
	}
	// Rule 5: a refresh ahead of an ordinary call, or the background refresh, does not start while a
	// 911/933 makeCall() is pending. Its new token would revoke the one the 911/933's POST is about to
	// carry (or has just carried, for the 401 retry). Checked after the claim and before any I/O, so it
	// also closes the gap between ensureToken()'s own check, or the background job's, and the connect.
	// start() is never held.
	if (lane != telephony::TokenLane::Emergency && !_tokenLanes.ordinaryRefreshMayStart(waitForArena))
	{
		ESP_LOGW(TAG, "Token refresh skipped: a 911/933 call is being placed, it keeps the token it has");
		if (lane == telephony::TokenLane::Maintenance)
		{
			_tokenLanes.noteMaintSkip(telephony::MaintRefreshReason::EmergencyPending);
		}
		return false;
	}

	// The request is built in the lane's arena (#951): no heap, no stack, and the client secret is
	// wiped with the arena when the lease ends. _mutex covers the copy out of the members and
	// nothing else; the percent-encoding is a bounded loop over the credentials, not I/O.
	telephony::TokenRequest req;
	bool built = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		built = telephony::buildTokenRequest(lease.data(), lease.capacity(), _baseUrl, _clientId, _clientSecret, req);
	}
	if (!built)
	{
		ESP_LOGE(TAG, "Token request (URL and credentials) does not fit the %u byte arena, keeping the token we have",
		         static_cast<unsigned>(lease.capacity()));
		_tokenLanes.noteFetchFailed(lane);
		return false;
	}

	esp_http_client_handle_t client = makeAuthedClient(req.url, HTTP_METHOD_POST, 1024);
	if (!client)
	{
		ESP_LOGE(TAG, "Failed to init HTTP client for fetchToken");
		_tokenLanes.noteFetchFailed(lane);
		return false;
	}

	esp_http_client_set_header(client, "Content-Type", "application/x-www-form-urlencoded");

	// issuedUs is when this request is issued, after the lane claim (start() may have waited for it) and
	// before the connect: the response is installed only if no later-issued fetch has installed first
	// (ruling 2 on #945, _tokenGate), whichever of the lanes finishes last.
	const int64_t issuedUs = esp_timer_get_time();

	// The background refresh is now issuing its request: the one token_maint_refresh_862 line, with the
	// age of the token it replaces. Never before the claim and the 911/933 re-check above, so a line
	// means a request went out.
	if (lane == telephony::TokenLane::Maintenance)
	{
		_tokenLanes.noteMaintRefresh(issuedUs - _tokenObtainedUs.load(std::memory_order_acquire));
	}

	// A 911/933 fetch, and the background refresh, must be over inside kSosTokenBudgetUs, connect and
	// headers included: each operation below is armed with what is left, and one that finds the budget
	// spent is not started. The ordinary lane keeps the client's own per-operation timeouts.
	const int64_t deadlineUs = lane != telephony::TokenLane::Ordinary ? issuedUs + telephony::kSosTokenBudgetUs : 0;

	bool success = false;
	bool refused = false;   // #1180
	esp_err_t err = ESP_ERR_TIMEOUT;
	if (armTokenOpTimeout(client, deadlineUs)) err = esp_http_client_open(client, static_cast<int>(req.bodyLen));
	if (err == ESP_OK)
	{
		int writeBytes = -1;
		if (armTokenOpTimeout(client, deadlineUs)) writeBytes = esp_http_client_write(client, req.body, static_cast<int>(req.bodyLen));
		if (writeBytes >= 0)
		{
			int fetch_res = -1;
			int status = -1;
			if (armTokenOpTimeout(client, deadlineUs))
			{
				fetch_res = esp_http_client_fetch_headers(client);
				status = esp_http_client_get_status_code(client);
			}
			ESP_LOGI(TAG, "Token request HTTP status: %d, fetch_res: %d, chunked: %d",
			         status, fetch_res, esp_http_client_is_chunked_response(client));
			if (status == 200)
			{
				std::string_view tokenStr;   // views the arena, which `lease` holds until this returns
				if (readJsonStringField(client, lease, "access_token", tokenStr, deadlineUs) && acceptToken(tokenStr))
				{
					// The lifetime is exp - iat from the JWT's claims, read before the lock into the arena's unused
					// tail: CPU only, no heap. The response's expires_in is only logged (#951).
					const int tokenLen = static_cast<int>(tokenStr.size());
					const telephony::TokenLifetime life = telephony::readTokenLifetime(
					    std::string_view(lease.data(), lease.size()), tokenStr, lease.spare(), lease.spareBytes());
					_tokenLanes.noteLifetimeFields(life);
					const int64_t lifetimeUs = life.lifetimeUs;
					// _mutex guards _bearerHeader, reserved at init() for the longest token acceptToken() lets
					// through, so the install is the gate, one assign inside that capacity and the atomics:
					// no I/O and no allocation. _tokenObtainedUs/_tokenLifetimeUs are std::atomic (#344) and
					// do not need it -- they're written here under the lock anyway only because this block
					// already holds it for _bearerHeader, not because they require it. Do not read that as
					// redundant and drop the atomics.
					esp_websocket_client_handle_t ws = nullptr;
					bool installed = false;
					{
						std::lock_guard<std::mutex> lock(_mutex);
						// Decided under the same lock as the assignment, so two landings cannot interleave.
						installed = _tokenGate.installIfNewer(issuedUs);
						if (installed)
						{
							_bearerHeader.set(tokenStr);
							_tokenObtainedUs = esp_timer_get_time();
							_tokenLifetimeUs = lifetimeUs;
							ws = _wsClient;
						}
					}
					// Older than the installed token: discarded, and the token that is installed stays.
					// That is a success: a token issued later is in hand, which is what a 911/933's 401
					// retry reads from _bearerHeader. The witness is sampled and takes no lock.
					if (!installed) _tokenGate.noteDiscarded(lane);
					if (ws)
					{
						// Issue #336 caveat, found reviewing this call while fixing that issue:
						// per connectWs()'s own comment on this same API,
						// esp_websocket_client_set_headers() no-ops with ESP_ERR_INVALID_ARG
						// unless the client is CONNECTED at the moment of the call. This proactive
						// refresh (called right after a successful fetchToken(), independent of WS
						// state) only actually lands when the WS happens to still be connected —
						// which is fine for a refresh ahead of expiry, but is NOT what fixes a
						// reconnect after the WS has already dropped with a stale token: that path
						// never reaches here at all (fetchToken() isn't re-called on disconnect).
						// requestRestartIfTokenStale()/WEBSOCKET_EVENT_DISCONNECTED below is what
						// actually handles the disconnected case, via a full stop()/start() that
						// rebuilds wsCfg.headers fresh at init time rather than patching this handle.
						//
						// #862: called with _mutex RELEASED. set_headers takes the WS client's own lock
						// with portMAX_DELAY (verified in the esp_websocket_client component), which the
						// WS task holds while it sends and receives, so under _mutex it could stall every
						// taker of _mutex, a 911/933 makeCall() included, for as long as the WS task holds
						// it. The handle was read under _mutex; shutdownImpl() destroys it without that
						// lock, a race this block already had and does not widen.
						//
						// #951: the header is rebuilt in the arena, which holds the response and is this
						// fetch's alone, so it needs no string and does not read the cached token outside
						// _mutex. acceptToken() has already refused a token that would not fit.
						const char* wsHeaders = telephony::wsAuthHeaderInPlace(lease.data(), lease.capacity(), tokenStr);
						if (wsHeaders)
						{
							// #1035: refused while the socket is retrying after a server close, and every
							// retry then sends the header the client already had. If 3CX has revoked that
							// token, no retry connects until the anchor restarts: say so.
							const esp_err_t hdrErr = esp_websocket_client_set_headers(ws, wsHeaders);
							if (hdrErr != ESP_OK)
							{
								ESP_LOGW(TAG, "WebSocket Authorization header not refreshed (%s): a reconnect "
									"sends the previous token (#1035)", esp_err_to_name(hdrErr));
							}
						}
						else
						{
							ESP_LOGW(TAG, "WebSocket Authorization header not refreshed: it does not fit the arena");
						}
					}
					if (installed)
					{
						ESP_LOGI(TAG, "Retrieved access token (len=%d, lifetime=%llds)", tokenLen,
						         static_cast<long long>(lifetimeUs / 1000000));
					}
					success = true;
				}
			}
			else
			{
				ESP_LOGE(TAG, "Token request returned HTTP %d", status);
				refused = status == 400 || status == 401 || status == 403;
			}
		}
		else
		{
			ESP_LOGE(TAG, "Token failed to write body: %d", writeBytes);
		}
		esp_http_client_close(client);
	}
	else
	{
		ESP_LOGE(TAG, "Token HTTP connection failed to open: %s", esp_err_to_name(err));
	}

	esp_http_client_cleanup(client);
	_loginRefused.store(refused, std::memory_order_release);
	if (!success) _tokenLanes.noteFetchFailed(lane);
	return success;
}

bool TelephonyAnchorClient::tokenExpiringSoon() const
{
	// Refresh once we're within 5 minutes of the JWT's declared expiry. The
	// comparison itself is telephony::tokenIsExpiringSoon() (TelephonyAnchorLogic.hpp,
	// issue #336) -- host-tested there; this just supplies the live clock.
	constexpr int64_t kRefreshMarginUs = 5LL * 60 * 1000000;
	return telephony::tokenIsExpiringSoon(esp_timer_get_time(), _tokenObtainedUs,
	                                       _tokenLifetimeUs, kRefreshMarginUs);
}

bool TelephonyAnchorClient::haveCachedToken() const
{
	std::lock_guard<std::mutex> lock(_mutex);
	return !_bearerHeader.empty();
}

// #100: a CALL is up if ANY slot has a live POST stream (postLive) or an open GET handle.
// Each handle is read under the per-slot mutex that actually guards its lifecycle (postMutex/
// getMutex), never nested. The persistent warm postClient (postLive=false) is NOT a live call,
// so test postLive, not handle!=null — else the warm handle would wedge token refresh forever.
// One definition for ensureToken() and the background refresh (#862): a new grant revokes the old
// token, and the live streams hold it. The lock is held for a pointer read only, never across I/O.
bool TelephonyAnchorClient::mediaStreamsLive()
{
	for (auto& s : _calls)
	{
		if (s.postLive.load(std::memory_order_acquire)) return true;
		std::lock_guard<std::mutex> getLock(s.getMutex);
		if (s.getClient != nullptr) return true;
	}
	return false;
}

// #862: a CallSlot::emergency number is set from the moment makeCall() keys a 911/933's slot until
// the slot is freed. Atomic loads only; the flag is read, never written, here.
bool TelephonyAnchorClient::anySosSlot() const
{
	for (const auto& s : _calls)
	{
		if (s.emergency.load(std::memory_order_acquire) != 0) return true;
	}
	return false;
}

bool TelephonyAnchorClient::ensureToken()
{
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!tokenExpiringSoon()) return true;
	}

	// Never re-issue a token while media streams are live: Telephony invalidates the
	// previous token the instant a new one is granted, which would tear down the
	// chunked GET/POST streams holding the old token mid-call. Refresh only
	// happens between calls (makeCall is invoked before any stream is opened).
	if (mediaStreamsLive())
	{
		ESP_LOGW(TAG, "Token near expiry but media streams active — deferring refresh");
		return true;
	}

	ESP_LOGI(TAG, "Access token near expiry — refreshing");
	return fetchToken();
}

// Issue #336: connectWs() bakes _accessToken into wsCfg.headers once, at
// esp_websocket_client_init() time. esp_websocket_client's own internal
// reconnect_timeout_ms retry logic reuses that same init'd handle forever,
// so once the token expires, every retry re-sends the identical stale Bearer
// header and gets the identical 401 -- silently, indefinitely, with nothing
// else in the tree ever telling the WS side a fresh token exists. Reconnect
// with a stale token is unfixable in place: esp_websocket_client_set_headers()
// is documented as "must stop the client first if it has been connected",
// and connectWs()'s own comment already records a harder finding from this
// project's own testing -- calling it pre-start() silently no-ops the header
// instead of erroring, which is worse than the documented precondition.
// Cheaper and already correct: reuse the existing #65 restart machinery
// (_restartRequested -> tick() -> restartTaskTrampoline, off the SIP task)
// rather than build a second stop/destroy/reconnect path. restartTaskTrampoline's
// stop()+start() cycle calls fetchToken() unconditionally before connectWs(),
// so it always reconnects with a genuinely current token, not just a
// refreshed-if-due one.
void TelephonyAnchorClient::requestRestartIfTokenStale()
{
	// Guard against the restart-storm this fix could otherwise cause: stop()
	// (called by restartTaskTrampoline, and by shutdown) clears _running BEFORE
	// calling esp_websocket_client_stop(), which itself fires a DISCONNECTED
	// event for the dying client on its way out. Without this gate, that event
	// would re-request a restart while the current one is still tearing down,
	// and tick() would spawn a second restartTaskTrampoline the moment
	// _restartInFlight clears -- trading a 401 loop for a restart loop.
	// _running==false covers both shutdown and "already mid-restart" here,
	// since restartTaskTrampoline's stop() clears it before start() sets it
	// again. handleWsEvent's WEBSOCKET_EVENT_DATA case already gates the same
	// way for the analogous reason (line ~2400).
	if (!_running.load(std::memory_order_acquire)) return;
	if (!tokenExpiringSoon()) return;
	// _restartInFlight is checked by tick(), not here -- storing true again
	// while a restart is already running is a harmless redundant request,
	// same as the #65 leak-count path above already relies on.
	_restartRequested.store(true, std::memory_order_release);
	ESP_LOGW(TAG, "WS disconnected/errored with an expiring token — requesting anchor restart to refresh it");
}

bool TelephonyAnchorClient::connectWs()
{
	// Convert base https:// URL to wss:// for call control websocket
	std::string wsUrl;
	std::string bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		wsUrl = _baseUrl;
		bearerHeader = _bearerHeader;
	}

	if (wsUrl.rfind("https://", 0) == 0)
	{
		wsUrl = "wss://" + wsUrl.substr(8) + "/callcontrol/ws";
	}
	else if (wsUrl.rfind("http://", 0) == 0)
	{
		wsUrl = "ws://" + wsUrl.substr(7) + "/callcontrol/ws";
	}
	else
	{
		wsUrl = "wss://" + wsUrl + "/callcontrol/ws";
	}

	// The Bearer token MUST be supplied via wsCfg.headers (the config path), which
	// is what feeds the handshake request. esp_websocket_client_set_headers() does
	// NOT work for handshake auth — it early-returns ESP_ERR_INVALID_ARG unless the
	// client is already CONNECTED, so calling it before start() silently set no
	// header and Telephony rejected the unauthenticated upgrade with HTTP 401. Each header
	// line must be CRLF-terminated. init() strdup's this string, so the local is safe.
	// #465: uses cached bearerHeader ("Bearer <token>").
	std::string authHeader = "Authorization: " + bearerHeader + "\r\n";

	esp_websocket_client_config_t wsCfg = {};
	wsCfg.uri = wsUrl.c_str();
	wsCfg.headers = authHeader.c_str();
	wsCfg.crt_bundle_attach = esp_crt_bundle_attach;
	wsCfg.task_stack = 6144; // #43: the event handler is now lightweight (parse+enqueue); the
	                         // blocking HTTP moved to the tel_wsw worker pool, so the WS task no
	                         // longer needs headroom for two in-flight HTTP sessions.
	wsCfg.buffer_size = 4096;
	// #93 — keep the control WebSocket warm so it never idles out into a full TLS
	// reconnect (the S3 has no ECC accelerator, so a cold WSS handshake is software-ECDHE
	// bound, ~0.5-1 s). PINGs hold the channel open; pingpong_timeout declares it dead and
	// triggers an auto-reconnect if PONGs stop; the explicit reconnect/network timeouts
	// replace the 10 s defaults the client warned about at boot.
	wsCfg.ping_interval_sec    = 20;
	wsCfg.pingpong_timeout_sec = 20;
	wsCfg.keep_alive_enable    = true;
	wsCfg.reconnect_timeout_ms = 5000;
	// #1035: without this a server close frame ends the WS task for good: the auto-reconnect covers only
	// transport errors. With it the client retries after reconnect_timeout_ms, as it does after a drop.
	wsCfg.enable_close_reconnect = true;
	wsCfg.network_timeout_ms   = 10000;

	// #1162: both 4096 B buffers come from PSRAM, not internal DRAM (see psram::MallocScope).
	esp_websocket_client_handle_t wsClient = nullptr;
	{
		psram::MallocScope psramBuffers;
		wsClient = esp_websocket_client_init(&wsCfg);
	}
	if (!wsClient)
	{
		return false;
	}

	esp_err_t err = esp_websocket_register_events(wsClient, WEBSOCKET_EVENT_ANY,
	                                               &TelephonyAnchorClient::wsEventTrampoline, this);
	if (err != ESP_OK)
	{
		esp_websocket_client_destroy(wsClient);
		return false;
	}

	{
		std::lock_guard<std::mutex> lock(_mutex);
		_wsClient = wsClient;
	}

	(void)_wsClose.noteUp();   // #1035: a new client starts with no close behind it
	err = esp_websocket_client_start(wsClient);
	if (err != ESP_OK)
	{
		esp_websocket_client_destroy(wsClient);
		std::lock_guard<std::mutex> lock(_mutex);
		_wsClient = nullptr;
		return false;
	}

	return true;
}

// getParticipantStatus() removed (chore #75): it issued the specific-id
// GET /callcontrol/{dn}/participants/{id} probe that returns HTTP 403 for a leg
// this route point cannot directly control (issue #40). Its single caller (the WS
// upset handler) was migrated to the list-based getLegStatus(legId) in PR #39.
// Deleted so a future caller can't reintroduce the wrong-leg 403.

namespace {
// #941/#948: exclusive use of the 911 lane's _sosStatusClient and body arena without a mutex held
// across socket I/O is the lock-free claim in telephony::SosStatusClaim (SosStatusGet.hpp). The
// claimants are the sos lane's GETs, start()'s warm GET and closeSosStatusClient(). Usually that is
// one tel_sos worker, but a lane left without a worker at boot runs its 911s on tel_ctl, so two 911s
// can overlap: the second finds the claim held and its status GET takes the fallback (an error).
// This target's clock and tick for it.
constexpr int64_t kSosTickUs = int64_t{portTICK_PERIOD_MS} * 1000;
int64_t sosNowUs() { return esp_timer_get_time(); }
void sosPause() { vTaskDelay(1); }
}   // namespace

// Generalized authed GET → full response body. Snapshots the token under _mutex, then does all
// blocking I/O lock-free. close()+cleanup() on every exit path. Returns true only on a 2xx with a
// clean body read; *statusOut carries the HTTP status (or -1) so callers can distinguish "no
// evidence" (transient/non-200) from a definitive answer.
// #107/pcap-driven fix: was a fresh esp_http_client_init+cleanup EVERY call — save_client_session
// bought nothing because destroying the handle throws the cached ticket away with it. Now mirrors
// performCtrl/postClient: one persistent _statusClient, closed (not cleaned up) between calls so a
// reopen RESUMES, rebuilt+retried once on a stale/broken handle. Every caller (getLegStatus,
// reconcileParticipantId, getParticipantCaller, resolveDevice, resolveOutboundLeg's fallback) hits
// this same path, so a burst of N concurrent calls each resolving their own leg's status now pays
// N sequential ~100-150ms resumed opens instead of N concurrent ~800ms-1s cold ECDHEs fighting the
// S3's single crypto-bound core for CPU.
// #941 (Rule 5): sosLane (an emergency makeCall's GET) drives _sosStatusClient instead and never
// touches _statusMutex, so a 911/933 cannot wait behind another task's status GET.
bool TelephonyAnchorClient::httpGetBody(const std::string& url, std::string& bodyOut, int* statusOut, bool sosLane, bool warm,
                                        bool fresh, int64_t deadlineUs)
try
{
	if (statusOut) *statusOut = -1;
	bodyOut.clear();

	std::string bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		bearerHeader = _bearerHeader;
	}

	// #941: the shared lock is held across this GET's open and read (2 s timeouts), so a 911's
	// makeCall (resolveDevice, resolveOutboundLeg) used to wait on it behind any other task's status
	// GET. The 911 lane takes its own handle under a lock-free claim instead.
	// #977 (Rule 5 review of #1040): the orphan sweep's read (fresh) has a handle of its own, freed on every exit,
	// and takes no _statusMutex: an inbound leg's getParticipantCaller() waits on it before the handsets ring.
	esp_http_client_handle_t freshClient = nullptr;
	struct FreshGuard
	{
		esp_http_client_handle_t& h;
		~FreshGuard() { if (h) esp_http_client_cleanup(h); }
	} freshGuard{freshClient};
	esp_http_client_handle_t& client = fresh ? freshClient : sosLane ? _sosStatusClient : _statusClient;
	std::unique_lock<std::mutex> statusLock(_statusMutex, std::defer_lock);
	if (!sosLane && !fresh) statusLock.lock();
	// #948 (Rule 5): the 911 lane never waits for its claim. Held by another GET or by teardown:
	// no status read, an error, and makeCall() takes the conservative route (it never assumes its
	// own leg answered). On the #349 unread-response path every read failing is the usual 503.
	telephony::SosStatusClaim sosClaim(sosLane ? &_sosStatusBusy : nullptr, telephony::kSosGetClaimBoundUs, kSosTickUs, sosNowUs, sosPause);
	if (!sosClaim.held())
	{
		telephony::noteGetFallback(_sosWitness, warm);   // start()'s warm GET is not a 911: no line
		return false;
	}
	// #948: the sos lane reads into an arena reserved with its handle: by start()'s warm GET, the
	// first time this runs. Under the claim, so closeSosStatusClient() cannot free it from under a
	// read. If the block cannot be had there is no status read. A failed start()-time reserve is
	// retried here, the one allocation left on the 911 path, and it too ends in an error, not a wait.
	if (sosLane && !_sosBody.reserve(kSosBodyArenaBytes, &psram::allocPreferPsram, &psram::freePreferPsram))
	{
		ESP_LOGE(TAG, "httpGetBody: sos status arena (%u B) not allocated, no status read (#948)",
		         static_cast<unsigned>(kSosBodyArenaBytes));
		return false;
	}

	bool ok = false;
	for (int attempt = 0; attempt < 2; ++attempt)
	{
		if (!client)
		{
			client = makeAuthedClient(url, HTTP_METHOD_GET, 1024, bearerHeader);
			if (!client)
			{
				ESP_LOGE(TAG, "httpGetBody: failed to init HTTP client");
				return false;
			}
		}
		else
		{
			esp_http_client_set_url(client, url.c_str());
			esp_http_client_set_method(client, HTTP_METHOD_GET);
			// Token may have rotated since the handle was created.
			if (!bearerHeader.empty())
			{
				esp_http_client_set_header(client, "Authorization", bearerHeader.c_str());
			}
		}

		// #977: deadlineUs != 0 is the orphan sweep's read: each step is armed from what is left of it.
		esp_err_t err = ESP_ERR_TIMEOUT;
		if (armTokenOpTimeout(client, deadlineUs)) err = esp_http_client_open(client, 0);
		if (err == ESP_OK)
		{
			int status = -1;
			if (armTokenOpTimeout(client, deadlineUs))
			{
				esp_http_client_fetch_headers(client);
				status = esp_http_client_get_status_code(client);
			}

			if (sosLane)
			{
				// #948: the failure contract. The whole body fits the arena or this is an error:
				// bodyOut empty, *statusOut still -1 (a status above 0 would read as 3CX's definitive
				// answer to resolveOutboundLeg). A short read (a peer FIN before the response was
				// complete) is an error too: esp_http_client_read returns 0 for it.
				const int64_t contentLen = esp_http_client_get_content_length(client);   // -1: chunked or not said
				const telephony::BodyRead rd = telephony::readSosBody(
					_sosBody,
					[client](char* p, int n) { return esp_http_client_read(client, p, n); },
					[client] { return esp_http_client_is_complete_data_received(client); },
					bodyOut);
				esp_http_client_close(client);   // the connection may be mid-body; the handle and its session ticket stay
				if (rd == telephony::BodyRead::Ok)
				{
					if (statusOut) *statusOut = status;
					_sosBodyWitness.noteBody(bodyOut.size(), _sosBody.capacity());
					ok = (status >= 200 && status < 300);
					break;
				}
				if (rd == telephony::BodyRead::TooBig) _sosBodyWitness.noteOversize(contentLen, _sosBody.capacity());
				ESP_LOGE(TAG, "httpGetBody: sos status GET %s (status=%d), no status read (#948)",
				         telephony::bodyReadName(rd), status);
				// Not transient: the same body would not fit again, and a missing arena stays missing.
				if (rd == telephony::BodyRead::TooBig || rd == telephony::BodyRead::NoArena ||
				    rd == telephony::BodyRead::AllocFailed) break;
				esp_http_client_cleanup(client);
				client = nullptr;
				continue;
			}

			// Drain the whole body regardless of status so the connection is left clean.
			std::vector<char> buffer;
			char tempBuf[512];
			int readBytes = 0;
			for (;;)
			{
				if (!armTokenOpTimeout(client, deadlineUs))
				{
					readBytes = -1;   // out of time: an error, never a shorter body taken for the whole one
					break;
				}
				readBytes = esp_http_client_read(client, tempBuf, sizeof(tempBuf));
				if (readBytes <= 0) break;
				buffer.insert(buffer.end(), tempBuf, tempBuf + readBytes);
			}
			esp_http_client_close(client);   // keep handle+session warm; NOT cleanup

			if (readBytes < 0)
			{
				ESP_LOGE(TAG, "httpGetBody: HTTP read error %d (status=%d)", readBytes, status);
			}
			else
			{
				if (statusOut) *statusOut = status;
				bodyOut.assign(buffer.begin(), buffer.end());
				ok = (status >= 200 && status < 300);
				break;
			}
		}
		else
		{
			ESP_LOGW(TAG, "httpGetBody: open failed (%s)%s", esp_err_to_name(err),
			         attempt == 0 ? " — reconnecting" : "");
		}

		// Open or read failed: the reused handle may be riding a connection the server already
		// idled out. Rebuild fresh and retry once (degrades to a cold handshake, never a failed
		// call) rather than leaving a poisoned handle warm for next time.
		esp_http_client_cleanup(client);
		client = nullptr;
	}

	return ok;
}
catch (const std::bad_alloc&)
{
	// #948: an exhausted heap in a 911 status GET is an error, not a terminate (exceptions are on).
	// The claim and the locks were released as the frame unwound, and no connection is left open: the
	// hand-back inside readSosBody has its own catch, so the close after it ran. The ordinary lane
	// is unchanged: it still propagates.
	if (!sosLane) throw;
	bodyOut.clear();
	if (statusOut) *statusOut = -1;
	ESP_LOGE(TAG, "httpGetBody: sos status GET out of memory, no status read (#948)");
	return false;
}

// POST with a body and return the response body (and HTTP status). Mirrors httpGetBody but for the
// makecall, whose result.id we need to read. Uses a fresh client (the _ctrlClient handle that
// performCtrl drives via esp_http_client_perform does not surface the body). close()+cleanup() on
// every path; *statusOut carries the HTTP status (or -1).
bool TelephonyAnchorClient::httpPostBody(const std::string& url, const char* contentType, const std::string& body, std::string& respBody, int* statusOut, bool* requestSentOut, int64_t deadlineUs)
{
	if (statusOut) *statusOut = -1;
	if (requestSentOut) *requestSentOut = false;
	respBody.clear();

	std::string bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		bearerHeader = _bearerHeader;
	}

	esp_http_client_handle_t client = makeAuthedClient(url, HTTP_METHOD_POST, 1024, bearerHeader);
	if (!client)
	{
		ESP_LOGE(TAG, "httpPostBody: failed to init HTTP client");
		return false;
	}
	if (contentType)
	{
		esp_http_client_set_header(client, "Content-Type", contentType);
	}

	bool ok = false;
	// #977: deadlineUs != 0 is the orphan sweep's drop: each step below is armed from what is left of it.
	esp_err_t err = ESP_ERR_TIMEOUT;
	if (armTokenOpTimeout(client, deadlineUs)) err = esp_http_client_open(client, static_cast<int>(body.length()));
	if (err == ESP_OK)
	{
		int wlen = -1;
		if (body.empty()) wlen = 0;
		else if (armTokenOpTimeout(client, deadlineUs)) wlen = esp_http_client_write(client, body.c_str(), body.length());
		if (wlen >= 0)
		{
			// #349: the full request is now on the wire. Everything that fails from
			// here on is a RESPONSE-side failure, and the server may already have
			// acted on what it received.
			if (requestSentOut) *requestSentOut = true;
			int status = -1;
			if (armTokenOpTimeout(client, deadlineUs))
			{
				esp_http_client_fetch_headers(client);
				status = esp_http_client_get_status_code(client);
			}
			if (statusOut) *statusOut = status;

			std::vector<char> buffer;
			char tempBuf[512];
			int readBytes = 0;
			for (;;)
			{
				if (!armTokenOpTimeout(client, deadlineUs))
				{
					readBytes = -1;   // out of time: an error, never a shorter body taken for the whole one
					break;
				}
				readBytes = esp_http_client_read(client, tempBuf, sizeof(tempBuf));
				if (readBytes <= 0) break;
				buffer.insert(buffer.end(), tempBuf, tempBuf + readBytes);
			}
			if (readBytes < 0)
			{
				ESP_LOGE(TAG, "httpPostBody: HTTP read error %d (status=%d)", readBytes, status);
			}
			else
			{
				respBody.assign(buffer.begin(), buffer.end());
				ok = (status >= 200 && status < 300);
			}
		}
		else
		{
			ESP_LOGE(TAG, "httpPostBody: write failed %d", wlen);
		}
		esp_http_client_close(client);
	}
	else
	{
		ESP_LOGE(TAG, "httpPostBody: open failed: %s", esp_err_to_name(err));
	}

	esp_http_client_cleanup(client);
	return ok;
}

// The first participant id currently on our DN, or "" if none / on any error. Drives the drop
// fallback when no WS upset ever correlated an id (dropCall) and the wedge watchdog (tick worker).
std::string TelephonyAnchorClient::reconcileParticipantId()
{
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/participants";
	}

	std::string body;
	int status = 0;
	if (!httpGetBody(url, body, &status) || status != 200)
	{
		ESP_LOGW(TAG, "reconcileParticipantId: GET failed (status=%d)", status);
		return "";
	}

	cJSON* root = cJSON_Parse(body.c_str());
	if (!root)
	{
		ESP_LOGE(TAG, "reconcileParticipantId: JSON parse failed");
		return "";
	}
	CJsonDeleter deleter{root};

	if (!cJSON_IsArray(root))
	{
		return "";
	}

	// Single-leg assumption: our DN bridges one call at a time via MediaBridge, so the first
	// participant IS the only one. A multi-leg DN would need a target match instead of "first" —
	// flag this if such a deployment ever appears. A leg ending between this GET and the drop that
	// follows is a benign 404 at the drop POST.
	cJSON* elem = nullptr;
	cJSON_ArrayForEach(elem, root)
	{
		if (!cJSON_IsObject(elem)) continue;
		cJSON* id = cJSON_GetObjectItem(elem, "id");
		if (cJSON_IsString(id) && id->valuestring && id->valuestring[0])
		{
			return std::string(id->valuestring);
		}
		if (cJSON_IsNumber(id))
		{
			char idbuf[24];
			snprintf(idbuf, sizeof(idbuf), "%d", id->valueint);
			return std::string(idbuf);
		}
	}
	return "";
}

// Status of one specific leg, read from the participant LIST (GET /callcontrol/{dn}/participants
// then find id). This is the controllable-scope read Telephony honours, unlike GET .../participants/{id}
// which 403s for a leg this DN does not directly control (issue #40). "" if the leg isn't listed.
std::string TelephonyAnchorClient::getLegStatus(const std::string& legId, bool sosLane, telephony::LegRead* readOut)
{
	if (readOut) *readOut = telephony::LegRead::Failed;
	if (legId.empty()) return "";
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/participants";
	}
	std::string body;
	int status = 0;
	if (!httpGetBody(url, body, &status, sosLane) || status != 200)
	{
		ESP_LOGW(TAG, "getLegStatus: GET /participants failed (status=%d)", status);
		return "";
	}
	cJSON* root = cJSON_Parse(body.c_str());
	if (!root) return "";
	CJsonDeleter deleter{root};
	if (!cJSON_IsArray(root)) return "";

	cJSON* elem = nullptr;
	cJSON_ArrayForEach(elem, root)
	{
		if (!cJSON_IsObject(elem)) continue;
		cJSON* id = cJSON_GetObjectItem(elem, "id");
		char idbuf[24] = {0};
		if (cJSON_IsString(id) && id->valuestring) snprintf(idbuf, sizeof(idbuf), "%s", id->valuestring);
		else if (cJSON_IsNumber(id))               snprintf(idbuf, sizeof(idbuf), "%d", id->valueint);
		if (legId == idbuf)
		{
			if (readOut) *readOut = telephony::LegRead::Listed;
			cJSON* st = cJSON_GetObjectItem(elem, "status");
			if (cJSON_IsString(st) && st->valuestring) return std::string(st->valuestring);
			return "";
		}
	}
	if (readOut) *readOut = telephony::LegRead::Absent;
	return "";   // leg not on the DN (gone, or an id we don't own)
}

std::string TelephonyAnchorClient::getParticipantCaller(const std::string& legId)
{
	// Best-effort caller display for an inbound leg, from the live participant list: the
	// number (party_caller_id) first — that is literally the caller ID — then a CNAM
	// (party_caller_name) as a fallback. "" if unavailable. Blocking GET — call off the WS task.
	if (legId.empty()) return "";
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/participants";
	}
	std::string body;
	int status = 0;
	if (!httpGetBody(url, body, &status) || status != 200) return "";
	cJSON* root = cJSON_Parse(body.c_str());
	if (!root) return "";
	CJsonDeleter deleter{root};
	if (!cJSON_IsArray(root)) return "";

	cJSON* elem = nullptr;
	cJSON_ArrayForEach(elem, root)
	{
		if (!cJSON_IsObject(elem)) continue;
		cJSON* id = cJSON_GetObjectItem(elem, "id");
		char idbuf[24] = {0};
		if (cJSON_IsString(id) && id->valuestring) snprintf(idbuf, sizeof(idbuf), "%s", id->valuestring);
		else if (cJSON_IsNumber(id))               snprintf(idbuf, sizeof(idbuf), "%d", id->valueint);
		if (legId != idbuf) continue;
		cJSON* cid = cJSON_GetObjectItem(elem, "party_caller_id");
		if (cJSON_IsString(cid) && cid->valuestring && cid->valuestring[0]) return std::string(cid->valuestring);
		cJSON* nm = cJSON_GetObjectItem(elem, "party_caller_name");
		if (cJSON_IsString(nm) && nm->valuestring && nm->valuestring[0]) return std::string(nm->valuestring);
		return "";
	}
	return "";
}

// Extract a participant "id" (string or number form) from a cJSON object, "" if absent.
static std::string legIdOf(cJSON* elem)
{
	cJSON* id = cJSON_GetObjectItem(elem, "id");
	if (cJSON_IsString(id) && id->valuestring && id->valuestring[0]) return std::string(id->valuestring);
	if (cJSON_IsNumber(id)) { char b[24]; snprintf(b, sizeof(b), "%d", id->valueint); return std::string(b); }
	return "";
}

// #1102: one entry of the sweep's list read that is not under our direct control: may it be the leg the armed 911/933
// left on 3CX? Not when a slot holds it, as its own leg or as the far leg recorded at Answered: that is a live call. Only noted, for the sweep's report. Runs after the read, on tel_sweep. noinline keeps its strings off
// resolveOutboundLeg's frame, which is under the TLS connect the stack gate sizes tel_sweep by.
__attribute__((noinline))
void TelephonyAnchorClient::noteUncontrolledLeg(const cJSON* elem, telephony::DirectControlField dc)
{
	const std::string id = legIdOf(const_cast<cJSON*>(elem));
	const cJSON* dn  = cJSON_GetObjectItem(elem, "party_dn");
	const cJSON* cid = cJSON_GetObjectItem(elem, "party_caller_id");
	telephony::ListedLeg leg;
	leg.dc = dc;
	leg.id = id;
	if (cJSON_IsString(dn) && dn->valuestring) leg.partyDn = dn->valuestring;
	if (cJSON_IsString(cid) && cid->valuestring) leg.partyCid = cid->valuestring;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		const auto& arm = _uncontrolledOrphan.arm();
		leg.slotClaimed = telephony::removeTargetSlot(_calls, id) >= 0;   // own leg or far leg
		leg.oursAlready = _droppedLegs.contains(id) || _ownLegs.holds(id, esp_timer_get_time(), _wsSeq);
		leg.seen        = _pendingSeen.seenIn(id, arm.postSeq, arm.armSeq);
	}
	_uncontrolledOrphan.note(leg);
}

// Resolve the leg WE control for an outbound makecall. This is the only id Telephony lets us
// stream/drop — a specific-id GET/drop on a leg we don't control returns 403 (issue #40).
//   1) result.id from the device-makecall response (the initiator's OWN leg on our DN). The
//      production path; present today.
//   2) Legacy fallback (no result.id — bare /makecall, or a deregistered source DN): pick the
//      CONTROLLABLE leg from the live participant list, i.e. one with direct_control == true
//      (Telephony only acts on legs we directly control — see HTTP API §7.4). Among controllable
//      legs, prefer the one whose party_dn matches _sourceDn. (A bench capture shows an own outbound leg's party_dn
//      is the DIALED number, not our DN, so this preference is a heuristic that may never match; see #1040.)
//
// We deliberately do NOT fall back to a destination digit-suffix match (audit #76): that keys
// on the callee/FAR leg — exactly the leg class that 403'd in #40 — so a legacy-path guess could
// re-trigger the wrong-leg 403. If no controllable leg is found we FAIL CLOSED (return "") and
// let the reconcile/watchdog teardown handle it, rather than drop a guessed id.
std::string TelephonyAnchorClient::resolveOutboundLeg(const std::string& makecallRespBody, const std::string& destination,
                                                       int* listStatusOut, telephony::OwnLegSource* sourceOut,
                                                       telephony::ListLegCounts* countsOut, bool skipOurs, bool fresh,
                                                       std::string* partyDnOut, std::string* partyCidOut,
                                                       int64_t deadlineUs)
{
	// 0 = the live list was never consulted (result.id answered it, below).
	if (listStatusOut) *listStatusOut = 0;
	if (countsOut) *countsOut = telephony::ListLegCounts{};
	if (sourceOut) *sourceOut = telephony::OwnLegSource::FirstControllable;   // #379: a guess unless 3CX named it

	// 1) result.id from the makecall response.
	if (!makecallRespBody.empty())
	{
		cJSON* root = cJSON_Parse(makecallRespBody.c_str());
		if (root)
		{
			CJsonDeleter deleter{root};
			cJSON* result = cJSON_GetObjectItem(root, "result");
			if (result)
			{
				std::string rid = legIdOf(result);
				if (!rid.empty())
				{
					ESP_LOGI(TAG, "resolveOutboundLeg: result.id=%s (from makecall response)", rid.c_str());
					if (sourceOut) *sourceOut = telephony::OwnLegSource::MakecallResult;
					return rid;
				}
			}
		}
	}
	ESP_LOGW(TAG, "resolveOutboundLeg: no result.id in makecall response (len=%u) — falling back to live list",
	         static_cast<unsigned>(makecallRespBody.size()));

	// 2) Fallback: pick the CONTROLLABLE own leg from the live participant list.
	std::string url, srcDn;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/participants";
		srcDn = _sourceDn;
	}
	// Digit form of our source DN, to prefer our own initiator leg among controllable ones.
	std::string srcDigits;
	for (char c : srcDn) if (c >= '0' && c <= '9') srcDigits.push_back(c);

	std::string body;
	int status = 0;
	// #941: a 911/933 reads the list on the sos lane's own handle (destination is used for nothing else).
	const bool got = httpGetBody(url, body, &status, pbx::classifyEmergencyDial(destination).isEmergency, false, fresh, deadlineUs);
	// Report the list's own status before ANY of the early returns below, so a caller
	// can tell "3CX never answered" (status <= 0, transient) from "3CX answered and
	// there is no leg" (status > 0, definitive). Everything past this point already
	// had a real answer, so this single write also covers the parse-fail / not-array /
	// no-controllable-leg returns.
	if (listStatusOut) *listStatusOut = status;
	if (!got || status != 200) return "";
	cJSON* root = cJSON_Parse(body.c_str());
	if (!root) return "";
	CJsonDeleter deleter{root};
	if (!cJSON_IsArray(root)) return "";
	if (fresh) _uncontrolledOrphan.newList();   // #1102: fresh is the sweep's read

	std::string firstControllable;   // any direct_control:true leg (own-leg fallback)
	std::string ownPartyDnLeg;       // the first of them whose party_dn is our source DN (see the capture note above)
	std::string firstDn, firstCid;   // #977: the party fields of firstControllable and of ownPartyDnLeg
	std::string ownDn, ownCid;
	const bool wantParty = partyDnOut || partyCidOut;   // #977: only the sweep's read copies the party strings
	auto partyOf = [](cJSON* o, const char* key) {
		cJSON* v = cJSON_GetObjectItem(o, key);
		return (cJSON_IsString(v) && v->valuestring) ? std::string(v->valuestring) : std::string();
	};
	telephony::ListLegCounts counts;   // #349: what this read held, for the log lines
	cJSON* elem = nullptr;
	cJSON_ArrayForEach(elem, root)
	{
		if (!cJSON_IsObject(elem)) continue;
		// Only consider legs Telephony authorizes us to control. A missing field is treated as
		// NOT controllable — fail closed rather than guess (audit #76).
		cJSON* dc = cJSON_GetObjectItem(elem, "direct_control");
		const telephony::DirectControlField dcField =
			!dc ? telephony::DirectControlField::Absent
			    : !cJSON_IsBool(dc) ? telephony::DirectControlField::NotBool
			    : cJSON_IsTrue(dc) ? telephony::DirectControlField::True
			    : telephony::DirectControlField::False;
		if (fresh && dcField != telephony::DirectControlField::True) noteUncontrolledLeg(elem, dcField);   // #1102
		const std::string id = dcField == telephony::DirectControlField::True ? legIdOf(elem) : std::string();
		// #100: skip a leg already claimed by another concurrent call's slot. Without this, two
		// simultaneous originations (whose makecall responses lacked a distinct result.id) both
		// pick the SAME first-controllable leg here and collide — only one call ever bridges.
		// #349: the adopt reads also skip a leg an earlier call left listed (dropped, or held
		// by #883's table until 3CX's Remove).
		bool claimed = false;
		bool oursAlready = false;
		if (!id.empty())
		{
			std::lock_guard<std::mutex> lock(_mutex);
			claimed = slotForLocked(id) != nullptr;
			oursAlready = skipOurs && (_droppedLegs.contains(id) || _ownLegs.holds(id, esp_timer_get_time(), _wsSeq));
		}
		const telephony::ListLegVerdict verdict = telephony::classifyListLeg(dcField, !id.empty(), claimed, oursAlready);
		counts.add(dcField, verdict);
		if (verdict != telephony::ListLegVerdict::Candidate) continue;
		if (firstControllable.empty())
		{
			firstControllable = id;
			if (wantParty)
			{
				firstDn  = partyOf(elem, "party_dn");
				firstCid = partyOf(elem, "party_caller_id");
			}
		}

		// Prefer the controllable leg whose party_dn IS our source DN. Bench capture (#1040): an own outbound leg's
		// party_dn and party_caller_id carry the DIALED number and its dn is ours, so this match is not what
		// identifies the own leg; the first controllable leg is the fallback, unchanged.
		if (ownPartyDnLeg.empty() && !srcDigits.empty())
		{
			cJSON* pdn = cJSON_GetObjectItem(elem, "party_dn");
			if (cJSON_IsString(pdn) && pdn->valuestring)
			{
				std::string pd;
				for (const char* p = pdn->valuestring; *p; ++p) if (*p >= '0' && *p <= '9') pd.push_back(*p);
				if (pd == srcDigits)
				{
					ownPartyDnLeg = id;   // exact own-leg match
					if (wantParty)
					{
						ownDn  = partyOf(elem, "party_dn");
						ownCid = partyOf(elem, "party_caller_id");
					}
				}
			}
		}
	}
	counts.read = true;   // #977: 3CX's list was fetched and parsed as an array, whatever it held
	if (countsOut) *countsOut = counts;
	if (partyDnOut) *partyDnOut = ownPartyDnLeg.empty() ? firstDn : ownDn;
	if (partyCidOut) *partyCidOut = ownPartyDnLeg.empty() ? firstCid : ownCid;

	if (!ownPartyDnLeg.empty())
	{
		if (sourceOut) *sourceOut = telephony::OwnLegSource::OwnPartyDn;
		return ownPartyDnLeg;
	}
	if (firstControllable.empty())
	{
		ESP_LOGW(TAG, "resolveOutboundLeg: no usable leg on DN (%d listed: %d direct_control, %d slot-claimed, "
		         "%d an earlier call's, %d no id; direct_control false %d, absent %d, not a bool %d) — "
		         "failing closed (reconcile/watchdog will tear down)",
		         counts.listed, counts.controllable, counts.claimed, counts.oursAlready, counts.noId,
		         counts.dcFalse, counts.dcAbsent, counts.dcNotBool);
	}
	return firstControllable;   // controllable leg (or "" → fail closed)
}

// Parse a Telephony /devices array, returning the best device_id: prefer a device that advertises a
// user_agent (a real registered endpoint) over a bare slot; otherwise the first device_id present.
// "" if none / on parse error.
std::string TelephonyAnchorClient::pickDeviceId(const std::string& body)
{
	cJSON* root = cJSON_Parse(body.c_str());
	if (!root) return "";
	CJsonDeleter deleter{root};
	if (!cJSON_IsArray(root)) return "";

	std::string firstId;
	cJSON* elem = nullptr;
	cJSON_ArrayForEach(elem, root)
	{
		if (!cJSON_IsObject(elem)) continue;
		cJSON* devId = cJSON_GetObjectItem(elem, "device_id");
		if (!cJSON_IsString(devId) || !devId->valuestring || !devId->valuestring[0]) continue;

		if (firstId.empty()) firstId = devId->valuestring;

		cJSON* ua = cJSON_GetObjectItem(elem, "user_agent");
		if (cJSON_IsString(ua) && ua->valuestring && ua->valuestring[0])
		{
			return std::string(devId->valuestring);   // registered endpoint — prefer it
		}
	}
	return firstId;
}

// GET /callcontrol/{dn}/devices → pickDeviceId → cache in _deviceId. Returns true on success.
bool TelephonyAnchorClient::resolveDevice(bool sosLane)
{
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/devices";
	}

	std::string body;
	int status = 0;
	if (!httpGetBody(url, body, &status, sosLane) || status != 200)
	{
		ESP_LOGW(TAG, "resolveDevice: GET /devices failed (status=%d)", status);
		return false;
	}

	std::string devId = pickDeviceId(body);
	if (devId.empty())
	{
		ESP_LOGW(TAG, "resolveDevice: no usable device_id on DN");
		return false;
	}

	{
		std::lock_guard<std::mutex> lock(_mutex);
		_deviceId = devId;
	}
	ESP_LOGI(TAG, "resolveDevice: using device_id %s", devId.c_str());
	return true;
}

void TelephonyAnchorClient::setRewarmIntervalSec(uint32_t sec)
{
	// #107: live-applicable — the next idle tick uses the new cadence (0 disables). Reset the
	// stamp so a freshly-set interval is measured from now, not from the previous schedule.
	_rewarmIntervalSec.store(sec, std::memory_order_release);
	_lastRewarmUs.store(0, std::memory_order_release);
	ESP_LOGI(TAG, "TLS re-warm interval set to %u s (%s)", sec, sec ? "enabled" : "disabled");
}

void TelephonyAnchorClient::tick()
{
	// Runs inline on the SIP task at ≤1 Hz — MUST be non-blocking: only atomic reads, one timer
	// read, and (rarely) a worker spawn. No logging or allocation on the common path.

#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1 token_age (#336): age the held token so tokenExpiringSoon() reads true.
	// The aged stamp is stored before it is registered, so an emergency can always undo it.
	if (pd::benchprobe::armedHint(pd::benchprobe::Fault::TokenAge) &&
	    pd::benchprobe::tokenAgeApplies(_tokenObtainedUs.load(), _tokenLifetimeUs.load()) &&
	    pd::benchprobe::fire(pd::benchprobe::Fault::TokenAge))
	{
		const int64_t real = _tokenObtainedUs.load();
		const int64_t aged = pd::benchprobe::agedTokenObtainedUs(esp_timer_get_time(), _tokenLifetimeUs.load());
		_tokenObtainedUs.store(aged);
		pd::benchprobe::noteTokenAged(&_tokenObtainedUs, aged, real);
	}
	// #888 ws_upsert: inject one synthetic upsert through handleWsEvent() once its case can happen.
	if (pd::benchprobe::armedHint(pd::benchprobe::Fault::WsUpsert)) benchWsUpsert();
#endif

	// #1180: start() failed or 3CX refused the socket, and the wait is over. The restart below is a stop() and a
	// start(), on tel_maint. It would end a call, so it waits until none is up.
	if (!anyCallUp() && _startRetry.takeDue(esp_timer_get_time()))
	{
		_restartRequested.store(true, std::memory_order_release);
	}

	// Issue #65 (L-1): too many leaked GET sockets — spawn a one-shot worker to do a full
	// stop()/start() reclaim OFF this task (stop()/start() block on TLS I/O). _restartInFlight
	// is a one-shot gate so repeated ticks can't stack restart workers. Checked before the
	// outboundActive gate because a leak can accumulate independent of an active outbound call.
	if (_restartRequested.load(std::memory_order_acquire) &&
	    !_restartInFlight.load(std::memory_order_acquire))
	{
		_restartInFlight.store(true, std::memory_order_release);
		if (!wakeMaint(kMaintRestart))
		{
			ESP_LOGE(TAG, "tick: no maint task for the anchor restart");
			_restartInFlight.store(false, std::memory_order_release);
		}
	}

	// #949: a 911/933 leg is still waiting for its drop: one attempt per wake. An atomic read when there is none.
	if (_unslottedDrops.pending() > 0) (void)wakeSweep();

	// ── #107: idle TLS re-warm heartbeat ─────────────────────────────────────────
	// Keep the persistent POST media TLS session warm DURING IDLE so even the first call
	// after a long quiet stretch resumes (~1 RTT) instead of paying the S3's ~1s software-
	// ECDHE cold handshake at connect (the old answer-time dead air). Idle-gated: only when
	// the anchor is up, no outbound flag is set, and no call's POST stream is live. Cadence
	// is operator-configurable (default 1 h; 0 disables) so a different upstream's ticket
	// lifetime is a config change, not a recompile. Spawns a one-shot worker for the blocking
	// open/close — this tick (on the SIP task) never blocks. Placed BEFORE the outbound
	// reconcile gate below because re-warm runs precisely when NOT in an outbound call.
	// #100: "idle" = no slot has an outbound flag set and no slot is streaming. Scan the fixed
	// slot array (atomics, no lock).
	bool anyOutbound = false;
	for (const auto& s : _calls)
	{
		if (s.outboundActive.load(std::memory_order_acquire)) { anyOutbound = true; break; }
	}
	const bool anyStreaming = isStreaming();
	const uint32_t rewarmSec = _rewarmIntervalSec.load(std::memory_order_acquire);
	if (rewarmSec != 0 &&
	    _running.load(std::memory_order_acquire) &&
	    !anyOutbound &&
	    !anyStreaming &&
	    _outboundPending.load(std::memory_order_acquire) == 0 &&
	    !_rewarmInFlight.load(std::memory_order_acquire))
	{
		const int64_t now  = esp_timer_get_time();
		const int64_t last = _lastRewarmUs.load(std::memory_order_acquire);
		if (last == 0)
		{
			// First idle tick: seed so the first re-warm fires one full interval from now.
			_lastRewarmUs.store(now, std::memory_order_release);
		}
		else if (now - last >= static_cast<int64_t>(rewarmSec) * 1000000LL)
		{
			// Stamp BEFORE the spawn so the next-due math is correct even if the worker is slow.
			_lastRewarmUs.store(now, std::memory_order_release);
			_rewarmInFlight.store(true, std::memory_order_release);
			if (!wakeMaint(kMaintRewarm))
			{
				ESP_LOGE(TAG, "tick: no maint task for the TLS re-warm");
				_rewarmInFlight.store(false, std::memory_order_release);
			}
		}
	}

	// ── #862 (#945): the background token refresh ────────────────────────────────
	// Keeps the token at least kMaintRefreshMarginUs (10 min) from its expiry, so a call placed on an
	// idle unit never meets a token that is about to lapse. This tick (SIP task, RequestsHandler's lock
	// held) only asks the pure test whether the token is due and the 60 s floor has passed: atomic
	// loads and one timer read, no lock, no I/O. The job on tel_maint then decides again with the facts
	// it reads there (streams live, a 911/933 pending, another fetch) and fetches on its own lane.
	// Placed before the reconcile gate below, whose early returns would skip it.
	if (_running.load(std::memory_order_acquire) &&
	    !_maintRefreshInFlight.load(std::memory_order_acquire))
	{
		const int64_t now = esp_timer_get_time();
		if (telephony::maintRefreshWakeDue(now, _tokenObtainedUs.load(std::memory_order_acquire),
		                                   _tokenLifetimeUs.load(std::memory_order_acquire),
		                                   _lastMaintRefreshUs.load(std::memory_order_acquire)))
		{
			// Stamped BEFORE the wake: the floor counts from this try, however long the job takes.
			_lastMaintRefreshUs.store(now, std::memory_order_release);
			_maintRefreshInFlight.store(true, std::memory_order_release);
			if (!wakeMaint(kMaintTokenRefresh))
			{
				ESP_LOGE(TAG, "tick: no maint task for the token refresh");
				_maintRefreshInFlight.store(false, std::memory_order_release);
			}
		}
	}

	// #100: is ANY outbound slot wedged — flag set, no media, past the grace window? Such a slot's
	// makecall was accepted but never produced a participant/media; the reconcile worker frees it so
	// it stops occupying a concurrent-call slot. 15 s grace: a real outbound call yields its
	// participant upset within ~1 RTT, so a flag still set this long after makecall is a wedge.
	// #667: a leg the PBX already lists as Dialing is ringing, not wedged; it gets the longer
	// ringing grace (pd::anchorSlotLooksWedged).
	const int64_t nowUs = esp_timer_get_time();
	bool anyWedged = false;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (auto& s : _calls)
		{
			if (s.participantId.empty()) continue;
			if (pd::anchorSlotLooksWedged(s.outboundActive.load(std::memory_order_acquire),
			                              s.postLive.load(std::memory_order_acquire),
			                              s.ringing.load(std::memory_order_acquire),
			                              s.outboundActiveSetUs, nowUs))
			{
				anyWedged = true;
				break;
			}
		}
	}
	if (!anyWedged) return;
	if (_reconcileInFlight.load(std::memory_order_acquire)) return;

	// #94: floor the reconcile cadence. While a call holds the anchor TLS sockets every
	// reconcile GET fails with sock<0, and the 1 Hz tick would otherwise busy-loop those
	// failed connects — burning CPU/heap and adding to the very socket pressure that wedges
	// teardown. Re-spawn at most once per kReconcileMinIntervalUs.
	constexpr int64_t kReconcileMinIntervalUs = 5LL * 1000000; // 5 s
	const int64_t lastReconcile = _lastReconcileUs.load(std::memory_order_acquire);
	if (lastReconcile != 0 && esp_timer_get_time() - lastReconcile < kReconcileMinIntervalUs)
	{
		return;
	}
	_lastReconcileUs.store(esp_timer_get_time(), std::memory_order_release);

	// Claim the one-shot slot BEFORE the spawn so a second tick can't double-spawn the worker.
	_reconcileInFlight.store(true, std::memory_order_release);
	if (!wakeMaint(kMaintReconcile))
	{
		// Rare error path (not the hot path): release the slot, else the watchdog wedges forever.
		ESP_LOGE(TAG, "tick: no maint task for the reconcile");
		_reconcileInFlight.store(false, std::memory_order_release);
	}
}

bool TelephonyAnchorClient::wakeMaint(uint32_t job)
{
	const TaskHandle_t h = _maintHandle.load(std::memory_order_acquire);
	if (!h) return false;
	xTaskNotify(h, job, eSetBits);   // eSetBits always returns pdPASS
	return true;
}

bool TelephonyAnchorClient::wakeSweep()
{
	const TaskHandle_t h = _sweepHandle.load(std::memory_order_acquire);
	if (!h) return false;
	xTaskNotify(h, 1, eSetBits);   // eSetBits always returns pdPASS
	return true;
}

// #977: tel_sweep. One pass per wake; a wake while a pass runs stays pending and runs next (the arm slot holds the
// latest arm, so a second wake with nothing armed finds none and returns).
void TelephonyAnchorClient::sweepTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);
	for (;;)
	{
		xTaskNotifyWait(0, UINT32_MAX, nullptr, portMAX_DELAY);
		self->orphanSweepBody();
		self->unslottedDropBody();   // #949: one leg per pass, so an armed sweep waits for one attempt at most
	}
}

// #658: the persistent maintenance task. Each job's body clears its own in-flight gate and
// returns; a bit set while a body runs stays pending and runs on the next pass.
void TelephonyAnchorClient::maintTaskTrampoline(void* arg)
{
	for (;;)
	{
		uint32_t jobs = 0;
		xTaskNotifyWait(0, UINT32_MAX, &jobs, portMAX_DELAY);
		if (jobs & kMaintRestart)   restartTaskTrampoline(arg);
		if (jobs & kMaintRewarm)    rewarmTaskTrampoline(arg);
		if (jobs & kMaintReconcile) reconcileTaskTrampoline(arg);
		if (jobs & kMaintTokenRefresh) maintRefreshTaskTrampoline(arg);
	}
}

// #862 (#945): the background token refresh. Decided here, on tel_maint, with every input read now
// rather than at the tick that woke it: a restart may have run first on this task, and a stream or a
// 911/933 may have started since. A skip leaves its token_maint_skip_862 line (sampled) inside
// maintRefreshWanted(); a go fetches on the Maintenance lane, which claims its own arena without
// waiting, re-checks the pending 911/933 before any I/O and gives the fetch kSosTokenBudgetUs overall.
// No lock is held across it: mediaStreamsLive() holds a slot's getMutex for a pointer read, and
// fetchToken() copies what it needs under _mutex, releases, and only then does its I/O. The install
// goes through the same newer-issued gate as every other lane. Nothing here is on the 911/933 path:
// the pending flags are read, not written.
void TelephonyAnchorClient::maintRefreshTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);
	if (self->_running.load(std::memory_order_acquire) &&
	    self->_tokenLanes.maintRefreshWanted(esp_timer_get_time(),
	                                         self->_tokenObtainedUs.load(std::memory_order_acquire),
	                                         self->_tokenLifetimeUs.load(std::memory_order_acquire),
	                                         self->mediaStreamsLive(), self->anySosSlot()))
	{
		self->fetchToken(telephony::TokenLane::Maintenance);
	}
	// Single exit: release the one-shot slot so tick() can re-arm.
	self->_maintRefreshInFlight.store(false, std::memory_order_release);
}

// #977: the orphan sweep (decisions in SosStatusGet.hpp, host-tested by SosStatusGet_test.cpp). A 911/933's
// makecall POST reached 3CX, no participant-list read of the #349 window showed the list, and the caller was
// refused (503) as on main. 3CX may still hold a live call to the PSAP. makeCall() arms this with a few stores
// under _mutex (no I/O, no wait on anything slower than a WS handler) and a wake, so the caller's 503 is not delayed.
void TelephonyAnchorClient::armOrphanSweep(uint64_t postSeq, uint64_t armSeq, const std::string& destination)
{
	const int64_t nowUs = esp_timer_get_time();
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_orphanArm.arm(nowUs, postSeq, armSeq, destination);
	}
	_orphanHoldUntilUs.store(telephony::orphanHoldUntil(nowUs), std::memory_order_release);
	if (!wakeSweep())
	{
		// No tel_sweep task: nothing will sweep, so take the hold back.
		{
			std::lock_guard<std::mutex> lock(_mutex);
			_orphanArm.disarm();
		}
		_orphanHoldUntilUs.store(0, std::memory_order_release);
		_orphanWitness.noteNoWorker();
	}
}

// Runs on tel_sweep, after the 503 has gone. Reads the list again on the ORDINARY status lane (an empty
// destination: the sos handle's claim is a 911's own GET, and a sweep read holding it would make an
// overlapping 911's status GET fast-fail) and drops the one leg that shows.
//
//   Bound. A read STARTS only inside telephony::kOrphanSweepWindowUs of the arm, with vTaskDelay between
//   reads (no spin), and the hold lapses with it. A read in flight still runs to its HTTP timeouts and the
//   drop to performCtrl()'s own (two attempts), so the whole sweep can run to about 5 to 7 s (#379's figure
//   for a stalled drop), not 4.
//   Locks (Rule 5 review of #1040). The drop is a fresh-client POST (dropOrphanLeg): it never takes _ctrlMutex,
//   so answerCall() cannot queue behind it. The read is a fresh-client GET (fresh): it never takes _statusMutex,
//   which an inbound leg's getParticipantCaller() waits on before the handsets ring. No 911/933 status read
//   takes _statusMutex (#941). Cost: a cold TLS handshake per sweep read, at most ten, on tel_sweep.
//   Callbacks. Only a leg upserted while a makeCall was pending (_pendingSeen) is held by the hold or dropped by
//   the sweep. A PSAP callback is a participant this unit never saw in that window: it is announced at once and
//   never a drop candidate.
//   Heap. This allocates after init, unlike the 911 lane's own GET: the status GET's vector, cJSON and the
//   strings, as the reconcile watchdog's do. It is off the 911 lane, and a std::bad_alloc is a failed read.
//   Delay. It delays no call and no drop. tel_maint, which runs a restart, never waits on the sweep: the sweep has
//   its own task, takes no lock across I/O, and a restart wanted stops it between operations (sweepMayContinue).
//   An operation in flight, a getaddrinfo with no timeout included, can only hold tel_sweep itself; a later sweep
//   then waits for it (the arm and its hold lapse by time, which is the safe direction). Its own GET and POST are
//   each bounded to about kOrphanOpBudgetUs (the deadline), so tel_sweep is not held for long in the ordinary case.
void TelephonyAnchorClient::orphanSweepBody()
{
	// Take the arm. A wake whose arm an earlier pass already took finds 0 and returns.
	telephony::OrphanArmSlot::Snapshot arm;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		if (!_orphanArm.take(arm)) return;
	}
	_uncontrolledOrphan.begin(arm);   // #1102
	const uint64_t postSeq = arm.postSeq;
	const uint64_t armSeq = arm.armSeq;
	const int64_t armedUs = arm.armedUs;
	const std::string_view destDigits(arm.dest);   // a view of the snapshot: at most 15 digits, no heap
	const int64_t holdUntilUs = telephony::orphanHoldUntil(armedUs);

	// Every exit ends this sweep's hold, unless a newer arm has replaced it.
	struct HoldEnd
	{
		std::atomic<int64_t>& hold;
		int64_t               until;
		~HoldEnd() { hold.compare_exchange_strong(until, 0, std::memory_order_acq_rel); }
	} holdEnd{_orphanHoldUntilUs, holdUntilUs};

	telephony::OrphanSweepResult r;   // GaveUp, no reads, if an allocation fails below
	try
	{
		r = telephony::runOrphanSweep(
			armedUs,
			[this, postSeq, armSeq, destDigits]() -> telephony::OrphanRead {
				// The pending guards and the stranger decision are telephony::readOrphanOnce (host-tested);
				// this lends it the I/O and the client's state.
				return telephony::readOrphanOnce(
					[this]() -> telephony::OrphanRead {
						telephony::OrphanRead rd;
						// One overall deadline for this read: a restart wanted meanwhile waits at most about this.
						const int64_t deadlineUs = esp_timer_get_time() + telephony::kOrphanOpBudgetUs;
						int listStatus = 0;
						telephony::OwnLegSource source = telephony::OwnLegSource::FirstControllable;
						telephony::ListLegCounts counts;
						rd.leg = resolveOutboundLeg(std::string(), std::string(), &listStatus, &source, &counts, /*skipOurs=*/true,
									/*fresh=*/true, &rd.partyDn, &rd.partyCid, deadlineUs);
						rd.candidates = counts.candidates;
						return rd;
					},
					[this] { return _outboundPending.load(std::memory_order_acquire); },
					[this] { return _outboundPendingSinceUs.load(std::memory_order_acquire); },
					[this, postSeq, armSeq](const std::string& leg) {
						std::lock_guard<std::mutex> lock(_mutex);
						return _pendingSeen.seenIn(leg, postSeq, armSeq);
					},
					destDigits);
			},
			[] { return esp_timer_get_time(); },
			// Starts no operation once a restart is wanted (a WS drop with a stale token, and makeCall refuses 911s
			// until it is done). The restart does not wait for an operation in flight: it runs on tel_maint, and this
			// sweep on tel_sweep.
			[this] {
				return telephony::sweepMayContinue(_running.load(std::memory_order_acquire),
				                                   _restartRequested.load(std::memory_order_acquire));
			},
			[] { vTaskDelay(pdMS_TO_TICKS(telephony::kOrphanSweepPollMs)); },
			[this, postSeq, holdUntilUs](const std::string& leg) {
				// Ours before the drop goes out and before the hold ends: 3CX repeats the orphan's upsert while
				// the drop is in flight, and with no hold it would be announced as an inbound call.
				{
					std::lock_guard<std::mutex> lock(_mutex);
					_ownLegs.noteNamed(leg, esp_timer_get_time(), postSeq);
				}
				int64_t until = holdUntilUs;
				_orphanHoldUntilUs.compare_exchange_strong(until, 0, std::memory_order_acq_rel);
			},
			[this](const std::string& leg) {
				try
				{
					return dropOrphanLeg(leg);
				}
				catch (const std::bad_alloc&)
				{
					return false;
				}
			},
			// Nothing upserted in the window: nothing the sweep may drop, so no read and no handshake for nothing.
			[this, postSeq, armSeq] {
				std::lock_guard<std::mutex> lock(_mutex);
				return _pendingSeen.anyIn(postSeq, armSeq);
			},
			// A 911/933 that succeeded with no own leg, ever: its live leg may be any listed leg.
			[this] {
				return _unslottedEmergency.recorded();
			});
	}
	catch (const std::bad_alloc&)
	{
		ESP_LOGE(TAG, "orphan sweep: out of memory, ended (#977)");
	}

	r.end = _uncontrolledOrphan.endFor(r.end);   // #1102: a leg was listed after all, one we may not drop
	_orphanWitness.noteEnd(r.end);
	if (r.end == telephony::OrphanSweepEnd::Dropped)
	{
		ESP_LOGI(TAG, "orphan sweep: dropped leg %s after %d read(s) (#977)", r.leg.c_str(), r.reads);
	}
	else if (r.end == telephony::OrphanSweepEnd::DropFailed || r.end == telephony::OrphanSweepEnd::Ambiguous)
	{
		ESP_LOGE(TAG, "orphan sweep: ended after %d read(s) without dropping (drop failed or more than one candidate), "
			"leg '%s': a call may still be on 3CX (#977)", r.reads, r.leg.c_str());
	}
	else if (r.end == telephony::OrphanSweepEnd::NotControllable)
	{
		ESP_LOGE(TAG, "orphan sweep: ended after %d read(s), not dropped: leg %s, not under our direct control, may be the one "
			"the refused 911/933 left on 3CX, or a live 911: check it against the live calls before ending it (#1102)", r.reads, _uncontrolledOrphan.leg());
	}
	else
	{
		ESP_LOGW(TAG, "orphan sweep: ended after %d read(s), nothing dropped (gave up, stopping, too late or no leg "
			"upserted in the window): a call may still be on 3CX (#977)", r.reads);
	}
}

// One-shot worker: if _outboundActive has been stuck past the grace window, ask Telephony what is
// actually on the DN and clear the flag ONLY on definitive evidence the DN is empty. Off-SIP so
// the blocking GET is safe here.
void TelephonyAnchorClient::reconcileTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);

	std::string url;
	{
		std::lock_guard<std::mutex> lock(self->_mutex);
		url = self->_baseUrl + "/callcontrol/" + self->_sourceDn + "/participants";
	}

	ESP_LOGI(TAG, "reconcile watchdog: checking live participants on DN %s", self->_sourceDn.c_str());

	std::string body;
	int status = 0;
	const bool ok = self->httpGetBody(url, body, &status);

	// Only DEFINITIVE evidence — a clean 200 — acts. #100: build the set of legs the PBX currently
	// knows on our DN; any outbound-wedged slot (flag set, no media) whose own leg is ABSENT from
	// that set never materialized, so tear it down to reclaim the slot. A failed/timed-out/non-200
	// GET is "no evidence" and must NOT free anything (a transient failure must never become a false
	// all-clear that drops a real call).
	if (ok && status == 200)
	{
		std::vector<std::string> liveIds;
		cJSON* root = cJSON_Parse(body.c_str());
		if (root)
		{
			CJsonDeleter deleter{root};
			if (cJSON_IsArray(root))
			{
				cJSON* elem = nullptr;
				cJSON_ArrayForEach(elem, root)
				{
					std::string id = legIdOf(elem);
					if (!id.empty()) liveIds.push_back(id);
				}
			}
		}
		// Snapshot the wedged slots' own legs under the lock, then tear each absent one down (we
		// can't hold _mutex across stopMediaStreams). Bounded by the slot count — no heap on the path.
		std::string wedged[POCKETDIAL_MAX_ANCHOR_CALLS];
		int nWedged = 0;
		{
			std::lock_guard<std::mutex> lock(self->_mutex);
			for (auto& s : self->_calls)
			{
				if (s.participantId.empty()) continue;
				if (!s.outboundActive.load(std::memory_order_acquire)) continue;
				if (s.postLive.load(std::memory_order_acquire)) continue;
				bool live = false;
				for (const auto& id : liveIds) if (id == s.participantId) { live = true; break; }
				if (!live && nWedged < POCKETDIAL_MAX_ANCHOR_CALLS) wedged[nWedged++] = s.participantId;
			}
		}
		for (int i = 0; i < nWedged; ++i)
		{
			ESP_LOGI(TAG, "reconcile watchdog: leg %s absent from DN — tearing down wedged slot", wedged[i].c_str());
			self->stopMediaStreams(wedged[i]);   // frees the slot (clears outboundActive + sigPart)
		}
	}
	else
	{
		ESP_LOGW(TAG, "reconcile watchdog: GET inconclusive (ok=%d status=%d) — slots unchanged",
		         ok ? 1 : 0, status);
	}

	// Single exit: clear the one-shot slot so tick() can re-arm.
	self->_reconcileInFlight.store(false, std::memory_order_release);
}

// #107: run on tel_maint (#658) when tick() sees the anchor idle. Reopens the persistent
// POST handle so its cached TLS session RESUMES (abbreviated handshake) and Telephony issues a
// fresh ticket — extending validity so the next real call's /stream open also resumes. Runs
// off the SIP task because the open/close blocks on TLS I/O.
void TelephonyAnchorClient::rewarmTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);
	self->rewarmPostSession();
	// Single exit: release the one-shot slot so tick() can re-arm.
	self->_rewarmInFlight.store(false, std::memory_order_release);
}

void TelephonyAnchorClient::rewarmPostSession()
{
	std::string baseUrl, sourceDn, bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		baseUrl      = _baseUrl;
		sourceDn     = _sourceDn;
		bearerHeader = _bearerHeader;
	}
	if (baseUrl.empty())
	{
		return;   // unprovisioned / loopback — nothing to warm
	}

	// Benign same-host target: we only need the TLS handshake (which resumes the cached session);
	// the HTTP status is irrelevant. Kept as POST so startMediaStreams reuses the handle unchanged
	// (it re-points the URL to the call's /stream on the next call).
	const std::string url = baseUrl + "/callcontrol/" + sourceDn + "/participants";

	// #100: warm each slot's persistent POST session so even a CONCURRENT first-call burst resumes
	// its TLS instead of paying the S3's ~1s cold ECDHE. Slot 0 is primed even when cold (the
	// first idle→call path, as the single-call anchor always did); higher slots are only REFRESHED
	// if they already hold a resumable session — we don't preemptively burn cold handshakes on
	// slots a burst may never reach. Each slot is independent under its own postMutex; skip any with
	// a live audio stream (never disturb a call). Sequential — runs off the SIP task at idle.
	for (size_t i = 0; i < POCKETDIAL_MAX_ANCHOR_CALLS; ++i)
	{
		CallSlot& slot = _calls[i];
		std::lock_guard<std::mutex> postLock(slot.postMutex);
		if (slot.postLive.load(std::memory_order_acquire)) continue;   // call in progress on this slot
		if (slot.postClient == nullptr && i != 0) continue;            // don't cold-prime higher slots

		if (slot.postClient == nullptr)
		{
			// No handle yet (no call since boot): this open is a COLD handshake, but it primes the
			// session so the first real call resumes.
			slot.postClient = makeAuthedClient(url, HTTP_METHOD_POST, 1024, bearerHeader);
			if (!slot.postClient)
			{
				ESP_LOGW(TAG, "rewarm: failed to create POST client (slot %d)", (int)i);
				continue;
			}
		}
		else
		{
			esp_http_client_set_url(slot.postClient, url.c_str());
			if (!bearerHeader.empty())
			{
				esp_http_client_set_header(slot.postClient, "Authorization", bearerHeader.c_str());
			}
		}

		const int64_t t0 = esp_timer_get_time();
		esp_err_t err = esp_http_client_open(slot.postClient, 0);   // 0-length body: handshake only
		if (err != ESP_OK)
		{
			// Stale warm handle (server reaped the connection) or a cold failure: drop it so the
			// next heartbeat — or the next real call's retry path — rebuilds from clean.
			ESP_LOGW(TAG, "rewarm: POST open failed (%s, slot %d) — dropping handle", esp_err_to_name(err), (int)i);
			esp_http_client_cleanup(slot.postClient);
			slot.postClient = nullptr;
			continue;
		}
		// Drain headers + body so the connection is clean for the next reuse, then CLOSE but KEEP
		// the handle (its cached TLS session is the whole point). Do NOT touch postLive or the
		// call-path handshake telemetry — this is maintenance, not a call.
		(void)esp_http_client_fetch_headers(slot.postClient);
		const int status = esp_http_client_get_status_code(slot.postClient);
		char drain[256];
		while (esp_http_client_read(slot.postClient, drain, sizeof(drain)) > 0) { /* discard */ }
		esp_http_client_close(slot.postClient);

		const int64_t ms = (esp_timer_get_time() - t0) / 1000;
		ESP_LOGI(TAG, "rewarm: slot %d POST TLS session refreshed in %lld ms (status %d) -> %s",
		         (int)i, (long long)ms, status, (ms > 400) ? "FULL (was cold)" : "resumed");
	}
}

// #100: cold-prime EVERY slot's GET *and* POST TLS session after connect, so a cold-start concurrent
// burst RESUMES each per-call open instead of paying the S3's ~1s software ECDHE per stream. We only
// need the TLS HANDSHAKE to complete (the HTTP status is irrelevant) — afterwards CLOSE but KEEP each
// handle so its cached session resumes on the real call. Sequential + off the SIP task (16 cold
// handshakes ≈ ~16 s at idle); spawned once from start().
void TelephonyAnchorClient::prewarmTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);
	self->prewarmAllSlots();
	pd::deleteTask(nullptr);
}

void TelephonyAnchorClient::prewarmAllSlots()
{
	std::string baseUrl, sourceDn, bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		baseUrl      = _baseUrl;
		sourceDn     = _sourceDn;
		bearerHeader = _bearerHeader;
	}
	if (baseUrl.empty()) return;   // unprovisioned / loopback
	// Benign same-host target: only the handshake matters (GET → participant list 200; POST → 405).
	const std::string url = baseUrl + "/callcontrol/" + sourceDn + "/participants";

	auto warmHandle = [&](esp_http_client_handle_t& h, esp_http_client_method_t method) -> bool {
		if (!_running.load(std::memory_order_acquire)) return false;
		if (!h) h = makeAuthedClient(url, method, 1024, bearerHeader);
		if (!h) return false;
		const int64_t t0 = esp_timer_get_time();
		if (esp_http_client_open(h, 0) != ESP_OK)
		{
			esp_http_client_cleanup(h); h = nullptr; return false;
		}
		(void)esp_http_client_fetch_headers(h);
		char d[256];
		while (esp_http_client_read(h, d, sizeof(d)) > 0) { /* discard */ }
		esp_http_client_close(h);   // KEEP the handle + its now-cached session
		const int64_t ms = (esp_timer_get_time() - t0) / 1000;
		ESP_LOGI(TAG, "prewarm: TLS session primed in %lld ms (%s)", (long long)ms, (ms > 400) ? "cold" : "resumed");
		return true;
	};

	int warmed = 0;
	for (auto& slot : _calls)
	{
		if (!_running.load(std::memory_order_acquire)) break;
		// Never disturb a slot that's mid-call (a real call grabbed it during prewarm).
		bool busy = false;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			busy = !slot.participantId.empty();
		}
		if (busy) continue;

		// POST only: the POST handle resumes via HTTP keep-alive across calls (clean close). The GET
		// stream can't be kept warm the same way — its fast teardown shut​down()s the socket to
		// unblock the long-poll read, which kills the keep-alive connection, so a per-call GET open
		// pays a fresh handshake regardless. Warming it here would just leak the handle (runRxLoop
		// creates a fresh GET client). Warming GET needs a timeout-based rx teardown (follow-up).
		{
			std::lock_guard<std::mutex> pl(slot.postMutex);
			if (!slot.postLive.load(std::memory_order_acquire) && warmHandle(slot.postClient, HTTP_METHOD_POST)) ++warmed;
		}
	}
	ESP_LOGI(TAG, "prewarm: %d/%d slots' POST TLS sessions primed (resumable)", warmed, POCKETDIAL_MAX_ANCHOR_CALLS);
}

// Issue #65 (L-1): run on tel_maint (#658); reclaims leaked GET sockets by cycling the
// whole anchor. stop() tears down the WS + control + media clients and frees every
// socket it still OWNS; a detached rx task's socket (#553) is its own to close, but a
// full stop()/start() drops the anchor's live socket footprint to
// zero and rebuilds it clean, so the pool recovers headroom. Runs off the SIP task
// because stop()/start() block on TLS teardown/handshake.
void TelephonyAnchorClient::restartTaskTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);

	ESP_LOGW(TAG, "anchor restart: reclaiming socket pool after %d detached rx task(s)",
	         self->_leakedGetClients.load(std::memory_order_relaxed));

	// Clear the request BEFORE the cycle so a leak that happens during/after the
	// restart re-arms the watchdog instead of being swallowed.
	self->_restartRequested.store(false, std::memory_order_release);

	// stop() nulls _eventCb/_audioCb (they are installed once at boot by the engine
	// wiring and never re-installed by start()). Snapshot them under _mutex and
	// re-register after stop() so the reconnected anchor still delivers Incoming events
	// and inbound audio — otherwise the restart would leave the anchor deaf.
	EventCallback   savedEventCb;
	AudioRxCallback savedAudioCb;
	{
		std::lock_guard<std::mutex> lock(self->_mutex);
		savedEventCb = self->_eventCb;
		savedAudioCb = self->_audioCb;
	}

	self->stop();
	// Reset the leak tally: stop() has released everything the anchor owned, so the
	// previously-leaked handles are the OS's problem now and the fresh session starts
	// from a clean count. (A still-poisoned mutex would re-leak and re-trip the gate.)
	self->_leakedGetClients.store(0, std::memory_order_release);
	{
		std::lock_guard<std::mutex> lock(self->_mutex);
		for (auto& s : self->_calls) s.rxDetached = false;   // #608: matches the reset count
	}

	// Re-install the callbacks before start() so the new WS session is wired up.
	self->setEventCallback(savedEventCb);
	self->registerAudioRxCallback(savedAudioCb);

	if (!self->start())
	{
		ESP_LOGE(TAG, "anchor restart: start() failed, it will be tried again");
	}
	else
	{
		ESP_LOGI(TAG, "anchor restart: complete, socket pool reclaimed");
	}

	// Clear the in-flight gate LAST so tick() can spawn a future restart if needed.
	self->_restartInFlight.store(false, std::memory_order_release);
}

esp_http_client_handle_t TelephonyAnchorClient::makeAuthedClient(const char* url, esp_http_client_method_t method, int txBufSize, const std::string& token,
                                                              http_event_handle_cb onEvent, void* eventUser)
{
	esp_http_client_config_t config = {};
	config.url = url;
	config.event_handler = onEvent;
	config.user_data = eventUser;
	config.method = method;
	config.crt_bundle_attach = esp_crt_bundle_attach;
	config.buffer_size = 4096;
	config.buffer_size_tx = txBufSize;
	config.timeout_ms = 2000; // 2 seconds timeout to bound blocking calls
	// #93 — TLS session resumption + warm connection reuse. The ESP32-S3 has NO ECC
	// accelerator (SOC_ECC_SUPPORTED is unset), so the ECDHE in every full TLS handshake
	// is software-bound (~0.5-1 s) and cannot be sped up in hardware. The only lever is to
	// AVOID the full handshake: keep_alive_enable holds the TCP+TLS connection open for
	// reuse, and save_client_session caches the TLS session ticket so a reconnect resumes
	// (abbreviated handshake, ~1 RTT) instead of re-doing the ECDHE. The control handle
	// closes its connection after each request but keeps the ticket (#884), so the first
	// dropCall/answerCall after warmCtrlConnection() resumes; makeCall uses a fresh client and does not.
	// Requires CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS + CONFIG_MBEDTLS_CLIENT_SSL_SESSION_TICKETS.
	config.keep_alive_enable  = true;
	config.save_client_session = true;

	// #1162: the 4096 B receive buffer comes from PSRAM, not internal DRAM (see psram::MallocScope).
	// The scope ends before the client is used, so nothing but the allocations of init is moved.
	esp_http_client_handle_t client = nullptr;
	{
		psram::MallocScope psramBuffers;
		client = esp_http_client_init(&config);
	}
	if (!client)
	{
		return nullptr;
	}

	if (!token.empty())
	{
		// #465: if token is already pre-formatted as "Bearer ...", pass directly; otherwise format
		if (token.rfind("Bearer ", 0) == 0)
		{
			esp_http_client_set_header(client, "Authorization", token.c_str());
		}
		else
		{
			std::string authHeader = "Bearer " + token;
			esp_http_client_set_header(client, "Authorization", authHeader.c_str());
		}
	}

	return client;
}

bool TelephonyAnchorClient::performAuthedRequest(esp_http_client_handle_t client, int* statusCodeOut)
{
	esp_err_t err = esp_http_client_perform(client);
	int status = -1;
	if (err == ESP_OK)
	{
		status = esp_http_client_get_status_code(client);
		if (statusCodeOut)
		{
			*statusCodeOut = status;
		}
		return (status >= 200 && status < 300);
	}
	else
	{
		ESP_LOGE(TAG, "HTTP perform failed: %s", esp_err_to_name(err));
		if (statusCodeOut)
		{
			*statusCodeOut = -1;
		}
		return false;
	}
}

// #884 witness: esp_http_client dispatches HTTP_EVENT_ON_CONNECTED once perform() has opened the
// socket and finished the TLS handshake, so a request that never gets it rode an open socket.
// No allocation, no lock: it runs inside perform(), under performCtrl's _ctrlMutex.
static esp_err_t ctrlConnectedHook(esp_http_client_event_t* evt)
{
	if (evt->event_id == HTTP_EVENT_ON_CONNECTED && evt->user_data)
	{
		*static_cast<bool*>(evt->user_data) = true;
	}
	return ESP_OK;
}

bool TelephonyAnchorClient::performCtrl(const std::string& url, const char* contentType, const std::string& body, int* statusCodeOut)
{
	std::string token;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		token = _bearerHeader;
	}

	std::lock_guard<std::mutex> ctrlLock(_ctrlMutex);

	// Two attempts: attempt 0 reopens the cleanly closed kept handle with TLS session ticket
	// resumption (expected ~100-150 ms, unmeasured: the witness line below records it); if an
	// unexpected transport failure occurs, attempt 1 cleans up and rebuilds fresh (cold handshake).
	for (int attempt = 0; attempt < 2; ++attempt)
	{
		bool freshHandle = false;
		if (!_ctrlClient)
		{
			freshHandle = true;
			_ctrlClient = makeAuthedClient(url, HTTP_METHOD_POST, 1024, token, ctrlConnectedHook, &_ctrlConnected);
			if (!_ctrlClient)
			{
				return false;
			}
		}
		else
		{
			esp_http_client_set_url(_ctrlClient, url.c_str());
			esp_http_client_set_method(_ctrlClient, HTTP_METHOD_POST);
			// Token may have rotated since the handle was created.
			if (!token.empty())
			{
				esp_http_client_set_header(_ctrlClient, "Authorization", token.c_str());
			}
		}

		if (contentType)
		{
			esp_http_client_set_header(_ctrlClient, "Content-Type", contentType);
		}
		esp_http_client_set_post_field(_ctrlClient, body.c_str(), body.length());

		_ctrlConnected = false;
		const int64_t t0 = esp_timer_get_time();
		esp_err_t err = esp_http_client_perform(_ctrlClient);
		const int64_t ms = (esp_timer_get_time() - t0) / 1000;
		// reused: no connect event (rode an open socket). Otherwise a connect: a fresh handle holds
		// no ticket, so it is cold; a kept handle is "resumed" when it connected in <= 400 ms (the
		// repo's resumed-vs-full cut, as in rewarmPostSession) and "cold" above it (ticket refused).
		const char* how = !_ctrlConnected ? "reused" : (freshHandle || ms > 400) ? "cold" : "resumed";
		if (err == ESP_OK)
		{
			int status = esp_http_client_get_status_code(_ctrlClient);
			if (statusCodeOut)
			{
				*statusCodeOut = status;
			}
			// One witness line per control request, esp_log so syslog carries it (#884).
			ESP_LOGI(TAG, "ctrl request: attempt %d %s in %lld ms (#884)", attempt, how, (long long)ms);
			// #884: close (not cleanup) the transport connection so an idle period does not
			// leave a dead TCP socket that fails the next perform() on WRITE_DATA and discards
			// the cached TLS session ticket. The handle and session ticket stay warm for resumption.
			esp_http_client_close(_ctrlClient);
			return (status >= 200 && status < 300);
		}

		ESP_LOGW(TAG, "Control request failed (%s) on attempt %d after %lld ms, %s%s", esp_err_to_name(err),
		         attempt, (long long)ms, _ctrlConnected ? "after connecting" : "before any connect (reused socket or connect failed)",
		         attempt == 0 ? " — rebuilding the handle" : "");
		esp_http_client_cleanup(_ctrlClient);
		_ctrlClient = nullptr;
	}

	if (statusCodeOut)
	{
		*statusCodeOut = -1;
	}
	return false;
}

void TelephonyAnchorClient::warmCtrlConnection()
{
	// Establish the control-plane TLS session ahead of the first command (dropCall or
	// answerCall) so it doesn't pay a cold handshake mid-call. A POST to the DN
	// root is a no-op command-wise (Telephony answers 4xx) but completes the TLS setup
	// and primes the session ticket for resumption.
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn;
	}
	int status = 0;
	performCtrl(url, nullptr, "", &status);
	ESP_LOGI(TAG, "Control connection pre-warmed (HTTP %d)", status);
}

void TelephonyAnchorClient::warmStatusConnection()
{
	// Prime the persistent status-GET session (getLegStatus/reconcileParticipantId/
	// getParticipantCaller/resolveDevice all share it) ahead of the first real call, same
	// rationale as warmCtrlConnection: pay the cold ECDHE at boot, not mid-call.
	std::string url;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		url = _baseUrl + "/callcontrol/" + _sourceDn + "/participants";
	}
	std::string body;
	int status = 0;
	httpGetBody(url, body, &status);
	ESP_LOGI(TAG, "Status connection pre-warmed (HTTP %d)", status);

	// #941: the 911/933 lane's own handle, built here (init) rather than on the first emergency
	// call, so that call resumes a warm session instead of paying a cold ECDHE.
	status = 0;
	httpGetBody(url, body, &status, /*sosLane=*/true, /*warm=*/true);
	ESP_LOGI(TAG, "Sos status connection pre-warmed (HTTP %d)", status);
}

void TelephonyAnchorClient::closeCtrlClient()
{
	std::lock_guard<std::mutex> ctrlLock(_ctrlMutex);
	if (_ctrlClient)
	{
		esp_http_client_cleanup(_ctrlClient);
		_ctrlClient = nullptr;
	}
}

void TelephonyAnchorClient::closeStatusClient()
{
	std::lock_guard<std::mutex> statusLock(_statusMutex);
	if (_statusClient)
	{
		esp_http_client_cleanup(_statusClient);
		_statusClient = nullptr;
	}
}

void TelephonyAnchorClient::closeSosStatusClient()
{
	// #948: waits at most telephony::kSosClaimBoundUs (8 ms) for an in-flight 911 GET, not as long
	// as it takes. If the claim is not won the handle and arena are left to that GET: they stay
	// owned by this client, the next start()'s warm GET reuses them and the next close that wins
	// the claim frees them. The witness line records it (capped per boot).
	telephony::closeWithinBound(
		_sosStatusBusy, kSosTickUs, sosNowUs, sosPause,
		[this] {
			if (_sosStatusClient)
			{
				esp_http_client_cleanup(_sosStatusClient);
				_sosStatusClient = nullptr;
			}
			_sosBody.release();
		},
		_sosWitness);
}

void TelephonyAnchorClient::closePostClient()
{
	// Free EVERY slot's persistent warm POST handle (and any surviving GET handle). stopMediaStreams
	// keeps the warm POST alive between calls for TLS resumption; only a full anchor teardown frees
	// it. #100: iterate all slots.
	for (auto& slot : _calls)
	{
		{
			std::lock_guard<std::mutex> postLock(slot.postMutex);
			if (slot.postClient)
			{
				if (slot.postLive.load(std::memory_order_acquire))
				{
					esp_http_client_close(slot.postClient);
				}
				esp_http_client_cleanup(slot.postClient);
				slot.postClient = nullptr;
				slot.postLive.store(false, std::memory_order_release);
			}
		}
		{
			std::lock_guard<std::mutex> getLock(slot.getMutex);
			if (slot.getClient)
			{
				esp_http_client_close(slot.getClient);
				esp_http_client_cleanup(slot.getClient);
				slot.getClient = nullptr;
			}
		}
	}
}

void TelephonyAnchorClient::stopAllMediaStreams()
{
	// Snapshot the active participant ids under _mutex, then stop each one (stopMediaStreams takes
	// _mutex itself, so we can't hold it across the calls). Used by shutdown and the WS-disconnect
	// handler. The snapshot is fixed storage (#862): an id up to kParticipantIdBytes takes no heap,
	// and one slot per id, so it can never run out.
	telephony::IdSnapshot<POCKETDIAL_MAX_ANCHOR_CALLS, telephony::kParticipantIdBytes> ids;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		for (auto& s : _calls)
		{
			if (!s.participantId.empty()) ids.add(s.participantId);
		}
	}
	for (std::size_t i = 0; i < ids.size(); ++i)
	{
		stopMediaStreams(ids.at(i));
	}
}

bool TelephonyAnchorClient::readJsonStringField(esp_http_client_handle_t client,
                                                telephony::TokenLanes::Lease& lease,
                                                std::string_view field, std::string_view& out,
                                                int64_t deadlineUs)
{
	// The body goes straight into the claimed arena (#862): no vector, no spill, no lock held,
	// and no 512-byte stack buffer to copy through. A body that does not fit, a failed read or
	// a timeout is an error and leaves the arena empty (telephony::BodyArena); this returns
	// false and fetchToken() keeps the token it has. The scan below needs the whole body.
	static_assert(-ESP_ERR_HTTP_EAGAIN == telephony::kHttpReadTimedOut,
	              "esp_http_client_read()'s timeout code moved: update telephony::kHttpReadTimedOut");
	// A fetch with an overall budget (911/933, background refresh) shares what is left of it with the
	// body: the body gets the smaller of its own budget and that, and each read is armed with what is
	// left of it.
	int64_t bodyBudgetUs = telephony::kTokenBodyBudgetUs;
	if (deadlineUs != 0)
	{
		const int64_t leftUs = deadlineUs - esp_timer_get_time();
		if (leftUs <= 0)
		{
			ESP_LOGE(TAG, "Token response not read: the fetch's overall budget is spent");
			return false;
		}
		if (leftUs < bodyBudgetUs) bodyBudgetUs = leftUs;
	}
	const telephony::BodyStatus st = lease.collect(
	    [client, deadlineUs](char* dst, std::size_t room) -> int {
		    if (!armTokenOpTimeout(client, deadlineUs)) return telephony::kHttpReadTimedOut;
		    const int n = esp_http_client_read(client, dst, static_cast<int>(room));
		    // The answer is mapped in telephony::httpReadResult (host-tested): a 0 ends the body
		    // only if the response says it is whole. Cut short, it is an error, never a shorter token.
		    return telephony::httpReadResult(n, n != 0 || esp_http_client_is_complete_data_received(client));
	    },
	    [] { return static_cast<std::int64_t>(esp_timer_get_time()); },
	    bodyBudgetUs);
	if (st != telephony::BodyStatus::Ok)
	{
		ESP_LOGE(TAG, "Token response not read: %s (arena %u bytes)", telephony::bodyStatusName(st),
		         static_cast<unsigned>(telephony::kTokenBodyBytes));
		return false;
	}
	if (!telephony::jsonStringField(lease.data(), lease.size(), field, out))
	{
		ESP_LOGE(TAG, "Token response (%u bytes) has no usable \"%.*s\" string",
		         static_cast<unsigned>(lease.size()), static_cast<int>(field.size()), field.data());
		return false;
	}
	return true;
}

void TelephonyAnchorClient::wsEventTrampoline(void* handlerArgs, esp_event_base_t /*base*/,
                                           int32_t eventId, void* eventData)
{
	auto* self = static_cast<TelephonyAnchorClient*>(handlerArgs);
	self->handleWsEvent(eventId, eventData);
}

// ── #43: WS event worker pool ────────────────────────────────────────────────
bool TelephonyAnchorClient::startWsWorkers()
{
	if (_wsWorkQueue) return true;   // idempotent (restart path reuses)
	if (!_wsWorkerDoneSem)
	{
		_wsWorkerDoneSem = xSemaphoreCreateCounting(kWsWorkers, 0);
		if (!_wsWorkerDoneSem) { ESP_LOGE(TAG, "startWsWorkers: sem create failed"); return false; }
	}
	_wsWorkQueue = xQueueCreate(kWsQueueDepth, sizeof(WsWorkItem*));
	if (!_wsWorkQueue)
	{
		ESP_LOGE(TAG, "startWsWorkers: xQueueCreate failed");
		return false;
	}
	_wsWorkersRun.store(true, std::memory_order_release);
	for (int i = 0; i < kWsWorkers; ++i)
	{
		// 12288 stack: the worker runs getLegStatus()+startMediaStreams() — the same blocking
		// TLS HTTP the WS task used to carry. Unpinned so the scheduler keeps it off the SIP core.
		// #100: stack in PSRAM (WithCaps) — with kWsWorkers>1 for concurrent setup, N*12 KB would
		// otherwise eat internal RAM. TLS I/O only (no flash writes) → PSRAM-safe; self-deletes WithCaps.
		if (pd::createTaskPreferPsram(&TelephonyAnchorClient::wsWorkerTrampoline, "tel_wsw", 12288, this, 4,
		                &_wsWorkerHandles[i]) != pdPASS)
		{
			ESP_LOGE(TAG, "startWsWorkers: xTaskCreate worker %d failed (heap?)", i);
			_wsWorkerHandles[i] = nullptr;
			// Worker won't run -> never gives the done-sem; pre-give so stopWsWorkers()'s
			// per-worker join doesn't block on a worker that never started.
			xSemaphoreGive(_wsWorkerDoneSem);
		}
	}
	return true;
}

void TelephonyAnchorClient::stopWsWorkers()
{
	if (!_wsWorkQueue) return;
	_wsWorkersRun.store(false, std::memory_order_release);
	// Wake each worker with a nullptr sentinel so it leaves xQueueReceive and self-deletes.
	for (int i = 0; i < kWsWorkers; ++i)
	{
		WsWorkItem* sentinel = nullptr;
		xQueueSend(_wsWorkQueue, &sentinel, 0);
	}
	// Wait for EVERY worker to signal done (it gives the sem only after it has left
	// runWsWorker()/xQueueReceive), so vQueueDelete() below can't race a blocked receive.
	// 8 s/worker is generous — a worker's longest unit is getLegStatus()/startMediaStreams()
	// (bounded HTTP timeouts). On the failure-to-spawn path the sem was pre-given.
	for (int i = 0; i < kWsWorkers; ++i)
	{
		if (_wsWorkerDoneSem) xSemaphoreTake(_wsWorkerDoneSem, pdMS_TO_TICKS(8000));
	}
	// Drain leftover queued items so they don't leak.
	WsWorkItem* leftover = nullptr;
	while (xQueueReceive(_wsWorkQueue, &leftover, 0) == pdTRUE) delete leftover;
	vQueueDelete(_wsWorkQueue);
	_wsWorkQueue = nullptr;
	for (int i = 0; i < kWsWorkers; ++i) _wsWorkerHandles[i] = nullptr;
}

bool TelephonyAnchorClient::enqueueWsWork(WsWorkItem* item)
{
	if (!item) return false;
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #888 ws_upsert: a synthetic participant is never queued as an inbound call (the worker would announce
	// it); refusing it here is also how case 1 reaches handleWsEvent()'s "work item not queued" branch.
	if (pd::benchprobe::wsProbeRefusesEnqueue(item->partId, item->controlLeg))
	{
		delete item;
		return false;
	}
#endif
	if (!_wsWorkQueue || xQueueSend(_wsWorkQueue, &item, 0) != pdTRUE)
	{
		// Queue not ready or full — drop it (Telephony repeats the upset every ~750 ms). No leak.
		delete item;
		return false;
	}
	return true;
}

void TelephonyAnchorClient::recheckUnansweredCalls()
{
	std::string legs[POCKETDIAL_MAX_ANCHOR_CALLS];
	std::size_t claimed = 0;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		claimed = telephony::claimUnansweredOutbound(_calls, legs);
	}
	for (std::size_t i = 0; i < claimed; ++i)
	{
		// placement new(nothrow) returns an initialized pointer; cppcheck misparses it.
		// cppcheck-suppress legacyUninitvar
		auto* item = new (std::nothrow) WsWorkItem{};
		if (item)
		{
			item->kind       = WsWork::Upset;
			item->controlLeg = legs[i];
			item->partId     = legs[i];
		}
		if (enqueueWsWork(item))   // frees the item when it is not queued
		{
			ESP_LOGI(TAG, "Control channel is back: re-checking unanswered leg %s (#1035)", legs[i].c_str());
			continue;
		}
		ESP_LOGE(TAG, "Control channel is back: re-check of unanswered leg %s not queued (#1035)", legs[i].c_str());
		std::lock_guard<std::mutex> lock(_mutex);
		if (CallSlot* s = slotForLocked(legs[i]))
		{
			s->upsetInFlight.store(false, std::memory_order_release);
			s->upsetPending.store(false, std::memory_order_release);
		}
	}
}

void TelephonyAnchorClient::wsWorkerTrampoline(void* arg)
{
	auto* self = static_cast<TelephonyAnchorClient*>(arg);
	self->runWsWorker();
	if (self->_wsWorkerDoneSem) xSemaphoreGive(self->_wsWorkerDoneSem);   // released BEFORE delete
	pd::deleteTask(nullptr);   // #100: created WithCaps(PSRAM) — reclaim the PSRAM stack/TCB
}

void TelephonyAnchorClient::runWsWorker()
{
	// Capture the queue locally: stopWsWorkers() nulls the _wsWorkQueue member, but only
	// AFTER it has joined us via the done-sem, so the handle stays valid for our lifetime.
	QueueHandle_t q = _wsWorkQueue;
	if (!q) return;
	for (;;)
	{
		WsWorkItem* item = nullptr;
		if (xQueueReceive(q, &item, portMAX_DELAY) != pdTRUE) continue;
		if (!item)   // nullptr sentinel from stopWsWorkers()
		{
			if (!_wsWorkersRun.load(std::memory_order_acquire)) return;
			continue;
		}
		if (_wsWorkersRun.load(std::memory_order_acquire)) processWsWork(*item);
		delete item;
	}
}

// #949: the number of a call that was announced without one. The engine keeps it for the call record and *69:
// a PSAP callback nobody answered must leave a number to ring back.
__attribute__((noinline))
void TelephonyAnchorClient::reportCallerAfterRing(const std::string& leg, const std::string& caller, const EventCallback& evCb)
{
	if (caller.empty())
	{
		ESP_LOGW(TAG, "Inbound %s: no caller number to be had after the ring (#949)", leg.c_str());
		return;
	}
	if (evCb)
	{
		CallEvent ev{CallEvent::CallerLearned, leg, "", caller};
		evCb(ev);
	}
}

// A ringing 911/933 leg 3CX had listed is off its list for good and its Remove never came (the control socket was
// down, #1035). Do what the Remove would have: free the slot and tell the engine, which answers the caller 503 and
// reports NOT ROUTED (#880), so the caller can dial again instead of hearing ringback for a dead call.
__attribute__((noinline))
void TelephonyAnchorClient::endVanishedLeg(const std::string& leg, const EventCallback& evCb)
{
	ESP_LOGE(TAG, "911/933 leg %s is no longer listed by 3CX and its Remove never came: ending the call (#1035)", leg.c_str());
	stopMediaStreams(leg);
	if (evCb)
	{
		CallEvent ev{CallEvent::Dropped, leg, "", ""};
		evCb(ev);
	}
}

// The blocking body, lifted verbatim from the old inline handler so behaviour is unchanged —
// only the EXECUTION CONTEXT moved off the WS event task (#43).
void TelephonyAnchorClient::processWsWork(const WsWorkItem& w)
{
	if (!_running.load(std::memory_order_acquire)) return;   // bail during teardown

	EventCallback evCb;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		evCb = _eventCb;
	}

	if (w.kind == WsWork::Remove)
	{
		// #100: map the removed participant to a slot. Telephony may name our own leg or the far leg
		// recorded at Answered; telephony::removeTargetSlot() matches either exactly. #1097: a Remove
		// that names no slot ends no call -- no fallback to the sole active call, which can be a live
		// 911/933 or a PSAP callback (Rule 5). The teardown frees the slot (idempotent via its per-slot
		// tearingDown gate); freeSlotLocked also clears its inboundSignaledPartId so a recycled partId
		// can re-announce next time.
		std::string dropLeg;
		unsigned farUnknown = 0;       // #1101: active slots this unmatched Remove could belong to
		uint32_t farUnknownTotal = 0;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			const int i = telephony::removeTargetSlot(_calls, w.partId);
			if (i >= 0) dropLeg = _calls[i].participantId;
			else farUnknown = telephony::slotsWithoutFarLeg(_calls);
			if (farUnknown > 0) ++_removesFarUnknown;
			farUnknownTotal = _removesFarUnknown;
		}
		if (!dropLeg.empty())
		{
			stopMediaStreams(dropLeg);
			if (evCb)
			{
				CallEvent ev{CallEvent::Dropped, dropLeg, "", ""};
				evCb(ev);
			}
		}
		else
		{
			// Issue #533: no slot any more -- usually the echo of our own drop (the
			// slot was freed by dropCall's stopMediaStreams before 3CX's Remove
			// arrived). But a slot can also be freed while the SIP session it served
			// is still up, and then this Remove is the only word that the call is
			// over. Report it anyway: RequestsHandler's Dropped handler matches on
			// the session's participant id, so an already-ended call (or a far-leg
			// id) matches nothing and this is a no-op; a live one gets its BYE.
			// #1101: a far-end hangup naming only a far leg we never recorded also lands
			// here, and that call stays up. The counts make it visible in the log.
			ESP_LOGW(TAG, "WS Remove for %s matched no slot -- reporting Dropped anyway "
				"(active calls with no far leg recorded: %u, such Removes since boot: %u)",
				w.partId.c_str(), farUnknown, static_cast<unsigned>(farUnknownTotal));
			if (evCb)
			{
				CallEvent ev{CallEvent::Dropped, w.partId, "", ""};
				evCb(ev);
			}
		}
		return;
	}

	// (Upset) #100: RE-RESOLVE the control leg at PROCESS time. handleWsEvent resolves controlLeg at
	// ENQUEUE time, but under a concurrent burst an early upset for a leg can be queued BEFORE
	// makecall finishes creating that leg's slot — the enqueue-time heuristic then maps it to a
	// DIFFERENT in-flight leg, and once the real leg goes Connected Telephony stops repeating the upset so
	// the stale mapping never self-corrects and that call never bridges (the N>=4 mis-map). By
	// process time the slots are stable: if the surfaced partId now owns a slot, IT is the control
	// leg; otherwise keep handleWsEvent's far-leg/inbound mapping (issue #40). A slot that is
	// outboundActive is one of OUR outbound calls; anything else is an INBOUND PSTN call.
	//
	// The whole body below runs inside a single-flight loop keyed on the slot's upsetInFlight/
	// upsetPending pair (set at enqueue time in handleWsEvent). A repeat upset that lands while
	// this worker is mid status-check does NOT spawn a second worker — it just flags upsetPending,
	// and the tail of this loop rechecks once more before releasing the flight flag. This is what
	// collapses "Telephony repeats the upset every ~750ms" into ONE getLegStatus()/startMediaStreams()
	// pass instead of up to kWsWorkers concurrent cold-handshake passes for the same still-pending
	// call, while still catching a Dialing->Connected transition that arrives mid-check (a blanket
	// drop-the-repeat gate would silently lose that transition instead).
	std::string controlLeg = w.controlLeg;
	telephony::LegAbsence absence;   // #1035: of this 911/933 leg, over the passes below
	for (;;)
	{
		bool outbound = false;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			if (slotForLocked(w.partId)) controlLeg = w.partId;
			CallSlot* s = slotForLocked(controlLeg);
			outbound = s && s->outboundActive.load(std::memory_order_acquire);
		}

		if (!outbound)
		{
			// INBOUND. A Telephony ROUTE POINT connects the PSTN leg immediately, so the very first upset is
			// already 'Connected' — we must NOT fall into the outbound "Answered" path (that bridges
			// dead air to a phone that never rang). Announce ONCE (per-slot flag) so the engine rings
			// the local extensions, then pre-warm BOTH media streams during ringing so audio cuts
			// through the instant the handset answers. No audio is written until a handset bridges
			// (MediaBridge), so Telephony just sees an idle stream meanwhile. answerCall() opens media when a
			// local handset answers, so there is exactly one inbound media starter and no race here.
			bool announce = false;
			bool callerOwed = false;   // #949: announced without a number, look it up after the ring
			bool ownLeg = false;
			WitnessTick ownTick;
			int ownNin = 0;
			int ownPending = 0;
			int ownActive = 0;
			{
				std::lock_guard<std::mutex> lock(_mutex);
				// #379: a leg this PBX created that no outbound slot holds (freed by its drop, or
				// keyed but not yet marked outbound) is never a new inbound call.
				ownLeg = !telephony::inboundAnnounceAllowed(_ownLegs, controlLeg, esp_timer_get_time(), w.seq);
				// Find-or-claim the inbound slot so the announce-once flag lives on it (keyed by the
				// surfaced leg). All slots busy => no slot => no announce (graceful at capacity).
				CallSlot* s = ownLeg ? nullptr : allocSlotLocked(controlLeg);
				if (ownLeg)
				{
					ownNin = countOutboundLocked(nullptr, 0, ownActive, ownPending);
					ownTick = witnessSightingLocked(w.partId);
				}
				if (s)
				{
					announce = (s->inboundSignaledPartId != controlLeg);
					if (announce) s->inboundSignaledPartId = controlLeg;
				}
			}
			if (announce)
			{
				// Caller ID: the WS event's attached_data is often null on a route point, so fall
				// back to the participant resource (party_caller_id/name) for a real number/name
				// instead of the generic "PSTN" label. Blocking GET — fine on this worker task.
				// #949 (Rule 5): not while a PSAP callback may arrive. The ring waits on that GET, and
				// on _statusMutex behind any other one, for a label only.
				const bool mayBeCallback = _emergencyDial.open(std::chrono::steady_clock::now());
				const std::string caller = telephony::inboundCallerForRing(w.callerId, mayBeCallback,
					[&] { return getParticipantCaller(controlLeg); });
				callerOwed = caller.empty() && mayBeCallback;
				if (callerOwed)
					ESP_LOGI(TAG, "Inbound %s: ringing before the caller lookup, 911/933 dialed recently (#949)", controlLeg.c_str());
				ESP_LOGI(TAG, "Inbound call on DN %s: participant %s caller '%s'",
				         _sourceDn.c_str(), controlLeg.c_str(), caller.c_str());
				if (evCb)
				{
					CallEvent ev{CallEvent::Incoming, controlLeg, "", caller};
					evCb(ev);
				}
			}
			if (ownLeg)
			{
				ESP_LOGI(TAG, "Upset for own leg %s, no outbound slot: not an inbound call (#379)", controlLeg.c_str());
				noteWitnessCap(ownTick);
				if (ownTick.status == WitnessStatus::Sampled)
					ESP_LOGW(TAG, "Upset dropped as own leg at the worker re-check: nin=%d pending=%d active=%d "
						"part=%.24s seen=%u (#888)", ownNin, ownPending, ownActive, w.partId.c_str(), (unsigned)ownTick.seen);
			}
			else
			{
				startMediaStreams(controlLeg);
			}
			// #949: the lookup the ring did not wait for. It holds this worker no longer than the one
			// above does, and is called from here so its TLS runs no deeper on the stack than that one.
			if (callerOwed) reportCallerAfterRing(controlLeg, getParticipantCaller(controlLeg), evCb);
		}
		else
		{
			// OUTBOUND. Re-apply the throttle the original code ran synchronously: Telephony repeats the
			// upset every ~750 ms, and with the work deferred several can queue before our first
			// startMediaStreams() completes. Skip only once THIS slot is fully up (POST live AND
			// Answered already fired) — media is pre-warmed during dialing, so postLive alone is true
			// BEFORE connect and using it as the sole skip would swallow the Connected->Answered
			// transition.
			bool fullyUp = false;
			bool emergency = false;   // #949: this slot is a 911/933 (makeCall stored its number)
			bool listedBefore = false;   // 3CX has listed this leg as dialing
			{
				std::lock_guard<std::mutex> lock(_mutex);
				CallSlot* s = slotForLocked(controlLeg);
				fullyUp = s && s->postLive.load(std::memory_order_acquire) &&
				          s->outboundAnswered.load(std::memory_order_acquire);
				emergency = s && s->emergency.load(std::memory_order_acquire) != 0;
				listedBefore = s && s->ringing.load(std::memory_order_acquire);
			}

			if (!fullyUp)
			{
				// Authoritative status from the LIST (GET /participants -> find leg), never
				// getParticipantStatus(id) which 403s for a non-controlled leg (issue #40).
				// #949 (Rule 5): a 911/933 slot reads on the sos lane (never _statusMutex), a few
				// short re-asks if its claim is held; "" there is UNKNOWN, see outboundStep().
				telephony::LegRead lastRead = telephony::LegRead::Failed;
				std::string statusStr = telephony::readOutboundLegStatus(emergency,
					[&](bool sosLane) { return getLegStatus(controlLeg, sosLane, &lastRead); }, sosPause, &lastRead);
				absence.note(lastRead, esp_timer_get_time());
				const telephony::OutboundStep step =
					telephony::outboundStep(statusStr, emergency, absence.gone(listedBefore));
				ESP_LOGI(TAG, "Upset %s -> control leg %s status '%s'", w.partId.c_str(), controlLeg.c_str(), statusStr.c_str());

				// Helper to read THIS slot's postLive (slot pointer stays valid — fixed array — but
				// re-fetch the flag rather than caching across the blocking calls below).
				auto slotPostLive = [this](const std::string& leg) {
					std::lock_guard<std::mutex> lock(_mutex);
					CallSlot* s = slotForLocked(leg);
					return s && s->postLive.load(std::memory_order_acquire);
				};

				if (step == telephony::OutboundStep::Answered)
				{
					// The PSTN leg answered. Media is usually already up from the dialing pre-warm;
					// open it now as a fallback if a pre-answer stream open was rejected. Then fire
					// Answered EXACTLY ONCE (the per-slot one-shot decouples the answer signal from
					// "media is streaming", which pre-warm makes true early). Control + media key off
					// OUR leg (controlLeg).
					bool live = slotPostLive(controlLeg);
					if (!live)
					{
						startMediaStreams(controlLeg);
						live = slotPostLive(controlLeg);
					}
					if (live)
					{
						bool fire = false;
						{
							std::lock_guard<std::mutex> lock(_mutex);
							CallSlot* s = slotForLocked(controlLeg);
							if (s)
							{
								fire = !s->outboundAnswered.exchange(true, std::memory_order_acq_rel);
								// Record far-leg id so a Remove naming the external party maps back to us.
								if (s->farPartId.empty() && w.partId != controlLeg)
									s->farPartId = w.partId;
							}
						}
						if (fire && evCb)
						{
							CallEvent ev{CallEvent::Answered, controlLeg, "", ""};
							evCb(ev);
						}
					}
					else
					{
						ESP_LOGE(TAG, "Failed to start media streams for participant %s", controlLeg.c_str());
						stopMediaStreams(controlLeg);
					}
				}
				else if (step == telephony::OutboundStep::Gone)
				{
					endVanishedLeg(controlLeg, evCb);
				}
				else if (step == telephony::OutboundStep::Unknown)
				{
					// #949: no answer to "is the 911 leg Connected?" (claim held or GET failed). Not
					// answered, and not dialing either: no ringing mark, no pre-warm. Ask again soon,
					// through the single-flight loop, until the slot is answered or freed. A leg that
					// was listed and now is not has not answered: less often, the lane is every 911/933's.
					const bool vanished = listedBefore && lastRead == telephony::LegRead::Absent;
					const int reaskMs = vanished ? telephony::kLegAbsentReaskMs : telephony::kEmergencyReaskMs;
					ESP_LOGW(TAG, "Upset %s -> emergency leg %s status unknown, re-asking in %d ms (#949)",
					         w.partId.c_str(), controlLeg.c_str(), reaskMs);
					if (_running.load(std::memory_order_acquire))
					{
						{
							std::lock_guard<std::mutex> lock(_mutex);
							CallSlot* us = slotForLocked(controlLeg);
							if (us) us->upsetPending.store(true, std::memory_order_release);
						}
						vTaskDelay(pdMS_TO_TICKS(reaskMs));
					}
				}
				else
				{
					// Our own OUTBOUND leg, not yet Connected (dialing/ringing): pre-warm the GET
					// stream ONLY. Telephony streams ringback/early-media on the GET during dialing, so it
					// works pre-connect and the Telephony->handset direction cuts through at answer. But
					// Telephony does NOT route a POST (device->Telephony) stream opened before the leg is
					// Connected — it accepts the writes then silently drops them (hardware-confirmed).
					// So the POST is opened in the Connected branch above, to the now-Connected leg.
					// (Inbound differs: its route-point leg is already Connected during the local
					// ring, so the inbound gate pre-warms BOTH streams there.)
					// #667: a non-empty status means the PBX lists our leg (Dialing): it is
					// ringing, not a #100 wedge. "" = GET failed or leg absent: no evidence.
					if (!statusStr.empty())
					{
						std::lock_guard<std::mutex> lock(_mutex);
						CallSlot* s = slotForLocked(controlLeg);
						if (s) s->ringing.store(true, std::memory_order_release);
					}
					startRxIfNeeded(controlLeg);
				}
			}
		}

		// Single-flight tail: a repeat that arrived while the pass above was running set
		// upsetPending instead of spawning a new worker. Recheck once more (cheap: getLegStatus on a
		// now-warm control connection) rather than waiting up to ~750ms for the next natural repeat —
		// that's how a Connected transition that lands mid-check still gets picked up immediately.
		CallSlot* s = nullptr;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			s = slotForLocked(controlLeg);
		}
		if (!s) break;   // slot vanished (teardown race) — nothing left to flush
		if (s->upsetPending.exchange(false, std::memory_order_acq_rel))
		{
			continue;
		}
		s->upsetInFlight.store(false, std::memory_order_release);
		break;
	}
}

int TelephonyAnchorClient::countOutboundLocked(std::string* inflight, size_t inflightCap, int& active, int& pending,
                                               const std::string* partId) const
{
	int nin = 0;
	active = 0;
	for (const auto& c : _calls)
	{
		if (c.participantId.empty() || !c.outboundActive.load(std::memory_order_acquire)) continue;
		++active;
		if (c.outboundAnswered.load(std::memory_order_acquire)) continue;
		if (inflight)
		{
			if (static_cast<size_t>(nin) >= inflightCap) continue;   // never past the caller's array
			inflight[nin] = c.participantId;
		}
		++nin;
	}
	// #977: a 911/933's orphan sweep (armOrphanSweep) counts as a pending makeCall until it ends or its bound
	// passes, so the orphan's repeat upsert after the 503 is ignored here, not promoted to an inbound call. Only
	// for an id upserted while a makeCall was pending: any other id (a PSAP callback) is announced at once (Rule 5).
	pending = telephony::pendingWithOrphanHold(_outboundPending.load(std::memory_order_acquire),
	                                           _orphanHoldUntilUs.load(std::memory_order_acquire), esp_timer_get_time(),
	                                           !partId || _pendingSeen.seenIn(*partId, _orphanArm.postSeq(), _orphanArm.armSeq()));
	return nin;
}

TelephonyAnchorClient::WitnessTick TelephonyAnchorClient::witnessSightingLocked(const std::string& partId)
{
	static constexpr uint16_t kWitnessLineCap = 256;   // per boot, all #888 witness lines but the pending one
	if (_witnessLines >= kWitnessLineCap)
	{
		if (_witnessCapNoted) return {};
		_witnessCapNoted = true;
		return {WitnessStatus::CapReached, 0};
	}
	WitnessSeen* w = nullptr;
	for (auto& e : _witnessSeen)
	{
		if (e.seen != 0 && std::strncmp(e.id, partId.c_str(), sizeof(e.id) - 1) == 0) { w = &e; break; }
	}
	if (!w)
	{
		w = &_witnessSeen[0];
		for (auto& e : _witnessSeen)
		{
			if (e.seen < w->seen) w = &e;
		}
		std::snprintf(w->id, sizeof(w->id), "%s", partId.c_str());
		w->seen = 0;
	}
	if (w->seen < 0xFFFFu) ++w->seen;
	if (w->seen != 1 && w->seen % 16 != 0) return {};
	++_witnessLines;
	return {WitnessStatus::Sampled, w->seen};
}

void TelephonyAnchorClient::noteWitnessCap(const WitnessTick& tick)
{
	if (tick.status == WitnessStatus::CapReached)
		ESP_LOGW(TAG, "witness cap reached: no further #888 witness lines this boot");
}

void TelephonyAnchorClient::handleWsEvent(int32_t eventId, void* eventData)
{
	auto* data = static_cast<esp_websocket_event_data_t*>(eventData);

	switch (eventId)
	{
		case WEBSOCKET_EVENT_CONNECTED:
		{
			const bool afterClose = _wsClose.noteUp();   // #1035: not in the log call, which may compile out
			ESP_LOGI(TAG, "Control channel: Websocket connected%s", afterClose ? " again after a server close" : "");
			_connected.store(true, std::memory_order_release);
			_startRetry.noteStarted();   // #1180: from here the client reconnects by itself
			if (afterClose) recheckUnansweredCalls();
			break;
		}

		// #1035: the server ended the socket with a close frame. The client retries by itself
		// (enable_close_reconnect in connectWs()). _connected stays true so a 911/933 is still placed, and an
		// answered call keeps its media (both HTTP). Until the socket is back no answer, remote hang-up or
		// inbound call is seen: see telephony::ControlWsClose.
		case WEBSOCKET_EVENT_CLOSED:
			ESP_LOGW(TAG, "Control channel: Websocket closed by the server, reconnecting");
			_wsClose.noteClosed();
			break;

		case WEBSOCKET_EVENT_DISCONNECTED:
			if (!_wsClose.isLoss())   // #1035
			{
				ESP_LOGW(TAG, "Control channel: reconnect after a server close failed, retrying");
				break;
			}
			ESP_LOGW(TAG, "Control channel: Websocket disconnected");
			_connected.store(false, std::memory_order_release);
			{
				// A device registration flap can invalidate the cached device_id — drop it so the
				// next makeCall re-resolves rather than POSTing to a stale /devices/{id}/makecall.
				std::lock_guard<std::mutex> lock(_mutex);
				_deviceId.clear();
			}
			stopAllMediaStreams();   // #100: drop every active call slot on WS loss
			requestRestartIfTokenStale();   // #336
			break;

		// Issue #336: previously unhandled (fell to `default: break`) — this is the event
		// the esp_websocket_client fires on EVERY failed auto-reconnect attempt, not just
		// the first disconnect, so it is the actual repeat-offender in the stuck-401 loop
		// (DISCONNECTED fires once; ERROR fires every 5 s after, forever, once the token
		// is stale). Same check as DISCONNECTED, for the same reason.
		case WEBSOCKET_EVENT_ERROR:
			// #1180: a refused handshake sends the same refused token every time, whether or not that token is
			// near its expiry (another client signed in with this login, or a refresh came while the socket was
			// down). Only a new client carries a new token.
			if (_running.load(std::memory_order_acquire) &&
			    (data->error_handle.esp_ws_handshake_status_code == 401 ||
			     data->error_handle.esp_ws_handshake_status_code == 403))
			{
				_startRetry.noteFailed(esp_timer_get_time(), false);
			}
			if (_wsClose.isLoss()) requestRestartIfTokenStale();   // #336, #1035
			break;

		case WEBSOCKET_EVENT_DATA:
			// Teardown gate: once stop()/disable has cleared _running, ignore further frames so a
			// late upsert cannot prime a new rx task (startRxIfNeeded) against a tearing-down client.
			if (!_running.load(std::memory_order_acquire)) break;
			// DIAGNOSTIC: dump every WS data frame raw, before any filtering, so we
			// can see exactly what Telephony pushes on ring/answer/hangup. op_code 0x01=text,
			// 0x02=binary, 0x08=close, 0x09=ping, 0x0A=pong, 0x00=continuation.
			ESP_LOGD(TAG, "WS frame: op=0x%02x len=%d off=%d total=%d", data->op_code,
			         data->data_len, data->payload_offset, data->payload_len);
			if (data->op_code == 0x01 && data->data_ptr != nullptr && data->data_len > 0)
			{
				// #465: printed straight from the frame buffer. This used to copy the payload into a
				// std::string on EVERY text frame just to feed this ESP_LOGD, which the release log
				// level compiles out -- the copy (0.2-1 KB of internal DRAM) happened anyway.
				// (#100: ESP_LOGD, not LOGI -- a full-JSON dump flooded UART at multi-call scale.)
				ESP_LOGD(TAG, "WS payload: %.*s", data->data_len, data->data_ptr);
			}

			if (data->op_code == 0x01 && data->data_ptr != nullptr && data->data_len > 0)
			{
				// Received text data from WSS. #465: parsed in place -- the frame buffer is not
				// NUL-terminated, which was the only reason a std::string copy preceded this.
				cJSON* root = cJSON_ParseWithLength(data->data_ptr, static_cast<size_t>(data->data_len));
				if (!root) break;
				CJsonDeleter deleter{root};

				cJSON* eventObj = cJSON_GetObjectItem(root, "event");
				if (eventObj)
				{
					cJSON* evType = cJSON_GetObjectItem(eventObj, "event_type");
					cJSON* entity = cJSON_GetObjectItem(eventObj, "entity");

					if (cJSON_IsNumber(evType) && entity && entity->valuestring)
					{
						int evTypeNum = evType->valueint;
						std::string entityStr = entity->valuestring;

						// Parse entity path to verify DN and participantId:
						// /callcontrol/{dn}/participants/{id}. The tokenizer +
						// shape gate live in TelephonyAnchorLogic.hpp so the parse
						// is host-unit-tested (issue #49).
						telephony::ParticipantEntity ent = telephony::parseParticipantEntity(entityStr);
						if (ent.valid)
						{
							std::string dn = ent.dn;
							std::string partId = ent.participantId;

							if (dn == _sourceDn)
							{
								EventCallback evCb;
								{
									std::lock_guard<std::mutex> lock(_mutex);
									evCb = _eventCb;
								}

								if (evTypeNum == TEL_EV_UPSET)
								{
									// #100: map the surfaced participant to the leg(s) WE control. Telephony
									// repeats the Upset every ~750ms and may surface either our OWN leg
									// (result.id) or, for outbound, the FAR leg — on which a specific-id
									// GET/drop 403s (issue #40). Mapping rules:
									//   • partId matches a slot          -> that slot's own leg (in/outbound)
									//   • no match, a leg we created     -> ignored (#379, _ownLegs)
									//   • no match, 0 outbound in flight -> INBOUND; control leg = partId
									//   • no match, 1 outbound in flight -> that call's own leg (its far leg)
									//   • no match, >=2 in flight        -> ambiguous; re-check each (self-correcting)
									// While an outbound makecall is mid-resolve (_outboundPending>0) an
									// unmatched upset is treated as a pending far leg and IGNORED — a repeat
									// upset drives it once the slot is keyed, so an early upset can't false-ring.
									std::string controlLegs[POCKETDIAL_MAX_ANCHOR_CALLS];
									int nLegs = 0;
									bool ownLeg = false;
									int ignoredPending = 0;        // #888 witness: an upsert ignored while a makeCall was pending
									int64_t ignoredAgeMs = 0;
									int witnessNin = 0;            // #888 witness: counts at classification, for every witness line
									int witnessPending = 0;
									int witnessActive = 0;
									char witnessOwn[24] = {};      // #888 witness: the in-flight leg an absorbed upsert was mapped to
									bool absorbed = false;         // #888 witness: unmatched and mapped to an in-flight outbound (nin >= 1)
									bool unmatched = false;        // #888 witness: no slot holds this upsert's partId
									bool unqueued = false;         // #888 witness: an unmatched upsert's work item was not queued
									WitnessTick witnessTick;       // #888 witness: this upsert's one sighting; logged after _mutex is released
									uint64_t seq = 0;
									{
										std::lock_guard<std::mutex> lock(_mutex);
										seq = ++_wsSeq;   // #379: received after any Remove already taken
										CallSlot* s = slotForLocked(partId);
										unmatched = !s;
										if (s)
										{
											controlLegs[nLegs++] = partId;
										}
										else if (!telephony::inboundAnnounceAllowed(_ownLegs, partId, esp_timer_get_time(), seq))
										{
											// #379: our own leg with no outbound slot: neither a new inbound
											// call nor the far leg of another call.
											ownLeg = true;
											witnessNin = countOutboundLocked(nullptr, 0, witnessActive, witnessPending);
											witnessTick = witnessSightingLocked(partId);   // no leg loop follows (nLegs == 0)
										}
										else
										{
											std::string inflight[POCKETDIAL_MAX_ANCHOR_CALLS];
											const int nin = countOutboundLocked(inflight, POCKETDIAL_MAX_ANCHOR_CALLS, witnessActive, witnessPending, &partId);
											const int pending = witnessPending;
											witnessNin = nin;
											if (nin > 0)
											{
												absorbed = true;
												std::snprintf(witnessOwn, sizeof(witnessOwn), "%s", inflight[0].c_str());
											}
											if (nin == 0)
											{
												// No resolved outbound leg. If a makecall is mid-resolve, this
												// is its (far) leg — ignore; otherwise it's a new inbound call.
												if (pending == 0) controlLegs[nLegs++] = partId;
												else
												{
													ignoredPending = pending;
												if (_outboundPending.load(std::memory_order_acquire) > 0) _pendingSeen.note(partId, seq, _outboundPending.load(std::memory_order_acquire));
													ignoredAgeMs = (esp_timer_get_time() - _outboundPendingSinceUs.load(std::memory_order_relaxed)) / 1000;
												}
											}
											else if (nin == 1 && pending == 0)
											{
												controlLegs[nLegs++] = inflight[0];
											}
											else
											{
												// Ambiguous: re-check every resolved in-flight leg (their own
												// status GET is authoritative; a still-pending leg waits for a
												// repeat upset once it's keyed).
												for (int i = 0; i < nin; ++i) controlLegs[nLegs++] = inflight[i];
											}
										}
									}
									if (ownLeg) ESP_LOGI(TAG, "Upset for own leg %s, no outbound slot: not an inbound call (#379)", partId.c_str());
									// #888: 3CX does not repeat a Connected upsert, so one ignored here (a route-point
									// inbound or a PSAP callback) may be lost. Witness only; nothing is held or replayed.
									if (ignoredPending > 0)
										ESP_LOGW(TAG, "Upset ignored while %d makeCall(s) pending (oldest %lld ms old): "
											"nin=%d active=%d part=%.24s: "
											"3CX does not repeat a Connected one (#888)", ignoredPending, (long long)ignoredAgeMs,
											witnessNin, witnessActive, partId.c_str());
									if (ownLeg)
									{
										noteWitnessCap(witnessTick);
										if (witnessTick.status == WitnessStatus::Sampled)
											ESP_LOGW(TAG, "Upset dropped as own leg with no outbound slot: nin=%d pending=%d active=%d "
												"part=%.24s seen=%u (#888)", witnessNin, witnessPending, witnessActive,
												partId.c_str(), (unsigned)witnessTick.seen);
									}
									if (nLegs == 0) break;   // ignored (pending far leg / all-busy)

									// Best-effort caller id (cheap, JSON-only) for an inbound ring's From display.
									std::string callerId;
									cJSON* attached = cJSON_GetObjectItem(eventObj, "attached_data");
									if (attached)
									{
										for (const char* k : { "caller_id", "party_caller_id", "callerid", "caller_number" })
										{
											cJSON* c = cJSON_GetObjectItem(attached, k);
											if (c && c->valuestring && c->valuestring[0]) { callerId = c->valuestring; break; }
										}
									}

									for (int i = 0; i < nLegs; ++i)
									{
										const std::string& controlLeg = controlLegs[i];
										// Throttle: skip an upset that's a no-op (this slot fully up). Media is
										// pre-warmed during dialing, so postLive alone goes true BEFORE connect —
										// for OUTBOUND keep letting upserts through until Answered fires, or the
										// Connected upset is dropped and the handset rings forever. A not-yet-
										// existing inbound slot is never "fully up", so it always enqueues.
										bool alreadyQueued = false;
										{
											std::lock_guard<std::mutex> lock(_mutex);
											CallSlot* s = slotForLocked(controlLeg);
											if (s && s->postLive.load(std::memory_order_acquire) &&
											    (!s->outboundActive.load(std::memory_order_acquire) ||
											     s->outboundAnswered.load(std::memory_order_acquire)))
											{
												continue;   // already fully up
											}
											// Single-flight per slot: Telephony repeats an unresolved upset every ~750ms,
											// and without this gate each repeat spawned its OWN worker — with
											// kWsWorkers==POCKETDIAL_MAX_ANCHOR_CALLS, up to 4 running concurrently,
											// each paying its own cold getLegStatus() handshake for the SAME
											// still-pending call. If a worker is already resolving this leg, don't
											// spawn a second one; flag upsetPending so the in-flight worker rechecks
											// once more after it finishes (processWsWork), so a Dialing->Connected
											// transition landing mid-check is coalesced, never dropped.
											if (s)
											{
												if (s->upsetInFlight.exchange(true, std::memory_order_acq_rel))
												{
													s->upsetPending.store(true, std::memory_order_release);
													alreadyQueued = true;
												}
											}
										}
										if (alreadyQueued) continue;
										// #43: the status check + media start are blocking TLS HTTP — hand
										// them to the worker pool so the WS event task stays free for PINGs.
										// placement new(nothrow) returns an initialized pointer; cppcheck misparses it.
										// cppcheck-suppress legacyUninitvar
										auto* item = new (std::nothrow) WsWorkItem{};
										bool handedOff = false;
										if (item)
										{
											item->kind       = WsWork::Upset;
											item->controlLeg = controlLeg;
											item->partId     = partId;
											item->callerId   = callerId;   // same caller for all (only inbound uses it)
											item->seq        = seq;
											handedOff = enqueueWsWork(item);
										}
										if (!handedOff)
										{
											// Claimed upsetInFlight above but never actually got a worker to clear
											// it (alloc failed, or the queue — depth kWsQueueDepth=16 — was full).
											// Without this release the coalescing dedup wedges the leg: every later
											// repeat just sets upsetPending with nobody left in flight to notice.
											if (unmatched) unqueued = true;   // #888 witness: sampled once, after the leg loop
											std::lock_guard<std::mutex> lock(_mutex);
											CallSlot* s = slotForLocked(controlLeg);
											if (s)
											{
												s->upsetInFlight.store(false, std::memory_order_release);
												s->upsetPending.store(false, std::memory_order_release);
											}
										}
									}
									// #888 witness: one sighting per upsert, for an unmatched one absorbed by an in-flight
									// outbound or whose work item was not queued. Both on one upsert log once, as unqueued.
									if (absorbed || unqueued)
									{
										{
											std::lock_guard<std::mutex> lock(_mutex);
											witnessTick = witnessSightingLocked(partId);
										}
										noteWitnessCap(witnessTick);
										if (witnessTick.status == WitnessStatus::Sampled)
										{
											if (unqueued)
												ESP_LOGW(TAG, "Upset dropped, work item not queued: nin=%d pending=%d active=%d "
													"part=%.24s seen=%u (#888)", witnessNin, witnessPending, witnessActive,
													partId.c_str(), (unsigned)witnessTick.seen);
											else
												ESP_LOGW(TAG, "Upset absorbed while an outbound is in flight: nin=%d pending=%d active=%d "
													"part=%.24s own=%.24s seen=%u (#888)", witnessNin, witnessPending, witnessActive,
													partId.c_str(), witnessOwn, (unsigned)witnessTick.seen);
										}
									}
								}
								else if (evTypeNum == TEL_EV_REMOVE)
								{
									ESP_LOGI(TAG, "Call control event: Participant Remove %s", partId.c_str());
									{
										// #379: 3CX removed the participant, so an upsert received from now on
										// may be a new call reusing its id. Upserts already queued stay ours.
										// A live slot's leg is noted first, in case its entry has lapsed.
										std::lock_guard<std::mutex> lock(_mutex);
										const CallSlot* s = slotForLocked(partId);
										if (s && s->ownLegHeld) _ownLegs.note(partId, esp_timer_get_time());
										_ownLegs.release(partId, ++_wsSeq);
									}
									// #43: stopMediaStreams() has a <=2 s rx-join — off the WS task.
									// placement new(nothrow) returns an initialized pointer; cppcheck misparses it.
									// cppcheck-suppress legacyUninitvar
									auto* item = new (std::nothrow) WsWorkItem{};
									if (item)
									{
										item->kind   = WsWork::Remove;
										item->partId = partId;
										enqueueWsWork(item);
									}
								}
								else if (evTypeNum == TEL_EV_DTMF)
								{
									cJSON* attached = cJSON_GetObjectItem(eventObj, "attached_data");
									if (attached)
									{
										cJSON* dtmfInput = cJSON_GetObjectItem(attached, "dtmf_input");
										if (dtmfInput && dtmfInput->valuestring && evCb)
										{
											CallEvent ev{CallEvent::Dtmf, partId, dtmfInput->valuestring, ""};
											evCb(ev);
										}
									}
								}
							}
						}
					}
				}
			}
			break;

		default:
			break;
	}
}

#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
// The bench probe's ws_upsert fault (docs/BENCH_PROBE.md, #888): one synthetic upsert, through the same
// handleWsEvent() a 3CX frame takes, so a witness branch runs on purpose. The case (1 an unknown participant,
// no call; 2 an unknown participant while an outbound leg is in flight; 3 our own leg, no call) waits armed
// until it can happen and is never forced. Runs on the SIP task from tick(), where the token_age fault runs.
// fire() refuses while any emergency is live and then disarms every fault (rule 5).
void TelephonyAnchorClient::benchWsUpsert()
{
	namespace bp = pd::benchprobe;
	if (!_running.load(std::memory_order_acquire)) return;
	const int which = bp::g_faults.value(bp::Fault::WsUpsert);
	char dn[48];
	int nin = 0, active = 0, pending = 0;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		nin = countOutboundLocked(nullptr, 0, active, pending);
		std::snprintf(dn, sizeof(dn), "%s", _sourceDn.c_str());
	}
	if (!bp::wsUpsertReady(which, nin, active, pending) || !bp::fire(bp::Fault::WsUpsert)) return;

	static uint32_t s_seq = 0;   // only tick() calls this, one thread
	char id[24];
	char frame[192];
	size_t len = 0;
	if (bp::formatWsUpsertId(id, sizeof(id), which, ++s_seq) != 0)
		len = bp::formatWsUpsertFrame(frame, sizeof(frame), TEL_EV_UPSET, dn, id);
	if (len == 0)
	{
		ESP_LOGW(TAG, "BENCHFAULT ws_upsert not injected: no frame fits (DN '%s')", dn);
		return;
	}
	if (which == 3)
	{
		// #379: register the synthetic id as our own leg, as makeCall does for a leg 3CX named.
		std::lock_guard<std::mutex> lock(_mutex);
		_ownLegs.note(id, esp_timer_get_time());
	}
	esp_websocket_event_data_t ev = {};
	ev.data_ptr = frame;
	ev.data_len = static_cast<int>(len);
	ev.op_code = 0x01;
	ev.payload_len = ev.data_len;
	ESP_LOGW(TAG, "BENCHFAULT ws_upsert case %d: injecting part=%s", which, id);
	handleWsEvent(WEBSOCKET_EVENT_DATA, &ev);
	if (which == 3)
	{
		// What 3CX's Remove does: the id is no longer ours from the next WS event on.
		std::lock_guard<std::mutex> lock(_mutex);
		_ownLegs.release(id, ++_wsSeq);
	}
}
#endif

bool TelephonyAnchorClient::startRxIfNeeded(const std::string& participantId)
{
	std::lock_guard<std::mutex> lock(_mutex);
	// Issue #554 (b): a late upsert for a leg we already dropped. Claiming a slot now would
	// start rx + POST for a call nobody is on.
	if (!pd::rxStartAllowedFor(_droppedLegs, participantId))
	{
		ESP_LOGW(TAG, "startRxIfNeeded: %s was dropped -- not re-priming (#554)", participantId.c_str());
		return false;
	}
	// Find-or-claim THIS participant's call slot (#100). A full table means we are already
	// bridging POCKETDIAL_MAX_ANCHOR_CALLS calls — refuse the new one rather than overrun.
	CallSlot* slot = allocSlotLocked(participantId);
	if (!slot)
	{
		ESP_LOGW(TAG, "startRxIfNeeded: no free call slot for %s (%d concurrent max)",
		         participantId.c_str(), POCKETDIAL_MAX_ANCHOR_CALLS);
		return false;
	}
	{
		const bool handleSet   = slot->rxTaskHandle != nullptr;
		const bool rxRunning   = slot->rxRunning.load(std::memory_order_acquire);
		const bool tearingDown = slot->tearingDown.load(std::memory_order_acquire);
		// Issue #553: the old task has finished with the slot only once it has PARKED; reaping
		// it (which also clears rxTaskHandle) is the proof. This replaces the #575 done-sem take:
		// an exited task now parks instead of deleting itself, so it must be reaped, not dropped.
		const bool reaped = handleSet && !rxRunning && !tearingDown &&
			reapParkedRxLocked(*slot) == pd::ReapDecision::Reap;
		switch (pd::rxRestartDecision(handleSet, rxRunning, tearingDown, reaped))
		{
			case pd::RxStart::AlreadyPolling:
				// Already polling (ring-time prime or a duplicate call) — nothing to do.
				return true;
			case pd::RxStart::StillExiting:
				// Cleared rxRunning but has not given its done-sem yet: it still touches the
				// slot. Refuse this time; the next upsert or re-prime retries.
				ESP_LOGW(TAG, "startRxIfNeeded: rx task for %s still exiting -- not restarting yet (#554)",
				         participantId.c_str());
				return false;
			case pd::RxStart::Restart:
				// Issue #554 (a): the rx task gave up on its own (ring-time retry budget,
				// transport failures, or the stream ended) and exited, leaving its handle
				// behind. It has parked and been reaped, so it no longer touches the slot: replace it.
				ESP_LOGW(TAG, "startRxIfNeeded: rx task for %s had exited -- restarting (#554)",
				         participantId.c_str());
				break;   // reapParkedRxLocked() already deleted it and cleared rxTaskHandle
			case pd::RxStart::Start:
				break;
		}
	}
	// #479: the slot's done-sem is created once at construction. Drain a give left by an rx
	// task that exited with nobody joining it (stream ended, or detached), so the next stop
	// joins THIS task, not that one. The old task has parked and been reaped by now.
	if (slot->rxDoneSem == nullptr)
	{
		ESP_LOGE(TAG, "startRxIfNeeded: no done-sem for %s's slot -- refusing", participantId.c_str());
		return false;
	}
	(void)xSemaphoreTake(slot->rxDoneSem, 0);
	// #479: the slot's own arg (set once at construction), so an rx start allocates nothing.
	RxTaskArg* arg = &slot->rxArg;
	// #100: stack in PSRAM (WithCaps) — N concurrent calls' GET-rx tasks would otherwise exhaust
	// internal RAM. The task does HTTPS GET reads + the audio rx callback only (no flash writes),
	// so a PSRAM stack is safe. The task parks on exit and the owner reaps it (#553).
	slot->stopRequested.store(false, std::memory_order_release);   // #553: a fresh task's stop flag
	slot->rxRunning.store(true, std::memory_order_release);   // #554: before the task can exit
	// #479: on this slot's boot-allocated stack + TCB; a slot whose allocation failed refuses.
	slot->rxTaskHandle = (slot->rxMem.stack == nullptr) ? nullptr
		: xTaskCreateStaticPinnedToCore(&TelephonyAnchorClient::rxTaskTrampoline, "tel_media_rx",
			slot->rxMem.bytes, arg, 6, slot->rxMem.stack, slot->rxMem.tcb, 1);
	if (slot->rxTaskHandle == nullptr)
	{
		slot->rxRunning.store(false, std::memory_order_release);
		ESP_LOGE(TAG, "Failed to create Rx task for %s", participantId.c_str());
		slot->rxTaskHandle = nullptr;
		return false;
	}
	ESP_LOGI(TAG, "Rx stream task started for participant %s", participantId.c_str());
	return true;
}

bool TelephonyAnchorClient::startMediaStreams(const std::string& participantId)
{
	ESP_LOGI(TAG, "Starting media streams for participant %s", participantId.c_str());

	// Early-out: this participant's slot already has a LIVE POST stream (re-entrant pre-warm vs
	// answer-time fallback). Snapshot the slot under _mutex, then check under its postMutex —
	// never nested, preserving the original lock discipline. (The Rx task alone is NOT a busy
	// signal — it is primed during ringing by startRxIfNeeded.)
	{
		CallSlot* s = nullptr;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			s = slotForLocked(participantId);
		}
		if (s)
		{
			std::lock_guard<std::mutex> postLock(s->postMutex);
			if (s->postLive.load(std::memory_order_acquire))
			{
				ESP_LOGW(TAG, "startMediaStreams: slot for %s already streaming", participantId.c_str());
				return false;
			}
		}
	}

	// 1. Make sure THIS participant's Rx task + slot are up (allocs the slot if new) so its
	// GET-stream handshake/polling overlaps the POST open below. Fails if all slots are busy.
	if (!startRxIfNeeded(participantId))
	{
		return false;
	}

	std::string baseUrl, sourceDn, bearerHeader;
	CallSlot* slot = nullptr;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		slot = slotForLocked(participantId);
		baseUrl = _baseUrl;
		sourceDn = _sourceDn;
		bearerHeader = _bearerHeader;
	}
	if (!slot)
	{
		return false;   // slot vanished (teardown race)
	}

	// 2. Open this slot's HTTP POST client for outbound audio. On failure the caller invokes
	// stopMediaStreams(participantId), which shuts down and joins this slot's Rx task.
	std::string postUrl = baseUrl + "/callcontrol/" + sourceDn + "/participants/" + participantId + "/stream";
	{
		std::lock_guard<std::mutex> postLock(slot->postMutex);
		// Re-check under the lock: a concurrent caller could have raced past the early-out.
		if (slot->postLive.load(std::memory_order_acquire))
		{
			return false;
		}
		if (slot->postClient == nullptr)
		{
			// First open on this slot (boot/teardown): a cold handshake. The handle is then KEPT
			// WARM across calls on this slot so subsequent opens RESUME its TLS session.
			slot->postClient = makeAuthedClient(postUrl, HTTP_METHOD_POST, 4096, bearerHeader);
			if (!slot->postClient)
			{
				ESP_LOGE(TAG, "Failed to init POST HTTP client");
				return false;
			}
		}
		else
		{
			// Reuse the warm handle: re-point at THIS call's participant + refresh the bearer.
			esp_http_client_set_url(slot->postClient, postUrl.c_str());
			if (!bearerHeader.empty())
			{
				esp_http_client_set_header(slot->postClient, "Authorization", bearerHeader.c_str());
			}
		}

		esp_http_client_set_header(slot->postClient, "Content-Type", "application/octet-stream");

		// write_len = -1 => chunked transfer-encoding (IDF adds Transfer-Encoding; we frame each
		// write ourselves in writeAudio). Do NOT pass 0 (that sent Content-Length:0 and Telephony
		// closed the stream — the old outbound-audio bug).
		const int64_t openT0 = esp_timer_get_time();
		esp_err_t err = esp_http_client_open(slot->postClient, -1);
		if (err != ESP_OK)
		{
			// A REUSED warm handle can be stale; rebuild fresh + retry ONCE (degrades to a cold
			// handshake rather than a failed call).
			ESP_LOGW(TAG, "POST open failed (%s) — rebuilding handle and retrying", esp_err_to_name(err));
			esp_http_client_cleanup(slot->postClient);
			slot->postClient = makeAuthedClient(postUrl, HTTP_METHOD_POST, 4096, bearerHeader);
			err = ESP_FAIL;
			if (slot->postClient)
			{
				esp_http_client_set_header(slot->postClient, "Content-Type", "application/octet-stream");
				err = esp_http_client_open(slot->postClient, -1);
			}
			if (!slot->postClient || err != ESP_OK)
			{
				ESP_LOGE(TAG, "Failed to open chunked HTTP POST stream: %s", esp_err_to_name(err));
				if (slot->postClient) { esp_http_client_cleanup(slot->postClient); slot->postClient = nullptr; }
				return false;
			}
		}
		// Classify by open wall-time (full ECDHE >400ms vs resumed). Telemetry stays aggregate
		// across slots (shared handshake counters).
		const int64_t openMs = (esp_timer_get_time() - openT0) / 1000;
		const bool fullHandshake = (openMs > 400);
		(fullHandshake ? _postFullHandshakes : _postResumedHandshakes).fetch_add(1, std::memory_order_relaxed);
		ESP_LOGI(TAG, "POST open %lld ms -> %s handshake", (long long)openMs, fullHandshake ? "FULL" : "resumed");
		// Both opens above (the first, and the retry on a rebuilt handle) reach here once, and only
		// a successful one. The socket is new, so the option goes on now, before any write (#985).
		applyAudioNodelay(slot->postClient, static_cast<int>(slot - _calls));
		slot->postLive.store(true, std::memory_order_release);
	}
	ESP_LOGI(TAG, "POST (device->Telephony) audio stream OPEN: %s", postUrl.c_str());

	return true;
}

void TelephonyAnchorClient::stopMediaStreams(std::string_view participantId)
{
	// Find this call's slot (snapshot under _mutex; the slot array never moves).
	CallSlot* slot = nullptr;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		slot = slotForLocked(participantId);
	}
	if (!slot)
	{
		return;   // already torn down / never existed
	}

	// Per-slot single-entry gate: a concurrent caller (WS-disconnect vs stop()) loses the CAS and
	// returns at once, so only the winner frees this slot's getClient. RAII clears it on exit.
	bool expected = false;
	if (!slot->tearingDown.compare_exchange_strong(expected, true))
	{
		return;
	}
	struct ClearOnExit {
		std::atomic<bool>& f;
		~ClearOnExit() { f.store(false, std::memory_order_release); }
	} clearOnExit{slot->tearingDown};

	TaskHandle_t rxTask = nullptr;
	SemaphoreHandle_t doneSem = nullptr;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		rxTask = slot->rxTaskHandle;
		// Captured under the same lock. Since #479 rxDoneSem is created once and never replaced,
		// so the local is the slot's one sem for the object's life.
		doneSem = slot->rxDoneSem;
	}

	if (rxTask)
	{
		// Issue #553: cooperative cancellation. Ask the task to stop, and shut down only the
		// socket it published; never touch getClient, which the rx task alone owns. Its next
		// socket call fails at once, and every blocking call is bounded by the client timeout.
		slot->stopRequested.store(true, std::memory_order_release);
		{
			std::lock_guard<std::mutex> lock(slot->getMutex);
			if (slot->getFd >= 0)
			{
				shutdown(slot->getFd, SHUT_RDWR);
			}
		}

		if (doneSem && xSemaphoreTake(doneSem, pdMS_TO_TICKS(2000)) == pdTRUE)
		{
			// It gave the sem and is about to park: reap it (usually within a tick). If it is
			// not suspended yet, allocSlotLocked() reaps it later; the slot stays unallocatable.
			for (int i = 0; i < 10; ++i)
			{
				{
					std::lock_guard<std::mutex> lock(_mutex);
					if (reapParkedRxLocked(*slot) != pd::ReapDecision::Wait) break;
				}
				vTaskDelay(1);
			}
		}
		else
		{
			// Issue #553: never kill it (#421's force-kill could land inside getMutex, _mutex or
			// IDF's global crypto locks). DETACH: it finishes its own bounded exit and parks,
			// and its slot stays unallocatable until reaped. Count it; a task that never exits
			// holds its socket, so past the threshold request the #65 anchor restart.
			int detached;
			{
				// #608: flag and count under one _mutex hold, so a reap (also under _mutex)
				// sees both or neither and can never leave the count stuck.
				std::lock_guard<std::mutex> lock(_mutex);
				slot->rxDetached = true;   // reapParkedRxLocked() takes it back out
				detached = _leakedGetClients.fetch_add(1, std::memory_order_relaxed) + 1;
			}
			ESP_LOGE(TAG, "Rx task for %.*s did not exit in 2 s -- detached, slot held until it parks (%d detached)",
			         static_cast<int>(participantId.size()), participantId.data(), detached);
			if (detached >= kLeakRestartThreshold)
			{
				_restartRequested.store(true, std::memory_order_release);
				ESP_LOGW(TAG, "Detached rx tasks reached %d -- requesting anchor restart", detached);
			}
		}
	}
	else
	{
		// No rx task running — safe to clean up directly.
		std::lock_guard<std::mutex> lock(slot->getMutex);
		if (slot->getClient)
		{
			esp_http_client_close(slot->getClient);
			esp_http_client_cleanup(slot->getClient);
			slot->getClient = nullptr;
		}
	}

	{
		std::lock_guard<std::mutex> lock(slot->postMutex);
		if (slot->postLive.load(std::memory_order_acquire) && slot->postClient)
		{
			// RFC 9112 §7.1 last-chunk so Telephony sees end-of-stream, not an aborted socket.
			esp_http_client_write(slot->postClient, "0\r\n\r\n", 5);
			// Close the REQUEST but KEEP the handle: its TLS session resumes on this slot's next
			// call (no ~1s ECDHE). The handle is freed only on full teardown (closePostClient).
			esp_http_client_close(slot->postClient);
			slot->postLive.store(false, std::memory_order_release);
		}
	}

	// Free the slot back to the pool LAST (after the rx task has exited + given its sem, so no
	// realloc can race the teardown). The warm postClient stays for resumption on the next call.
	{
		std::lock_guard<std::mutex> lock(_mutex);
		freeSlotLocked(*slot);
	}
	ESP_LOGI(TAG, "Media streams stopped for %.*s", static_cast<int>(participantId.size()), participantId.data());
}

void TelephonyAnchorClient::rxTaskTrampoline(void* arg)
{
	auto* a = static_cast<RxTaskArg*>(arg);
	TelephonyAnchorClient* self = a->self;
	CallSlot* slot = a->slot;   // a is the slot's own rxArg (#479): nothing to free
	self->runRxLoop(slot);
	// Issue #554 (#575 review): clear rxRunning FIRST, then give. The give is the task's
	// last touch of the slot before it parks, and startRxIfNeeded() restarts only after
	// reaping the parked task (pd::rxRestartDecision), so a restart can never start a second
	// task while this one still uses the slot.
	slot->rxRunning.store(false, std::memory_order_release);
	// Give the slot's done-sem (created once, #479) so stopMediaStreams() can join. A give
	// nobody takes is drained by the next startRxIfNeeded().
	if (slot->rxDoneSem)
	{
		xSemaphoreGive(slot->rxDoneSem);
	}
	// Issue #553 / #535: park; never self-delete. The owner reaps this task with
	// vTaskDelete() once pd::reapDecision() sees it suspended: one deleter, and no
	// allocation on the exit path. #479: the stack + TCB are the slot's, reused next call.
	for (;;)
	{
		vTaskSuspend(nullptr);
	}
}

void TelephonyAnchorClient::runRxLoop(CallSlot* slot)
{
	// #100: operate on THIS call's slot. Alias the old single-call member names to the slot's
	// handles (references), so the rest of this function — including its keep-running checks and
	// the GET-stream open/read — drives the right call's stream without per-line edits. _audioCb,
	// _baseUrl/_sourceDn/_accessToken and _mutex stay shared members (correct).
	esp_http_client_handle_t& _getClient           = slot->getClient;
	std::mutex&               _getMutex            = slot->getMutex;
	// Issue #553: the stop signal is slot->stopRequested (set by stopMediaStreams()), no
	// longer a nulled rxTaskHandle: the handle now stays until the owner reaps this task.
	auto keepRunning = [slot]() { return !slot->stopRequested.load(std::memory_order_acquire); };
	const std::string&        _activeParticipantId = slot->participantId;

	std::string activePartId;
	std::string baseUrl, sourceDn;
	std::string bearerHeader;
	{
		std::lock_guard<std::mutex> lock(_mutex);
		activePartId = _activeParticipantId;
		baseUrl      = _baseUrl;
		sourceDn     = _sourceDn;
		bearerHeader = _bearerHeader;
	}

	std::string getUrl = baseUrl + "/callcontrol/" + sourceDn + "/participants/" + activePartId + "/stream";

	// Issue #553: this task alone owns _getClient (init/close/cleanup). _getMutex guards
	// only the published socket fd (slot->getFd), which stopMediaStreams() shuts down to
	// unblock us. The lock is NEVER held across the blocking open/fetch/read calls.
	auto teardownGetClient = [this, slot, &_getClient, &_getMutex]() {
		std::lock_guard<std::mutex> lock(_getMutex);
		slot->getFd = -1;   // #553: unpublish before the socket number can be reused
		if (_getClient)
		{
			esp_http_client_close(_getClient);
			esp_http_client_cleanup(_getClient);
			_getClient = nullptr;
		}
	};

	// The /stream endpoint returns 404 (participant not found yet) or 424 (failed
	// dependency) until the call leg is actually connected and media is flowing.
	// startMediaStreams() can fire slightly ahead of that, so retry the open
	// rather than giving up — otherwise inbound audio is lost for the whole call.
	//
	// LATENCY: the client handle is created ONCE and re-opened across retries so
	// the TLS session persists — the Telephony reference examples do the same with
	// keep-alive agents. The old loop tore the client down per attempt, paying a
	// full mbedTLS handshake (~0.5-1s on the S3) per 404, which serialized into
	// multi-second answer-to-audio delays. Now only the first attempt (or a
	// server-closed connection) pays a handshake; a retry is ~one RTT.
	// 240 attempts ≈ 2 min at the 500ms backoff cap: the task is now started at
	// RINGING, so the loop must comfortably outlast a long unanswered ring (the
	// old 40-attempt/~20s ceiling would expire mid-ring and the call would
	// connect with no inbound audio). Teardown still exits it immediately via
	// stopRequested + socket shutdown (#553).
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1 get_status / get_max_attempts: only for the leg makeCall() claimed (an
	// outbound, never a 911/933). Not constexpr here, so every use below takes the override.
	const pd::benchprobe::GetLoopFaults benchGet = pd::benchprobe::takeGetFaults(activePartId);
	const int            kMaxAttempts = benchGet.maxAttempts;
#else
	constexpr int        kMaxAttempts = 240;
#endif
	// #350: consecutive TRANSPORT-level failures — no HTTP response parsed at all —
	// as distinct from a real non-200, which is what the 240-attempt budget exists
	// for. A transport that is actually dead does not heal by being reopened 240
	// times, and each rebuild below pays a full mbedTLS handshake (~0.5-1s on the
	// S3), so grinding the full budget on a dead connection would burn ~4 minutes
	// of handshakes for nothing. 3 is a chosen number, not a derived one.
	constexpr int        kMaxTransportFailures = 3;
	TickType_t           delay        = pdMS_TO_TICKS(50);   // Start fast at 50ms
	bool opened = false;
	int  transportFailures = 0;
	int  forbiddenAfterAnswer = 0;   // #902: consecutive 403s since the far end answered
	// #518: one diagnostic line per DISTINCT refusal status per stream, not per
	// retry and not just the first -- a 404 while the far end is still ringing
	// must not use up the line the 403 needs. At most 4 lines per stream.
	int loggedRefusals[4] = {};
	int loggedRefusalCount = 0;

	{
		std::lock_guard<std::mutex> lock(_getMutex);
		if (keepRunning())
		{
			_getClient = makeAuthedClient(getUrl, HTTP_METHOD_GET, 1024, bearerHeader);
		}
	}

	// #350: rebuild the handle after a transport-level failure instead of reopening
	// it. Reusing a handle whose TLS session died mid-operation is what produced the
	// CORRUPT HEAP panic: the next esp_http_client_open() writes its request headers
	// through mbedTLS's dynamic TX buffers, and esp_mbedtls_add_tx_buffer() freed one
	// whose tail guard the failed attempt had already corrupted (0xbaadbc76, not
	// 0xbaad5678). Holding _getMutex across makeAuthedClient() matches the initial
	// create above — esp_http_client_init() allocates, it does not connect, so this
	// is not a blocking network call under the lock. Re-checks stopRequested under
	// the lock so a teardown racing us cannot resurrect a handle stopMediaStreams()
	// just closed.
	auto recreateGetClient = [&]() -> bool {
		std::lock_guard<std::mutex> lock(_getMutex);
		slot->getFd = -1;   // #553
		if (_getClient)
		{
			esp_http_client_close(_getClient);
			esp_http_client_cleanup(_getClient);
			_getClient = nullptr;
		}
		if (!keepRunning()) return false;
		_getClient = makeAuthedClient(getUrl, HTTP_METHOD_GET, 1024, bearerHeader);
		return _getClient != nullptr;
	};

	int attempt = 0;   // #379: read after the loop (a spent budget is reported)
	if (_getClient)
	{
		for (; attempt < kMaxAttempts && keepRunning(); ++attempt)
		{
			const int64_t openT0 = esp_timer_get_time();
			esp_err_t err = esp_http_client_open(_getClient, 0);
			bool transportFailed = false;
			if (err == ESP_OK)
			{
				// Issue #553: publish the socket so stopMediaStreams() can shut it down without
				// touching the handle, then re-check the flag: a stop that ran before this
				// publish saw fd -1, so we must see its flag instead.
				{
					std::lock_guard<std::mutex> lock(_getMutex);
					slot->getFd = esp_http_client_get_socket(_getClient);
				}
				if (!keepRunning()) break;
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
				// #370/#350 get_sock_shutdown (docs/BENCH_PROBE.md): shut down the socket just published,
				// before the header read below, so that read finds no response. That is the transport
				// failure that sends this loop to rebuild its handle and pay a fresh handshake. Only on the
				// leg makeCall() claimed. fire() runs once a socket is there to shut down, so "fired" means
				// a shutdown was issued. getMutex is held across that one call, as
				// stopMediaStreams does: closePostClient can close this handle from another task, and a
				// shutdown outside the lock could hit a descriptor that was closed and reused.
				if (benchGet.sockShutdownLeg && pd::benchprobe::armedHint(pd::benchprobe::Fault::GetSockShutdown))
				{
					bool benchShut = false;
					int benchRc = -1;
					{
						std::lock_guard<std::mutex> lock(_getMutex);
						if (pd::benchprobe::getSockShutdownDue(benchGet.sockShutdownLeg, slot->getFd) &&
						    pd::benchprobe::fire(pd::benchprobe::Fault::GetSockShutdown))
						{
							benchRc = shutdown(slot->getFd, SHUT_RDWR);
							benchShut = true;
						}
					}
					if (benchShut)
					{
						ESP_LOGW(TAG, "BENCHFAULT get_sock_shutdown applied: shutdown(SHUT_RDWR) on the published GET socket, rc=%d", benchRc);
					}
				}
#endif
			}
			if (err == ESP_OK)
			{
				esp_http_client_fetch_headers(_getClient);
				int status = esp_http_client_get_status_code(_getClient);
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
				// #384 H1 get_status: a real answer reads as the forced refusal. A real 200's
				// body is the live audio stream and never drains, so it is closed unread.
				const pd::benchprobe::GetStatusOverride benchStatus =
					pd::benchprobe::overrideGetStatus(status, benchGet.forcedStatus);
				if (benchStatus.closeUnread)
				{
					std::lock_guard<std::mutex> lock(_getMutex);
					slot->getFd = -1;   // #553: unpublish before the socket is closed
					esp_http_client_close(_getClient);
				}
				status = benchStatus.status;
#endif
				if (status == 200)
				{
					// #100: surface the GET handshake cost — a warm/pre-warmed handle RESUMES (well
					// under ~400 ms), a cold one pays the S3's ~1s software ECDHE. The metric that
					// proves the concurrent-burst wall is lifted.
					const int64_t openMs = (esp_timer_get_time() - openT0) / 1000;
					ESP_LOGI(TAG, "GET open %lld ms -> %s handshake", (long long)openMs, (openMs > 400) ? "FULL" : "resumed");
					opened = true;
					break;
				}
				if (telephony::httpResponseParsed(status))
				{
					// A REAL HTTP response — 404 (participant not found yet) or 424,
					// exactly what this loop was built to wait out. The connection is
					// healthy, so keep the handle and the cheap ~one-RTT retry.
					ESP_LOGW(TAG, "GET stream not ready (HTTP %d), attempt %d/%d", status, attempt + 1, kMaxAttempts);
					// Drain the error body completely so the persistent connection can
					// carry the next attempt (an unread body poisons handle reuse).
					char drainBuf[256];
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
					// #384 H1: a 200 closed unread above has no connection left to read.
					int firstChunk = benchStatus.closeUnread ? 0 : esp_http_client_read(_getClient, drainBuf, sizeof(drainBuf));
#else
					int firstChunk = esp_http_client_read(_getClient, drainBuf, sizeof(drainBuf));
#endif
					bool seen = false;
					for (int i = 0; i < loggedRefusalCount; ++i) seen = seen || (loggedRefusals[i] == status);
					if (!seen && loggedRefusalCount < 4)
					{
						// #518: on .244 every anchored call's GET answered 403 for all 240
						// attempts, and the log said only the status. Once per distinct
						// status, say which URL and what the server said (3CX names the
						// reason in the body). The URL carries no credential -- the token
						// is a header -- and the body is 3CX's error text, truncated to
						// 200 bytes, with control characters blanked so a CR/LF in it
						// cannot split the line on a syslog collector.
						loggedRefusals[loggedRefusalCount++] = status;
						const int shown = firstChunk > 0 ? (firstChunk < 200 ? firstChunk : 200) : 0;
						for (int i = 0; i < shown; ++i)
							if (static_cast<unsigned char>(drainBuf[i]) < 0x20) drainBuf[i] = ' ';
						ESP_LOGW(TAG, "GET stream refused (HTTP %d) for %s: %.*s", status, getUrl.c_str(),
							shown, drainBuf);
					}
					while (firstChunk > 0 &&
						esp_http_client_read(_getClient, drainBuf, sizeof(drainBuf)) > 0) {}
					transportFailures = 0;
					forbiddenAfterAnswer = telephony::nextGetForbiddenCount(forbiddenAfterAnswer, status);
					if (telephony::getForbiddenGivesUp(forbiddenAfterAnswer,
						slot->getFailFast.load(std::memory_order_acquire)))
					{
						// #902: the path's shape only; the host and the route DN (it can be a
						// DID) stay out. The first 403's body and URL are in #518's line above.
						ESP_LOGW(TAG, "GET stream: HTTP 403 on %d consecutive attempts for "
							"/callcontrol/<dn>/participants/%s/stream -- giving up now, not at attempt %d (#902)",
							forbiddenAfterAnswer, activePartId.c_str(), kMaxAttempts);
						attempt = kMaxAttempts;   // the spent-budget give-up below (MediaNeverOpened), as before
						break;
					}
				}
				else
				{
					// #350: this is NOT a server saying "not ready" — no HTTP response was
					// parsed at all (see telephony::httpResponseParsed for why -1 and 0 both
					// mean that). Treating it like a 404 is what reused a dead connection.
					// Deliberately NOT drained: there is no body to drain, and reading a
					// transport that just failed is the thing being avoided.
					ESP_LOGW(TAG, "GET stream transport failure (no HTTP response, status=%d), attempt %d/%d",
						status, attempt + 1, kMaxAttempts);
					transportFailed = true;
				}
			}
			else
			{
				// #350: this previously read "esp_http_client re-establishes the transport
				// on the next open, so still no per-retry teardown needed" — that
				// assumption is the other half of the crash. A failed open can leave
				// mbedTLS's dynamic buffers half-built, and the next open() frees them.
				ESP_LOGW(TAG, "GET stream open failed (%s), attempt %d/%d", esp_err_to_name(err), attempt + 1, kMaxAttempts);
				transportFailed = true;
			}

			if (transportFailed)
			{
				if (++transportFailures >= kMaxTransportFailures)
				{
					ESP_LOGE(TAG, "GET stream: %d consecutive transport failures — giving up "
						"rather than reopening a dead connection %d more times",
						transportFailures, kMaxAttempts - attempt - 1);
					break;
				}
				if (!recreateGetClient())
				{
					ESP_LOGW(TAG, "GET stream: could not rebuild client after transport failure — giving up");
					break;
				}
			}

			if (keepRunning())
			{
				vTaskDelay(delay);
				delay = (delay * 2 > pdMS_TO_TICKS(500)) ? pdMS_TO_TICKS(500) : delay * 2;
			}
		}
	}

	if (!opened)
	{
		ESP_LOGW(TAG, "GET (Telephony->device) stream never opened — no inbound audio");
		teardownGetClient();
		// #379: refused for the whole budget and nobody is tearing the call down, so
		// nothing else will drop this leg. Report it; RequestsHandler drops it unless it
		// is a 911/933 (#604). Not dropCall(): its stopMediaStreams() joins this task.
		if (attempt >= kMaxAttempts && keepRunning())
		{
			EventCallback evCb;
			{
				std::lock_guard<std::mutex> lock(_mutex);
				evCb = _eventCb;
			}
			if (evCb) evCb(CallEvent{CallEvent::MediaNeverOpened, activePartId, "", ""});
		}
		return;
	}
	ESP_LOGI(TAG, "GET (Telephony->device) audio stream OPEN: %s", getUrl.c_str());

	alignas(2) char readBuf[514]; // +1 for carry byte, +1 for alignment padding; alignas(2) for safe int16_t reinterpret_cast
	bool hasCarry = false;
	char carryByte = 0;
	int rxReads = 0;
	while (keepRunning())
	{
		int bytesRead = 0;
		if (hasCarry)
		{
			readBuf[0] = carryByte;
			int res = esp_http_client_read(_getClient, readBuf + 1, sizeof(readBuf) - 1);
			if (res <= 0)
			{
				break;
			}
			bytesRead = 1 + res;
			hasCarry = false;
		}
		else
		{
			int res = esp_http_client_read(_getClient, readBuf, sizeof(readBuf) - 1);
			if (res <= 0)
			{
				break;
			}
			bytesRead = res;
		}

		if (bytesRead % 2 != 0)
		{
			carryByte = readBuf[bytesRead - 1];
			hasCarry = true;
			bytesRead -= 1;
		}

		if (bytesRead == 0)
		{
			continue;
		}

		// #100: log only the FIRST inbound chunk (confirms the GET stream is live); the periodic
		// per-100-chunk log × N concurrent calls flooded the UART (serial loss). ESP_LOGD for more.
		if (rxReads == 0)
		{
			ESP_LOGI(TAG, "GET read: first chunk %d bytes <- Telephony (%s)", bytesRead, activePartId.c_str());
		}
		rxReads++;

		// Issue #284: fixed on-stack buffer + string_view, not a std::string
		// copy -- this runs once per inbound audio chunk. SBO-safe in practice
		// today (3CX participant ids are short numerics, same premise
		// MediaBridge::kMohParticipantIdBufSize rests on), but unconditionally
		// so rather than relying on that staying true. Refuse rather than
		// truncate on overflow, same guard MediaBridge::feedMohTick() uses for
		// the identical reason: a truncated id could be mistaken for a
		// different call downstream.
		AudioRxCallback audioCb;
		constexpr size_t kPartIdBufSize = 32;
		char partIdBuf[kPartIdBufSize];
		size_t partIdLen = 0;
		bool partIdOk = true;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			audioCb = _audioCb;
			partIdLen = _activeParticipantId.size();   // #100: alias of slot->participantId — routes rx to this call
			if (partIdLen >= sizeof(partIdBuf))
			{
				partIdOk = false;
			}
			else
			{
				std::memcpy(partIdBuf, _activeParticipantId.data(), partIdLen);
			}
		}

		if (audioCb && partIdOk)
		{
			// Process raw bytes into linear PCM16 samples (each sample is 2 bytes, little-endian)
			size_t sampleCount = bytesRead / sizeof(int16_t);
			const int16_t* pcmSamples = reinterpret_cast<const int16_t*>(readBuf);
			if (sampleCount > 0)
			{
				audioCb(std::string_view(partIdBuf, partIdLen), pcmSamples, sampleCount);
			}
		}
	}

	teardownGetClient();
}

#endif
