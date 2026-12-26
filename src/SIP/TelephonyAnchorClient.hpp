#ifndef TELEPHONY_ANCHOR_CLIENT_HPP
#define TELEPHONY_ANCHOR_CLIENT_HPP

#include "AnchorClient.hpp"
#include "RecentIdRing.hpp"   // Issue #554
#include "EmergencyCall.hpp"  // #949: pbx::EmergencyDialMark
#include "ParkedTaskReap.hpp" // Issue #553: pd::ReapDecision
#include "RtpTaskSlots.hpp"   // #1116: pd::rtpslots::kSweepStackBytes
#include "AnchorWedge.hpp"    // Issue #667: pd::anchorSlotLooksWedged
#include "TelephonyAnchorLogic.hpp"   // #951: telephony::BearerHeader (the ESP block below includes it again)
#include <mutex>
#include <string>
#include <string_view>
#include <atomic>
#include <functional>

#if defined(ESP_PLATFORM) || defined(ESP32)
#include "esp_websocket_client.h"
#include "esp_http_client.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"   // #43: WS event work queue
#include "freertos/semphr.h"  // #43: worker-pool done semaphore (+ existing _rxDoneSem)
#include "PsramTask.hpp"      // #479: pd::StaticTaskSlot (the slot's tel_media_rx stack + TCB)
#include "TelephonyAnchorLogic.hpp"   // #379: telephony::AnchorOwnLegs
#include "SosStatusGet.hpp"           // #948: telephony::SosBodyArena, SosWitness
#include "UnslottedDrop.hpp"   // #949
#endif

#include "PoolConfig.hpp"     // #100: POCKETDIAL_MAX_ANCHOR_CALLS (per-call slot count)

class TelephonyAnchorClient : public AnchorClient
{
public:
	TelephonyAnchorClient();
	~TelephonyAnchorClient() override;

	bool init(const std::string& baseUrl,
	          const std::string& clientId,
	          const std::string& clientSecret,
	          const std::string& sourceDn) override;

	bool start() override;
	void stop() override;
	bool isConnected() const override;
	bool controlLinkUp() const override;   // #1180
	bool loginRefused() const override;
	bool isStreaming() const;
	bool makeCall(const std::string& destination, std::string* ownLegOut = nullptr) override;
	bool ownLegRemovedSinceNamed(const std::string& ownLeg) override;   // #1095
	void releaseRemovedLeg(const std::string& ownLeg) override;         // #1103
	void noteEmergencyDialed(std::chrono::steady_clock::time_point now) override { _emergencyDial.note(now); }   // #949
	bool answerCall(const std::string& participantId) override;
	bool dropCall(const std::string& participantId) override;
	void setEventCallback(EventCallback cb) override;
	bool writeAudio(std::string_view participantId, const int16_t* pcmSamples, size_t count) override;
	void registerAudioRxCallback(AudioRxCallback cb) override;
	void tick() override;   // non-blocking; runs the _outboundActive reconcile watchdog (ESP only)
	void setRewarmIntervalSec(uint32_t sec) override;  // #107: idle TLS re-warm cadence (s); 0 = off

	// A real provider: makeCall()/resolveOutboundLeg() hand back a DISTINCT
	// participant id per call (TelephonyAnchorClient.cpp:418, "#100: let the engine
	// bind this call's session now"), which is what the engine's rx-audio fan-out
	// keys on — so unlike the loopback mock this can genuinely be driven
	// concurrently, and the binding limit is the engine's array size rather than
	// anything in here.
	//
	// The practical ceiling is NOT sockets or RAM (both were lifted: PSRAM task
	// stacks, a 48-entry LWIP pool). It is that the ESP32-S3 has no ECC
	// acceleration, so every TLS handshake is roughly a second of CPU and a cold
	// start opens two per call (the GET and POST audio streams). Past about four
	// simultaneous handshakes both cores saturate, the idle tasks starve and the
	// task watchdog trips, while the extra calls finish handshaking too late to
	// bridge anything. drawbridge validated 4 on this same silicon as the point
	// where calls still bridge with no playout glitches and the next one is cleanly
	// refused with 503 rather than attempted and dropped.
	unsigned maxConcurrentCalls() const override { return POCKETDIAL_MAX_ANCHOR_CALLS; }

	// Counts of POST media-stream opens by handshake type (set in startMediaStreams from the
	// open's wall time — a full S3 ECDHE is always >~400ms, a resumed session well under).
	void getTlsHandshakeStats(uint32_t& fullOut, uint32_t& resumedOut) const override
	{
		fullOut    = _postFullHandshakes.load(std::memory_order_relaxed);
		resumedOut = _postResumedHandshakes.load(std::memory_order_relaxed);
	}

private:
	std::string _baseUrl;
	std::string _clientId;
	std::string _clientSecret;
	std::string _sourceDn;

	std::atomic<bool> _running{false};
	std::atomic<bool> _connected{false};
	// #949: when an extension last dialed 911/933. While it is open an inbound call may be a PSAP calling
	// back, so the event worker announces it without the caller lookup. Atomic, no lock.
	pbx::EmergencyDialMark _emergencyDial;
	// #465: cached "Bearer <token>" once per token fetch, avoiding per-request heap allocation; guarded by _mutex.
	// #951: reserved once by init() for the longest token accepted, so the install assigns inside its
	// capacity and _mutex never covers a reallocation; its storage is PSRAM where there is any. It is the
	// only copy of the token (the raw one is gone). The readers copy it out as before: `std::string s =
	// _bearerHeader;` converts through BearerHeader::operator std::string.
	telephony::BearerHeader _bearerHeader;
	// #100: count of outbound makeCall()s in flight whose own leg is NOT yet resolved (the window
	// between the makecall POST and resolveOutboundLeg keying the slot). While > 0, the WS
	// classifier treats an UNmatched upset as a probable far-leg of an in-flight outbound call
	// rather than a new inbound — so an early upset can't false-ring the extensions. This is the
	// per-slot successor to the old single pre-POST _outboundActive flag.
	std::atomic<int>  _outboundPending{0};
	std::atomic<int64_t> _outboundPendingSinceUs{0};   // #888: when the oldest pending makeCall began (witness only)

	// #100: outbound/inbound disambiguation, the answer-once one-shot, the makecall-wedge timestamp
	// and the inbound announce-once id all moved ONTO the per-call CallSlot (see the struct below),
	// since each concurrent call needs its own. The shared globals here are only the aggregate TLS
	// handshake telemetry and the watchdog/re-warm bookkeeping.
	// Lifetime counts of POST media-stream opens by TLS handshake type (full ECDHE vs resumed).
	// Surfaced in /api/status telemetry; cross-platform so the host build links the getter.
	std::atomic<uint32_t> _postFullHandshakes{0};
	std::atomic<uint32_t> _postResumedHandshakes{0};
	// One-shot guard: the watchdog spawns at most one reconcile worker at a time.
	std::atomic<bool> _reconcileInFlight{false};
	// Monotonic (esp_timer) timestamp of the last reconcile spawn. #94: the reconcile GET
	// fails with sock<0 while a call holds the TLS sockets, so without a floor the watchdog
	// re-spawned every 1 Hz tick — busy-looping failed connects and ADDING socket pressure.
	// tick() enforces a minimum interval between spawns. Atomic: read on the SIP task,
	// written by the reconcile worker.
	std::atomic<int64_t> _lastReconcileUs{0};
	// Resolved device_id for the device-specific makecall transport, guarded by _mutex. Empty
	// until lazily resolved; cleared on WS disconnect so a device registration flap re-resolves.
	std::string       _deviceId;

	// ── #107: idle TLS re-warm heartbeat ─────────────────────────────────────────
	// Operator-configurable cadence (SECONDS) at which tick() refreshes the persistent POST
	// media-stream TLS session WHILE IDLE, so even the first call after a long quiet stretch
	// resumes its session instead of paying the S3's ~1s software-ECDHE cold handshake (the
	// old answer-time dead air). 0 = disabled. Default 3600 s (1 h); driven from NVS via
	// setRewarmIntervalSec(). Today this is a single PBX-wide cadence (one active anchor); when
	// multi-carrier/multi-call lands (#100) it becomes per-provider. Atomic: written by the
	// config setter, read on the SIP tick.
	std::atomic<uint32_t> _rewarmIntervalSec{3600};
	// One-shot guard so repeated ticks can't double-spawn the re-warm worker.
	std::atomic<bool>     _rewarmInFlight{false};
	// Monotonic (esp_timer) timestamp of the last re-warm spawn; 0 = unseeded (the first idle
	// tick seeds it so the first re-warm fires one full interval after boot, not immediately).
	std::atomic<int64_t>  _lastRewarmUs{0};

	EventCallback   _eventCb;
	AudioRxCallback _audioCb;

	mutable std::mutex _mutex;
	// #100: the POST/GET handle mutexes are now per-CallSlot (postMutex/getMutex in the struct
	// below) — one media stream per concurrent call. _mutex still guards slot alloc/free + the
	// shared credential/token fields.

	// Token lifetime measured against the monotonic timer (not wall clock, so no
	// SNTP dependency). Derived from the JWT's own exp/iat claims, NOT from the
	// OAuth expires_in field — Telephony reports expires_in:60 but the JWT is valid ~1h,
	// and re-issuing a token invalidates the one the active media streams hold.
	//
	// Issue #344: atomic, not plain int64_t guarded by _mutex. fetchToken() writes
	// both under _mutex, but tokenExpiringSoon() (and therefore #336's
	// requestRestartIfTokenStale(), called from the WS client's own task) reads
	// them WITHOUT _mutex — and ensureToken() calls tokenExpiringSoon() from
	// WITHIN a _mutex-held scope, so having tokenExpiringSoon() itself take
	// _mutex would deadlock on that path. Atomics sidestep the lock-ordering
	// problem entirely rather than threading a "caller may or may not already
	// hold the lock" contract through a const getter.
	std::atomic<int64_t> _tokenObtainedUs{0};
	std::atomic<int64_t> _tokenLifetimeUs{0};

#if defined(ESP_PLATFORM) || defined(ESP32)
	// #862: the token response is read into one of these three arenas, which live as long as the
	// client, so the body read allocates no buffer. #951 slice 1: fetchToken also builds its request,
	// the lifetime decode's scratch and the WebSocket header in the claimed arena; what stays is
	// esp_http_client_init and TLS. One is for the
	// ordinary lane, one for a 911/933, one for the background refresh. Each is claimed with an
	// atomic flag (never a mutex) and held across the socket read; a second fetch on the same lane is
	// turned away. The 911/933 lane never waits for, and is never turned away by, an ordinary fetch.
	telephony::TokenLanes _tokenLanes;
	// #862 (ruling 2 on #945): a token response is installed only if its request was issued after the
	// installed token's. installIfNewer() is called under _mutex, with the token's own assignment.
	telephony::TokenInstallGate _tokenGate;

	esp_websocket_client_handle_t _wsClient   = nullptr;
	telephony::ControlWsClose     _wsClose;   // #1035: retrying after a server close frame
	// ── #100: per-call media slot ────────────────────────────────────────────────
	// The anchor shares ONE control plane (WS + ctrl HTTPS + token) but bridges up to
	// POCKETDIAL_MAX_ANCHOR_CALLS concurrent calls, each with its OWN media streams. Every
	// field here is exactly what the old single-call anchor held, now replicated per call and
	// keyed by the participant id (the leg WE control). participantId=="" means a free slot.
	// Alloc/free + participantId + the outbound flags are guarded by _mutex; the media handles
	// by the slot's own postMutex/getMutex (same discipline as the old single _post/_getMutex).
	// The persistent warm postClient is kept alive across calls on this slot for TLS-session
	// resumption (handle!=null no longer means "streaming"; postLive does).
	struct CallSlot;
	// Arg handed to a slot's rx task so the static trampoline knows its slot. Lives in the
	// slot (#479 follow-up) and is set once at construction: self/slot never change.
	struct RxTaskArg { TelephonyAnchorClient* self; CallSlot* slot; };
	struct CallSlot
	{
		std::string              participantId;          // "" = free (guarded by _mutex)
		std::atomic<bool>        outboundActive{false};
		std::atomic<bool>        outboundAnswered{false};
		// #667: the PBX lists this outbound leg with a live, not-yet-Connected status
		// (Dialing): the far end is ringing, so tick() must not count the slot as wedged.
		std::atomic<bool>        ringing{false};
		int64_t                  outboundActiveSetUs = 0; // guarded by _mutex
		std::string              inboundSignaledPartId;   // Incoming fired once (guarded by _mutex)
		std::string              farPartId;               // far-leg participant id — populated at Connected so Remove can match it (guarded by _mutex)
		// Telephony repeats an unresolved Upset every ~750ms. Without these, each repeat spawned its own
		// worker, and kWsWorkers==POCKETDIAL_MAX_ANCHOR_CALLS let up to 4 run truly concurrently —
		// each paying its OWN cold getLegStatus() handshake (a fresh esp_http_client per call, so
		// TLS session resumption never kicks in) for what is the SAME still-pending call. upsetInFlight
		// gates this to one status check at a time per slot; a repeat that lands mid-check sets
		// upsetPending instead of spawning a duplicate, and the in-flight worker rechecks once more
		// before clearing the flag — so a genuine Dialing->Connected transition that arrives mid-check
		// is never silently dropped (only identical-phase repeats are collapsed).
		std::atomic<bool>        upsetInFlight{false};
		std::atomic<bool>        upsetPending{false};
		esp_http_client_handle_t postClient = nullptr;
		std::atomic<bool>        postLive{false};         // guarded by postMutex
		esp_http_client_handle_t getClient  = nullptr;
		TaskHandle_t             rxTaskHandle = nullptr;
		// Issue #479: this slot's tel_media_rx stack + TCB, allocated once at construction.
		// Invariant: a task is created on it only while rxTaskHandle is nullptr, and the
		// handle is cleared only by reapParkedRxLocked() after the old task has PARKED
		// (#553/#608). A detached or still-running rx keeps the handle, so the slot stays
		// busy and allocSlotLocked()/startRxIfNeeded() refuse rather than reuse the memory.
		pd::StaticTaskSlot       rxMem;
		RxTaskArg                rxArg{nullptr, nullptr};   // #479: the rx task's arg, no per-call new
		SemaphoreHandle_t        rxDoneSem    = nullptr;
		std::atomic<bool>        tearingDown{false};      // single-entry gate for stopMediaStreams(slot)
		// Issue #554: true from just before the rx task is created until it has given
		// rxDoneSem on its way out. rxTaskHandle is never cleared by a task that exits on
		// its own, so a set handle with this false means "exited", not "polling".
		std::atomic<bool>        rxRunning{false};
		// Issue #553 (cooperative cancellation): stopMediaStreams() sets stopRequested and
		// shuts down only getFd, the socket the rx task published under getMutex (-1 when it
		// has none). It never touches getClient: the rx task alone owns that handle.
		std::atomic<bool>        stopRequested{false};
		int                      getFd = -1;              // guarded by getMutex
		bool                     rxDetached = false;      // #608: counted in _leakedGetClients; guarded by _mutex
		bool                     ownLegHeld = false;      // #379: 3CX named this outbound leg as ours (or #349 adopted it); guarded by _mutex
		// #902: makeCall's own leg for a non-emergency call: a run of 403s on its GET stream
		// gives up early (telephony::getForbiddenGivesUp). False for a 911/933
		// and for every inbound leg, which keep the whole budget.
		std::atomic<bool>        getFailFast{false};
		// #862 (ruling 1 on #945): non-zero when this is makeCall's own leg for a 911/933, from the moment
		// its slot is keyed until the slot is freed; the value is that call's number (EmergencyScope::id()).
		// A 911/933 whose POST is answered 401 fetches regardless; when it does and this slot's media is up
		// (postLive, or an open GET handle) it leaves token_sos_live_fetch_862 naming both calls, for #952's
		// bench to count (telephony::sosRetryOn401). The inbound legs, a PSAP callback among them, are not
		// marked: the client cannot tell them from any other inbound leg, so this sees only the 911/933s
		// the anchor placed.
		std::atomic<std::uint32_t> emergency{0};
		mutable std::mutex       postMutex;              // guards postClient (writeAudio/stop)
		std::mutex               getMutex;                // guards getClient (runRxLoop/stop)
	};
	CallSlot _calls[POCKETDIAL_MAX_ANCHOR_CALLS];
	// Issue #554 (b): legs we dropped recently. An upsert for one of them must not
	// claim a slot and start rx/POST again. Guarded by _mutex.
	RecentIdRing<8, 64> _droppedLegs;
	// Issue #379: legs this PBX created. An upsert for one that no outbound slot holds is
	// never announced as an inbound call (telephony::inboundAnnounceAllowed). Guarded by _mutex.
	telephony::AnchorOwnLegs _ownLegs;
	// Issue #379: the number of the last Upset/Remove the WS task took, in arrival order;
	// queued work carries its own, so a Remove releases only later upserts. Guarded by _mutex.
	uint64_t _wsSeq = 0;
	// #1101, log only: Removes that named no slot while an active one had no recorded far leg
	// (telephony::slotsWithoutFarLeg), since boot. Guarded by _mutex.
	uint32_t _removesFarUnknown = 0;
	// #888 witness only, never a decision; guarded by _mutex. Sightings per partId of the unmatched
	// upserts, the witness lines logged so far (rate limit), and whether the cap line was handed out.
	struct WitnessSeen { char id[24]; uint16_t seen; };
	WitnessSeen _witnessSeen[8] = {};   // ponytail: 8 partIds, least-seen evicted; a bigger table if a capture needs more
	uint16_t    _witnessLines = 0;
	bool        _witnessCapNoted = false;
	// Slot lookup/alloc (caller holds _mutex). slotForLocked returns the slot whose
	// participantId matches (nullptr if none); allocSlotLocked claims a free slot for a new
	// participant (nullptr if all busy). freeSlotLocked clears a slot back to free.
	// string_view (issue #218 follow-up): writeAudio() can now be called from
	// HoldMusic's real-time pacing task with a participant id that lives in a
	// fixed on-stack buffer, not a std::string -- this must stay allocation-
	// free on that path. Every other call site already holds a std::string,
	// which converts for free.
	CallSlot* slotForLocked(std::string_view participantId);
	CallSlot* allocSlotLocked(const std::string& participantId);
	void      freeSlotLocked(CallSlot& slot);
	// #888 witness only (caller holds _mutex; the caller logs after releasing it, never inside).
	// witnessSightingLocked: Sampled (seen = this sighting's index) for a partId's first sighting and
	// every 16th, Skipped otherwise, and CapReached once per boot when the line cap is first hit.
	// noteWitnessCap logs the one cap line for a CapReached tick; call it outside _mutex.
	// countOutboundLocked returns the unanswered in-flight outbound count (filling inflight[0..cap)
	// when given, and never counting past cap then), and sets active (outbound slots with an active
	// call, answered or not) and pending.
	enum class WitnessStatus : uint8_t { Skipped, Sampled, CapReached };
	struct WitnessTick { WitnessStatus status = WitnessStatus::Skipped; uint16_t seen = 0; };
	WitnessTick witnessSightingLocked(const std::string& partId);
	static void noteWitnessCap(const WitnessTick& tick);
	// partId (#977, Rule 5): the id of the upsert being classified. The sweep's hold counts in pending only for an
	// id _pendingSeen first noted within the armed window (_orphanArm); nullptr (a caller that announces nothing): the hold counts.
	int         countOutboundLocked(std::string* inflight, size_t inflightCap, int& active, int& pending,
	                                const std::string* partId = nullptr) const;
	// Issue #553: delete a slot's rx task only once it has parked (pd::reapDecision);
	// clears rxTaskHandle on Reap. Caller holds _mutex.
	pd::ReapDecision reapParkedRxLocked(CallSlot& slot);

	// Control-plane HTTPS handle (participant drop / answer; makeCall uses a fresh client).
	// performCtrl closes the connection after each success but keeps the handle, so the next
	// request reconnects with the cached TLS session ticket (#884) instead of riding a socket
	// 3CX may have reaped. Guarded by _ctrlMutex; never touched under _mutex.
	esp_http_client_handle_t      _ctrlClient = nullptr;
	// Set by the handle's HTTP_EVENT_ON_CONNECTED hook when perform() had to connect (a request
	// that never sets it reused an open socket). Written inside perform(), so under _ctrlMutex.
	bool                          _ctrlConnected = false;
	std::mutex                    _ctrlMutex;

	// Persistent GET connection for the read-body status calls (getLegStatus, reconcileParticipantId,
	// getParticipantCaller, resolveDevice's /devices fallback, resolveOutboundLeg's legacy-path
	// GET) — everything that used to go through httpGetBody() on a fresh esp_http_client each time.
	// A fresh client every call meant save_client_session bought NOTHING (destroying the handle
	// throws the cached ticket away with it), so N concurrent callers (e.g. N outbound calls each
	// resolving their own leg's status under a burst) each paid their own full ~800ms-1s software
	// ECDHE, contending for the S3's single crypto-bound core on top of the media streams' own cold
	// opens — hardware-confirmed as the dominant chunk of the dead-air-to-bridge delay under
	// concurrency. Same fix shape as _postClient/_ctrlClient: keep the handle warm (close, not
	// cleanup, between calls) so a reconnect RESUMES instead of re-doing the ECDHE. One handle
	// serializes these reads across concurrent calls, which is a non-issue here — the S3 can't
	// parallelize the crypto anyway, so serializing turns N concurrent cold handshakes into N
	// sequential ~100-150ms resumed ones instead. Guarded by _statusMutex; never touched under _mutex.
	esp_http_client_handle_t      _statusClient = nullptr;
	std::mutex                    _statusMutex;
	// #941 (Rule 5): the 911/933 lane's own status-GET handle, built at start() by
	// warmStatusConnection() so its TLS ticket starts warm (the #107 re-warm covers the POST slots
	// only, so after a long idle the first 911 may pay a cold handshake). Only an emergency
	// makeCall() uses it (httpGetBody sosLane), so a 911 never takes _statusMutex and never waits
	// behind another task's status GET. No mutex is held across its I/O: _sosStatusBusy is a
	// lock-free claim. #948: nothing on the 911 path waits for it. A GET that finds it held takes
	// the fallback (an error, the call takes the conservative route); closeSosStatusClient() waits
	// at most telephony::kSosClaimBoundUs, then leaves the handle to the GET that holds it. Never
	// touched under _mutex.
	esp_http_client_handle_t      _sosStatusClient = nullptr;
	std::atomic<bool>             _sosStatusBusy{false};
	// #948: the sos GET's body arena, reserved with the handle (start()'s warm GET is the first to
	// need it) and freed with it, both under the claim. A body that does not fit is an error, never
	// truncated. 16 participant objects at 768 B: telephony::sosBodyArenaBytes() gives the basis.
	// ~SosBodyArena frees it without the claim, which is safe: this client is a member of
	// RequestsHandler (RequestsHandler.hpp:2483), whose destructor stops the anchor first
	// (RequestsHandler.cpp:765, _anchorClient->stop(), which drains through closeSosStatusClient())
	// and which on the device never runs at all (RequestsHandler.hpp:2203, "the handler lives as
	// long as the device"). A GET in flight at destruction would already be a use of a destroyed
	// `this` (makeCall and httpGetBody read _mutex, _baseUrl and the callbacks), claim or no claim.
	telephony::SosBodyArena          _sosBody;
	telephony::SosWitness         _sosWitness;
	telephony::SosBodyWitness     _sosBodyWitness;   // #948: the largest sos body this boot, for sizing the arena
	static constexpr std::size_t  kSosBodyArenaBytes = telephony::sosBodyArenaBytes(POCKETDIAL_MAX_ANCHOR_CALLS);

	// #100: the rx task handle, its done-sem, and the stopMediaStreams() single-entry gate are now
	// per-CallSlot (rxTaskHandle / rxDoneSem / tearingDown in the struct above) — one rx pump per
	// concurrent call, each torn down independently.

	// Issue #65 / #553: on the rare 2 s join-timeout path stopMediaStreams() no longer kills
	// the rx task (#553: no external vTaskDelete, ever). It DETACHES it: the task finishes
	// its own bounded exit and parks, and its slot stays unallocatable until reaped. A task
	// that never exits would hold its socket, so detaches are counted here and, once
	// kLeakRestartThreshold accumulate, a full anchor stop()/start() cycle is requested.
	// The restart runs OFF the SIP task (tick() only spawns the worker — it never blocks).
	std::atomic<int>  _leakedGetClients{0};
	std::atomic<bool> _restartRequested{false};
	std::atomic<bool> _restartInFlight{false};
	telephony::StartRetry _startRetry;       // #1180: a start() that failed is tried again
	bool anyCallUp();                        // #1180: a restart would end or refuse a call
	std::atomic<bool> _loginRefused{false};  // #1180: 3CX refused the credentials in the last token request
	// How many leaked GET sockets we tolerate before forcing a reclaiming restart. The
	// pool is 16 and the anchor itself needs 3 persistent sockets + SIP/dashboard/SSH,
	// so a handful of leaks is the safe ceiling before sockets start starving.
	static constexpr int kLeakRestartThreshold = 3;
	// The full stop()/start() reclaim cycle; runs on tel_maint, off-SIP.
	static void restartTaskTrampoline(void* arg);
	// #658: one persistent tel_maint task runs restart, re-warm, reconcile and token refresh. tick() sets the
	// job's in-flight gate and a notify bit; the task runs the body and clears the gate. Created
	// once by the first start() and never deleted (restart runs stop()/start() on it).
	static constexpr uint32_t kMaintRestart   = 1u << 0;
	static constexpr uint32_t kMaintRewarm    = 1u << 1;
	static constexpr uint32_t kMaintReconcile = 1u << 2;
	// #862 (#945): the background token refresh. tick() wakes it when the token is within
	// kMaintRefreshMarginUs of expiry (telephony::maintRefreshWakeDue) and sets _maintRefreshInFlight;
	// the job decides again (telephony::TokenLanes::maintRefreshWanted), fetches on the Maintenance lane
	// if it should, and clears the gate last. _lastMaintRefreshUs is the floor's stamp (0: never woken).
	static constexpr uint32_t kMaintTokenRefresh = 1u << 3;
	std::atomic<bool>    _maintRefreshInFlight{false};
	std::atomic<int64_t> _lastMaintRefreshUs{0};
	// #977: the orphan sweep. A 911/933 whose #349 window ended with every participant-list read errored is still
	// refused (503), as on main. makeCall() then arms a sweep (telephony::orphanSweepWanted) with three atomic
	// stores and a wake: no lock, no I/O, no wait, so the caller's 503 is not delayed. The sweep, on its own task tel_sweep,
	// reads the list again on the ordinary status lane within telephony::kOrphanSweepWindowUs of the arm and
	// DROPS the one leg that shows (never two: one may be a PSAP callback). Until it ends, or the bound passes,
	// _orphanHoldUntilUs makes the WS classifier ignore an unmatched upsert as it does while a makeCall is
	// pending, so the orphan's repeat upsert is not promoted to an inbound call before the drop.
	// The arm: its time, POST seq, arm seq and the number the 911/933 dialed, written and taken as one snapshot under
	// _mutex (no I/O inside), so a take never pairs one arm's window with another's number. The window is (post, arm].
	telephony::OrphanArmSlot _orphanArm;
	// Set when a 911/933 makeCall succeeded WITHOUT a resolved own leg: a live call with no slot, which looks like an
	// orphan to any sweep. Once set, every sweep ends before a drop; sticky until reboot. A flag, not a POST seq:
	// _wsSeq starts at 0, so a 911 as the first call after boot has a POST seq of 0.
	telephony::UnslottedRecord _unslottedEmergency;
	std::atomic<int64_t>  _orphanHoldUntilUs{0};   // esp_timer time the hold lasts to; 0: no hold
	telephony::OrphanSweepWitness _orphanWitness;
	// The ids first upserted, within the sweep's window (its POST to its arm), while a makeCall was pending (guarded by
	// _mutex): the orphan is one, a PSAP callback is not.
	// The hold covers only these, and the sweep drops only one of these (Rule 5 review of #1040).
	telephony::PendingSeenIds<8, telephony::kParticipantIdBytes> _pendingSeen;
	// The sweep's drop: a fresh-client POST, never performCtrl()'s _ctrlMutex, so answerCall() cannot queue behind it.
	// statusOut: the HTTP status, <= 0 when no response was read (#949).
	bool dropOrphanLeg(const std::string& leg, int64_t budgetUs = telephony::kOrphanOpBudgetUs, int* statusOut = nullptr);
	// #949: a 911/933's own leg when no call slot came free. On the 911's thread it only records the leg, so no request
	// and no _ctrlMutex holds back the 503 and the NOT ROUTED notice; tel_sweep drops it (unslottedDropBody), and tick()
	// wakes it again until 3CX has answered. Only with no tel_sweep, or no room, is it dropCall() there and then.
	// postSeq: the makecall's, for _ownLegs.
	void dropUnslottedSosLeg(const std::string& leg, uint64_t postSeq);
	void unslottedDropBody();
	telephony::UnslottedDropQueue _unslottedDrops;   // guarded by _mutex, but for pending()
	void armOrphanSweep(uint64_t postSeq, uint64_t armSeq, const std::string& destination);
	void orphanSweepBody();
	// #1102: a leg this 911/933 left on 3CX that is not under our direct control. tel_sweep only, no lock.
	telephony::UncontrolledOrphanWatch _uncontrolledOrphan;
	void noteUncontrolledLeg(const struct cJSON* elem, telephony::DirectControlField dc);
	std::atomic<TaskHandle_t> _maintHandle{nullptr};
	static void maintTaskTrampoline(void* arg);
	static void maintRefreshTaskTrampoline(void* arg);
	bool wakeMaint(uint32_t job);   // false: no tel_maint task; the caller releases its gate
	// #977: the orphan sweep has a task of its own. Its I/O (a list GET, a drop POST, a getaddrinfo with no timeout)
	// cannot be stopped once started, and a restart runs on tel_maint, so tel_maint never runs, joins or waits for it.
	std::atomic<TaskHandle_t> _sweepHandle{nullptr};
	// Its stack and TCB, allocated once at construction (#479, like a call slot's rxMem) so start() allocates nothing
	// and the stack sits in PSRAM, not internal RAM (internal where the build has none, e.g. the constrained profile).
	// Safe: nothing on the sweep's path writes flash or runs in an ISR.
	// 13392 = 12880 + 512, rounded up to 16 B: the largest worst-case chain the static stack gate reports for this task
	// over the five images it gates (esp32s3 display, 12880 B; eth 12864; wifi 12864; lan8720 12656; constrained 11936) plus
	// the gate's 512 B margin. The chain is a fresh TLS connect: resolveOutboundLeg -> httpGetBody -> esp_http_client_open
	// -> cert verify -> ECP -> DRBG, ending in the image's log hook (the display image's is the heaviest).
	// Sized from that estimate, NOT measured safe: pending the bench in #1116 (stackHwm_tel_sweep after a fresh
	// TLS connect), after which this is trimmed to the measured high-water mark plus margin.
	static constexpr uint32_t kSweepStackBytes = pd::rtpslots::kSweepStackBytes;   // 13392, see RtpTaskSlots.hpp
	pd::StaticTaskSlot _sweepMem;
	bool wakeSweep();   // false: no tel_sweep task
	static void sweepTaskTrampoline(void* arg);
	// Issue #336: same _restartRequested mechanism as the leak-count path above,
	// triggered instead by a disconnected/errored WS with an expiring/expired
	// token -- see its own definition for why reconnect-in-place can't fix this.
	void requestRestartIfTokenStale();

	static void wsEventTrampoline(void* handlerArgs, esp_event_base_t base, int32_t eventId, void* eventData);
	void handleWsEvent(int32_t eventId, void* eventData);
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	void benchWsUpsert();   // the bench probe's ws_upsert fault (docs/BENCH_PROBE.md): tick() calls it while armed
#endif

	// ── #43: WS event queue + worker pool ────────────────────────────────────────
	// The esp_websocket_client event task MUST stay responsive to keep answering PINGs
	// (a frozen WS task → missed PONGs → server declares the link dead → full reconnect).
	// So handleWsEvent() does only fast JSON-parse + gating, heap-allocs a WsWorkItem and
	// queues a POINTER (a FreeRTOS queue memcpy's its items — a std::string by value would
	// corrupt the heap), then returns. A worker POOL drains the queue and runs the blocking
	// getLegStatus()/startMediaStreams()/stopMediaStreams() off the WS task. kWsWorkers=1
	// today; >1 parallelises concurrent call setups for the multi-call future (issue #100) —
	// pool-ready by construction.
	enum class WsWork : uint8_t { Upset, Remove };
	struct WsWorkItem
	{
		WsWork      kind = WsWork::Upset;
		std::string controlLeg;   // the leg WE control (own outbound leg, or inbound partId)
		std::string partId;       // the participant Telephony surfaced in the event entity path
		std::string callerId;     // inbound From display name (best-effort)
		uint64_t    seq = 0;      // #379: _wsSeq of the event that queued it (0: makeCall's own leg)
	};
	static constexpr int kWsWorkers    = POCKETDIAL_MAX_ANCHOR_CALLS; // one worker per concurrent call slot
	static constexpr int kWsQueueDepth = 16;
	QueueHandle_t     _wsWorkQueue = nullptr;
	TaskHandle_t      _wsWorkerHandles[kWsWorkers] = {};
	std::atomic<bool> _wsWorkersRun{false};
	// Counting sem each worker gives right before it self-deletes, so stopWsWorkers() can
	// wait for ALL workers to have left xQueueReceive() before it vQueueDelete()s the queue
	// (deleting a queue with a task blocked on it is UB). Created once, reused across restart.
	SemaphoreHandle_t _wsWorkerDoneSem = nullptr;
	bool startWsWorkers();
	void stopWsWorkers();
	// Takes ownership; deletes + returns false on enqueue failure (alloc-null, queue not
	// ready/full). Callers that claimed a slot's upsetInFlight before enqueueing MUST release
	// it on a false return — otherwise a dropped item wedges that leg (the coalescing dedup
	// then swallows every later repeat with nothing left to un-stick it).
	bool enqueueWsWork(WsWorkItem* item);
	// #1035: the control WebSocket is back after a server close: queue one status re-check for every
	// outbound call not yet answered, whose Connected upsert may have been sent while it was down.
	void recheckUnansweredCalls();
	// On a tel_wsw worker, called by processWsWork(); see the .cpp.
	void reportCallerAfterRing(const std::string& leg, const std::string& caller, const EventCallback& evCb);
	void endVanishedLeg(const std::string& leg, const EventCallback& evCb);
	static void wsWorkerTrampoline(void* arg);
	void runWsWorker();
	void processWsWork(const WsWorkItem& w);       // the blocking body, off the WS task

	// Claims the lane's arena in _tokenLanes before any I/O; a fetch already running on that lane
	// means this one returns false at once (the caller keeps its cached token). Only start() passes
	// waitForArena, and only the Ordinary lane honours it: start() is off the 911 lane, and a
	// restart that lost the claim would leave the anchor down. The Emergency lane never waits, nor
	// does the Maintenance lane (the background refresh: a refused claim is a skipped tick).
	// sosCallId (EmergencyScope::id()) names the 911/933 in the witness when its claim is refused.
	bool fetchToken(telephony::TokenLane lane = telephony::TokenLane::Ordinary, bool waitForArena = false,
	                std::uint32_t sosCallId = 0);
	bool ensureToken();          // refresh iff expiring AND no media streams active (the ordinary lane)
	// Any slot with a live POST stream (postLive) or an open GET handle: the definition ensureToken()
	// and the background refresh share. Takes each slot's getMutex for a pointer read, never nested
	// and never across I/O; the SIP task must not call it (tick() does not).
	bool mediaStreamsLive();
	bool anySosSlot() const;     // any slot holds a live 911/933 (CallSlot::emergency); atomic loads only
	bool tokenExpiringSoon() const; // true when within the refresh margin of JWT exp
	bool haveCachedToken() const;   // any token installed, even one past expiry (under _mutex)
	bool connectWs();
	// getParticipantStatus() removed (chore #75): the specific-id GET 403s for a
	// non-controlled leg (issue #40). Use getLegStatus() (list-based) instead.

	static void rxTaskTrampoline(void* arg);   // arg is the slot's RxTaskArg{self, slot}
	void runRxLoop(CallSlot* slot);

	bool startMediaStreams(const std::string& participantId);
	// A view, not a string (#862): the teardown path passes ids from a fixed-storage snapshot,
	// and a view costs no copy. The view must stay valid for the call. Nothing keeps it.
	void stopMediaStreams(std::string_view participantId);
	// Tear down EVERY active call slot (shutdown + WS-disconnect). Snapshots the active
	// participant ids under _mutex, then stopMediaStreams() each (can't hold _mutex across them).
	void stopAllMediaStreams();
	// Non-virtual teardown shared by stop() and the destructor so ~TelephonyAnchorClient()
	// never makes a virtual call (cppcheck virtualCallInConstructor; dynamic binding is
	// not used in a destructor anyway).
	void shutdownImpl();
	// Spawn the Rx task (GET-stream retry loop) if it isn't running yet. Called
	// at RINGING so the loop is already polling on a warm TLS connection when
	// the leg connects — inbound audio then opens ~one RTT after answer.
	// Returns true if the task is running (newly spawned or already up).
	bool startRxIfNeeded(const std::string& participantId);

	// onEvent/eventUser: optional esp_http_client event hook (performCtrl's connect witness, #884).
	esp_http_client_handle_t makeAuthedClient(const char* url, esp_http_client_method_t method, int txBufSize, const std::string& token = "",
	                                          http_event_handle_cb onEvent = nullptr, void* eventUser = nullptr);
	// #951: fetchToken() passes the URL it built in the arena; every other caller keeps its std::string.
	esp_http_client_handle_t makeAuthedClient(const std::string& url, esp_http_client_method_t method, int txBufSize, const std::string& token = "",
	                                          http_event_handle_cb onEvent = nullptr, void* eventUser = nullptr)
	{
		return makeAuthedClient(url.c_str(), method, txBufSize, token, onEvent, eventUser);
	}
	bool performAuthedRequest(esp_http_client_handle_t client, int* statusCodeOut = nullptr);
	// One-shot POST on the control handle (closes the connection after each success; creates or
	// rebuilds the handle as needed, retries once after a failure). contentType may be
	// nullptr for an empty-body POST.
	bool performCtrl(const std::string& url, const char* contentType, const std::string& body, int* statusCodeOut = nullptr);
	void warmCtrlConnection();   // pre-establish the control TLS session (boot/reconnect)
	void warmStatusConnection(); // pre-establish the status-GET TLS session (boot/reconnect)
	void closeCtrlClient();      // teardown under _ctrlMutex
	void closePostClient();      // free the persistent warm _postClient (full teardown only), under _postMutex
	void closeStatusClient();    // free the persistent warm _statusClient (full teardown only), under _statusMutex
	void closeSosStatusClient(); // #941: free _sosStatusClient and its arena (full teardown only), under the _sosStatusBusy claim; #948: waits at most kSosClaimBoundUs
	// Reads the token response into the claimed arena and views the string member `field` in `out`
	// (a view into the arena: valid while `lease` is). False, with nothing in `out`, when the
	// body does not fit, the read fails or times out, or the member is missing or not a string.
	// deadlineUs != 0 (esp_timer): the fetch's overall deadline, which the body shares (a 911/933).
	bool readJsonStringField(esp_http_client_handle_t client, telephony::TokenLanes::Lease& lease,
	                         std::string_view field, std::string_view& out, int64_t deadlineUs);

	// Live-state GET helpers (reconcile watchdog + drop-fallback + device resolve). Snapshot
	// creds under _mutex then do blocking I/O lock-free.
	// sosLane (#941): an emergency makeCall()'s GET; uses _sosStatusClient, never _statusMutex.
	// warm (#948): start()'s warm GET on the sos handle. Not a 911: if it loses the claim it records no
	// fallback witness line.
	// fresh (#977): the orphan sweep's read. A handle of its own, no _statusMutex, so it holds nothing an inbound
	// leg's caller-name GET waits for.
	bool httpGetBody(const std::string& url, std::string& bodyOut, int* statusOut = nullptr, bool sosLane = false,
	                 bool warm = false, bool fresh = false,
	                 int64_t deadlineUs = 0);   // #977: != 0, each step runs under this deadline (the sweep's read)
	// First participant id currently on our DN (single-leg assumption), or "" if none / on error.
	std::string reconcileParticipantId();
	// POST + capture the response body (for makecall result.id). Fresh client (not the persistent
	// ctrl connection) so the body is readable; creds snapshot under _mutex, blocking I/O lock-free.
	// #349: requestSentOut distinguishes "the request never reached 3CX" from "the
	// request was fully written and only the RESPONSE could not be read". A false
	// return with *requestSentOut == true is UNKNOWN state, not a declined call --
	// 3CX may well have set the call up. Callers that can reconcile must not treat
	// the two the same.
	bool httpPostBody(const std::string& url, const char* contentType, const std::string& body, std::string& respBody, int* statusOut = nullptr, bool* requestSentOut = nullptr,
	                  int64_t deadlineUs = 0);   // #977: != 0, each step runs under this deadline (the sweep's drop)
	// The leg WE control for an outbound call: makecall result.id, else a destination digit-suffix
	// match in the live participant list — the id Telephony authorizes us to stream/drop (issue #40).
	// #349 follow-up: listStatusOut reports the HTTP status of the live-participant-list
	// GET this falls back to, because an empty return collapses five different reasons
	// into one value — list GET failed (transient, worth retrying) vs. the list answered
	// and there is genuinely no controllable leg (definitive, retrying is pointless and
	// actively harmful: see makeCall). 0 means the list was never consulted (result.id
	// came straight from the makecall response, so the caller already has its answer).
	std::string resolveOutboundLeg(const std::string& makecallRespBody, const std::string& destination,
	                               int* listStatusOut = nullptr,
	                               telephony::OwnLegSource* sourceOut = nullptr,   // #379
	                               telephony::ListLegCounts* countsOut = nullptr,   // #349: what the list held
	                               bool skipOurs = false,    // #349: skip a leg an earlier call left listed
	                               bool fresh = false,       // #977: the sweep's read, see httpGetBody
	                               std::string* partyDnOut = nullptr,    // #977: the pick's party_dn and
	                               std::string* partyCidOut = nullptr,
	                               int64_t deadlineUs = 0);   // #977: the sweep's read, see httpGetBody  // party_caller_id, as the record carried them
	// Status of a specific leg read from the LIST (GET /participants -> find id). Replaces
	// getParticipantStatus(id), which 403s for a leg this DN cannot directly control (issue #40).
	// sosLane (#949): the tel_wsw worker's read for a 911/933 slot; uses _sosStatusClient, never _statusMutex.
	// readOut: whether the list was read and named the leg, which "" alone does not say.
	std::string getLegStatus(const std::string& legId, bool sosLane = false, telephony::LegRead* readOut = nullptr);
	// Best-effort caller display (party_caller_id, else party_caller_name) for an inbound leg
	// from the live participant list — the WS event's attached_data is often null on a route
	// point. "" if unavailable. Blocking GET; call off the WS event task.
	std::string getParticipantCaller(const std::string& legId);
	// Device-specific makecall transport.
	std::string pickDeviceId(const std::string& body);   // parse a /devices array → a device_id
	bool resolveDevice(bool sosLane = false);             // GET /devices → pickDeviceId → _deviceId (#941: sosLane = a 911/933 makeCall)
	// Run on tel_maint (#658) when tick() sees a wedged _outboundActive (see .cpp).
	static void reconcileTaskTrampoline(void* arg);
	// #107: idle TLS re-warm — runs on tel_maint (#658) when tick() sees idle; reopens the
	// persistent POST handle to perform a resumed handshake and refresh its session ticket.
	static void rewarmTaskTrampoline(void* arg);
	void rewarmPostSession();   // the blocking re-warm body; runs off the SIP task
	// #100: one-shot (spawned after connect) that cold-primes EVERY slot's POST TLS session (via HTTP
	// keep-alive) so a cold-start concurrent burst RESUMES each per-call POST open (~1 RTT) instead
	// of the S3's ~1s software ECDHE. Per-handle keep-alive only (the warm handle's own connection);
	// NOT a separate session-key cache. POST only: the GET stream's fast teardown shuts the socket to
	// unblock its long-poll read, killing keep-alive, so GET can't stay warm without a timeout-based
	// rx teardown (follow-up). Runs off the SIP task (8 cold handshakes, background, at idle).
	static void prewarmTaskTrampoline(void* arg);
	void prewarmAllSlots();
#endif
};

#endif // TELEPHONY_ANCHOR_CLIENT_HPP
