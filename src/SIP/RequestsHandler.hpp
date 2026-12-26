#ifndef REQUESTS_HANDLER_HPP
#define REQUESTS_HANDLER_HPP

// Registrar admission mode is a RUNTIME setting, persisted in NVS as reg_mode and
// loaded by Registrar::loadMode() at construction. Change it from the dashboard
// (POST /api/registrar), or at flash time via the cfgseed record -- see
// docs/LEARN_MODE.md and src/Helpers/DeviceConfig.hpp. With no stored mode the
// board decides once and saves it (issue #397, Registrar::chooseBootMode()):
// learn on a fresh install, and learn on an existing board too: the open
// registrar is retired (#500). The old POCKETDIAL_OPEN_REGISTRAR #define
// (unconditional, so never really a knob) is gone.

#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
#include <lwip/sockets.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/queue.h>
#elif defined(__linux__)
#include <netinet/in.h>
#elif defined _WIN32 || defined _WIN64
#include <WinSock2.h>
#endif

#include <functional>
#include <iostream>
#include <unordered_map>
#include <map>
#include <string>
#include <string_view>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>
#include <tuple>
#include <cstdint>
#include <atomic>
#include <chrono>
#include "BootTaskSlots.hpp"   // #1126: pd::BootTask for the boot alert fan-out
#include <array>
#include <thread>   // host-build async anchor-start worker (_anchorStartThread below)
#include <condition_variable>   // host-build tel_ctl pool (#657)
#include <deque>
#include "SipMessage.hpp"
#include "SipClient.hpp"
#include "Session.hpp"
#include "CallDetailRecord.hpp"
#include "PcapCapture.hpp"
#include "DropProbe.hpp"   // Issue #430: per-reason drop counts + recent-drop ring
#include "PbxConfig.hpp"
#include "DialPlan.hpp"
#include "EmergencyCall.hpp"  // Issue #166: pbx::EmergencyDial
#include "PbxFeatureConfig.hpp"
#include "CdrRing.hpp"
#include "DtmfFeatureCodes.hpp"
#include "CallForker.hpp"
#include "CallPickup.hpp"
#include "CallIdList.hpp"   // #1112: tick()'s teardown lists
#include "PoolConfig.hpp"   // POCKETDIAL_MAX_ANCHOR_CALLS (concurrent anchor media-bridge count)
#include "ServiceExtensions.hpp"   // Issue #202: the engine-owned pseudo-AOR table
#include "RtpSender.hpp"
#include "RtpReceiver.hpp"
#include "SipTrunk.hpp"
#include "TrunkResolver.hpp"
#include "TrunkConfigStore.hpp"
#include "AnchorClient.hpp"
#include "LoopbackAnchorClient.hpp"
#include "TelephonyAnchorClient.hpp"
#include "TelephonyProvider.hpp"
#include "TelephonyApiConfig.hpp"
#include "DidMapping.hpp"
#include "MediaBridge.hpp"
#include "VoicemailLeg.hpp"
#include "VoicemailArchive.hpp"
#include "VoicemailMenu.hpp"
#include "PbxEnv.hpp"
#include "TimedMutex.hpp"   // #986: _mutex measures its own holds
#include "TransactionLayer.hpp"
#include "Registrar.hpp"
#include "PnpResponder.hpp"
#include "RegisterBeeper.hpp"
#include "ParkOrbit.hpp"
#include "BlfSubscriptions.hpp"
#include "ConferenceRoom.hpp"
#include "MulticastPager.hpp"   // Issue #800: multicast paging (997)

// SipTrunk::Listener is a PRIVATE base for the same reason PbxEnv is: these
// are inward-facing contracts the engine implements for its own machines, not
// part of the surface a caller gets. setListener(this) happens in the
// constructor, where the conversion to Listener* is accessible.
class RequestsHandler : private PbxEnv, private SipTrunk::Listener
{
public:

	using OnHandledEvent = std::function<void(const sockaddr_in&, std::shared_ptr<SipMessage>)>;

	RequestsHandler(std::string serverIp, int serverPort,
		OnHandledEvent onHandledEvent);
	// Stage A of the TelephonyAnchorClient port (drawbridge): joins the host-build
	// async anchor-start thread (see _anchorStartThread below) and stops the
	// selected anchor client BEFORE member destruction begins — the loopback
	// client's simulation threads call back into this handler, and a real
	// anchor's WS/media worker tasks touch _mutex/_sessions too, so both must be
	// torn down while those members are still alive (mirrors drawbridge's
	// ~RequestsHandler exactly).
	~RequestsHandler();

	// Non-copyable: already implicitly true (a std::mutex member alone
	// deletes the implicit copy ctor/operator=), but this engine class also
	// owns live sockets/RTP tasks/PSRAM buffers directly -- copying it
	// would silently duplicate the mutex-protected state, not the
	// resources it guards. Declared explicitly (found via CI cppcheck
	// 2.21.0's noCopyConstructor/noOperatorEq, tripped once the voicemail
	// slice added more directly-owned dynamic-resource members) so the
	// invariant is documented rather than only accidentally true.
	RequestsHandler(const RequestsHandler&) = delete;
	RequestsHandler& operator=(const RequestsHandler&) = delete;

	// Forwarders onto the static pool in SipMessagePool.hpp/.cpp (Issue #53 /
	// #101(A) / #101(E)) — kept as public statics here because SipMessageFactory,
	// the handler table, and the test suite all call them as
	// RequestsHandler::getMessageFromPool(...). See sipmsgpool::getMessageFromPool
	// for the full contract (returns NULL under sustained pressure — check it;
	// the caller's job on refusal is to drop, never to synthesize a response out
	// of the same empty pool).
	static std::shared_ptr<SipMessage> getMessageFromPool(std::string_view message, sockaddr_in src);
	static std::shared_ptr<SipMessage> getMessageFromPool(const SipMessage& source);
	// #838: a datagram off the socket; see sipmsgpool::getMessageFromWire.
	static std::shared_ptr<SipMessage> getMessageFromWire(std::string_view message, sockaddr_in src);

	// #1092: the trunk peer IP the rate limiter treats as the carrier, given the
	// current one and this pass's resolver answer. A Hit that names a carrier
	// replaces it; every other answer (Pending, Failed, an expired cache entry)
	// keeps it, so the carrier is not demoted while a re-resolve is in flight.
	static uint32_t nextTrunkPeerIp(uint32_t current, TrunkResolver::Status st, uint32_t found);

	// ── Media beachhead static helpers (pure; host-unit-tested) ──────────────────
	// Build the server's own SDP body for the 440 answer (server media: PCMU on the
	// server's RTP port). Pure formatter — exposed so tests can assert its body and
	// the resulting Content-Length correctness (the 777-bug class).
	// `sendrecv` flips the direction attribute: 440 is a one-way tone (sendonly), a
	// conference leg (888) is two-way (sendrecv) — the phone must know to send audio.
	// `dtmfPt` echoes the caller's RFC 4733 telephone-event payload type (from
	// SipMessage::getTelephoneEventPayloadType()) so DTMF can reach a
	// server-terminated leg at all; -1 keeps the answer PCMU-only as before.
	// `recvonly` overrides `sendrecv`. Nothing passes it now: the 997 page answers
	// sendrecv (#909), because a recvonly answer makes a Yealink hold the call.
	static std::string buildMediaSdp(const std::string& serverIp, int rtpPort,
		bool sendrecv = false, int dtmfPt = -1, bool recvonly = false);

	// Parse the caller's RTP destination from an INVITE: the SDP c= line IP (falling
	// back to the INVITE source IP) + the m=audio port via getRtpPort(). Returns false
	// if no usable port is found. Pure/host-testable.
	static bool parseCallerRtp(const std::shared_ptr<SipMessage>& invite,
		std::string& outIp, uint16_t& outPort);

	// `rawBytes`, when non-empty, is the exact bytes recvfrom() delivered for this
	// packet (Issue #105) — used verbatim for the inbound /api/pcap capture below
	// instead of re-serializing the parsed message, so whitespace, compact-header
	// forms, and CRLF/LF tolerance the parser normalized survive in the capture.
	// Left empty (the default) by every caller that doesn't have wire bytes to
	// offer — an in-process-built message or a test calling handle() directly —
	// in which case the capture falls back to request->toString(), same as before.
	void handle(std::shared_ptr<SipMessage> request, std::string_view rawBytes = {});
	void tick();

	std::optional<std::shared_ptr<Session>> getSession(std::string_view callID);

	// ── Dashboard query API (thread-safe) ────────────────────────────
	// #410: calls f(const snapshot&) under _snapshotMutex, so /api/status formats
	// the tables in place instead of copying them out. f must not block.
	template <class F> void withSnapshot(F&& f)
	{
		std::lock_guard<std::mutex> lock(_snapshotMutex);
		f(static_cast<const RegistrarSnapshot&>(_snapshot));
	}
	std::vector<std::pair<std::string, std::string>> getActiveClients();
	std::vector<std::tuple<std::string, std::string, std::string, int>> getActiveSessions();
	// Ends every call the extension is on and de-registers it. Returns false, having
	// changed nothing, when the extension is on an emergency (911/933) call: an admin
	// kill never ends one (#714, desmo).
	bool forceDisconnect(const std::string& extension);
	// The same, but the phone stays registered: it can call again at once, 911 included.
	bool hangUp(const std::string& extension);
	uint64_t getPacketsProcessed() const;
	uint64_t getPacketsDropped() const;   // Issue #38: rate-limited/blocked packets
	// INFO requests not acted on for want of a live dialog (answered 200) or a matching leg (403).
	uint32_t getInfoRefused() const { return _infoRefused.load(std::memory_order_relaxed); }
	// Issue #430: packetsDropped split by reason (their sum), and the probe
	// itself for its recent-drop ring (read with window()/at(); thread-safe,
	// allocation-free on both sides).
	uint64_t getDroppedInvalid() const;
	uint64_t getDroppedRate() const;
	const DropProbe& getDropProbe() const;
	// Issue #430: datagrams made only of CR/LF -- RFC 5626 keep-alives, which
	// phones also send over UDP to hold a NAT binding. Counted, NOT dropped.
	uint64_t getKeepalivesCrlf() const;
	// Issue #443/#444: discards made BEFORE handle() sees a datagram -- by the
	// UDP receive loop (oversize, empty, a failed receive) or by SipServer when
	// the message pool is spent. Called on the receive task; never allocates or
	// logs. An empty datagram counts as Invalid AND in packetsDropped, so #430's
	// "invalid + rate == packetsDropped" still holds; NoPool and Oversize have
	// their own counts, outside packetsDropped (which is handle()'s refusals).
	void noteRxDiscard(DropProbe::Reason reason, const sockaddr_in& src,
	                   std::string_view bytes, size_t fullLen);
	void noteRecvError(int err);
	// SDP bodies refused by the admission gate in handle() (docs/THREAT_MODEL.md
	// T-7): structurally over-limit or carrying RFC 5939 capability negotiation.
	// Counted whether the refusal went out as a 488 (requests) or as a silent
	// drop (responses, ACK).
	uint64_t getSdpRejected() const;
	// #199: requests/responses refused by the header gate (400/420/415 or a
	// drop), and emergency requests the gate let through despite a violation.
	uint64_t getHeaderRejected() const { return _headerRejected.load(std::memory_order_relaxed); }
	uint64_t getEmergencyHeaderYields() const { return _emergencyHeaderYields.load(std::memory_order_relaxed); }
	// #838: datagrams that reached the header gate cut at
	// SipLimits::kMaxHeaderLines. Not on /api/status.
	uint64_t getHeaderLineCuts() const { return _headerLineCuts.load(std::memory_order_relaxed); }
	// Issue #409: draws refused because a pool was spent -- there is no heap
	// fallback behind either pool. The message pool is process-global.
	uint64_t getVirtualPeerRefusals() const { return _vpeerRefusals.load(std::memory_order_relaxed); }
	static uint64_t getMessagePoolRefusals();
	// Issue #663: trunk responses dropped for coming from somewhere other than
	// the carrier -- REGISTER responses (#617) and dialog responses (#356).
	uint32_t getTrunkForgedRegisterResponses() const { return _sipTrunk.forgedRegisterResponses(); }
	uint32_t getTrunkForgedDialogResponses() const { return _sipTrunk.forgedDialogResponses(); }
	// Issue #666: trunk BYEs refused with 403 by the #356 check.
	uint32_t getTrunkRefusedDialogByes() const { return _sipTrunk.refusedDialogByes(); }
	// #741: emergency calls ended after 4 h with no RTP on either leg.
	uint32_t getEmergencyRtpReaps() const { return _emergencyRtpReaps.load(std::memory_order_relaxed); }
	// #1112: calls a tick() sweep wanted to end and could not note down. Always 0: a
	// list holds as many calls as there are sessions.
	uint32_t getSweepKeysRefused() const { return _sweepKeysRefused.load(std::memory_order_relaxed); }
	// #1112: conference mix frames lost to a full outbound ring. No _mutex: the room is
	// built in the constructor and never replaced.
	uint32_t getConferenceFramesDropped() const { return _conference ? _conference->framesDropped() : 0; }
	// Issue #497: INVITEs refused because they did not come from the caller's
	// registered address (the 403 "Caller Not Registered From This Address").
	uint64_t getUnboundCallerRefusals() const { return _unboundCallerRefusals.load(std::memory_order_relaxed); }
	// BYEs on a trunk call refused (403) because they did not come from a leg of the call.
	uint32_t getTrunkByeSourceRefusals() const { return _trunkByeSourceRefusals.load(std::memory_order_relaxed); }
	// Issue #424: responses drainOutbox() refused to send because they answered
	// a response or an ACK. Any non-zero value is a handler bug the guard caught.
	uint32_t getRepliesRefused() const;
	// #1115: unknown-caller 911/933 announcements sent because the coalescing table was
	// full (they notify rather than drop), and refusals folded into an earlier one.
	uint32_t getE911UnknownAlertOverflow() const { return _unknownAlertOverflow.load(std::memory_order_relaxed); }
	uint32_t getE911UnknownAlertSuppressed() const { return _unknownAlertSuppressed.load(std::memory_order_relaxed); }
	// OPTIONS keep-alive pings refused because they would not fit their stack
	// buffer (#463). Not reachable with a real AOR and IPv4 address; counted so
	// a clipped request can never go out silently.
	uint32_t getOptionsPingTruncated() const { return _optionsPingTruncated.load(std::memory_order_relaxed); }
	// #864: ARP requests for unanswered Learn REGISTERs (AuthDecision::Drop). One
	// of the last kArpRequestSources sources is asked again only after
	// kArpRequestWindow, and at most kArpRequestsPerWindow go out per window in
	// all. Hygiene, not a security boundary: a request makes no table entry, a
	// forged source never replies, and an on-link attacker can ARP-spoof anyway.
	// The count is of requests held back by either limit.
	static constexpr size_t kArpRequestsPerWindow = 16;
	static constexpr size_t kArpRequestSources = 4;
	static constexpr std::chrono::milliseconds kArpRequestWindow{1000};
	uint32_t getLearnArpRequestsLimited() const { return _learnArpRequestsLimited.load(std::memory_order_relaxed); }
	// #986: how long _mutex has been held since boot (max and p99 in us, holds over
	// 20 ms, the call site of the longest). Takes no lock: the stats are atomics.
	pd::MutexHold getMutexHold() const { return pd::TimedMutex::snapshot(); }
	// Server BYEs sipb::bye() refused (#744): too long for sipb::kMaxByeBytes, or
	// a field empty or carrying a control byte. The far leg got no BYE and stays
	// up until it hangs up or the session sweep; a dialog's From and To are not
	// bounded on ingress (#870).
	uint32_t getByeTruncated() const { return _byeTruncated.load(std::memory_order_relaxed); }
	size_t getClientCount();
	size_t getSessionCount();
	// Legs currently mixed on the meet-me conference (virtual extension 888); 0 while
	// no room has ever been dialled. Reads the live room, not the dashboard snapshot,
	// so it is exact the instant a leg joins or leaves.
	int getConferenceLegs();

	// Live RFC 3261 §17 transaction counts. Exposed for host tests, which need to
	// assert the TRACKING DECISION rather than wait for a timer: tick() throttles
	// itself to 1 Hz, so a test that drives it in a loop cannot observe a 500 ms
	// Timer A at all and would pass whether or not the decision was right. Reading
	// the count instead tests the thing under test directly.
	size_t getClientTransactionCount();
	size_t getServerTransactionCount();

	// ── RFC 4733 DTMF hand-off (Issue #199 item 3) ──────────────────────────────
	//
	// Called from an RTP RECEIVE TASK, not the SIP thread. This is the only
	// public entry point on this class that does NOT expect _mutex to be held —
	// and must never take it. An RTP task blocked behind a SIP pass is audio
	// jitter on a live call, so the press is copied into a small fixed ring under
	// its own mutex and the media task returns immediately.
	//
	// The press is stamped with its arrival time here, at capture, because the
	// SIP thread may not drain for up to a tick and the inter-digit timeout has
	// to be measured against the key press rather than against the drain.
	void queueDtmfDigit(std::string_view callId, char digit);

	// Key presses discarded because the ring was full — i.e. the SIP thread fell
	// far enough behind that a digit was lost. Should sit at zero; a non-zero
	// value is a real "the user pressed a key and nothing happened" bug report.
	uint64_t dtmfDigitsDropped() const;

	// Call Detail Records (CDR): a thread-safe snapshot of the recent-call ring,
	// newest first. Copied out under _snapshotMutex like the client/session views.
	std::vector<CallDetailRecord> getCallDetailRecords();

	// Issue #33: a classic libpcap file of the last POCKETDIAL_PCAP_RING_SIZE SIP
	// signaling packets (both directions), ready to write straight to a .pcap and
	// open in Wireshark. Takes _mutex (the capture ring is populated from inside
	// handle()/drainOutbox(), both already under it).
	std::string getPcapCapture();

	// Issue #32: the same capture ring, structured for the dashboard's polling
	// live tracer (GET /api/trace) instead of serialized to a .pcap file.
	std::vector<PcapCapture::TraceRecord> getTraceRecords();

	// Issue #35: zero-touch phone provisioning. Looks `mac` up in the adopted-
	// device registry; `authRequired` tells the caller whether this device
	// needs a SIP password on the wire (Secure mode, or an individually
	// Registrar::secure()'d device) — see ProvisioningConfig.hpp for why the
	// server can never supply that password itself.
	struct ProvisioningInfo
	{
		std::string extension;
		// cppcheck flags this as uninitMemberVarNoCtor. False positive:
		// ProvisioningInfo's only construction site (findProvisioningInfo's
		// return) always brace-initialises both fields.
		// cppcheck-suppress uninitMemberVarNoCtor
		bool authRequired;
	};
	std::optional<ProvisioningInfo> findProvisioningInfo(const std::string& mac);

	// Issue #826: SIP PnP. The responder lives here so both the SIP task (which
	// feeds it) and the HTTP task (/api/pnp) can reach it; it guards its own
	// state. canProvisionMac() is its "does this board have a config for you"
	// check: the MAC is adopted AND its extension passes the same gates
	// findProvisioningInfo() applies, so a phone pointed here is never handed a
	// URL that will 404. Takes _mutex. Allocation-free for an adopted MAC; with a
	// zero-touch window open, an unadopted MAC also counts when assignment would
	// succeed right now (the conservative check: token, room, a free extension).
	PnpResponder& pnp() { return _pnp; }
	bool canProvisionMac(std::string_view mac);

	// Issue #826 part B: zero-touch extension assignment, at config-fetch time.
	// `peerMacVerified`: the fetching host's ARP MAC equals `mac` (the caller
	// resolves it). Assigns only in Learn mode, inside an open window; see
	// Registrar::assignNext() for the rest. Takes _mutex. Not allocation-free:
	// a new row is a map node and an NVS blob, like any adoption.
	bool autoAssign(const std::string& mac, bool peerMacVerified, std::string& outExt);
	// An extension that is not a plain phone line: reserved/emergency/PSTN-shaped,
	// a page zone, a park orbit, a ring-group pilot, anything the dial plan
	// matches, or a name already registered or served (findRegistered). Caller
	// holds _mutex.
	bool isRoutedElsewhere(const std::string& ext);
	// An extension that belongs to someone even with no phone on it: voicemail
	// or DND on, a forward set, a DID mapped to it, or a stored SIP secret
	// (`secured`, SipSecretStore::securedExtensions(), read once per call by
	// the caller). Handing it to a new phone would hand over that state. Caller
	// holds _mutex.
	bool hasExtensionState(const std::string& ext, const std::vector<std::string>& secured);
	bool isUnassignable(const std::string& ext, const std::vector<std::string>& secured);
	// Why the last zero-touch fetch (while a window was open) got no extension.
	enum class ZeroTouchRefusal : uint8_t
	{
		None, Unverified, NotLearn, NoWindow, Cap, NoFreeExtension, TableFull, NoToken
	};
	static const char* zeroTouchRefusalName(ZeroTouchRefusal r);
	struct AutoAssignState
	{
		bool open = false;
		uint32_t lo = 0;
		uint32_t hi = 0;
		uint32_t secondsLeft = 0;
		std::size_t unclaimed = 0;
		std::size_t free = 0;            // extensions in range assignable right now
		ZeroTouchRefusal lastRefusal = ZeroTouchRefusal::None;
		uint32_t refusals = 0;           // since boot, while a window was open
	};
	// Opens (or reopens) the window for `minutes`. False, nothing changed, when
	// the range is invalid (Registrar::openAssignWindow) or minutes is 0 or
	// above kMaxAssignMinutes.
	static constexpr uint32_t kMaxAssignMinutes = 120;
	bool openAutoAssign(uint32_t lo, uint32_t hi, uint32_t minutes);
	void closeAutoAssign();
	AutoAssignState autoAssignState();

	// Do Not Disturb (DND): set/query a per-extension flag. setDnd is the mutating
	// path behind POST /api/dnd (thread-safe; takes _mutex). getDndExtensions
	// returns the set of extensions currently in DND from the dashboard snapshot
	// (thread-safe; takes _snapshotMutex). Both are safe to call off the SIP thread.
	// False when the table is full: nothing was changed. The same for the next two setters, where
	// setForward() also refuses a virtual extension.
	bool setDnd(const std::string& extension, bool on);
	std::vector<std::string> getDndExtensions();

	// Voicemail (Issue #246): set/query a per-extension flag, mirroring
	// setDnd/getDndExtensions exactly except this one IS NVS-persisted (see
	// PbxFeatureConfig::setVoicemailEnabledLocked) since the toggle must
	// survive a reboot. setVoicemail is the mutating path behind
	// POST /api/voicemail.
	bool setVoicemail(const std::string& extension, bool on);
	std::vector<std::string> getVoicemailExtensions();

	// Call forwarding (CFU/CFB/CFNA). setForward mutates one trigger ("always",
	// "busy" or "noanswer") for an extension; an empty target clears it (and the
	// whole entry once all three are empty). Both are thread-safe (take _mutex /
	// _snapshotMutex) and NVS-persisted, mirroring setDnd/getDndExtensions. The
	// getter returns {extension, always, busy, noAnswer, noAnswerSeconds} rows for the dashboard.
	bool setForward(const std::string& extension, const std::string& trigger, const std::string& target);
	// Issue #1009: per-extension no-answer timeout, 5-120 s, 0 = default (20 s).
	// False if the value or extension was refused.
	bool setNoAnswerSeconds(const std::string& extension, int seconds);
	std::vector<pbx::ForwardRow> getForwards();

	// Ring/hunt groups. setRingGroup replaces a group's membership + mode; an empty
	// member list deletes the group. Thread-safe and NVS-persisted. The getter
	// returns {groupExt, "ringall"|"hunt", "m1,m2,..."} for the dashboard.
	void setRingGroup(const std::string& groupExt, const std::string& members, const std::string& mode);

	// Issue #166 (Kari's Law): the extensions alerted when 911 is dialed, plus
	// the callback number and site string the alert carries. `exts` uses the
	// same delimited member syntax as ring groups and page zones.
	void setE911Config(const std::string& exts, const std::string& callback,
		const std::string& location);
	// {notifyExts, callback, location} as configured.
	std::tuple<std::string, std::string, std::string> getE911Config();
	std::vector<std::tuple<std::string, std::string, std::string>> getRingGroups();

	// Paging zones (980–989). setPageZone replaces a zone's membership; an empty
	// member list deletes the zone. Thread-safe and NVS-persisted. The getter
	// returns {zoneExt, "m1,m2,..."} pairs for the dashboard.
	void setPageZone(const std::string& zoneExt, const std::string& members);
	std::vector<std::pair<std::string, std::string>> getPageZones();

	// ── Dial plan (Issue #69, Trunk action Issue #165) ───────────────────────────
	// A bounded, ordered pattern → action rule table (see DialPlan.hpp for the
	// pattern grammar and POCKETDIAL_MAX_DIAL_RULES for the cap). setDialRule
	// upserts one rule: a rule whose pattern is already in the table is edited IN
	// PLACE, keeping its evaluation position; a new pattern is appended, and is
	// refused (logged, not applied) once the table is full. An empty `target`
	// deletes the rule with that pattern. `action` is "group" | "page" | "park" |
	// "trunk". `stripDigits` only matters for "trunk" (leading digits stripped
	// off the dialed string before prepending `target` — e.g. pattern
	// "9XXXXXXXXXX", stripDigits 1, target "1" turns "92025550123" into
	// "12025550123" and places it as an outbound call through the configured
	// anchor/telephony provider); every other action ignores it.
	//
	// The rule is validated here, not at dial time: the pattern and target must be
	// NVS/JSON-safe tokens (DialPlan.hpp's isDialTokenSafe), the target must have
	// the right shape for the action (980–989 for "page", a real orbit for
	// "park"), and reserved virtual extensions are refused as patterns. Invalid
	// input is logged and dropped — same contract as setRingGroup/setPageZone.
	//
	// Thread-safe (takes _mutex / _snapshotMutex) and NVS-persisted, exactly like
	// setRingGroup. The getter returns {pattern, action, target, stripDigits}
	// tuples in TABLE ORDER — the order rules are evaluated in — for the
	// dashboard and the API.
	void setDialRule(const std::string& pattern, const std::string& action, const std::string& target,
		int stripDigits = 0);
	std::vector<std::tuple<std::string, std::string, std::string, int>> getDialRules();

	// ── Generic ITSP SIP trunk (Issue #164) ──────────────────────────────────
	//
	// The carrier side of a "route to trunk" dial rule. With no valid config
	// the rule behaves exactly as it always has and routes to the vendor-API
	// anchor instead, so installing this is what switches a board over.
	//
	// Config::host may be a dotted quad or a name. A name is resolved off the
	// SIP thread by TrunkResolver and only the CACHE is consulted when a call
	// is placed, so the first call after a config change can be refused with
	// 503 while the first resolution completes. A literal is answered directly
	// and is the common static-IP-trunk case.
	void setTrunkConfig(const SipTrunk::Config& cfg);
	SipTrunk::Config getTrunkConfig();

	// The digest password, kept out of Config so getTrunkConfig() structurally
	// cannot leak it. Returns false if the value is too long to store (see
	// SipTrunk::kMaxSecret); an empty password is accepted and means "none".
	bool setTrunkCredentials(std::string_view password);

	// Load the persisted trunk settings and apply them to the engine. Called
	// at boot (every esp_main variant) and again after every successful POST
	// /api/trunk -- the single translation point between TrunkConfigStore's
	// form and SipTrunk's state. Takes _mutex, which is non-recursive, so it
	// must NOT be called with _mutex already held.
	void applyStoredTrunkConfig();

	// ── Emergency calling readiness (Issue #521) ─────────────────────────────
	//
	// Where a 911/933 dial can go right now. Anchor: the boot-selected
	// telephony provider places real calls (telephonyProviderPlacesRealCalls).
	// None: no such anchor -- the board has only the loopback simulator, which
	// answers every call it is handed, so an emergency dial is refused with 503
	// rather than "connected" to nothing. A SIP trunk never carries 911/933
	// (desmo, 2026-10-08), so a configured trunk does not make a route.
	// /api/status reports this so the dashboard can keep a warning up for as
	// long as it is None, and applyStoredTrunkConfig() logs a WARN at boot.
	// Takes _mutex, so it must NOT be called with _mutex already held.
	enum class EmergencyRoute : uint8_t { None, Anchor };
	EmergencyRoute emergencyRoute();
	// #1180: the anchor's control channel, for the status page. Takes _mutex, like emergencyRoute().
	struct AnchorLink { bool up = false; bool loginRefused = false; };
	AnchorLink anchorLink();
	// #652: true while any 911/933 session is live (Session::isEmergency(), #604).
	// A reboot or factory reset checks this first. Takes _mutex, like emergencyRoute().
	bool hasLiveEmergencyCall()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return emergencyCallLive();
	}
	// #986: true while the engine holds any dialog in _sessions: a call ringing, answered or held,
	// a parked call, an anchor or trunk leg, a conference, page, echo, media or voicemail leg, a
	// 911/933 or a PSAP callback. POST /api/ota/upload refuses on it, because a firmware flash
	// stalls every task that runs from flash. Reads _sessions itself, not the dashboard snapshot
	// (getSessionCount() lags tick() by up to a second). Takes _mutex, like hasLiveEmergencyCall(),
	// so it must NOT be called with _mutex already held.
	bool hasLiveCall()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return !_sessions.empty();
	}
	// PbxEnv hook for the DTMF restart doors (#652). Caller holds _mutex.
	bool emergencyCallLive() override
	{
		for (const auto& [cid, s] : _sessions)
			if (s && s->isEmergency()) return true;
		return false;
	}
	// "anchor" or "none": the /api/status spelling.
	static const char* emergencyRouteName(EmergencyRoute r);

	// #657: the anchor's call-control pool (see startTelCtl()). makeCall and
	// answerCall share these workers; past kTelCtlDepth waiting, a call is refused.
	static constexpr int kTelCtlWorkers = POCKETDIAL_MAX_ANCHOR_CALLS < 2 ? POCKETDIAL_MAX_ANCHOR_CALLS : 2;
	static constexpr int kTelCtlDepth = POCKETDIAL_MAX_ANCHOR_CALLS;
	enum TelLane : uint8_t { kLaneCtl, kLaneDrop, kLaneSos, kTelLanes };

#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (Issue #521). Every host test boots the loopback anchor, which
	// can never carry an emergency call. This lets it stand in for a real
	// provider so the anchor route's own behaviour (the bare number, the 503
	// when it is down, the notification) stays testable. Inline, so it never
	// reaches firmware (see the comment below).
	void setAnchorPlacesRealCallsForTest(bool real)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_anchorPlacesRealCalls = real;
	}
	// Test-only (#713). The host build boots the loopback anchor, which is
	// synchronous, so originateAnchorCall()'s ASYNC branch (a real anchor's
	// 180 Ringing + asyncMakeCall()) never runs in a host test. This flips the
	// calling convention over the loopback client so that branch can be
	// driven. The CallEvent callback stays unwired (see the constructor), so
	// no worker event ever completes such a call: it ends by CANCEL, by the
	// ring reap, or by the refusal path below. Starts the tel_ctl pool, as a
	// real anchor's boot does.
	void forceAsyncAnchorForTest(bool on)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_anchorBootType = on ? TelephonyProviderType::Telephony : TelephonyProviderType::Loopback;
		if (on) startTelCtl();
	}
	// Test-only (#713): the next asyncMakeCall() is refused as if the tel_ctl
	// queue were full.
	void failNextAnchorWorkerSpawnForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_failNextAnchorWorkerSpawn = true;
	}
	// Test-only (#878 review S-B3): the next originateAnchorCall() on a
	// connected anchor answers the INVITE 503 and returns false WITHOUT setting
	// refusedBeforeDispatchOut, the shape a future path that answers could
	// take. No fallback may follow it.
	void answerThenFailNextAnchorCallForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_answerThenFailNextAnchorCall = true;
	}
	// Test-only (#657): each tel_ctl worker parks after taking a job, as one
	// stuck in makeCall's TLS round trip would. tel_drop and tel_sos run on.
	void holdTelCtlForTest(bool on)
	{
		{
			std::lock_guard<std::mutex> lock(_telCtlMutex);
			_telCtlHeld = on;
		}
		_telCtlCv.notify_all();
	}
	int telCtlParkedForTest()
	{
		std::lock_guard<std::mutex> lock(_telCtlMutex);
		return _telCtlParked;
	}
	// Test-only (#657): startTelCtl() gets no worker for `lane`, as when its
	// 12 KB stack cannot be allocated at boot. Call before the pool starts.
	void failTelCtlLaneForTest(TelLane lane)
	{
		std::lock_guard<std::mutex> lock(_telCtlMutex);
		_telCtlNoWorker |= 1u << lane;
	}
	// Test-only (#659): move every 911/933 dial mark `d` into the past.
	void ageEmergencyCallbacksForTest(std::chrono::steady_clock::duration d)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_emergencyCallbacks.ageForTest(d);
	}
	// Test-only (#1127): whether `ext`'s PSAP callback window is open.
	bool emergencyCallbackOpenForTest(std::string_view ext)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return isEmergencyCallback(ext);
	}
	// Test-only (#1115): move every unknown-caller coalescing window `d` into the past.
	void ageUnknownEmergencyAlertsForTest(std::chrono::steady_clock::duration d)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_unknownAlerts.ageForTest(d);
	}
	// Test-only (#726): move every armed client give-up timer (Timer B/F) into
	// the past, so the next tick() fires it. The trunk's own deadline is left
	// alone -- expireTrunkDeadlinesForTest() is that -- so a test can tell
	// which of the two ended a call.
	void expireTransactionTimersForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_txLayer.expireClientTimeoutsForTest();
	}
#endif

#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only. Gated because these three are DEFINED OUT OF LINE, in
	// RequestsHandler.cpp -- and that, not the gate, is what decides whether a
	// test accessor reaches the firmware image:
	//
	//   defined out of line in a .cpp : the TU always emits the symbol. It
	//       ships unless something removes it. --gc-sections may or may not
	//       collect it; do not rely on that.
	//   defined inline in this header : never emitted at all when nothing
	//       calls it, because an unused inline member function generates no
	//       code. Gating it is harmless but buys nothing.
	//
	// Worth stating plainly because the earlier version of this comment said
	// these get "the same treatment the anchor/CDR/registrar accessors above
	// already get", which invites the wrong conclusion. Those are gated AND
	// inline, so their gate is belt-and-braces; the ~nine ungated voicemail
	// accessors further down are inline too, and are already absent from the
	// image -- verified against the link map, 0 kept and 0 discarded, not
	// assumed. Neither group is evidence that gating is what keeps a test
	// accessor out of firmware.
	//
	// So: if you add an accessor here, either define it inline below and the
	// question does not arise, or define it in the .cpp and keep it inside
	// this guard. Checking `nm`/the link map beats reasoning about it.
	//
	// The one that makes this worth caring about rather than tidy is
	// expireTrunkDeadlinesForTest(): it forces every live trunk dialog past
	// its deadline, so shipping it would put "hang up every call in progress"
	// inside anything that can reach the handler.

	// How many of the POCKETDIAL_MAX_TRUNK_CALLS relay pairs are in use. A pair
	// is two cross-wired RtpReceivers; this is the only external view of that,
	// and it is what a test asserts against to show a teardown really released
	// the media rather than only answering the signalling.
	size_t trunkRelaysInUseForTest();

	// Age every live trunk dialog past its deadline, so one tick() exercises
	// the no-answer path without a 60-second test.
	void expireTrunkDeadlinesForTest();

	// Issue #408: send every pending register beep now and deliver it through
	// the send callback, as tick() would once RegisterBeeper::kAfterRegisterDelay
	// has passed. Does not depend on tick()'s 1 s gate.
	void fireRegisterBeepsForTest();
	// #463: tick() runs at most once a second; this lets a test drive two passes
	// back to back (the second is the steady-state one an AllocGuard measures).
	void forceNextTickForTest() { _lastTick = {}; }
	// #1126: shorten the boot alert's MESSAGE retry limit (10 minutes in service).
	void setBootAlertLimitForTest(std::chrono::milliseconds limit) { std::lock_guard<pd::TimedMutex> lk(_mutex); _bootFanLimit = limit; }
	// #1092: the shared unregistered emergency INVITE budget as it stands, untouched by any
	// packet. It must start FULL: a bucket stamped at the clock epoch refills from boot on ESP.
	double unregisteredEmergencyTokensForTest()
	{
		std::lock_guard<std::mutex> rlock(_rateMutex);
		return _unregisteredEmergency.tokens;
	}
	// #1092: forget one source's bucket-table entry (network-order s_addr), as tick()'s idle
	// sweep does after 60 s, so a test can hold the table full with that source absent.
	void eraseRateBucketForTest(uint32_t netIp)
	{
		std::lock_guard<std::mutex> rlock(_rateMutex);
		_rateBuckets.erase(netIp);
	}
	// Refill a registered extension's reserved limiter bucket (network-order s_addr) to its burst.
	// A test that sends several whole entries from the one address a dialog's INFO must come from
	// would otherwise run out of the 40-packet burst, which a person at a keypad never does.
	void refillRateSourceForTest(uint32_t netIp)
	{
		std::lock_guard<std::mutex> rlock(_rateMutex);
		if (RateSource* r = findRateSource(netIp)) r->ordinary = { 40.0, std::chrono::steady_clock::now() };
	}
	// #986: hold _mutex for `d`, as a slow NVS commit or PIN hash would. Host builds
	// only. Defined in the .cpp so every call is one site however the caller is inlined.
	void holdMutexForTest(std::chrono::milliseconds d);
	// #589 review: age the in-flight splice transactions so a test can reach the 64*T1 sweep.
	// #719: and the torn-down attended-transfer splices the PBX still remembers.
	void ageSpliceTxnsForTest(std::chrono::steady_clock::duration d)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		for (auto& t : _spliceTxns) t.since -= d;
		for (auto& t : _spliceTombs) t.since -= d;
	}
	// #808: run the transaction layer's timers as of `now`, so a test can carry a
	// BYE past Timer F (32 s) without waiting for it.
	void sweepTransactionsForTest(std::chrono::steady_clock::time_point now)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_txLayer.sweep(now);
	}
	// #479: the boot-built conference room, so a test can make its driver fail.
	ConferenceRoom* conferenceForTest() { return _conference.get(); }
	// #479: as a POCKETDIAL_CONFERENCE=0 build, which never builds the room.
	void dropConferenceForTest() { _conference.reset(); }
#if POCKETDIAL_MULTICAST_PAGING
	// #800: the multicast page's socket seam, its state, one RTP packet through the
	// receiver's dispatchRaw() (as the receive task delivers it), and the silence
	// sweep as of `now`.
	void setMulticastTxForTest(McastTx* tx)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_mcastPager.setTxForTest(tx);
	}
	bool multicastPageActiveForTest() const { return _mcastPager.isActive(); }
	bool multicastRtpForTest(const RtpReceiver::RtpPacket& pkt) { return _mcastRx.dispatchRaw(pkt); }
	// Flushes what the sweep queued, as sweepVoicemailLegsForTest() does.
	void sweepMulticastPageForTest(std::chrono::steady_clock::time_point now)
	{
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> localOutbox;
		std::vector<std::pair<bool, std::string>> localLogs;
		{
			std::lock_guard<pd::TimedMutex> lock(_mutex);
			sweepMulticastPage(now);
			localOutbox = drainOutbox();
			localLogs = std::move(_logQueue);
			_logQueue.clear();
		}
		printLogs(localLogs);
		for (auto& event : localOutbox)
		{
			_onHandled(event.first, std::move(event.second));
		}
	}
#endif
	// #604: one RTP packet arriving on a trunk call's carrier or handset leg,
	// through the same dispatchRaw() the receive task calls. False if not relayed.
	bool trunkRtpForTest(const std::string& callID, bool fromCarrier)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		auto sit = _sessions.find(callID);
		if (sit == _sessions.end() || !sit->second->isTrunk()) return false;
		const int slot = sit->second->getTrunkRelaySlot();
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_TRUNK_CALLS)) return false;
		static const uint8_t payload[160] = {};
		RtpReceiver::RtpPacket pkt;
		pkt.version = 2;
		pkt.payload = payload;
		pkt.payloadLen = sizeof(payload);
		return (fromCarrier ? _trunkRx[slot] : _handsetRx[slot]).dispatchRaw(pkt);
	}
	// #861: where a trunk call's relay sends the handset's audio toward the carrier.
	bool trunkCarrierPeerForTest(const std::string& callID, sockaddr_in& out)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		auto sit = _sessions.find(callID);
		if (sit == _sessions.end() || !sit->second->isTrunk()) return false;
		const int slot = sit->second->getTrunkRelaySlot();
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_TRUNK_CALLS)) return false;
		return _trunkRx[slot].rawPeerForTest(out);
	}
	// The handset-facing half of the same relay: where the carrier's audio goes.
	bool trunkHandsetPeerForTest(const std::string& callID, sockaddr_in& out)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		auto sit = _sessions.find(callID);
		if (sit == _sessions.end() || !sit->second->isTrunk()) return false;
		const int slot = sit->second->getTrunkRelaySlot();
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_TRUNK_CALLS)) return false;
		return _handsetRx[slot].rawPeerForTest(out);
	}

	// What the resolver currently knows about the configured SBC host. Refused
	// means nothing is known and nothing is in flight; anything else means a
	// resolution has at least been ASKED FOR, which is what proves tick()
	// primes the cache rather than leaving an FQDN trunk permanently dead.
	TrunkResolver::Status trunkResolveStatusForTest();

	// Exhaust virtual-peer capacity (#412): draw through the REAL allocator
	// until it refuses, and hand back everything it gave out. Hold the vector
	// to keep capacity exhausted; drop it to restore. Drawing through
	// allocateVirtualPeer() rather than reading _virtualPeerPool directly is
	// deliberate -- it exhausts whatever the allocator has behind the pool
	// too, so the next draw really
	// returns nullptr, which is the state every caller must survive.
	std::vector<std::shared_ptr<SipClient>> exhaustVirtualPeersForTest()
	{
		std::vector<std::shared_ptr<SipClient>> held;
		for (size_t guard = 0; guard < 4 * POCKETDIAL_VIRTUAL_PEERS + 64; ++guard)
		{
			auto p = allocateVirtualPeer("vpeer-drain", sockaddr_in{});
			if (!p) break;
			held.push_back(std::move(p));
		}
		return held;
	}
#endif

	// ── Telephony-API credential slots (ported from drawbridge) ──────────────────
	// TelephonyApiConfig.hpp owns validation + NVS/file persistence for the
	// bounded kSlots-entry credential table; RequestsHandler owns the instance
	// (_tapiConfig below) and serializes access under _mutex, per that header's
	// documented threading contract. Unlike the DND/forward/ring-group/dial-plan
	// getters above, these read _tapiConfig directly under _mutex rather than
	// through the lock-free dashboard snapshot: nothing on the SIP hot path
	// reads this table yet (boot-time active-slot selection is a later, separate
	// task — see TelephonyApiConfig.hpp's class comment), so there is no
	// hot-path contention to shield HTTP-thread reads from.
	//
	// getTelephonyConfigSlots() returns all kSlots display-safe views (secrets
	// masked to secretSet, per SlotView's contract) for GET /api/telephony-config;
	// getTelephonyConfigSlot() returns just one (out-of-range -> a default view,
	// same as TelephonyApiConfig::view()). setTelephonyConfigSlot() is the mutating
	// path behind PUT /api/telephony-config/<slot> ("" on success, else a short
	// operator-facing error); setTelephonyConfigActiveSlot() backs
	// POST /api/telephony-config/<slot>/activate. clearTelephonyConfigSlot()
	// backs DELETE /api/telephony-config/<slot> (wipes just that one slot);
	// clearAllTelephonyConfig() backs /api/factory-reset (wipes every slot
	// and the active-slot selection) -- see TelephonyApiConfig::clearAll().
	//
	// #997: the setters stage the table (minus the client secret) for the NVS
	// writer, so "" means accepted and staged, not yet on flash; a changed secret
	// is written synchronously, after the stage. Only clearAllTelephonyConfig()
	// writes everything here and now (the reset has begun; a stage would be refused).
	std::vector<TelephonyApiConfig::SlotView> getTelephonyConfigSlots();
	// #1033: every slot in place, no copy: calls fn(index, slot) for each under _mutex. fn
	// must not block, call back into the engine, or keep the SlotRef.
	void forEachTelephonyConfigSlot(FunctionRef<void(size_t, const TelephonyApiConfig::SlotRef&)> fn);
	TelephonyApiConfig::SlotView getTelephonyConfigSlot(size_t idx);
	// Type only, no SlotView string copies (HTTP handlers allocate nothing). False when idx is out of range.
	bool getTelephonyConfigSlotType(size_t idx, TelephonyProviderType& out);
	// #1073: enabling a slot, and activating one, take the caller's acceptance of the
	// limitations (TelephonyApiConfig.hpp); without one that the slot already holds,
	// they answer "Acceptance required: ...". The SBC route does not go through here.
	std::string setTelephonyConfigSlot(size_t idx, const TelephonyApiConfig::Slot& s, bool keepSecret,
		const TelephonyApiConfig::Acceptance* accept = nullptr);
	std::string setTelephonyConfigActiveSlot(size_t idx, const TelephonyApiConfig::Acceptance* accept = nullptr);
	// Bit i set: slot i is enabled without an acceptance of the current warning text.
	// Lock-free, for /api/status (polled every second).
	uint8_t telephonyAcceptanceMissingMask() const { return _tapiConfig.acceptanceMissingMask(); }
	std::string clearTelephonyConfigSlot(size_t idx);
	std::string clearAllTelephonyConfig();

	// ── SBC mode (Issue #201) ─────────────────────────────────────────────────
	// {enabled, route}. See PbxFeatureConfig::setSbcMode()'s doc comment for
	// what `route` does and does not do.
	std::pair<bool, size_t> getSbcMode();
	// Orchestrates across both config classes: enabling (or changing route
	// while already enabled) first validates+activates the slot through
	// TelephonyApiConfig (same path as POST /api/telephony-config/<n>/activate
	// — "" on success, else that call's "Bad slot index" style error, in which
	// case SBC mode is left exactly as it was). Disabling never touches the
	// active slot: some other feature (the 555 anchor extension, a manual
	// Trunk dial-plan rule) may still depend on it.
	// #997: the activation is staged for the NVS writer like POST .../activate, so
	// it is refused (and SBC mode stays off) while a factory reset runs or when the
	// writer is not running; the active slot has changed in RAM all the same.
	// #1073: selecting a slot that is not already the active one is an activation, so it
	// takes the same acceptance as POST .../activate ("Acceptance required: ...", SBC mode
	// left as it was); re-selecting the slot that is active already changes nothing.
	std::string setSbcMode(bool enabled, size_t route, const TelephonyApiConfig::Acceptance* accept = nullptr);

	// ── RFC 3262 100rel on a forwarded call (Issue #172, step 3) ──────────────
	// Off in a shipped image; in memory only (see PbxFeatureConfig::setForward100rel()).
	bool getForward100rel();
	void setForward100rel(bool on);

#if POCKETDIAL_MULTICAST_PAGING
	// ── Multicast paging (Issue #800) ─────────────────────────────────────────
	// "" on success, else why the config was refused (it is then unchanged). A
	// change applies to the next page; a live page keeps the group it started on.
	pbx::MulticastPagingConfig getMulticastPaging();
	std::string setMulticastPaging(const pbx::MulticastPagingConfig& cfg);
#endif

	// Connectivity probe for the dashboard's "Test Dial" action (not a real
	// bridged call — no SIP session, no MediaBridge, no caller): self-dials
	// the currently-active slot's own routeDn through _anchorClient and
	// immediately drops it, reporting only whether the carrier accepted the
	// makeCall(). `idx` must name the currently-active slot (the only one with
	// a live, boot-selected _anchorClient — see anchorIsSynchronous()'s doc
	// comment on why provider selection is boot-time-only); any other slot
	// returns ok=false with an explanatory error, never silently tests the
	// wrong slot. Deliberately does NOT hold _mutex across the anchor calls
	// themselves: for a real (non-Loopback) provider these are blocking TLS
	// HTTP round trips, and holding the engine's one shared mutex across that
	// would stall SIP packet handling for the whole device, not just this HTTP
	// request. Safe to call from the HTTP handler thread.
	struct TestDialResult
	{
		bool ok = false;
		std::string participantId;
		std::string error;
	};
	TestDialResult testDialSlot(size_t idx);

	// ── DID -> extension inbound routing (new) ────────────────────────────────────
	// DidMapping.hpp owns the bounded table + field validation; RequestsHandler
	// owns the instance (_didMapping below) and serializes access under _mutex,
	// same pattern and same rationale (no hot-path reader yet — see
	// DidMapping.hpp's BOUNDARY comment) as the Telephony-API slots above.
	// getDidMappings() backs GET /api/did-mapping; setDidMapping()/
	// removeDidMapping() back PUT/DELETE respectively ("" on success, else a
	// short operator-facing error — removeDidMapping is idempotent, so it is
	// "" unless the new table could not be staged for the NVS writer, #986).
	// clearAllDidMappings() backs /api/factory-reset (wipes the
	// whole table, synchronously: the reset reports the result) -- see
	// DidMapping::clearAll(). clearAllDidMappingsStaged() is the config import's
	// clear (#986): the same wipe, staged for the NVS writer like setDidMapping()
	// and removeDidMapping(), none of which write NVS under _mutex any more.
	std::vector<DidMapping::Entry> getDidMappings();
	std::string setDidMapping(const std::string& did, const std::string& extension);
	std::string removeDidMapping(const std::string& did);
	std::string clearAllDidMappings();
	std::string clearAllDidMappingsStaged();

	// Backs /api/factory-reset: wipes the CDR ring (caller/callee history is
	// as sensitive as the credential tables above and lives in its own NVS
	// namespace, "cdrlog" — see CdrRing::clearAll()).
	void clearAllCallHistory();
	// Issue #450: /api/factory-reset. Empties the call-forward table and erases
	// it from NVS (forward targets are external numbers). False if the erase failed.
	bool clearAllForwards();
	// Issue #450 / poll #454: /api/factory-reset erases the E911 settings. False
	// if the NVS erase failed. Leaves "E911 not configured" showing.
	bool clearE911Config();
	// True when a 911 call would notify someone on site. Lock-free (an atomic
	// kept in step with every load/set/clear), so /api/status reads it on the
	// HTTP thread without touching _mutex.
	bool isE911Configured() const { return _e911Configured.load(std::memory_order_acquire); }

	// ── Admin extension (Task 2B) ─────────────────────────────────────────────────
	// NVS-persisted extension identity for the administrative endpoint
	// (default "1001", NVS namespace "pbxcfg", key "admin_ext") now lives on
	// DtmfFeatureCodes (see _dtmf below); this forwards to _dtmf.adminExt()
	// under _mutex. Returned by value: a reference would dangle once the lock
	// is released and setAdminExt() reallocates the string.
	// cppcheck-suppress returnByReference
	std::string getAdminExt();
	// #483: config import restores it. False if `ext` is not a dial token of at
	// most 31 characters (DtmfFeatureCodes::load() reads 32 bytes) or could not
	// be persisted.
	bool setAdminExt(const std::string& ext);

#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only: redirect the Telephony-API / DID-mapping host-file stores to
	// test-specific paths and reload from them. Without this every test that
	// constructs a RequestsHandler and exercises PUT /api/telephony-config or
	// PUT/DELETE /api/did-mapping would read and write the SAME default files
	// ("pocketdial_tapi.cfg"/"pocketdial_didmap.cfg" in the process's cwd) as
	// every other test in the binary — order-dependent failures and state that
	// leaks into the next run. Mirrors TelephonyApiConfig_test.cpp's/
	// DidMapping_test.cpp's own setStorePath() fixture pattern. Not compiled
	// into device firmware (NVS has no such notion of a "path" to redirect).
	void setTelephonyStorePathsForTest(const std::string& tapiPath, const std::string& didmapPath)
	{
		_tapiConfig.setStorePath(tapiPath);
		_tapiConfig.load();
		_didMapping.setStorePath(didmapPath);
		_didMapping.load();
	}

	// Test-only (#997): how many times a telephony persist wrote client secrets,
	// as TelephonyApiConfig::secretWrites(). An import must leave it where it was.
	uint32_t telephonySecretWritesForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return _tapiConfig.secretWrites();
	}

	// Test-only (#1136): the live in-RAM client secret of slot `idx`, "" when out of range.
	// Where the host store does not persist (_WIN32) this is the only place to see that an
	// import left the secret alone.
	std::string telephonySecretForTest(size_t idx)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		const TelephonyApiConfig::Slot* s = _tapiConfig.bootSlot(idx);
		return s ? s->secret : std::string();
	}

	// Test-only: seed one CDR record directly (bypassing a real call flow) and
	// read the ring back, so a factory-reset test can assert clearAllCallHistory()
	// actually empties it without driving a full INVITE/BYE sequence just to
	// produce one record. Not compiled into device firmware.
	void recordCallForTest(const std::string& src, const std::string& dest)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_cdr.record(nullptr, src, dest);
	}
	// Test-only (#1101): the CANCEL for the inbound call `callIdLine`'s ringing handset `ext`,
	// so a test can count what the builder allocates. Null when `ext` is not ringing it.
	std::shared_ptr<SipMessage> buildInboundCancelForTest(std::string_view callIdLine, std::string_view ext)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		const auto s = getSession(callIdLine);
		if (!s.has_value()) return nullptr;
		for (const auto& t : s.value()->getPendingTargets())
			if (t && t->getNumber() == ext) return buildInboundCancelTo(s.value(), t);
		return nullptr;
	}
	std::vector<CallDetailRecord> cdrSnapshotForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return _cdr.snapshot();
	}
	// Test-only: live DTMF accumulators, so a teardown path can be checked for
	// actually routing through endCall() (which forgets the dialog's digits)
	// rather than only erasing the session (issue #228).
	size_t dtmfAccumulatorCountForTest()
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		return _dtmf.accumulatorCount();
	}

	// Test-only: the anchor MediaBridge currently bridging this Call-ID, or nullptr
	// if none is. Lets a test assert the 555 wiring actually attached a bridge
	// (active state, participant id) without racing RtpSender's real background
	// pacer thread the way reading a live PlayoutBuffer would (see
	// ConferenceRoom_test.cpp's file comment on that race). Not compiled into
	// device firmware.
	MediaBridge* anchorBridgeForCallIdForTest(const std::string& callID)
	{
		for (auto& b : _mediaBridges)
		{
			if (b.isForCallId(callID)) return &b;
		}
		return nullptr;
	}

	// Test-only: the boot-selected anchor client (Loopback in every host test),
	// so a test can read LoopbackAnchorClient::lastMakeCallDestination() and
	// prove a dial-plan Trunk rule's transform actually reached makeCall() —
	// see that accessor's comment. Not compiled into device firmware.
	AnchorClient* anchorClientForTest() { return _anchorClient; }

	// Test-only: exercise bindOutboundParticipant()'s return value (issue #379)
	// without the async worker. The host suite boots Loopback, whose makeCall()
	// is synchronous, so the asyncMakeCall() worker that acts on this signal is
	// never spawned in a host test; the signal itself is pinned here. Not
	// compiled into device firmware.
	bool bindOutboundParticipantForTest(const std::string& callId, const std::string& ownLeg)
	{
		return bindOutboundParticipant(callId, ownLeg);
	}

	// Test-only: sendMessageTo() is private and has no production caller; this is
	// its only way in, so its Request-URI is pinned (#904 review sibling).
	bool sendMessageToForTest(const std::string& ext, const std::string& text)
	{
		return sendMessageTo(ext, text);
	}

	// Test-only (#930): placeSipTrunkCall() is private and its one caller,
	// routeTrunkCall(), classifies an emergency destination first, so this is the
	// only way a test reaches the backstop inside it. Drains the way handle()
	// does. Not compiled into device firmware.
	bool placeSipTrunkCallForTest(const std::shared_ptr<SipMessage>& data,
	                              const std::string& callerExt, const std::string& destination,
	                              bool* placedOut)
	{
		bool handled = false;
		{
			std::lock_guard<pd::TimedMutex> lock(_mutex);
			auto caller = findClient(callerExt);
			if (!caller.has_value()) return false;
			handled = placeSipTrunkCall(data, caller.value(), destination, placedOut);
			drainPassLocked(_rxOutboxScratch, _rxLogScratch);
		}
		flushPass(_rxOutboxScratch, _rxLogScratch);
		return handled;
	}

	// Test-only (issue #379): what the anchor event callback does on
	// CallEvent::MediaNeverOpened. The callback is wired only for a real anchor,
	// never the host suite's Loopback. Not compiled into device firmware.
	void anchorMediaNeverOpenedForTest(const std::string& participantId)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		anchorMediaNeverOpenedLocked(participantId);
	}
	// Test-only (#880): what the anchor event callback does on CallEvent::Dropped.
	void anchorDroppedForTest(const std::string& participantId)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		anchorDroppedLocked(participantId);
	}
	// Test-only (#949): what the anchor event callback does on CallEvent::CallerLearned.
	void anchorCallerLearnedForTest(const std::string& participantId, const std::string& callerId)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		anchorCallerLearnedLocked(participantId, callerId);
	}
	// Test-only (#1095): run an outbound anchor call's Make job on the calling
	// thread, as a tel_ctl worker does, so a test orders the anchor's events
	// around it with no worker in between.
	void runAnchorMakeJobForTest(const std::string& callId, const std::string& dest,
		const std::string& callerNumber)
	{
		runTelCtl(TelCtlJob{ TelCtlJob::Make, dest, callId, callerNumber, {} });
	}

	// Test-only: drive an inbound anchored call (PSTN -> handset) the way a real
	// anchor's CallEvent::Incoming does, and return the new session's Call-ID
	// line ("" if routing declined). Without this no host test can reach an
	// isAnchorInbound() session at all -- Loopback's own inbound hook is never
	// wired through RequestsHandler (see anchorIsSynchronous()) -- and that gap
	// is how #439's first cut relayed a handset's session refresh to the PSTN
	// peer's zeroed address unnoticed. Not compiled into device firmware.
	std::string routeInboundAnchorCallForTest(const std::string& routeDn,
	                                          const std::string& participantId,
	                                          const std::string& callerId)
	{
		_anchorRouteDn = routeDn;
		routeInboundAnchorCall(participantId, callerId);
		for (const auto& [cid, s] : _sessions)
		{
			if (s->isAnchorInbound()) return std::string(s->getCallID());
		}
		return {};
	}

	// Test-only (#533): make `ext` look silent for `idle`, then run the client sweep.
	void idleClientAndSweepForTest(const std::string& ext, std::chrono::seconds idle)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		if (auto c = findClient(ext)) c.value()->setLastActiveTimeForTest(std::chrono::steady_clock::now() - idle);
		sweepExpired();
	}
	// Test-only (#603 review): expire `ext`'s registration lease, then run the sweep.
	void expireLeaseAndSweepForTest(const std::string& ext)
	{
		// Same shape as tick(): produce under _mutex, drain, send outside it, so
		// the BYEs endCall() enqueues actually leave.
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> localOutbox;
		{
			std::lock_guard<pd::TimedMutex> lock(_mutex);
			_passThroughMsg = nullptr;
			if (auto c = findClient(ext)) c.value()->expireLeaseForTest();
			sweepExpired();
			localOutbox = drainOutbox();
		}
		for (auto& event : localOutbox) _onHandled(event.first, std::move(event.second));
	}
	// Test-only (#820): lapse `ext`'s lease but keep the binding in the pool, as
	// between its expiry and the next sweep; the next handle() does not sweep.
	void expireLeaseUnsweptForTest(const std::string& ext)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		if (auto c = findClient(ext)) c.value()->expireLeaseForTest();
		_lastSweep = std::chrono::steady_clock::now();
	}
	// Test-only (#877 follow-up S1): lapse `ext`'s lease and let the next
	// handle() sweep, so one pass both reads the binding and prunes it.
	void expireLeaseForNextSweepForTest(const std::string& ext)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		if (auto c = findClient(ext)) c.value()->expireLeaseForTest();
		_lastSweep = std::chrono::steady_clock::time_point{};
	}
	// Test-only: directly inject an adopted device into the registrar without an ARP lookup.
	void adoptDeviceForTest(const std::string& mac, const std::string& ext, Registrar::DeviceState state = Registrar::DeviceState::Learned,
		bool locked = false)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_registrar.adoptDeviceForTest(mac, ext, state, locked);
		refreshDeviceSnapshot();
	}
	// Test-only (#515): Learn's minimum lock age; fixtures that REGISTER on the real clock set 0.
	void setLearnLockMinAgeForTest(std::chrono::seconds age)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		_registrar.setLockMinAgeForTest(age);
	}
	// Test-only (#864): make every recorded ARP request `d` older.
	void ageArpRequestsForTest(std::chrono::steady_clock::duration d)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		for (auto& s : _arpRequestSlots) s.at -= d;
		_arpWindowStart -= d;
	}
	// Test-only (#550): bind a client WITHOUT onRegister's identity guard, so a
	// test can stand up the state the guard now forbids (a client named like an
	// emergency number) and pin the defence-in-depth checks behind it.
	void bindClientBypassingGuardsForTest(const std::string& ext, const sockaddr_in& addr)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		(void)allocateClient(ext, addr, 3600);
	}
#endif

	// ── Registrar mode (STAGE 2) ──────────────────────────────────────────────────
	// Runtime registrar policy, replacing the compile-time POCKETDIAL_OPEN_REGISTRAR
	// gate. The policy machine itself lives in Registrar (see Registrar.hpp); these
	// aliases + wrappers keep the public API stable for the dashboard/TUI. Setter
	// takes _mutex; getter reads an atomic so the SIP hot path never locks.
	using RegistrarMode = Registrar::Mode;
	void setRegistrarMode(RegistrarMode mode);
	RegistrarMode getRegistrarMode() const;

	// ── Device registry (STAGE 2: Learn-mode adoption) ────────────────────────────
	// Adopted-device lifecycle for the TUI, owned by the Registrar machine. A device
	// is keyed by its 12-hex MAC and remembers the extension it registered as and
	// whether it has been promoted from first-seen (Learned) to digest-enforced
	// (Secured). All accessors are thread-safe (snapshot mutex) and NVS-persisted.
	using DeviceState = Registrar::DeviceState;
	using AdoptedDevice = Registrar::AdoptedDevice;
	// Snapshot of all adopted devices for the dashboard/TUI (thread-safe).
	std::vector<AdoptedDevice> getAdoptedDevices();
	// Promote a device to Secured (MAC-locked + digest-enforced). Accepts either a
	// 12-hex MAC or an extension (resolved to the device currently bound to it).
	// Returns false if no such device is known. Thread-safe + persisted.
	bool secureDevice(const std::string& macOrExt);
	// Forget a device entirely (drops the adoption record; a later REGISTER re-learns
	// it in Learn mode). Accepts a MAC or an extension. Thread-safe + persisted.
	bool forgetDevice(const std::string& macOrExt);

	// ── The phones page ──────────────────────────────────────────────────────
	// A phone that called 911 is left as it is while a callback may still reach it: these refuse
	// with CallbackOpen and change nothing. The check and the change share one hold of _mutex,
	// so no window can open in between.
	enum class PhoneEdit : uint8_t { Done, CallbackOpen, OnEmergencyCall, EveryPhoneNeedsOne, Full, NotSaved,
		PasswordNotAsked, PasswordNotErased };
	// Off the phone list first, then its calls and its registration end: a list that could not be
	// saved leaves the phone listed and connected. Everything else about it is forgotten separately.
	PhoneEdit removePhone(const std::string& extension);
	// An empty password turns it off and erases it. PasswordNotAsked: the new one is stored, but
	// nobody asks for it. PasswordNotErased: it is off, but still stored.
	PhoneEdit changePhonePassword(const std::string& extension, const std::string& password);
	// Registrar::forgetExtension().
	void forgetExtensionDevices(const std::string& extension);
	// PbxFeatureConfig::forgetExtensionLocked(): off the 911 alert list and out of the ring groups.
	bool forgetExtensionMemberships(const std::string& extension);
	bool isRingGroup(const std::string& extension);

	// True while this extension must prove a password to register and to call: the registrar asks
	// everybody, or its owner turned one on, or its device row is Secured.
	bool isPasswordAsked(std::string_view extension);
	// #515: forget every Learned device at once; Secured ones stay. Thread-safe + persisted.
	size_t forgetLearnedDevices();
	// #483: replace the whole device table with a restored config export's rows, all or
	// nothing (Registrar::replaceDevices; only the Owner-gated import calls this), in ONE
	// _mutex hold with one persist and one snapshot rebuild. Each extension must pass what
	// onRegister() demands before it adopts one: the AOR charset and length, the engine's
	// service names, the reserved / emergency / PSTN-shaped identities. `hasSecret` says
	// whether an extension has a stored digest secret AS THE CALLER WILL LEAVE THE STORE,
	// so a Secured row is judged with the secrets that come with it. `faults` may already
	// hold rows the caller could not read; with any fault left on return (Refused) the table
	// is untouched, and so it is for NotStaged. Thread-safe + persisted.
	Registrar::ReplaceResult replaceBindings(const std::vector<Registrar::Binding>& rows,
		FunctionRef<bool(const std::string&)> hasSecret, std::vector<Registrar::BindingFault>& faults);

private:
	void initHandlers();

	// SIP request handlers (camelCase to match C++ convention)
	void onRegister(std::shared_ptr<SipMessage> data);
	void onOptions(std::shared_ptr<SipMessage> data);
	void onCancel(std::shared_ptr<SipMessage> data);
	void answerCancelledCaller(const SipMessage& cancel, const Session& session);
	void onReqTerminated(std::shared_ptr<SipMessage> data);
	// Catch-all for a final failure response (>= 300) with no more specific
	// handler. Its job is the one thing RFC 3261 requires of every one of them:
	// make sure a server-originated INVITE transaction gets its ACK, and let the
	// machine that owns the dialog release it.
	void onFinalFailure(std::shared_ptr<SipMessage> data);
	void onInvite(std::shared_ptr<SipMessage> data);
	void onTrying(std::shared_ptr<SipMessage> data);
	void onRinging(std::shared_ptr<SipMessage> data);
	void onSessionProgress(std::shared_ptr<SipMessage> data);
	void onBusy(std::shared_ptr<SipMessage> data);
	void onUnavailable(std::shared_ptr<SipMessage> data);
	void onBye(std::shared_ptr<SipMessage> data);
	void onOk(std::shared_ptr<SipMessage> data);
	void onAck(std::shared_ptr<SipMessage> data);
	void onRefer(std::shared_ptr<SipMessage> data);   // blind transfer (RFC 3515)
	void onMessage(std::shared_ptr<SipMessage> data); // inbound MESSAGE (RFC 3428): ack 200 OK
	void onReinvite(std::shared_ptr<SipMessage> data);  // mid-dialog re-INVITE (hold/resume, RFC 3261 §14)
	void onUpdate(std::shared_ptr<SipMessage> data);    // RFC 3311 mid-dialog UPDATE
	void onPrack(std::shared_ptr<SipMessage> data);     // RFC 3262 PRACK: answered on the 777 echo test's own dialog, and on a relayed call whose caller required 100rel (#172)
	// #172 step 3: the PRACK of a relayed call whose caller required 100rel (Session::isForwardedReliable).
	void answerForwardedPrack(const std::shared_ptr<SipMessage>& data, const std::shared_ptr<Session>& session);

	// Issue #218: onReinvite()/onUpdate() share this for the anchored-media
	// (555) leg. The board built the ORIGINAL 200 OK for that leg itself
	// (originateAnchorCall()/onAnchorInvite()) rather than relaying one, so a
	// re-INVITE/UPDATE here is something to ANSWER, not something with no
	// peer to relay to -- unlike the 777/888 legs, which genuinely have none.
	// Before this, all three fell into the same 488 refusal, which meant a
	// phone could never hold an anchored/trunk call at all (confirmed on
	// hardware: the far end heard silence, not hold music, because the hold
	// itself was never accepted). Answers with the SAME media (codec/port
	// unchanged -- the RTP session between phone and board never stops) and
	// toggles the owning MediaBridge's held state, which decides whether the
	// anchor hears the handset or hold music; the SDP negotiation itself
	// doesn't need to change shape to do that. Returns false only when no
	// bridge exists for this Call-ID (a race with teardown), in which case
	// the caller has already sent a 481 and should just return.
	bool answerAnchorReinvite(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<Session>& session, const std::shared_ptr<SipClient>& src);

	// The 200 OK with SDP that answerAnchorReinvite() and answerPageReinvite() send to
	// a re-INVITE or an SDP UPDATE on a leg this PBX terminates: the request's own
	// To and Via, the board's Contact (#445), the direction mirrored (#751), the
	// session timer granted or stripped. False if the message pool refused the draw,
	// in which case nothing was queued.
	bool sendLocalMediaAnswer(const std::shared_ptr<SipMessage>& data, int rtpPort,
		int dtmfPt, bool grantSessionTimer);
	// A re-INVITE or SDP UPDATE on the live 997 page (#909). The server is the UAS, so
	// it answers 200 on the page's receiver, never 488 and never a relay. A hold
	// (sendonly/inactive) pauses the page, a resume un-pauses it and restarts the
	// silence clock. Caller holds _mutex and has checked isMulticastPageCall().
	void answerPageReinvite(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<Session>& session);

	// SDP admission failure (T-7). Requests that take a final response get a
	// 488 Not Acceptable Here whose Warning header names the reason; ACK and
	// responses, which take none, are dropped. Either way the body never reaches
	// a decoder or a peer phone. Called from handle() under _mutex.
	void rejectSdp(const std::shared_ptr<SipMessage>& request, SipMessage::SdpVerdict verdict);
	// #199 header admission failure, same shape as rejectSdp(): a request gets
	// 400 (+Warning), 420 (+Unsupported: <tag>) or 415 (+Accept); ACK and
	// responses are dropped. Called from handle() under _mutex.
	void rejectHeaders(const std::shared_ptr<SipMessage>& request,
		SipMessage::HeaderVerdict verdict, std::string_view unsupported);

	// onSubscribe: thin dispatch-table shim into the BlfSubscriptions machine
	// (see BlfSubscriptions.hpp). Called from handle() — caller holds _mutex.
	void onSubscribe(std::shared_ptr<SipMessage> data);

	// BLF presence (RFC 6665 / RFC 4235) watcher-dialog FSM. Guarded by _mutex.
	BlfSubscriptions _blf{*this};

	// The DTMF SIP INFO handler (Task 2C) — Signal= digit parsing, the
	// per-Call-ID accumulator, and CLASS/admin-menu dispatch — now lives on
	// DtmfFeatureCodes (see _dtmf below); handle() calls _dtmf.onInfo(request)
	// directly, same single-threaded-SIP-path contract as before.

	// Register beep (signaling-only intercom tone): the outbound UAC dialog FSM
	// lives in RegisterBeeper (see RegisterBeeper.hpp). Guarded by _mutex.
	RegisterBeeper _beeper{*this};
	// Issue #166 part 2: Kari's Law on-site notification. A sibling machine
	// reaching the engine only through PbxEnv, so it adds one member and one
	// call rather than more surface to this file.
	EmergencyNotifier _e911Notifier{*this};

	// PbxEnv hook for the DTMF factory-reset door (#450).
	void wipeVoicemail() override { wipeAllVoicemail(); }

	// ── PbxEnv: shared-infrastructure surface for the extracted machines ───────
	// RequestsHandler is the PbxEnv implementation each decomposed state machine
	// (TransactionLayer, ...) talks back through. All three assume the caller
	// holds _mutex, same as the direct members they forward to.
	void enqueue(const sockaddr_in& to, std::shared_ptr<SipMessage> msg) override
	{
		// A null here means messageFromPool() refused (pool + bounded heap
		// fallback both spent, Issue #101(A)). Dropping it centrally keeps the
		// decomposed machines' `enqueue(addr, messageFromPool(...))` one-liners
		// safe without a check at each, and guarantees drainOutbox() — which
		// dereferences every entry — never sees a null.
		if (!msg) return;
		_outbox.emplace_back(to, std::move(msg));
	}
	std::shared_ptr<SipMessage> messageFromPool(std::string_view raw, sockaddr_in src) override
	{
		return getMessageFromPool(raw, src);
	}
	std::shared_ptr<SipMessage> deferrableMessageFromPool(std::string_view raw, sockaddr_in src) override;
	void freeTransactionsForCallId(std::string_view callId) override
	{
		_txLayer.freeForCallId(callId);
	}
	void endSession(std::string_view callId, std::string_view reason) override
	{
		// Numbers read before endCall() recycles the pooled Session.
		std::string src, dest;
		if (auto s = getSession(callId); s.has_value())
		{
			if (auto c = s.value()->getSrc()) src = c->getNumber();
			if (auto c = s.value()->getDest()) dest = c->getNumber();
		}
		endCall(callId, src, dest, reason);
	}
	// #726: a client transaction gave up (Timer B/F). Routed by Call-ID; the
	// definition says which legs act on it and why the rest only log.
	void onClientTransactionTimeout(std::string_view callId, std::string_view cseqMethod) override;
	void log(std::string msg, bool isError = false) override
	{
		queueLog(std::move(msg), isError);
	}
	const std::string& localIp() const override { return _localIp; }
	int serverPort() const override { return _serverPort; }
	bool isOfflineOwnedExtension(std::string_view number) override
	{
		return provesPassword(number) && _cfg.isVoicemailEnabled(std::string(number));
	}
	std::shared_ptr<SipClient> findRegistered(std::string_view number) override
	{
		// THE routing choke point. Every path that asks "can a call go to this
		// name" comes through here — CallForker (blind transfer, CFU/CFB/CFNA,
		// ring-group members, dial-plan targets), CallPickup, ParkOrbit,
		// DtmfFeatureCodes — which is precisely why Issue #202 extends this one
		// function instead of teaching each caller about service extensions
		// separately. That divergence is what produced #197/#198.
		//
		// Order matters: a REGISTERed phone always wins. A service name can never
		// be registered (onRegister refuses it), so the two sets are disjoint and
		// the fallback only ever runs on a miss.
		auto c = findClient(number);
		if (c.has_value()) return c.value();
		return findServicePeer(number);
	}
	std::shared_ptr<SipClient> allocVirtualPeer(std::string number, const sockaddr_in& addr) override
	{
		return allocateVirtualPeer(std::move(number), addr);
	}
	std::shared_ptr<Session> allocSession(const std::string& callID,
		const std::shared_ptr<SipClient>& src) override
	{
		return allocateSession(callID, src);
	}
	void insertSession(const std::string& callID, const std::shared_ptr<Session>& session) override
	{
		_sessions.emplace(callID, session);
	}
	std::shared_ptr<Session> findSession(std::string_view callID) override
	{
		auto s = getSession(callID);
		return s.has_value() ? s.value() : nullptr;
	}
	std::string contactFor(std::string_view number) const override
	{
		return buildContact(number);
	}
	std::shared_ptr<SipMessage> serverBye(const std::string& destExt,
		const sockaddr_in& destAddr, const std::string& callId,
		const std::string& fromHeader, const std::string& toHeader) override
	{
		return buildServerBye(destExt, destAddr, callId, fromHeader, toHeader);
	}
	void forEachSessionInvolving(std::string_view aor,
		FunctionRef<void(const std::string&, const Session&, DialogRole)> fn) const override
	{
		for (const auto& [callID, session] : _sessions)
		{
			if (!session) continue;
			if (session->getSrc() && session->getSrc()->getNumber() == aor)
				fn(callID, *session, DialogRole::Caller);
			if (session->getDest() && session->getDest()->getNumber() == aor)
				fn(callID, *session, DialogRole::Callee);
		}
	}
	bool validAor(std::string_view s) const override
	{
		return isValidAor(s);
	}
	int requestedExpires(const std::shared_ptr<SipMessage>& msg) const override
	{
		return parseRequestedExpires(msg);
	}
	// A dial-plan "route to trunk" action. Prefers a configured generic SIP
	// trunk (#164); with none configured this is the vendor-API anchor path it
	// has always been, unchanged.
	bool routeTrunkCall(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<SipClient>& caller, const std::string& destination) override;

	// ── SipTrunk::Listener (Issue #164) ──────────────────────────────────────
	// Called synchronously on the SIP thread with _mutex already held, from
	// inside SipTrunk::handleResponse()/sweep(). See SipTrunk::Listener for the
	// ordering guarantees each one carries.
	void onTrunkRinging(const SipTrunk::TrunkEvent& ev, bool earlyMedia,
		const std::shared_ptr<SipMessage>& progress) override;
	// Issue #400: point relay pair `slot` at the carrier's SDP in `carrier` and
	// start its handset-facing half if not already up. 0 on success, else the
	// status to refuse the handset with (502 unusable carrier RTP, 500 local).
	// #861: `emergency` (a 911/933) skips the usable-address check.
	int bringUpTrunkRelay(int slot, const std::shared_ptr<SipMessage>& carrier, bool emergency);
	void onTrunkAnswered(const SipTrunk::TrunkEvent& ev,
		const std::shared_ptr<SipMessage>& ok) override;
	void onTrunkFailed(const SipTrunk::TrunkEvent& ev, int status) override;
	void onTrunkRemoteBye(const SipTrunk::TrunkEvent& ev) override;

	// A relay pair is free when NEITHER receiver is active. Scanned rather than
	// tracked with a flag, the same shape the voicemail slot scan settled on:
	// the receivers are the real resource, so asking them directly cannot drift
	// out of step with a bookkeeping bool the way a flag can.
	int  findFreeTrunkRelay() const;

	// Stop both receivers of a pair and drop their raw wiring. Idempotent, and
	// safe on a slot that was never started -- endCall() is the ONE place this
	// runs, for every teardown path, which is the #246 lesson applied here
	// rather than relearned.
	void releaseTrunkRelay(int slot);

	// Refuse a still-ringing trunk call on its retained INVITE, mapping the
	// carrier's status onto one the handset should see. Mirrors
	// refuseRingingAnchor(), including the rule that endCall() never sends a
	// final response itself.
	void refuseRingingTrunk(const std::string& callId, int carrierStatus);

	// RFC 3261 §17 INVITE client transactions (Timer A/B/L). Guarded by _mutex.
	TransactionLayer _txLayer{*this};

	// REGISTER admission policy + adopted-device registry (STAGE 2). Guarded by
	// _mutex except the lock-free mode atomic. Open here is only the pre-load
	// seed: on ESP, loadMode() in the constructor replaces it with the stored
	// mode or chooseBootMode()'s decision (#397). The host has no NVS, so the
	// host suite runs Open -- its REGISTERs carry no credentials.
	Registrar _registrar{*this, Registrar::Mode::Learn};   // loadMode() decides on the board (#397, #500)

	// Issue #826: SIP PnP policy + discovered-device table. Own mutex; not _mutex.
	PnpResponder _pnp;
	// Issue #826 part B: the last zero-touch refusal, for /api/zero-touch. Guarded by _mutex.
	ZeroTouchRefusal _ztLastRefusal = ZeroTouchRefusal::None;
	uint32_t _ztRefusals = 0;
	void noteZeroTouchRefusal(ZeroTouchRefusal r);

	// RFC 4028 session timer helpers. Caller holds _mutex.
	void armSessionTimer(Session* session, const std::shared_ptr<SipMessage>& ok200);
	void sweepSessionTimers(std::chrono::steady_clock::time_point now);

	// Stamps Allow / Supported / Accept / Allow-Events onto an outgoing response
	// (issue #199 root cause 2). The lists are compiled from initHandlers() and
	// are deliberately conservative — see the comment block above the definition
	// in RequestsHandler.cpp for why "timer" and "100rel" are NOT claimed.
	//
	// Currently called only from onOptions(), the capability-discovery method.
	// The server-terminated INVITE responses (777 echo, 440 tone, 888 conference,
	// 555 anchor, park ring-back, and CallForker's group 180s) each build their
	// own 180/200 and would each need their own call; the ordinary call path
	// RELAYS the far phone's 180/200 and must keep advertising that phone's
	// capabilities, not ours. Adding those is a per-site follow-up, not a
	// one-line sweep.
	void addCapabilityHeaders(SipMessage& response) const;

	// Call parking / park-orbit: the orbit FSM lives in ParkOrbit (see
	// ParkOrbit.hpp). Guarded by _mutex.
	ParkOrbit _park{*this};

	// Music on hold for parked callers (issue #162), and — via setHoldMusic()
	// at _mediaBridges' wiring below — for a held anchor/trunk call (issue
	// #218). Owned here and attached to both at construction; silent hold is
	// the fallback when no clip is loaded, so this being idle is a normal
	// state rather than a fault. Declared BEFORE _mediaBridges below on
	// purpose: ~MediaBridge() (via stopBridge()) may call _moh->removeTap(),
	// so this must still be alive when _mediaBridges is destroyed — same
	// reverse-declaration-order reasoning as the comment on _mediaBridges
	// itself.
	HoldMusic _holdMusic;

	// The single in-flight MoH preview dialog. Server-originated, so there is no
	// Session backing it — it is matched by Call-ID exactly like the register beep
	// and the park ring-back. Guarded by _mutex like every other engine member.
	struct MohPreview
	{
		bool        active = false;
		std::string callId;        // full "Call-ID: ..." line, as the wire carries it
		std::string extension;
		std::string fromTag;
		std::string branch;
		std::string toTag;         // learned from their 200 OK, needed for the BYE
		sockaddr_in addr{};
		int         listener = -1; // HoldMusic listener id once they answer
		bool        echo = false;  // the ring test: no clip, the phone hears itself
		bool        cancelled = false;   // ring test: CANCEL sent, its final answer still owed an ACK
		std::chrono::steady_clock::time_point since{};   // ring test: when it began, answered or was cancelled
	};
	MohPreview _mohPreview;
	// This extension has a password of its own to prove. Caller holds _mutex.
	bool provesPassword(std::string_view extension) const;
	enum class EndCalls : uint8_t { HangUp, Release, RemovePhone };
	PhoneEdit endCallsOf(const std::string& extension, EndCalls how);
	// endCallsOf()'s first and last steps; _mutex held.
	PhoneEdit endEstablishedCallsOf(const std::string& extension, EndCalls how);
	void finishEndCallsOf(const std::string& extension, bool release);
	bool ringTestLive() const { return _mohPreview.active && _mohPreview.echo && !_mohPreview.cancelled; }
	// True when callID is the MoH preview's own dialog. Mirrors
	// RegisterBeeper::ownsCallID: both are server-originated UACs with no
	// Session, so response handlers must recognise them explicitly or fall
	// through to endHandle() and answer the phone with a stray 404.
	bool mohPreviewOwnsCallID(std::string_view callID) const
	{
		return _mohPreview.active && callID == _mohPreview.callId;
	}

	// Claim a response/request for the preview dialog. Both return true when the
	// message belonged to the preview and was fully handled.
	// All three assume _mutex is ALREADY held: the handle* pair runs inside
	// handle()'s lock, and stopMohPreviewLocked() is shared by the public
	// stopMohPreview() and by startMohPreview()'s replace-the-previous path.
	// _mutex is not recursive, so mixing the two would self-deadlock.
	bool handleMohPreviewOk(const std::shared_ptr<SipMessage>& data);
	bool handleMohPreviewFailure(const std::shared_ptr<SipMessage>& data);
	bool handleMohPreviewEnd(const std::shared_ptr<SipMessage>& data);
	void stopMohPreviewLocked();
	void releaseMohPreviewLocked();

	// One request on the preview dialog, its Via, From, To, Call-ID and CSeq filled in. `extra` is
	// whole header lines.
	std::string previewRequest(std::string_view method, std::string_view branchSuffix, int cseq,
		std::string_view extra = {}, std::string_view body = {}) const;
	bool beginPreview(const std::shared_ptr<SipClient>& target, bool echo, std::string_view sdp);
	void sweepRingTest(std::chrono::steady_clock::time_point now);

public:
	// Load a music-on-hold clip and begin the pacing stream. Called after the SD
	// card is mounted, since that is where the clip lives. Returns false when the
	// file is missing or is not 8 kHz mono µ-law — a false here is NOT fatal and
	// must not fail the boot: park simply keeps its silent hold.
	//
	// Clip format is the wire format itself (WAVE_FORMAT_MULAW, 8 kHz, mono), so
	// playback is a memcpy rather than a decode. Prepare one with:
	//     ffmpeg -i music.mp3 -ar 8000 -ac 1 -acodec pcm_mulaw moh.wav
	bool startHoldMusic(const std::string& clipPath);

	// Dashboard/status accessors.
	bool     holdMusicLoaded()  const { return _holdMusic.isLoaded(); }
	// Issue #466: a valid clip that was refused a buffer (see HoldMusic::
	// allocClip) -- MoH is then silence, the greeting absent.
	bool     holdMusicClipRefused()     const { return _holdMusic.lastLoadRefused(); }
	bool     voicemailGreetingRefused() const { return _greetingRefused.load(std::memory_order_relaxed); }
	unsigned holdMusicSeconds() const { return _holdMusic.clipSeconds(); }
	unsigned holdMusicListeners() const { return _holdMusic.listenerCount(); }
	// Issue #328: L2-bypass vs socket-fallback health for the hold-music
	// stream. -1 on builds with no pacing task. See HoldMusic::l2TxErrors().
	long holdMusicL2TxErrors() const { return _holdMusic.l2TxErrors(); }
	long holdMusicTxErrors()   const { return _holdMusic.txErrors(); }

	// ── MoH preview: ring an extension and play the hold clip to it ────────────
	// "Does my hold music sound right?" is otherwise answered by parking a real
	// call, which needs two phones and a caller willing to be put on hold. This
	// rings one extension directly from the dashboard and streams the clip when
	// they answer.
	//
	// Server-originated UAC dialog, the same shape as the park ring-back
	// (ParkOrbit::ringBackParker) and the register beep: a minted Call-ID/From-tag
	// recognised before the normal session lookup, with no Session allocated.
	//
	// ONE preview at a time. A second request replaces the first, because the
	// realistic misuse is an operator clicking the button twice, not two operators
	// previewing at once — and leaving an orphaned ringing dialog is worse than
	// cancelling it.
	//
	// Returns false if no clip is loaded, the extension is not registered, or the
	// message pool refused. Never throws, never blocks.
	bool startMohPreview(const std::string& extension);

	// Hang up an in-progress preview. Safe when none is running.
	void stopMohPreview();

	// Extension the preview is ringing/playing to, or empty when idle.
	// Not const: it takes _mutex, which is not declared mutable.
	std::string mohPreviewExtension();

	// ── Ring test: ring a phone, and whoever picks up hears themselves ─────────
	// The same single dialog as the hold-music preview, so the two never run together. The INVITE
	// has no SDP and the ACK hands the phone's own offer back, as 777 does: the board sends no audio.
	enum class RingStart : uint8_t { Ringing, NotRegistered, InCall, EmergencyLive, CallbackOpen, NoRoom };
	enum class RingState : uint8_t { Idle, Ringing, Answered, Refused };
	RingStart startRingTest(const std::string& extension);
	void stopRingTest();
	// What the last test came to. Answered and Refused stay for 30 s after it ended, so a page that
	// asks once a second cannot miss them. Refused also stands for "nobody picked up".
	RingState ringTest(std::string& extension);
#if !defined(ESP_PLATFORM)
	void ageRingTestForTest(std::chrono::seconds by);
#endif

private:
	struct RingTest
	{
		std::string extension;
		RingState   state = RingState::Idle;
		std::chrono::steady_clock::time_point endedAt{};   // meaningful once the dialog is gone
	};
	RingTest _ringTest;


	// Mirror the park orbits into the dashboard snapshot. Caller holds _mutex;
	// takes _snapshotMutex internally.
	void refreshParkSnapshot();

	bool setCallState(std::string_view callID, Session::State state);
	// #690: records how the call ended, next to (not instead of) setCallState().
	bool setCallDisposition(std::string_view callID, Session::Disposition disposition);
	void endCall(std::string_view callID, std::string_view srcNumber, std::string_view destNumber, std::string_view reason = "");

	// CDR ring buffer moved to CdrRing.hpp (see _cdr below); endCall() now calls
	// _cdr.record(...) directly, same "caller holds _mutex" contract as before.
	uint64_t nowEpochMs() const;

	// DND/forward/ring-group/page-zone/dial-plan lookups and the Locked mutation
	// cores that used to live here directly now live on the _cfg member (see
	// PbxFeatureConfig.hpp) — callers throughout this file (onInvite(), onBusy(),
	// tick()) and DtmfFeatureCodes::onInfo() (see _dtmf below) reach them as
	// _cfg.xxx(...), all while already holding _mutex, exactly as before.

	// ── Dial-plan dispatch (Issue #69) + fork/group routing ──────────────────────
	// routePageZone/routeRingGroup/routeDialPlan, plus the shared fork/hunt/
	// redirect/cancel core they and onInvite()/onBusy()/onUnavailable()/onRefer()/
	// tick() all call, now live on _forker (CallForker.hpp) — reached as
	// _forker.xxx(...), all while already holding _mutex, exactly as before.

	// ── Directed / group call pickup (Issue #68) ──────────────────────────────
	// See PbxConfig.hpp's isGroupPickupCode/directedPickupTarget doc comment for
	// why pickup groups reuse ring-group membership rather than adding a new
	// config table. All four assume the caller holds _mutex (called from
	// onInvite()/onOk()/onBye(), which already do).

	// pickupPeersOf(ext) — every OTHER extension co-membered with `ext` in any
	// configured ring group — now lives on _cfg (PbxFeatureConfig), a pure
	// membership query over ring-group config; called here as
	// _cfg.pickupPeersOf(...).

	// True iff `session` is currently ringing `ext` (state == Invited AND
	// either it's `ext`'s stored direct-call invite, or `ext` is one of its
	// broadcast/ring-all/hunt pendingTargets).
	bool isSessionRingingExt(const std::shared_ptr<Session>& session, const std::string& ext) const;

	// Scans _sessions for the OLDEST Invited session ringing any of
	// `candidates` (directed pickup passes a single-element vector; group
	// pickup passes the picker's full peer list). On a match, fills
	// `outCallId`/`outExt` with the winning session's Call-ID and which
	// candidate it was ringing. Returns nullptr if none match.
	std::shared_ptr<Session> findRingingSessionAmong(const std::vector<std::string>& candidates,
		std::string& outCallId, std::string& outExt) const;

	// Everything AFTER finding the ringing session — the 486 rejection, the two
	// 200 OKs that bridge the caller's and picker's independent dialogs via
	// Session::peerCallID (see onBye's peerCallID branch for teardown), and
	// cancelling every other still-ringing fork — now lives on _pickup
	// (CallPickup.hpp) as complete(data, picker, ringing, ringingCallId,
	// ringingExt). findRingingSessionAmong's raw _sessions scan above STAYS
	// here (highest session coupling — same reasoning as keeping the 999
	// target-selection loop in onInvite rather than growing PbxEnv with a
	// mutable all-sessions visitor); onInvite's two pickup branches call
	// findRingingSessionAmong themselves, then _pickup.complete(...) with the
	// result.

	// Build a NOTIFY (Event: refer) carrying a message/sipfrag body reporting the
	// transfer result back to the transferor. Caller holds _mutex. `cseq`: same
	// rule as buildServerBye's -- above everything already used on the dialog (#402).
	std::shared_ptr<SipMessage> buildReferNotify(const std::shared_ptr<SipMessage>& refer,
		const std::shared_ptr<SipClient>& transferor,
		const std::string& sipfrag,
		bool terminated,
		uint32_t cseq = 2);

	// Attended transfer (RFC 3891 Replaces), issue #131: onRefer() splices two live
	// P2P sessions (A-B and A-C) into one B-C call via cross re-INVITEs carrying
	// swapped SDP, then drops A. Every response to those re-INVITEs is the PBX's own
	// transaction, tracked by Call-ID in _transferPendingAcks, and these two claim
	// it ahead of the normal session lookup (same pattern as _beeper.handleOk()/
	// _park.handleOk()): it must never reach the generic relays, which would forward
	// it toward A, who is already gone.
	//
	//   handleTransferOk      — the 200 OK: ACK it, with the CSeq it echoes. A
	//                           retransmit of it, or one that arrives after the
	//                           splice was torn down, is ACKed again, nothing more.
	//   handleTransferFailure — a non-2xx final (#719): ACK it, BYE both phones in
	//                           A's name and end both sessions. The refusing phone
	//                           is BYEd too, whatever the status: a refused re-INVITE
	//                           leaves its dialog standing (RFC 3261 §14.1), and
	//                           after a 481/408 the UAC ends it with a BYE as well
	//                           (§12.2.1.2).
	//                           The Call-IDs are then remembered for 64*T1
	//                           (_spliceTombs), so a later final on either — the
	//                           sibling's own answer, a retransmit of the refusal —
	//                           is ACKed and absorbed rather than relayed to A.
	//
	// Both return false for anything that is not a splice response. Caller holds
	// _mutex.
	bool handleTransferOk(const std::shared_ptr<SipMessage>& data);
	bool handleTransferFailure(const std::shared_ptr<SipMessage>& data);

	// Blind transfer (RFC 3515 §2 / RFC 5359 §2.4), issue #197: onRefer() moves the
	// TRANSFEREE — the party that is not the transferor — to the target, and drops
	// the transferor. Because media is peer-to-peer, that is a two-dialog B2BUA
	// operation: a new server-originated leg carries the transferee's SDP to the
	// target, and the transferee's own dialog survives untouched until the target
	// answers. These two claim every response on that new leg, ahead of the normal
	// session paths (same pattern as _beeper.handleOk()/handleInviteFailure()),
	// because the server is its UAC and the transferee is not in that dialog at all:
	//
	//   handleBlindXferOk      — target answered: ACK it, re-INVITE the transferee
	//                            with the target's SDP (the swap that completes the
	//                            transfer), and link the two Call-IDs as a bridge.
	//   handleBlindXferFailure — target refused: ACK the non-2xx in its own
	//                            transaction, then release the transferee, who has
	//                            nobody left on either side.
	//
	// Both return false for any message that is not on such a leg. Caller holds
	// _mutex.
	bool handleBlindXferOk(const std::shared_ptr<SipMessage>& data);
	bool handleBlindXferFailure(const std::shared_ptr<SipMessage>& data);

	// ── Media beachhead: virtual extension 440 (server-sourced RTP tone) ─────────
	// onInvite() routes a dial of 440 here. The server answers 200 OK advertising its
	// OWN media (server IP:port, m=audio <svrport> RTP/AVP 0, PCMU) and starts the
	// one-way RTP tone stream to the caller's RTP address. ONE concurrent stream: a
	// 2nd dial while busy is rejected 486 Busy Here. Caller holds _mutex.
	void onMediaInvite(std::shared_ptr<SipMessage> data, const std::shared_ptr<SipClient>& caller);
	// #1003: BYE the phone and end the 440 tone call once it has run k440MaxCallDuration
	// (600 s, desmo's ruling), so an orphaned call frees the one RtpSender slot. Caller
	// holds _mutex.
	void sweepToneCall(std::chrono::steady_clock::time_point now);

	// ── Local N-way conference: virtual extension 888 (server-mixed RTP) ─────────
	// onInvite() routes a dial of 888 here (Issue #75). The server answers 200 OK
	// advertising THIS LEG's own RTP receive port and joins the caller to the shared
	// ConferenceRoom, whose single MixBus gives every leg the sum of the others minus
	// itself. The room is created on the first dial-in and then kept alive (its bus
	// rings and mix-tick task are not worth churning per call). A dial past
	// POCKETDIAL_CONF_LEGS is rejected 486 Busy Here, mirroring the 440 cap. Caller
	// holds _mutex.
	void onConferenceInvite(std::shared_ptr<SipMessage> data, const std::shared_ptr<SipClient>& caller);

	// ── Multicast paging: virtual extension 997 (Issue #800) ─────────────────────
	// The server answers sendrecv (PCMU; it never sends RTP toward the caller) and
	// re-sends the caller's audio to the configured multicast group. One page at a time: a second caller gets 486.
	// 403 when the feature is off or not built. Caller holds _mutex.
	void onMulticastPageInvite(std::shared_ptr<SipMessage> data, const std::shared_ptr<SipClient>& caller);
	// True when `callID` is the live page's dialog. False on a build without the
	// feature. The in-dialog dispatch keys on this, never on the To number.
	bool isMulticastPageCall(std::string_view callID) const;
	// BYE the caller and end the page once no RTP has arrived for
	// pbx::kMulticastPageSilence. Caller holds _mutex.
	void sweepMulticastPage(std::chrono::steady_clock::time_point now);

	// ── Voicemail deposit: answer locally as voicemail (Issue #246) ──────────────
	// Called from the CFNA sweep (tick()) and onBusy()'s CFB path when the
	// diverting extension has no explicit forward target but has voicemail
	// enabled -- NOT from onInvite()'s virtual-extension dispatch, since this
	// is a fallback for an ALREADY-RETAINED invite mid-call, not a fresh dial.
	// `invite` is the retained original INVITE, `src` its caller, `extension`
	// the mailbox owner (the extension that didn't answer / was busy). Finds
	// a free slot in the voicemail leg pool and answers with a real sendrecv
	// SDP (888-style: buildMediaSdp(), not the 777 echo pattern, which never
	// actually terminates media on the board -- see #194); 486 Busy Here if
	// every leg is busy (matches 888's full-room refusal), 503 only for
	// message-pool/session-pool exhaustion. Caller holds _mutex.
	void answerVoicemailDeposit(const std::shared_ptr<SipMessage>& invite,
		const std::shared_ptr<SipClient>& src, const std::string& extension);
	// Shared by answerVoicemailDeposit() and answerVoicemailRetrieval(): the
	// RTP pair's isActive() is the ground truth for "in use" regardless of
	// VoicemailLeg's own state (see answerVoicemailDeposit()'s call site for
	// why leg state alone was wrong). Two more busy signals must ALSO be
	// clear, both found in review (Fable-Low): _vmFlushBusy (a slot whose
	// deposit just hung up looks RTP-free immediately, but its staging
	// buffer may still be mid-fwrite on the writer task) and
	// _vmSdJobState != Idle (a retrieval leg's list/read/delete job may
	// still be in flight even after the caller hangs up -- see
	// VmSdJob::callId's doc comment on why releaseVoicemailLeg() never
	// resets job state itself). Returns -1 if every leg is busy any way.
	int findFreeVoicemailSlot() const;
	// Stop the leg's RTP receiver/sender and return it to Idle. Called from
	// endCall()'s voicemail safety net, covering every teardown path.
	void releaseVoicemailLeg(int slot, const std::string& callId);
	// tick()'s 1Hz voicemail sweep: advances a Deposit leg from PlaybackDone
	// (greeting finished) to Recording, and BYEs + tears down any voicemail
	// session whose wall-clock deadline has expired (see Session::
	// armVoicemailDeadline()'s doc comment for why this exists alongside
	// onCallerRtp()'s byte-cap). Caller holds _mutex.
	void sweepVoicemailLegs(std::chrono::steady_clock::time_point now);
	// Finalize whatever `_vmLegs[slot]` recorded (stopRecording() is a no-op
	// if it wasn't Recording), copy it into that slot's staging buffer, and
	// push a QueuedRecording -- called from endCall()'s voicemail safety net,
	// BEFORE releaseVoicemailLeg() resets the leg. Drops (does not enqueue)
	// a zero-length recording -- nobody said anything, nothing to flush.
	void enqueueVoicemailFlush(int slot);

	// ── Voicemail retrieval: ext 796 dial-in (Issue #246, slice 3/3) ────────
	// Called from onInvite()'s virtual-extension dispatch (unlike
	// answerVoicemailDeposit(), this IS a fresh dial, not a mid-call
	// fallback). No PIN for MVP: the mailbox is src's OWN extension,
	// authenticated purely by Caller-ID -- an accepted tradeoff documented
	// in pocket_dial_246_voicemail.md, fine for a LAN-only extension,
	// revisit if 796 ever becomes trunk-reachable. Claims a free slot the
	// same way answerVoicemailDeposit() does, answers with a real sendrecv
	// SDP, arms RFC 4733 DTMF into this leg's own digit slot (never the
	// global accumulator -- see _vmPendingDigit's doc comment), and kicks
	// off the initial mailbox-listing SD job. VoicemailLeg itself stays
	// Idle throughout the "answered, list not back yet" window --
	// _vmSdJobState going Pending IS the busy signal for this slot; no new
	// VoicemailLeg state was needed. Caller holds _mutex.
	void answerVoicemailRetrieval(const std::shared_ptr<SipMessage>& invite,
		const std::shared_ptr<SipClient>& src);
	// One slot's worth of runVoicemailSdJobs() below -- a no-op unless
	// _vmSdJobState[slot] is Pending. Runs delete-then-list-then-read as
	// the job struct flags, against `source`, then stores Done. Never
	// touches _vmMenus[slot] or dispatches anything -- purely the I/O half;
	// sweepVoicemailLegs()/handleVoicemailSdJobDone() do the consuming, on
	// the SIP thread, once Done is observed under acquire ordering.
	void runVoicemailSdJob(int slot, vmarchive::Source& source);
	// sweepVoicemailLegs()'s Retrieval-purpose branch, factored out for
	// readability: a List job going Done starts the menu (start()); a Read
	// job going Done starts real playback via VoicemailLeg::startPlaying()
	// directly (bypassing dispatchVoicemailMenuCommand() -- there is
	// nothing left to dispatch once the bytes are in hand) and re-arms the
	// deadline for this message (advisor review: per-message, not once at
	// answer, or a long inbox would hit the deadline mid-playback of an
	// early message). A failed Read (message vanished under us) is treated
	// as end-of-mailbox rather than getting stuck silent.
	//
	// Returns true if the call should be torn down. NEVER calls
	// endCall()/sendVoicemailBye() itself -- every caller of this function
	// runs from inside sweepVoicemailLegs()'s live iteration over
	// _sessions (an unordered_map), and erasing the CURRENT element mid-
	// range-for is undefined behavior. The caller queues the callID into
	// the SAME deferred _teardown list the wall-clock deadline check uses,
	// processed only after that iteration completes.
	bool handleVoicemailSdJobDone(int slot, const std::string& callID,
		const std::shared_ptr<Session>& session);
	// Turns one VoicemailMenu::Result into action: builds and queues an SD
	// job when playIndex and/or deleteIndex call for one (both checked
	// independently -- Fable-Low review: a single digit event can require
	// both), resets the leg FIRST when a new Read is about to be requested
	// (advisor review, point 3: the leg may still be Playing the OLD
	// message when a digit interrupts it -- fillTx() checking state under
	// its own mutex is what makes reusing _vmRecordBufs[slot] safe here,
	// NOT any assumption that RtpSender::stop() blocks, which it does not
	// on ESP). PlayPrompt has no asset in this MVP -- synthesizes an
	// immediate onPlaybackDone() the same way the deposit-side greeting
	// degrades when unloaded.
	//
	// Returns true on Command::Hangup -- see handleVoicemailSdJobDone()'s
	// doc comment for why this never tears the call down itself either. A
	// Hangup MAY also have queued a delete-only SD job in the same call
	// (deleting the last message before hanging up); that's safe to leave
	// running after teardown, since a delete-only job never touches
	// _vmRecordBufs[slot] -- the orphan sweep at the top of
	// sweepVoicemailLegs() reclaims the slot once it finishes.
	bool dispatchVoicemailMenuCommand(int slot, const std::string& callID,
		const std::shared_ptr<Session>& session, const VoicemailMenu::Result& initial);
	// The BYE-then-teardown steps sweepVoicemailLegs()'s deadline-expiry
	// path already used, factored out so its own _teardown loop is the only
	// caller -- see dispatchVoicemailMenuCommand()'s doc comment for why a
	// menu-driven hangup must go through that SAME deferred list instead of
	// calling this directly.
	void sendVoicemailBye(const std::string& callID, const std::shared_ptr<Session>& session);

public:
	// Drains whatever is currently queued to `sink`, reading each recording
	// from this instance's own staging buffers. The ESP+PD_ETH_HAS_SD writer
	// task (spawned in the constructor) calls this against
	// vmarchive::productionSink() in a loop; a host test calls it directly
	// against a FakeSink, exercising the identical vmarchive::drainAll() path
	// with no writer task needed.
	void drainVoicemailFlush(vmarchive::Sink& sink)
	{
		// #450: held for the whole drain so a factory reset's clear+wipe cannot
		// land between a pop and its write (which would put a pre-reset message
		// back on the card after the wipe). Leaf lock: never held with _mutex taken
		// inside it.
		std::lock_guard<std::mutex> drainLock(_vmDrainWipeMutex);
		vmarchive::drainAll(_vmFlushQueue, sink, _vmStagingBufs,
			[this](const vmarchive::QueuedRecording& rec) {
				if (rec.stagingSlot >= 0 && rec.stagingSlot < static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS))
				{
					// See _vmFlushBusy's doc comment: this is the one moment
					// the staging buffer is provably safe to reuse again.
					_vmFlushBusy[rec.stagingSlot].store(false, std::memory_order_release);
				}
			});
	}
	size_t voicemailFlushQueueDepthForTest() const { return _vmFlushQueue.size(); }
	// Issue #450: factory reset. Drops every queued recording (so none is written
	// after the wipe) and wipes `sink`, under the same lock drainVoicemailFlush()
	// holds. Blocking SD I/O: HTTP task, or the DTMF door right before restart.
	void wipeVoicemailArchive(vmarchive::Sink& sink)
	{
		std::lock_guard<std::mutex> drainLock(_vmDrainWipeMutex);
		_vmFlushQueue.clear();
		for (auto& busy : _vmFlushBusy) busy.store(false, std::memory_order_release);
		sink.wipe();
	}
	// The archive this build actually has: the production SD sink on
	// PD_ETH_HAS_SD builds, a test-installed one on host, otherwise nothing.
	void wipeAllVoicemail()
	{
		vmarchive::Sink* sink = _vmSinkForTest;
#if defined(PD_ETH_HAS_SD)
		if (!sink) sink = &vmarchive::productionSink();
#endif
		if (sink) wipeVoicemailArchive(*sink);
	}
	// A removed phone's messages, before its number goes to another phone: drops the ones still on
	// their way to the card, then deletes its mailbox. Blocking SD I/O, HTTP task only. NoCard: this
	// board keeps voicemail on a card and has none mounted. Partial: no message can be played any
	// more, but some of the files are still on the card. Failed: the messages may still be there.
	enum class VoicemailErase : uint8_t { Erased, NoCard, Partial, Failed };
	VoicemailErase eraseVoicemail(const std::string& extension);
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only: stands in for vmarchive::eraseMailbox() on host.
	using MailboxEraser = vmarchive::MailboxErase (*)(const char* extension, size_t maxFiles);
	void setMailboxEraserForTest(MailboxEraser eraser) { _mailboxEraserForTest = eraser; }
	// Test-only: the sink wipeAllVoicemail() uses on host. Not owned.
	void setVoicemailSinkForTest(vmarchive::Sink* sink) { _vmSinkForTest = sink; }
#if POCKETDIAL_MWI
	// Test-only (#756): the boot seed's arming step, run after a test has enabled
	// voicemail on some extensions. The constructor runs the same step on the
	// device, but only there: the persisted voicemail list it reads is empty on
	// host at construction time. `cardMounted` is what pd_sd_mounted() answers.
	void armMwiSeedForTest(bool cardMounted = true)
	{
		std::lock_guard<pd::TimedMutex> lock(_mutex);
		armMwiSeedLocked(cardMounted);
	}
#endif
#endif
	// Runs every slot's pending retrieval SD job (list/read/delete), a
	// no-op for any slot not Pending. The ESP+PD_ETH_HAS_SD writer task
	// (spawned in the constructor, same task drainVoicemailFlush() above
	// already runs on) calls this against vmarchive::productionSource() in
	// its loop; a host test calls it directly against a FakeSource,
	// exercising the identical per-slot runVoicemailSdJob() path with no
	// writer task needed -- same public-for-the-lambda reasoning as
	// drainVoicemailFlush() above (a plain xTaskCreatePinnedToCore callback
	// is not a member function and cannot reach a private method).
	// Also runs the boot-time MWI count job (#756), if one is waiting.
	void runVoicemailSdJobs(vmarchive::Source& source)
	{
		for (size_t i = 0; i < POCKETDIAL_MAX_VOICEMAIL_LEGS; ++i)
		{
			// eraseVoicemail() must not delete a file this has open.
			std::lock_guard<std::mutex> ioLock(_vmDrainWipeMutex);
			runVoicemailSdJob(static_cast<int>(i), source);
		}
#if POCKETDIAL_MWI
		std::lock_guard<std::mutex> ioLock(_vmDrainWipeMutex);
		runMwiSeedJob(source);   // #756: the boot-time MWI count, if one is waiting
#endif
	}
	// Test-only seam, same reasoning as RtpReceiver::dispatchDtmf() being
	// public "so host tests can reach it": RtpReceiver::start() is a no-op
	// stub on EVERY host build (WSL/Linux included -- see RtpReceiver.cpp's
	// `#else` host-stub branch), so nothing can otherwise get caller audio
	// into an active leg. `slot` comes from Session::getVoicemailLegSlot()
	// on the session a test just answered.
	bool feedVoicemailAudioForTest(int slot, const uint8_t* mulaw, size_t n)
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return false;
		return _vmLegs[slot].onCallerRtp(mulaw, n);
	}
	// Test-only counterpart to feedVoicemailAudioForTest(): reads what the
	// leg would send the caller right now (a greeting/prompt frame, or false
	// if not Playing).
	//
	// UNLIKE RtpReceiver, RtpSender is REAL on a WSL/Linux host build (#82's
	// Linux media path spins an actual std::thread pacer -- see
	// RtpSender.cpp's `__linux__` branch), and it calls this same leg's
	// fillTx() on its own 20 ms schedule the instant answerVoicemailDeposit()
	// starts it -- before this seam's caller gets a chance to. A test that
	// calls this synchronously right after answering a Playing leg is
	// racing that thread for the clip and MUST NOT assert on winning that
	// race (see VoicemailDivert.DepositPlaysGreetingBeforeRecordingWhenOneIsLoaded's
	// fix history) -- poll voicemailLegStateForTest() for PlaybackDone
	// instead of asserting this call succeeds on the first try.
	bool readVoicemailPlaybackForTest(int slot, uint8_t* out, size_t count)
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return false;
		return _vmLegs[slot].fillTx(out, count);
	}
	// Test-only: the leg's own state, for polling past the RtpSender race
	// described above (e.g. "wait for PlaybackDone") without touching
	// fillTx()/onCallerRtp() and perturbing the very state being observed.
	VoicemailLeg::State voicemailLegStateForTest(int slot) const
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS))
			return VoicemailLeg::State::Idle;
		return _vmLegs[slot].state();
	}
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (#1112): take a leg's recording buffer away, so startRecording() fails.
	// The caller owns what it gets back (malloc()ed).
	uint8_t* takeVoicemailRecordBufForTest(int slot)
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return nullptr;
		return std::exchange(_vmRecordBufs[slot], nullptr);
	}
#endif
	// Test-only: deliver one DTMF digit to a retrieval leg exactly the way
	// the real RtpSink lambda in answerVoicemailRetrieval() does (same
	// "deaf during I/O" check) -- RFC 4733 reception is unreachable on
	// host for the same no-real-socket reason feedVoicemailAudioForTest()
	// exists.
	void feedVoicemailDigitForTest(int slot, char digit)
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return;
		if (_vmSdJobState[slot].load(std::memory_order_acquire) == VmSdJobState::Idle)
		{
			_vmPendingDigit[slot].store(digit, std::memory_order_release);
		}
	}
	// Test-only: is a retrieval SD job currently in flight for this slot?
	// (list/read/delete just requested, result not consumed yet.)
	bool voicemailSdJobPendingForTest(int slot) const
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return false;
		return _vmSdJobState[slot].load(std::memory_order_acquire) == VmSdJobState::Pending;
	}
	// Test-only: how many messages the last completed List job found for
	// this slot (0 before any List job has completed).
	size_t voicemailMessageCountForTest(int slot) const
	{
		if (slot < 0 || slot >= static_cast<int>(POCKETDIAL_MAX_VOICEMAIL_LEGS)) return 0;
		return _vmMessageCounts[slot];
	}
	// Test-only: runs sweepVoicemailLegs() directly, bypassing tick()'s 1Hz
	// self-throttle (see pocket_dial_build_environment.md's "host tests
	// can never see a SIP timer" note). A retrieval test needs several
	// separate sweep passes -- list done, read done, playback done, digit
	// -- each a genuine advisor-recommended round trip through
	// runVoicemailSdJobs() in between, all faster than real wall-clock
	// time allows through tick() alone. sweepVoicemailLegs() already takes
	// `now` as a parameter rather than reading the clock itself, so this
	// seam changes nothing about what it does -- only how often a test can
	// ask it to run.
	//
	// Found while writing the first retrieval integration test: calling
	// sweepVoicemailLegs() alone is NOT enough -- tick() also drains
	// _outbox (via drainOutbox(), which does retransmit tracking + PCAP
	// capture too) and _logQueue and hands each to _onHandled()/std::cout
	// afterward. Without mirroring that here, a BYE sendVoicemailBye()
	// queues into _outbox sits there invisibly forever (or until some
	// LATER tick()/handle() call happens to flush it) -- this seam must
	// reproduce that whole flush, not just the sweep itself.
	void sweepVoicemailLegsForTest()
	{
		sweepVoicemailLegs(std::chrono::steady_clock::now());
		_noReplyInbound.reset();
		auto localOutbox = drainOutbox();
		auto localLogs = std::move(_logQueue);
		_logQueue.clear();
		printLogs(localLogs);
		for (auto& event : localOutbox)
		{
			_onHandled(event.first, std::move(event.second));
		}
	}
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (#462): queue `msgs` on _outbox, then run the SAME end-of-pass
	// cycle handle() runs -- drainPassLocked() under _mutex, flushPass() after,
	// through handle()'s own scratch pair -- so a test can count the drain's
	// allocations without the rest of handle() (batch B's builders, batch C's
	// lookups) in the way. It calls the production functions rather than
	// re-implementing the flush, so it cannot drift from what handle() does.
	// Inline and host-only: never emitted into firmware.
	void drainCycleForTest(
		const std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& msgs)
	{
		{
			std::lock_guard<pd::TimedMutex> lock(_mutex);
			for (const auto& m : msgs) _outbox.push_back(m);
			drainPassLocked(_rxOutboxScratch, _rxLogScratch);
		}
		flushPass(_rxOutboxScratch, _rxLogScratch);
	}
#endif
	// Test-only: inject a greeting clip without a real filesystem at
	// /sdcard/vm/greeting.wav (which doesn't exist on host, or exist as a
	// portable path at all). `clip` must outlive the handler -- tests pass a
	// static/local buffer that does. Pass nullptr/0 to restore "no greeting".
	void setVoicemailGreetingForTest(const uint8_t* clip, size_t len)
	{
		if (_vmGreetingClipOwned)
		{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
			heap_caps_free(_vmGreetingClip);
#else
			std::free(_vmGreetingClip);
#endif
		}
		_vmGreetingClip = const_cast<uint8_t*>(clip);
		_vmGreetingClipLen = len;
		_vmGreetingClipOwned = false;
	}

private:

	// The shared meet-me room, created lazily on the first 888 dial-in — a MixBus and
	// its per-leg rings are ~50 KB, too much to pay at boot on a node that may never
	// hold a conference. Null until then. Caller holds _mutex.
	std::unique_ptr<ConferenceRoom> _conference;

#if POCKETDIAL_MULTICAST_PAGING
	// Issue #800: the one multicast page. Declared in this order so the receiver
	// (whose raw sink is the pager) is destroyed first. _mcastRx is a boot-time RTP
	// slot (RtpTaskSlots.hpp kRxSlots). The silence clock is SIP-thread state.
	UdpMcastTx     _mcastUdp;
	MulticastPager _mcastPager{_mcastUdp};
	RtpReceiver    _mcastRx;
	uint32_t       _mcastRxSeen = 0;
	std::chrono::steady_clock::time_point _mcastRxSeenAt{};
#endif

	// ── Anchored media: virtual extension 555 (bridge to an AnchorClient) ────────
	// onInvite() routes a dial of 555 here — the docs/FEATURE_ROADMAP.md "Anchored
	// media (opt-in, unwired)" extension point, now wired into call routing.
	// AnchorClient/MediaBridge/TelephonyProvider are all vendor-neutral; pocket-dial
	// ships two concrete providers, LoopbackAnchorClient (the safe on-box default)
	// and TelephonyAnchorClient (a real WAN-anchor client, ported from drawbridge —
	// see TelephonyProvider.hpp's class comment). Chosen as a dedicated reserved
	// virtual extension — matching the established 777/440/888/999 style — rather
	// than a trunk-access prefix or an unregistered-number fallback: there is no
	// dialed destination digit string to carry (see onAnchorInvite()'s comment on
	// the makeCall() `destination` argument), so a fixed feature code is the
	// natural fit, and unlike a bare "unregistered falls through to the anchor"
	// rule it can never collide with — or silently start bridging — a mistyped
	// real extension. onAnchorInvite() itself branches on anchorIsSynchronous():
	// Loopback answers synchronously exactly as before; a real anchor rings, then
	// completes asynchronously via asyncMakeCall()/the CallEvent callback. Caller
	// holds _mutex.
	void onAnchorInvite(std::shared_ptr<SipMessage> data, const std::shared_ptr<SipClient>& caller);

	// The shared core of onAnchorInvite(), parameterized by the outbound
	// destination digit string. onAnchorInvite() calls this with the caller's
	// own number (555 has nothing dialed after it); routeTrunkCall() (Issue
	// #165's dial-plan Trunk action) calls this with the dial-plan-transformed
	// PSTN number instead, so a Trunk rule reaches the exact same
	// Loopback-sync / real-anchor-async branches 555 does. Returns true iff it
	// took ownership of the INVITE (sent some final/provisional response, or
	// dispatched an async makeCall) — false ONLY when the anchor isn't
	// connected AND respondIfDisconnected is false, so the caller (routeTrunkCall)
	// can fall through to its own 404 instead of getting two responses to one
	// INVITE. onAnchorInvite() always passes respondIfDisconnected=true. Caller
	// holds _mutex.
	// Issue #166: route a recognised 911/933 dial. Called from onInvite's
	// emergency intercept, which runs ahead of every operator-configurable
	// destination lookup so no ring group or dial-plan rule can shadow or rewrite
	// it (see EmergencyCall.hpp). Hands the trunk the BARE emergency number even
	// when the user dialed a trunk-access digit first, and owns the failure
	// response itself -- a 503, never a 404, per RFC 4497 8.3.1. Caller holds
	// _mutex.
	// Issue #166 part 2: fire the Kari's Law notification. Called ONLY after
	// the emergency call leg (or its 503) has already been enqueued, so a
	// notification can never delay or displace the call. Caller holds _mutex.
	// `note` names what failed (desmo, #878): the route when `routed` is
	// false, or the anchor a trunk call stood in for.
	void notifyEmergency(const pbx::EmergencyDial& emergency,
		const std::string& fromExt, const std::string& dialed, bool routed,
		std::string_view note = {}, bool callUp = false, std::string_view unverifiedSource = {});

	// #1107: `noRelayableCodec` is set by onInvite's relay codec gate for an emergency
	// INVITE whose offer this PBX cannot carry. It skips the route and goes straight to
	// the 503 below, with the codec named, the EMERGENCY log line and the routed=false
	// notification; the anchor would refuse that offer anyway.
	void routeEmergencyCall(std::shared_ptr<SipMessage> data,
		const std::shared_ptr<SipClient>& caller,
		const pbx::EmergencyDial& emergency, const std::string& dialed,
		bool noRelayableCodec = false);

	// #1107: the emergency number `dialed` names, directly or through a dial-plan Trunk
	// rule (the two forms onInvite's intercept takes). False for anything else.
	// Caller holds _mutex.
	bool emergencyDialOf(const std::string& dialed, pbx::EmergencyDial& emergencyOut,
		std::string& asDialedOut) const;
	// #1107: onInvite's codec gate, for an emergency dial. True when it took the INVITE.
	bool routeCodecRefusedEmergency(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<SipClient>& caller, const std::string& dialed);
	// #1107: onInvite's 403 for an unknown caller, for an emergency dial: the status
	// stands, the EMERGENCY log line and the routed=false notification are added.
	void noteUnregisteredEmergencyDial(const std::shared_ptr<SipMessage>& data,
		const std::string& dialed, std::chrono::steady_clock::time_point now);
	// #1115: announce ONE held unknown-caller tally per call (tick() calls it at 1 Hz) whose
	// window ended with no further dial. Notices are coalesced per (source, number), so this
	// is the "N more since" summary, not a repeat alert. Caller holds _mutex.
	void flushUnknownEmergencyTallies(std::chrono::steady_clock::time_point now);
	void raiseBootSlotAlert(std::chrono::steady_clock::time_point now);   // #1126: the one boot alert for an absent emergency-path task
	// #1126: the boot alert's MESSAGE fan-out. The syslog frame goes once; the MESSAGEs retry each tick
	// (only a registration check while waiting, no allocation) until one is enqueued, the notify list is
	// empty, or kBootFanLimit passes (then one witness line and the retries stop).
	struct BootFan
	{
		bool                                  pending = false;
		pd::BootTask                          task{};
		std::chrono::steady_clock::time_point since{};
		char                                  text[160] = {};
	};
	BootFan                   _bootFan;                                  // under _mutex
	std::chrono::milliseconds _bootFanLimit{std::chrono::minutes(10)};   // under _mutex
	void serviceBootFan(std::chrono::steady_clock::time_point now);

	// #659: a call to `ext` is a PSAP callback (ext dialed 911/933 within
	// pbx::kEmergencyCallbackWindow). Every path that creates a session for an
	// inbound call to an extension asks this: onInvite's direct call and
	// routeInboundAnchorCall today, the trunk's inbound (#398) when it lands.
	// Caller holds _mutex.
	bool isEmergencyCallback(std::string_view ext) const
	{
		return _emergencyCallbacks.open(ext, std::chrono::steady_clock::now());
	}

	// #759's emergency yield: the one decision handle()'s header gate and its
	// second-audio-stream cap both ask, and only when one would refuse. True for
	// an INVITE to 911/933/sos or marked Priority: psap-callback; for anything on
	// a live emergency session, by the handset's Call-ID or by its trunk
	// dialog's own (#818); and for a dialog-initial INVITE that is a PSAP
	// callback by #659's window (#818) or a 911 a dial-plan rule produces (#834).
	// Caller holds _mutex.
	bool isEmergencyTraffic(const SipMessage& m);
	void logDroppedOk(const SipMessage& data, const std::string& expected);   // #1120
	void refuseTrunkLegBye(const std::shared_ptr<SipMessage>& data);
	bool okSourceAccepted(const SipMessage& data, const sockaddr_in& registered);   // #1120
	void refuseBodilessOk(const std::shared_ptr<Session>& session, const SipMessage& data);   // #1125

	// Issue #172 step 3, RFC 3262 §3: with the default-off flag on, does the PBX take over 100rel for this
	// INVITE instead of answering 420? True only for a plain call from a registered phone to another
	// registered extension, the one route that forwards the caller's INVITE to a single phone and relays
	// its answers back. Everything else keeps its 420: ring and hunt groups, paging, call forward (a
	// redirect allocates a fresh Session, which would lose the state), dial rules, the special extensions,
	// the trunk, and all emergency traffic (isEmergencyTraffic, a PSAP callback included). handle()'s
	// header gate and onInvite's forward path both ask this, so the two cannot disagree. The exclusion list
	// mirrors dialRuleMakesEmergency()'s, which mirrors onInvite's dispatch order. Caller holds _mutex.
	bool forwardHonours100rel(const SipMessage& m);
	// #897: a response to OUR trunk INVITE for a live emergency session (keyed
	// on our trunk dialog's Call-ID and its carrier's address, never on To).
	// The SDP gate yields every verdict for it. Caller holds _mutex.
	bool isTrunkAnswerToOurEmergencyInvite(const SipMessage& m);
	// #818: an INVITE's callee is inside #659's callback window: the To user,
	// or for a carrier INVITE the extension its DID maps to. Caller holds _mutex.
	bool isPsapCallbackTo(const SipMessage& m);
	// #834: a dial-plan Trunk rule turns `dialed` into 911/933 in onInvite;
	// `emergencyOut`, when non-null, gets that number.
	bool dialRuleMakesEmergency(const std::string& dialed, std::string* emergencyOut = nullptr) const;

	// emergencyRoute() for a caller that already holds _mutex.
	EmergencyRoute emergencyRouteLocked() const;

	// The generic-SIP-trunk half of routeTrunkCall(): everything after its
	// "is a trunk configured" check. Split out so a caller can learn whether a
	// carrier INVITE actually went out -- routeTrunkCall()'s bool, like
	// originateAnchorCall()'s, means only "took ownership of the INVITE".
	// `placedOut`, when non-null, is true only on the one path that hands the
	// call to the carrier. A 911/933 (by `destination` or by isEmergencyTraffic())
	// is never handed over (#930): it is answered 503, placedOut stays false, and
	// the return is true. Caller holds _mutex.
	bool placeSipTrunkCall(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<SipClient>& caller, const std::string& destination,
		bool* placedOut);

#if POCKETDIAL_TRUNK_INBOUND
	// #398: is `src` the trunk's SBC? The configured transport address from the
	// resolver's cache (never a blocking resolve), IP only, as #356 compares.
	bool isTrunkSbcSource(const sockaddr_in& src);
	// #398: the extension a carrier INVITE's DID is mapped to, or empty.
	std::string trunkDidExtension(const SipMessage& m) const;
	// #398: a new INVITE from the SBC: refused with a final (part B), or forked
	// to the DID's extension (part C). Caller holds _mutex.
	void routeInboundTrunkCall(const std::shared_ptr<SipMessage>& data);
	// #398 part C: take the carrier's INVITE (SipTrunk::acceptCall), claim a
	// relay pair and fork an INVITE with our offer to `handset` on a Call-ID of
	// its own. 0 when it is ringing; otherwise the final to refuse it with.
	int forkInboundTrunkCall(const std::shared_ptr<SipMessage>& data, const std::shared_ptr<SipClient>& handset);
	// A response from the handset to that fork, from any response handler:
	// relayed to the carrier as 180, an answer, or a refusal. True if claimed.
	bool handleTrunkInboundReply(const std::shared_ptr<SipMessage>& data);
	// ACK the handset's final to the fork: a failure's in the INVITE's own
	// transaction (RFC 3261 s17.1.1.3), a 2xx's as a new one (s13.2.2.4).
	void ackTrunkInboundFork(const std::shared_ptr<Session>& s, const std::shared_ptr<SipMessage>& resp);
	bool isTrunkInbound(const Session& s) const;
	// The RTP address an offer or answer names, only when its c= is a dotted
	// quad that is neither 0.0.0.0 nor broadcast: a relay is never aimed at one.
	bool trunkInboundRtp(const std::shared_ptr<SipMessage>& m, sockaddr_in& out);
	// #873: trunkInboundRtp() for an ordinary call. A PSAP callback is taken at any strict dotted-quad
	// address as given; one that names no host gets the carrier's source with the offered port.
	bool trunkCarrierRtp(const std::shared_ptr<SipMessage>& m, bool psapCallback, sockaddr_in& out);
	// The handset's answer to a carrier call: its own source stands in for an unusable c=.
	bool handsetAnswerRtp(const std::shared_ptr<SipMessage>& m, sockaddr_in& out);
	// The fork INVITE to the handset, or the end of the call if it cannot be drawn.
	void sendTrunkFork(Session& session, const std::shared_ptr<SipClient>& handset, int slot,
		int dtmfPt, const std::string& callId, const std::string& caller);
	// #398 part D. A request in the fork's own INVITE transaction (the INVITE,
	// or its CANCEL, RFC 3261 s9.1): one Request-URI, Via branch, From and To.
	std::shared_ptr<SipMessage> trunkForkRequest(const Session& s, const SipClient& handset,
		std::string_view method, const std::string& sdp = {});
	// CANCEL a still-ringing fork; its 487 (or the re-armed timer) ends the call.
	void cancelTrunkInboundFork(const std::shared_ptr<Session>& s);
	// End a carrier's call to us from a PBX-side reason: BYE the handset (it is
	// dest; src is the caller's stand-in) or CANCEL its fork, onto `out`, then
	// endCall(), which ends the carrier leg (SipTrunk::hangup()) and the relay.
	void endTrunkInboundCall(const std::string& callID, const std::shared_ptr<Session>& s,
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& out, const std::string& reason);
#endif

	// `placedOut` (optional, Issue #166): true only when a call was actually
	// dispatched. The bool RETURN means "took ownership of the INVITE" and is
	// true for every refuse() path too, so a caller that must report what really
	// happened -- the emergency notification does -- has to ask for this.
	//
	// `codecRejectedOut` (optional, Issue #314): when non-null, the codec-offer
	// gate does NOT answer 488 itself on rejection -- it sets *codecRejectedOut
	// and returns false with nothing sent, so the caller can substitute its own
	// response. routeEmergencyCall() needs this: its purpose-built 503 (Issue
	// #166) would otherwise race the generic 488 this gate already sent, giving
	// one INVITE two final responses. Every other caller passes nullptr and gets
	// the original behaviour unchanged.
	//
	// `refusedBeforeDispatchOut` (optional, #878 Phase A): when non-null, a
	// refusal before anything has left for the anchor (no anchor connected,
	// every bridge busy, the session or virtual-peer pool spent, a 911's worker
	// queue full) answers nothing: it sets *refusedBeforeDispatchOut and returns
	// false, so routeEmergencyCall() can still try the trunk. routeEmergencyCall()
	// tries it only when the flag is set. So every false return must either
	// answer the INVITE or set the flag: one that does neither leaves the caller
	// with no final response, and each retransmission re-routes and re-notifies.
	bool originateAnchorCall(std::shared_ptr<SipMessage> data,
		const std::shared_ptr<SipClient>& caller, const std::string& destination,
		bool respondIfDisconnected, bool* placedOut = nullptr,
		bool* codecRejectedOut = nullptr, bool* refusedBeforeDispatchOut = nullptr);

	// First anchor media bridge with no active call, or nullptr if every slot is
	// busy (onAnchorInvite() then answers 503 Service Unavailable, mirroring the
	// 440/888 busy-refusal shape with a different status for the different meaning
	// — see that call site's comment). Caller holds _mutex.
	MediaBridge* acquireFreeAnchorBridge();

	// The active bridge serving `participantId` ("" never matches), or nullptr if
	// none is. Used by the CallEvent callback / tick()'s orphan sweep to find the
	// bridge for an upstream event that carries a participant id rather than a
	// Call-ID. Caller holds _mutex.
	MediaBridge* bridgeForParticipant(const std::string& participantId);

	// True iff every POCKETDIAL_MAX_ANCHOR_CALLS bridge slot is active — the
	// capacity gate for both a fresh 555 dial (onAnchorInvite) and a fresh
	// inbound anchor call (routeInboundAnchorCall). A PSAP callback is the one
	// inbound that may still pre-empt a call to get past it (#967). Caller holds
	// _mutex.
	bool allBridgesBusy() const;

	// How many anchored calls may run at once: min(what the plugged-in provider
	// can drive, what the arrays are sized for). See the implementation comment —
	// the two are genuinely different limits, and a provider that hands back a
	// constant participant id (the loopback mock) cannot be run concurrently at
	// all without silently starving one leg's audio. Caller holds _mutex.
	unsigned anchorCallLimit() const;

	// Anchored calls currently up. Caller holds _mutex.
	unsigned activeAnchorCalls() const;

	// #624: when the anchor is full, end one non-emergency anchored call so a
	// 911/933 can take its room. Caller holds _mutex.
	void preemptAnchorCallForEmergency();

	// #967: an inbound PSAP callback that routeInboundAnchorCall() would refuse
	// (every bridge busy, or another anchor inbound ringing or up) ends ONE
	// non-emergency anchored call that clears every reason that applies, or ends
	// none. True iff nothing is in the way now; false means drop the callback as
	// before (only emergency calls in the way, or no single call makes room).
	// Runs on the anchor's event task, so its sends go to _asyncOutbox. Caller
	// holds _mutex.
	bool preemptAnchorCallForPsapCallback();

	// The teardown both pre-emptions share: tell the victim's phone (503, CANCEL
	// or BYE) on `outbox`, then endCall() with `reason`. `outbox` is _outbox on
	// the SIP thread and _asyncOutbox off it. `victim` refers into _sessions and
	// is dead after the call. Caller holds _mutex.
	void endAnchorCallForPreempt(const std::shared_ptr<Session>& victim,
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& outbox, std::string_view reason);

	// True iff the currently-selected anchor provider is Loopback — the boundary
	// between the two calling conventions this port has to support:
	//   * Loopback: makeCall()/dropCall()/answerCall() are cheap, bounded
	//     (~40 ms) thread-joins, so onAnchorInvite()/endCall() call them
	//     SYNCHRONOUSLY while holding _mutex (unchanged since Stage A) and
	//     setEventCallback() is left unwired — see the constructor's comment
	//     for why wiring it here specifically would deadlock (reapSimThreads()'s
	//     join, inside a synchronous makeCall()/dropCall(), racing the very
	//     callback this mutex-holding thread is blocked waiting to run).
	//   * any real anchor (TelephonyAnchorClient today): those calls are
	//     blocking TLS HTTP round trips, so every call site MUST go through
	//     asyncMakeCall()/asyncDropCall()/asyncAnswerCall() instead, and the
	//     CallEvent callback IS wired (that is how such a call ever completes).
	// A consequence, documented rather than silently accepted: LoopbackAnchorClient's
	// own simulateInboundCall()/CallEvent::Incoming test hook (see AnchorClient_test.cpp)
	// is therefore never exercised THROUGH RequestsHandler — only a real anchor
	// reaches routeInboundAnchorCall() in this port. Loopback's own contract is
	// still fully tested in isolation there.
	bool anchorIsSynchronous() const;

	// ── Anchor async wrappers (Stage B of the TelephonyAnchorClient port) ────────
	// makeCall()/dropCall()/answerCall() on a real anchor are blocking TLS HTTP
	// round trips — calling them under _mutex would stall the whole SIP thread for
	// the length of that HTTP call (this codebase's "no blocking I/O under the
	// registrar lock" invariant). Each wrapper posts a job to the tel_ctl pool
	// (#657, below), whose worker calls the real method off the SIP thread, then
	// re-takes _mutex only to log/react. A synchronous (Loopback) anchor has no
	// pool: asyncDropCall()/asyncAnswerCall() call it inline, as endCall() does.
	// #713: false when the job was refused. The call is then already answered
	// 503 and ended here; the caller must not report it as placed. `emergency`
	// (a 911/933) takes the sos lane, which ordinary setup never fills.
	// #878 Phase A: `published` false queues the job before the call's session
	// is published or answered; a refusal then answers and ends nothing.
	bool asyncMakeCall(const std::string& destination, const std::string& callId, const std::string& callerNumber,
		bool emergency, bool published = true);
	// 503 a still-ringing outbound anchor call off its stored INVITE (endCall()
	// sends no response itself). Caller holds _mutex; outbox is _outbox on the
	// SIP thread or _asyncOutbox from a worker.
	void refuseRingingAnchor(const std::string& callId,
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& outbox);
	void asyncDropCall(const std::string& participantId);
	// #1103: free a leg 3CX has already removed, on tel_drop, with no drop request
	// (AnchorClient::releaseRemovedLeg). Same threading rules as asyncDropCall().
	void asyncReleaseRemovedLeg(const std::string& participantId);
	// #379: the one place a teardown path marks a session's far leg released, so endCall()'s
	// no-bridge fallback does not drop it a second time. `dropLeg` true (the default): post the
	// session's drop first, then mark. False: mark only, for a leg 3CX already dropped, or whose
	// drop the caller posts itself. The drop goes out even if the id is empty (the inbound paths
	// have always done so); a caller that must skip an unbound leg passes !part.empty().
	// Caller holds _mutex. Takes no lock and copies nothing.
	void releaseFarLeg(Session& s, bool dropLeg = true);
	void asyncAnswerCall(const std::string& participantId);
	// Issue #379: CallEvent::MediaNeverOpened. Caller holds _mutex.
	void anchorMediaNeverOpenedLocked(const std::string& participantId);
	// CallEvent::Dropped (drawbridge's #100: only THIS participant's session).
	// #880: an outbound leg dropped before it connected is refused, never BYEd.
	// Caller holds _mutex; runs off the SIP thread, so it sends on _asyncOutbox.
	void anchorDroppedLocked(const std::string& participantId);
	// #949: CallEvent::CallerLearned. _mutex held, as for the two above.
	void anchorCallerLearnedLocked(const std::string& participantId, const std::string& callerId);
	// #879, #880: one NOT ROUTED for a 911/933 told ROUTED whose route failed
	// before it connected, naming `failure`. No-op off an emergency session
	// (empty emergencyNumber). Caller holds _mutex; enqueues on _outbox.
	void notifyEmergencyNotRouted(std::string_view emergencyNumber, const std::string& from,
		const std::string& to, const std::string& failure);
	// The trunk's NOT ROUTED text: with a real anchor configured, the trunk
	// only ever carries a 911 the anchor could not place, and says so (#878).
	std::string trunkEmergencyFailure(std::string_view failure);

	// Bind an outbound call's own leg (from asyncMakeCall's successful makeCall())
	// to its session, so the CallEvent::Answered/Dropped callback can match this
	// call even with several outbound anchor calls in flight. Takes _mutex itself
	// (called from the async worker, off the SIP thread, never while _mutex is
	// already held). Returns false when no anchor session exists for callId
	// any more (issue #379: the handset CANCELled during the makeCall() round
	// trip and endCall() already erased it) -- the caller must then drop
	// ownLeg on the anchor, or it lives on as a billable leg with no local
	// party.
	bool bindOutboundParticipant(const std::string& callId, const std::string& ownLeg);

	// ── #657: the tel_ctl pool ───────────────────────────────────────────────────
	// Workers created once, at boot, behind bounded queues: a call creates no
	// task (it used to create a 12 KB one per makeCall, answerCall and dropCall,
	// with no bound), and a burst is refused rather than met with more stacks.
	// Three lanes, so neither a drop (#379: an undropped leg bills) nor a 911/933
	// ever waits behind ordinary call setup:
	//   ctl   kTelCtlWorkers workers: makeCall, answerCall
	//   drop  one worker: dropCall
	//   sos   one worker: a 911/933 makeCall
	// A job is heap-allocated and its pointer queued, as tel_wsw does (a FreeRTOS
	// queue copies items bytewise). postTelCtl() never blocks, so a worker may
	// post under _mutex (runTelCtl()'s #379 orphan drop).
	struct TelCtlJob
	{
		enum Kind : uint8_t { Make, Answer, Drop, Release } kind = Drop;   // Release: #1103
		std::string dest;
		std::string callId;
		std::string callerNumber;
		std::string partId;
	};
	static constexpr int kTelSosDepth = POCKETDIAL_MAX_SESSIONS;   // every session a ringing 911
	// Every session's leg, plus every makeCall in flight on ctl or sos: each can
	// orphan one (#379).
	static constexpr int kTelDropDepth =
		POCKETDIAL_MAX_SESSIONS + kTelCtlWorkers + kTelCtlDepth + 1 + kTelSosDepth;
	static constexpr int kTelLaneDepth[kTelLanes] = { kTelCtlDepth, kTelDropDepth, kTelSosDepth };
	// Creation order: when boot memory runs short, 911/933 and drops get their
	// workers before call setup does.
	static constexpr TelLane kTelLaneOrder[kTelLanes] = { kLaneSos, kLaneDrop, kLaneCtl };
	// Idempotent. On the device only the constructor calls it, for a real anchor.
	void startTelCtl();
	// Takes ownership. A lane left without a worker at boot posts to tel_ctl
	// instead. False (job deleted) when that lane is full or has none either.
	bool postTelCtl(TelCtlJob* job, TelLane lane);
	void runTelCtl(const TelCtlJob& job);
	// The makeCall() failure tail of runTelCtl (503, endCall, NOT ROUTED); see its definition.
	void onTelCtlMakeCallFailed(const TelCtlJob& job);
#if defined(ESP_PLATFORM) || defined(ESP32)
	struct TelCtlQueue
	{
		RequestsHandler* self = nullptr;
		QueueHandle_t q = nullptr;
	};
	TelCtlQueue _telCtl[kTelLanes];
	// Never returns: the handler lives as long as the device.
	static void telCtlTask(void* lane);
#else
	void serveTelCtl(TelLane lane);
	// Runs every queued job, then joins. Outside _mutex: a job takes it.
	void stopTelCtl();
	std::mutex _telCtlMutex;   // taken after _mutex, never before it
	std::condition_variable _telCtlCv;
	std::deque<TelCtlJob*> _telCtlJobs[kTelLanes];
	std::thread _telCtlThreads[kTelCtlWorkers + 2];
	bool _telCtlUp = false;
	bool _telLaneUp[kTelLanes] = {};   // got a worker (the device keeps a lane's queue only then)
	unsigned _telCtlNoWorker = 0;   // failTelCtlLaneForTest()
	bool _telCtlStop = false;
	bool _telCtlHeld = false;   // holdTelCtlForTest()
	int _telCtlParked = 0;
	bool _failNextAnchorWorkerSpawn = false;   // #713 test seam; under _mutex
	bool _answerThenFailNextAnchorCall = false;   // #878 S-B3 test seam; under _mutex
#endif

	// ── Inbound anchor call dispatch (Stage B) ────────────────────────────────────
	// An Incoming CallEvent means an external system is delivering a call to the
	// monitored route DN (_anchorRouteDn, cached at boot from the active
	// TelephonyApiConfig slot — see the constructor). That DN is a trunk route
	// point, not a phone, so the default is RING-ALL: fork an offerless INVITE to
	// every registered extension, first answer wins. Track A's DID -> extension
	// table (DidMapping) narrows this to a single target when the operator has
	// mapped this exact DN — see the DID-hook comment inside the definition.
	// Runs under _mutex (the CallEvent callback holds it).
	void routeInboundAnchorCall(const std::string& participantId, const std::string& callerId);

	// One delayed-offer INVITE fork toward `target` for the ring-all above, reusing
	// the session's shared Call-ID / Via branch / From-tag. Enqueues to
	// _asyncOutbox (this runs off the SIP receive thread).
	void buildInboundInviteFork(const std::shared_ptr<Session>& session,
		const std::shared_ptr<SipClient>& target, const std::string& callerDisplay);

	// CANCEL matching the forked INVITE transaction at `target` (same top Via
	// branch, From+tag, Call-ID, CSeq number). buildInboundCancel() is the
	// back-compat single-leg wrapper (CANCELs the session's current dest).
	std::shared_ptr<SipMessage> buildInboundCancelTo(const std::shared_ptr<Session>& session,
		const std::shared_ptr<SipClient>& target);
	std::shared_ptr<SipMessage> buildInboundCancel(const std::shared_ptr<Session>& session);

	// RFC 3261 §17.1.1.3: ACK a non-2xx final (486/480/487) within a forked
	// inbound-anchor INVITE transaction — there is no caller to relay it to, so
	// the server (UAC for this leg) must complete its own transaction.
	void ackInboundFinal(const std::shared_ptr<Session>& session, const std::shared_ptr<SipMessage>& data);

	// Issue #746: RFC 3261 §17.1.1.3: ACK a non-2xx final to an INVITE this PBX
	// forked, hop-by-hop, built from the response itself (its Via is the forked
	// INVITE's, its To carries the leg's tag). No-op for a non-INVITE CSeq.
	void ackForwardedFinal(const std::shared_ptr<SipMessage>& data);

	// Issue #746 (desmo): a refusing callee with CFNA or voicemail armed is diverted
	// as the ring timer would after 20 s. True when it took the call.
	bool divertRefusedCall(const std::shared_ptr<Session>& s, const std::shared_ptr<SipMessage>& data);

	// The handset's 200 OK to one of routeInboundAnchorCall()'s forked INVITEs:
	// learn its tag + RTP, bring up the media bridge, ACK with our SDP answer
	// (delayed-offer model), answer the upstream leg, and CANCEL the losing forks.
	// Called from onOk() before the generic session-answer path (isAnchorInbound()
	// sessions are server-as-UAC, which that generic path assumes the opposite of).
	void onInboundAnchorOk(const std::shared_ptr<SipMessage>& ok, const std::shared_ptr<Session>& session);

	void unregisterClient(std::string_view number);
	// #1089: end every session `extension` is on through endCall(); caller holds _mutex.
	void endClientCalls(const std::string& extension, const std::string& reason);
	// #1089: is `ext` a party to `s`, including the callee of a plain call still ringing?
	static std::string_view ringingCalleeOf(const Session& s);
	static bool sessionOnExtension(const Session& s, std::string_view ext);
	// #1121: take `extension` out of a ringing group; false when it was the last one ringing.
	bool leaveRingingGroup(const std::shared_ptr<Session>& s, const std::string& extension);

	// Registration-lease handling (RFC 3261 §10.2.1)
	int parseRequestedExpires(const std::shared_ptr<SipMessage>& data) const;
	void sweepExpired();   // evict expired bindings; caller must hold _mutex
	void maybeSweep();     // throttled sweep; caller must hold _mutex

	std::optional<std::shared_ptr<SipClient>> findClient(std::string_view number);
	std::optional<std::shared_ptr<SipClient>> findClientByAddress(const sockaddr_in& addr);

	// Issue #202: the service-extension half of findRegistered(). Resolves a name
	// from the fixed ServiceExtensions.hpp table to its pre-allocated loopback peer
	// (address = this server's own), or nullptr when the name is not a service or
	// is a service marked NOT dialable. Deliberately NOT reachable from findClient:
	// findClient answers "is a phone REGISTERed under this number", and a service
	// must never be mistaken for one — the register-beep response path depends on
	// findClient("pbx") missing. Caller must hold _mutex.
	std::shared_ptr<SipClient> findServicePeer(std::string_view number);
	std::shared_ptr<SipMessage> buildOptionsPing(const std::shared_ptr<SipClient>& client);

	// ── Outbound SIP MESSAGE (STAGE 2) ────────────────────────────────────────────
	// Originate a one-shot SIP MESSAGE (RFC 3428, Content-Type text/plain) to a
	// registered extension — e.g. to notify a phone/operator of a freshly assigned
	// secret. Mirrors the register-beep UAC enqueue (build + _outbox), best-effort:
	// returns false (no enqueue) if `ext` is not currently registered. The body is
	// length-bounded to keep the message in a single UDP datagram. Thread-safe: takes
	// _mutex. Safe to call off the SIP thread (the TUI/admin path).
	bool sendMessageTo(const std::string& ext, const std::string& text);

	// Broadcast / all-page extension (Issue #37). startPaging/handlePagingAnswer/
	// buildPagingBye below are declared but were already never defined or called
	// anywhere in the codebase before this step (paging routes through
	// startBroadcastFork instead, now on _forker) — left as-is; removing unused
	// declarations is a separate cleanup, not this step's job. buildCancel moved
	// to _forker.buildCancel(...) (CallForker.hpp) — it IS called, from tick()
	// and CallPickup::complete().
	void startPaging(std::shared_ptr<SipMessage> invite, std::shared_ptr<SipClient> caller);
	void handlePagingAnswer(const std::shared_ptr<Session>& session, std::shared_ptr<SipMessage> data);
	std::shared_ptr<SipMessage> buildPagingBye(const std::shared_ptr<SipMessage>& ok,
		const std::shared_ptr<SipClient>& answerer);

	// Issue #38: per-source-IP token bucket + optional allowlist. These two
	// assume the caller holds _rateMutex (not _mutex).
	bool ipAllowed(const sockaddr_in& src) const;
	bool allowPacket(const sockaddr_in& src);

	// #1092, Rule 5: what the per-IP limiter must never refuse. Both published
	// from the _mutex side (tick(), setTrunkConfig(), end of handle()) INTO
	// _rateMutex, the sanctioned _mutex -> _rateMutex order; the flood path in
	// handle() reads them under _rateMutex alone and never takes _mutex.
	//   (a) the configured trunk's resolved IPv4 (a PSAP calls back, and the
	//       carrier signals a live 911, from the one carrier IP); and
	//   (b) the Call-IDs of live emergency sessions (and the trunk dialog's own
	//       Call-ID for the same call), each with the endpoints that dialog belongs
	//       to: the legs' registered IPv4 addresses, plus the trunk dialog's peer.
	//       A packet is exempt only when its Call-ID is in the set AND its source
	//       IP (port ignored) is one of that entry's endpoints; any other source
	//       takes the ordinary buckets, then the entry's small shared budget
	//       (takeEmergencySpill), which keeps a node whose address is not known
	//       ahead of its packet from being dropped outright. A Call-ID is not spoofable into
	//       the set: it is only ever added from a session the engine itself marked
	//       emergency, never from a header on a packet.
	static constexpr size_t kMaxRateExemptCallIds  = 2 * POCKETDIAL_MAX_SESSIONS;
	static constexpr size_t kRateExemptCallIdBytes = SipLimits::kMaxCallIdLine + 1;
	// Worst case: every ringing target of a callback fork, both legs, and the trunk dialog's peer,
	// next hop and remote target. Nothing is silently dropped: the cap covers all of them.
	static constexpr size_t kMaxRateExemptEndpoints = static_cast<size_t>(POCKETDIAL_MAX_CLIENTS) + 5;
	static_assert(kMaxRateExemptCallIds <= 255, "EmergencyCallIds::count/len are uint8_t");
	static_assert(kRateExemptCallIdBytes <= 256, "EmergencyCallIds::len is uint8_t");
	static_assert(kMaxRateExemptEndpoints <= 255, "EmergencyEndpoints::count is uint8_t");
	struct EmergencyEndpoints
	{
		std::array<uint32_t, kMaxRateExemptEndpoints> ip{};   // network-order s_addr, never 0
		uint8_t count = 0;
		bool    viaTrunk = false;   // the live trunk peer (_trunkPeerIp) is an endpoint too
	};
	struct EmergencyCallIds
	{
		std::array<std::array<char, kRateExemptCallIdBytes>, kMaxRateExemptCallIds> id{};
		std::array<uint8_t, kMaxRateExemptCallIds> len{};   // bytes used in id[i], no NUL counted
		std::array<EmergencyEndpoints, kMaxRateExemptCallIds> ep{};
		uint8_t count = 0;
	};
	// Size. Measured sizeof(EmergencyCallIds): 4500 B with the default pools (32 clients, 8
	// sessions), 1484 B with the constrained ones (8 clients, 4 sessions). It exists twice, the
	// live set and the build scratch, and the spill buckets add 16 B per entry (256 B default,
	// 128 B constrained), so the change adds about 5.1 KB (default) or 1.0 KB (lan8720 /
	// constrained) over the Call-ID-only set. All are members of the handler, built at
	// init: internal DRAM on a build without PSRAM, and no per-call allocation. The bound below is
	// the per-entry cost (id bytes, length, endpoints and their count and flag) plus a little
	// slack for padding; it trips if a field is added without anyone looking at that DRAM bill.
	static constexpr size_t kEmergencyCallIdsBudget = kMaxRateExemptCallIds *
		(kRateExemptCallIdBytes + 1 + sizeof(uint32_t) * kMaxRateExemptEndpoints + 8) + 16;   // 4576 default, 1528 constrained
	static_assert(sizeof(EmergencyCallIds) <= kEmergencyCallIdsBudget,
		"EmergencyCallIds grew past its measured size: check the DRAM it costs twice over (live + scratch)");
	static bool emergencyEndpointsAdd(EmergencyEndpoints& ep, uint32_t ip);
	static bool emergencyEndpointsHas(const EmergencyEndpoints& ep, uint32_t ip);
	static bool emergencyIdsAdd(EmergencyCallIds& set, std::string_view callId, const EmergencyEndpoints& ep);
	static bool emergencyIdsHas(const EmergencyCallIds& set, std::string_view callId);
	// Index of `callId` in the set, or kMaxRateExemptCallIds when it is not there.
	static size_t emergencyIdsFind(const EmergencyCallIds& set, std::string_view callId);
	static bool emergencyIdsEqual(const EmergencyCallIds& a, const EmergencyCallIds& b);
	// Caller holds _mutex. Fills `out` with the addresses the session's dialog belongs to.
	void collectEmergencyEndpoints(const Session& s, const SipTrunk::Dialog* d, EmergencyEndpoints& out) const;
	// Caller holds _mutex.
	void publishRateExemptions();
	// retire = the trunk was reconfigured: forget the old peer before looking the new one up.
	void publishTrunkPeer(bool retire);
	// Caller holds _rateMutex. True when the packet's Call-ID is a live emergency dialog's AND
	// its source IP is one of that dialog's endpoints. Bare Call-ID values on both sides (the
	// sessions are keyed on the whole "Call-ID: x" line).
	bool rateExemptByCallId(const SipMessage& m) const;
	// Caller holds _rateMutex. A packet whose Call-ID is a live emergency dialog's but whose source is not
	// one of its endpoints (a carrier pool node accepted on the dialog tags, a handset whose address
	// changed before it re-REGISTERed) and that the ordinary buckets refused: a small budget shared by
	// that dialog's entry, outside the bucket table. Everything beyond it is refused as before.
	bool takeEmergencySpill(const SipMessage& m);
	static constexpr double kEmergencySpillBurst  = 8.0;
	static constexpr double kEmergencySpillPerSec = 1.0;

	void endHandle(std::string_view destNumber, std::shared_ptr<SipMessage> message);
	std::string buildContact(std::string_view number) const;
	// Sets `msg`'s Contact to the one buildContact(number) builds, writing the line in its own buffer
	// instead of through a temporary string (#172 step 3: once per reliable 180, #284). Falls back to
	// buildContact() for a number too long for the stack buffer.
	void presentContact(SipMessage& msg, std::string_view number) const;

	bool isValidAor(std::string_view s) const;
	void queueLog(std::string msg, bool isError = false);

	std::shared_ptr<SipClient> allocateClient(std::string number, sockaddr_in address, int expiresSeconds);
	std::shared_ptr<Session> allocateSession(std::string callID, std::shared_ptr<SipClient> src);
	// Draw a transient virtual-peer SipClient (777/440/park leg) from the fixed pool
	// instead of make_shared'ing one in the packet handler. Refuses (nullptr) on
	// exhaustion, no heap fallback (#409); every caller answers 503 or abandons
	// cleanly (#412). Caller holds _mutex.
	std::shared_ptr<SipClient> allocateVirtualPeer(std::string number, sockaddr_in address, int expiresSeconds = 3600);

	// Answer `req` with a bodiless final status: the request's own Via (received/
	// rport) and a Contact for `contactExt`. False when the pool refused (#101A:
	// drop, the peer retransmits), so the caller skips its log line too.
	bool refuseInvite(const SipMessage& req, const char* statusLine, std::string_view contactExt);
	// Build a 200 OK with an SDP body for an INVITE (used by 777, park, onReinvite).
	// `grantSessionTimer` (#198): true only on a leg whose re-INVITE this PBX
	// answers 200 itself (555/anchor: answerAnchorReinvite); see answerSessionTimer.
	std::shared_ptr<SipMessage> buildOkWithSdp(const std::shared_ptr<SipMessage>& inviteMsg,
		const std::string& activeIp, const std::string& toTag, const std::string& sdpBody,
		bool grantSessionTimer);
	// Build a server-initiated in-dialog BYE. From/To must include tags because the
	// dialog role differs per call path (beep = server UAC; park = server UAS).
	// `cseq` must exceed every CSeq already used on this dialog, by either party or
	// the server (Session::nextServerCSeq(), #389/#402); 2 is right only when none is known.
	// ── #453: in-dialog requests across a B2BUA splice ────────────────────────
	// A splice (call pickup, park retrieve/ring-back, attended/blind transfer)
	// joins two dialogs with DIFFERENT Call-IDs, linked only by peerCallID. An
	// in-dialog request from one phone must be REBUILT in the other dialog --
	// that dialog's Call-ID, tags, a CSeq above everything the PBX sent on it
	// (#402) and the PBX's own Contact (#425) -- never forwarded as it came.
	// The far phone's answer comes back onto the originator's own transaction
	// through a fixed, bounded table (no allocation), and the PBX ACKs the far
	// leg itself.
	struct PeerDialog
	{
		std::shared_ptr<Session>   peer;
		std::shared_ptr<SipClient> target;          // the phone on the peer dialog
		const std::string*         fromHdr = nullptr; // the PBX's side of the peer dialog
		const std::string*         toHdr   = nullptr; // the target's own URI and tag
	};
	// The peer dialog of a spliced session: who to send to and as whom. BYE's
	// two bridge branches and the in-dialog relay all resolve it the same way.
	bool resolvePeerDialog(const std::shared_ptr<Session>& s, PeerDialog& out);
	// #1123: a spliced pair (park retrieve, pickup) is two sessions on two
	// dialogs. A server-side teardown of one BYEs the other's own phone on the other's own
	// Call-ID (endSplicePeer) and never the stand-in dest on this dialog. A transfer
	// leg or bridge is not a pair: the transfer code owns that teardown.
	bool isSplicedPair(const std::shared_ptr<Session>& s);
	bool pairHasEmergency(const std::shared_ptr<Session>& s);
	// #1149: is `ext` on an emergency call, its own or its spliced peer's? Its
	// registration must then not be released. Caller holds _mutex.
	bool extensionHoldsEmergency(std::string_view ext);
	void endSplicePeer(const std::shared_ptr<Session>& s,
		std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& box, std::string_view reason);
	// One transfer-bridge leg on its own: the phone on its dialog and the headers to
	// speak to it in the dropped transferor's name. resolvePeerDialog() is this for
	// the leg's peer; handleTransferFailure() uses it for both legs, so a leg whose
	// peer is already gone can still be BYEd.
	bool resolveBridgeLeg(const std::shared_ptr<Session>& leg, PeerDialog& out);
	// The phone that owns a spliced session's dialog (its src, or on a
	// transfer bridge whichever side the dropped transferor was not).
	std::shared_ptr<SipClient> ownPartyOf(const std::shared_ptr<Session>& s) const;
	void relayIntoPeerDialog(const std::shared_ptr<SipMessage>& data, const std::shared_ptr<Session>& session);
	// A far-leg response to a request relayIntoPeerDialog() sent: answers the
	// originator and ACKs the far leg. False if it is not one of ours.
	bool handleSpliceResponse(const std::shared_ptr<SipMessage>& data);
	// The originator's ACK to the 2xx we answered it with: absorbed, never relayed.
	bool absorbSpliceAck(const std::shared_ptr<SipMessage>& data);
	void sweepSpliceTxns(std::chrono::steady_clock::time_point now);
	void answerSpliceLocally(const std::shared_ptr<SipMessage>& data, const char* statusLine);

	// #589 review (CaveJay B2): the originator's request is NOT held. A pooled
	// SipMessage stays unreusable while referenced, so eight in-flight splices
	// pinned eight message-pool slots for up to 32 s, against the pool's +4
	// headroom (#409/#583 removed the heap fallback behind it). Only the fields
	// an answer needs are kept, in fixed buffers.
	// B1: after a final response the slot lingers (AwaitingOriginAck, then
	// Completed) for 64*T1 so a RETRANSMITTED far-leg final can be re-ACKed with
	// the same ACK; losing that ACK otherwise makes the far phone BYE the call.
	struct SpliceTxn
	{
		enum class State : uint8_t { Free, AwaitingPeer, AwaitingOriginAck, Completed };
		State state = State::Free;
		bool isInvite = false;
		bool holdOffer = false;               // the offer holds; applied on the peer's 2xx
		sockaddr_in originSrc{};              // the originator's transaction
		uint32_t originCSeq = 0;
		char originVia[256] = {};             // full "Via: ..." line of the originator's request
		char originFrom[192] = {};            // full header lines
		char originTo[192] = {};
		char originCallId[128] = {};          // full "Call-ID: ..." line
		char originToNumber[48] = {};
		std::shared_ptr<Session> peer;        // the dialog it was rebuilt into
		uint32_t peerCSeq = 0;
		char branch[32] = {};                 // our Via branch toward the peer (non-2xx ACK)
		char ackBranch[32] = {};              // the branch our ACK for the peer's final used
		std::chrono::steady_clock::time_point since{};
	};
	// Answers the originator's transaction from a slot's stored fields.
	void answerSpliceOrigin(const SpliceTxn& t, std::string_view statusLine, std::string_view sdpBody);
	// Builds and sends our ACK for the peer's final response `resp`.
	void sendSpliceAck(const SpliceTxn& t, const std::shared_ptr<SipMessage>& resp);
	// One in-flight splice request per slot. Two directions per spliced pair can
	// be in flight at once; 8 covers several concurrent splices. A full table
	// answers 500 + Retry-After rather than ever relaying untranslated.
	static constexpr size_t kSpliceTxns = 8;
	std::array<SpliceTxn, kSpliceTxns> _spliceTxns{};

	// #719: Call-IDs of attended-transfer splice re-INVITEs that handleTransferFailure()
	// has torn down. For 64*T1 after that, an INVITE final on one is still the PBX's
	// to ACK: the sibling leg answers its own re-INVITE after the bridge is gone (487
	// once it sees our BYE, a 200 that crossed the refusal, or its own refusal), and a
	// refusing phone retransmits its final until an ACK arrives. A ring of fixed
	// buffers like SpliceTxn's: the oldest entry is overwritten, one past 64*T1 is
	// ignored, so nothing needs a tick(). A Call-ID too long for the buffer is not kept.
	struct SpliceTomb
	{
		char callId[128] = {};   // the full "Call-ID: ..." line, as getCallID() returns it; empty = free
		std::chrono::steady_clock::time_point since{};
	};
	static constexpr size_t kSpliceTombs = 4;   // two per failed transfer
	std::array<SpliceTomb, kSpliceTombs> _spliceTombs{};
	size_t _spliceTombNext = 0;
	void noteSpliceDone(std::string_view callID);
	bool spliceDone(std::string_view callID) const;

	// nullptr when the pool or the builder refuses. `refused` is set for the
	// builder's refusal (#744: a field it will not send), which, unlike a pool
	// draw, fails the same way on every retransmit.
	std::shared_ptr<SipMessage> buildServerBye(const std::string& destExt,
		const sockaddr_in& destAddr, const std::string& callId,
		const std::string& fromHeader, const std::string& toHeader, uint32_t cseq = 2,
		bool* refused = nullptr);

	// Issue #402: record a request's CSeq on its dialog's session, if it has one
	// and `source` is a party on it. Returns the session found (or nullptr).
	// Caller holds _mutex.
	std::shared_ptr<Session> noteDialogCSeq(std::string_view callID, uint32_t cseq,
		const sockaddr_in& source);

	// Verify that the in-dialog request comes from a peer recorded at dialog setup
	// (source IP match). While it rings there is no dest: the caller and the phones being
	// rung pass (#1121), and so does any source on an emergency session. No session: true.
	// Returns false → respond 403 Forbidden. Caller holds _mutex.
	bool isDialogSourceAuthorized(const std::shared_ptr<Session>& session,
		const sockaddr_in& source) const;
	bool isRingingPartyAddress(const Session& session, uint32_t ip) const;

	// SIP INFO is in-dialog (RFC 6086). Allow: the Call-ID names a live session and the source
	// IP (never the port) is one of its legs, whose number is also From's; or it is the MoH
	// preview dialog, from the phone being previewed. Ignored: no live session, or a live
	// emergency session and a source that is not one of its legs (a carrier on a PSAP
	// callback) -- answered 200 and acted on by no one: a 481 ends the dialog (RFC 3261
	// s12.2.1.2) and a live emergency dialog is never refused at all. NotALeg: a live
	// non-emergency session, but not this source or this From -- 403.
	// Caller holds _mutex.
	enum class InfoVerdict : uint8_t { Allow, Ignored, NotALeg };
	struct InfoAuth
	{
		InfoVerdict verdict = InfoVerdict::Ignored;
		std::shared_ptr<Session> session;   // the dialog's session, when it has one
		std::string_view actingExt;         // Allow only: the extension the digits act for
	};
	InfoAuth authorizeInfo(const SipMessage& request);
	// Count, log (rate-limited) and, for NotALeg, queue the 403.
	void noteInfoRefused(const std::shared_ptr<SipMessage>& request, InfoVerdict why);

	// A re-INVITE/UPDATE this PBX answers itself (555 anchor, inbound anchor, 997 page)
	// must come from a leg of the dialog. False: a 403 was queued and the request is
	// logged; the caller returns without touching bridge, state or session timer.
	// Caller holds _mutex.
	bool authorizeLocalDialogRequest(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<Session>& session);
	bool authorizeSplicedRefresh(const std::shared_ptr<SipMessage>& data,
		const std::shared_ptr<Session>& session);
	// True when `source` is the leg of `session` whose extension is `transferor` (IP only). With both
	// legs at one IP the legs cannot be told apart, so the named party must be one of the two. A
	// missing leg or no session: true (isDialogSourceAuthorized() vets a ringing call's address).
	bool isReferSourceTransferorLeg(const std::shared_ptr<Session>& session, const sockaddr_in& source,
		const std::string& transferor) const;
	// The binding for a REFER's own dialog and, when attended, its consult dialog (its Call-ID key,
	// empty when the REFER is not attended). False: a 403 was
	// queued, the refusal counted and (rate-limited) logged; the caller returns. Caller holds _mutex.
	bool authorizeReferTransferor(const std::shared_ptr<SipMessage>& data, const std::string& callID,
		const std::string& replacesCallIdKey, const std::string& transferor);
	// 403 + count + (rate-limited) log for a request from a non-dialog source.
	void refuseNonLegRequest(const std::shared_ptr<SipMessage>& data);
	// A fixed table of recent Call-IDs: due() is true at most once per kSeconds per Call-ID
	// (no heap). One instance for refusals, one for accepted emergency resumes.
	struct LogLimiter
	{
		static constexpr size_t kSlots = 8;
		static constexpr int kSeconds = 10;
		struct Slot
		{
			uint32_t key = 0;
			bool used = false;
			std::chrono::steady_clock::time_point last{};
		};
		Slot slots[kSlots];
		size_t next = 0;
		bool due(std::string_view callId);
	};
	LogLimiter _refusalLog;
	LogLimiter _resumeLog;
	LogLimiter _referBindingLog;
	uint32_t _referBindingRefusals = 0;    // every REFER refused by the transferor binding, logged or not
	uint32_t _localReinviteRefusals = 0;   // every refused request, logged or not
	uint32_t _localResumeAccepts = 0;      // every accepted non-leg emergency resume
	void logNonLegRequest(const std::shared_ptr<SipMessage>& data, LogLimiter& limiter, const char* verdict,
		bool isError);

public:
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	uint32_t localReinviteRefusalsForTest() const { return _localReinviteRefusals; }
	uint32_t referBindingRefusalsForTest() const { return _referBindingRefusals; }
	uint32_t localResumeAcceptsForTest() const { return _localResumeAccepts; }
#endif
private:

	// Server-side RTP media source (the 440 tone stream). One concurrent stream; the
	// ESP-only UDP socket + 20 ms pacing task live inside it, guarded for host builds.
	RtpSender _rtpSender;

	// ── Anchored media (555): the AnchorClient/MediaBridge wiring ────────────────
	// POCKETDIAL_MAX_ANCHOR_CALLS concurrent bridges, each owning its own RTP
	// receiver/sender pair (parallel arrays, index-matched) — mirrors _conference's
	// per-leg RTP tasks. Both _loopbackClient and _telephonyAnchorClient are
	// REAL AnchorClient implementations (see TelephonyProvider.hpp);
	// _anchorClient points at whatever the boot-time provider registry
	// selected (see the constructor) so every call site below goes through
	// one pointer instead of the concrete type, the same indirection
	// TelephonyProviderRegistry exists to provide.
	//
	// TelephonyProviderType::Telephony is registered to _telephonyAnchorClient
	// (TelephonyAnchorClient, ported from drawbridge) — StubTelephonyProvider
	// is no longer instantiated here (the class itself stays in
	// TelephonyProvider.hpp as scaffolding for any future
	// genuinely-unimplemented provider type). telephonyProviderImplemented()
	// reports true for Telephony; boot selection (see the constructor) still
	// falls back to Loopback whenever no TelephonyApiConfig slot names
	// Telephony as active+enabled.
	//
	// Declaration order matters here: _mediaBridges MUST come after
	// _anchorRtpReceivers/_anchorRtpSenders/_loopbackClient/_telephonyAnchorClient/
	// _anchorClient so it is destroyed FIRST (C++ destroys members in REVERSE
	// declaration order) — ~MediaBridge() calls stopBridge(), which dereferences
	// _receiver/_sender/_anchor, and those must still be alive when that runs.
	RtpReceiver _anchorRtpReceivers[POCKETDIAL_MAX_ANCHOR_CALLS];
	RtpSender   _anchorRtpSenders[POCKETDIAL_MAX_ANCHOR_CALLS];
	LoopbackAnchorClient _loopbackClient;
	TelephonyAnchorClient _telephonyAnchorClient;
	TelephonyProviderRegistry _providerRegistry;
	AnchorClient* _anchorClient = nullptr;
	MediaBridge _mediaBridges[POCKETDIAL_MAX_ANCHOR_CALLS];

	// ── Voicemail (Issue #246, Stage 3 of #194) ──────────────────────────────────
	// POCKETDIAL_MAX_VOICEMAIL_LEGS concurrent deposit/retrieval legs, each
	// owning its own RTP receiver/sender pair -- same parallel-array,
	// index-matched shape as the anchor bridge pool above, but VoicemailLeg
	// holds no pointer back to its pair (callbacks are index-capturing
	// lambdas, wired at answer time in answerVoicemailDeposit()), so unlike
	// _mediaBridges there is no cross-member destruction-order constraint.
	RtpReceiver  _vmRtpReceivers[POCKETDIAL_MAX_VOICEMAIL_LEGS];
	RtpSender    _vmRtpSenders[POCKETDIAL_MAX_VOICEMAIL_LEGS];
	VoicemailLeg _vmLegs[POCKETDIAL_MAX_VOICEMAIL_LEGS];

	// ── Generic ITSP SIP trunk (Issue #164) ──────────────────────────────────
	//
	// A trunk call is a B2BUA with a relay in the middle: the handset's dialog
	// on one side, SipTrunk's dialog to the carrier on the other, and a PAIR of
	// RtpReceivers cross-wired so each one's raw sink feeds the other's
	// sendRaw().
	//
	// Two receivers and NO RtpSender, which is the part worth explaining. A
	// relay must put the carrier's packets back on the wire byte for byte:
	// RFC 4733 telephone-event and comfort noise have no representation in
	// RtpSender's pull-based FrameProvider, which fills PCMU frames stamped
	// with its own sequence and timestamp, so routing a relay through it would
	// silently convert every DTMF digit into noise. RtpReceiver::sendRaw()
	// transmits from the receiver's OWN bound socket instead, which also gives
	// symmetric RTP for free -- media leaves the exact port the SDP advertised,
	// which NAT-latching carriers require.
	//
	// Index-matched pair, same shape as the anchor and voicemail pools:
	//   _trunkRx[i]   faces the CARRIER   -- its port goes in the trunk INVITE
	//   _handsetRx[i] faces the HANDSET   -- its port goes in the 200 OK
	// A slot is free when neither is active. The owning Session remembers the
	// index (setTrunkRelaySlot), because a receiver carries no Call-ID.
	TrunkResolver _trunkResolver;
	SipTrunk      _sipTrunk{*this};
	RtpReceiver   _trunkRx[POCKETDIAL_MAX_TRUNK_CALLS ? POCKETDIAL_MAX_TRUNK_CALLS : 1];
	RtpReceiver   _handsetRx[POCKETDIAL_MAX_TRUNK_CALLS ? POCKETDIAL_MAX_TRUNK_CALLS : 1];

	// Recording/staging buffer pool (see PoolConfig.hpp's
	// POCKETDIAL_VOICEMAIL_MAX_MESSAGE_BYTES budget comment and
	// VoicemailArchive.hpp's class comment for why there are two arrays, not
	// one). Allocated once in the constructor, freed once in the destructor
	// -- never touched by any other code path. A null entry means boot-time
	// allocation failed for that leg; answerVoicemailDeposit() must check.
	uint8_t* _vmRecordBufs[POCKETDIAL_MAX_VOICEMAIL_LEGS] = {};
	uint8_t* _vmStagingBufs[POCKETDIAL_MAX_VOICEMAIL_LEGS] = {};

	// The SD-flush queue (VoicemailArchive.hpp) -- capacity matches the leg
	// count, since at most one finished recording per leg can be pending
	// flush at a time. Monotonic counter for the filename fallback when the
	// wall clock hasn't synced yet (see VoicemailArchive.hpp's
	// QueuedRecording::sequence doc comment).
	vmarchive::WriterQueue _vmFlushQueue{POCKETDIAL_MAX_VOICEMAIL_LEGS};
	uint64_t _vmFlushSequence = 0;

	// Found in review (Fable-Low, during the retrieval slice's design pass):
	// the comment above describes "at most one pending flush per leg" as an
	// invariant, but nothing enforced it. enqueueVoicemailFlush() copies a
	// finished recording into _vmStagingBufs[slot] and pushes a job for the
	// writer task, but releaseVoicemailLeg() (called right after, in
	// endCall()) frees the slot immediately -- _vmRtpReceivers[slot] goes
	// inactive before the writer task has necessarily even started reading
	// _vmStagingBufs[slot], let alone finished. A new deposit landing on
	// that same slot before the drain completes would memcpy its OWN
	// recording into the SAME staging buffer the writer is still mid-fwrite
	// from, corrupting or torn-mixing the FIRST message's file on SD --
	// silently, no error anywhere. This flag closes that: true from the
	// moment a flush job is actually queued for a slot until
	// vmarchive::drainAll()'s afterWrite callback confirms sink.write() has
	// returned for it (see drainVoicemailFlush() below) -- i.e. exactly the
	// window findFreeVoicemailSlot() must refuse to reuse the slot in.
	std::atomic<bool> _vmFlushBusy[POCKETDIAL_MAX_VOICEMAIL_LEGS]{};
	// #450: excludes a factory-reset wipe from a drain in progress (see
	// drainVoicemailFlush()). Plain member, no allocation.
	std::mutex _vmDrainWipeMutex;
	// See isE911Configured(). Written under _mutex (or single-threaded in the
	// constructor) by refreshE911ConfiguredLocked().
	std::atomic<bool> _e911Configured{false};
	void refreshE911ConfiguredLocked()
	{
		_e911Configured.store(!_cfg.e911Config().notifyExts.empty(), std::memory_order_release);
	}
	vmarchive::Sink* _vmSinkForTest = nullptr;
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	MailboxEraser _mailboxEraserForTest = nullptr;
#endif
	// The message this leg is taking is for a phone that was removed meanwhile, so it is not kept.
	// Under _mutex; cleared when the leg takes the next one.
	bool _vmDiscard[POCKETDIAL_MAX_VOICEMAIL_LEGS] = {};

	// ── Retrieval SD-I/O job machine (Issue #246, retrieval slice 3/3) ──────
	// listMessages()/readMessage()/markDeleted() are all SD I/O and must
	// never run on the SIP thread (same discipline as the flush pipeline
	// above). ONE job struct per slot, not a queue (advisor + Fable-Low
	// design review): a queue would let a second digit-driven request land
	// while the first is still in flight, and two jobs writing the same
	// slot's buffers concurrently is exactly the class of bug
	// _vmFlushBusy above exists to prevent on the deposit side. A single
	// digit-driven event (e.g. '7': delete the current message AND fetch
	// the next one's bytes) fills BOTH fields of the SAME job.
	//
	// State machine: SIP thread fills _vmSdJob[slot] then
	// _vmSdJobState[slot].store(Pending, release). The SD-I/O task (the
	// same writer task the flush pipeline already spawns) polls for
	// Pending, runs delete-then-list-then-read as flagged, writes results
	// into _vmMessageLists/_vmMessageCounts/_vmRecordBufs+_vmReadLength,
	// then store(Done, release). sweepVoicemailLegs() consumes a Done
	// result under acquire ordering, which the C++ memory model guarantees
	// makes everything the SD task wrote beforehand visible -- the same
	// producer/consumer handoff CdrArchive's queue already relies on, just
	// with a result to read back instead of fire-and-forget.
	enum class VmSdJobState : uint8_t { Idle, Pending, Done };
	struct VmSdJob
	{
		bool listRequested = false;
		char readName[48] = {};
		char deleteName[48] = {};
		char extension[32] = {};
		// Tag this job with the call it belongs to (Fable-Low review, Break
		// 2): a caller hanging up mid-job does NOT reset job state --
		// releaseVoicemailLeg() must not touch it, since the SD task owns
		// that transition -- so sweepVoicemailLegs() must verify a Done
		// result still belongs to the session consuming it before acting
		// on it, never assume the slot's current occupant issued it. Belt-
		// and-suspenders: findFreeVoicemailSlot() already refuses a slot
		// while a job is outstanding, so this should be unreachable in
		// practice -- the tag makes it impossible rather than merely
		// unreached.
		char callId[128] = {};
	};
	VmSdJob _vmSdJob[POCKETDIAL_MAX_VOICEMAIL_LEGS];
	std::atomic<VmSdJobState> _vmSdJobState[POCKETDIAL_MAX_VOICEMAIL_LEGS]{};

#if POCKETDIAL_MWI
	// ── Boot-time MWI seed (#756) ───────────────────────────────────────────
	// The MWI counts are RAM-only, so after a reboot every message-waiting lamp
	// would read "no" until the owner dialed 796. At boot each voicemail-enabled
	// mailbox is therefore asked how many messages the card holds, and
	// BlfSubscriptions counts them as NEW (owner ruling 2026-10-19: nothing on the
	// card records what was heard, and none is added).
	//
	// ONE job slot, handed over exactly like a VmSdJob but deliberately NOT one: a
	// VmSdJob belongs to a call's leg and carries its Call-ID. The SIP thread picks
	// the next mailbox still waiting (BlfSubscriptions::mwiSeedNext), fills
	// _mwiSeedExt and release-stores Pending; the vm_archive task runs a COUNT-ONLY
	// listMessages() (no MessageInfo buffer, no message bodies), writes
	// _mwiSeedCount and release-stores Done; the next sweepVoicemailLegs() applies
	// the count under _mutex and issues the following mailbox. About one mailbox per
	// 1 Hz tick, boot only. No task, no queue, no flash writer, and no heap beyond the
	// constructor's one-shot snapshot vector and one log line per seeded mailbox:
	// 40 bytes of members here (32-bit target) plus 2 per MWI box (64 in all).
	std::atomic<VmSdJobState> _mwiSeedState{VmSdJobState::Idle};
	char   _mwiSeedExt[33] = {};   // BlfSubscriptions::MwiBox::ext's size
	size_t _mwiSeedCount = 0;
	// Ask for the count of every voicemail-enabled mailbox -- or, with no card
	// mounted, say so once and ask for nothing. Constructor (single-threaded) or
	// caller holds _mutex.
	void armMwiSeedLocked(bool cardMounted);
	// SIP thread, from sweepVoicemailLegs(), _mutex held: apply a finished count,
	// then hand the next waiting mailbox to the vm_archive task.
	void pumpMwiSeed();
	// vm_archive task: run the Pending count, if any. SD I/O, never under _mutex.
	void runMwiSeedJob(vmarchive::Source& source);
#endif

	// This slot's fetched mailbox listing, valid once a List job for it has
	// gone Done. Fixed-size (POCKETDIAL_VOICEMAIL_MAX_MESSAGES_PER_BOX per
	// slot, see PoolConfig.hpp) -- no heap, matching every other array in
	// this pool. ~3.8 KiB per slot (mostly MessageInfo::callId, which the
	// menu never reads) -- internal RAM, not PSRAM: small, fixed at boot,
	// no different in kind from _vmLegs/_vmRtpReceivers above.
	vmarchive::MessageInfo _vmMessageLists[POCKETDIAL_MAX_VOICEMAIL_LEGS]
		[POCKETDIAL_VOICEMAIL_MAX_MESSAGES_PER_BOX];
	size_t _vmMessageCounts[POCKETDIAL_MAX_VOICEMAIL_LEGS] = {};
	// How many bytes a completed Read job actually wrote into
	// _vmRecordBufs[slot] (REUSED here -- unused on a Retrieval leg, since
	// startRecording() is never called on one, and already sized to
	// POCKETDIAL_VOICEMAIL_MAX_MESSAGE_BYTES; zero new PSRAM).
	size_t _vmReadLength[POCKETDIAL_MAX_VOICEMAIL_LEGS] = {};

	// One pending digit per slot, written from the RTP task's DtmfSink
	// callback (must not block or take _mutex -- same contract
	// MediaBridge::DigitSink documents) and consumed by sweepVoicemailLegs()
	// on the SIP thread. Deliberately "deaf during I/O", not "newest wins"
	// (Fable-Low review): the DtmfSink only stores a digit when
	// _vmSdJobState[slot] == Idle, so a digit pressed while a job is
	// Pending is dropped outright -- the caller must press again once the
	// next message actually starts playing. Simpler and more honest than
	// remembering exactly one digit whose identity depends on arrival
	// timing relative to the job.
	std::atomic<char> _vmPendingDigit[POCKETDIAL_MAX_VOICEMAIL_LEGS]{};

	// Issue #284: RtpReceiver::DtmfSink is a raw function pointer + void* ctx,
	// not a std::function, so the retrieval leg's digit sink cannot capture
	// `this` and `slot` in a closure -- ctx points at one of these instead,
	// populated once per answer in answerVoicemailRetrieval() (the two member
	// arrays above never move, so the pointers stay valid for the leg's whole
	// life).
	struct VmDtmfCtx
	{
		std::atomic<VmSdJobState>* jobState = nullptr;
		std::atomic<char>*         pendingDigit = nullptr;
	};
	VmDtmfCtx _vmDtmfCtx[POCKETDIAL_MAX_VOICEMAIL_LEGS];

	// The RtpReceiver::DtmfSink trampoline itself -- see VmDtmfCtx above.
	// "Deaf during I/O", not "newest wins" (Fable-Low review): only stores a
	// digit while no SD job is in flight for this slot.
	static void vmDtmfSinkTrampoline(void* ctx, char digit, uint16_t durationMs);

	// The pure per-slot menu state machine (VoicemailMenu.hpp) driving a
	// Retrieval leg. A Deposit leg never touches this.
	VoicemailMenu _vmMenus[POCKETDIAL_MAX_VOICEMAIL_LEGS];

	// System deposit greeting: loaded once at boot from a fixed SD path,
	// PSRAM-resident, same "why the SD card stays off the media path" and
	// "why this one-shot allocation is allowed" reasoning as
	// HoldMusic::loadClip() -- this reuses HoldMusic::parseUlawWav() (the
	// pure parser) rather than HoldMusic itself, since HoldMusic is a
	// looping one-global-cursor fan-out engine and this needs neither. Null
	// (and _vmGreetingClipLen 0) when no greeting file is present -- graceful
	// degradation to "record immediately, no greeting", matching HoldMusic's
	// own "falls back to silence" philosophy rather than failing the call.
	// Per-extension custom greetings are a later slice.
	uint8_t* _vmGreetingClip = nullptr;
	size_t _vmGreetingClipLen = 0;
	// False when _vmGreetingClip points at memory this instance doesn't own
	// (setVoicemailGreetingForTest()'s caller-supplied buffer) -- the
	// destructor must never free() a test's stack/static array. True is the
	// correct default: the constructor's own loadVoicemailGreeting() call is
	// the only OTHER writer, and that path always heap-allocates.
	bool _vmGreetingClipOwned = true;
	std::atomic<bool> _greetingRefused{false};   // #466: valid greeting, refused a buffer
	void loadVoicemailGreeting();

	// The boot-selected provider TYPE (cached alongside _anchorClient itself —
	// see the constructor) and the monitored route DN an ACTIVE+ENABLED
	// TelephonyApiConfig slot supplied (pocket-dial's substitute for drawbridge's
	// TrunkConfig::sourceDn — see TelephonyApiConfig::Slot::routeDn). "" when no
	// such slot is active (Loopback boot, or an unimplemented/disabled slot).
	// anchorIsSynchronous() reads _anchorBootType; routeInboundAnchorCall() reads
	// _anchorRouteDn as the RING-ALL gate and the DID-mapping lookup key.
	TelephonyProviderType _anchorBootType = TelephonyProviderType::Loopback;
	std::string _anchorRouteDn;
	// Issue #521: telephonyProviderPlacesRealCalls(_anchorBootType), cached in
	// the constructor next to it. False means the anchor is the loopback
	// simulator and must never be handed an emergency number. Written only
	// there and by setAnchorPlacesRealCallsForTest(); read under _mutex.
	bool _anchorPlacesRealCalls = false;
	// #659: when each extension last dialed 911/933, for the PSAP callback
	// window. Written by routeEmergencyCall(), read where an inbound call to an
	// extension creates its session (isEmergencyCallback()); under _mutex.
	pbx::EmergencyCallbacks _emergencyCallbacks;

	// Stage B of the TelephonyAnchorClient port: sends that originate OFF the SIP
	// receive thread (the CallEvent callback, which runs on the anchor's own WS
	// event task/thread) cannot append to _outbox — handle()/tick() clear it at
	// the start of every pass, and appending from another thread with no lock
	// would race that clear/scan. They land here instead; drainOutbox() (the
	// single chokepoint every deferred send already passes through) merges this
	// in before its own scan, so an async send gets the same retransmit tracking
	// and /api/pcap capture as any other. Guarded by _mutex, same as _outbox —
	// every writer (the CallEvent callback, buildInboundInviteFork/
	// buildInboundCancelTo's async callers) already holds it.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> _asyncOutbox;

#if !defined(ESP_PLATFORM) && !defined(ESP32)
	// Async anchor-start worker (host builds only; ESP spawns a FreeRTOS task
	// instead — see the constructor). Must be JOINED in ~RequestsHandler: a
	// detached thread here would capture `this` and could outlive the handler
	// in the unit-test process, segfaulting nondeterministically (mirrors
	// drawbridge's _anchorStartThread exactly).
	std::thread _anchorStartThread;
#endif

	// RequestsHandler.hpp: Issues #24 and #28 resolved.
	std::unordered_map<std::string, std::function<void(std::shared_ptr<SipMessage> request)>> _handlers;
	// std::map with a transparent comparator, not unordered_map (#464): C++17 has
	// heterogeneous lookup only for ordered containers, so this is what lets
	// getSession(string_view) find a session WITHOUT building a std::string key --
	// which it used to do up to three times per request. At POCKETDIAL_MAX_SESSIONS
	// entries, O(log n) string compares cost nothing measurable.
	std::map<std::string, std::shared_ptr<Session>, std::less<>> _sessions;

	// #1112: the calls a tick() sweep is about to end, collected before it acts.
	// Guarded by _mutex. One list for all five sweeps (no answer, anchor audio, media,
	// session timers, voicemail): they run one after another in tick(), none starts
	// another, and each clears it first. The buffers are taken at construction and held
	// for good, about 128 B of internal DRAM a session, so a list per sweep would cost
	// that five times. POCKETDIAL_MAX_SESSIONS is the real bound:
	// every _sessions key is the Call-ID of its own _sessionPool slot, and
	// allocateSession() never hands out a slot whose Call-ID is still a key.
	using SweepList = CallIdList<POCKETDIAL_MAX_SESSIONS, SipLimits::kMaxCallIdLine>;
	SweepList _teardown;
	// Pushes `callID`, or logs and counts that it could not: that call is left up.
	void noteForTeardown(const std::string& callID, const char* sweep);
	// #906: a connected 911/933 with failing anchor audio: reported once, never ended.
	void reportDegradedEmergency(Session& session);

	// Call-IDs of attended-transfer splice re-INVITEs (issue #131) pending their
	// 200 OK -> ACK, so handleTransferOk() can find them (same bounded-vector
	// pattern as ParkOrbit's own _pendingAcks). At most two entries live per
	// transfer (the B leg and the C leg); endCall() erases any entry for the
	// Call-ID it tears down, so a leg that dies mid-splice can't leak one forever.
	std::vector<std::string> _transferPendingAcks;

	// Not recursive. A TimedMutex is a std::mutex that records each hold (#986), so
	// every guard on it names that type.
	pd::TimedMutex _mutex;
	OnHandledEvent _onHandled;
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> _outbox;
	// Take everything queued this pass, registering outgoing INVITEs for
	// retransmit on the way out. The one place messages leave _outbox — see the
	// #70 ordering note on the definition. Caller holds _mutex.
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> drainOutbox();
	// Same, into a caller-owned vector by SWAP, so _outbox keeps a warm buffer
	// instead of restarting at zero capacity (#462). The per-packet and per-tick
	// drains use this with the persistent scratch members below. Caller holds
	// _mutex, and `out` is empty on entry (it appends, never drops, if not).
	void drainOutboxInto(std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& out);

	// #462 (#284 rank 5): persistent drain scratch, ONE PAIR PER THREAD that
	// drains on the hot path. handle() has exactly one production caller (the
	// UDP receive loop) and tick() exactly one (the tick task), so each pair is
	// touched by a single thread and needs no lock of its own. Filled under
	// _mutex, consumed after it is released, then clear()ed -- which keeps the
	// capacity, the whole point. Never share a pair between handle() and tick().
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> _rxOutboxScratch;
	std::vector<std::pair<bool, std::string>>                        _rxLogScratch;
	std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>> _tickOutboxScratch;
	std::vector<std::pair<bool, std::string>>                        _tickLogScratch;
	// #864: the source of a REGISTER onRegister() dropped (AuthDecision::Drop),
	// which handle() ARPs once _mutex is released. Guarded by _mutex.
	sockaddr_in _rxArpRequest{};
	// #864: the sources of the last kArpRequestSources ARP requests, and this
	// window's count (see getLearnArpRequestsLimited()). Guarded by _mutex;
	// fixed, no allocation.
	struct ArpRequestSlot
	{
		uint32_t ip = 0;
		std::chrono::steady_clock::time_point at{};
	};
	std::array<ArpRequestSlot, kArpRequestSources> _arpRequestSlots{};
	std::chrono::steady_clock::time_point _arpWindowStart{};
	size_t _arpWindowCount = 0;
	std::atomic<uint32_t> _learnArpRequestsLimited{0};
	// Records and allows an ARP request for `ip` unless a recorded one went to it
	// within kArpRequestWindow, or this window's kArpRequestsPerWindow are spent.
	bool allowArpRequest(uint32_t ip, std::chrono::steady_clock::time_point now);

	// The end of every handle()/tick() pass, in two halves around the lock:
	// drainPassLocked() under _mutex (take this pass's outbox and log queue into
	// the caller's scratch pair), flushPass() after releasing it (print, send,
	// clear -- keeping capacity). One implementation for both passes, so the
	// test seam below exercises exactly what production runs.
	void drainPassLocked(std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& outScratch,
	                     std::vector<std::pair<bool, std::string>>& logScratch);
	void flushPass(std::vector<std::pair<sockaddr_in, std::shared_ptr<SipMessage>>>& outScratch,
	               std::vector<std::pair<bool, std::string>>& logScratch);
	// #986: one witness line per call site whose _mutex hold went over 20 ms, once
	// per boot. Called by tick() after its lock scope; never with _mutex held.
	void reportSlowMutexHolds();
	// #985: one witness line per slow media event the media tasks left in pd::MediaTx's
	// table (capped there). Called by tick() after its lock scope, never with _mutex held.
	void reportMediaTxWitnesses();
	// Print one drained log batch: errors to stderr, the rest to stdout. Used by
	// flushPass() and by every config setter that drains _logQueue itself (#702).
	static void printLogs(const std::vector<std::pair<bool, std::string>>& logs);

	// The inbound message currently being handled, or nullptr outside a handle()
	// pass (tick() drains with this unset). Used by drainOutbox() for exactly one
	// question: is an outbound entry the very object we just received?
	//
	// Several relay paths forward a message by pushing the SAME shared_ptr rather
	// than a clone — onReinvite's hold/resume relay (RequestsHandler.cpp:6787),
	// onUpdate's SDP relay (:6876), and the provisional relays that endHandle()
	// `data` straight through. Those are pure pass-through: the PBX is not the
	// sender, it is the wire. The originating phone owns retransmitting its own
	// re-INVITE under its own transaction (same branch, RFC 3261 §17.1.1), and it
	// keeps doing so until the far end's answer comes back through here — so a
	// PBX-side timer on top would put a second copy of the same branch on the
	// wire for every loss. That is the same double-send the authored-vs-relayed
	// rule prevents on the response side, and pointer identity is the exact test
	// for it: a message the PBX built is never the object it received.
	//
	// Raw pointer, not a shared_ptr: it is only ever compared, never dereferenced,
	// and the shared_ptr in `request` outlives the whole pass.
	const SipMessage* _passThroughMsg = nullptr;

	// Issue #424: the inbound message of this handle() pass when it is one that
	// must never be answered, a response (RFC 3261 §17.1) or an ACK (§17.2.1);
	// null otherwise. drainOutbox() refuses any response addressed back to its
	// sender in the same transaction (same Call-ID and CSeq), whichever handler
	// built it. That makes "reply to a response or an ACK" impossible at the one
	// exit, rather than one handler claim at a time: endHandle()'s not-found
	// branch did it for an unclaimed 100 Trying (the register beep) and for an
	// ACK (park retrieve), and it has 35 callers.
	//
	// A shared_ptr, unlike _passThroughMsg, because drainOutbox() dereferences
	// it: a stale one can then only cost a refusal, never a dangling read. It is
	// reset after handle()'s drain and at the top of every other drain path.
	std::shared_ptr<SipMessage> _noReplyInbound;
	// Refuses (and counts, and logs) `msg` if it is a reply to _noReplyInbound.
	bool isReplyToUnanswerable(const sockaddr_in& addr, const SipMessage& msg);

	// #424 review (Sonny-OG): a RELAYED response is exempt by marking, never by
	// address. The address can't tell them apart: a multi-line handset (the T29
	// on .244) registers every line from one IP:port, so on a line1 -> line2 call
	// the callee's relayed 200 goes to the very address it came from, with the
	// same Call-ID and CSeq, and is byte-for-byte a "reply" except for intent.
	// Relays are exempt when they are the inbound object itself (pointer
	// identity, as for _passThroughMsg) or were marked by markRelay() -- which
	// endHandle()'s found branch does for every message it forwards, cloned or
	// not. Reset on every handle() pass. Raw pointers, compared only.
	//
	// Fixed capacity, no allocation. A pass that marks more than this many
	// relays (none does today: a response is relayed to one leg) sets the
	// overflow flag, and drainOutbox() then refuses nothing for that pass and
	// logs it: dropping a real relay kills a call, while a missed refusal is
	// only the pre-#424 behaviour.
	static constexpr size_t kRelayMarkSlots = 8;
	std::array<const SipMessage*, kRelayMarkSlots> _relayMarks{};
	size_t _relayMarkCount = 0;
	bool   _relayMarkOverflow = false;
	void markRelay(const SipMessage* msg);
	bool isMarkedRelay(const SipMessage* msg) const;
	void clearRelayMarks();

	// ── RFC 4733 DTMF hand-off ring ─────────────────────────────────────────────
	// Producer: any RTP receive task (one per conference leg / anchor bridge).
	// Consumer: the SIP thread, via drainDtmfInbox() from handle() and tick().
	//
	// Guarded by its OWN mutex, deliberately NOT _mutex. This is the one place the
	// codebase's "everything under the big lock" convention is wrong: the producer
	// is a real-time media task, and making it wait on the engine lock would turn
	// every slow SIP pass into an audio glitch. The ring holds plain bytes — no
	// shared_ptr, no std::string, nothing that allocates or needs the engine's
	// object pools — so the critical section is a memcpy and the producer never
	// blocks for longer than another producer's memcpy.
	struct DtmfPress
	{
		char     callId[128]{};   // dialog the press belongs to
		char     digit = 0;
		uint8_t  source = 0;      // DtmfFeatureCodes::DigitSource
		uint32_t arrivedTick = 0; // DtmfFeatureCodes::nowTickMs() at capture
	};
	std::array<DtmfPress, POCKETDIAL_DTMF_INBOX> _dtmfInbox{};
	size_t                _dtmfInboxCount = 0;
	mutable std::mutex    _dtmfInboxMutex;
	std::atomic<uint64_t> _dtmfDropped{0};

	// Move everything the media tasks captured into the feature-code machine.
	// Caller holds _mutex; this takes _dtmfInboxMutex briefly to lift the batch
	// out, then releases it before dispatching, so a producer is never blocked
	// for the length of a feature-code action.
	void drainDtmfInbox();

	std::string _serverIp;
	std::string _localIp;   // resolved once at construction; avoids getPrimaryLocalIP() under _mutex
	int         _serverPort;

	std::atomic<uint64_t> _packetsProcessed{0};
	DropProbe _dropProbe;   // Issue #430: why each of those was dropped
	std::atomic<uint64_t> _keepalivesCrlf{0};   // Issue #430: CR/LF-only keep-alives, not drops
	std::atomic<uint64_t> _sdpRejected{0};    // T-7 SDP admission refusals
	std::atomic<uint64_t> _headerRejected{0};         // #199 header admission refusals
	std::atomic<uint64_t> _emergencyHeaderYields{0};  // #199 911 let through a violation
	std::atomic<uint64_t> _headerLineCuts{0};         // #838 datagrams cut at 64 header lines
	std::atomic<uint32_t> _infoRefused{0};   // getInfoRefused()
	std::atomic<uint64_t> _vpeerRefusals{0};   // #409: allocateVirtualPeer() refusals
	std::atomic<uint32_t> _emergencyRtpReaps{0};   // #741
	std::atomic<uint32_t> _sweepKeysRefused{0};    // #1112: see getSweepKeysRefused()
	std::atomic<uint64_t> _unboundCallerRefusals{0};   // #497: INVITE not from the caller's registered IP
	std::chrono::steady_clock::time_point _lastUnboundCallerLog{};   // #497 log rate limit; under _mutex
	std::atomic<uint32_t> _trunkByeSourceRefusals{0};   // BYE on a trunk call from a non-leg source
	std::chrono::steady_clock::time_point _lastTrunkByeRefusalLog{};   // its log rate limit; under _mutex
#if POCKETDIAL_TRUNK_INBOUND
	std::chrono::steady_clock::time_point _lastTrunkInboundLog{};   // #398 log rate limit; under _mutex
	// #398 part C, per relay pair: whether it carries a carrier's call to us, and
	// the carrier's telephone-event payload type (-1: none), which both legs use
	// so the relay copies DTMF unchanged. Reset by releaseTrunkRelay().
	struct TrunkInboundPair { bool inbound = false; int dtmfPt = -1; };
	std::array<TrunkInboundPair, POCKETDIAL_MAX_TRUNK_CALLS> _trunkInbound{};
#endif
	std::atomic<uint32_t> _repliesRefused{0}; // #424 replies to a response/ACK dropped
	pbx::UnknownEmergencyAlerts _unknownAlerts;   // #1115, under _mutex
	std::atomic<uint32_t> _unknownAlertOverflow{0};     // #1115: mirrors _unknownAlerts for the HTTP thread
	std::atomic<uint32_t> _unknownAlertSuppressed{0};   // #1115
	std::atomic<uint32_t> _optionsPingTruncated{0};   // #463: see getOptionsPingTruncated()
	std::atomic<uint32_t> _byeTruncated{0};           // #744: see getByeTruncated()
	// Requests answered from a §17.2 server transaction's stored response rather
	// than re-run through the TU. A healthy LAN should sit near zero; a climbing
	// count is the packet-loss signal this layer exists to absorb, so it is worth
	// having on the dashboard next to packetsDropped rather than only in the log.
	std::atomic<uint64_t> _packetsAbsorbed{0};

	struct RegistrarSnapshot
	{
		std::vector<std::pair<std::string, std::string>> clients;
		std::vector<std::tuple<std::string, std::string, std::string, int>> sessions;
		std::vector<CallDetailRecord> cdr;   // newest first
		std::vector<std::string> dnd;        // extensions currently in DND
		std::vector<std::string> voicemail;  // extensions with voicemail enabled (Issue #246)
		// Call-forward config: {extension, always, busy, noAnswer}.
		std::vector<pbx::ForwardRow> forwards;
		// Ring/hunt groups: {groupExt, "ringall"|"hunt", "m1,m2,..."}.
		std::vector<std::tuple<std::string, std::string, std::string>> ringGroups;
		// Parked calls: {orbit, parkedExt, parker, secondsParked}.
		std::vector<std::tuple<std::string, std::string, std::string, int>> parkedCalls;
		// Paging zones: {zoneExt, "m1,m2,..."}.
		std::vector<std::pair<std::string, std::string>> pageZones;
		// Dial-plan rules (Issue #69): {pattern, "group"|"page"|"park", target},
		// in table order — the order they are evaluated in. Unlike pageZones this
		// is rebuilt from _cfg's dial plan every tick() alongside ringGroups, so
		// it needs no out-of-band carry-over across the snapshot swap.
		std::vector<std::tuple<std::string, std::string, std::string, int>> dialRules;
		// Adopted devices (STAGE 2): {mac, ext, state, online}. Mirrored from the
		// Registrar's registry under _mutex; copied out under _snapshotMutex.
		std::vector<AdoptedDevice> devices;
	};
	RegistrarSnapshot _snapshot;
	// #463: tick() refills this in place and swaps its tables into _snapshot, so
	// an unchanged dashboard costs no allocation. Touched only by tick(), under
	// _mutex -- never read by anything else.
	RegistrarSnapshot _snapshotScratch;
	std::mutex _snapshotMutex;

	// CDR ring buffer (Phase 2) now lives on CdrRing.hpp — data, NVS persistence,
	// snapshot copy, and the *69 last-caller lookup, all still guarded by this
	// engine's _mutex. See CdrRing.hpp's class comment for why it takes no
	// PbxEnv reference (unlike _cfg above, nothing about a CDR write needs to
	// refresh the dashboard snapshot immediately).
	CdrRing _cdr;

	// Issue #33: /api/pcap ring. Populated from handle() (inbound) and
	// drainOutbox() (outbound), both already under _mutex.
	PcapCapture _pcapCapture;

	// The five DND/forward/ring-group/page-zone/dial-plan tables live on _cfg now
	// (PbxFeatureConfig.hpp) — data + validation + NVS persistence, all still
	// guarded by this engine's _mutex (see PbxFeatureConfig's class comment for
	// why it takes a callback instead of touching _snapshot/_snapshotMutex
	// directly).
	PbxFeatureConfig _cfg{*this,
		[this](PbxFeatureConfig::Table t) { refreshPbxConfigSnapshot(t); }};

	// The bounded Telephony-API credential slot table (ported from drawbridge)
	// and the DID -> extension inbound routing table (new). Both are
	// self-contained data models with their own NVS-namespace/host-file
	// persistence (see TelephonyApiConfig.hpp / DidMapping.hpp) and, unlike
	// _cfg above, need no OnChanged callback: neither has a dashboard-snapshot
	// mirror to keep in sync, because neither is read from the SIP hot path
	// yet (see each header's class/BOUNDARY comment). Loaded once at
	// construction (see the constructor); mutated only through
	// setTelephonyConfigSlot()/setTelephonyConfigActiveSlot()/
	// clearTelephonyConfigSlot()/clearAllTelephonyConfig()/setDidMapping()/
	// removeDidMapping()/clearAllDidMappings() above, all of which take
	// _mutex first.
	TelephonyApiConfig _tapiConfig;
	DidMapping _didMapping;
	// Mirrors one of _cfg's five tables into the dashboard snapshot immediately
	// after a mutation (Issue #77) — the callback _cfg invokes on every DND/
	// forward/ring-group/page-zone/dial-rule change, whether it came from the
	// public HTTP-facing setters or from DtmfFeatureCodes::onInfo()'s CLASS
	// codes (already inside _mutex via handle()). Caller holds _mutex; takes
	// _snapshotMutex internally, same nesting as every other snapshot refresh
	// in this class.
	void refreshPbxConfigSnapshot(PbxFeatureConfig::Table t);

	// How long to wait between OPTIONS keepalive cycles, in minutes. Atomic so the
	// TUI can read without taking _mutex. Persisted to NVS ("pbxcfg"/"rewarm_min").
	std::atomic<uint16_t> _rewarmMinutes{60};

	// Mirror the Registrar's adopted-device registry into the dashboard snapshot.
	// Caller holds _mutex; takes _snapshotMutex internally.
	void refreshDeviceSnapshot();
	// Mirror a Registrar registry change into the dashboard snapshot, taking the
	// cheap in-place path for an online-flag-only change. Caller holds _mutex.
	void applyDeviceChange(Registrar::Change change);

	// _cfg.loadPbxConfig() (boot-time reload) and the four persist* write-throughs
	// now live on PbxFeatureConfig; NVS persistence for _forwards / _ringGroups /
	// _pageZones / _dialPlan is unchanged, just relocated.

	// _cdr.load() (boot-time reload) and _cdr.record()'s write-through persist
	// now live on CdrRing; the "cdrlog" NVS namespace and record shape are
	// unchanged, just relocated.

	// Pre-allocated static memory pools (Issue #53). The SipMessage pool itself
	// now lives in SipMessagePool.hpp/.cpp (static there, not a member here).
	std::vector<std::shared_ptr<SipClient>> _clientPool;
	std::vector<std::shared_ptr<Session>> _sessionPool;
	// Virtual-peer pool: transient SipClient slots for 777/440/park legs (Issue #70).
	std::vector<std::shared_ptr<SipClient>> _virtualPeerPool;
	// Service-extension peers (Issue #202), one slot per kServiceEndpoints entry and
	// addressed by the SAME index. Built once in the constructor and never resized,
	// so findServicePeer() hands back a long-lived object without touching the heap
	// in the packet path — the pools above are recycled by use_count(), these are
	// not, because a service identity is permanent rather than per-call.
	//
	// A separate array, NOT reserved slots inside _clientPool: registration capacity
	// belongs to handsets, and keeping the storage apart is what makes "never in the
	// roster / never adoptable in Learn mode" true by construction rather than by a
	// filter somebody must remember to apply at each read site.
	std::array<std::shared_ptr<SipClient>, POCKETDIAL_MAX_SERVICES> _servicePeers{};

	// Issue #38: token bucket keyed by source IPv4 (network-order s_addr).
	struct RateBucket
	{
		double tokens = 0.0;
		std::chrono::steady_clock::time_point last;
	};
	std::unordered_map<uint32_t, RateBucket> _rateBuckets;
	// #1092: the trunk peer's own bucket, outside the 256-entry table (a reserved slot: a full
	// table never refuses the carrier), with a ceiling 10x an ordinary source's. Sized for
	// POCKETDIAL_MAX_TRUNK_CALLS (2) dialogs plus REGISTER and OPTIONS, retransmits included:
	// real carrier traffic is a few packets a second; 200/s sustained is ~100/s per call slot.
	// Past it the packet is dropped like any flood, which caps what a source forged as the
	// carrier can push at _mutex.
	static constexpr double kTrunkBucketBurst = 400.0;
	static constexpr double kTrunkBucketRate  = 200.0;   // tokens per second
	RateBucket _trunkBucket{ 0.0, {} };   // guarded by _rateMutex; reset when _trunkPeerIp changes
	static bool takeToken(RateBucket& bucket, std::chrono::steady_clock::time_point now,
		double burst, double perSec);

	// #1092 follow-up: a handset's FIRST 911 INVITE has no session yet, and the handset is not
	// the trunk peer, so neither exemption above can admit it. Two more, same locking.
	//   (c) every registered extension's source IPv4 gets a RESERVED slot (fixed array, one per
	//       client): it keeps a normal burst-40 bucket but is never refused for lack of a slot in
	//       the 256-entry table, so spoofed sources filling the table cannot lock a real handset
	//       out. Buckets carry over each rebuild; they are never reset to full by it.
	//   (d) an INVITE whose REQUEST-URI user part or its To number is 911/933 (classifyEmergencyDial) may spend a
	//       tiny separate budget when the ordinary bucket would drop it: burst 4, 1 per 10 s. A
	//       registered source has its own; every unregistered source shares ONE, so a spoofer
	//       gains kEmergencyInviteBurst packets in total however many addresses it forges. Either
	//       header qualifies (onInvite routes on To; both are forgeable) and the cap is the same, so
	//       a forger gains nothing extra. A dial-rule 911 (#834) gets none: the rules are _mutex's.
	static constexpr size_t kMaxRateRegisteredSources = POCKETDIAL_MAX_CLIENTS;
	static_assert(kMaxRateRegisteredSources > 0 && kMaxRateRegisteredSources <= 255,
		"one reserved limiter slot per client");
	static constexpr double kEmergencyInviteBurst  = 4.0;
	static constexpr double kEmergencyInvitePerSec = 0.1;
	struct RateSource
	{
		uint32_t ip = 0;   // network-order s_addr; 0 = unused
		RateBucket ordinary{ 0.0, {} };
		RateBucket emergency{ kEmergencyInviteBurst, {} };
	};
	// Caller holds _rateMutex. Null when `ip` is not a registered extension's source.
	RateSource* findRateSource(uint32_t ip);
	// Caller holds _rateMutex. The whole admission decision for one inbound packet.
	bool admitPacket(const SipMessage& m);
	bool allowEmergencyInvite(const SipMessage& m, const sockaddr_in& src);
	// Caller holds _mutex.
	void publishRegisteredSources();
	// #1092: both guarded by _rateMutex. 0 = no trunk peer known (never matches).
	uint32_t _trunkPeerIp = 0;   // network-order s_addr
	EmergencyCallIds _emergencyCallIds;
	EmergencyCallIds _emergencyIdsScratch;   // publishRateExemptions() build area; guarded by _mutex
	// One spill bucket per _emergencyCallIds entry (same index), carried across a republish by Call-ID.
	std::array<RateBucket, kMaxRateExemptCallIds> _emergencySpill{};   // guarded by _rateMutex
	std::array<RateSource, kMaxRateRegisteredSources> _rateSources{};          // guarded by _rateMutex
	std::array<RateSource, kMaxRateRegisteredSources> _rateSourcesScratch{};   // build area; guarded by _mutex
	RateBucket _unregisteredEmergency{ kEmergencyInviteBurst, {} };   // guarded by _rateMutex
	// Optional CIDR allowlist (host order). _allowMask == 0 means "no allowlist".
	uint32_t _allowNet  = 0;
	uint32_t _allowMask = 0;
	// Dedicated lock for the rate-limit state (_rateBuckets / allowlist), held
	// for the per-packet admission check BEFORE the big handler _mutex so a flood
	// from blocked IPs is dropped without ever serializing on _mutex against
	// legitimate signaling. Lock order: never acquire _mutex while holding this;
	// _mutex → _rateMutex is the one ordering. The flood check at the top of handle()
	// holds _rateMutex alone; the _mutex side nests it in tick()'s bucket sweep and
	// in publishRateExemptions()/publishTrunkPeer() (#1092).
	std::mutex _rateMutex;

	std::chrono::steady_clock::time_point _lastSweep{};
	std::chrono::steady_clock::time_point _lastTick{};

	std::vector<std::pair<bool, std::string>> _logQueue;

	// The admin extension identity (Task 2B: _adminExt, loadAdminExt/
	// saveAdminExt) and the DTMF digit-collection state machine + CLASS/admin
	// dispatch (Task 2C: DtmfAccum, _dtmfState, onDtmfInfo) now live on
	// DtmfFeatureCodes. It takes _cfg (the *60/*80/*73/*72 CLASS codes) and
	// _cdr (the *69 last-caller lookup) by reference. Guarded by this engine's
	// _mutex, same "single-threaded SIP handler path" contract the original
	// onDtmfInfo() documented.
	DtmfFeatureCodes _dtmf{*this, _cfg, _cdr};

	// The fork/group/dial-plan routing engine (buildInviteFork, startBroadcastFork,
	// huntRingNext, redirectInvite, buildCancel, routePageZone, routeRingGroup,
	// routeDialPlan) now lives on CallForker. It takes _cfg (dial-plan/ring-group/
	// page-zone lookups) and _park (the ParkOrbit dial-plan action reaches
	// _park.orbitIndex()/_park.onInvite() directly, a sibling reference like _cfg,
	// not a new PbxEnv virtual) by reference. Declared after both. Guarded by this
	// engine's _mutex, same convention as every other extracted machine.
	CallForker _forker{*this, _cfg, _park};

	// Directed/group call pickup completion (Issue #68) — see the comment above
	// findRingingSessionAmong for why the session-table scan stays here while
	// only the completion logic moves to _pickup. Declared after _forker (it
	// holds a CallForker& for buildCancel). Guarded by this engine's _mutex.
	CallPickup _pickup{*this, _forker};
};

#endif
