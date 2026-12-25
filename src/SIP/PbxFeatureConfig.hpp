#ifndef PBX_FEATURE_CONFIG_HPP
#define PBX_FEATURE_CONFIG_HPP

#include <cstdint>
#include <functional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "PbxConfig.hpp"
#include "DialPlan.hpp"
#include "PbxEnv.hpp"
#include "EmergencyNotifier.hpp"   // Issue #166: pbx::E911Config

// Owns the five bounded, NVS-persisted PBX feature tables that used to live
// directly on RequestsHandler: DND flags, call-forward config, ring/hunt
// groups, paging zones, and the dial plan rule table. Every method here
// assumes the caller already holds RequestsHandler's _mutex — same
// caller-holds-lock convention as the other decomposed machines
// (TransactionLayer, Registrar, ...). This one is reached through a plain
// `PbxEnv&` reference (for logging only, via the existing PbxEnv::log()) plus
// a narrow `OnChanged` callback, rather than the full PbxEnv surface: it needs
// no message pool, no sessions, no outbox — just data, validation, and NVS.
//
// The OnChanged callback exists because three of these setters (setRingGroup,
// setPageZone, setDialRule) and the two "Locked" DND/forward mutators refresh
// RequestsHandler's dashboard snapshot IMMEDIATELY on every mutation (Issue
// #77) — including from RequestsHandler::onDtmfInfo, which calls
// setDndLocked()/setForwardLocked() directly while already holding _mutex, not
// through the public HTTP-facing setters. That immediate-refresh contract has
// to survive the move, and RequestsHandler owns the snapshot/_snapshotMutex
// (per the decomposition's rule that snapshot mirroring stays in the engine),
// so this class can only ASK the engine to refresh, not do it directly.
class PbxFeatureConfig
{
public:
	// Which table changed, for the OnChanged callback -> RequestsHandler's
	// refreshPbxConfigSnapshot(Table) switch.
	enum class Table : uint8_t { Dnd, Forwards, RingGroups, PageZones, DialRules, Voicemail };
	using OnChanged = std::function<void(Table)>;

	PbxFeatureConfig(PbxEnv& env, OnChanged onChanged)
		: _env(env), _onChanged(std::move(onChanged)) {}

	// ── Do Not Disturb ────────────────────────────────────────────────────────
	// Lock-already-held mutation core (Issue #77): shared by the public
	// RequestsHandler::setDnd() (after it takes _mutex) and
	// RequestsHandler::onDtmfInfo()'s *60/*80 CLASS codes (already inside
	// _mutex via handle()), so both paths refresh the dashboard snapshot the
	// same way instead of onDtmfInfo leaving it stale.
	// False, changing nothing, when the table is full.
	bool setDndLocked(const std::string& extension, bool on);
	// Internal lookup used by onInvite(). Caller MUST already hold _mutex —
	// bounded map lookup, no locking of its own.
	bool isDndEnabled(const std::string& extension) const;
	// Snapshot-shaped view (extensions currently in DND) for
	// RequestsHandler::refreshPbxConfigSnapshot() and tick()'s periodic full
	// rebuild. Caller holds _mutex — this performs no locking of its own.
	std::vector<std::string> dndSnapshot() const;
	// #463: the same, refilled in place (zero allocations when unchanged).
	void dndSnapshotInto(std::vector<std::string>& out) const;

	// ── Voicemail (Issue #246) ───────────────────────────────────────────────
	// Per-extension "voicemail enabled" flag. Structurally identical to DND
	// (a bounded on/off set keyed by extension) but, unlike DND, persisted to
	// NVS like forwards/ring groups: the toggle must survive a reboot, whereas
	// DND is deliberately session-only in this codebase.
	// False, changing nothing, when the table is full.
	bool setVoicemailEnabledLocked(const std::string& extension, bool on);
	// Internal lookup for the CFNA no-answer sweep (tick()) and onBusy()'s CFB
	// redirect: whether an unanswered/busy call with no explicit forward
	// target should fall back to voicemail instead of just failing. Caller
	// MUST already hold _mutex.
	bool isVoicemailEnabled(const std::string& extension) const;
	std::vector<std::string> voicemailSnapshot() const;

	// ── Call forwarding (CFU/CFB/CFNA) ───────────────────────────────────────
	// Internal lookup used by onInvite()/onBusy()/tick(). Caller MUST already
	// hold _mutex. Returns "" when no forward of that trigger is configured.
	std::string getForwardTarget(const std::string& extension, const std::string& trigger) const;
	// Lock-already-held mutation core (Issue #77), same sharing rationale as
	// setDndLocked above (onDtmfInfo's *73/*72NNNN CLASS codes).
	// False, changing nothing, for a refused extension or target, or a full table.
	bool setForwardLocked(const std::string& extension, const std::string& trigger, const std::string& target);
	// Issue #450: factory reset. Empties the forward table (its targets are
	// external phone numbers, i.e. PII) and erases its NVS key. Caller holds
	// _mutex. Returns false if the NVS erase failed; RAM is cleared regardless.
	bool clearForwardsLocked();
	// Issue #450, poll #454 (A): factory reset erases the E911 settings too --
	// they are PII (the site address) and, after a reset, most likely the
	// PREVIOUS site's. Callers surface "E911 not configured" instead of
	// gating anything (a reset board must still dial 911). Caller holds _mutex.
	bool clearE911Locked();
	std::vector<pbx::ForwardRow> forwardsSnapshot() const;
	void forwardsSnapshotInto(std::vector<pbx::ForwardRow>& out) const;
	// Issue #1009: the ring time for a direct call to this extension before CFNA or
	// voicemail takes over. Caller holds _mutex.
	std::chrono::seconds noAnswerTimeout(const std::string& extension) const;
	// 0 clears back to the default. False (nothing changed) for a value outside
	// pbx::isValidNoAnswerSeconds() or a reserved/service extension. Caller holds _mutex.
	bool setNoAnswerSecondsLocked(const std::string& extension, int seconds);

	// ── Ring / hunt groups ────────────────────────────────────────────────────
	// Internal lookup from onInvite(). Caller MUST already hold _mutex.
	const pbx::RingGroup* findRingGroup(const std::string& extension) const;
	// Full validate + mutate + persist + snapshot-refresh, called from
	// RequestsHandler::setRingGroup() after it takes _mutex.
	void setRingGroup(const std::string& groupExt, const std::string& members, const std::string& mode);

	// Issue #166 (Kari's Law): who to alert when 911 is dialed, plus the
	// callback number and site string the notification carries. `exts` is the
	// same comma/space-delimited member syntax ring groups and page zones use.
	// Over-long lists are truncated to pbx::kMaxE911NotifyExts rather than
	// refused -- a mis-typed notify list must never be a reason 911 behaves
	// differently. Persists on success.
	void setE911Config(const std::string& exts, const std::string& callback,
		const std::string& location);
	const pbx::E911Config& e911Config() const { return _e911; }
	// The phone was removed: off the 911 alert list and out of every ring group, or an alert would
	// look configured with nobody to hear it. A group left empty is deleted. False when a change
	// could not be stored. Caller holds _mutex.
	bool forgetExtensionLocked(const std::string& extension);
	std::vector<std::tuple<std::string, std::string, std::string>> ringGroupsSnapshot() const;
	void ringGroupsSnapshotInto(std::vector<std::tuple<std::string, std::string, std::string>>& out) const;

	// ── Paging zones (980–989) ────────────────────────────────────────────────
	const pbx::PageZone* findPageZone(const std::string& extension) const;
	bool isPageZoneDialog(const std::string& extension) const;
	void setPageZone(const std::string& zoneExt, const std::string& members);
	std::vector<std::pair<std::string, std::string>> pageZonesSnapshot() const;

	// ── Dial plan (Issue #69, Trunk action Issue #165) ───────────────────────────
	// stripDigits is only meaningful for action "trunk" (leading digits removed
	// from the dialed string before prepending `target`); every other action
	// ignores it and it is stored as 0.
	void setDialRule(const std::string& pattern, const std::string& action, const std::string& target,
		int stripDigits = 0);
	std::vector<std::tuple<std::string, std::string, std::string, int>> dialRulesSnapshot() const;
	void dialRulesSnapshotInto(std::vector<std::tuple<std::string, std::string, std::string, int>>& out) const;
	// Read-only access for CallForker::routeDialPlan() (CallForker.hpp) to call
	// .empty()/.match() on directly.
	const pbx::DialPlan& dialPlan() const { return _dialPlan; }

	// ── SBC mode (Issue #201) ─────────────────────────────────────────────────
	// One toggle that routes every call the explicit dial-plan table doesn't
	// already claim out a single configured trunk slot. See
	// CallForker::routeDialPlan() for why this is an EVALUATION-TIME synthetic
	// rule (lowest priority, "*" -> trunk, strip nothing/prepend nothing)
	// rather than a row ever written into _dialPlan: it costs no
	// POCKETDIAL_MAX_DIAL_RULES slot, can't be edited/reordered from the
	// dial-plan API, and "off" is always just the bool, never "did somebody
	// remember to delete the rule".
	//
	// `route` names a TelephonyApiConfig slot index. Validating that index and
	// keeping it in sync with the live boot-time provider selection is the
	// CALLER's job (RequestsHandler::setSbcMode(), which also owns
	// _tapiConfig) -- this class stays decoupled from TelephonyApiConfig the
	// same way it stays decoupled from every other sibling config class.
	// Enabling with a route this build never validated is harmless: the actual
	// outbound path (routeDialPlan -> PbxEnv::routeTrunkCall) never reads
	// `route` at all, only whichever provider booted active. Changing which
	// slot is ACTIVE still takes a reboot, exactly like every other
	// Telephony-API credential change today; this only closes the larger gap,
	// where the routing behavior could not be expressed AT ALL, reboot or not.
	void setSbcMode(bool enabled, size_t route);
	bool sbcEnabled() const { return _sbcEnabled; }
	size_t sbcRoute() const { return _sbcRoute; }

	// ── RFC 3262 100rel on a forwarded call (Issue #172, step 3) ─────────────
	// Off by default. When on, a plain extension-to-extension INVITE carrying
	// Require: 100rel is accepted instead of answered 420: the PBX strips the tag from
	// the leg to the callee and sends the caller a reliable 180 itself
	// (RequestsHandler::forwardHonours100rel()). Not persisted and not on the admin
	// API: it can be turned on only through RequestsHandler::setForward100rel(), so
	// a shipped image has it off. A persisted toggle follows the sbcmode pattern
	// (own NVS key plus an HTTP route) and is a separate change.
	void setForward100rel(bool on) { _forward100rel = on; }
	bool forward100rel() const { return _forward100rel; }

#if POCKETDIAL_MULTICAST_PAGING
	// ── Multicast paging (Issue #800) ────────────────────────────────────────
	// Stores and persists. Validation is the caller's
	// (RequestsHandler::setMulticastPaging()).
	void setMulticastPaging(const pbx::MulticastPagingConfig& cfg);
	const pbx::MulticastPagingConfig& multicastPaging() const { return _mcastPaging; }
#endif

	// ── Directed / group call pickup (Issue #68) ──────────────────────────────
	// Every OTHER extension co-membered with `ext` in any configured ring
	// group, deduped and order-preserving. Empty if `ext` is in no group. Pure
	// membership query over _ringGroups — the rest of pickup (session-ringing
	// lookups) stays with RequestsHandler until the pickup/INVITE-dispatch
	// extraction. Caller holds _mutex.
	std::vector<std::string> pickupPeersOf(const std::string& ext) const;

	// Boot-time reload of all five tables from NVS. No-op on host (the maps are
	// the store). Construction is single-threaded (no handler is dispatching
	// yet), so this needs no lock; called once from RequestsHandler's
	// constructor, guarded by _pbxConfigLoaded against being re-run.
	void loadPbxConfig();

private:
	void persistForwards();
	void persistVoicemail();
	bool persistRingGroups();
	void persistPageZones();
	// Issue #166: the E911 notification settings, in their own NVS key so a
	// factory-reset or a rewrite of any other table cannot quietly drop who
	// gets told when somebody dials 911.
	bool persistE911();
	void loadE911();
	void persistDialPlan();
	// Issue #201: its own NVS key, same rationale as e911's -- a factory-reset
	// or a rewrite of any other table must not silently flip what "every call"
	// means for an operator who turned this on.
	void persistSbcMode();
	void loadSbcMode();
#if POCKETDIAL_MULTICAST_PAGING
	// Issue #800: its own NVS key, as sbcmode.
	void persistMulticastPaging();
	void loadMulticastPaging();
#endif

	PbxEnv& _env;
	OnChanged _onChanged;

	// DND state, keyed by extension. Bounded by the client-pool depth: an entry
	// is only created when DND is turned ON, and turning it OFF erases the
	// entry, so the map can never hold more than POCKETDIAL_MAX_CLIENTS live
	// extensions. (A std::shared_ptr<SipClient> flag would be lost across
	// re-REGISTER / pool eviction; keying by extension keeps DND sticky.)
	std::unordered_map<std::string, bool> _dnd;

	// Voicemail-enabled state (Issue #246), keyed by extension. Same bounding
	// rationale as _dnd, but persisted (see persistVoicemail()) since this
	// toggle must survive a reboot.
	std::unordered_map<std::string, bool> _voicemailEnabled;

	// Call-forwarding config, keyed by extension (Class A sweep). Same
	// bounding/stickiness rationale as _dnd: an entry exists only while at
	// least one trigger is set, and is bounded by POCKETDIAL_MAX_CLIENTS.
	std::unordered_map<std::string, pbx::ForwardConfig> _forwards;

	// Ring/hunt groups, keyed by the group extension (e.g. 6xx). Bounded by
	// POCKETDIAL_MAX_CLIENTS groups; each member list is bounded by
	// splitMembers().
	std::unordered_map<std::string, pbx::RingGroup> _ringGroups;

	// Paging zones, keyed by the zone extension (980–989). Bounded by
	// POCKETDIAL_MAX_PAGE_ZONES; member lists bounded by splitZoneMembers().
	std::unordered_map<std::string, pbx::PageZone> _pageZones;
	pbx::E911Config _e911;   // Issue #166 (Kari's Law)
	bool _forgetUnsaved = false;   // forgetExtensionLocked() could not store: the next call writes again

	// Dial-plan rule table (Issue #69). An ORDERED vector, not a map: first
	// match wins, so evaluation order is the semantics. Hard-capped at
	// POCKETDIAL_MAX_DIAL_RULES by DialPlan::upsert(). Empty by default, and an
	// empty table is a no-op on routing.
	pbx::DialPlan _dialPlan;

	// SBC mode (Issue #201): off by default, route defaults to slot 0 (only
	// meaningful once enabled -- see setSbcMode()'s doc comment above).
	bool _sbcEnabled = false;
	size_t _sbcRoute = 0;

	bool _forward100rel = false;   // Issue #172 step 3: off by default, in memory only

#if POCKETDIAL_MULTICAST_PAGING
	pbx::MulticastPagingConfig _mcastPaging;   // Issue #800: off by default
#endif

	bool _pbxConfigLoaded = false;
};

#endif
