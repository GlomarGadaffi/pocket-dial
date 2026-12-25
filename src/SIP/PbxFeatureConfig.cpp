// PbxFeatureConfig.cpp: the five PBX feature tables (DND, forwards, ring
// groups, page zones, dial plan), extracted out of RequestsHandler.
#include "PbxFeatureConfig.hpp"

#include <algorithm>
#include <cstdlib>

#include "NvsWriter.hpp"   // #986: forwards are staged, not written here
#include "PbxPersist.hpp"
#include "RefillVector.hpp"   // #463: in-place snapshot refill
#include "ServiceExtensions.hpp"   // Issue #202: the engine-owned pseudo-AOR table

#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
#include "nvs_flash.h"
#include "nvs.h"
#endif

namespace
{
	using pbxpersist::deserializeBlob;
}

// ── Do Not Disturb ──────────────────────────────────────────────────────────

bool PbxFeatureConfig::setDndLocked(const std::string& extension, bool on)
{
	if (on)
	{
		// Bound the map so a flood of distinct extensions can't grow the heap
		// without limit. Mirror the client-pool cap; reject new keys past it.
		if (_dnd.find(extension) == _dnd.end() &&
			_dnd.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS))
		{
			_env.log("DND set ignored (table full) for extension " + extension, true);
			return false;
		}
		_dnd[extension] = true;
	}
	else
	{
		// Turning DND off frees the slot, so the map only ever holds the
		// extensions that are actively in DND (bounded by registrations).
		_dnd.erase(extension);
	}
	_env.log("DND " + std::string(on ? "enabled" : "disabled") + " for extension " + extension);

	// Refresh the DND view in the dashboard snapshot immediately so the UI
	// reflects the change without waiting for the next tick(). Same refresh
	// regardless of whether the mutation came from the HTTP setter or a DTMF
	// CLASS code (Issue #77) — both funnel through here.
	_onChanged(Table::Dnd);
	return true;
}

bool PbxFeatureConfig::isDndEnabled(const std::string& extension) const
{
	// Internal lookup: invoked from onInvite() which already holds _mutex, so this
	// must NOT take _mutex (std::mutex is non-recursive). Bounded map lookup.
	auto it = _dnd.find(extension);
	return it != _dnd.end() && it->second;
}

std::vector<std::string> PbxFeatureConfig::dndSnapshot() const
{
	std::vector<std::string> result;
	dndSnapshotInto(result);
	return result;
}

void PbxFeatureConfig::dndSnapshotInto(std::vector<std::string>& out) const
{
	Refill<std::string> rows(out);
	for (const auto& [ext, enabled] : _dnd)
	{
		if (enabled) rows.next().assign(ext);
	}
}

// ── Voicemail (Issue #246) ───────────────────────────────────────────────────

bool PbxFeatureConfig::setVoicemailEnabledLocked(const std::string& extension, bool on)
{
	if (on)
	{
		// Same bound as DND — reject new keys past the client-pool cap rather
		// than let a flood of distinct extensions grow the map unbounded.
		if (_voicemailEnabled.find(extension) == _voicemailEnabled.end() &&
			_voicemailEnabled.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS))
		{
			_env.log("Voicemail enable ignored (table full) for extension " + extension, true);
			return false;
		}
		_voicemailEnabled[extension] = true;
	}
	else
	{
		_voicemailEnabled.erase(extension);
	}
	_env.log("Voicemail " + std::string(on ? "enabled" : "disabled") + " for extension " + extension);

	// Unlike DND, this must survive a reboot: the whole point is that a call
	// diverted while the box was mid-restart still lands in the mailbox.
	persistVoicemail();
	_onChanged(Table::Voicemail);
	return true;
}

bool PbxFeatureConfig::isVoicemailEnabled(const std::string& extension) const
{
	// Internal lookup: invoked from the CFNA sweep / onBusy(), which already
	// hold _mutex — must NOT take it again (std::mutex is non-recursive).
	auto it = _voicemailEnabled.find(extension);
	return it != _voicemailEnabled.end() && it->second;
}

std::vector<std::string> PbxFeatureConfig::voicemailSnapshot() const
{
	std::vector<std::string> result;
	result.reserve(_voicemailEnabled.size());
	for (const auto& [ext, enabled] : _voicemailEnabled)
	{
		if (enabled) result.push_back(ext);
	}
	return result;
}

// ── Call forwarding (CFU/CFB/CFNA) ───────────────────────────────────────────

std::string PbxFeatureConfig::getForwardTarget(const std::string& extension, const std::string& trigger) const
{
	// Internal lookup invoked from onInvite()/onBusy()/tick(), all of which already
	// hold _mutex — must NOT lock (non-recursive). Bounded map lookup.
	auto it = _forwards.find(extension);
	if (it == _forwards.end())
	{
		return {};
	}
	if (trigger == "always")   return it->second.always;
	if (trigger == "busy")     return it->second.busy;
	if (trigger == "noanswer") return it->second.noAnswer;
	return {};
}

bool PbxFeatureConfig::setForwardLocked(const std::string& extension, const std::string& trigger, const std::string& target)
{
	bool stored = false;
	// Reject the virtual extensions outright; they are not real endpoints.
	// Previously only the HTTP-facing setForward() applied this guard — the
	// DTMF *73/*72NNNN inline path skipped it entirely (Issue #77), so a
	// crafted mid-dialog INFO with From: 777/999 could set up a "forward" on
	// a virtual extension. Routing both callers through here closes that gap.
	// "888" is ConferenceRoom::EXT (the meet-me conference), "555" is the anchor
	// media bridge (RequestsHandler.cpp's kAnchorCallExt) — neither referenced
	// by name here so this file stays decoupled from ConferenceRoom.hpp/RequestsHandler.hpp.
	// Issue #166: pbx::isReservedExtension() is the single list, so 440 and
	// the emergency numbers 911/933 are covered here too rather than only in
	// the REGISTER identity guard, which was the only caller it had.
	if (pbx::isReservedExtension(extension))
	{
		_env.log("Forward set ignored for virtual extension " + extension, true);
	}
	// Issue #202: the same refusal for a SERVICE extension (`pbx`/`moh`/`server`)
	// as the SUBSCRIBER. A service is an engine identity, never an endpoint with a
	// mailbox of its own to forward away from, and letting one be configured here
	// would put an engine-owned name into the persisted forward table.
	else if (pbx::isServiceName(extension))
	{
		_env.log("Forward set ignored for service extension " + extension, true);
	}
	// ...and, new, a guard on the TARGET — which nothing has ever validated. This
	// is narrow on purpose: it refuses ONLY a service name that is not dialable,
	// i.e. a target the engine knows by name and knows it cannot deliver to. A
	// forward pointed at one would be accepted, fire, and then black-hole the call
	// inside redirectInvite()'s findRegistered() miss. Refusing it at config time
	// is the difference between "the dashboard told me no" and "calls to that
	// extension silently stopped arriving". Unknown NON-service targets are
	// deliberately still accepted: an extension that is merely offline right now
	// must remain a legal forward target, and telling those two cases apart is
	// exactly what Issue #202's routing work is for.
	else if (!target.empty() && pbx::isServiceName(target) && !pbx::isDialableService(target))
	{
		_env.log("Forward set ignored: service extension " + target +
			" cannot receive calls", true);
	}
	else
	{
		auto it = _forwards.find(extension);
		bool isNew = (it == _forwards.end());

		if (isNew && target.empty()) return true;   // nothing to clear

		// Bound the table like _dnd: refuse a brand-new extension past the cap.
		if (isNew && _forwards.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS))
		{
			_env.log("Forward set ignored (table full) for extension " + extension, true);
		}
		else
		{
			pbx::ForwardConfig& cfg = _forwards[extension];
			if (trigger == "always")        cfg.always   = target;
			else if (trigger == "busy")     cfg.busy     = target;
			else if (trigger == "noanswer") cfg.noAnswer = target;

			// Drop the entry entirely once no trigger remains set, so the map only
			// holds actively-forwarded extensions (bounded by registrations).
			if (cfg.empty())
			{
				_forwards.erase(extension);
			}
			_env.log("Forward " + trigger + " for " + extension +
				(target.empty() ? " cleared" : (" -> " + target)));
			persistForwards();
			stored = true;
		}
	}

	// Refresh the dashboard snapshot immediately (mirror setDnd). Same refresh
	// regardless of whether the mutation came from the HTTP setter or a DTMF
	// CLASS code (Issue #77) — both funnel through here.
	_onChanged(Table::Forwards);
	return stored;
}

std::vector<pbx::ForwardRow> PbxFeatureConfig::forwardsSnapshot() const
{
	std::vector<pbx::ForwardRow> result;
	forwardsSnapshotInto(result);
	return result;
}

void PbxFeatureConfig::forwardsSnapshotInto(std::vector<pbx::ForwardRow>& out) const
{
	Refill<pbx::ForwardRow> rows(out);
	for (const auto& [ext, cfg] : _forwards)
	{
		auto& row = rows.next();
		std::get<0>(row).assign(ext);
		std::get<1>(row).assign(cfg.always);
		std::get<2>(row).assign(cfg.busy);
		std::get<3>(row).assign(cfg.noAnswer);
		std::get<4>(row) = cfg.noAnswerSeconds;
	}
}

std::chrono::seconds PbxFeatureConfig::noAnswerTimeout(const std::string& extension) const
{
	auto it = _forwards.find(extension);
	if (it == _forwards.end() || it->second.noAnswerSeconds == 0) return pbx::kNoAnswerTimeout;
	return std::chrono::seconds(it->second.noAnswerSeconds);
}

bool PbxFeatureConfig::setNoAnswerSecondsLocked(const std::string& extension, int seconds)
{
	if (!pbx::isValidNoAnswerSeconds(seconds) || extension.empty() ||
		pbx::isReservedExtension(extension) || pbx::isServiceName(extension))
	{
		_env.log("No-answer timeout ignored for " + extension, true);
		return false;
	}
	auto it = _forwards.find(extension);
	if (it == _forwards.end())
	{
		if (seconds == 0) return true;   // already the default
		if (_forwards.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS))
		{
			_env.log("No-answer timeout ignored (table full) for extension " + extension, true);
			return false;
		}
		it = _forwards.emplace(extension, pbx::ForwardConfig{}).first;
	}
	it->second.noAnswerSeconds = static_cast<uint8_t>(seconds);
	if (it->second.empty()) _forwards.erase(it);
	_env.log("No-answer timeout for " + extension +
		(seconds == 0 ? " reset to default" : (" set to " + std::to_string(seconds) + " s")));
	persistForwards();
	_onChanged(Table::Forwards);
	return true;
}

// ── Ring / hunt groups ───────────────────────────────────────────────────────

const pbx::RingGroup* PbxFeatureConfig::findRingGroup(const std::string& extension) const
{
	// Internal lookup from onInvite() (already holds _mutex). Bounded map lookup.
	auto it = _ringGroups.find(extension);
	return (it == _ringGroups.end()) ? nullptr : &it->second;
}

void PbxFeatureConfig::setRingGroup(const std::string& groupExt, const std::string& members, const std::string& mode)
{
	// One shared list (pbx::isReservedExtension) rather than a hand-copied one:
	// the three validators in this file had drifted into three DIFFERENT
	// lists, and none of them covered 911/933. A ring group named "911"
	// was accepted and persisted, and findRingGroup() runs before the dial
	// plan in onInvite() -- so it would have shadowed emergency dialing
	// outright had #166 not moved that check ahead of every lookup.
	if (pbx::isReservedExtension(groupExt))
	{
		_env.log("Ring group ignored for reserved extension " + groupExt, true);
	}
	// Issue #202: a group named for a service extension would SHADOW that name —
	// onInvite resolves ring groups before the extension lookup, so whatever the
	// engine later wanted `pbx`/`moh` to mean would never be reached. Refuse it
	// here rather than let the shadow be persisted to NVS.
	else if (pbx::isServiceName(groupExt))
	{
		_env.log("Ring group ignored for service extension " + groupExt, true);
	}
	else
	{
		std::vector<std::string> list = pbx::splitMembers(members);
		if (list.empty())
		{
			// Empty membership deletes the group.
			_ringGroups.erase(groupExt);
			_env.log("Ring group " + groupExt + " deleted");
			(void)persistRingGroups();
		}
		else
		{
			bool isNew = (_ringGroups.find(groupExt) == _ringGroups.end());
			if (isNew && _ringGroups.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS))
			{
				_env.log("Ring group ignored (table full) for " + groupExt, true);
			}
			else
			{
				pbx::RingGroup& g = _ringGroups[groupExt];
				g.members = std::move(list);
				g.mode = (mode == "hunt") ? pbx::GroupMode::Hunt : pbx::GroupMode::RingAll;
				_env.log("Ring group " + groupExt + " (" +
					(g.mode == pbx::GroupMode::Hunt ? "hunt" : "ringall") + ") = " +
					pbx::joinMembers(g.members));
				(void)persistRingGroups();
			}
		}
	}

	// Refresh dashboard snapshot immediately.
	_onChanged(Table::RingGroups);
}

std::vector<std::tuple<std::string, std::string, std::string>> PbxFeatureConfig::ringGroupsSnapshot() const
{
	std::vector<std::tuple<std::string, std::string, std::string>> result;
	ringGroupsSnapshotInto(result);
	return result;
}

void PbxFeatureConfig::ringGroupsSnapshotInto(
	std::vector<std::tuple<std::string, std::string, std::string>>& out) const
{
	Refill<std::tuple<std::string, std::string, std::string>> rows(out);
	for (const auto& [ext, g] : _ringGroups)
	{
		auto& row = rows.next();
		std::get<0>(row).assign(ext);
		std::get<1>(row).assign(g.mode == pbx::GroupMode::Hunt ? "hunt" : "ringall");
		pbx::joinMembersInto(g.members, std::get<2>(row));
	}
}

// ── Paging zones (980–989) ────────────────────────────────────────────────────

const pbx::PageZone* PbxFeatureConfig::findPageZone(const std::string& extension) const
{
	auto it = _pageZones.find(extension);
	return (it == _pageZones.end()) ? nullptr : &it->second;
}

bool PbxFeatureConfig::isPageZoneDialog(const std::string& extension) const
{
	return pbx::isPageZoneExt(extension) && _pageZones.find(extension) != _pageZones.end();
}

void PbxFeatureConfig::setPageZone(const std::string& zoneExt, const std::string& members)
{
	if (!pbx::isPageZoneExt(zoneExt))
	{
		_env.log("Page zone ignored for non-zone extension " + zoneExt +
			" (zones are 980-989)", true);
	}
	else
	{
		std::vector<std::string> list = pbx::splitZoneMembers(members);
		if (list.empty())
		{
			_pageZones.erase(zoneExt);
			_env.log("Page zone " + zoneExt + " deleted");
			persistPageZones();
		}
		else
		{
			bool isNew = (_pageZones.find(zoneExt) == _pageZones.end());
			if (isNew && _pageZones.size() >= static_cast<size_t>(POCKETDIAL_MAX_PAGE_ZONES))
			{
				_env.log("Page zone ignored (table full) for " + zoneExt, true);
			}
			else
			{
				pbx::PageZone& z = _pageZones[zoneExt];
				z.members = std::move(list);
				_env.log("Page zone " + zoneExt + " = " + pbx::joinMembers(z.members));
				persistPageZones();
			}
		}
	}

	_onChanged(Table::PageZones);
}

std::vector<std::pair<std::string, std::string>> PbxFeatureConfig::pageZonesSnapshot() const
{
	std::vector<std::pair<std::string, std::string>> result;
	result.reserve(_pageZones.size());
	for (const auto& [ext, z] : _pageZones)
	{
		result.emplace_back(ext, pbx::joinMembers(z.members));
	}
	return result;
}

// ── Dial plan (Issue #69) ─────────────────────────────────────────────────────

void PbxFeatureConfig::setDialRule(const std::string& pattern, const std::string& action,
	const std::string& target, int stripDigits)
{
	// Validate once, here, so a bad rule can never reach the SIP thread — and
	// so the NVS blob (tab/newline delimited) can never be corrupted by a
	// smuggled separator. Same "log and drop" contract as setRingGroup.
	if (!pbx::isDialTokenSafe(pattern))
	{
		_env.log("Dial rule ignored: invalid pattern \"" + pattern + "\"", true);
	}
	else if (pbx::isReservedExtension(pattern))
	{
		// These are handled above the dial plan in onInvite(), so a rule here
		// would never fire. Refuse it instead of accepting a dead rule.
		_env.log("Dial rule ignored: " + pattern +
			" is a reserved extension and is routed before the dial plan", true);
	}
	// Issue #202: the dial plan is where a catch-all pattern lives (#201's SBC
	// mode), so it is also where a service name is most easily swallowed. Refuse
	// an exact service-name pattern for the same reason as the numeric reserved
	// extensions above — the name belongs to the engine.
	else if (pbx::isServiceName(pattern))
	{
		_env.log("Dial rule ignored: " + pattern +
			" is a reserved service extension", true);
	}
	else if (action.empty() && target.empty())
	{
		// Deleting takes an empty ACTION as well as an empty target (mirrors
		// setRingGroup's empty member list). Keying the delete on the target
		// alone made "strip N and prepend nothing" — drawbridge's only trunk
		// shape — impossible to express, because the request that would create
		// it is byte-identical to the request that deletes it. Naming an action
		// now always means "upsert".
		if (_dialPlan.erase(pattern))
		{
			_env.log("Dial rule " + pattern + " deleted");
			persistDialPlan();
		}
	}
	else if (!target.empty() && !pbx::isDialTokenSafe(target))
	{
		_env.log("Dial rule ignored: invalid target \"" + target + "\"", true);
	}
	else
	{
		pbx::DialActionType parsed;
		if (!pbx::parseDialAction(action, parsed))
		{
			_env.log("Dial rule ignored: unknown action \"" + action +
				"\" (want group|page|park|trunk)", true);
		}
		else if (target.empty() && parsed != pbx::DialActionType::Trunk)
		{
			// Only a trunk rule has a meaningful empty target ("prepend nothing").
			// A group/page/park rule with no target names no destination at all.
			_env.log("Dial rule ignored: " + action + " needs a target (only a trunk "
				"rule may leave it empty, meaning prepend nothing)", true);
		}
		else if (parsed == pbx::DialActionType::PageZone && !pbx::isPageZoneExt(target))
		{
			_env.log("Dial rule ignored: page target " + target +
				" is not a paging zone (zones are 980-989)", true);
		}
		else if (parsed == pbx::DialActionType::ParkOrbit && !pbx::isParkOrbitExt(target))
		{
			_env.log("Dial rule ignored: park target " + target +
				" is not a park orbit for this build", true);
		}
		else if (parsed == pbx::DialActionType::Trunk && stripDigits < 0)
		{
			_env.log("Dial rule ignored: trunk stripDigits must not be negative for " + pattern, true);
		}
		else if (parsed == pbx::DialActionType::Trunk && pattern.back() != '*' &&
			static_cast<size_t>(stripDigits) > pattern.size())
		{
			// Non-prefix pattern: every dialed string matching it is exactly
			// pattern.size() long, so a strip count longer than that can never
			// succeed — reject now rather than storing a rule that always 404s
			// (applyTrunkTransform() re-checks against the ACTUAL dialed string at
			// match time, which is the only possible check for a prefix pattern).
			_env.log("Dial rule ignored: trunk stripDigits " + std::to_string(stripDigits) +
				" exceeds pattern \"" + pattern + "\"'s fixed length", true);
		}
		else
		{
			pbx::DialRule rule;
			rule.pattern = pattern;
			rule.action = parsed;
			rule.target = target;
			rule.stripDigits = (parsed == pbx::DialActionType::Trunk) ? stripDigits : 0;
			if (!_dialPlan.upsert(rule))
			{
				_env.log("Dial rule ignored (table full) for " + pattern, true);
			}
			else
			{
				_env.log("Dial rule " + pattern + " -> " +
					pbx::dialActionName(parsed) + " " + target +
					(parsed == pbx::DialActionType::Trunk
						? " (strip " + std::to_string(rule.stripDigits) + ")" : ""));
				persistDialPlan();
			}
		}
	}

	// Refresh dashboard snapshot immediately (mirrors setRingGroup).
	_onChanged(Table::DialRules);
}

std::vector<std::tuple<std::string, std::string, std::string, int>> PbxFeatureConfig::dialRulesSnapshot() const
{
	std::vector<std::tuple<std::string, std::string, std::string, int>> result;
	dialRulesSnapshotInto(result);
	return result;
}

void PbxFeatureConfig::dialRulesSnapshotInto(
	std::vector<std::tuple<std::string, std::string, std::string, int>>& out) const
{
	Refill<std::tuple<std::string, std::string, std::string, int>> rows(out);
	for (const auto& r : _dialPlan.rules())
	{
		auto& row = rows.next();
		std::get<0>(row).assign(r.pattern);
		std::get<1>(row).assign(pbx::dialActionName(r.action));
		std::get<2>(row).assign(r.target);
		std::get<3>(row) = r.stripDigits;
	}
}

// ── Directed / group call pickup (Issue #68) ──────────────────────────────────
// See PbxConfig.hpp's isGroupPickupCode/directedPickupTarget doc comment: pickup
// groups are ring-group membership, reused as-is.

std::vector<std::string> PbxFeatureConfig::pickupPeersOf(const std::string& ext) const
{
	std::vector<std::string> peers;
	for (const auto& [groupExt, group] : _ringGroups)
	{
		bool isMember = false;
		for (const auto& m : group.members)
		{
			if (m == ext) { isMember = true; break; }
		}
		if (!isMember) continue;

		for (const auto& m : group.members)
		{
			if (m == ext) continue;
			if (std::find(peers.begin(), peers.end(), m) == peers.end())
			{
				peers.push_back(m);
			}
		}
	}
	return peers;
}

// ── NVS persistence ────────────────────────────────────────────────────────
//
// All five helpers are no-ops on host (the in-memory maps/ring ARE the store) and
// gate their NVS access on ESP_PLATFORM. Each table is serialized as a single blob
// (one record per line; fields tab-separated) under one NVS key, so a mutation
// rewrites exactly one key — bounded size, low flash wear. Records are bounded by
// POCKETDIAL_MAX_CLIENTS / POCKETDIAL_MAX_PAGE_ZONES, so the blob can never grow
// without limit. The AOR charset (isValidAor) excludes tab/newline, so the
// delimiters are safe. Callers hold _mutex (except construction-time loads, which
// run single-threaded before any handler dispatches).

void PbxFeatureConfig::loadPbxConfig()
{
	if (_pbxConfigLoaded)
	{
		return;
	}
	_pbxConfigLoaded = true;
	nvswriter::start();   // #986: up before the first persistForwards(); idempotent, host no-op

#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) != ESP_OK)
	{
		return;
	}

	auto readBlob = [&](const char* key) -> std::string {
		size_t len = 0;
		if (nvs_get_str(h, key, nullptr, &len) != ESP_OK || len == 0)
		{
			return {};
		}
		std::string buf(len, '\0');
		if (nvs_get_str(h, key, buf.data(), &len) != ESP_OK)
		{
			return {};
		}
		if (!buf.empty() && buf.back() == '\0') buf.pop_back(); // drop NUL terminator
		return buf;
	};

	// Forwards: ext \t always \t busy \t noAnswer [\t noAnswerSeconds]. The 5th field
	// (#1009) is optional so a blob written before it existed loads with the default.
	for (const auto& rec : deserializeBlob(readBlob("forwards")))
	{
		if (rec.size() < 4 || rec[0].empty()) continue;
		if (_forwards.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS)) break;
		pbx::ForwardConfig cfg;
		cfg.always = rec[1];
		cfg.busy = rec[2];
		cfg.noAnswer = rec[3];
		if (rec.size() >= 5 && !rec[4].empty())
		{
			const int s = std::atoi(rec[4].c_str());
			if (pbx::isValidNoAnswerSeconds(s)) cfg.noAnswerSeconds = static_cast<uint8_t>(s);
		}
		if (!cfg.empty()) _forwards[rec[0]] = std::move(cfg);
	}

	// Voicemail-enabled (Issue #246): one extension per record, membership
	// list like the DND blob would be if DND were persisted — presence means
	// enabled, there is no third state.
	for (const auto& rec : deserializeBlob(readBlob("vmenabled")))
	{
		if (rec.empty() || rec[0].empty()) continue;
		if (_voicemailEnabled.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS)) break;
		_voicemailEnabled[rec[0]] = true;
	}

	// Ring groups: ext \t mode \t m1,m2,...
	for (const auto& rec : deserializeBlob(readBlob("groups")))
	{
		if (rec.size() < 3 || rec[0].empty()) continue;
		if (_ringGroups.size() >= static_cast<size_t>(POCKETDIAL_MAX_CLIENTS)) break;
		pbx::RingGroup g;
		g.mode = (rec[1] == "hunt") ? pbx::GroupMode::Hunt : pbx::GroupMode::RingAll;
		g.members = pbx::splitMembers(rec[2]);
		if (!g.members.empty()) _ringGroups[rec[0]] = std::move(g);
	}

	// Page zones: ext \t m1,m2,...
	for (const auto& rec : deserializeBlob(readBlob("pzones")))
	{
		if (rec.size() < 2 || rec[0].empty()) continue;
		if (_pageZones.size() >= static_cast<size_t>(POCKETDIAL_MAX_PAGE_ZONES)) break;
		pbx::PageZone z;
		z.members = pbx::splitZoneMembers(rec[1]);
		if (!z.members.empty()) _pageZones[rec[0]] = std::move(z);
	}

	// Dial plan (Issue #69): pattern \t action \t target [\t stripDigits], one
	// record per rule, in evaluation order. The 4th field (Issue #165's Trunk
	// action) is optional so a blob written before it existed still loads: a
	// record with exactly 3 fields gets stripDigits 0, same as any non-trunk
	// rule. DialPlan::upsert() enforces POCKETDIAL_MAX_DIAL_RULES on its own, so
	// a blob written by a build with a larger cap simply stops being applied at
	// this build's ceiling instead of overflowing it. Records that no longer
	// validate (an unknown action, a park target outside a shrunken
	// POCKETDIAL_PARK_SLOTS, or a strip count now impossible for its pattern)
	// are dropped rather than loaded.
	for (const auto& rec : deserializeBlob(readBlob("dplan")))
	{
		if (rec.size() < 3 || rec[0].empty() || rec[2].empty()) continue;
		pbx::DialRule rule;
		if (!pbx::parseDialAction(rec[1], rule.action)) continue;
		if (!pbx::isDialTokenSafe(rec[0]) || !pbx::isDialTokenSafe(rec[2])) continue;
		if (rule.action == pbx::DialActionType::PageZone && !pbx::isPageZoneExt(rec[2])) continue;
		if (rule.action == pbx::DialActionType::ParkOrbit && !pbx::isParkOrbitExt(rec[2])) continue;
		int stripDigits = 0;
		if (rule.action == pbx::DialActionType::Trunk && rec.size() >= 4 && !rec[3].empty())
		{
			stripDigits = std::atoi(rec[3].c_str());
		}
		if (rule.action == pbx::DialActionType::Trunk &&
			(stripDigits < 0 || (rec[0].back() != '*' && static_cast<size_t>(stripDigits) > rec[0].size())))
		{
			continue;
		}
		rule.pattern = rec[0];
		rule.target = rec[2];
		rule.stripDigits = (rule.action == pbx::DialActionType::Trunk) ? stripDigits : 0;
		if (!_dialPlan.upsert(rule)) break;   // table full at this build's cap
	}

	nvs_close(h);

	// Issue #166: its own key, read after the handle above is closed because
	// loadE911() opens its own (it is also callable on its own from a test).
	loadE911();
	// Issue #201: same story as loadE911() just above.
	loadSbcMode();
#if POCKETDIAL_MULTICAST_PAGING
	loadMulticastPaging();   // Issue #800, the same again
#endif
#endif
}

bool PbxFeatureConfig::clearForwardsLocked()
{
	_forwards.clear();
	bool ok = true;
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	// Erased, not rewritten empty: an erase does not depend on how a zero-length
	// value is stored, and an absent key is exactly the post-reset state.
	nvs_handle_t h;
	const esp_err_t oe = nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h);
	if (oe == ESP_OK)
	{
		const esp_err_t ee = nvs_erase_key(h, "forwards");
		ok = (ee == ESP_OK || ee == ESP_ERR_NVS_NOT_FOUND);
		if (nvs_commit(h) != ESP_OK) ok = false;
		nvs_close(h);
	}
	else
	{
		ok = (oe == ESP_ERR_NVS_NOT_FOUND);   // no namespace yet: nothing stored
	}
#endif
	_onChanged(Table::Forwards);
	return ok;
}

bool PbxFeatureConfig::clearE911Locked()
{
	_e911 = pbx::E911Config{};
	bool ok = true;
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	nvs_handle_t h;
	const esp_err_t oe = nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h);
	if (oe == ESP_OK)
	{
		const esp_err_t ee = nvs_erase_key(h, "e911");
		ok = (ee == ESP_OK || ee == ESP_ERR_NVS_NOT_FOUND);
		if (nvs_commit(h) != ESP_OK) ok = false;
		nvs_close(h);
	}
	else
	{
		ok = (oe == ESP_ERR_NVS_NOT_FOUND);
	}
#endif
	return ok;
}

void PbxFeatureConfig::persistForwards()
{
	// #986 slice 2: serialise only. The table goes into the NVS writer's static
	// staging slot and nvs_set_str + nvs_commit run on the nvs_writer task, so
	// *72/*73 (and the HTTP setter, which funnels through setForwardLocked too) no
	// longer hold _mutex across a flash write. Caller holds _mutex.
	// ext \t always \t busy \t noAnswer [\t noAnswerSeconds] \n, as loadPbxConfig()
	// reads it. The 5th field (#1009) is written only when set, so an unset table
	// is byte-identical to the older format. A table that does not fit the slot is
	// refused, never truncated; the in-RAM table is right either way. A refusal for
	// a running factory reset is silent.
	const nvswriter::StageResult r = nvswriter::stage(nvswriter::Key::Forwards,
		[this](nvswriter::BlobWriter& w) {
			for (const auto& [ext, cfg] : _forwards)
			{
				w.str(ext); w.ch('\t');
				w.str(cfg.always); w.ch('\t');
				w.str(cfg.busy); w.ch('\t');
				w.str(cfg.noAnswer);
				if (cfg.noAnswerSeconds != 0) { w.ch('\t'); w.uint(cfg.noAnswerSeconds); }
				w.ch('\n');
			}
		});
	if (r == nvswriter::StageResult::TooBig)
	{
		_env.log("Forward table too large to persist (refused, not truncated)", true);
	}
	else if (r == nvswriter::StageResult::NotRunning)
	{
		_env.log("NVS writer is not running, forward table not persisted", true);
	}
}

void PbxFeatureConfig::persistVoicemail()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	std::string blob;
	for (const auto& [ext, enabled] : _voicemailEnabled)
	{
		if (!enabled) continue;
		blob += ext; blob += '\n';
	}
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) != ESP_OK)
	{
		_env.log("Voicemail persist: nvs_open failed", true);
		return;
	}
	if (nvs_set_str(h, "vmenabled", blob.c_str()) != ESP_OK ||
		nvs_commit(h) != ESP_OK)
	{
		_env.log("Voicemail persist: nvs write/commit failed", true);
	}
	nvs_close(h);
#endif
}

bool PbxFeatureConfig::persistRingGroups()
{
	bool ok = true;
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	std::string blob;
	for (const auto& [ext, g] : _ringGroups)
	{
		blob += ext; blob += '\t';
		blob += (g.mode == pbx::GroupMode::Hunt ? "hunt" : "ringall"); blob += '\t';
		blob += pbx::joinMembers(g.members); blob += '\n';
	}
	nvs_handle_t h;
	ok = nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK;
	if (ok)
	{
		ok = nvs_set_str(h, "groups", blob.c_str()) == ESP_OK && nvs_commit(h) == ESP_OK;
		nvs_close(h);
	}
#endif
	return ok;
}

void PbxFeatureConfig::setE911Config(const std::string& exts, const std::string& callback,
	const std::string& location)
{
	// Issue #166. Note what this does NOT do: it never refuses. Every other
	// setter in this file logs-and-drops bad input, but this one governs what
	// happens when somebody dials 911, and a rejected config would leave the
	// previous one silently in place. Anything unusable is dropped field by
	// field and whatever remains is kept.
	std::vector<std::string> list = pbx::splitMembers(exts);
	if (list.size() > pbx::kMaxE911NotifyExts)
	{
		_env.log("E911 notify list truncated to " +
			std::to_string(pbx::kMaxE911NotifyExts) + " extensions", true);
		list.resize(pbx::kMaxE911NotifyExts);
	}
	_e911.notifyExts = std::move(list);

	// Field-level validation only: a control character would corrupt the
	// tab/newline delimited NVS blob on the next load, so such a field is
	// dropped rather than persisted.
	_e911.callback = pbx::isDialTokenSafe(callback) ? callback : std::string();
	_e911.location = location;
	for (char c : _e911.location)
	{
		if (c == '\t' || c == '\n' || c == '\r')
		{
			_e911.location.clear();
			_env.log("E911 location dropped: contains a control character", true);
			break;
		}
	}

	_env.log("E911 notify = [" + pbx::joinMembers(_e911.notifyExts) + "] callback=" +
		(_e911.callback.empty() ? "(none)" : _e911.callback));
	(void)persistE911();
}

bool PbxFeatureConfig::persistE911()
{
	bool ok = true;
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	std::string blob;
	blob += pbx::joinMembers(_e911.notifyExts); blob += '\n';
	blob += _e911.callback;                     blob += '\n';
	blob += _e911.location;                     blob += '\n';
	nvs_handle_t h;
	ok = nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK;
	if (ok)
	{
		ok = nvs_set_str(h, "e911", blob.c_str()) == ESP_OK && nvs_commit(h) == ESP_OK;
		nvs_close(h);
	}
#endif
	return ok;
}

bool PbxFeatureConfig::forgetExtensionLocked(const std::string& extension)
{
	const bool again = _forgetUnsaved;
	bool ok = true;
	const auto drop = [&extension](std::vector<std::string>& list) {
		const auto gone = std::remove(list.begin(), list.end(), extension);
		const bool found = gone != list.end();
		list.erase(gone, list.end());
		return found;
	};
	if (drop(_e911.notifyExts) || again)
	{
		_env.log("E911 notify = [" + pbx::joinMembers(_e911.notifyExts) + "] after removing extension " + extension);
		ok = persistE911();
	}
	bool changed = again;
	for (auto it = _ringGroups.begin(); it != _ringGroups.end();)
	{
		changed = drop(it->second.members) || changed;
		if (it->second.members.empty()) it = _ringGroups.erase(it);
		else ++it;
	}
	if (changed)
	{
		_env.log("Extension " + extension + " was taken out of its ring groups");
		ok = persistRingGroups() && ok;
		_onChanged(Table::RingGroups);
	}
	_forgetUnsaved = !ok;
	return ok;
}

void PbxFeatureConfig::loadE911()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READONLY, &h) != ESP_OK)
	{
		return;
	}
	size_t len = 0;
	if (nvs_get_str(h, "e911", nullptr, &len) == ESP_OK && len > 0 && len < 1024)
	{
		std::string blob(len, '\0');
		if (nvs_get_str(h, "e911", &blob[0], &len) == ESP_OK)
		{
			// Three lines: exts, callback, location. A short/absent blob leaves
			// the remaining fields at their defaults rather than failing.
			std::string fields[3];
			size_t start = 0;
			for (int i = 0; i < 3 && start < blob.size(); ++i)
			{
				const size_t nl = blob.find('\n', start);
				fields[i] = blob.substr(start, (nl == std::string::npos) ? std::string::npos : nl - start);
				if (nl == std::string::npos) break;
				start = nl + 1;
			}
			_e911.notifyExts = pbx::splitMembers(fields[0]);
			if (_e911.notifyExts.size() > pbx::kMaxE911NotifyExts)
			{
				_e911.notifyExts.resize(pbx::kMaxE911NotifyExts);
			}
			_e911.callback = fields[1];
			_e911.location = fields[2];
		}
	}
	nvs_close(h);
#endif
}

void PbxFeatureConfig::persistPageZones()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	std::string blob;
	for (const auto& [ext, z] : _pageZones)
	{
		blob += ext; blob += '\t';
		blob += pbx::joinMembers(z.members); blob += '\n';
	}
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK)
	{
		nvs_set_str(h, "pzones", blob.c_str());
		nvs_commit(h);
		nvs_close(h);
	}
#endif
}

// ── SBC mode (Issue #201) ────────────────────────────────────────────────────

void PbxFeatureConfig::setSbcMode(bool enabled, size_t route)
{
	_sbcEnabled = enabled;
	_sbcRoute = route;
	_env.log(std::string("SBC mode ") + (enabled ? "enabled" : "disabled") +
		", route slot " + std::to_string(route));
	persistSbcMode();
	// No _onChanged() call: unlike DND/forwards/ring-groups/page-zones/dial-
	// rules, SBC mode isn't mirrored into the dashboard snapshot (it changes
	// rarely and isn't on the polling-frequency /api/status payload) -- the
	// HTTP layer reads it straight through RequestsHandler under _mutex,
	// exactly like the Telephony-API credential slots.
}

void PbxFeatureConfig::persistSbcMode()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	std::string blob;
	blob += (_sbcEnabled ? "1" : "0"); blob += '\n';
	blob += std::to_string(_sbcRoute); blob += '\n';
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK)
	{
		nvs_set_str(h, "sbcmode", blob.c_str());
		nvs_commit(h);
		nvs_close(h);
	}
#endif
}

void PbxFeatureConfig::loadSbcMode()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READONLY, &h) != ESP_OK)
	{
		return;
	}
	size_t len = 0;
	if (nvs_get_str(h, "sbcmode", nullptr, &len) == ESP_OK && len > 0 && len < 64)
	{
		std::string blob(len, '\0');
		if (nvs_get_str(h, "sbcmode", &blob[0], &len) == ESP_OK)
		{
			// Two lines: enabled, route. A short/absent blob leaves the
			// remaining field at its default rather than failing (loadE911's
			// pattern).
			std::string fields[2];
			size_t start = 0;
			for (int i = 0; i < 2 && start < blob.size(); ++i)
			{
				const size_t nl = blob.find('\n', start);
				fields[i] = blob.substr(start, (nl == std::string::npos) ? std::string::npos : nl - start);
				if (nl == std::string::npos) break;
				start = nl + 1;
			}
			_sbcEnabled = (fields[0] == "1");
			if (!fields[1].empty())
			{
				const long parsed = std::atol(fields[1].c_str());
				if (parsed >= 0) _sbcRoute = static_cast<size_t>(parsed);
			}
		}
	}
	nvs_close(h);
#endif
}

#if POCKETDIAL_MULTICAST_PAGING
// ── Multicast paging (Issue #800) ────────────────────────────────────────────

void PbxFeatureConfig::setMulticastPaging(const pbx::MulticastPagingConfig& cfg)
{
	_mcastPaging = cfg;
	char group[16];
	pbx::formatIpv4(cfg.group, group);
	_env.log(std::string("Multicast paging ") + (cfg.enabled ? "enabled" : "disabled") +
		", group " + group + ":" + std::to_string(cfg.port));
	persistMulticastPaging();
	// No _onChanged(): not mirrored into the dashboard snapshot, as SBC mode.
}

void PbxFeatureConfig::persistMulticastPaging()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	// Three lines: enabled, group (host order, decimal), port.
	std::string blob;
	blob += (_mcastPaging.enabled ? "1" : "0"); blob += '\n';
	blob += std::to_string(_mcastPaging.group); blob += '\n';
	blob += std::to_string(_mcastPaging.port); blob += '\n';
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK)
	{
		nvs_set_str(h, "mcastpage", blob.c_str());
		nvs_commit(h);
		nvs_close(h);
	}
#endif
}

void PbxFeatureConfig::loadMulticastPaging()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READONLY, &h) != ESP_OK)
	{
		return;
	}
	size_t len = 0;
	if (nvs_get_str(h, "mcastpage", nullptr, &len) == ESP_OK && len > 0 && len < 64)
	{
		std::string blob(len, '\0');
		if (nvs_get_str(h, "mcastpage", &blob[0], &len) == ESP_OK)
		{
			std::string fields[3];
			size_t start = 0;
			for (int i = 0; i < 3 && start < blob.size(); ++i)
			{
				const size_t nl = blob.find('\n', start);
				fields[i] = blob.substr(start, (nl == std::string::npos) ? std::string::npos : nl - start);
				if (nl == std::string::npos) break;
				start = nl + 1;
			}
			// A field that does not parse, or a group/port the PUT would refuse,
			// keeps its default rather than paging somewhere nobody configured.
			pbx::MulticastPagingConfig cfg;
			cfg.enabled = (fields[0] == "1");
			const unsigned long long group = std::strtoull(fields[1].c_str(), nullptr, 10);
			const unsigned long port = std::strtoul(fields[2].c_str(), nullptr, 10);
			if (group <= 0xFFFFFFFFull && pbx::isUsableMulticastGroup(static_cast<uint32_t>(group)))
			{
				cfg.group = static_cast<uint32_t>(group);
			}
			if (port >= 1 && port <= 65535)
			{
				cfg.port = static_cast<uint16_t>(port);
			}
			_mcastPaging = cfg;
		}
	}
	nvs_close(h);
#endif
}
#endif

void PbxFeatureConfig::persistDialPlan()
{
#if defined(ESP_PLATFORM) || defined(ESP32) || defined(ARDUINO)
	// Order matters here in a way it does not for the maps above: the blob is
	// written (and replayed) in table order, because that IS the evaluation order.
	std::string blob;
	for (const auto& r : _dialPlan.rules())
	{
		blob += r.pattern; blob += '\t';
		blob += pbx::dialActionName(r.action); blob += '\t';
		blob += r.target; blob += '\t';
		blob += std::to_string(r.stripDigits); blob += '\n';
	}
	nvs_handle_t h;
	if (nvs_open(pbxpersist::kNvsNamespace, NVS_READWRITE, &h) == ESP_OK)
	{
		nvs_set_str(h, "dplan", blob.c_str());
		nvs_commit(h);
		nvs_close(h);
	}
#endif
}
