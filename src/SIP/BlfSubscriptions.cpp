#include "BlfSubscriptions.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>

#include "IDGen.hpp"
#include "Session.hpp"
#include "SipClient.hpp"
#include "ServiceExtensions.hpp"   // Issue #202: the engine-owned pseudo-AOR table
#include "SipHeaderUtil.hpp"
#include "SipMessageTypes.h"
#include "SipWireUtil.hpp"

namespace
{
#if POCKETDIAL_MWI
	constexpr const char* kAllowEvents = "dialog, message-summary";
#else
	constexpr const char* kAllowEvents = "dialog";
#endif
}

std::string BlfSubscriptions::parseEventPackage(std::string_view eventHeader)
{
	// Takes the already-parsed Event header line (SipMessage::getEvent), rather
	// than re-serialising the whole message and running a second, weaker header
	// scan over it — the old scanner also matched any line named "o", which is
	// the SDP origin line's name too.
	std::string pkg = siphdr::stripHeaderName(eventHeader);
	size_t semi = pkg.find(';');            // drop ;id=... and friends
	if (semi != std::string::npos) pkg.erase(semi);
	size_t e = pkg.find_last_not_of(" \t\r\n");
	if (e == std::string::npos) return "";
	pkg.erase(e + 1);
	return pkg;
}

std::string BlfSubscriptions::buildDialogInfoXml(const std::string& entity, unsigned version,
	const std::string& dialogId, const std::string& state, const std::string& direction)
{
	// Minimal RFC 4235 document, always state="full": each NOTIFY carries the
	// complete (zero-or-one element) dialog set, so watchers never need to merge
	// partials. An empty `state` omits the <dialog> element — the canonical
	// "idle lamp" body that Yealink/Grandstream BLF keys expect.
	std::ostringstream xml;
	xml << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n"
	    << "<dialog-info xmlns=\"urn:ietf:params:xml:ns:dialog-info\" version=\""
	    << version << "\" state=\"full\" entity=\"" << entity << "\">\r\n";
	if (!state.empty())
	{
		xml << "<dialog id=\"" << dialogId << "\"";
		if (!direction.empty()) xml << " direction=\"" << direction << "\"";
		xml << "><state>" << state << "</state></dialog>\r\n";
	}
	xml << "</dialog-info>\r\n";
	return xml.str();
}

std::string BlfSubscriptions::computeDialogState(const std::string& targetAor,
	std::string& outDirection, std::string& outDialogId) const
{
	std::string best;
	auto rank = [](const std::string& s) -> int {
		if (s == "confirmed") return 3;
		if (s == "early")     return 2;
		if (s == "trying")    return 1;
		return 0;
	};
	_env.forEachSessionInvolving(targetAor,
		[&](const std::string& callID, const Session& session, PbxEnv::DialogRole role)
	{
		const bool isSrc  = (role == PbxEnv::DialogRole::Caller);
		const bool isDest = !isSrc;

		std::string state, dir;
		switch (session.getState())
		{
			case Session::State::Invited:
				state = isDest ? "early" : "trying";
				dir   = isDest ? "recipient" : "initiator";
				break;
			case Session::State::Connected:
			case Session::State::Held:
				// RFC 4235 §4: a held call is an established dialog; state stays
				// "confirmed" so the watcher's BLF lamp remains lit (#53).
				state = "confirmed";
				dir   = isSrc ? "initiator" : "recipient";
				break;
			default:
				return;
		}
		if (rank(state) > rank(best))
		{
			best = state;
			outDirection = dir;
			outDialogId  = callID;
		}
	});
	if (best.empty()) { outDirection.clear(); outDialogId.clear(); }
	return best;
}

std::shared_ptr<SipMessage> BlfSubscriptions::buildDialogNotify(DialogSubscription& sub,
	const std::string& state, const std::string& direction, const std::string& dialogId,
	bool terminated, const char* termReason, bool deferrable)
{
	const std::string& activeIp = _env.localIp();
	const std::string srcIpPort = activeIp + ":" + std::to_string(_env.serverPort());
	const std::string destIpPort = sipwire::addrToIpPort(sub.addr);
	const std::string branch = "z9hG4bK" + IDGen::GenerateID(12);

	std::string body;
	const char* event = "dialog";
	const char* contentType = "application/dialog-info+xml";
#if POCKETDIAL_MWI
	if (sub.mwi)
	{
		// RFC 3842 §5.2 simple-message-summary. Fixed form, bounded buffer:
		// ext <= 32 (MwiBox::ext) and an IPv4 literal fit with room to spare.
		unsigned newMsgs = 0, oldMsgs = 0;
		if (const MwiBox* box = mwiBox(sub.targetAor, false))
		{
			newMsgs = box->newMsgs;
			oldMsgs = box->oldMsgs;
		}
		char buf[192] = {};
		const int n = std::snprintf(buf, sizeof(buf),
			"Messages-Waiting: %s\r\nMessage-Account: sip:%s@%s\r\nVoice-Message: %u/%u (0/0)\r\n",
			newMsgs ? "yes" : "no", sub.targetAor.c_str(), activeIp.c_str(), newMsgs, oldMsgs);
		// Never send a truncated summary. Unreachable at these bounds; a null
		// NOTIFY is what every caller already treats as "retry next pass".
		if (n < 0 || static_cast<size_t>(n) >= sizeof(buf))
		{
			_env.log("MWI: summary body for " + sub.targetAor + " does not fit, NOTIFY skipped", true);
			return nullptr;
		}
		body = buf;
		event = "message-summary";
		contentType = "application/simple-message-summary";
	}
	else
#endif
	{
		std::string entity = "sip:" + sub.targetAor + "@" + srcIpPort;
		body = buildDialogInfoXml(entity, sub.version, dialogId, state, direction);
	}

	int remaining = 0;
	if (!terminated)
	{
		auto now = std::chrono::steady_clock::now();
		remaining = static_cast<int>(std::chrono::duration_cast<std::chrono::seconds>(
			sub.deadline - now).count());
		if (remaining < 0) remaining = 0;
	}
	std::string subState = terminated
		? ("terminated;reason=" + std::string(termReason))
		: ("active;expires=" + std::to_string(remaining));

	// NOTIFY runs inside the subscription dialog: our To-tag becomes the From,
	// the watcher's From becomes the To (RFC 6665 §4.4.1 — roles swap).
	// subTo / watcherFrom hold FULL header lines ("To: <sip:...>;tag=x"), so the
	// value has to be unwrapped before it is re-stamped under the swapped name.
	// Uses the shared, guarded helper rather than a local "cut at the first colon"
	// lambda, which would mangle any value that is not prefixed with its name.
	std::ostringstream ss;
	ss << "NOTIFY sip:" << destIpPort << " SIP/2.0\r\n"
	   << "Via: SIP/2.0/UDP " << srcIpPort << ";branch=" << branch << "\r\n"
	   << "From: " << siphdr::stripHeaderName(sub.subTo) << "\r\n"
	   << "To: " << siphdr::stripHeaderName(sub.watcherFrom) << "\r\n"
	   << "Call-ID: " << sub.callId << "\r\n"
	   << "CSeq: " << sub.cseq++ << " NOTIFY\r\n"
	   << "Max-Forwards: 70\r\n"
	   << "Event: " << event << "\r\n"
	   << "Subscription-State: " << subState << "\r\n"
	   << "Contact: <sip:" << sub.targetAor << "@" << srcIpPort << ">\r\n"
	   << "User-Agent: pocket-dial\r\n"
	   << "Content-Type: " << contentType << "\r\n"
	   << "Content-Length: " << body.size() << "\r\n\r\n"
	   << body;

	// #1151: refresh() and sweepExpired() can fan out to every watcher and send again
	// on a later pass; an INVITE cannot wait. So those stop short of the reserved slots.
	if (deferrable) return _env.deferrableMessageFromPool(ss.str(), sub.addr);
	return _env.messageFromPool(ss.str(), sub.addr);
}

void BlfSubscriptions::onSubscribe(const std::shared_ptr<SipMessage>& data)
{
	// 1. Event-package gate: RFC 4235 "dialog", plus RFC 3842 "message-summary"
	// when MWI is built in.
	std::string pkg = parseEventPackage(data->getEvent());
	const bool isMwi = POCKETDIAL_MWI && pkg == "message-summary";
	if (pkg != "dialog" && !isMwi)
	{
		auto resp = _env.messageFromPool(data->toString(), data->getSource());
		if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
		resp->setHeader(SipMessageTypes::BAD_EVENT);
		resp->clearBody();
		resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
		resp->addHeader("Allow-Events", kAllowEvents);
		_env.enqueue(data->getSource(), std::move(resp));
		return;
	}

	// 2. Watched-target validation.
	std::string target(data->getToNumber());
	if (!_env.validAor(target))
	{
		auto resp = _env.messageFromPool(data->toString(), data->getSource());
		if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
		resp->setHeader(SipMessageTypes::BAD_REQUEST);
		resp->clearBody();
		resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
		_env.enqueue(data->getSource(), std::move(resp));
		return;
	}

	// Issue #202: a SERVICE extension is not a watchable endpoint. The charset
	// gate above admits it — isValidAor accepts letters, and this machine never
	// required the watched target to be REGISTERed (an unknown extension is
	// legitimately subscribable; that is how a BLF key survives the watched phone
	// rebooting). So without this, a phone could put `pbx` or `moh` on a busy-lamp
	// key and get a subscription that reports dialog state for an identity the
	// ENGINE originates calls as — the register beep and the hold-music preview
	// would light somebody's BLF lamp.
	//
	// 404, not 403: "there is no such endpoint to watch" is the accurate answer,
	// and it is what a phone's BLF implementation knows how to stop retrying.
	if (pbx::isServiceName(target))
	{
		auto resp = _env.messageFromPool(data->toString(), data->getSource());
		if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
		resp->setHeader(SipMessageTypes::NOT_FOUND);
		resp->clearBody();
		resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
		_env.enqueue(data->getSource(), std::move(resp));
		_env.log("SUBSCRIBE refused: \"" + target + "\" is a reserved service extension", true);
		return;
	}

	const int expires = _env.requestedExpires(data);
	// Subscriptions are keyed by the bare Call-ID value (getCallID() hands back
	// the whole header line). Same guarded helper as everywhere else.
	const std::string callId = siphdr::stripHeaderName(data->getCallID());

	// 3. Refresh / unsubscribe: match an existing subscription by Call-ID AND
	// package -- a SUBSCRIBE for the other package reusing the Call-ID is a
	// different subscription, never a way into this one.
	DialogSubscription* sub = nullptr;
	for (auto& s : _subscriptions)
	{
		if (s.used && s.callId == callId && s.mwi == isMwi) { sub = &s; break; }
	}
	// In-dialog: both tags match the dialog the 202 created (RFC 6665 §4.1.2.1).
	const std::string toTag = siphdr::tagOf(data->getTo());
	const bool inDialog = sub && !toTag.empty() && toTag == siphdr::tagOf(sub->subTo)
		&& siphdr::tagOf(data->getFrom()) == siphdr::tagOf(sub->watcherFrom);

	// MWI: a mailbox's counts belong to its owner. Only a phone registered as
	// that extension, from this source IP, may start watching it -- 403
	// otherwise. An in-dialog refresh/unsubscribe was authorised when the
	// dialog was created, so it is honoured from wherever the phone is now
	// (DHCP renewal, roaming) and moves the NOTIFY address with it.
	if (isMwi && !inDialog)
	{
		auto owner = _env.findRegistered(target);
		if (data->getFromNumber() != target || !owner
			|| owner->getAddress().sin_addr.s_addr != data->getSource().sin_addr.s_addr)
		{
			auto resp = _env.messageFromPool(data->toString(), data->getSource());
			if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
			resp->setHeader("SIP/2.0 403 Forbidden");
			resp->clearBody();
			resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
			_env.enqueue(data->getSource(), std::move(resp));
			_env.log("MWI: SUBSCRIBE to mailbox " + target + " refused for "
				+ std::string(data->getFromNumber()), true);
			return;
		}
	}

	if (sub == nullptr && expires > 0)
	{
		for (auto& s : _subscriptions)
		{
			if (!s.used) { sub = &s; break; }
		}
		if (sub == nullptr)
		{
			auto resp = _env.messageFromPool(data->toString(), data->getSource());
			if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
			resp->setHeader("SIP/2.0 503 Service Unavailable");
			resp->clearBody();
			resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
			_env.enqueue(data->getSource(), std::move(resp));
			_env.log("BLF: subscription pool exhausted, 503 to watcher of " + target, true);
			return;
		}
		*sub = DialogSubscription{};
		sub->used        = true;
		sub->callId      = callId;
		sub->watcherFrom = std::string(data->getFrom());
		sub->subTo       = std::string(data->getTo()) + ";tag=" + IDGen::GenerateID(9);
		sub->targetAor   = target;
		sub->mwi         = isMwi;
		_env.log("BLF: new subscription, watcher " + std::string(data->getFromNumber())
			+ " -> target " + target);
	}

	// 4. 202 Accepted (RFC 6665 §4.2.1).
	{
		auto resp = _env.messageFromPool(data->toString(), data->getSource());
		if (!resp) return;   // pool exhausted: drop, peer retransmits (#101A)
		resp->setHeader(SipMessageTypes::ACCEPTED);
		resp->clearBody();
		resp->setVia(sipwire::viaWithReceived(data->getVia(), data->getSource()));
		if (sub) resp->setTo(sub->subTo);
		else     resp->setTo(std::string(data->getTo()) + ";tag=" + IDGen::GenerateID(9));
		resp->setContact(_env.contactFor(target));
		resp->addHeader("Expires", std::to_string(expires));
		_env.enqueue(data->getSource(), std::move(resp));
	}

	if (sub == nullptr) return;

	sub->addr       = data->getSource();
	sub->expiresSec = expires;
	sub->deadline   = std::chrono::steady_clock::now() + std::chrono::seconds(expires);

	// 5. Immediate NOTIFY (RFC 6665 §4.2.1.4).
	std::string state, dir, dialogId;
	const std::string token = computeToken(*sub, state, dir, dialogId);
	const bool terminating = (expires == 0);
	// Not deferrable (#1151): it is one message per inbound SUBSCRIBE, not a fan-out,
	// and nothing sends it later -- an unsubscribe frees the slot below, and refresh()
	// skips a renewal whose state has not changed.
	auto notify = buildDialogNotify(*sub, state, dir, dialogId, terminating, "noresource", false);
	// Same reasoning as refresh(): only bank lastState if the NOTIFY was actually
	// built, so a pool refusal leaves it empty and the next refresh() retries
	// rather than treating this state as already delivered (#101A). The
	// `terminating` teardown below still runs either way.
	if (notify)
	{
		_env.enqueue(sub->addr, std::move(notify));
		sub->lastState = token;
		sub->version++;
	}

	if (terminating)
	{
		_env.log("BLF: unsubscribe, watcher of " + target + " released");
		*sub = DialogSubscription{};
	}
}

void BlfSubscriptions::refresh()
{
	for (auto& sub : _subscriptions)
	{
		if (!sub.used) continue;
		std::string state, dir, dialogId;
		const std::string token = computeToken(sub, state, dir, dialogId);
		if (token == sub.lastState) continue;
		auto notify = buildDialogNotify(sub, state, dir, dialogId, false, "", true);
		// Do NOT record lastState if the pool refused: the token is what suppresses
		// re-notifying, so banking a state we never sent would leave this watcher's
		// lamp stale until the target's state changes AGAIN. Leaving it untouched
		// means the next refresh() retries this NOTIFY (#101A).
		if (!notify) continue;
		_env.enqueue(sub.addr, std::move(notify));
		sub.lastState = token;
		sub.version++;
	}
}

void BlfSubscriptions::sweepExpired()
{
	auto now = std::chrono::steady_clock::now();
	for (auto& sub : _subscriptions)
	{
		if (!sub.used || now < sub.deadline) continue;
		std::string state, dir, dialogId;
		computeToken(sub, state, dir, dialogId);
		auto notify = buildDialogNotify(sub, state, dir, dialogId, true, "timeout", true);
		if (!notify)
		{
			// Keep the slot one more sweep rather than wiping it after silently
			// dropping the terminal NOTIFY: without it the watcher never learns the
			// subscription ended and its lamp stays frozen until it re-SUBSCRIBEs.
			// The deadline has already passed, so the next sweep retries (#101A).
			continue;
		}
		_env.enqueue(sub.addr, std::move(notify));
		_env.log("BLF: subscription to " + sub.targetAor + " expired");
		sub = DialogSubscription{};
	}
}

std::string BlfSubscriptions::computeToken(const DialogSubscription& sub,
	std::string& outState, std::string& outDirection, std::string& outDialogId)
{
#if POCKETDIAL_MWI
	if (sub.mwi)
	{
		const MwiBox* box = mwiBox(sub.targetAor, false);
		return box ? std::to_string(box->newMsgs) + "/" + std::to_string(box->oldMsgs) : "0/0";
	}
#endif
	outState = computeDialogState(sub.targetAor, outDirection, outDialogId);
	return outState + "|" + outDirection + "|" + outDialogId;
}

#if POCKETDIAL_MWI
BlfSubscriptions::MwiBox* BlfSubscriptions::mwiBox(std::string_view ext, bool create)
{
	if (ext.empty() || ext.size() >= sizeof(MwiBox::ext)) return nullptr;
	MwiBox* spare = nullptr;
	for (auto& b : _mwiBoxes)
	{
		if (ext == b.ext) return &b;
		// A free box, or one whose counts are both zero, holds nothing worth keeping
		// -- unless its boot count is still on its way (#756): that request lives here.
		if (!spare && b.newMsgs == 0 && b.oldMsgs == 0 && !b.seedPending) spare = &b;
	}
	if (!create) return nullptr;
	if (!spare)
	{
		_env.log("MWI: mailbox table full, counts for " + std::string(ext) + " not kept", true);
		return nullptr;
	}
	*spare = MwiBox{};
	std::memcpy(spare->ext, ext.data(), ext.size());
	return spare;
}

void BlfSubscriptions::mwiDeposit(std::string_view ext)
{
	if (MwiBox* b = mwiBox(ext, true); b && b->newMsgs < UINT16_MAX) b->newMsgs++;
}

void BlfSubscriptions::mwiListened(std::string_view ext, size_t listed)
{
	if (MwiBox* b = mwiBox(ext, listed > 0))
	{
		b->seedPending = false;   // the listing is the truth; a boot count would be older (#756)
		b->newMsgs = 0;
		b->oldMsgs = static_cast<uint16_t>(listed < UINT16_MAX ? listed : UINT16_MAX);
	}
}

void BlfSubscriptions::mwiDeleted(std::string_view ext)
{
	if (MwiBox* b = mwiBox(ext, false); b && b->oldMsgs > 0) b->oldMsgs--;
}

// #756 boot seed. See the header for the three-step contract.
void BlfSubscriptions::mwiSeedRequest(std::string_view ext)
{
	if (MwiBox* b = mwiBox(ext, true)) b->seedPending = true;
}

std::string_view BlfSubscriptions::mwiSeedNext() const
{
	for (const auto& b : _mwiBoxes)
	{
		if (b.seedPending) return b.ext;
	}
	return {};
}

void BlfSubscriptions::mwiSeedApply(std::string_view ext, size_t stored)
{
	MwiBox* b = mwiBox(ext, false);
	if (b == nullptr || !b->seedPending) return;   // a 796 listing answered it first
	b->seedPending = false;
	const uint16_t n = static_cast<uint16_t>(stored < UINT16_MAX ? stored : UINT16_MAX);
	// max(), not +: a deposit that landed while the count was on its way is either
	// already one of `stored` (the card write beat the count) or not yet written;
	// adding would double count the first case, and a count must never go down.
	if (n <= b->newMsgs) return;
	b->newMsgs = n;
	_env.log("MWI: mailbox " + std::string(ext) + " holds " + std::to_string(n)
		+ " message(s) on the SD card, counted as new until 796 is dialed");
}
#endif
