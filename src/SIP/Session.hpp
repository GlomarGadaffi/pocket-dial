#ifndef SESSION_HPP
#define SESSION_HPP

// Session.hpp: Issue #28 resolved.
#include <cstdint>
#include <memory>
#include <chrono>
#include <string_view>
#include <vector>

class SipMessage;
#include "SipClient.hpp"
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
#include "BenchProbe.hpp"   // #384 H1: setEmergency() shuts the bench probe's gate
#endif

class Session
{
public:

	enum class State : uint8_t
	{
		Invited,
		Busy,
		Unavailable,
		Cancel,
		Bye,
		Connected,
		// Mid-dialog hold (re-INVITE with a=sendonly/recvonly/inactive). Resuming
		// (Held -> Connected) preserves _startTime so CDR talk time spans the hold.
		Held,
	};

	// How the call ended (#690). Kept apart from State so an outcome does not
	// overwrite the dialog state it ended in. Written once; a later write is
	// ignored. Slice 1: State still carries Busy/Unavailable/Cancel/Bye and
	// every reader still reads State; the readers move in the next slice.
	enum class Disposition : uint8_t
	{
		None,
		Busy,
		Unavailable,
		Cancel,
		Bye,
	};


	Session();
	Session(std::string callID, std::shared_ptr<SipClient> src);

	void reset(std::string callID, std::shared_ptr<SipClient> src);

	void setState(State state);
	void setDest(std::shared_ptr<SipClient> dest);

	const std::string& getCallID() const;
	std::shared_ptr<SipClient> getSrc() const;
	std::shared_ptr<SipClient> getDest() const;
	State getState() const;
	Disposition getDisposition() const { return _disposition; }
	// First outcome wins. None never overwrites and nothing overwrites a recorded one.
	void setDisposition(Disposition d)
	{
		if (_disposition == Disposition::None) _disposition = d;
	}
	std::chrono::steady_clock::time_point getStartTime() const;

	// The To-tag this UAS generated for the dialog. RFC 3261: the tag is created
	// once (on the first dialog-establishing response, our 180 Ringing) and MUST be
	// reused unchanged on the 200 OK. A fresh tag on the 200 makes it a different
	// dialog, which Yealink-class phones never reconcile — they keep ringing.
	const std::string& getLocalTag() const { return _localTag; }
	void setLocalTag(const std::string& tag) { _localTag = tag; }

	// Broadcast / Forking helpers
	bool isBroadcast() const { return _isBroadcast; }
	void setBroadcast(bool val) { _isBroadcast = val; }

	// True only for sessions bridged to the WAN media anchor (TelephonyAnchorClient
	// or LoopbackAnchorClient — ported from drawbridge, Stage B of the
	// TelephonyAnchorClient port). The anchor CallEvent callback and CANCEL/BYE
	// teardown branches MUST match on this — not on "dest is a non-pool client",
	// which is also true of the 777 echo, 440 tone, and 999/ring-group virtual
	// sessions and would make anchor teardown hit whichever virtual session
	// happened to be first in the map.
	bool isAnchor() const { return _isAnchor; }
	void setAnchor(bool val) { _isAnchor = val; }

	// True only for a session answered locally as voicemail (Issue #246,
	// answerVoicemailDeposit()) -- same reasoning as isAnchor() above: onBye()/
	// onCancel() must match on this, not on "dest is a non-pool client" or on
	// the dest's name, which is exactly the trap this class comment already
	// warns about for the OTHER locally-terminated legs (777/440/888/anchor).
	// Without this flag a voicemail leg's BYE falls through onBye()'s generic
	// two-real-phone path, which RELAYS the BYE toward the mailbox owner's own
	// extension instead of the server answering it directly -- the caller who
	// left the message never gets their 200 OK.
	bool isVoicemail() const { return _isVoicemail; }
	void setVoicemail(bool val) { _isVoicemail = val; }

	// True for a call answered as the 440 tone (#1003, onMediaInvite()), for its whole life. Set at
	// setup because the dest number cannot say it later: *11 and *69 over SIP INFO repoint a live
	// call's dest at a virtual 777 peer while the tone stream goes on holding the one RtpSender slot.
	// sweepToneCall()'s 600 s cap keys on this, never on the dest.
	bool isToneCall() const { return _isToneCall; }
	void setToneCall(bool val) { _isToneCall = val; }

	// Which _vmLegs[]/_vmRtpReceivers[]/_vmRtpSenders[] slot this session
	// claimed (-1 if none) -- onBye()/onCancel() need this to release the
	// slot back to the pool; VoicemailLeg itself carries no callId until
	// startRecording()/startPlaying() is called on it, so the session is the
	// only place this identity lives in the meantime.
	int getVoicemailLegSlot() const { return _voicemailLegSlot; }
	void setVoicemailLegSlot(int slot) { _voicemailLegSlot = slot; }

	// ── Trunk leg (#164) ─────────────────────────────────────────────────────
	//
	// A trunk call is a B2BUA: a handset dialog on one side, a SipTrunk dialog
	// to the carrier on the other, and two cross-wired RtpReceivers relaying
	// between them. Everything downstream has to key on THIS FLAG rather than
	// on the dialled number, for the same reason isVoicemail() exists: by the
	// time onBye() or endCall() runs, the dial-plan rule that produced a trunk
	// call is long gone, and the destination is a PSTN number that looks like
	// nothing in particular.
	//
	// Two behaviours depend on it and both are silent when it is missing:
	// endCall() must release the relay pair and BYE the carrier, and the
	// session-timer sweep must skip this session -- a relay leg has no local
	// UA to refresh it, so the sweep would reap a call that is perfectly alive.
	bool isTrunk() const { return _isTrunk; }
	void setTrunk(bool val) { _isTrunk = val; }

	// Which cross-wired relay pair (_trunkRx[i] / _handsetRx[i]) this call
	// holds, or -1. Same reasoning as getVoicemailLegSlot(): the receivers
	// themselves carry no Call-ID until start() is called, so the session is
	// the only place the pair's identity lives, and endCall() is the one place
	// it is released.
	int getTrunkRelaySlot() const { return _trunkRelaySlot; }
	void setTrunkRelaySlot(int slot) { _trunkRelaySlot = slot; }

	// Issue #604: a 911/933 call. tick()'s RTP-inactivity reap never ends one:
	// a caller who cannot speak on a phone with silence suppression sends no
	// RTP, and hanging up on them is the one failure this PBX must not have.
	bool isEmergency() const { return _isEmergency; }
	// #879: the bare number ("911"/"933") a 911/933 session was routed as, so a
	// failure after routing can be reported against it. Views a static constant
	// (pbx::kEmergencyNumber / kEmergencyTestNumber); empty on any other session.
	std::string_view getEmergencyNumber() const { return _emergencyNumber; }
	void setEmergencyNumber(std::string_view number) { _emergencyNumber = number; }
	// #1127: the INVITE source of a 911/933 whose IP was not the caller's registered
	// address, kept so the later notifications for the same call (anchor never came
	// up, audio degraded) carry the same unverified marker. Reporting only.
	bool isUnverifiedCaller() const { return _unverifiedCaller; }
	const sockaddr_in& getUnverifiedSource() const { return _unverifiedSrc; }
	void setUnverifiedSource(const sockaddr_in& src) { _unverifiedSrc = src; _unverifiedCaller = true; }
	void setEmergency(bool val)
	{
		_isEmergency = val;
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
		// #384 H1 (rule 5): one hook for every caller (911/933 route, PSAP callbacks):
		// the bench probe disarms and drops its ballast the moment a session is flagged.
		if (val) pd::benchprobe::onEmergency();
#endif
	}

	// Issue #172: this is the 777 echo test's own dialog, the one the PBX answers PRACK on (onPrack).
	// Set by onInvite's 777 branch for non-emergency traffic only. Dest is not a stand-in for it: *11
	// and *69 repoint a relayed (or 911) call's dest at a virtual 777 peer, and a PSAP callback to 777
	// is answered by the same branch, and none of those is the PBX's dialog to PRACK.
	void setEchoDialog(bool v) { _echoDialog = v; }
	bool isEchoDialog() const { return _echoDialog; }

	// Issue #172, RFC 3262 §3: the 777 echo answered a Require: 100rel INVITE with a
	// reliable 180. _prackRSeq is that provisional's RSeq while it awaits its PRACK
	// (0 = none); _prackCSeq is the INVITE CSeq it was sent for. Once the PRACK has
	// matched, _prackRSeq is back to 0, so a repeat PRACK on the echo gets 481.
	void openReliableProvisional(uint32_t rseq, uint32_t cseq)
	{
		_prackRSeq = rseq;
		_prackCSeq = cseq;
	}
	bool matchesReliableProvisional(uint32_t rseq, uint32_t cseq) const
	{
		return _prackRSeq != 0 && rseq == _prackRSeq && cseq == _prackCSeq;
	}
	void acknowledgeReliableProvisional() { _prackRSeq = 0; }

	// Issue #172 step 3, RFC 3262 §3: a relayed call whose caller sent Require: 100rel. The PBX
	// stripped the tag from the leg to the callee and is the UAS that owes the caller reliable
	// provisionals. Separate from the echo state above: that dialog is the PBX's end to end, this one
	// is a relay. _fwdCSeq is the caller's INVITE CSeq, _fwdRSeq the RSeq of the last reliable 180
	// sent (0 = none yet) and _fwdPending is set while that 180 awaits its PRACK.
	void openForwardedReliable(uint32_t cseq)
	{
		_fwdReliable = true;
		_fwdCSeq = cseq;
		_fwdRSeq = 0;
		_fwdPending = false;
	}
	bool isForwardedReliable() const { return _fwdReliable; }
	// RSeq for the next reliable provisional, or 0 when the previous one is still unacknowledged
	// (§3: no second one until the first is). The first is 1, inside the §3 range 1..2**31-1.
	uint32_t nextForwardedRSeq()
	{
		if (_fwdPending) return 0;
		_fwdPending = true;
		return ++_fwdRSeq;
	}
	bool matchesForwardedProvisional(uint32_t rseq, uint32_t cseq) const
	{
		return _fwdPending && rseq == _fwdRSeq && cseq == _fwdCSeq;
	}
	void acknowledgeForwardedProvisional() { _fwdPending = false; }

	// Issue #604: RTP inactivity watch. `legA`/`legB` are the received-packet
	// counters of the call's two relayed legs (pass one counter twice for a
	// one-leg bridge). The clock restarts whenever EITHER leg has received
	// since the last restart, so only BOTH legs silent runs it out: one quiet
	// leg (VAD-silent listener, far-end hold, mute) is a healthy call. Returns
	// how long it has run. disarmRtpWatch() restarts it from the next call.
	std::chrono::steady_clock::duration rtpSilence(uint32_t legA, uint32_t legB,
		std::chrono::steady_clock::time_point now)
	{
		if (!_rtpWatchArmed || (legA != _rtpMarkA || legB != _rtpMarkB))
		{
			_rtpWatchArmed = true;
			_rtpMarkA = legA;
			_rtpMarkB = legB;
			_rtpMarkAt = now;
		}
		return now - _rtpMarkAt;
	}
	void disarmRtpWatch() { _rtpWatchArmed = false; }
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (#604): run the watch's clock forward without sleeping.
	void ageRtpWatchForTest(std::chrono::steady_clock::duration d) { _rtpMarkAt -= d; }
#endif

	// Deposit (leaving a message) vs Retrieval (checking the mailbox) --
	// both answer locally and both use VoicemailLeg's Playing/PlaybackDone
	// states, but tick()'s sweep must only auto-advance Playing ->
	// Recording for a Deposit leg's greeting. A Retrieval leg's own
	// menu state machine decides what PlaybackDone means for it instead
	// (advance to the next prompt, wait for a keypress, etc.) -- the sweep
	// must never race that decision.
	enum class VoicemailPurpose : uint8_t { Deposit, Retrieval };
	VoicemailPurpose getVoicemailPurpose() const { return _voicemailPurpose; }
	void setVoicemailPurpose(VoicemailPurpose p) { _voicemailPurpose = p; }

	// Wall-clock safety net for an in-progress Deposit recording, in case the
	// caller's audio silently stops arriving (a network drop, a phone that
	// stops sending RTP) without ever hitting onCallerRtp()'s byte-cap or a
	// BYE. Deliberately separate from armRingTimer()/isRingExpired() above --
	// that pair is a PRE-answer ring timeout; this is a POST-answer one, and
	// reusing the same name/fields for both would confuse a future reader
	// checking which applies to an already-Connected call.
	void armVoicemailDeadline(std::chrono::steady_clock::time_point deadline)
	{
		_voicemailDeadline = deadline;
		_voicemailDeadlineArmed = true;
	}
	bool isVoicemailDeadlineExpired(std::chrono::steady_clock::time_point now) const
	{
		return _voicemailDeadlineArmed && now >= _voicemailDeadline;
	}

	// Inbound anchor calls invert the SIP roles of an outbound one: the server is the
	// UAC that originated the INVITE *toward the handset* (dest), so teardown/ACK must
	// address the handset and carry our From-tag. These fields hold the extra dialog
	// state an inbound leg needs that an outbound (server-as-UAS) leg does not:
	//   _remoteTag           — the handset's To-tag, learned from its 200 OK
	//   _uacBranch           — the Via branch of our INVITE (reused for the CANCEL)
	//   _anchorParticipantId — the upstream participant id to answerCall()/dropCall()
	bool isAnchorInbound() const { return _anchorInbound; }
	void setAnchorInbound(bool val) { _anchorInbound = val; }
	const std::string& getRemoteTag() const { return _remoteTag; }
	void setRemoteTag(const std::string& tag) { _remoteTag = tag; }
	const std::string& getUacBranch() const { return _uacBranch; }
	void setUacBranch(const std::string& branch) { _uacBranch = branch; }
	const std::string& getAnchorParticipantId() const { return _anchorParticipantId; }
	void setAnchorParticipantId(const std::string& id) { _anchorParticipantId = id; }
	// #949: an inbound anchor call's number, learned after it rang with none. For the call
	// record only: src keeps the label the fork INVITEs carried, which their CANCEL repeats.
	const std::string& getLearnedCaller() const { return _learnedCaller; }
	void setLearnedCaller(std::string caller) { _learnedCaller = std::move(caller); }
	// Issue #379: set by a teardown path that has already dropped this far leg
	// itself, or learned the upstream did (CallEvent::Dropped). endCall()'s
	// no-bridge fallback skips a released leg, so every leg is dropped once.
	bool isAnchorLegReleased() const { return _anchorLegReleased; }
	void setAnchorLegReleased() { _anchorLegReleased = true; }
	// #906: the degraded-audio sweep reports a kept 911/933 once per call: true the first time.
	bool markDegradedReported() { const bool first = !_degradedReported; _degradedReported = true; return first; }

	const std::vector<std::shared_ptr<SipClient>>& getPendingTargets() const { return _pendingTargets; }
	void setPendingTargets(std::vector<std::shared_ptr<SipClient>> targets) { _pendingTargets = std::move(targets); }
	void removePendingTarget(const std::string& number);

	std::shared_ptr<SipMessage> getInviteMessage() const { return _inviteMessage; }
	void setInviteMessage(std::shared_ptr<SipMessage> msg) { _inviteMessage = msg; }

	// A CFU/CFB/CFNA redirect leg keeps the caller's INVITE and the forward target here,
	// not in _inviteMessage: a retained INVITE would let CFB chain from the target's 486
	// and loop A -> B -> A. Only the no-answer sweep reads these (#1024).
	void setForwardLeg(std::shared_ptr<SipMessage> invite, std::string target)
	{
		_forwardInvite = std::move(invite);
		_forwardTarget = std::move(target);
	}
	std::shared_ptr<SipMessage> getForwardLegInvite() const { return _forwardInvite; }
	const std::string& getForwardLegTarget() const { return _forwardTarget; }

	// ── No-answer / hunt-group timer (Class A sweep) ──────────────────
	// A non-default _ringDeadline arms a one-shot timer that tick() polls: on
	// expiry the registrar CANCELs the outstanding leg and advances (CFNA forward,
	// or the next hunt member). hasRingTimer()/isRingExpired() are pure queries;
	// clearRingTimer() disarms it once the call connects or is torn down.
	void armRingTimer(std::chrono::steady_clock::time_point deadline) { _ringDeadline = deadline; _ringTimerArmed = true; }
	void clearRingTimer() { _ringTimerArmed = false; }
	bool hasRingTimer() const { return _ringTimerArmed; }
	bool isRingExpired(std::chrono::steady_clock::time_point now) const { return _ringTimerArmed && now >= _ringDeadline; }

	// CFNA forward target: where to send the call when the no-answer timer fires.
	const std::string& getNoAnswerTarget() const { return _noAnswerTarget; }
	void setNoAnswerTarget(const std::string& t) { _noAnswerTarget = t; }

	// #1011: the extension whose ringing leg was CANCELled when this Call-ID was
	// diverted (CFNA forward or voicemail). Its 487 answers our CANCEL, not the
	// caller's INVITE, so onReqTerminated() ACKs it instead of relaying it.
	const std::string& getCancelledLegExt() const { return _cancelledLegExt; }
	void setCancelledLegExt(const std::string& ext) { _cancelledLegExt = ext; }
	// #1049: the callee's answer to our CANCEL (its 487, or a 2xx that crossed it) has been
	// relayed. The bounded wait armed in onCancel() must never answer the caller a second time.
	bool cancelAnswered() const { return _cancelAnswered; }
	void setCancelAnswered() { _cancelAnswered = true; }

	// ── Sequential hunt-group progression (Class A sweep) ─────────────
	// _huntMembers is the ordered list; _huntIndex is the member currently ringing.
	// _huntActive distinguishes a hunt session from an ordinary/broadcast one.
	bool isHunt() const { return _huntActive; }
	void setHunt(bool v) { _huntActive = v; }
	std::vector<std::string>& getHuntMembers() { return _huntMembers; }
	void setHuntMembers(std::vector<std::string> m) { _huntMembers = std::move(m); }
	size_t getHuntIndex() const { return _huntIndex; }
	void setHuntIndex(size_t i) { _huntIndex = i; }

	// The group extension this fork is servicing (for CDR / logging), if any.
	const std::string& getGroupExt() const { return _groupExt; }
	void setGroupExt(const std::string& g) { _groupExt = g; }

	// ── Call parking (park-orbit bridge) ──────────────────────────────
	// peerCallID links the two dialog legs of a retrieved (or rung-back) parked
	// call so a BYE from either side relays a server BYE to the other leg.
	// parkUac marks the leg the SERVER originated (the park-timeout ring-back
	// INVITE toward the parker), which inverts the From/To roles of that relay.
	const std::string& getPeerCallID() const { return _peerCallID; }
	void setPeerCallID(const std::string& id) { _peerCallID = id; }
	bool isParkUac() const { return _parkUac; }
	void setParkUac(bool v) { _parkUac = v; }

	// ── RFC 4028 session timers ────────────────────────────────────────
	// _sessionExpiresSeconds != 0 means "an expiry reaper is armed for this
	// dialog" — RequestsHandler::sweepSessionTimers() keys off exactly that.
	// It is NOT the same as "the endpoints negotiated a session timer":
	// RequestsHandler::armSessionTimer() deliberately declines to arm when the
	// 2xx names no refresher, because nothing would then be obliged to feed it.
	uint32_t getSessionExpiresSeconds() const { return _sessionExpiresSeconds; }
	// Whether THIS PBX is the RFC 4028 refresher. On the ordinary call path it
	// never is — the PBX relays the caller's INVITE rather than originating one,
	// so the "uac"/"uas" of §7.4 are the two phones and neither is us. See
	// RequestsHandler::armSessionTimer()'s derivation. Kept as state because a
	// future server-as-UAC leg (anchor/park) could legitimately set it.
	bool isRefresher() const { return _isRefresher; }
	// Half the negotiated interval, per RFC 4028 §10's refresh-at-half rule.
	// DORMANT: nothing consumes this, because no code path generates a
	// refreshing re-INVITE or UPDATE. Anything that starts reading it must ship
	// the sender alongside, or it recreates #198 from the other direction.
	std::chrono::steady_clock::time_point getNextRefresh() const { return _nextRefresh; }
	std::chrono::steady_clock::time_point getSessionExpiry() const { return _sessionExpiry; }
	void armSessionTimer(uint32_t secs, bool weAreRefresher,
	                     std::chrono::steady_clock::time_point now) {
		_sessionExpiresSeconds = secs;
		_isRefresher = weAreRefresher;
		_sessionExpiry = now + std::chrono::seconds(secs);
		_nextRefresh   = now + std::chrono::seconds(secs / 2);
	}
	void setNextRefresh(std::chrono::steady_clock::time_point t) { _nextRefresh = t; }
	// #1148: the timer sweep logs an expired emergency pair it keeps up. True the first
	// time and again once `interval` has passed since the last true. The flag, not a zero
	// time point, means "never": the clock starts near zero at boot.
	bool reapRefusalLogDue(std::chrono::steady_clock::time_point now,
	                       std::chrono::steady_clock::duration interval)
	{
		if (_reapRefusalLogged && now - _reapRefusalLoggedAt < interval) return false;
		_reapRefusalLogged = true;
		_reapRefusalLoggedAt = now;
		return true;
	}
	const std::string& getDialogFrom() const { return _dialogFrom; }
	const std::string& getDialogTo()   const { return _dialogTo;   }
	void setDialogHeaders(std::string from, std::string to) {
		_dialogFrom = std::move(from);
		_dialogTo   = std::move(to);
	}

	// The callee's most recent SDP (from its 200 OK to the initial INVITE or any
	// re-INVITE). Used by attended transfer to cross-connect two live dialogs.
	const std::string& getRemoteSdp() const { return _remoteSdp; }
	void setRemoteSdp(std::string s) { _remoteSdp = std::move(s); }

	// Marks a session as one half of an attended-transfer bridge. The BYE relay
	// uses getPeerCallID() to reach the other half and getDialogFrom/To() for
	// correct in-dialog headers (rather than the park-bridge logic).
	bool isTransferBridge() const { return _isTransferBridge; }
	void setTransferBridge(bool v) { _isTransferBridge = v; }

	// Whether the transferor (A) was THIS dialog's caller (src) or callee
	// (dest) at splice time. The splice deliberately leaves src/dest
	// unchanged (swapping them would corrupt CDR caller/callee and
	// getRemoteSdp()'s "callee's SDP" meaning), so the surviving non-A party
	// can be getSrc() OR getDest() depending on which side A originally was
	// -- meaningful only when isTransferBridge() is true. Same
	// role-inversion reasoning as isParkUac() above.
	bool wasTransferorSrc() const { return _wasTransferorSrc; }
	void setWasTransferorSrc(bool v) { _wasTransferorSrc = v; }

	// Marks the leg a BLIND transfer creates toward the transfer target (issue
	// #197). The server is the UAC on it — it minted the INVITE, impersonating
	// the transferee whose media it carries — so every response on this dialog
	// belongs to US, never to the transferee: a 200 OK must be ACKed here and
	// turned into a re-INVITE of the transferee (not relayed as if it answered
	// something), and a 180/4xx/5xx/6xx must not be forwarded into the
	// transferee's own dialog, whose Call-ID and tags it does not match.
	// Distinct from isParkUac() (a park ring-back, a different role inversion)
	// and from isTransferBridge(), which this leg ALSO becomes once the target
	// answers and the two dialogs are linked.
	bool isBlindXferLeg() const { return _blindXferLeg; }
	void setBlindXferLeg(bool v) { _blindXferLeg = v; }

	// Issue #257. When the server impersonates the transferor (A) inside this
	// dialog -- the blind-transfer swap re-INVITE toward the transferee -- the
	// CSeq it mints MUST be higher than any CSeq this dialog has already seen
	// from A's own UA, or the transferee's stack correctly rejects it with 500
	// Invalid CSeq (RFC 3261 s12.2.2). A hardcoded low constant broke on any
	// real UA whose dialog CSeq had already climbed past it -- which is most
	// of them; there is no reason a phone's own CSeq counter starts near 1.
	//
	// The REFER that starts a blind transfer is itself an in-dialog request
	// from A on THIS dialog, so it is a real, fresh, directly-observed data
	// point for "the last CSeq A used here" -- captured once at REFER time
	// (there is no ongoing per-message tracking; nothing else needs this
	// value or updates it). 0 means unset/never captured.
	uint32_t transferorCseqAtRefer() const { return _transferorCseqAtRefer; }
	void setTransferorCseqAtRefer(uint32_t v) { _transferorCseqAtRefer = v; }

	// Issue #389. The highest CSeq the SERVER itself has sent as a request on
	// this session's dialog (0 = none) -- e.g. ParkOrbit's retrieve re-INVITE.
	// A later server-originated request on the same dialog must go strictly
	// above it (RFC 3261 s12.2.1.1), or the phone rejects it 500 Invalid CSeq.
	// RFC 3261 s8.1.1.5: a CSeq MUST be below 2^31. A value at or above it (or 0)
	// is never recorded -- one forged in-dialog request carrying 4294967295 would
	// otherwise wrap nextServerCSeq() to 0 (#402 review).
	static constexpr uint32_t kCSeqLimit = 0x80000000u;

	uint32_t lastServerCSeq() const { return _lastServerCSeq; }
	void noteServerCSeq(uint32_t v) { if (v < kCSeqLimit && v > _lastServerCSeq) _lastServerCSeq = v; }

	// Issue #402. The highest CSeq of any request either PARTY has sent on this
	// dialog, noted centrally in RequestsHandler::handle(). In-dialog requests are
	// relayed untouched, so the phone at the other end has seen these numbers
	// too -- and a server request impersonating one party toward the other (a
	// transfer splice, a teardown BYE) must go above them, not above a guess.
	uint32_t maxObservedCSeq() const { return _maxObservedCSeq; }
	void noteObservedCSeq(uint32_t v)
	{
		if (v != 0 && v < kCSeqLimit && v > _maxObservedCSeq) _maxObservedCSeq = v;
	}

	// CSeq for the server's next request on this dialog: above every number any
	// party (or the server) has used on it, so it is valid whichever side it is
	// sent to; the long-standing 2 only when nothing at all is known. Never 0 and
	// never 2^31 or more: it saturates at 2^31-1, a legal value even if a dialog
	// has somehow been driven to the ceiling.
	uint32_t nextServerCSeq() const
	{
		const uint32_t hi = _lastServerCSeq > _maxObservedCSeq ? _lastServerCSeq : _maxObservedCSeq;
		if (hi == 0) return 2;
		return hi + 1 < kCSeqLimit ? hi + 1 : kCSeqLimit - 1;
	}

	// Issue #719: CSeq of the last 200 OK to a transfer splice re-INVITE we ACKed,
	// so a retransmitted 200 OK is recognized and re-ACKed rather than relayed toward
	// the dropped transferor.
	uint32_t lastSpliceAckCSeq() const { return _lastSpliceAckCSeq; }
	void setLastSpliceAckCSeq(uint32_t c) { _lastSpliceAckCSeq = c; }

	void release();

private:
	std::string _callID;
	std::shared_ptr<SipClient> _src;
	std::shared_ptr<SipClient> _dest;
	State _state;
	Disposition _disposition = Disposition::None;
	std::chrono::steady_clock::time_point _startTime;

	std::string _localTag; // UAS-generated To-tag, shared across 180 + 200 OK

	bool _isBroadcast = false;
	bool _isAnchor = false;
	bool _isVoicemail = false;
	bool _isToneCall = false;   // #1003
	int  _voicemailLegSlot = -1;
	bool _isTrunk = false;
	int  _trunkRelaySlot = -1;
	bool _isEmergency = false;                          // #604
	bool _echoDialog = false;       // #172
	uint32_t _prackRSeq = 0;        // #172
	uint32_t _prackCSeq = 0;        // #172
	bool _fwdReliable = false;      // #172 step 3
	bool _fwdPending = false;       // #172 step 3
	uint32_t _fwdCSeq = 0;          // #172 step 3
	uint32_t _fwdRSeq = 0;          // #172 step 3
	std::string_view _emergencyNumber;                  // #879
	sockaddr_in _unverifiedSrc{};                       // #1127
	bool _unverifiedCaller = false;                     // #1127
	bool _rtpWatchArmed = false;                        // #604
	uint32_t _rtpMarkA = 0;                             // #604
	uint32_t _rtpMarkB = 0;                             // #604
	std::chrono::steady_clock::time_point _rtpMarkAt{}; // #604
	VoicemailPurpose _voicemailPurpose = VoicemailPurpose::Deposit;
	std::chrono::steady_clock::time_point _voicemailDeadline;
	bool _voicemailDeadlineArmed = false;
	bool _anchorInbound = false;
	std::string _remoteTag;            // handset To-tag (inbound anchor leg)
	std::string _uacBranch;            // our INVITE Via branch (inbound anchor leg)
	std::string _anchorParticipantId;  // upstream participant id (either anchor direction)
	std::string _learnedCaller;        // #949: see getLearnedCaller()
	bool _anchorLegReleased = false;   // far leg already dropped (#379)
	bool _degradedReported = false;    // #906: a kept degraded 911/933 was reported to the notify list
	std::vector<std::shared_ptr<SipClient>> _pendingTargets;
	std::shared_ptr<SipMessage> _inviteMessage;
	std::shared_ptr<SipMessage> _forwardInvite;   // #1024: see setForwardLeg()
	std::string _forwardTarget;

	// No-answer / hunt timer + forwarding/hunt bookkeeping (Class A sweep).
	std::chrono::steady_clock::time_point _ringDeadline;
	bool _ringTimerArmed = false;
	bool _cancelAnswered = false;   // #1049: the callee answered our CANCEL and that answer was relayed
	std::string _noAnswerTarget;
	std::string _cancelledLegExt;

	bool _huntActive = false;
	std::vector<std::string> _huntMembers;
	size_t _huntIndex = 0;

	std::string _groupExt;

	// Call parking (park-orbit bridge): linked peer leg + server-as-UAC marker.
	std::string _peerCallID;
	bool _parkUac = false;

	// RFC 4028 session timers. 0 = not negotiated.
	uint32_t _sessionExpiresSeconds = 0;
	bool _isRefresher = false;
	std::chrono::steady_clock::time_point _nextRefresh{};
	std::chrono::steady_clock::time_point _sessionExpiry{};
	bool _reapRefusalLogged = false;                              // #1148
	std::chrono::steady_clock::time_point _reapRefusalLoggedAt{}; // #1148
	// From/To dialog headers (with tags) captured from the 200 OK that established
	// the call — used to build server-originated BYEs on session timer expiry.
	std::string _dialogFrom;
	std::string _dialogTo;

	std::string _remoteSdp;        // callee's most recent SDP (for transfer SDP swap)
	bool _isTransferBridge = false; // true for attended-transfer bridge halves
	bool _blindXferLeg = false;    // true for the server-UAC leg toward a blind-transfer target
	bool _wasTransferorSrc = true; // meaningful only when _isTransferBridge
	uint32_t _transferorCseqAtRefer = 0; // issue #257, see the accessor's comment
	uint32_t _lastServerCSeq = 0;        // issue #389, see the accessor's comment
	uint32_t _maxObservedCSeq = 0;       // issue #402, see the accessor's comment
	uint32_t _lastSpliceAckCSeq = 0;     // issue #719, see the accessor's comment
};

#endif
