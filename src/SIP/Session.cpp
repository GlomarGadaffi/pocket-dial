// Session.cpp: Issue #28 resolved.
#include "Session.hpp"

Session::Session()
	: _state(State::Invited), _startTime(std::chrono::steady_clock::now())
{
}

Session::Session(std::string callID, std::shared_ptr<SipClient> src) :
	_callID(std::move(callID)), _src(src), _state(State::Invited),
	_startTime(std::chrono::steady_clock::now())
{
}

void Session::reset(std::string callID, std::shared_ptr<SipClient> src)
{
	_callID = std::move(callID);
	_src = src;
	_dest.reset();
	_state = State::Invited;
	_disposition = Disposition::None;   // #690: a recycled slot carries no old outcome
	_startTime = std::chrono::steady_clock::now();
	_isBroadcast = false;
	_isAnchor = false;
	_anchorInbound = false;
	_remoteTag.clear();
	_uacBranch.clear();
	_anchorParticipantId.clear();
	_learnedCaller.clear();   // #949
	_anchorLegReleased = false;
	_pendingTargets.clear();
	_inviteMessage.reset();
	_ringTimerArmed = false;
	_cancelAnswered = false;   // #1049: a recycled slot has no answered CANCEL
	_noAnswerTarget.clear();
	_huntActive = false;
	_huntMembers.clear();
	_huntIndex = 0;
	_groupExt.clear();
	_peerCallID.clear();
	_parkUac = false;
	_localTag.clear();
	_sessionExpiresSeconds = 0;
	_isRefresher = false;
	_nextRefresh  = {};
	_sessionExpiry = {};
	_dialogFrom.clear();
	_dialogTo.clear();
	_remoteSdp.clear();
	_isTransferBridge = false;
	_blindXferLeg = false;
	_lastServerCSeq = 0;
	_maxObservedCSeq = 0;
	_lastSpliceAckCSeq = 0;
	_reapRefusalLogged = false;   // #1148: the next call's first refusal is logged
	_reapRefusalLoggedAt = {};
	_isEmergency = false;     // #604
	_emergencyNumber = {};    // #879
	_unverifiedCaller = false;   // #1127: a recycled slot must not mark the next call
	_unverifiedSrc = sockaddr_in{};
	_echoDialog = false;      // #172
	_prackRSeq = 0;           // #172
	_prackCSeq = 0;           // #172
	_fwdReliable = false;     // #172 step 3
	_fwdPending = false;
	_fwdCSeq = 0;
	_fwdRSeq = 0;
	_rtpWatchArmed = false;   // #604
	// #1122 / #1121: per-call state that survived a pool recycle.
	_degradedReported = false;
	_cancelledLegExt.clear();
	_forwardInvite.reset();
	_forwardTarget.clear();

	// Issue #353. These survived reset() and nothing else ever cleared them --
	// there is no setVoicemail(false) anywhere in the tree -- so a pool slot
	// that had once served a voicemail call reported isVoicemail() true for
	// every later call recycled into it. endCall() then released a leg index
	// it never owned, cutting short whatever deposit actually held it, and
	// tick()'s sweep ran the mailbox menu against an ordinary call.
	//
	// reset() is the recycling path: allocateSession() always calls it before
	// handing a pooled slot out, so clearing here is sufficient and is what
	// makes a recycled slot indistinguishable from a fresh one. Any field that
	// survives it is a latent version of the same bug, which is why the trunk
	// pair is here from the start rather than added once someone trips over it.
	//
	// Deliberately NOT mirrored in release(): see the note there.
	_isVoicemail = false;
	_isToneCall = false;   // #1003: a recycled slot is not a tone call
	_voicemailLegSlot = -1;
	_voicemailPurpose = VoicemailPurpose::Deposit;
	_voicemailDeadlineArmed = false;
	_voicemailDeadline = {};
	_isTrunk = false;
	_trunkRelaySlot = -1;
}

void Session::setState(State state)
{
	if (state == _state)
		return;
	const State prev = _state;
	_state = state;
	if (state == State::Connected)
	{
		if (prev == State::Held)
		{
			// Hold resume inside the same dialog: keep the original connect
			// instant so CDR talk time spans the hold.
			return;
		}
		_startTime = std::chrono::steady_clock::now();
		if (!_dest)
		{
			std::cerr << "Session::setState(Connected): destination not set for call " << _callID << '\n';
			return;
		}
		std::cout << "Session Created between " << _src->getNumber() << " and " << _dest->getNumber() << '\n';
	}
}

void Session::setDest(std::shared_ptr<SipClient> dest)
{
	_dest = dest;
}

const std::string& Session::getCallID() const
{
	return _callID;
}

std::shared_ptr<SipClient> Session::getSrc() const
{
	return _src;
}

std::shared_ptr<SipClient> Session::getDest() const
{
	return _dest;
}

Session::State Session::getState() const
{
	return _state;
}

std::chrono::steady_clock::time_point Session::getStartTime() const
{
	return _startTime;
}

void Session::removePendingTarget(const std::string& number)
{
	for (auto it = _pendingTargets.begin(); it != _pendingTargets.end(); ++it)
	{
		if ((*it)->getNumber() == number)
		{
			_pendingTargets.erase(it);
			break;
		}
	}
}

void Session::release()
{
	_callID.clear();
	_src.reset();
	_dest.reset();
	_state = State::Invited;
	_isBroadcast = false;
	_isAnchor = false;
	_anchorInbound = false;
	_remoteTag.clear();
	_uacBranch.clear();
	_anchorParticipantId.clear();
	_learnedCaller.clear();   // #949
	_anchorLegReleased = false;
	_pendingTargets.clear();
	_inviteMessage.reset();
	_ringTimerArmed = false;
	_cancelAnswered = false;   // #1049: a recycled slot has no answered CANCEL
	_noAnswerTarget.clear();
	_huntActive = false;
	_huntMembers.clear();
	_huntIndex = 0;
	_groupExt.clear();
	_peerCallID.clear();
	_parkUac = false;
	_localTag.clear();
	_sessionExpiresSeconds = 0;
	_isRefresher = false;
	_nextRefresh  = {};
	_sessionExpiry = {};
	_dialogFrom.clear();
	_dialogTo.clear();
	_remoteSdp.clear();
	_isTransferBridge = false;
	_blindXferLeg = false;
	_lastServerCSeq = 0;
	_maxObservedCSeq = 0;
	_lastSpliceAckCSeq = 0;

	// Deliberately does NOT clear the voicemail/trunk state that reset() does.
	// endCall() calls release() on the pool slot and only AFTERWARDS reads
	// ending->isVoicemail() / getVoicemailLegSlot() to hand the media leg back
	// (RequestsHandler.cpp, the release loop then the voicemail branch below
	// it). Clearing here wiped the flag before its reader ran and orphaned the
	// leg -- four VoicemailDivert tests catch it, which is how this was found.
	// The recycling path is reset(), and clearing there is sufficient because
	// allocateSession() always calls it before reusing a slot.
}
