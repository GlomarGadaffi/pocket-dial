#ifndef LOOPBACK_ANCHOR_CLIENT_HPP
#define LOOPBACK_ANCHOR_CLIENT_HPP

#include "AnchorClient.hpp"
#include "EmergencyCall.hpp"   // #949: pbx::EmergencyDialMark
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <string>
#include <vector>

class LoopbackAnchorClient : public AnchorClient
{
public:
	LoopbackAnchorClient();
	~LoopbackAnchorClient() override;

	bool init(const std::string& baseUrl,
	          const std::string& clientId,
	          const std::string& clientSecret,
	          const std::string& sourceDn) override;

	bool start() override;
	void stop() override;
	bool isConnected() const override;
	bool makeCall(const std::string& destination, std::string* ownLegOut = nullptr) override;
	bool answerCall(const std::string& participantId) override;
	bool dropCall(const std::string& participantId) override;
	void setEventCallback(EventCallback cb) override;
	bool writeAudio(std::string_view participantId, const int16_t* pcmSamples, size_t count) override;
	void registerAudioRxCallback(AudioRxCallback cb) override;
	void tick() override {}   // no periodic maintenance for the in-process loopback

	// Single-call by construction: makeCall() hands back the constant participant id
	// "mock-part-123" (LoopbackAnchorClient.cpp), and the engine keys rx-audio
	// fan-out on that id, so a second concurrent call would collide with the first
	// and silently starve one leg's audio. The sim threads reinforce it — a new
	// makeCall() supersedes the previous one rather than running alongside it.
	// Reported explicitly rather than left to the base default so that raising
	// POCKETDIAL_MAX_ANCHOR_CALLS can never quietly enable concurrency here.
	unsigned maxConcurrentCalls() const override
	{
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
		if (_maxConcurrentForTest) return _maxConcurrentForTest;
#endif
		return 1;
	}

#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test hooks (#1095), host only. ownLegRemovedSinceNamed() answers what the hook
	// says (a real anchor's answer: 3CX's Remove of the leg was received after the
	// makecall named it). The concurrency override lets a test hold a 911 on one leg
	// while another call fails; the constant leg id still collides, so a test that
	// uses it binds its own legs.
	bool ownLegRemovedSinceNamed(const std::string& ownLeg) override
	{
		std::function<bool(const std::string&)> hook;
		{
			std::lock_guard<std::mutex> lock(_mutex);
			hook = _removedHookForTest;
		}
		return hook ? hook(ownLeg) : false;
	}
	void setOwnLegRemovedHookForTest(std::function<bool(const std::string&)> hook)
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_removedHookForTest = std::move(hook);
	}
	void setMaxConcurrentCallsForTest(unsigned n) { _maxConcurrentForTest = n; }

	// #1103 test hooks, host only. A real anchor's dropCall() holds _ctrlMutex across its
	// POST and answerCall() waits on it. Here dropCall() marks the control connection busy
	// while it runs dropHook (the test's PSAP answer, issued mid-POST), and an answerCall()
	// that finds it busy is counted as one that would have waited.
	void releaseRemovedLeg(const std::string& ownLeg) override
	{
		{
			std::lock_guard<std::mutex> lock(_mutex);
			_releasedLegs.push_back(ownLeg);
		}
		noteTelDropReached();
	}
	std::vector<std::string> releasedLegsForTest() const
	{
		std::lock_guard<std::mutex> lock(_mutex);
		return _releasedLegs;
	}
	// Test hook (#949): the times the engine reported a 911/933 dial.
	void noteEmergencyDialed(std::chrono::steady_clock::time_point now) override
	{
		_emergencyDial.note(now);
		_emergencyDialNotes.fetch_add(1);
	}
	const pbx::EmergencyDialMark& emergencyDialMarkForTest() const { return _emergencyDial; }
	unsigned emergencyDialNotesForTest() const { return _emergencyDialNotes.load(); }
	void setDropHookForTest(std::function<void()> hook)
	{
		std::lock_guard<std::mutex> lock(_mutex);
		_dropHookForTest = std::move(hook);
	}
	unsigned answersThatWaitedForTest() const { return _answersWaited.load(); }
	// Bounded wait for a tel_drop job (drop or release) to reach this client; ordering
	// only, the bound just turns a lost job into a failure instead of a hang.
	bool waitTelDropReachedForTest(unsigned n, std::chrono::milliseconds bound)
	{
		std::unique_lock<std::mutex> lock(_telDropMutex);
		return _telDropCv.wait_for(lock, bound, [&] { return _telDropReached >= n; });
	}
	void noteTelDropReached()
	{
		{
			std::lock_guard<std::mutex> lock(_telDropMutex);
			++_telDropReached;
		}
		_telDropCv.notify_all();
	}
#endif

	// Test hook: pretend the upstream is delivering a PSTN call to the monitored DN.
	// Fires a single CallEvent::Incoming (participant id "mock-in-<n>", the given
	// callerId). The engine is expected to ring a local extension and then call
	// answerCall(), which drives the participant to Answered — mirroring makeCall().
	void simulateInboundCall(const std::string& callerId);

	// Test hook (Issue #165): the `destination` argument makeCall() was last called
	// with. LoopbackAnchorClient otherwise ignores it entirely (it's a mock loop, not
	// a real trunk), so this is the only way a host test can prove a dial-plan Trunk
	// rule's strip/prepend transform actually reached the anchor call rather than the
	// caller's own untransformed number.
	std::string lastMakeCallDestination() const
	{
		std::lock_guard<std::mutex> lock(_mutex);
		return _lastMakeCallDestination;
	}

	// Test hook (Issue #379): how many times dropCall() has been CALLED,
	// counted on entry whether or not this client is connected. On hardware
	// each call is a 12 KB worker plus a TLS round trip regardless of outcome,
	// so a leg must be dropped exactly once -- a host test needs the count, not
	// just "some drop happened".
	unsigned dropCallCount() const { return _dropCallCount.load(); }

private:
	std::string _baseUrl;
	std::string _clientId;
	std::string _sourceDn;

	std::atomic<bool> _connected{false};
	std::atomic<unsigned> _dropCallCount{0};
	std::string _activeParticipantId;
	std::string _lastMakeCallDestination;

	EventCallback   _eventCb;
	AudioRxCallback _audioCb;

	mutable std::mutex _mutex;

	void reapSimThreads();
	// Non-virtual teardown shared by stop() and the destructor so ~LoopbackAnchorClient()
	// never makes a virtual call (cppcheck virtualCallInConstructor).
	void shutdownImpl();

	std::vector<std::thread> _simThreads;
	std::atomic<bool> _stopSimThread{false};
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	std::function<bool(const std::string&)> _removedHookForTest;
	std::atomic<unsigned> _maxConcurrentForTest{0};
	std::vector<std::string> _releasedLegs;
	pbx::EmergencyDialMark _emergencyDial;   // #949
	std::atomic<unsigned> _emergencyDialNotes{0};
	std::function<void()> _dropHookForTest;
	std::atomic<unsigned> _answersWaited{0};
	std::atomic<bool> _ctrlBusyForTest{false};
	std::mutex _telDropMutex;
	std::condition_variable _telDropCv;
	unsigned _telDropReached = 0;
#endif
};

#endif // LOOPBACK_ANCHOR_CLIENT_HPP
