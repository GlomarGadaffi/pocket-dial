#ifndef UNSLOTTED_DROP_HPP
#define UNSLOTTED_DROP_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string_view>

#include "SosStatusGet.hpp"   // the orphan sweep's bounds: both run on tel_sweep

namespace telephony
{

// ── #949: the drop of a 911/933 leg that got no call slot ─────────────────────
// makeCall() has 3CX's leg and no slot for it: the call is refused, and the leg must not stay at the PSAP with nobody
// on it. The 911's own thread does no I/O for that. It records the leg here and returns, so the 503 and the NOT ROUTED
// notice go out, and tel_sweep sends the drop on a client of its own: no _ctrlMutex, which answerCall() waits on.
// A leg stays recorded until 3CX has answered for it, its Remove is seen, or the time below runs out. A failed attempt
// is tried again, at the latest on the next tick().

// One attempt's overall deadline (connect, TLS, write, headers; not a getaddrinfo, nor a step's overshoot inside the
// TLS handshake). Twice the sweep's: a slow cold handshake on a unit whose slots are all busy still gets its request
// out. Under the sweep's window, so an orphan sweep armed during an attempt still starts inside it.
inline constexpr int64_t kUnslottedDropBudgetUs = 3'000'000;
static_assert(kUnslottedDropBudgetUs >= 2 * kOrphanOpBudgetUs, "a slow cold handshake must not eat the request");
static_assert(kUnslottedDropBudgetUs < kOrphanSweepWindowUs, "an attempt must not outlast an armed sweep's window");
// How long a leg is tried for with no answer from 3CX. Bounded: the unit cannot hold a dead leg's id for ever.
inline constexpr int64_t kUnslottedDropGiveUpUs = 120'000'000;

enum class UnslottedDropEnd : uint8_t { Idle, Dropped, Refused, Removed, Retry, GaveUp };

// What one drop attempt's HTTP status means. status <= 0: no response was read.
//   403, 404, 410: 3CX's word that there is nothing here to drop. A second request would draw the same.
//   Any other error (a 401 while the token is replaced, a 5xx, no response) says nothing about the leg: try again.
inline UnslottedDropEnd unslottedDropEnd(int status)
{
	if (status >= 200 && status < 300) return UnslottedDropEnd::Dropped;
	if (status == 403 || status == 404 || status == 410) return UnslottedDropEnd::Refused;
	return UnslottedDropEnd::Retry;
}

// The recorded legs, in fixed storage. NOT synchronised: the client holds its _mutex around every call but pending().
class UnslottedDropQueue
{
public:
	static constexpr std::size_t kSlots    = 8;
	static constexpr std::size_t kLegBytes = 64;
	struct Item
	{
		char    leg[kLegBytes] = {};   // "" is a free slot
		int64_t sinceUs  = 0;
		int     attempts = 0;
	};

	// False when it cannot be recorded (empty, too long, no room): the caller must drop the leg some other way.
	bool add(std::string_view leg, int64_t nowUs)
	{
		if (leg.empty() || leg.size() >= kLegBytes) return false;
		std::size_t at = kSlots;
		for (std::size_t i = 0; i < kSlots; ++i)
		{
			if (leg == _items[i].leg) return true;
			if (at == kSlots && _items[i].leg[0] == '\0') at = i;
		}
		if (at == kSlots) return false;
		_items[at] = Item{};
		std::memcpy(_items[at].leg, leg.data(), leg.size());
		_items[at].sinceUs = nowUs;
		_pending.fetch_add(1, std::memory_order_release);
		return true;
	}

	// The leg tried least often, so one that keeps failing does not hold back the next. kSlots when there is none.
	std::size_t next() const
	{
		std::size_t at = kSlots;
		for (std::size_t i = 0; i < kSlots; ++i)
		{
			if (_items[i].leg[0] == '\0') continue;
			if (at == kSlots || _items[i].attempts < _items[at].attempts) at = i;
		}
		return at;
	}

	Item& at(std::size_t i) { return _items[i]; }

	void erase(std::size_t i)
	{
		_items[i] = Item{};
		_pending.fetch_sub(1, std::memory_order_release);
	}

	// Lock-free: tick() asks it once a second.
	int pending() const { return _pending.load(std::memory_order_acquire); }

private:
	Item _items[kSlots];
	std::atomic<int> _pending{0};
};

struct UnslottedDropResult
{
	UnslottedDropEnd         end    = UnslottedDropEnd::Idle;
	int                      status = 0;
	UnslottedDropQueue::Item item;
};

// One attempt for one recorded leg, on tel_sweep (the only caller, so the slot picked is still that leg's after the
// request). removed(leg) runs under m: has 3CX sent the leg's Remove? post(leg) runs with m released and returns the
// HTTP status, <= 0 for none. Every leg gets at least one attempt, however late tel_sweep comes to it.
template <class Mutex, class NowFn, class RemovedFn, class PostFn>
UnslottedDropResult runUnslottedDrop(UnslottedDropQueue& q, Mutex& m, NowFn&& nowUs, RemovedFn&& removed, PostFn&& post)
{
	UnslottedDropResult r;
	std::size_t at = 0;
	{
		std::lock_guard<Mutex> lock(m);
		at = q.next();
		if (at == UnslottedDropQueue::kSlots) return r;
		UnslottedDropQueue::Item& it = q.at(at);
		if (removed(it.leg)) r.end = UnslottedDropEnd::Removed;
		else if (it.attempts > 0 && nowUs() - it.sinceUs >= kUnslottedDropGiveUpUs) r.end = UnslottedDropEnd::GaveUp;
		else ++it.attempts;
		r.item = it;
		if (r.end != UnslottedDropEnd::Idle)
		{
			q.erase(at);
			return r;
		}
	}
	r.status = post(r.item.leg);
	r.end = unslottedDropEnd(r.status);
	if (r.end != UnslottedDropEnd::Retry)
	{
		std::lock_guard<Mutex> lock(m);
		q.erase(at);
	}
	return r;
}

}  // namespace telephony

#endif // UNSLOTTED_DROP_HPP
