#ifndef CALL_ID_LIST_HPP
#define CALL_ID_LIST_HPP

// CallIdList -- the Call-IDs one tick() sweep is about to tear down (#1112).
//
// A sweep collects first and acts second, because endCall() erases from the
// session map it is iterating. The keys need owning copies: ending one call can
// recycle the Session another key would have pointed into.
//
// Storage is taken once, at construction, and never given back: clear() resets
// the count only, so an idle tick does not free what the next reap needs. That is
// why this is not a Refill<std::string>, whose resize() destroys the strings.
//
// Ids are stored whole. A shortened key would miss in the session map and the
// teardown would be skipped without a word. The header gate bounds a Call-ID line
// to UsualLength for every call except a 911/933, which it lets through as sent; a
// longer id of that kind grows its slot once, and the slot keeps the larger buffer.
// Refusing it instead would leave an abandoned emergency call's session in the pool
// for good, one fewer for the next 911.

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

template <std::size_t Capacity, std::size_t UsualLength>
class CallIdList
{
public:
	CallIdList()
	{
		for (std::string& id : _ids) id.reserve(UsualLength);
	}
	CallIdList(const CallIdList&) = delete;
	CallIdList& operator=(const CallIdList&) = delete;

	void clear() { _count = 0; }

	// False, and nothing stored, when the list is full.
	[[nodiscard]] bool push(std::string_view id)
	{
		if (_count >= Capacity) return false;
		_ids[_count].assign(id.data(), id.size());
		++_count;
		return true;
	}

	std::size_t size() const { return _count; }
	const std::string* begin() const { return _ids.data(); }
	const std::string* end() const { return _ids.data() + _count; }

private:
	std::array<std::string, Capacity> _ids;
	std::size_t _count = 0;
};

#endif
