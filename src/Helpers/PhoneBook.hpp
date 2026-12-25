#ifndef PHONE_BOOK_HPP
#define PHONE_BOOK_HPP

// PhoneBook: what the owner calls each phone. One fixed table of extension, name, color, "needs a
// password" and "rings for outside calls", stored as one flash record. Nothing here allocates,
// except the one repair of a list that could not be read (see needsPassword()).
//
// needsPassword() is asked for every REGISTER and INVITE, under RequestsHandler::_mutex, so the
// table lock is never held across a flash write: writers stage a copy and commit that. Lock order
// is RequestsHandler::_mutex, then the table lock, never the other way round.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "FunctionRef.hpp"
#include "PoolConfig.hpp"

namespace PhoneBook
{
	inline constexpr std::size_t kMaxPhones = POCKETDIAL_MAX_CLIENTS;
	inline constexpr std::size_t kMaxExtBytes = 11;    // SipSecretStore::kMaxExtLen
	inline constexpr std::size_t kMaxNameBytes = 32;   // UTF-8
	inline constexpr std::uint8_t kColors = 6;

	// Characters only, so an array of these has no padding and is stored as it is.
	struct Phone
	{
		char ext[kMaxExtBytes + 1];
		char name[kMaxNameBytes + 1];
		std::uint8_t color;
		std::uint8_t needsPassword;
		std::uint8_t outside;   // rings when a call comes in from outside; 1 for a new phone
	};
	using Phones = std::array<Phone, kMaxPhones>;

	// Reads the table from flash. Called once at start, so no REGISTER pays for it.
	void load();

	enum class Status : std::uint8_t { Ok, BadExtension, BadName, BadColor, Full, NotSaved };

	// Adds the phone, or changes its name and color.
	Status put(std::string_view ext, std::string_view name, std::uint8_t color);

	// Whether this extension must prove its stored password to register and to call. Adds the
	// phone (without a name) if it is not in the table.
	// If flash held a list that could not be read, every stored password is asked for.
	Status setNeedsPassword(std::string_view ext, bool on);
	bool needsPassword(std::string_view ext);

	// Whether the phone rings when an outside call rings everybody. True for a phone that is not
	// in the table. Setting it adds the phone.
	Status setOutside(std::string_view ext, bool on);
	bool ringsOutside(std::string_view ext);

	// Ok also when the phone was not there.
	Status remove(std::string_view ext);

	// Factory reset: forget every phone.
	bool clear();

	// The phone at `index`, in the order they were added; false past the last one. The table is
	// never copied out whole: it is too big for a connection thread's stack.
	bool at(std::size_t index, Phone& out);
	bool find(std::string_view ext, Phone& out);

	// Settings restore: replaces the whole table with the `count` phones `fill` writes, in one
	// save. A phone `fill` returns false for, or that is not valid, or is there twice, is left out.
	Status restore(std::size_t count, FunctionRef<bool(std::size_t, Phone&)> fill, std::size_t& kept);

	// 1 to 32 bytes of valid UTF-8 without control characters.
	bool isValidName(std::string_view name);

#if !defined(ESP_PLATFORM)
	void failNextSaveForTest();
	void loseListForTest();   // as if flash held a list that could not be read
#endif
}

#endif
