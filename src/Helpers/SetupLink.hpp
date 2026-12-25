#ifndef SETUP_LINK_HPP
#define SETUP_LINK_HPP

// SetupLink: the short-lived links behind the code a new phone scans. A link names one phone by a
// random token, lasts 15 minutes, and is replaced by the next one made for that phone. The table is
// in memory only, so a restart ends every link too. A token is a credential: it must never be logged.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "PhoneBook.hpp"

namespace SetupLink
{
	inline constexpr std::size_t kMaxLinks = 4;
	inline constexpr std::size_t kTokenChars = 24;
	inline constexpr std::chrono::seconds kLifetime{900};

	using Ext = std::array<char, PhoneBook::kMaxExtBytes + 1>;   // zero-terminated

	// A new token for `ext`, or empty when none could be drawn. With no free place the oldest link
	// is dropped.
	std::string make(std::string_view ext, std::chrono::steady_clock::time_point now);

	// Whether `token` is a live link, and which phone it is for.
	bool find(std::string_view token, std::chrono::steady_clock::time_point now, Ext& ext);

	// Whether somebody is setting `ext` up right now: it has a live link.
	bool isLiveFor(std::string_view ext, std::chrono::steady_clock::time_point now);

	void drop(std::string_view ext);   // the phone was removed or its password changed
	void clear();                      // factory reset

	struct Page
	{
		std::string_view ext;
		std::string_view name;       // may be empty
		std::string_view address;    // the box, for SIP
		std::string_view httpHost;   // the box, for HTTP: address, and port if not 80
		std::string_view token;
		std::string_view ha1;        // empty: the phone has no password
		std::string_view realm;
		bool apple{false};           // an iPhone or iPad is reading the page
	};

	// Each writes into `buf` and returns the length, or 0 when it does not fit.
	std::size_t writeSettings(char* buf, std::size_t cap, const Page& page);   // Linphone's file
	std::size_t writePage(char* buf, std::size_t cap, const Page& page);       // for a browser
	std::string_view gonePage();                                               // for a dead link
}

#endif
