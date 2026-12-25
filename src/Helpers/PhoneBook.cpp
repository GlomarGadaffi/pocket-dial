#include "PhoneBook.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <string>

#include "ResetGuard.hpp"
#include "SipSecretStore.hpp"

#if defined(ESP_PLATFORM)
	#include "esp_log.h"
	#include "nvs.h"
#endif

namespace PhoneBook
{
namespace
{
	constexpr std::uint8_t kVersion = 1;

	struct Record
	{
		std::uint8_t version = 0;
		std::uint8_t count = 0;
		Phones phones{};
	};
	static_assert(sizeof(Phone) == (kMaxExtBytes + 1) + (kMaxNameBytes + 1) + 3, "Phone is stored as it is");
	static_assert(alignof(Record) == 1 && kMaxPhones <= 255, "Record is stored as it is");

	std::mutex g_tableMutex;   // g_table, g_loaded, g_unreadable
	std::mutex g_saveMutex;    // one writer at a time; taken before g_tableMutex
	Record g_table;    // all zero until loadOnce(), so neither takes room in the firmware image
	Record g_staged;   // g_saveMutex
	bool g_loaded = false;
	bool g_unreadable = false;   // flash held a record that could not be read

	// In place: a Record is too big for a connection thread's stack.
	void makeEmpty(Record& r)
	{
		r.version = kVersion;
		r.count = 0;
		r.phones.fill(Phone{});
	}

	std::size_t recordBytes(const Record& r)
	{
		return offsetof(Record, phones) + r.count * sizeof(Phone);
	}

	std::string_view text(const char* field, std::size_t cap)
	{
		const void* end = std::memchr(field, '\0', cap);
		return std::string_view(field, end == nullptr ? cap : static_cast<std::size_t>(static_cast<const char*>(end) - field));
	}

	bool isValidExt(std::string_view ext)
	{
		return !ext.empty() && ext.size() <= kMaxExtBytes &&
			std::all_of(ext.begin(), ext.end(), [](char c) {
				return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
					c == '.' || c == '-' || c == '_'; });
	}

	bool isSoundPhone(const Phone& p)
	{
		const std::string_view ext = text(p.ext, sizeof(p.ext));
		const std::string_view name = text(p.name, sizeof(p.name));
		return isValidExt(ext) && name.size() <= kMaxNameBytes && (name.empty() || isValidName(name)) &&
			p.color < kColors && p.needsPassword <= 1 && p.outside <= 1;
	}

	bool isSound(const Record& r, std::size_t bytes)
	{
		if (bytes < offsetof(Record, phones) || r.version != kVersion || r.count > kMaxPhones || bytes != recordBytes(r)) return false;
		for (std::size_t i = 0; i < r.count; ++i)
		{
			if (!isSoundPhone(r.phones[i])) return false;
		}
		return true;
	}

	Phone* findIn(Record& r, std::string_view ext)
	{
		const auto end = r.phones.begin() + r.count;
		const auto it = std::find_if(r.phones.begin(), end, [ext](const Phone& p) { return text(p.ext, sizeof(p.ext)) == ext; });
		return it == end ? nullptr : &*it;
	}

	Phone* findOrAdd(Record& r, std::string_view ext)
	{
		if (Phone* p = findIn(r, ext)) return p;
		if (r.count >= kMaxPhones) return nullptr;
		Phone& p = r.phones[r.count++];
		p = Phone{};
		p.outside = 1;
		std::memcpy(p.ext, ext.data(), ext.size());
		return &p;
	}

	// Caller holds g_tableMutex.
	void loadOnce()
	{
		if (g_loaded) return;
		g_loaded = true;
#if defined(ESP_PLATFORM)
		nvs_handle_t h;
		esp_err_t err = nvs_open("phones", NVS_READONLY, &h);
		std::size_t bytes = sizeof(g_table);
		if (err == ESP_OK)
		{
			err = nvs_get_blob(h, "book", &g_table, &bytes);
			nvs_close(h);
		}
		if (err == ESP_OK && isSound(g_table, bytes)) return;
		makeEmpty(g_table);
		if (err == ESP_ERR_NVS_NOT_FOUND) return;   // never saved
		g_unreadable = true;
		ESP_LOGE("phonebook", "the phone list could not be read (%s); every stored password is enforced", esp_err_to_name(err));
#else
		makeEmpty(g_table);
#endif
	}

#if !defined(ESP_PLATFORM)
	bool g_failNextSave = false;
#endif

	bool writeRecord(const Record& r)
	{
#if defined(ESP_PLATFORM)
		nvs_handle_t h;
		if (nvs_open("phones", NVS_READWRITE, &h) != ESP_OK) return false;
		const bool ok = nvs_set_blob(h, "book", &r, recordBytes(r)) == ESP_OK && nvs_commit(h) == ESP_OK;
		nvs_close(h);
		return ok;
#else
		if (g_failNextSave) { g_failNextSave = false; return false; }
		return isSound(r, recordBytes(r));
#endif
	}

	// Applies `change` to a copy, stores the copy, then shows it. A failed save changes nothing.
	template <class Change>
	Status commit(Change change)
	{
		std::lock_guard<std::mutex> save(g_saveMutex);
		bool repair = false;
		{
			std::lock_guard<std::mutex> table(g_tableMutex);
			loadOnce();
			g_staged = g_table;
			repair = g_unreadable;
		}
		// The lost list is replaced by this save, so who must give a password is written down now.
		if (repair)
		{
			for (const std::string& ext : SipSecretStore::securedExtensions())
			{
				if (!isValidExt(ext)) continue;
				if (Phone* p = findOrAdd(g_staged, ext)) p->needsPassword = 1;
			}
		}
		const Status s = change(g_staged);
		if (s != Status::Ok) return s;
		// Only a holder of g_saveMutex changes g_table, so it can be read here.
		if (!repair && std::memcmp(&g_staged, &g_table, sizeof(g_table)) == 0) return Status::Ok;
		const resetguard::WriteScope guard;
		if (!guard.allowed() || !writeRecord(g_staged)) return Status::NotSaved;
		std::lock_guard<std::mutex> table(g_tableMutex);
		g_table = g_staged;
		g_unreadable = false;
		return Status::Ok;
	}
}

void load()
{
	std::lock_guard<std::mutex> table(g_tableMutex);
	loadOnce();
}

bool isValidName(std::string_view name)
{
	if (name.empty() || name.size() > kMaxNameBytes) return false;
	for (std::size_t i = 0; i < name.size();)
	{
		const auto c = static_cast<unsigned char>(name[i]);
		if (c < 0x20 || c == 0x7F) return false;
		const std::size_t more = c < 0x80 ? 0 : (c >= 0xC2 && c <= 0xDF) ? 1 : (c >= 0xE0 && c <= 0xEF) ? 2 : (c >= 0xF0 && c <= 0xF4) ? 3 : name.size();
		if (more >= name.size() - i) return false;
		std::uint32_t code = more == 0 ? c : c & (0x3Fu >> more);
		for (std::size_t k = 1; k <= more; ++k)
		{
			const auto next = static_cast<unsigned char>(name[i + k]);
			if ((next & 0xC0) != 0x80) return false;
			code = (code << 6) | (next & 0x3Fu);
		}
		// Overlong forms, surrogates, C1 controls and the two noncharacters XML refuses.
		if ((more == 2 && code < 0x800) || (more == 3 && (code < 0x10000 || code > 0x10FFFF))) return false;
		if ((code >= 0xD800 && code <= 0xDFFF) || (code >= 0x80 && code < 0xA0) || code == 0xFFFE || code == 0xFFFF) return false;
		i += more + 1;
	}
	return true;
}

Status put(std::string_view ext, std::string_view name, std::uint8_t color)
{
	if (!isValidExt(ext)) return Status::BadExtension;
	if (!isValidName(name)) return Status::BadName;
	if (color >= kColors) return Status::BadColor;
	return commit([&](Record& r) {
		Phone* p = findOrAdd(r, ext);
		if (p == nullptr) return Status::Full;
		std::memset(p->name, 0, sizeof(p->name));
		std::memcpy(p->name, name.data(), name.size());
		p->color = color;
		return Status::Ok; });
}

Status setNeedsPassword(std::string_view ext, bool on)
{
	if (!isValidExt(ext)) return Status::BadExtension;
	return commit([&](Record& r) {
		Phone* p = on ? findOrAdd(r, ext) : findIn(r, ext);
		if (p == nullptr) return on ? Status::Full : Status::Ok;
		p->needsPassword = on ? 1 : 0;
		return Status::Ok; });
}

bool needsPassword(std::string_view ext)
{
	{
		std::lock_guard<std::mutex> table(g_tableMutex);
		loadOnce();
		if (const Phone* p = findIn(g_table, ext)) return p->needsPassword != 0;
		if (!g_unreadable) return false;
	}
	// The list is lost, so who had a password is not known: ask for every stored one.
	return SipSecretStore::hasSecret(std::string(ext));
}

Status setOutside(std::string_view ext, bool on)
{
	if (!isValidExt(ext)) return Status::BadExtension;
	return commit([&](Record& r) {
		Phone* p = findOrAdd(r, ext);
		if (p == nullptr) return Status::Full;
		p->outside = on ? 1 : 0;
		return Status::Ok; });
}

bool ringsOutside(std::string_view ext)
{
	std::lock_guard<std::mutex> table(g_tableMutex);
	loadOnce();
	const Phone* p = findIn(g_table, ext);
	return p == nullptr || p->outside != 0;
}

Status remove(std::string_view ext)
{
	return commit([&](Record& r) {
		const Phone* p = findIn(r, ext);
		if (p == nullptr) return Status::Ok;
		const auto at = r.phones.begin() + (p - r.phones.data());
		std::copy(at + 1, r.phones.begin() + r.count, at);
		r.phones[--r.count] = Phone{};
		return Status::Ok; });
}

bool clear()
{
	std::lock_guard<std::mutex> save(g_saveMutex);
	std::lock_guard<std::mutex> table(g_tableMutex);
	makeEmpty(g_table);
	g_loaded = true;
	g_unreadable = false;
#if defined(ESP_PLATFORM)
	nvs_handle_t h;
	const esp_err_t open = nvs_open("phones", NVS_READWRITE, &h);
	if (open != ESP_OK) return false;
	const bool ok = nvs_erase_all(h) == ESP_OK && nvs_commit(h) == ESP_OK;
	nvs_close(h);
	return ok;
#else
	return true;
#endif
}

bool at(std::size_t index, Phone& out)
{
	std::lock_guard<std::mutex> table(g_tableMutex);
	loadOnce();
	if (index >= g_table.count) return false;
	out = g_table.phones[index];
	return true;
}

Status restore(std::size_t count, FunctionRef<bool(std::size_t, Phone&)> fill, std::size_t& kept)
{
	kept = 0;
	const Status s = commit([&](Record& r) {
		makeEmpty(r);
		for (std::size_t i = 0; i < count && r.count < kMaxPhones; ++i)
		{
			Phone p{};
			if (!fill(i, p)) continue;
			const std::string_view ext = text(p.ext, sizeof(p.ext));
			if (!isSoundPhone(p) || findIn(r, ext) != nullptr) continue;
			r.phones[r.count++] = p;
		}
		kept = r.count;
		return Status::Ok; });
	if (s != Status::Ok) kept = 0;
	return s;
}

bool find(std::string_view ext, Phone& out)
{
	std::lock_guard<std::mutex> table(g_tableMutex);
	loadOnce();
	const Phone* p = findIn(g_table, ext);
	if (p == nullptr) return false;
	out = *p;
	return true;
}

#if !defined(ESP_PLATFORM)
void failNextSaveForTest() { g_failNextSave = true; }
void loseListForTest()
{
	std::lock_guard<std::mutex> table(g_tableMutex);
	makeEmpty(g_table);
	g_loaded = true;
	g_unreadable = true;
}
#endif
}
