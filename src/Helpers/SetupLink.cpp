#include "SetupLink.hpp"

#include <algorithm>
#include <cstring>
#include <mutex>

#include "SipSecretStore.hpp"

namespace SetupLink
{
namespace
{
	using Clock = std::chrono::steady_clock;

	struct Link
	{
		Ext ext{};   // empty: free
		std::array<char, kTokenChars> token{};
		Clock::time_point made{};
	};

	std::mutex g_mutex;
	std::array<Link, kMaxLinks> g_links;

	bool isFor(const Link& l, std::string_view ext) { return l.ext[0] != '\0' && std::string_view(l.ext.data()) == ext; }
	bool isLive(const Link& l, Clock::time_point now) { return l.ext[0] != '\0' && now - l.made < kLifetime; }

	struct Writer
	{
		char* buf = nullptr;
		std::size_t cap = 0;
		std::size_t len = 0;
		bool full = false;

		Writer& raw(std::string_view v)
		{
			if (full || v.size() > cap - len) { full = true; return *this; }
			std::memcpy(buf + len, v.data(), v.size());
			len += v.size();
			return *this;
		}
		Writer& text(std::string_view v)   // escaped for XML and HTML, in text and in attributes
		{
			for (const char& c : v)
			{
				switch (c)
				{
					case '&':  raw("&amp;"); break;
					case '<':  raw("&lt;"); break;
					case '>':  raw("&gt;"); break;
					case '"':  raw("&quot;"); break;
					case '\'': raw("&#39;"); break;
					default:   raw(std::string_view(&c, 1));
				}
			}
			return *this;
		}
		Writer& quotedName(std::string_view v)   // a SIP quoted display name, then escaped
		{
			raw("&quot;");
			for (const char& c : v)
			{
				if (c == '"' || c == '\\') raw("\\");
				text(std::string_view(&c, 1));
			}
			return raw("&quot;");
		}
		Writer& entry(std::string_view name, std::string_view value)
		{
			return raw("  <entry name=\"").raw(name).raw("\" overwrite=\"true\">").text(value).raw("</entry>\n");
		}
		std::size_t done() const { return full ? 0 : len; }
	};

	// The look of the box's own pages, small enough to stand alone.
	constexpr std::string_view kHead =
		"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Set up this phone</title><style>"
		"body{margin:0;padding:24px 16px;background:#cfe3ef;color:#152238;font:18px/1.5 system-ui,sans-serif}"
		"main{max-width:440px;margin:0 auto;background:#fff;border-radius:28px;padding:28px 24px}"
		"h1{font-size:30px;line-height:1.15;margin:0 0 8px}h2{font-size:21px;margin:28px 0 4px}p{margin:6px 0 14px}"
		"a{color:#152238}.go{display:block;text-align:center;padding:16px;border-radius:999px;background:#152238;"
		"color:#fff;font-weight:700;font-size:20px;text-decoration:none;margin:10px 0}"
		".get{background:#fff;color:#152238;border:2px solid #152238}</style></head><body><main>";
	constexpr std::string_view kTail = "</main></body></html>";
}

std::string make(std::string_view ext, Clock::time_point now)
{
	if (ext.empty() || ext.size() > PhoneBook::kMaxExtBytes) return {};
	std::string token = SipSecretStore::makeRandomSecret(static_cast<int>(kTokenChars));
	if (token.size() != kTokenChars) return {};
	std::lock_guard<std::mutex> lock(g_mutex);
	auto slot = std::find_if(g_links.begin(), g_links.end(), [&](const Link& l) { return isFor(l, ext); });
	if (slot == g_links.end())
	{
		slot = std::find_if(g_links.begin(), g_links.end(), [&](const Link& l) { return !isLive(l, now); });
	}
	if (slot == g_links.end())
	{
		slot = std::min_element(g_links.begin(), g_links.end(), [](const Link& a, const Link& b) { return a.made < b.made; });
	}
	*slot = Link{};
	std::copy(ext.begin(), ext.end(), slot->ext.begin());
	std::copy(token.begin(), token.end(), slot->token.begin());
	slot->made = now;
	return token;
}

bool find(std::string_view token, Clock::time_point now, Ext& ext)
{
	if (token.size() != kTokenChars) return false;
	std::lock_guard<std::mutex> lock(g_mutex);
	const Link* match = nullptr;
	for (const Link& l : g_links)   // every byte of every link, so the time says nothing
	{
		unsigned char diff = 0;
		for (std::size_t i = 0; i < kTokenChars; ++i)
		{
			diff = static_cast<unsigned char>(diff | (static_cast<unsigned char>(l.token[i]) ^ static_cast<unsigned char>(token[i])));
		}
		if (diff == 0 && isLive(l, now)) match = &l;
	}
	if (match == nullptr) return false;
	ext = match->ext;
	return true;
}

bool isLiveFor(std::string_view ext, Clock::time_point now)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	for (const Link& l : g_links)
	{
		if (isFor(l, ext) && isLive(l, now)) return true;
	}
	return false;
}

void drop(std::string_view ext)
{
	std::lock_guard<std::mutex> lock(g_mutex);
	for (Link& l : g_links)
	{
		if (isFor(l, ext)) l = Link{};
	}
}

void clear()
{
	std::lock_guard<std::mutex> lock(g_mutex);
	g_links.fill(Link{});
}

std::size_t writeSettings(char* buf, std::size_t cap, const Page& p)
{
	Writer w{buf, cap};
	w.raw("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<config xmlns=\"http://www.linphone.org/xsds/lpconfig.xsd\">\n"
		" <section name=\"sip\">\n").entry("default_proxy", "0").raw(" </section>\n <section name=\"proxy_0\">\n");
	for (const std::string_view key : {std::string_view("reg_proxy"), std::string_view("reg_route")})
	{
		w.raw("  <entry name=\"").raw(key).raw("\" overwrite=\"true\">sip:").text(p.address)
			.raw(":5060;transport=udp</entry>\n");
	}
	w.raw("  <entry name=\"reg_identity\" overwrite=\"true\">").quotedName(p.name.empty() ? p.ext : p.name)
		.raw(" &lt;sip:").text(p.ext).raw("@").text(p.address).raw("&gt;</entry>\n")
		.entry("reg_expires", "3600").entry("reg_sendregister", "1").entry("publish", "0").raw(" </section>\n");
	if (!p.ha1.empty())
	{
		w.raw(" <section name=\"auth_info_0\">\n").entry("username", p.ext).entry("ha1", p.ha1)
			.entry("realm", p.realm).entry("domain", p.address).entry("algorithm", "MD5").raw(" </section>\n");
	}
	return w.raw("</config>\n").done();
}

std::size_t writePage(char* buf, std::size_t cap, const Page& p)
{
	Writer w{buf, cap};
	w.raw(kHead).raw("<h1>").text(p.name.empty() ? p.ext : p.name).raw("</h1><p>This makes this phone <b>")
		.text(p.name.empty() ? p.ext : p.name).raw("</b>. Other phones dial <b>").text(p.ext).raw("</b> to reach it.</p>"
		"<h2>1. Get the free Linphone app</h2>"
		"<p>Already have it? Go to step 2. If the store won't open, you are on the box's own Wi-Fi, which has no internet. "
		"Use your normal Wi-Fi or cell data to get the app, then join the box's Wi-Fi again and scan the code again.</p>"
		"<a class=\"go get\" href=\"https://apps.apple.com/app/linphone/id360065638\">iPhone</a>"
		"<a class=\"go get\" href=\"https://play.google.com/store/apps/details?id=org.linphone\">Android</a>"
		"<h2>2. Set it up</h2><p>Be on the same Wi-Fi as the box.</p>");
	if (p.apple)
	{
		// The app puts https:// in front of a linphone-config: link that lacks it, so the button
		// below fails on every iPhone. The app's own scanner takes the code as it is.
		w.raw("<p>Open Linphone and say yes to what it asks. Tap <b>Scan QR code</b>, then point it at the same code again.</p>"
			"<p>The code works for 15 minutes.</p>"
			// The app says so whenever it cannot load the settings, and ignores a code it just tried.
			"<h2>It says Invalid URI?</h2><p>Check the Wi-Fi first. Then, in the iPhone's Settings, open Privacy &amp; Security, "
			"tap <b>Local Network</b> and turn Linphone on. Close Linphone and scan again.</p>").raw(kTail);
		return w.done();
	}
	w.raw("<a class=\"go\" href=\"linphone-config:http://").text(p.httpHost).raw("/p/").text(p.token)
		.raw(".xml\">Set up this phone</a>"
		"<p>Nothing happened? Check that the Linphone app is installed, then tap the button again.</p>"
		"<p>This page works for 15 minutes.</p>").raw(kTail);
	return w.done();
}

std::string_view gonePage()
{
	return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
		"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>This code has run out</title><style>"
		"body{margin:0;padding:24px 16px;background:#cfe3ef;color:#152238;font:18px/1.5 system-ui,sans-serif}"
		"main{max-width:440px;margin:0 auto;background:#fff;border-radius:28px;padding:28px 24px}"
		"h1{font-size:30px;line-height:1.15;margin:0 0 8px}</style></head><body><main>"
		"<h1>This code has run out</h1><p>This code is too old. On the Pocket-Dial page, tap the phone, "
		"show its setup code, and scan the new one.</p></main></body></html>";
}
}
