// HttpRouteAlloc_test.cpp -- issue #410 done-when 4: the route allocation gate.
//
// Every route below is served through HttpServer::handleClient() ON THIS
// THREAD (handleClientForTest), so AllocGuard's per-thread count sees exactly
// what the route does. The count starts at the dispatch mark -- after the
// request has been read and parsed -- because request reading is done-when 2
// and still allocates for every route; the gate measures route work only
// (the dispatch table, the handler, the response).
//
// Each route is served twice and measured on the second pass, so first-use
// statics count as init, not per request.
//
// The gate: a route NOT on kAllocCeiling must allocate zero, and a route on it
// may not exceed its ceiling. Routes on the list still allocate today (#410 lands route by route); the test prints
// every route's count, so a route that has reached zero can be taken off the
// list, which is how the list shrinks to empty.
//
// The allowlist is a first reading of the code. The first host run prints the
// real per-route counts, and the list is corrected to match.
//
// Not exercised, and why:
//   - POST /api/ota/upload, /api/moh/upload: streamed before dispatch (never
//     reach the route table).
//   - GET /api/wifi/scan, POST /api/wifi/connect, /api/wifi/mode_ap: the radio.
//   - POST /api/email/test, telephony-config .../test and .../activate,
//     /api/moh/preview(/stop): network or RTP I/O.
//   - POST /api/factory-reset, /api/coredump/erase, /api/ota/reboot,
//     /api/configuring, /api/config/import, /api/registrar(/device), and
//     /api/admin/{login,logout,set-credential,set-owner-credential}: they
//     wipe, restart or change the credentials/session the pass depends on.

#include <gtest/gtest.h>

#include <cstdio>
#include <iostream>
#include <memory>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "AdminAuth.hpp"
#include "AllocCounter.hpp"
#include "DeviceConfig.hpp"
#include "HttpServer.hpp"
#include "RequestsHandler.hpp"

#if !defined(_WIN32) && !defined(_WIN64)   // socketpair(): POSIX host only

#include <sys/socket.h>
#include <unistd.h>

namespace
{
	thread_local std::size_t t_markCount = 0;
	thread_local bool t_marked = false;
	void markDispatch()
	{
		t_markCount = threadHeapAllocCount();
		t_marked = true;
	}

	struct Route
	{
		const char* name;       // how it is reported
		const char* method;
		const char* path;
		const char* body;       // form body for POST/PUT, "" for none
		bool authed;
	};

	const Route kRoutes[] = {
		{"GET /api/status (anonymous)", "GET", "/api/status", "", false},
		{"GET unknown path (404)",      "GET", "/no-such-route", "", false},
		{"GET /",                       "GET", "/", "", true},
		{"GET /index.html",             "GET", "/index.html", "", true},
		{"GET /api/status",             "GET", "/api/status", "", true},
		{"GET /metrics",                "GET", "/metrics", "", false},
		{"GET /api/syslog",             "GET", "/api/syslog", "", true},
		{"GET /setup/email",            "GET", "/setup/email", "", true},
		{"GET /api/email",              "GET", "/api/email", "", true},
		{"GET /setup/trunk",            "GET", "/setup/trunk", "", true},
		{"GET /api/trunk",              "GET", "/api/trunk", "", true},
		{"GET /api/moh",                "GET", "/api/moh", "", true},
		{"GET /api/cdr",                "GET", "/api/cdr", "", true},
		{"GET /api/pcap",               "GET", "/api/pcap", "", true},
		{"GET /api/coredump/info",      "GET", "/api/coredump/info", "", true},
		{"GET /api/coredump",           "GET", "/api/coredump", "", true},
		{"GET /api/trace",              "GET", "/api/trace", "", true},
		{"GET /api/diagnostics/pcap",   "GET", "/api/diagnostics/pcap", "", true},
		{"GET /api/telephony-config",   "GET", "/api/telephony-config", "", true},
		{"GET /api/e911-config",        "GET", "/api/e911-config", "", true},
		{"GET /api/sbc-mode",           "GET", "/api/sbc-mode", "", true},
		{"GET /api/multicast-paging",   "GET", "/api/multicast-paging", "", true},
		{"GET /api/did-mapping",        "GET", "/api/did-mapping", "", true},
		{"GET /api/config/export",      "GET", "/api/config/export", "", true},
		{"GET /api/ap-security",        "GET", "/api/ap-security", "", true},
		{"GET /api/registrar",          "GET", "/api/registrar", "", true},
		{"GET /api/pnp",                "GET", "/api/pnp", "", true},   // #826
		{"GET /api/zero-touch",         "GET", "/api/zero-touch", "", true},   // #826 part B
		{"GET /api/admin/status",       "GET", "/api/admin/status", "", true},
		{"GET /api/ota/status",         "GET", "/api/ota/status", "", true},
		{"POST /api/dnd",               "POST", "/api/dnd", "ext=101&enabled=1", true},
		{"POST /api/voicemail",         "POST", "/api/voicemail", "ext=101&enabled=1", true},
		{"POST /api/forward",           "POST", "/api/forward", "ext=101&type=busy&target=102", true},
		{"POST /api/group",             "POST", "/api/group", "ext=600&members=101,102&mode=ringall", true},
		{"POST /api/dialplan",          "POST", "/api/dialplan", "pattern=6XX&action=group&target=600", true},
		{"POST /api/syslog",            "POST", "/api/syslog", "host=", true},
		{"POST /api/kill",              "POST", "/api/kill", "callId=none", true},
		{"POST /api/media-tx",          "POST", "/api/media-tx", "nodelay=0", true},   // #985: leaves the flag off
	};

	// Routes that still allocate (see the file comment), with the most each may
	// allocate per request: BigDog2's first host run (#627). A ceiling may only
	// go DOWN: lower it when the printed count drops, remove the route at zero.
	// The list shrinking to empty is #410 done.
	const std::map<std::string, long> kAllocCeiling = {
		// #1048: the session token and the CSRF check no longer copy into strings, so
		// every gated route lost its two requireAdmin() allocations and a page that
		// renders the CSRF token keeps just that one string.
		{"GET /", 1}, {"GET /index.html", 1}, {"GET /setup/email", 1}, {"GET /setup/trunk", 1},
		{"GET /api/pcap", 1}, {"GET /api/diagnostics/pcap", 1},
		{"GET /api/trunk", 2}, {"GET /api/e911-config", 2},
		{"GET /api/email", 3},
		{"POST /api/dialplan", 6}, {"GET /api/config/export", 3},
	};

	struct RouteBench
	{
		std::unique_ptr<RequestsHandler> handler;
		HttpServer server{"127.0.0.1", 28413, nullptr};   // never start()ed
		std::string cookie;
		std::string csrf;

		RouteBench()
		{
			handler = std::make_unique<RequestsHandler>("10.0.0.1", 5060,
				[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
			server.attachHandler(handler.get());
			DeviceConfig::resetWifiForTest();   // /api/config/export escapes the SSID: a long one an earlier test left costs an allocation
			AdminAuth::clearCredential();
			EXPECT_TRUE(AdminAuth::setLoginCredential("admin", "gatepassword123"));
			const std::string token = AdminAuth::createSession(AdminAuth::Role::Owner);
			cookie = "pd_session=" + token;
			csrf = AdminAuth::sessionCsrf(token);
			HttpServer::setDispatchMarkForTest(&markDispatch);
		}
		~RouteBench()
		{
			HttpServer::setDispatchMarkForTest(nullptr);
			AdminAuth::clearCredential();
		}

		// Serve one request on THIS thread. Returns the route allocation count
		// (from the dispatch mark to the end), or -1 if dispatch was never reached.
		long serve(const Route& r, std::string* response = nullptr)
		{
			std::string req = std::string(r.method) + " " + r.path + " HTTP/1.1\r\n"
				"Host: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\n";
			if (r.authed) req += "Cookie: " + cookie + "\r\nX-CSRF: " + csrf + "\r\n";
			if (r.body[0])
			{
				req += "Content-Type: application/x-www-form-urlencoded\r\n"
				       "Content-Length: " + std::to_string(std::string(r.body).size()) + "\r\n\r\n" + r.body;
			}
			else
			{
				req += "\r\n";
			}

			int sv[2];
			if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { ADD_FAILURE() << "socketpair"; return -1; }
			::send(sv[1], req.data(), req.size(), MSG_NOSIGNAL);
			::shutdown(sv[1], SHUT_WR);
			std::string got;
			std::thread reader([&] {
				char buf[4096];
				for (ssize_t n; (n = ::recv(sv[1], buf, sizeof(buf), 0)) > 0;) got.append(buf, static_cast<size_t>(n));
			});
			t_marked = false;
			server.handleClientForTest(sv[0]);   // closes sv[0] itself
			const std::size_t end = threadHeapAllocCount();
			reader.join();
			::close(sv[1]);
			if (response) *response = got;
			return t_marked ? static_cast<long>(end - t_markCount) : -1;
		}
	};
}

TEST(HttpRouteAlloc, EveryRouteOffTheAllowlistAllocatesNothing)
{
	RouteBench b;
	for (const Route& r : kRoutes)
	{
		SCOPED_TRACE(r.name);
		b.serve(r);   // warm-up
		std::string resp;
		const long allocs = b.serve(r, &resp);
		std::cout << "[route-alloc] " << r.name << ": " << allocs
		          << " (" << resp.substr(0, resp.find("\r\n")) << ")\n";
		ASSERT_GE(allocs, 0) << r.name << " never reached the route table";
		const auto ceiling = kAllocCeiling.find(r.name);
		if (ceiling == kAllocCeiling.end())
		{
			EXPECT_EQ(allocs, 0) << r.name << " allocates per request and is not on the allowlist";
		}
		else
		{
			EXPECT_LE(allocs, ceiling->second) << r.name << " allocates more than its ceiling";
			if (allocs == 0)
				std::cout << "[route-alloc] " << r.name << " is now allocation-free: take it off the allowlist\n";
			else if (allocs < ceiling->second)
				std::cout << "[route-alloc] " << r.name << " is below its ceiling (" << ceiling->second
				          << "): lower it to " << allocs << "\n";
		}
	}
}

TEST(HttpRouteAlloc, TheGateSeesAnAllocatingRoute)
{
	// Positive control: the authenticated /api/config/export still allocates
	// (its ceiling is 3), so the gate must count something for it. A gate that
	// counted zero here would pass every route vacuously. (/metrics was the
	// control until #630 made it allocation-free, then /api/cdr until #1048,
	// then /api/telephony-config until #1033.)
	RouteBench b;
	const Route exp{"GET /api/config/export", "GET", "/api/config/export", "", true};
	b.serve(exp);
	EXPECT_GT(b.serve(exp), 0);
}

// The gate above serves an empty board. These two fill the tables with values too
// long for a std::string to hold in place, so a copy of any one of them would count.
TEST(HttpRouteAlloc, AFilledTelephonyTableIsServedWithoutAllocating)
{
	const std::string tapi = "test_route_alloc_tapicfg.cfg";
	const std::string did = "test_route_alloc_didmap.cfg";
	struct CleanUp
	{
		const std::string& a;
		const std::string& b;
		~CleanUp() { std::remove(a.c_str()); std::remove(b.c_str()); }
	} cleanUp{tapi, did};
	std::remove(tapi.c_str());
	std::remove(did.c_str());
	RouteBench b;
	b.handler->setTelephonyStorePathsForTest(tapi, did);
	TelephonyApiConfig::Slot s;
	s.type = TelephonyProviderType::Telephony;
	s.enabled = true;
	s.baseUrl = "https://pbx.example.com:5001/a-long-path";
	s.clientId = "a \"quoted\" client id";
	s.secret = "never-in-the-body";
	s.routeDn = "route-point-dn-0000000001";
	TelephonyApiConfig::Acceptance accept;
	accept.version = TelephonyApiConfig::kAcceptanceVersion;
	accept.role = static_cast<uint8_t>(AdminAuth::Role::Owner);
	accept.epoch = 1700000000;
	ASSERT_EQ(b.handler->setTelephonyConfigSlot(1, s, false, &accept), "");

	const Route tel{"GET /api/telephony-config", "GET", "/api/telephony-config", "", true};
	b.serve(tel);   // warm-up
	std::string resp;
	EXPECT_EQ(b.serve(tel, &resp), 0);

	auto empty = [](int i) {
		return "{\"index\":" + std::to_string(i) + ",\"type\":\"LOOPBACK\",\"enabled\":false,\"implemented\":true,"
			"\"active\":false,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\",\"secretSet\":false,"
			"\"accepted\":false,\"acceptanceMissing\":false,\"acceptedVersion\":0,\"acceptedBy\":\"\",\"acceptedAt\":0}";
	};
	const std::string want = "{\"acceptanceVersion\":1,\"slots\":[" + empty(0) +
		",{\"index\":1,\"type\":\"TELEPHONY-API\",\"enabled\":true,\"implemented\":true,\"active\":false,"
		"\"baseUrl\":\"https://pbx.example.com:5001/a-long-path\",\"clientId\":\"a \\\"quoted\\\" client id\","
		"\"routeDn\":\"route-point-dn-0000000001\",\"secretSet\":true,\"accepted\":true,\"acceptanceMissing\":false,"
		"\"acceptedVersion\":1,\"acceptedBy\":\"owner\",\"acceptedAt\":1700000000}," + empty(2) + "," + empty(3) + "]}";
	EXPECT_EQ(resp.substr(resp.find("\r\n\r\n") + 4), want);
}

TEST(HttpRouteAlloc, AFilledRegistrarRosterIsServedWithoutAllocating)
{
	RouteBench b;
	b.handler->adoptDeviceForTest("0200000000b1", "1001", RequestsHandler::DeviceState::Secured, /*locked=*/true);
	const Route reg{"GET /api/registrar", "GET", "/api/registrar", "", true};
	b.serve(reg);   // warm-up
	std::string resp;
	EXPECT_EQ(b.serve(reg, &resp), 0);
	EXPECT_EQ(resp.substr(resp.find("\r\n\r\n") + 4),
		"{\"attached\":true,\"mode\":\"learn\",\"devices\":[{\"mac\":\"0200000000b1\",\"extension\":\"1001\","
		"\"state\":\"secured\",\"online\":true,\"locked\":true,\"shared\":false,\"assigned\":false}]}");

	// A full table: the largest roster there is still fits the fixed buffer.
	const std::string ext(60, 'x');
	for (int i = 0; i < POCKETDIAL_MAX_CLIENTS - 1; ++i)
	{
		char mac[13];
		std::snprintf(mac, sizeof(mac), "0200000001%02x", static_cast<unsigned>(i) & 0xffu);
		b.handler->adoptDeviceForTest(mac, ext + std::to_string(1000 + i));
	}
	EXPECT_EQ(b.serve(reg, &resp), 0);
	EXPECT_EQ(resp.substr(0, resp.find("\r\n")), "HTTP/1.1 200 OK");
	std::size_t rows = 0;
	for (std::size_t at = resp.find("{\"mac\":"); at != std::string::npos; at = resp.find("{\"mac\":", at + 1)) ++rows;
	EXPECT_EQ(rows, static_cast<std::size_t>(POCKETDIAL_MAX_CLIENTS));
}

TEST(HttpRouteAlloc, TheLongestPassphraseIsServedWithoutAllocating)
{
	struct Restore
	{
		std::string psk = DeviceConfig::getApPsk();
		~Restore() { EXPECT_TRUE(DeviceConfig::setApPsk(psk)); }
	} restore;
	// Every character needs escaping, so this is also the longest body there is.
	ASSERT_TRUE(DeviceConfig::setApPsk(std::string(DeviceConfig::kMaxPskChars, '"')));
	RouteBench b;
	const Route sec{"GET /api/ap-security", "GET", "/api/ap-security", "", true};
	b.serve(sec);   // warm-up
	std::string resp;
	EXPECT_EQ(b.serve(sec, &resp), 0);
	std::string want = std::string("{\"secure\":") + (DeviceConfig::isApSecure() ? "true" : "false") + ",\"psk\":\"";
	for (std::size_t i = 0; i < DeviceConfig::kMaxPskChars; ++i) want += "\\\"";
	EXPECT_EQ(resp.substr(resp.find("\r\n\r\n") + 4), want + "\"}");
}

TEST(HttpRouteAlloc, TheConfigExportCountDoesNotDependOnAWifiSsidAnEarlierTestLeft)
{
	// The host's WiFi station mirror is process-global and DeviceConfig::clearAll()
	// leaves it alone, so ConfigExportImportTest.PasswordGatedRoundTrip... once left
	// "TestOfficeWifi" in it for every later test. jsonEscape() reserves for any
	// value of 8+ characters, and /api/config/export escapes the SSID: one more
	// allocation than the ceiling, in the shuffled orders that ran that test first.
	struct CleanUp { ~CleanUp() { DeviceConfig::resetWifiForTest(); } } cleanUp;
	ASSERT_TRUE(DeviceConfig::setWifiConfig("TestOfficeWifi", 1));
	RouteBench b;
	const Route exp{"GET /api/config/export", "GET", "/api/config/export", "", true};
	b.serve(exp);   // warm-up
	EXPECT_LE(b.serve(exp), kAllocCeiling.at("GET /api/config/export"));
}

#endif
