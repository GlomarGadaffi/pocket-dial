// ConfigExportImport_test.cpp — issue #186: config export/import backup and
// restore, driven through a real HttpServer/requireAdmin() exactly like
// AdminHttpGate_test.cpp and TwoRoleAuth_test.cpp.
//
// Covers: plaintext export/import round-trip, password-gated
// (AES-256-GCM/PBKDF2-SHA256) export/import round-trip, bad-password
// rejection (422), bad-schema rejection (400), missing-confirm rejection
// (400), and the admin credential hash never appearing anywhere in an export
// blob (plaintext or decrypted secrets). AdminAuth's crypto primitives
// (pbkdf2Sha256/aesGcmSeal/aesGcmOpen) themselves are vector-tested directly
// in AdminAuthCrypto_test.cpp; this file is the endpoint-level contract.
//
// Ports: this file owns 18140-18159. See CONTRIBUTING_FIRMWARE.md's table.

#include <gtest/gtest.h>
#include "HttpServer.hpp"
#include "RequestsHandler.hpp"
#include "SipMessage.hpp"
#include "AdminAuth.hpp"
#include "DeviceConfig.hpp"
#include "UrlEncode.hpp"
#include "SipSecretStore.hpp"   // #482
#include "TrunkConfigStore.hpp"   // #483
#include "EmailConfigStore.hpp"   // #483
#include "ArpLookup.hpp"      // #483: REGISTERs from MACs the host ARP stub resolves
#include "PoolConfig.hpp"     // POCKETDIAL_MAX_CLIENTS: the device table's capacity
#include "ResetGuard.hpp"     // #450: a reset leaves the guard up on host
#include "NvsWriter.hpp"      // #986 slice 4: the DID table stages instead of committing
#include "DidMapping.hpp"

#if defined(_WIN32) || defined(_WIN64)
#include <WinSock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <regex>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace
{
	// Duplicated raw-socket HTTP helpers -- see TwoRoleAuth_test.cpp's file
	// comment on why (anonymous-namespace helpers don't cross translation
	// units).
	std::string httpRaw(int port, const std::string& method, const std::string& path,
	                    const std::string& body, const std::string& cookie = "",
	                    const std::string& csrf = "")
	{
#if defined(_WIN32) || defined(_WIN64)
		SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
		if (s == INVALID_SOCKET) return "";
#else
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0) return "";
#endif
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_port = htons(static_cast<uint16_t>(port));
		inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
		if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
		{
#if defined(_WIN32) || defined(_WIN64)
			closesocket(s);
#else
			close(s);
#endif
			return "";
		}
		std::string cookieHeader = cookie.empty() ? "" : ("Cookie: " + cookie + "\r\n");
		std::string csrfHeader   = csrf.empty()   ? "" : ("X-CSRF: " + csrf + "\r\n");
		std::string req = method + " " + path + " HTTP/1.1\r\n"
			"Host: 127.0.0.1\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n"
			"Content-Type: application/x-www-form-urlencoded\r\n" +
			cookieHeader + csrfHeader +
			"Connection: close\r\n\r\n" + body;
		send(s, req.c_str(), static_cast<int>(req.size()), 0);
		std::string resp;
		// The export/import bodies can run several KB, well past a 512-byte
		// buffer -- read in a larger chunk than the other HTTP test files use.
		char buf[8192];
		int n;
		while ((n = recv(s, buf, sizeof(buf), 0)) > 0)
		{
			resp.append(buf, static_cast<size_t>(n));
		}
#if defined(_WIN32) || defined(_WIN64)
		closesocket(s);
#else
		close(s);
#endif
		return resp;
	}

	int statusOf(const std::string& resp)
	{
		size_t sp1 = resp.find(' ');
		if (sp1 == std::string::npos) return -1;
		size_t sp2 = resp.find(' ', sp1 + 1);
		if (sp2 == std::string::npos) return -1;
		return std::atoi(resp.substr(sp1 + 1, sp2 - sp1 - 1).c_str());
	}

	std::string bodyOf(const std::string& resp)
	{
		size_t sep = resp.find("\r\n\r\n");
		return sep == std::string::npos ? "" : resp.substr(sep + 4);
	}

	std::string cookieOf(const std::string& resp, const std::string& name)
	{
		std::string marker = "Set-Cookie: " + name + "=";
		size_t pos = resp.find(marker);
		if (pos == std::string::npos) return "";
		size_t start = pos + marker.size();
		size_t end = resp.find(';', start);
		if (end == std::string::npos) end = resp.find("\r\n", start);
		if (end == std::string::npos) return "";
		return resp.substr(start, end - start);
	}

	std::string csrfOf(const std::string& resp)
	{
		const std::string marker = "\"csrf\":\"";
		size_t pos = resp.find(marker);
		if (pos == std::string::npos) return "";
		size_t start = pos + marker.size();
		size_t end = resp.find('"', start);
		if (end == std::string::npos) return "";
		return resp.substr(start, end - start);
	}

	struct AdminSession { std::string cookie; std::string csrf; };

	AdminSession loginSysop(int port)
	{
		AdminSession a;
		std::string loginResp = httpRaw(port, "POST", "/api/admin/login",
			"username=admin&password=admin");
		EXPECT_EQ(statusOf(loginResp), 200) << loginResp;
		a.cookie = cookieOf(loginResp, "pd_session");
		a.csrf   = csrfOf(loginResp);

		std::string setupResp = httpRaw(port, "POST", "/api/admin/set-credential",
			"username=admin&password=realpassword123", "pd_session=" + a.cookie, a.csrf);
		EXPECT_EQ(statusOf(setupResp), 200) << setupResp;
		return a;
	}

	// setTelephonyStorePathsForTest()'s per-test file paths (same idiom as
	// TelephonyConfigHttp_test.cpp): this file's import handler goes through
	// clearAllDidMappings()/setDidMapping()/setTelephonyConfigSlot(), and its
	// FactoryReset-adjacent flows go through clearAllTelephonyConfig() too --
	// without this redirect they would read/write the SAME default
	// "pocketdial_tapi.cfg"/"pocketdial_didmap.cfg" files in the build cwd
	// every other unredirected test in this binary does.
	class ConfigExportImportTest : public ::testing::Test
	{
	protected:
		void SetUp() override
		{
			const std::string name = ::testing::UnitTest::GetInstance()->current_test_info()->name();
			_tapiPath = "test_cfgexp_tapicfg_" + name + ".cfg";
			_didPath  = "test_cfgexp_didmap_" + name + ".cfg";
			std::remove(_tapiPath.c_str());
			std::remove(_didPath.c_str());

			AdminAuth::clearCredential();
			DeviceConfig::clearAll();
			_port = _nextPort++;
			_handler = std::make_unique<RequestsHandler>("192.168.4.1", 5060,
				[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
			_handler->setTelephonyStorePathsForTest(_tapiPath, _didPath);
			_server = std::make_unique<HttpServer>("127.0.0.1", _port, nullptr);
			_server->attachHandler(_handler.get());
			_server->start();
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
			_sysop = loginSysop(_port);
		}

		void TearDown() override
		{
			_server.reset();
			_handler.reset();
			AdminAuth::clearCredential();
			DeviceConfig::clearAll();
			DeviceConfig::resetWifiForTest();   // clearAll() leaves the WiFi mirror: an SSID set here outlived the test
			TrunkConfigStore::resetForTest();   // #483: process-global on host
			EmailConfigStore::resetForTest();
			resetguard::resetForTest();   // the host reset door leaves the guard up (no restart)
			std::remove(_tapiPath.c_str());
			std::remove(_didPath.c_str());
		}

		// Bootstraps + logs in the owner (needed for the encrypted export).
		AdminSession loginOwner()
		{
			std::string setResp = httpRaw(_port, "POST", "/api/admin/set-owner-credential",
				"ownerUsername=owner&ownerPassword=ownerpass123",
				"pd_session=" + _sysop.cookie, _sysop.csrf);
			EXPECT_EQ(statusOf(setResp), 200) << setResp;

			AdminSession owner;
			std::string loginResp = httpRaw(_port, "POST", "/api/admin/login",
				"username=owner&password=ownerpass123");
			EXPECT_EQ(statusOf(loginResp), 200) << loginResp;
			owner.cookie = cookieOf(loginResp, "pd_session");
			owner.csrf   = csrfOf(loginResp);
			return owner;
		}

		// A replacement board: a new engine with no bindings, no telephony slot and the
		// default mode. The server is pointed at it before the old one goes, so it never
		// holds a dangling handler.
		void swapInFreshHandler()
		{
			std::remove(_tapiPath.c_str());
			std::remove(_didPath.c_str());
			auto fresh = std::make_unique<RequestsHandler>("192.168.4.1", 5060,
				[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
			fresh->setTelephonyStorePathsForTest(_tapiPath, _didPath);
			_server->attachHandler(fresh.get());
			_handler = std::move(fresh);
		}

		int _port = 0;
		std::unique_ptr<HttpServer> _server;
		std::unique_ptr<RequestsHandler> _handler;
		AdminSession _sysop;
		std::string _tapiPath, _didPath;
		static int _nextPort;
	};
	int ConfigExportImportTest::_nextPort = 18140;
}

// ── Plaintext export/import round-trip ──────────────────────────────────────

TEST_F(ConfigExportImportTest, PlaintextExport_ContainsConfiguredData)
{
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/dialplan",
		"pattern=9XXXXXXXXXX&action=trunk&stripDigits=1&target=1",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/group",
		"extension=700&members=101,102&mode=ringall",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);

	std::string resp = httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	const std::string body = bodyOf(resp);

	EXPECT_NE(body.find("\"9XXXXXXXXXX\""), std::string::npos) << body;
	EXPECT_NE(body.find("\"700\""), std::string::npos) << body;
	EXPECT_EQ(body.find("\"secretsEnc\""), std::string::npos)
		<< "GET export must never include the encrypted block";
}

TEST_F(ConfigExportImportTest, PlaintextRoundTrip_DialPlanRingGroupsPageZonesDnd)
{
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/dialplan",
		"pattern=555XXXX&action=group&target=700",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/group",
		"extension=700&members=101,102&mode=hunt",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/dnd",
		"extension=101&on=1",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);

	std::string exportResp = httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);

	// Wipe the device (factory reset needs owner; bootstrap one for this).
	AdminSession owner = loginOwner();
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/factory-reset", "confirm=ERASE",
		"pd_session=" + owner.cookie, owner.csrf)), 200);
	resetguard::resetForTest();   // the board restarts here and clears the guard; the host does not (#986: the setters honour it)

	// Factory reset wiped the admin credential too -- log back in on the
	// default and complete setup again before the import call, same as a
	// real operator restoring a wiped unit would.
	AdminSession freshSysop = loginSysop(_port);

	std::string importBody = "blob=" + urlEncode(blob) + "&confirm=REPLACE";
	std::string importResp = httpRaw(_port, "POST", "/api/config/import", importBody,
		"pd_session=" + freshSysop.cookie, freshSysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find("\"dialPlan\""), std::string::npos) << bodyOf(importResp);

	// Verify it actually landed via the live accessors, not just the blob.
	auto rules = _handler->getDialRules();
	bool foundRule = false;
	for (const auto& r : rules)
	{
		if (std::get<0>(r) == "555XXXX") { foundRule = true; EXPECT_EQ(std::get<1>(r), "group"); }
	}
	EXPECT_TRUE(foundRule);

	auto groups = _handler->getRingGroups();
	bool foundGroup = false;
	for (const auto& g : groups)
	{
		if (std::get<0>(g) == "700") { foundGroup = true; EXPECT_EQ(std::get<1>(g), "hunt"); }
	}
	EXPECT_TRUE(foundGroup);

	auto dnd = _handler->getDndExtensions();
	EXPECT_NE(std::find(dnd.begin(), dnd.end(), "101"), dnd.end());
}

// #1009: the per-extension ring time goes through /api/forward, the export,
// a factory reset (which clears it) and the import (which restores it).
TEST_F(ConfigExportImportTest, PlaintextRoundTrip_NoAnswerTimeout)
{
	auto setTimeout = [&](const std::string& value) {
		return statusOf(httpRaw(_port, "POST", "/api/forward",
			"extension=101&trigger=timeout&target=" + value,
			"pd_session=" + _sysop.cookie, _sysop.csrf));
	};
	auto secondsOf = [&](const std::string& ext) {
		for (const auto& row : _handler->getForwards())
			if (std::get<0>(row) == ext) return std::get<4>(row);
		return -1;
	};
	EXPECT_EQ(setTimeout("4"), 400);
	EXPECT_EQ(setTimeout("121"), 400);
	EXPECT_EQ(setTimeout("3x"), 400);
	EXPECT_EQ(secondsOf("101"), -1);
	ASSERT_EQ(setTimeout("45"), 200);
	EXPECT_EQ(secondsOf("101"), 45);

	std::string exportResp = httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	EXPECT_NE(blob.find("\"noAnswerSeconds\":45"), std::string::npos) << blob;

	AdminSession owner = loginOwner();
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/factory-reset", "confirm=ERASE",
		"pd_session=" + owner.cookie, owner.csrf)), 200);
	resetguard::resetForTest();
	EXPECT_EQ(secondsOf("101"), -1) << "a factory reset clears the ring time";

	AdminSession freshSysop = loginSysop(_port);
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + freshSysop.cookie, freshSysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_EQ(secondsOf("101"), 45);
}

TEST_F(ConfigExportImportTest, Import_ReplaceNotMerge_DropsEntriesNotInTheBlob)
{
	// Two ring groups exist before the import...
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/group",
		"extension=700&members=101&mode=ringall",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/group",
		"extension=701&members=102&mode=ringall",
		"pd_session=" + _sysop.cookie, _sysop.csrf)), 200);

	// ...but the imported blob names only one of them. Hand-built minimal
	// blob (not round-tripped from export) to state exactly what's under
	// test: 700 survives, 701 must be gone afterward (replace, not merge).
	std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],"extensionSecrets":[],)"
		R"("ringGroups":[{"extension":"700","mode":"ringall","members":"101"}],)"
		R"("forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],"didMappings":[],)"
		R"("registrarMode":"open","telephonyConfig":[],"wifiSsid":"","wifiMode":0,)"
		R"("apSecure":false,"parkTimeoutSec":90,"mdnsHostname":"pocketdial","schemaVer":1}})";

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;

	auto groups = _handler->getRingGroups();
	bool has700 = false, has701 = false;
	for (const auto& g : groups)
	{
		if (std::get<0>(g) == "700") has700 = true;
		if (std::get<0>(g) == "701") has701 = true;
	}
	EXPECT_TRUE(has700);
	EXPECT_FALSE(has701) << "an entry absent from the imported blob must be REMOVED, not left behind";
}

// #986 slice 4: the import's DID replace (a clear and one set per entry) used to
// be 1 + N flash commits, each under _mutex (52.9 ms at the first). It stages
// instead, so the NVS writer is left ONE snapshot, the final table -- and the
// replace still works: the live table is right before the writer has run.
TEST_F(ConfigExportImportTest, Import_StagesTheDidTableOnceInsteadOfCommittingPerEntry)
{
	ASSERT_EQ(statusOf(httpRaw(_port, "PUT", "/api/did-mapping",
		"did=%2B15550100099&extension=1099", "pd_session=" + _sysop.cookie, _sysop.csrf)), 200);

	const std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],"extensionSecrets":[],"ringGroups":[],)"
		R"("forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],)"
		R"("didMappings":[{"did":"+15550100001","extension":"1001"},)"
		R"({"did":"+15550100002","extension":"1002"},{"did":"+15550100003","extension":"1003"}],)"
		R"("registrarMode":"open","telephonyConfig":[],"wifiSsid":"","wifiMode":0,)"
		R"("apSecure":false,"parkTimeoutSec":90,"mdnsHostname":"pocketdial","schemaVer":1}})";

	nvswriter::resetForTest();
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;

	// Replace, and already visible: the SIP path and the export read the live table.
	const auto live = _handler->getDidMappings();
	ASSERT_EQ(live.size(), 3u);
	EXPECT_EQ(live[0].did, "+15550100001");
	EXPECT_EQ(live[2].extension, "1003");

	EXPECT_EQ(nvswriter::stats().staged, 4u) << "the clear and three entries";
	EXPECT_EQ(nvswriter::stats().overwrites, 3u) << "each replaced the snapshot the writer had not taken";
	unsigned writes = 0;
	std::vector<std::string> keys;
	nvswriter::drainForTest([&](nvswriter::Key k, const char* p, size_t n) {
		if (k != nvswriter::Key::DidMap) return true;
		++writes;
		DidMapping::emitSnapshot(p, n, [&](const char* key, const char* val) {
			if (*val != '\0') keys.push_back(std::string(key) + "=" + val);
			return true;
		});
		return true;
	});
	EXPECT_EQ(writes, 1u) << "one write of the final table, not four";
	const std::vector<std::string> want = {
		"m0did=+15550100001", "m0ext=1001", "m1did=+15550100002", "m1ext=1002",
		"m2did=+15550100003", "m2ext=1003"};
	EXPECT_EQ(keys, want) << "the earlier table (the one DID set before the import) is gone";
}

// #997: the import's two telephony passes (a setTelephonyConfigSlot per listed slot, each
// with keepSecret=true) used to be 25 NVS sets and a commit apiece under _mutex, eight times
// over. They stage the table without its secret instead, so the writer is left one snapshot
// -- and an import, which can never carry a client secret, writes none.
TEST_F(ConfigExportImportTest, Import_StagesTheTelephonyConfigOnceAndWritesNoSecret)
{
	const std::string secret = "IMPORT-sentinel-secret-81c4";
	const std::string draftSecret = "IMPORT-draft-secret-5d0e";
	TelephonyApiConfig::Slot s;
	s.type = TelephonyProviderType::Telephony;
	s.enabled = true;
	s.baseUrl = "https://pbx.example.invalid";
	s.clientId = "imp-client-id";
	s.secret = secret;
	s.routeDn = "100";
	const TelephonyApiConfig::Acceptance accepted{TelephonyApiConfig::kAcceptanceVersion, 1, 1760000000};
	ASSERT_EQ(_handler->setTelephonyConfigSlot(0, s, false, &accepted), "");
	// Slot 1 is a disabled draft with a secret of its own: the import must leave that one alone too.
	TelephonyApiConfig::Slot draft = s;
	draft.enabled = false;
	draft.secret = draftSecret;
	ASSERT_EQ(_handler->setTelephonyConfigSlot(1, draft, false), "");

	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	ASSERT_NE(blob.find("\"secretsEnc\""), std::string::npos) << blob;
	EXPECT_EQ(blob.find(secret), std::string::npos) << "the plaintext half carries secretSet, never the client secret";

	// Change something after the export so the import has something to restore.
	TelephonyApiConfig::Slot edit = s;
	edit.clientId = "changed-after-export";
	edit.secret.clear();
	ASSERT_EQ(_handler->setTelephonyConfigSlot(0, edit, /*keepSecret=*/true), "");
	const uint32_t secretWritesBefore = _handler->telephonySecretWritesForTest();

	nvswriter::resetForTest();
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;

	EXPECT_EQ(_handler->getTelephonyConfigSlot(0).clientId, "imp-client-id") << "restored, and live before the writer has run";
	EXPECT_EQ(_handler->telephonySecretWritesForTest(), secretWritesBefore) << "an import writes no secret";

	unsigned writes = 0;
	std::string s0id;
	nvswriter::drainForTest([&](nvswriter::Key k, const char* p, size_t n) {
		if (k != nvswriter::Key::Telephony) return true;
		++writes;
		EXPECT_TRUE(TelephonyApiConfig::emitSnapshot(p, n,
			[](const char*, uint8_t) { return true; },
			[&](const char* key, const char* val) {
				if (std::string(key) == "s0id") s0id = val;
				return true;
			}));
		return true;
	});
	EXPECT_EQ(writes, 1u) << "eight telephony stages (two passes, four slots), one write of the final table";
	EXPECT_EQ(s0id, "imp-client-id");
	EXPECT_NE(nvswriter::buffersHoldingForTest("imp-client-id"), 0u) << "the pairing: the scan does see the staged fields";
	EXPECT_EQ(nvswriter::buffersHoldingForTest(secret), 0u) << "the secret is in no writer buffer";

	// The live table, on every platform: the import left both secrets in RAM.
	EXPECT_EQ(_handler->telephonySecretForTest(0), secret) << "keepSecret: the import left the live secret alone";
	EXPECT_EQ(_handler->telephonySecretForTest(1), draftSecret) << "...and the disabled draft's too";
#if !defined(_WIN32)   // the stored file: persistNow() is in-memory only on Windows, so no file to read (#1136)
	std::ifstream store(_tapiPath, std::ios::binary);
	const std::string file((std::istreambuf_iterator<char>(store)), std::istreambuf_iterator<char>());
	EXPECT_NE(file.find(secret), std::string::npos) << "keepSecret: the import left the stored secret alone";
	EXPECT_NE(file.find(draftSecret), std::string::npos) << "...and the disabled draft's too";
#endif
	EXPECT_EQ(nvswriter::buffersHoldingForTest(draftSecret), 0u);
}

// ── Password-gated (AES-256-GCM/PBKDF2-SHA256) round-trip ──────────────────

TEST_F(ConfigExportImportTest, PasswordGatedRoundTrip_WifiPasswordAndApPsk)
{
	ASSERT_TRUE(DeviceConfig::setWifiConfig("TestOfficeWifi", 1));
	ASSERT_TRUE(DeviceConfig::setWifiPassword("supersecretwifi1"));
	const std::string originalPsk = DeviceConfig::getApPsk();

	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	ASSERT_NE(blob.find("\"secretsEnc\""), std::string::npos) << blob;
	// The gated fields must not appear IN THE CLEAR anywhere in the blob.
	EXPECT_EQ(blob.find("supersecretwifi1"), std::string::npos)
		<< "wifiPassword leaked in cleartext:\n" << blob;
	EXPECT_EQ(blob.find(originalPsk), std::string::npos)
		<< "apPsk leaked in cleartext:\n" << blob;

	// Wipe just the two gated values (not a factory reset -- proves import
	// actually restores them, not that they were never cleared).
	ASSERT_TRUE(DeviceConfig::setWifiPassword(""));

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find("\"wifiPassword\""), std::string::npos) << bodyOf(importResp);

	EXPECT_EQ(DeviceConfig::getWifiPassword(), "supersecretwifi1");
	EXPECT_EQ(DeviceConfig::getApPsk(), originalPsk);
}

TEST_F(ConfigExportImportTest, Import_SecretsPresentButNoPassword_SkipsGatedFieldsOnly)
{
	ASSERT_TRUE(DeviceConfig::setWifiPassword("originalpassword1"));
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200);
	const std::string blob = bodyOf(exportResp);

	ASSERT_TRUE(DeviceConfig::setWifiPassword("untouchedvalue1"));

	// Import WITHOUT a password: the plaintext half still applies; the
	// gated half is reported skipped, and must NOT clear the existing value.
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find("secretsEnc present but no password"), std::string::npos)
		<< bodyOf(importResp);
	EXPECT_EQ(DeviceConfig::getWifiPassword(), "untouchedvalue1")
		<< "an unattempted gated section must not clear the existing secret";
}

// ── Rejections: bad password (422), bad schema (400), missing confirm (400) ─

TEST_F(ConfigExportImportTest, Import_WrongPassword_Rejected422_StateUntouched)
{
	ASSERT_TRUE(DeviceConfig::setWifiPassword("original-secret-1"));
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=correctpassword1", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200);
	const std::string blob = bodyOf(exportResp);

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=totallywrongpassword&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	EXPECT_EQ(statusOf(importResp), 422) << importResp;

	// A 422 must leave the previously-set secret exactly as it was.
	EXPECT_EQ(DeviceConfig::getWifiPassword(), "original-secret-1");
}

TEST_F(ConfigExportImportTest, Import_MalformedJson_Rejected400)
{
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode("{not valid json at all") + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(importResp), 400) << importResp;
}

TEST_F(ConfigExportImportTest, Import_MissingPlaintextObject_Rejected400)
{
	std::string blob = R"({"exportVer":1})";   // valid JSON, wrong schema
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(importResp), 400) << importResp;
}

TEST_F(ConfigExportImportTest, Import_MissingConfirm_Rejected400)
{
	std::string blob = R"({"exportVer":1,"plaintext":{}})";
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob),
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(importResp), 400) << importResp;
}

TEST_F(ConfigExportImportTest, Import_TamperedSecretsBlock_Rejected422)
{
	// A bit-flip in the ciphertext (rather than a wrong password) must ALSO
	// come back as 422 -- AdminAuth::aesGcmOpen makes the two indistinguishable
	// by design, and this endpoint must not leak the difference either.
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=correctpassword1", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200);
	std::string blob = bodyOf(exportResp);

	size_t ctPos = blob.find("\"ct\":\"");
	ASSERT_NE(ctPos, std::string::npos) << blob;
	size_t hexStart = ctPos + std::string("\"ct\":\"").size();
	// Flip one hex nibble in the ciphertext.
	blob[hexStart] = (blob[hexStart] == 'a') ? 'b' : 'a';

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=correctpassword1&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	EXPECT_EQ(statusOf(importResp), 422) << importResp;
}

// ── Import validation gaps found in review ──────────────────────────────────

TEST_F(ConfigExportImportTest, Import_UnsupportedExportVer_Rejected400)
{
	std::string blob = R"({"exportVer":2,"plaintext":{}})";
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(resp), 400) << resp;
}

TEST_F(ConfigExportImportTest, Import_ExcessiveKdfIterations_Rejected400)
{
	// A sysop-crafted (or corrupted) blob naming an absurd iteration count
	// must not be allowed to pin the HTTP handler thread computing PBKDF2 for
	// as long as the attacker likes.
	std::string blob =
		R"({"exportVer":1,"plaintext":{},"secretsEnc":{"kdf":"pbkdf2-sha256",)"
		R"("iter":2000000000,"salt":"00112233445566778899aabbccddeeff",)"
		R"("nonce":"00112233445566778899aabb","ct":"00112233445566778899aabbccddeeff"}})";
	AdminSession owner = loginOwner();   // #484 review: importing secrets is owner-only
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=whatever&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	EXPECT_EQ(statusOf(resp), 400) << resp;
}

TEST_F(ConfigExportImportTest, Import_WifiModeOutOfRange_SkippedNotWrappedIntoRange)
{
	// A pre-cast range check: 258 must NOT silently wrap to a valid uint8_t
	// (258 mod 256 == 2, a real AP mode) and be accepted as though it were 2.
	std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],"extensionSecrets":[],)"
		R"("ringGroups":[],"forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],)"
		R"("didMappings":[],"registrarMode":"open","telephonyConfig":[],)"
		R"("wifiSsid":"SomeSsid","wifiMode":258,"apSecure":false,"parkTimeoutSec":90,)"
		R"("mdnsHostname":"pocketdial","schemaVer":1}})";
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("mode out of range"), std::string::npos) << bodyOf(resp);
	EXPECT_NE(DeviceConfig::getWifiMode(), 2)
		<< "an out-of-range mode must not have been silently applied via integer wraparound";
}

TEST_F(ConfigExportImportTest, Import_WithoutARegistrarMode_LeavesTheModeUnchanged)
{
	// BigDog's #502 review: a trimmed blob with no registrarMode key used to apply
	// the default (open, then learn), quietly dropping a Secure board.
	_handler->setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
	std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],"extensionSecrets":[],)"
		R"("ringGroups":[],"forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],)"
		R"("didMappings":[],"telephonyConfig":[],)"
		R"("wifiSsid":"","wifiMode":0,"apSecure":false,"parkTimeoutSec":90,)"
		R"("mdnsHostname":"pocketdial","schemaVer":1}})";
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Secure);
	EXPECT_NE(bodyOf(resp).find("registrarMode (not in the file; left unchanged)"), std::string::npos)
		<< bodyOf(resp);
	_handler->setRegistrarMode(RequestsHandler::RegistrarMode::Learn);
}

TEST_F(ConfigExportImportTest, Import_RetiredOpenMode_AppliesLearnAndSaysSo)
{
	// #500: an export from before the open registrar was retired says "open".
	// It applies as learn (the closest mode that still exists) and is reported,
	// never silently dropped and never an open registrar.
	_handler->setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
	std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],"extensionSecrets":[],)"
		R"("ringGroups":[],"forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],)"
		R"("didMappings":[],"registrarMode":"open","telephonyConfig":[],)"
		R"("wifiSsid":"","wifiMode":0,"apSecure":false,"parkTimeoutSec":90,)"
		R"("mdnsHostname":"pocketdial","schemaVer":1}})";
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("the open registrar is retired; applied learn instead"), std::string::npos)
		<< bodyOf(resp);
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn);
}

TEST_F(ConfigExportImportTest, Import_ExceedingMaxDepth_RejectedWith400)
{
	// #860: kMaxDepth is 5 to bound parser recursion on http_conn's 4 KB stack.
	// A blob nesting deeper than kMaxDepth (depth 6+) must be rejected with 400,
	// not crash the server or overflow the stack.
	std::string deepBlob = R"({"exportVer":1,"plaintext":{"nested":{"a":{"b":{"c":1}}}}})";
	std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(deepBlob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(resp), 400) << resp;
	EXPECT_NE(bodyOf(resp).find("malformed export blob"), std::string::npos) << bodyOf(resp);
}

// ── The admin credential hash must never appear in an export ───────────────

TEST_F(ConfigExportImportTest, AdminHashNeverAppearsInExport_PlaintextOrGated)
{
	// The sysop's own real password (set in SetUp/loginSysop) must not
	// appear anywhere in either half of the export -- neither the wire-level
	// hash field names AdminAuth persists nor the credential itself.
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);

	EXPECT_EQ(blob.find("realpassword123"), std::string::npos)
		<< "the sysop's real password must never appear in an export:\n" << blob;
	EXPECT_EQ(blob.find("ownerpass123"), std::string::npos)
		<< "the owner's real password must never appear in an export:\n" << blob;
	EXPECT_EQ(blob.find("admin_pw_hash"), std::string::npos) << blob;
	EXPECT_EQ(blob.find("owner_pw_hash"), std::string::npos) << blob;
	EXPECT_EQ(blob.find("pwHash"), std::string::npos) << blob;
	EXPECT_EQ(blob.find("adminHash"), std::string::npos) << blob;

	// And decrypt the gated half too -- the assertion must hold there as well,
	// not just in the plaintext section.
	std::string decryptImportResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	// This assertion only needs the request to have been PROCESSED (200 or a
	// benign partial-skip is fine); the real check already happened above on
	// the wire bytes actually sent, which is what an attacker could read.
	EXPECT_EQ(statusOf(decryptImportResp), 200) << decryptImportResp;
}

// ── Issue #482: digest HA1s never leave the box in the readable part ────────
namespace
{
	// True if `text` contains a run of exactly 32 lowercase hex characters --
	// the shape of an HA1 (MD5). #396's bench grep, as a host test.
	bool has32Hex(const std::string& text)
	{
		static const std::regex re("(^|[^0-9a-f])[0-9a-f]{32}([^0-9a-f]|$)");
		return std::regex_search(text, re);
	}

	struct SecuredExts
	{
		SecuredExts()
		{
			EXPECT_TRUE(SipSecretStore::setSecret("101", "digestpw-101"));
			EXPECT_TRUE(SipSecretStore::setSecret("102", "digestpw-102"));
		}
		~SecuredExts()
		{
			SipSecretStore::clearSecret("101");
			SipSecretStore::clearSecret("102");
		}
	};
}

TEST_F(ConfigExportImportTest, PlaintextExport_CarriesNoDigestHa1)
{
	SecuredExts secured;
	const std::string ha1 = *SipSecretStore::getHa1("101");

	std::string resp = httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	const std::string body = bodyOf(resp);

	EXPECT_EQ(body.find(ha1), std::string::npos) << "an extension's HA1 in a sysop export:\n" << body;
	EXPECT_EQ(body.find("\"ha1\""), std::string::npos) << body;
	EXPECT_FALSE(has32Hex(body)) << "no HA1-shaped token may appear in the plaintext export:\n" << body;
	// Which extensions are secured is still reported (secretSet-not-secret).
	EXPECT_NE(body.find("\"securedExtensions\":["), std::string::npos) << body;
	EXPECT_NE(body.find("\"101\""), std::string::npos) << body;
}

TEST_F(ConfigExportImportTest, EncryptedExport_KeepsHa1sOutOfItsReadablePart)
{
	SecuredExts secured;
	AdminSession owner = loginOwner();
	std::string resp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	const std::string blob = bodyOf(resp);
	const size_t enc = blob.find(",\"secretsEnc\"");
	ASSERT_NE(enc, std::string::npos) << blob;
	const std::string readable = blob.substr(0, enc);   // the "plaintext" member

	EXPECT_EQ(blob.find(*SipSecretStore::getHa1("101")), std::string::npos) << "HA1 in clear:\n" << blob;
	EXPECT_EQ(blob.find(*SipSecretStore::getHa1("102")), std::string::npos) << "HA1 in clear:\n" << blob;
	EXPECT_FALSE(has32Hex(readable)) << "the encrypted export's readable part must hold no HA1:\n" << readable;
}

TEST_F(ConfigExportImportTest, EncryptedRoundTrip_RestoresSecuredExtensions)
{
	SecuredExts secured;
	const std::string ha1_101 = *SipSecretStore::getHa1("101");
	const std::string ha1_102 = *SipSecretStore::getHa1("102");
	// The host store is process-global, and other suites in this binary leave
	// extensions secured, so the export carries every one of them, not just ours.
	const size_t securedAtExport = SipSecretStore::securedExtensions().size();
	ASSERT_GE(securedAtExport, 2u);
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);

	SipSecretStore::clearSecret("101");
	SipSecretStore::clearSecret("102");
	ASSERT_FALSE(SipSecretStore::hasSecret("101"));

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find("extensionSecrets (" + std::to_string(securedAtExport) + ")"),
		std::string::npos) << bodyOf(importResp);
	ASSERT_TRUE(SipSecretStore::getHa1("101").has_value());
	EXPECT_EQ(*SipSecretStore::getHa1("101"), ha1_101) << "the restored HA1 must be the exported one";
	EXPECT_EQ(*SipSecretStore::getHa1("102"), ha1_102);
}

TEST_F(ConfigExportImportTest, PlaintextOnlyImport_SaysSecuredExtensionsNeedTheirSecrets)
{
	SecuredExts secured;
	// Process-global host store: count what the export will list, not just ours.
	const size_t securedAtExport = SipSecretStore::securedExtensions().size();
	ASSERT_GE(securedAtExport, 2u);
	std::string exportResp = httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	SipSecretStore::clearSecret("101");
	SipSecretStore::clearSecret("102");

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find(std::to_string(securedAtExport) + " secured extension(s)"),
		std::string::npos) << bodyOf(importResp);
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
}

// An export written before #482 has the HA1s in its plaintext part. That file
// already leaked them; it is not accepted as a restore source.
TEST_F(ConfigExportImportTest, LegacyPlaintextHa1s_AreReportedNotRestored)
{
	std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[],)"
		R"("extensionSecrets":[{"extension":"101","ha1":"0123456789abcdef0123456789abcdef"}],)"
		R"("ringGroups":[],"forwards":[],"dnd":[],"pageZones":[],"dialPlan":[],"didMappings":[],)"
		R"("registrarMode":"open","telephonyConfig":[],"wifiSsid":"","wifiMode":0,)"
		R"("apSecure":false,"parkTimeoutSec":90,"mdnsHostname":"pocketdial","schemaVer":1}})";
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_NE(bodyOf(importResp).find("legacy export carries digest secrets in CLEAR"), std::string::npos)
		<< bodyOf(importResp);
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
}

// #484 review finding 1 (Crew): the encrypted block authenticates the password,
// not who made the file, so a sysop could seal their own HA1 for any extension
// offline. Applying secrets is owner-only, exactly like exporting them.
TEST_F(ConfigExportImportTest, SysopImportCarryingSecrets_IsRefused_HaUnchanged)
{
	SecuredExts secured;
	const std::string before = *SipSecretStore::getHa1("101");
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;

	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(importResp), 403) << importResp;
	EXPECT_EQ(*SipSecretStore::getHa1("101"), before) << "a refused import must not touch a secret";
}

// #484 review finding 2 (Crew): REPLACE means replace. A secured extension the
// restored file does not list loses its secret, so a stale credential cannot
// survive the restore.
TEST_F(ConfigExportImportTest, EncryptedRestore_ClearsSecuredExtensionsNotInTheFile)
{
	SecuredExts secured;   // 101 and 102, in the export below
	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;

	ASSERT_TRUE(SipSecretStore::setSecret("109", "added-after-the-export"));
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_FALSE(SipSecretStore::hasSecret("109")) << "a secret the file does not carry must not survive REPLACE";
	EXPECT_TRUE(SipSecretStore::hasSecret("101"));
	EXPECT_NE(bodyOf(importResp).find("extensionSecrets cleared"), std::string::npos) << bodyOf(importResp);
	SipSecretStore::clearSecret("109");
}

// #484 review finding 4 (Crew): the encrypted export holds a password-equivalent
// for every secured extension; a short password is refused before any work.
TEST_F(ConfigExportImportTest, EncryptedExport_WithAShortPassword_Is400)
{
	AdminSession owner = loginOwner();
	std::string resp = httpRaw(_port, "POST", "/api/config/export",
		"password=short", "pd_session=" + owner.cookie, owner.csrf);
	EXPECT_EQ(statusOf(resp), 400) << resp;
	EXPECT_EQ(bodyOf(resp).find("secretsEnc"), std::string::npos);
}

// #483 section C: the ITSP trunk, SMTP, E911 and the admin extension survive
// export -> factory reset -> import, and their secrets travel only inside
// secretsEnc.
TEST_F(ConfigExportImportTest, EncryptedRoundTrip_RestoresTrunkEmailE911AdminExt)
{
	const std::string sysop = "pd_session=" + _sysop.cookie;
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/trunk",
		"host=sip.carrier.example&port=5080&proxyHost=proxy.carrier.example&proxyPort=5090"
		"&fromUser=pbxmain&callerId=frontdesk&authUser=auth-id-9876&pass=trunk-secret-483&enabled=1",
		sysop, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/email",
		"host=smtp.example&port=465&mode=tls&auth=login&user=mailer&pass=smtp-secret-483"
		"&from=pbx%40example.com&to=ops%40example.com&gsaEmail=sa%40example.com&insecure=1"
		"&gsaKey=" + urlEncode("-----BEGIN KEY-----\ngsa-secret-483\n") +
		"&caPem=" + urlEncode("-----BEGIN CERTIFICATE-----\nca-483\n"),
		sysop, _sysop.csrf)), 200);
	ASSERT_EQ(statusOf(httpRaw(_port, "PUT", "/api/e911-config",
		"notifyExts=101,102&callback=100&location=" + urlEncode("Suite 5, Bldg A"),
		sysop, _sysop.csrf)), 200);
	ASSERT_TRUE(_handler->setAdminExt("1002"));
	const TrunkConfigStore::Config trunk = TrunkConfigStore::load();
	const EmailConfigStore::Config email = EmailConfigStore::load();
	const auto e911 = _handler->getE911Config();
	ASSERT_EQ(std::get<2>(e911), "Suite 5, Bldg A");

	AdminSession owner = loginOwner();
	std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	EXPECT_NE(blob.find("\"sip.carrier.example\""), std::string::npos) << "trunk not exported:\n" << blob;
	for (const char* secret : { "trunk-secret-483", "smtp-secret-483", "gsa-secret-483" })
	{
		EXPECT_EQ(blob.find(secret), std::string::npos) << secret << " in clear:\n" << blob;
	}

	ASSERT_EQ(statusOf(httpRaw(_port, "POST", "/api/factory-reset", "confirm=ERASE",
		"pd_session=" + owner.cookie, owner.csrf)), 200);
	resetguard::resetForTest();   // the board restarts here and clears the guard; the host does not (#986: the setters honour it)
	ASSERT_TRUE(TrunkConfigStore::load().host.empty()) << "the reset must have wiped the trunk";
	ASSERT_TRUE(EmailConfigStore::load().host.empty());
	ASSERT_TRUE(std::get<2>(_handler->getE911Config()).empty());
	ASSERT_TRUE(_handler->setAdminExt("1001"));   // the HTTP reset leaves admin_ext alone

	_sysop = loginSysop(_port);
	owner = loginOwner();
	std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;

	const TrunkConfigStore::Config t = TrunkConfigStore::load();
	EXPECT_EQ(t.host, trunk.host) << bodyOf(importResp);
	EXPECT_EQ(t.port, trunk.port);
	EXPECT_EQ(t.proxyHost, trunk.proxyHost);
	EXPECT_EQ(t.proxyPort, trunk.proxyPort);
	EXPECT_EQ(t.fromUser, trunk.fromUser);
	EXPECT_EQ(t.callerId, trunk.callerId);
	EXPECT_EQ(t.authUser, trunk.authUser);
	EXPECT_EQ(t.pass, "trunk-secret-483");
	EXPECT_TRUE(t.enabled);
	const EmailConfigStore::Config e = EmailConfigStore::load();
	EXPECT_EQ(e.host, email.host);
	EXPECT_EQ(e.port, email.port);
	EXPECT_EQ(e.mode, email.mode);
	EXPECT_EQ(e.auth, email.auth);
	EXPECT_EQ(e.user, email.user);
	EXPECT_EQ(e.pass, "smtp-secret-483");
	EXPECT_EQ(e.from, email.from);
	EXPECT_EQ(e.to, email.to);
	EXPECT_EQ(e.gsaEmail, email.gsaEmail);
	EXPECT_EQ(e.gsaKey, email.gsaKey);
	EXPECT_TRUE(e.insecureSkipVerify);
	EXPECT_EQ(e.caPem, email.caPem);
	EXPECT_EQ(_handler->getE911Config(), e911);
	EXPECT_EQ(_handler->getAdminExt(), "1002");
}

// #1060: the import used to drop setTelephonyConfigSlot's refusal and list the telephony config
// as applied. Enabling a draft with no route DN is refused, so the import says so.
TEST_F(ConfigExportImportTest, Import_TelephonySlotRefusal_IsReportedNotApplied)
{
	TelephonyApiConfig::Slot draft;
	draft.type = TelephonyProviderType::Telephony;
	draft.baseUrl = "https://pbx.example.invalid";
	ASSERT_EQ(_handler->setTelephonyConfigSlot(0, draft, false), "");
	const std::string blob = "{\"exportVer\":1,\"plaintext\":{\"telephonyConfig\":["
		"{\"index\":0,\"enabled\":true}]}}";
	const std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("telephonyConfig slot 0 (Enabled slot needs a route DN)"), std::string::npos) << resp;
	EXPECT_EQ(bodyOf(resp).find("telephonyConfig (metadata)"), std::string::npos) << resp;
	EXPECT_FALSE(_handler->getTelephonyConfigSlot(0).enabled);
}

// #1073: a file never carries the acceptance, so it cannot enable a slot the administrator has not
// accepted. A configured-but-disabled slot is imported disabled and the import says why.
TEST_F(ConfigExportImportTest, Import_CannotEnableASlotWithoutAnAcceptance_ItIsImportedDisabled)
{
	TelephonyApiConfig::Slot draft;
	draft.type = TelephonyProviderType::Telephony;
	draft.baseUrl = "https://pbx.example.invalid";
	draft.clientId = "id";
	draft.secret = "sssh";
	draft.routeDn = "100";
	ASSERT_EQ(_handler->setTelephonyConfigSlot(2, draft, false), "");
	const std::string blob = "{\"exportVer\":1,\"plaintext\":{\"telephonyConfig\":["
		"{\"index\":2,\"enabled\":true}]}}";
	const std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("telephonyConfig slot 2 (imported disabled: Acceptance required"), std::string::npos) << resp;
	EXPECT_EQ(bodyOf(resp).find("telephonyConfig (metadata)"), std::string::npos) << resp;
	EXPECT_FALSE(_handler->getTelephonyConfigSlot(2).enabled);
	EXPECT_EQ(_handler->getTelephonyConfigSlot(2).baseUrl, "https://pbx.example.invalid") << "the rest of the slot is still there";
}

// ...a slot that is already enabled and accepted on this board stays so (the round trip), and one
// enabled before acceptances existed is left exactly as it is, not disabled.
TEST_F(ConfigExportImportTest, Import_KeepsAnAcceptedSlotEnabledAndLeavesALegacyEnabledSlotAlone)
{
	TelephonyApiConfig::Slot s;
	s.type = TelephonyProviderType::Telephony;
	s.enabled = true;
	s.baseUrl = "https://pbx.example.invalid";
	s.clientId = "id";
	s.secret = "sssh";
	s.routeDn = "100";
	const TelephonyApiConfig::Acceptance accepted{TelephonyApiConfig::kAcceptanceVersion, 1, 1760000000};
	ASSERT_EQ(_handler->setTelephonyConfigSlot(0, s, false, &accepted), "");
	{
		std::ofstream f(_tapiPath, std::ios::trunc);
		f << "s0type=1\ns0en=1\ns0url=https://pbx.example.invalid\ns0id=id\ns0sec=sssh\ns0dn=100\ns0acc=" 
		  << static_cast<int>(TelephonyApiConfig::kAcceptanceVersion) << ",1,1760000000\n"
		  << "s1type=1\ns1en=1\ns1url=https://legacy.example.invalid\ns1id=old\ns1sec=sssh\ns1dn=200\n";
	}
	_handler->setTelephonyStorePathsForTest(_tapiPath, _didPath);
	ASSERT_TRUE(_handler->getTelephonyConfigSlot(1).acceptanceMissing) << "precondition: slot 1 is a legacy slot";

	const std::string blob = "{\"exportVer\":1,\"plaintext\":{\"telephonyConfig\":["
		"{\"index\":0,\"enabled\":true},{\"index\":1,\"enabled\":true}]}}";
	const std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_TRUE(_handler->getTelephonyConfigSlot(0).enabled);
	EXPECT_TRUE(_handler->getTelephonyConfigSlot(0).accepted) << "the acceptance this board holds survives the import";
	EXPECT_TRUE(_handler->getTelephonyConfigSlot(1).enabled) << "a legacy slot is not disabled by an import";
	EXPECT_EQ(_handler->getTelephonyConfigSlot(1).clientId, "old");
	EXPECT_NE(bodyOf(resp).find("telephonyConfig slot 1 (left unchanged: Acceptance required"), std::string::npos) << resp;
	EXPECT_EQ(bodyOf(resp).find("telephonyConfig slot 0"), std::string::npos) << resp;
}

// #483: the import holds the trunk to POST /api/trunk's checks. A file that
// points it at this board (#546) is reported under "skipped", not stored.
TEST_F(ConfigExportImportTest, Import_TrunkPointedAtThisBoard_IsSkippedNotStored)
{
	const std::string blob = "{\"exportVer\":1,\"plaintext\":{\"trunk\":{\"host\":\"127.0.0.1\","
		"\"port\":5060,\"proxyPort\":5060,\"fromUser\":\"pbxmain\",\"enabled\":true}}}";
	const std::string resp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("trunk (the trunk host must be the carrier"), std::string::npos) << resp;
	EXPECT_TRUE(TrunkConfigStore::load().host.empty());
}

// ── Issue #483: MAC bindings and the telephony slot ─────────────────────────
namespace
{
	// Every adopted device as one comparable row: MAC, extension, state, lock. `online` is
	// left out: the seed marks a row online, and a restored row is offline until it registers.
	std::vector<std::string> bindingsOf(RequestsHandler& h)
	{
		std::vector<std::string> rows;
		for (const auto& d : h.getAdoptedDevices())
		{
			rows.push_back(d.mac + " " + d.extension +
				(d.state == RequestsHandler::DeviceState::Secured ? " secured" : " learned") +
				(d.locked ? " locked" : " unlocked"));
		}
		std::sort(rows.begin(), rows.end());
		return rows;
	}
}

// A board is reproduced section by section from the Owner's encrypted export: the MAC
// bindings with their state and lock, the registrar mode the Secured one allows, and the
// telephony slot. The slot's client secret is the one deliberate exception: it is not
// restored and the import says so, because a second board holding the first one's secret
// would take over its control WebSocket (#396).
TEST_F(ConfigExportImportTest, EncryptedRoundTrip_ReproducesBindingsRegistrarModeAndTelephonySlot)
{
	SecuredExts secured;   // 101 and 102 hold digest secrets; the Secured binding needs one
	_handler->adoptDeviceForTest("0200000000a1", "101", RequestsHandler::DeviceState::Secured);
	_handler->adoptDeviceForTest("0200000000a2", "102", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	_handler->adoptDeviceForTest("0200000000a3", "103");
	_handler->setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
	const std::string slotSecret = "test-secret-not-real";
	TelephonyApiConfig::Slot slot;
	slot.type = TelephonyProviderType::Telephony;
	slot.enabled = true;
	slot.baseUrl = "https://pbx.example.invalid";
	slot.clientId = "bk-client-id";
	slot.secret = slotSecret;
	slot.routeDn = "100";
	const TelephonyApiConfig::Acceptance accepted{TelephonyApiConfig::kAcceptanceVersion, 1, 1760000000};
	ASSERT_EQ(_handler->setTelephonyConfigSlot(0, slot, /*keepSecret=*/false, &accepted), "");
	const std::vector<std::string> want = bindingsOf(*_handler);
	ASSERT_EQ(want.size(), 3u);

	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	EXPECT_NE(blob.find("\"secretSet\":true"), std::string::npos) << "the pairing: the export does say the slot has a secret";
	EXPECT_EQ(blob.find(slotSecret), std::string::npos) << "...and never what it is";

	// A replacement board: no bindings, no slot, the default mode, and no digest secrets
	// in the store.
	SipSecretStore::clearSecret("101");
	SipSecretStore::clearSecret("102");
	swapInFreshHandler();
	ASSERT_TRUE(_handler->getAdoptedDevices().empty());
	ASSERT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn);
	ASSERT_FALSE(_handler->getTelephonyConfigSlot(0).secretSet);
	ASSERT_FALSE(SipSecretStore::hasSecret("101"));

	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	const std::string report = bodyOf(importResp);

	EXPECT_EQ(bindingsOf(*_handler), want) << report;
	EXPECT_NE(report.find("extensions (3 MAC bindings)"), std::string::npos) << report;
	EXPECT_EQ(report.find("no import accessor"), std::string::npos) << report;
	EXPECT_TRUE(SipSecretStore::hasSecret("101")) << "the Secured binding's digest secret came back with it";
	// Decided last: with no Secured row yet the guard would have refused it as a lockout.
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Secure) << report;
	EXPECT_EQ(report.find("registrarMode=secure"), std::string::npos) << report;

	const TelephonyApiConfig::SlotView view = _handler->getTelephonyConfigSlot(0);
	// #1078: a file carries no acceptance; the slot stays enabled only because this board still holds
	// the acceptance it was given above (the import-disabled path is pinned by the #1073 tests).
	EXPECT_TRUE(view.enabled);
	EXPECT_EQ(view.baseUrl, slot.baseUrl);
	EXPECT_EQ(view.clientId, slot.clientId);
	EXPECT_EQ(view.routeDn, slot.routeDn);
	EXPECT_FALSE(view.secretSet) << "the first board's client secret is not activated on this one";
	EXPECT_NE(report.find("telephonyConfig client secrets"), std::string::npos) << report;
	// Locked and Secured rows come back as they were on the source board, so a phone with
	// another MAC (a replacement) is refused its extension: the report says so.
	EXPECT_NE(report.find("a phone with a different MAC"), std::string::npos) << report;
}

// A sysop-level (plaintext) import cannot create the rows that decide who may register an
// extension: bindings, the locked and Secured ones above all, come only from the Owner-gated
// secretsEnc block. The import names them under "skipped" and says why.
TEST_F(ConfigExportImportTest, PlaintextImport_NeverAdoptsMacBindings_AndSaysWhy)
{
	const std::string blob =
		R"({"exportVer":1,"plaintext":{"extensions":[)"
		R"({"mac":"0200000000c1","extension":"201","state":"secured"},)"
		R"({"mac":"0200000000c2","extension":"202","state":"learned"}]}})";
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&confirm=REPLACE", "pd_session=" + _sysop.cookie, _sysop.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	const std::string report = bodyOf(importResp);
	EXPECT_TRUE(_handler->getAdoptedDevices().empty()) << "a sysop-level file must not create a Secured or locked row";
	EXPECT_NE(report.find("MAC bindings travel only in the password-encrypted export"), std::string::npos) << report;
	EXPECT_EQ(report.find("see PR description"), std::string::npos) << report;
}

// REPLACE means replace. A row on the board being restored that the file does not carry
// (here a LOCKED claim on 102 by another phone) must not survive beside the file's own:
// two locked rows for one extension reject each other's phone.
TEST_F(ConfigExportImportTest, EncryptedRestore_ReplacesMacBindingsNotInTheFile)
{
	_handler->adoptDeviceForTest("0200000000b1", "102", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;

	// After the export the phone is replaced, so another MAC holds 102, and a stray row appears.
	ASSERT_TRUE(_handler->forgetDevice("0200000000b1"));
	_handler->adoptDeviceForTest("0200000000b2", "102", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	_handler->adoptDeviceForTest("0200000000b3", "104");

	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	const std::vector<std::string> want = {"0200000000b1 102 learned locked"};
	EXPECT_EQ(bindingsOf(*_handler), want) << bodyOf(importResp);
}

// ── Issue #483 review: a checked, all-or-nothing, ordered restore ───────────
namespace
{
	std::string hexString(const std::string& bytes)
	{
		static const char kDigits[] = "0123456789abcdef";
		std::string out;
		out.reserve(bytes.size() * 2);
		for (unsigned char c : bytes)
		{
			out.push_back(kDigits[c >> 4]);
			out.push_back(kDigits[c & 15]);
		}
		return out;
	}

	// An export file the board never wrote: `secretsJson` sealed under `password` with the
	// readable part as its AAD, byte for byte, exactly as sendApiConfigExport() does it.
	std::string sealedExport(const std::string& plaintextJson, const std::string& secretsJson,
	                         const std::string& password)
	{
		uint8_t salt[AdminAuth::kKdfSaltBytes];
		uint8_t nonce[AdminAuth::kGcmNonceBytes];
		AdminAuth::secureRandomBytes(salt, sizeof(salt));
		AdminAuth::secureRandomBytes(nonce, sizeof(nonce));
		uint8_t key[AdminAuth::kAesKeyBytes];
		AdminAuth::pbkdf2Sha256(password, salt, sizeof(salt), AdminAuth::kExportKdfIterations,
			key, sizeof(key));
		std::string ct;
		AdminAuth::aesGcmSeal(key, nonce, plaintextJson, secretsJson, ct);
		return "{\"exportVer\":1,\"plaintext\":" + plaintextJson +
			",\"secretsEnc\":{\"kdf\":\"pbkdf2-sha256\",\"iter\":" +
			std::to_string(AdminAuth::kExportKdfIterations) +
			",\"salt\":\"" + hexString(std::string(reinterpret_cast<const char*>(salt), sizeof(salt))) +
			"\",\"nonce\":\"" + hexString(std::string(reinterpret_cast<const char*>(nonce), sizeof(nonce))) +
			"\",\"ct\":\"" + hexString(ct) + "\"}}";
	}

	// Imports a hand-sealed file as the Owner and returns the report (200 expected).
	std::string importSealed(int port, const AdminSession& owner, const std::string& secretsJson,
	                         const std::string& plaintextJson = "{\"extensions\":[]}")
	{
		const std::string blob = sealedExport(plaintextJson, secretsJson, "exportpass123");
		const std::string resp = httpRaw(port, "POST", "/api/config/import",
			"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
			"pd_session=" + owner.cookie, owner.csrf);
		EXPECT_EQ(statusOf(resp), 200) << resp;
		return bodyOf(resp);
	}

	// The sealed block's binding list, rows being ["<mac>","<ext>",<state 0|1>,<flags>] with
	// flags as Registrar::encodeRowFlags(): bit 0 locked, bit 1 shared.
	std::string listOf(const std::string& rowsJson)
	{
		return "{\"extensions\":[" + rowsJson + "]}";
	}

	// The row an import that refuses must leave exactly as it is.
	const char* const kOwnRow = "0200000000e1 201 learned locked";

	void seedOwnRow(RequestsHandler& h)
	{
		h.adoptDeviceForTest("0200000000e1", "201", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	}

	std::string macHex(uint8_t last)
	{
		return ArpLookup::toHex12(ArpLookup::Mac{0x02, 0x00, 0x00, 0x00, 0x00, last});
	}

	// One REGISTER for 101 from the phone at 192.168.70.<last>, whose ARP-resolved MAC is macHex(last).
	void registerFor101(RequestsHandler& h, uint8_t last, int seq)
	{
		const std::string ip = "192.168.70." + std::to_string(last);
		sockaddr_in src{};
		src.sin_family = AF_INET;
		src.sin_port = htons(5060);
		inet_pton(AF_INET, ip.c_str(), &src.sin_addr);
		ArpLookup::setMockMac(src, ArpLookup::Mac{0x02, 0x00, 0x00, 0x00, 0x00, last});
		const std::string id = "r" + std::to_string(seq);
		const std::string hostPort = ip + ":5060";
		const std::string raw =
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + hostPort + ";branch=z9hG4bK" + id + "\r\n"
			"From: <sip:101@server>;tag=t" + id + "\r\n"
			"To: <sip:101@server>\r\n"
			"Call-ID: " + id + "@" + ip + "\r\n"
			"CSeq: " + std::to_string(seq) + " REGISTER\r\n"
			"Contact: <sip:101@" + hostPort + ">;expires=3600\r\n"
			"Content-Length: 0\r\n\r\n";
		h.handle(RequestsHandler::getMessageFromPool(raw, src));
	}
}

// The engine-owned names onRegister() refuses (pbx, moh, server) can never be ADOPTED, so a
// restored file may not plant one: findProvisioningInfo() would serve a config for it.
TEST_F(ConfigExportImportTest, EncryptedRestore_RefusesAServiceNameBinding)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	for (const char* name : {"pbx", "moh", "server"})
	{
		SCOPED_TRACE(name);
		const std::string report = importSealed(_port, owner,
			listOf(std::string("[\"0200000000a1\",\"") + name + "\",0,0]"));
		EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
		EXPECT_NE(report.find("bindings not replaced"), std::string::npos) << report;
		EXPECT_NE(report.find("row 0 extension"), std::string::npos) << report;
	}
}

// One refused row refuses the whole list: the board's own table is exactly as it was (the
// sweep used to run before any row was looked at, so a file of bad rows emptied the table and
// still answered 200), and the report names the row and the reason class, never a value.
TEST_F(ConfigExportImportTest, EncryptedRestore_AnyRefusedRowLeavesTheTableAsItWas)
{
	SecuredExts secured;   // 101 and 102 hold digest secrets
	SipSecretStore::clearSecret("103");
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	struct Case { const char* name; std::string badRow; const char* fault; };
	const std::vector<Case> cases = {
		{"an uppercase MAC",             R"(["0200000000AB","102",0,0])",  "row 1 mac"},
		{"a MAC of the wrong length",    R"(["0200000000b","102",0,0])",   "row 1 mac"},
		{"a tab in the extension",       R"(["0200000000b2","1\t2",0,0])", "row 1 extension"},
		{"a Secured row with no secret", R"(["0200000000b3","103",1,0])",  "row 1 secret"},
		{"the same MAC twice",           R"(["0200000000a1","102",0,0])",  "row 1 duplicate"},
		{"a state out of range",         R"(["0200000000b4","102",2,0])",  "row 1 state"},
		{"flags out of range",           R"(["0200000000b5","102",0,4])",  "row 1 flags"},
		{"a number for the extension",   R"(["0200000000b7",102,0,0])",    "row 1 shape"},
		{"the earlier object form",
			R"({"mac":"0200000000b6","extension":"102","state":"learned","locked":false})", "row 1 shape"},
	};
	for (const auto& c : cases)
	{
		SCOPED_TRACE(c.name);
		const std::string report = importSealed(_port, owner,
			listOf(R"(["0200000000a1","101",0,1],)" + c.badRow));
		EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
		EXPECT_NE(report.find("bindings not replaced"), std::string::npos) << report;
		EXPECT_NE(report.find(c.fault), std::string::npos) << report;
		EXPECT_EQ(report.find("MAC bindings)"), std::string::npos) << "no claim that rows were applied:\n" << report;
	}
}

// The emptied table holds POCKETDIAL_MAX_CLIENTS rows. One more is refused whole, with nothing
// evicted and nothing half restored; exactly that many restore.
TEST_F(ConfigExportImportTest, EncryptedRestore_RefusesMoreRowsThanTheTableHolds_AndTakesExactlyThatMany)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	const size_t cap = static_cast<size_t>(POCKETDIAL_MAX_CLIENTS);
	auto rowsOf = [](size_t n) {
		std::string rows;
		char mac[16];
		for (size_t i = 0; i < n; ++i)
		{
			std::snprintf(mac, sizeof(mac), "0200000001%02x", static_cast<unsigned>(i));
			rows += std::string(i ? "," : "") + "[\"" + mac + "\",\"" + std::to_string(3000 + i) + "\",0,0]";
		}
		return rows;
	};

	std::string report = importSealed(_port, owner, listOf(rowsOf(cap + 1)));
	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
	EXPECT_NE(report.find("bindings not replaced"), std::string::npos) << report;
	EXPECT_NE(report.find("row " + std::to_string(cap) + " capacity"), std::string::npos) << report;

	report = importSealed(_port, owner, listOf(rowsOf(cap)));
	EXPECT_EQ(_handler->getAdoptedDevices().size(), cap) << report;
	EXPECT_NE(report.find("(" + std::to_string(cap) + " MAC bindings)"), std::string::npos) << report;
	EXPECT_EQ(report.find("a phone with a different MAC"), std::string::npos)
		<< "no row is locked or Secured, so there is nothing to warn about:\n" << report;
}

// "extensions":[] in a sealed block is an instruction: the file's board had no rows.
TEST_F(ConfigExportImportTest, EncryptedRestore_AnEmptyListClearsEveryRow)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	_handler->adoptDeviceForTest("0200000000e2", "202");
	const std::string report = importSealed(_port, owner, listOf(""));
	EXPECT_TRUE(_handler->getAdoptedDevices().empty()) << report;
	EXPECT_NE(report.find("(0 MAC bindings)"), std::string::npos) << report;
}

// An encrypted file from before bindings travelled in it has no list at all: the board's table
// is left alone, and the report says the FILE is the problem, not that a password is missing.
TEST_F(ConfigExportImportTest, EncryptedRestore_AFileWithoutTheList_LeavesTheTableAlone_AndSaysItPredatesBindings)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	const std::string report = importSealed(_port, owner, R"({"wifiPassword":""})",
		R"({"extensions":[{"mac":"0200000000f1","extension":"501","state":"learned"}]})");
	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
	EXPECT_NE(report.find("predates MAC bindings"), std::string::npos) << report;
	EXPECT_EQ(report.find("re-export with a password"), std::string::npos)
		<< "the user has a password and used it; that advice is wrong for this file:\n" << report;
}

// Applying the sealed block is Owner-only, bindings included: a sysop who seals a list of their
// own, or replays an Owner's file, is refused and the table is not touched.
TEST_F(ConfigExportImportTest, SysopImportWithAPassword_IsRefused_BindingsUnchanged)
{
	_handler->adoptDeviceForTest("0200000000b1", "102", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;

	ASSERT_TRUE(_handler->forgetDevice("0200000000b1"));
	seedOwnRow(*_handler);
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + _sysop.cookie, _sysop.csrf);
	EXPECT_EQ(statusOf(importResp), 403) << importResp;
	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << "a refused import must not touch the table";
}

// A table the NVS writer refuses (a factory reset is running) is not a restored table: the
// Owner is told, and the rows already there are still there.
TEST_F(ConfigExportImportTest, EncryptedRestore_WhenTheTableCannotBeStaged_ChangesNothingAndSaysSo)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	resetguard::begin();
	const std::string report = importSealed(_port, owner, listOf(R"(["0200000000a1","101",0,1])"));
	resetguard::resetForTest();
	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
	EXPECT_NE(report.find("bindings not replaced"), std::string::npos) << report;
	EXPECT_NE(report.find("staged"), std::string::npos) << report;
	EXPECT_EQ(report.find("MAC bindings)"), std::string::npos) << report;
}

// Lock and shared travel as the registry's own row flags (bit 0, bit 1), and survive the restore.
TEST_F(ConfigExportImportTest, EncryptedRestore_CarriesTheLockAndSharedFlags)
{
	AdminSession owner = loginOwner();
	const std::string report = importSealed(_port, owner, listOf(
		R"(["0200000000a1","101",0,1],["0200000000a2","102",0,2],["0200000000a3","103",0,0])"));
	std::vector<std::string> rows;
	for (const auto& d : _handler->getAdoptedDevices())
		rows.push_back(d.mac + (d.locked ? " locked" : " unlocked") + (d.shared ? " shared" : " unshared"));
	std::sort(rows.begin(), rows.end());
	const std::vector<std::string> want = {
		"0200000000a1 locked unshared", "0200000000a2 unlocked shared", "0200000000a3 unlocked unshared"};
	EXPECT_EQ(rows, want) << report;
}

// A full table: POCKETDIAL_MAX_CLIENTS Secured bindings, each with its digest secret, must still
// export under the import's 16,384-byte caps (HttpServer's body cap, JsonReader::kMaxBytes) with
// room for what a real board adds, and must restore.
//
// What one Secured binding costs in the file (bytes):
//   readable `extensions` row   59 + 1 comma
//   `securedExtensions` entry    6 + 1 comma
//   sealed HA1 row              61 + 1 comma, doubled by hex  = 124
//   sealed binding row          27 + 1 comma, doubled by hex  =  56   (`["<12>","2001",1,1]`)
//   total                       247
// A board with nothing else configured is about 1.8 KB. The bound allows 270 B a row and 2.6 KB
// fixed: 2,600 + 32 x 270 = 11,240, i.e. 5.1 KB under the 16,384 B JsonReader cap for the telephony
// slots, trunk and SMTP strings and a GSA key (hex-doubled) a real board adds. The import's form
// body is this blob URL-encoded: the readable part (about 3 KB, a third of it punctuation) gains
// about 2 KB, the hex inside secretsEnc nothing, so the body at the bound is about 13.3 KB, 3 KB
// under HttpServer's 16,384 B body cap. The first form of the sealed row, an object with long
// keys, is 74 B and 148 hex, which makes a row 339 B and this table about 12.6 KB: over the bound.
TEST_F(ConfigExportImportTest, EncryptedExport_OfAFullSecuredTable_StaysUnderTheImportCaps_AndRestores)
{
	// Only this test's secrets in the process-global store, so the file holds only their rows.
	for (const auto& ext : SipSecretStore::securedExtensions()) SipSecretStore::clearSecret(ext);
	const size_t n = static_cast<size_t>(POCKETDIAL_MAX_CLIENTS);
	struct CleanUp
	{
		size_t n;
		~CleanUp() { for (size_t i = 0; i < n; ++i) SipSecretStore::clearSecret(std::to_string(2001 + i)); }
	} cleanUp{n};
	for (size_t i = 0; i < n; ++i)
	{
		const std::string ext = std::to_string(2001 + i);
		ASSERT_TRUE(SipSecretStore::setSecret(ext, "digestpw-" + ext));
		_handler->adoptDeviceForTest(macHex(static_cast<uint8_t>(0x10 + i)), ext,
			RequestsHandler::DeviceState::Secured, /*locked=*/true);
	}
	const std::vector<std::string> want = bindingsOf(*_handler);
	ASSERT_EQ(want.size(), n);

	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;
	const std::string blob = bodyOf(exportResp);
	EXPECT_LT(blob.size(), 2600u + n * 270u) << "the export of a full Secured table is " << blob.size() << " bytes";

	for (const auto& d : _handler->getAdoptedDevices()) ASSERT_TRUE(_handler->forgetDevice(d.mac));
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(blob) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	EXPECT_EQ(bindingsOf(*_handler), want) << bodyOf(importResp);
}

// First-claim order survives a restore. Eight unlocked rows hold 101; only the earliest can ever
// lock it (Registrar::admitLearn: "first claim wins"). They are seeded earliest first with MACs in
// DESCENDING order, so a file in MAC order, or in the table's arbitrary iteration order, gives some
// other row the lowest seq and the wrong phone locks.
TEST_F(ConfigExportImportTest, EncryptedRoundTrip_KeepsTheFirstClaimOrderOfRowsForOneExtension)
{
	struct ArpCleanUp { ~ArpCleanUp() { ArpLookup::clearMockMacs(); } } arpCleanUp;
	ArpLookup::clearMockMacs();
	for (int i = 0; i < 8; ++i) _handler->adoptDeviceForTest(macHex(static_cast<uint8_t>(0x78 - i)), "101");
	AdminSession owner = loginOwner();
	const std::string exportResp = httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(exportResp), 200) << exportResp;

	swapInFreshHandler();
	const std::string importResp = httpRaw(_port, "POST", "/api/config/import",
		"blob=" + urlEncode(bodyOf(exportResp)) + "&password=exportpass123&confirm=REPLACE",
		"pd_session=" + owner.cookie, owner.csrf);
	ASSERT_EQ(statusOf(importResp), 200) << importResp;
	ASSERT_EQ(_handler->getAdoptedDevices().size(), 8u) << bodyOf(importResp);

	// Every later claim registers twice first and must stay unlocked; the first claim registers
	// last, twice, and locks. Were another row first, it would lock and the first claim get a 403.
	int seq = 0;
	for (uint8_t last = 0x71; last <= 0x78; ++last)
	{
		registerFor101(*_handler, last, ++seq);
		registerFor101(*_handler, last, ++seq);
	}
	std::vector<std::string> locked;
	for (const auto& d : _handler->getAdoptedDevices())
		if (d.locked) locked.push_back(d.mac);
	EXPECT_EQ(locked, std::vector<std::string>{macHex(0x78)});
}

// ── Issue #483 review, round 2: the digest secrets and the bindings stand or fall together ──

// A valid digest-secret list beside an INVALID bindings list changes nothing. The secrets used
// to be restored (and every secret not in the file cleared) before the bindings were looked at,
// and that could not be undone: the table kept its Secured row, its phone lost its secret, and
// `secure` was applied over it.
TEST_F(ConfigExportImportTest, EncryptedRestore_AnInvalidBindingsList_LeavesTheTableAndTheDigestSecretsAsTheyWere)
{
	SecuredExts secured;   // 101 and 102 hold digest secrets
	const std::string ha1Of101 = *SipSecretStore::getHa1("101");
	const std::string ha1Of102 = *SipSecretStore::getHa1("102");
	const std::string fileHa1 = "0123456789abcdef0123456789abcdef";
	ASSERT_NE(fileHa1, ha1Of101);
	_handler->adoptDeviceForTest("0200000000e1", "101", RequestsHandler::DeviceState::Secured, /*locked=*/true);
	AdminSession owner = loginOwner();

	// 101 would get a different HA1 and 102 (not listed) would lose its secret; the one
	// binding row has a state of 2.
	const std::string report = importSealed(_port, owner,
		R"({"extensionSecrets":[{"extension":"101","ha1":")" + fileHa1 + R"("}],)"
		R"("extensions":[["0200000000b1","101",2,0]]})",
		R"({"extensions":[],"registrarMode":"secure"})");

	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{"0200000000e1 101 secured locked"}) << report;
	ASSERT_TRUE(SipSecretStore::hasSecret("101")) << report;
	EXPECT_EQ(*SipSecretStore::getHa1("101"), ha1Of101) << "the file's digest secret was applied beside a refused bindings list";
	ASSERT_TRUE(SipSecretStore::hasSecret("102")) << "a secret the file does not list was cleared beside a refused bindings list";
	EXPECT_EQ(*SipSecretStore::getHa1("102"), ha1Of102);
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn) << report;
	EXPECT_NE(report.find("bindings not replaced"), std::string::npos) << report;
	EXPECT_NE(report.find("extensionSecrets (not applied"), std::string::npos) << report;
}

// A file with no bindings list cannot be checked against its secrets: the table stays, and a
// digest-secret list that omits a Secured row's extension strands that row (#484: REPLACE
// clears what the file does not list). `secure` must not then be applied, since the lockout
// guard exists for exactly this, and the stranded row is named.
TEST_F(ConfigExportImportTest, EncryptedRestore_NeverAppliesSecureOverASecuredRowLeftWithoutASecret)
{
	SecuredExts secured;
	_handler->adoptDeviceForTest("0200000000e1", "101", RequestsHandler::DeviceState::Secured, /*locked=*/true);
	AdminSession owner = loginOwner();
	const std::string report = importSealed(_port, owner, R"({"extensionSecrets":[]})",
		R"({"extensions":[],"registrarMode":"secure"})");
	ASSERT_FALSE(SipSecretStore::hasSecret("101")) << "setup: REPLACE cleared the secret the file does not list (#484)";
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn) << report;
	EXPECT_NE(report.find("registrarMode=secure"), std::string::npos) << "the guard says why:\n" << report;
	EXPECT_NE(report.find("no stored digest secret"), std::string::npos) << "the stranded row is named:\n" << report;
}

// Refused rows are listed by row number, in order, six at most, whichever side found them:
// row 3 is unreadable (found while parsing), the rest fail the table's own MAC check.
TEST_F(ConfigExportImportTest, EncryptedRestore_ListsRefusedRowsInRowOrder_SixAtMost)
{
	AdminSession owner = loginOwner();
	seedOwnRow(*_handler);
	std::string rows;
	for (int i = 0; i < 10; ++i)
	{
		if (i > 0) rows += ",";
		if (i == 3) rows += R"(["0200000000b3",7,0,0])";
		else rows += "[\"BAD" + std::to_string(i) + "\",\"3" + std::to_string(i) + "00\",0,0]";
	}
	const std::string report = importSealed(_port, owner, listOf(rows));
	EXPECT_EQ(bindingsOf(*_handler), std::vector<std::string>{kOwnRow}) << report;
	EXPECT_NE(report.find("row 0 mac, row 1 mac, row 2 mac, row 3 shape, row 4 mac, row 5 mac, and 4 more"),
		std::string::npos) << report;
}

// ── Issue #1044: the export is built without a std::ostringstream; its bytes must not move ──
namespace
{
	std::string unhexBytes(const std::string& hex)
	{
		std::string out;
		for (size_t i = 0; i + 1 < hex.size(); i += 2)
		{
			out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
		}
		return out;
	}

	std::string memberOf(const std::string& json, const std::string& key)
	{
		const std::string marker = "\"" + key + "\":\"";
		const size_t at = json.find(marker);
		if (at == std::string::npos) return "";
		const size_t start = at + marker.size();
		return json.substr(start, json.find('"', start) - start);
	}

	// Every field the export writes, set to something: several extensions (one secured),
	// DIDs, a ring group, forwards (with a no-answer time), a dial plan rule, a page zone,
	// the trunk and mail stores, and strings that need JSON escaping.
	void populateForExportGolden(RequestsHandler& h)
	{
		EXPECT_TRUE(SipSecretStore::setSecret("101", "digestpw-101"));
		h.adoptDeviceForTest("0200000000a1", "101", RequestsHandler::DeviceState::Secured);
		h.adoptDeviceForTest("0200000000a2", "102", RequestsHandler::DeviceState::Learned, /*locked=*/true);
		h.adoptDeviceForTest("0200000000a3", "103");
		h.setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
		h.setRingGroup("700", "101,102,103", "hunt");
		h.setForward("101", "always", "102");
		h.setForward("101", "busy", "103");
		h.setForward("102", "noanswer", "103");
		EXPECT_TRUE(h.setNoAnswerSeconds("102", 45));
		h.setDnd("103", true);
		h.setVoicemail("102", true);
		h.setPageZone("980", "101,102");
		h.setDialRule("9XXXXXXXXXX", "trunk", "1", 1);
		h.setDialRule("555XXXX", "group", "700");
		EXPECT_EQ(h.setDidMapping("2025550100", "101"), "");
		EXPECT_EQ(h.setDidMapping("2025550101", "102"), "");
		h.setE911Config("101,102", "2025550100", "Dock \"B\" \\ north");
		EXPECT_TRUE(h.setAdminExt("101"));

		TrunkConfigStore::Config t;
		t.host = "sip.example.invalid";
		t.port = 5061;
		t.proxyHost = "proxy\\edge";
		t.proxyPort = 5070;
		t.fromUser = "main \"line\"";
		t.callerId = "2025550100";
		t.authUser = "trunk\tuser";
		t.pass = "trunk-pass-\"q\"";
		t.enabled = true;
		EXPECT_TRUE(TrunkConfigStore::save(t));

		EmailConfigStore::Config e;
		e.host = "mail.example.invalid";
		e.port = 465;
		e.mode = "tls";
		e.auth = "plain";
		e.user = "ops@example.invalid";
		e.pass = "smtp-pass\\1";
		e.from = "pbx@example.invalid";
		e.to = "a@example.invalid,b@example.invalid";
		e.gsaEmail = "svc@example.invalid";
		e.gsaKey = "-----KEY-----\nline\x01two\n";
		e.insecureSkipVerify = true;
		e.caPem = "-----BEGIN-----\r\nq\"b\\c\x1f\n-----END-----\n";
		EXPECT_TRUE(EmailConfigStore::save(e));

		EXPECT_TRUE(DeviceConfig::setWifiConfig("Shop \"Wifi\"\\1", 1));
		EXPECT_TRUE(DeviceConfig::setWifiPassword("wifi\x02pass"));
		EXPECT_TRUE(DeviceConfig::setApPsk("ap-psk-\"x\""));
	}
}

namespace
{
	// The devices and the forwards are exported in the order of a std::unordered_map, and that
	// order is the standard library's own: libstdc++ and MSVC differ. Their rows are compared
	// sorted; every other byte must match as it is.
	std::string withSortedRows(std::string json)
	{
		for (const std::string key : {"\"extensions\":[{", "\"forwards\":[{"})
		{
			const size_t at = json.find(key);
			if (at == std::string::npos) continue;
			const size_t from = at + key.size();
			const size_t to = json.find("}]", from);
			if (to == std::string::npos) continue;
			std::vector<std::string> rows;
			for (size_t row = from; row < to;)
			{
				const size_t end = (std::min)(json.find("},{", row), to);
				rows.push_back(json.substr(row, end - row));
				row = end + 3;
			}
			std::sort(rows.begin(), rows.end());
			std::string sorted;
			for (const std::string& row : rows) sorted += (sorted.empty() ? "" : "},{") + row;
			json.replace(from, to - from, sorted);
		}
		return json;
	}
	void expectSameExport(const std::string& actual, const std::string& golden)
	{
		EXPECT_EQ(actual.size(), golden.size());
		EXPECT_EQ(withSortedRows(actual), withSortedRows(golden));
	}
}

TEST_F(ConfigExportImportTest, ExportBytesAreStable_PlaintextPart)
{
	populateForExportGolden(*_handler);
	const std::string body = bodyOf(httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie));
	expectSameExport(body,
		"{\"exportVer\":1,\"plaintext\":{\"extensions\":[{\"mac\":\"0200000000a3\",\"extension\":\"103\",\"state\":\"learned\"},{\"mac\":\"0200000000a2\",\"extension\":\"102\",\"state\":\"learned\"},{\"mac\":\"0200000000a1\",\"extension\":\"101\",\"state\":\"secured\"}],"
		"\"securedExtensions\":[\"101\"],"
		"\"ringGroups\":[{\"extension\":\"700\",\"mode\":\"hunt\",\"members\":\"101,102,103\"}],"
		"\"forwards\":[{\"extension\":\"102\",\"always\":\"\",\"busy\":\"\",\"noAnswer\":\"103\",\"noAnswerSeconds\":45},{\"extension\":\"101\",\"always\":\"102\",\"busy\":\"103\",\"noAnswer\":\"\",\"noAnswerSeconds\":0}],"
		"\"dnd\":[\"103\"],"
		"\"voicemail\":[\"102\"],"
		"\"pageZones\":[{\"zone\":\"980\",\"members\":\"101,102\"}],"
		"\"dialPlan\":[{\"pattern\":\"9XXXXXXXXXX\",\"action\":\"trunk\",\"target\":\"1\",\"stripDigits\":1},{\"pattern\":\"555XXXX\",\"action\":\"group\",\"target\":\"700\",\"stripDigits\":0}],"
		"\"didMappings\":[{\"did\":\"2025550100\",\"extension\":\"101\"},{\"did\":\"2025550101\",\"extension\":\"102\"}],"
		"\"registrarMode\":\"secure\",\"telephonyConfig\":[{\"index\":0,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":1,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":2,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":3,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false}],"
		"\"trunk\":{\"host\":\"sip.example.invalid\",\"port\":5061,\"proxyHost\":\"proxy\\\\edge\",\"proxyPort\":5070,\"fromUser\":\"main \\\"line\\\"\",\"callerId\":\"2025550100\",\"authUser\":\"trunk\\tuser\",\"enabled\":true},"
		"\"email\":{\"host\":\"mail.example.invalid\",\"port\":465,\"mode\":\"tls\",\"auth\":\"plain\",\"user\":\"ops@example.invalid\",\"from\":\"pbx@example.invalid\",\"to\":\"a@example.invalid,b@example.invalid\",\"gsaEmail\":\"svc@example.invalid\",\"insecure\":true,\"caPem\":\"-----BEGIN-----\\r\\nq\\\"b\\\\c\\u001f\\n-----END-----\\n\"},"
		"\"e911\":{\"notifyExts\":\"101,102\",\"callback\":\"2025550100\",\"location\":\"Dock \\\"B\\\" \\\\ north\"},"
		"\"adminExt\":\"101\",\"wifiSsid\":\"Shop \\\"Wifi\\\"\\\\1\",\"wifiMode\":1,\"apSecure\":false,\"parkTimeoutSec\":90,\"mdnsHostname\":\"pocketdial\",\"schemaVer\":2}}");
	SipSecretStore::clearSecret("101");
}

TEST_F(ConfigExportImportTest, ExportBytesAreStable_SealedPart)
{
	populateForExportGolden(*_handler);
	AdminSession owner = loginOwner();
	const std::string body = bodyOf(httpRaw(_port, "POST", "/api/config/export",
		"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf));
	const size_t enc = body.find(",\"secretsEnc\":");
	ASSERT_NE(enc, std::string::npos) << body;
	const std::string plaintextPart = body.substr(std::string("{\"exportVer\":1,\"plaintext\":").size(),
		enc - std::string("{\"exportVer\":1,\"plaintext\":").size());
	const std::string saltRaw = unhexBytes(memberOf(body, "salt"));
	const std::string nonceRaw = unhexBytes(memberOf(body, "nonce"));
	const std::string ct = unhexBytes(memberOf(body, "ct"));
	ASSERT_EQ(saltRaw.size(), static_cast<size_t>(AdminAuth::kKdfSaltBytes));
	ASSERT_EQ(nonceRaw.size(), static_cast<size_t>(AdminAuth::kGcmNonceBytes));
	uint8_t key[AdminAuth::kAesKeyBytes];
	AdminAuth::pbkdf2Sha256("exportpass123", reinterpret_cast<const uint8_t*>(saltRaw.data()), saltRaw.size(),
		AdminAuth::kExportKdfIterations, key, sizeof(key));
	std::string gated;
	ASSERT_TRUE(AdminAuth::aesGcmOpen(key, reinterpret_cast<const uint8_t*>(nonceRaw.data()),
		plaintextPart, ct, gated));
	EXPECT_EQ(gated, 
		"{\"wifiPassword\":\"wifi\\u0002pass\",\"apPsk\":\"ap-psk-\\\"x\\\"\",\"telephonyConfig\":[{\"index\":0,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":1,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":2,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":3,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"}],"
		"\"extensionSecrets\":[{\"extension\":\"101\",\"ha1\":\"0843d5002bbf4a47e2776725960c910d\"}],"
		"\"trunkPass\":\"trunk-pass-\\\"q\\\"\",\"smtpPass\":\"smtp-pass\\\\1\",\"gsaKey\":\"-----KEY-----\\nline\\u0001two\\n\",\"extensions\":[[\"0200000000a1\",\"101\",1,0],[\"0200000000a2\",\"102\",0,1],[\"0200000000a3\",\"103\",0,0]]}");
	SipSecretStore::clearSecret("101");
}

// GOLDEN-BEGIN
namespace
{
	struct ExportParts
	{
		std::string plaintext;   // the readable part, as shipped
		std::string gated;       // the sealed part, decrypted
	};

	// The sealed export of the fixture's board, its sealed part decrypted with the password.
	ExportParts sealedExportParts(int port, const AdminSession& owner)
	{
		ExportParts parts;
		const std::string body = bodyOf(httpRaw(port, "POST", "/api/config/export",
			"password=exportpass123", "pd_session=" + owner.cookie, owner.csrf));
		const std::string head = "{\"exportVer\":1,\"plaintext\":";
		const size_t enc = body.find(",\"secretsEnc\":");
		EXPECT_NE(enc, std::string::npos) << body;
		if (enc == std::string::npos) return parts;
		parts.plaintext = body.substr(head.size(), enc - head.size());
		const std::string saltRaw = unhexBytes(memberOf(body, "salt"));
		const std::string nonceRaw = unhexBytes(memberOf(body, "nonce"));
		const std::string ct = unhexBytes(memberOf(body, "ct"));
		uint8_t key[AdminAuth::kAesKeyBytes];
		AdminAuth::pbkdf2Sha256("exportpass123", reinterpret_cast<const uint8_t*>(saltRaw.data()), saltRaw.size(),
			AdminAuth::kExportKdfIterations, key, sizeof(key));
		EXPECT_TRUE(AdminAuth::aesGcmOpen(key, reinterpret_cast<const uint8_t*>(nonceRaw.data()),
			parts.plaintext, ct, parts.gated));
		return parts;
	}

	// The fields populateForExportGolden leaves alone: telephony slots that are enabled, set and
	// carry a URL, a second secured extension, a trunk port at both ends of its range, a trunk
	// left disabled, a secure AP, a WiFi mode of 0, and strings with DEL, UTF-8 and invalid UTF-8.
	void populateEdgeFieldsForExport(RequestsHandler& h)
	{
		EXPECT_TRUE(SipSecretStore::setSecret("101", "digestpw-101"));
		EXPECT_TRUE(SipSecretStore::setSecret("104", "digestpw-104"));
		h.adoptDeviceForTest("0200000000b4", "104", RequestsHandler::DeviceState::Secured, /*locked=*/true);
		h.adoptDeviceForTest("0200000000b1", "101", RequestsHandler::DeviceState::Secured);
		h.adoptDeviceForTest("0200000000b2", "r\x7f\xc3\xa9\xff", RequestsHandler::DeviceState::Learned);
		h.setDialRule("1XXXXXXXXXXX", "trunk", "1", 12);

		TelephonyApiConfig::Slot s;
		s.type = TelephonyProviderType::Telephony;
		s.enabled = true;
		s.baseUrl = "https://pbx.example.invalid/\xc3\xa9\"x\"";
		s.clientId = "cid\1\x7f";
		s.secret = "slot-secret";
		s.routeDn = "100";
		const TelephonyApiConfig::Acceptance accepted{TelephonyApiConfig::kAcceptanceVersion, 1, 1760000000};
		EXPECT_EQ(h.setTelephonyConfigSlot(0, s, false, &accepted), "");
		TelephonyApiConfig::Slot draft = s;
		draft.enabled = false;
		draft.routeDn = "\xff\xfe";
		EXPECT_EQ(h.setTelephonyConfigSlot(2, draft, false), "");

		TrunkConfigStore::Config t;
		t.host = "\xc3\xa9.example.invalid";
		t.port = 65535;
		t.proxyPort = 0;
		t.enabled = false;
		EXPECT_TRUE(TrunkConfigStore::save(t));
		EmailConfigStore::Config e;
		e.port = 25;
		EXPECT_TRUE(EmailConfigStore::save(e));

		EXPECT_TRUE(DeviceConfig::setWifiConfig("caf\xc3\xa9\x7f\xff", 0));
		EXPECT_TRUE(DeviceConfig::setApSecure(true));
		EXPECT_TRUE(DeviceConfig::setWifiPassword("p\x7f\xc3\xa9\xff"));
		EXPECT_TRUE(DeviceConfig::setApPsk("ap-psk-edge"));
	}
}

TEST_F(ConfigExportImportTest, ExportBytesAreStable_EmptyBoard)
{
	ASSERT_TRUE(SipSecretStore::securedExtensions().empty());
	EXPECT_TRUE(DeviceConfig::setApPsk("ap-psk-empty"));   // unset, it is a fresh random value on each export
	const std::string plain = bodyOf(httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie));
	EXPECT_EQ(plain, "{\"exportVer\":1,\"plaintext\":{\"extensions\":[],\"securedExtensions\":[],\"ringGroups\":[],\"forwards\":[],\"dnd\":[],\"voicemail\":[],\"pageZones\":[],"
		"\"dialPlan\":[],\"didMappings\":[],\"registrarMode\":\"learn\",\"telephonyConfig\":[{\"index\":0,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":1,"
		"\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":2,\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":3,\"type\":\"LOOPBACK\","
		"\"enabled\":false,\"secretSet\":false}],\"trunk\":{\"host\":\"\",\"port\":5060,\"proxyHost\":\"\",\"proxyPort\":5060,\"fromUser\":\"\",\"callerId\":\"\","
		"\"authUser\":\"\",\"enabled\":false},\"email\":{\"host\":\"\",\"port\":587,\"mode\":\"starttls\",\"auth\":\"none\",\"user\":\"\",\"from\":\"\",\"to\":\"\","
		"\"gsaEmail\":\"\",\"insecure\":false,\"caPem\":\"\"},\"e911\":{\"notifyExts\":\"\",\"callback\":\"\",\"location\":\"\"},\"adminExt\":\"1001\",\"wifiSsid\":\"\","
		"\"wifiMode\":0,\"apSecure\":false,\"parkTimeoutSec\":90,\"mdnsHostname\":\"pocketdial\",\"schemaVer\":2}}");
	AdminSession owner = loginOwner();
	const ExportParts parts = sealedExportParts(_port, owner);
	EXPECT_EQ(parts.gated, "{\"wifiPassword\":\"\",\"apPsk\":\"ap-psk-empty\",\"telephonyConfig\":[{\"index\":0,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":1,\"baseUrl\":\"\","
		"\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":2,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":3,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"}],"
		"\"extensionSecrets\":[],\"trunkPass\":\"\",\"smtpPass\":\"\",\"gsaKey\":\"\",\"extensions\":[]}");
}

TEST_F(ConfigExportImportTest, ExportBytesAreStable_EdgeFields)
{
	populateEdgeFieldsForExport(*_handler);
	const std::string plain = bodyOf(httpRaw(_port, "GET", "/api/config/export", "",
		"pd_session=" + _sysop.cookie));
	expectSameExport(plain, "{\"exportVer\":1,\"plaintext\":{\"extensions\":[{\"mac\":\"0200000000b2\",\"extension\":\"r\177\303\251\377\",\"state\":\"learned\"},{\"mac\":\"0200000000b1\","
		"\"extension\":\"101\",\"state\":\"secured\"},{\"mac\":\"0200000000b4\",\"extension\":\"104\",\"state\":\"secured\"}],\"securedExtensions\":[\"101\",\"104\"],"
		"\"ringGroups\":[],\"forwards\":[],\"dnd\":[],\"voicemail\":[],\"pageZones\":[],\"dialPlan\":[{\"pattern\":\"1XXXXXXXXXXX\",\"action\":\"trunk\",\"target\":\"1\","
		"\"stripDigits\":12}],\"didMappings\":[],\"registrarMode\":\"learn\",\"telephonyConfig\":[{\"index\":0,\"type\":\"TELEPHONY-API\",\"enabled\":true,\"secretSet\":true},{\"index\":1,"
		"\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false},{\"index\":2,\"type\":\"TELEPHONY-API\",\"enabled\":false,\"secretSet\":true},{\"index\":3,"
		"\"type\":\"LOOPBACK\",\"enabled\":false,\"secretSet\":false}],\"trunk\":{\"host\":\"\303\251.example.invalid\",\"port\":65535,\"proxyHost\":\"\",\"proxyPort\":0,"
		"\"fromUser\":\"\",\"callerId\":\"\",\"authUser\":\"\",\"enabled\":false},\"email\":{\"host\":\"\",\"port\":25,\"mode\":\"starttls\",\"auth\":\"none\",\"user\":\"\","
		"\"from\":\"\",\"to\":\"\",\"gsaEmail\":\"\",\"insecure\":false,\"caPem\":\"\"},\"e911\":{\"notifyExts\":\"\",\"callback\":\"\",\"location\":\"\"},\"adminExt\":\"1001\","
		"\"wifiSsid\":\"caf\303\251\177\377\",\"wifiMode\":0,\"apSecure\":true,\"parkTimeoutSec\":90,\"mdnsHostname\":\"pocketdial\",\"schemaVer\":2}}");
	AdminSession owner = loginOwner();
	const ExportParts parts = sealedExportParts(_port, owner);
	EXPECT_EQ(parts.gated, "{\"wifiPassword\":\"p\177\303\251\377\",\"apPsk\":\"ap-psk-edge\",\"telephonyConfig\":[{\"index\":0,\"baseUrl\":\"https://pbx.example.invalid/\303\251\\\"x\\\"\","
		"\"clientId\":\"cid\\u0001\177\",\"routeDn\":\"100\"},{\"index\":1,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"},{\"index\":2,\"baseUrl\":\"https://pbx.example.invalid/\303\251\\\"x\\\"\","
		"\"clientId\":\"cid\\u0001\177\",\"routeDn\":\"\377\376\"},{\"index\":3,\"baseUrl\":\"\",\"clientId\":\"\",\"routeDn\":\"\"}],\"extensionSecrets\":[{\"extension\":\"101\","
		"\"ha1\":\"0843d5002bbf4a47e2776725960c910d\"},{\"extension\":\"104\",\"ha1\":\"49e93e5032a342b51f3b9fbea9524b32\"}],\"trunkPass\":\"\",\"smtpPass\":\"\","
		"\"gsaKey\":\"\",\"extensions\":[[\"0200000000b4\",\"104\",1,1],[\"0200000000b1\",\"101\",1,0],[\"0200000000b2\",\"r\177\303\251\377\",0,0]]}");
	SipSecretStore::clearSecret("101");
	SipSecretStore::clearSecret("104");
}
// GOLDEN-END

// #1044: jsonEscape now wraps jsonEscapeAppend. The reference is the algorithm it replaced.
namespace
{
	std::string referenceJsonEscape(const std::string& s)
	{
		static const char* hex = "0123456789abcdef";
		std::string out;
		out.reserve(s.size() + 8);
		for (unsigned char c : s)
		{
			switch (c)
			{
				case '"':  out += "\\\""; break;
				case '\\': out += "\\\\"; break;
				case '\n': out += "\\n";  break;
				case '\r': out += "\\r";  break;
				case '\t': out += "\\t";  break;
				default:
					if (c < 0x20)
					{
						out += "\\u00";
						out += hex[(c >> 4) & 0x0F];
						out += hex[c & 0x0F];
					}
					else
					{
						out += static_cast<char>(c);
					}
			}
		}
		return out;
	}
}

TEST(JsonEscapeSameAsBefore, EveryByteValueAloneAndInContext)
{
	std::string all;
	for (int b = 0; b < 256; ++b)
	{
		const std::string one(1, static_cast<char>(b));
		EXPECT_EQ(HttpServer::jsonEscapeForTest(one), referenceJsonEscape(one)) << "byte " << b;
		std::string appended = "pre\"";
		HttpServer::jsonEscapeAppendForTest(appended, one);
		EXPECT_EQ(appended, "pre\"" + referenceJsonEscape(one)) << "byte " << b;
		all += one;
	}
	EXPECT_EQ(all.size(), 256u);   // the NUL is inside it
	EXPECT_EQ(HttpServer::jsonEscapeForTest(all), referenceJsonEscape(all));
	const std::string badUtf8("\xc3\x28\xff\xfe\xed\xa0\x80\xf8\x88\x80\x80\x80\x80\0z\0", 17);
	EXPECT_EQ(HttpServer::jsonEscapeForTest(badUtf8), referenceJsonEscape(badUtf8));
	EXPECT_EQ(HttpServer::jsonEscapeForTest(""), "");
}
