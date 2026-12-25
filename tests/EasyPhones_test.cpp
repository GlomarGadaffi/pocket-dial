// EasyPhones_test.cpp -- the phones page end to end: its HTTP routes, and what they do to SIP.

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "support/net_compat.h"

#include "AdminAuth.hpp"
#include "HttpServer.hpp"
#include "LoopbackAnchorClient.hpp"
#include "PhoneBook.hpp"
#include "RequestsHandler.hpp"
#include "SetupLink.hpp"
#include "SipDigest.hpp"
#include "SipSecretStore.hpp"

namespace
{
	constexpr const char* kPhoneIp = "192.168.60.11";
	constexpr const char* kOtherIp = "192.168.60.12";

	sockaddr_in addrFor(const std::string& ip)
	{
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = inet_addr(ip.c_str());
		a.sin_port = htons(5060);
		return a;
	}

	std::string ipOf(const char* ext) { return std::string(ext) == "101" ? kPhoneIp : kOtherIp; }

	std::string offer(const std::string& ip, const std::string& codecs)
	{
		return "v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\nm=audio 40000 RTP/AVP " + codecs;
	}

	std::string between(const std::string& text, const std::string& from, const std::string& to)
	{
		const size_t a = text.find(from);
		if (a == std::string::npos) return {};
		const size_t b = text.find(to, a + from.size());
		return b == std::string::npos ? std::string{} : text.substr(a + from.size(), b - a - from.size());
	}

	std::string headerLine(const std::string& raw, const std::string& name)
	{
		return name + between(raw, "\r\n" + name, "\r\n");
	}

	class EasyPhones : public ::testing::Test
	{
	protected:
		std::vector<std::pair<sockaddr_in, std::string>> sent;
		std::unique_ptr<RequestsHandler> handler;
		std::unique_ptr<HttpServer> server;
		std::string cookie, csrf;

		void SetUp() override
		{
			clean();
			handler = std::make_unique<RequestsHandler>("192.168.60.1", 5060,
				[this](const sockaddr_in& a, std::shared_ptr<SipMessage> m) { sent.emplace_back(a, m->toString()); });
			server = std::make_unique<HttpServer>("127.0.0.1", 0, nullptr);   // the OS picks the port
			server->attachHandler(handler.get());
			server->start();
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
		}
		void TearDown() override
		{
			server.reset();
			handler.reset();
			clean();
		}
		static void clean()
		{
			AdminAuth::clearCredential();
			EXPECT_TRUE(PhoneBook::clear());
			EXPECT_TRUE(SipSecretStore::clearAll());
			SetupLink::clear();
		}

		std::string http(const std::string& method, const std::string& path, const std::string& body = "", const std::string& extra = "")
		{
			const auto s = socket(AF_INET, SOCK_STREAM, 0);
			sockaddr_in to{};
			to.sin_family = AF_INET;
			to.sin_port = htons(static_cast<uint16_t>(server->port()));
			to.sin_addr.s_addr = inet_addr("127.0.0.1");
			std::string resp;
			if (connect(s, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0)
			{
				const std::string req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
					(cookie.empty() ? "" : "Cookie: pd_session=" + cookie + "\r\n") +
					(csrf.empty() ? "" : "X-CSRF: " + csrf + "\r\n") + extra +
					"Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
				send(s, req.c_str(), static_cast<int>(req.size()), 0);
				char buf[512];
				for (int n; (n = static_cast<int>(recv(s, buf, sizeof(buf), 0))) > 0;) resp.append(buf, static_cast<size_t>(n));
			}
#if defined(_WIN32) || defined(_WIN64)
			closesocket(s);
#else
			close(s);
#endif
			return resp;
		}
		static int status(const std::string& r) { return r.size() > 12 ? std::atoi(r.c_str() + 9) : -1; }
		static std::string bodyOf(const std::string& r)
		{
			const size_t p = r.find("\r\n\r\n");
			return p == std::string::npos ? std::string{} : r.substr(p + 4);
		}
		int post(const std::string& path, const std::string& body) { return status(http("POST", path, body)); }
		std::string get(const std::string& path) { return bodyOf(http("GET", path)); }

		std::string importFile(const std::string& blob, const std::string& password)
		{
			std::string enc;
			for (const unsigned char c : blob)
			{
				char hex[4];
				std::snprintf(hex, sizeof(hex), "%%%02X", c);
				enc += hex;
			}
			return http("POST", "/api/config/import", "confirm=REPLACE" + (password.empty() ? "" : "&password=" + password) + "&blob=" + enc);
		}

		void login()
		{
			const std::string r = http("POST", "/api/admin/login", "username=admin&password=admin");
			cookie = between(r, "pd_session=", ";");
			csrf = between(r, "\"csrf\":\"", "\"");
			ASSERT_EQ(post("/api/admin/set-credential", "username=admin&password=realpassword123"), 200);
		}

		void sip(const std::string& raw, const std::string& ip)
		{
			sent.clear();
			handler->handle(RequestsHandler::getMessageFromPool(raw, addrFor(ip)));
		}
		void tick()
		{
			handler->forceNextTickForTest();
			handler->tick();
		}

		// A request the phone `ext` starts, with a digest answer to `nonce` when a password is given.
		std::string request(const char* method, const char* ext, const std::string& to, int cseq,
			const std::string& body = "", const std::string& password = "", const std::string& nonce = "")
		{
			const std::string ip = ipOf(ext);
			const std::string uri = std::string(method) == "REGISTER" ? "sip:server" : "sip:" + to + "@server";
			std::string auth;
			if (!password.empty())
			{
				const std::string ha1 = SipDigest::computeHa1(ext, SipSecretStore::kRealm, password);
				auth = "Authorization: Digest username=\"" + std::string(ext) + "\", realm=\"pocketdial\", nonce=\"" + nonce +
					"\", uri=\"" + uri + "\", response=\"" + SipDigest::computeResponse(ha1, method, uri, nonce, "00000001", "c1", "auth") +
					"\", algorithm=MD5, qop=auth, nc=00000001, cnonce=\"c1\"\r\n";
			}
			const std::string id = std::string(method) + ext + to;
			return std::string(method) + " " + uri + " SIP/2.0\r\n"
				"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bK" + id + std::to_string(cseq) + "\r\n"
				"From: <sip:" + ext + "@server>;tag=f" + id + "\r\nTo: <sip:" + to + "@server>\r\nCall-ID: " + id + "\r\n"
				"CSeq: " + std::to_string(cseq) + " " + method + "\r\nMax-Forwards: 70\r\n"
				"Contact: <sip:" + ext + "@" + ip + ":5060>;expires=3600\r\n" + auth +
				(body.empty() ? "" : "Content-Type: application/sdp\r\n") +
				"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
		}
		void doRegister(const char* ext)
		{
			sip(request("REGISTER", ext, ext, 1), ipOf(ext));
			ASSERT_EQ(count("SIP/2.0 200"), 1u) << dump();
		}

		// How many messages have a first line that starts with `start`.
		size_t count(const std::string& start) const
		{
			size_t n = 0;
			for (const auto& m : sent) n += m.second.rfind(start, 0) == 0 ? 1 : 0;
			return n;
		}
		std::string first(const std::string& start) const
		{
			for (const auto& m : sent) if (m.second.rfind(start, 0) == 0) return m.second;
			return {};
		}
		std::string dump() const
		{
			std::string out;
			for (const auto& m : sent) out += m.second.substr(0, m.second.find("\r\n")) + "\n";
			return out;
		}

		std::string ringState() { return get("/api/phones/ring"); }

		// Starts the ring test for 101 and returns the INVITE it was sent.
		std::string ring()
		{
			sent.clear();
			EXPECT_EQ(post("/api/phones/ring", "extension=101"), 200);
			tick();
			EXPECT_EQ(count("INVITE sip:101@"), 1u) << dump();
			return first("INVITE sip:101@");
		}
		// The phone's answer to one of our requests.
		void answer(const std::string& to, const std::string& statusLine, const std::string& cseq, const std::string& body = "")
		{
			sip("SIP/2.0 " + statusLine + "\r\n" + headerLine(to, "Via:") + "\r\n" + headerLine(to, "From:") + "\r\n" +
				between(to, "\r\nTo:", "\r\n").insert(0, "To:") + ";tag=phone\r\n" + headerLine(to, "Call-ID:") + "\r\nCSeq: " + cseq + "\r\n" +
				(body.empty() ? "" : "Content-Type: application/sdp\r\n") +
				"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body, kPhoneIp);
		}

		// A call from 101 to 102 that 102 has answered. Returns the To of the answer, tag included.
		std::string connectCall()
		{
			sip(request("INVITE", "101", "102", 1, offer(kPhoneIp, "0\r\n")), kPhoneIp);
			const std::string invite = first("INVITE sip:102@");
			EXPECT_FALSE(invite.empty()) << dump();
			const std::string body = offer(kOtherIp, "0\r\n");
			const std::string to = between(invite, "\r\nTo: ", "\r\n") + ";tag=callee";
			sip("SIP/2.0 200 OK\r\n" + headerLine(invite, "Via:") + "\r\n" + headerLine(invite, "From:") + "\r\nTo: " + to + "\r\n" +
				headerLine(invite, "Call-ID:") + "\r\n" + headerLine(invite, "CSeq:") + "\r\nContact: <sip:102@192.168.60.12:5060>\r\n"
				"Content-Type: application/sdp\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body, kOtherIp);
			EXPECT_EQ(count("SIP/2.0 200"), 1u) << dump();
			tick();
			EXPECT_NE(get("/api/status").find("\"state\":\"Connected\""), std::string::npos);
			return to;
		}
		bool isConnected(const std::string& ext)
		{
			tick();
			for (const auto& c : handler->getActiveClients()) if (c.first == ext) return true;
			return false;
		}

		void dial911(const char* ext)
		{
			handler->setAnchorPlacesRealCallsForTest(true);
			sip(request("INVITE", ext, "911", 1, offer(ipOf(ext), "0\r\n")), ipOf(ext));
		}
		// `from` calls 101, which is busy, and is talking to its voicemail.
		void leaveMessageFor101(const char* from)
		{
			sip(request("INVITE", from, "101", 1, offer(ipOf(from), "0\r\n")), ipOf(from));
			ASSERT_EQ(count("INVITE sip:101@"), 1u) << dump();
			answer(first("INVITE sip:101@"), "486 Busy Here", "1 INVITE");
			const auto session = handler->getSession(std::string("Call-ID: INVITE") + from + "101");
			ASSERT_TRUE(session.has_value());
			const uint8_t audio[] = {1, 2, 3, 4};
			ASSERT_TRUE(handler->feedVoicemailAudioForTest(session.value()->getVoicemailLegSlot(), audio, sizeof(audio)));
		}
		// 101 called 911 and hung up. 102 is quiet and on do-not-disturb, 103 rings outside and is forwarded.
		void leaveA911CallFrom101()
		{
			for (const char* ext : {"101", "102", "103"}) ASSERT_NO_FATAL_FAILURE(doRegister(ext));
			ASSERT_EQ(PhoneBook::setOutside("102", false), PhoneBook::Status::Ok);
			ASSERT_TRUE(handler->setDnd("102", true));
			ASSERT_TRUE(handler->setForward("103", "always", "104"));
			dial911("101");
			ASSERT_EQ(anchorDialed(), "911") << dump();
			sip("BYE sip:911@server SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.60.11:5060;branch=z9hG4bKe\r\nFrom: <sip:101@server>;tag=fINVITE101911\r\n"
				"To: <sip:911@server>;tag=srv\r\nCall-ID: INVITE101911\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n", kPhoneIp);
			ASSERT_FALSE(handler->hasLiveEmergencyCall());
		}
		void expectTheCallbackRingsEverybody()
		{
			ASSERT_FALSE(isConnected("101"));
			sent.clear();
			ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "psap", "PSAP").empty());
			tick();
			EXPECT_EQ(count("INVITE sip:102@"), 1u) << dump();
			EXPECT_EQ(count("INVITE sip:103@"), 1u) << dump();
			EXPECT_TRUE(handler->hasLiveEmergencyCall()) << "the callback must be handled as an emergency call";
		}
		std::string anchorDialed()
		{
			auto* a = dynamic_cast<LoopbackAnchorClient*>(handler->anchorClientForTest());
			return a == nullptr ? "(no anchor)" : a->lastMakeCallDestination();
		}
	};
}

// ── Passwords ────────────────────────────────────────────────────────────────

TEST_F(EasyPhones, APhoneWithAPasswordMustProveItToRegisterInLearnMode)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);

	sip(request("REGISTER", "101", "101", 1), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 401"), 1u) << dump();
	EXPECT_EQ(count("SIP/2.0 200"), 0u) << "let in without its password:\n" << dump();
	const std::string nonce = between(first("SIP/2.0 401"), "nonce=\"", "\"");

	sip(request("REGISTER", "101", "101", 2, "", "wrong password", nonce), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 403"), 1u) << dump();
	sip(request("REGISTER", "101", "101", 3, "", "correct horse", nonce), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 200"), 1u) << dump();

	sip(request("REGISTER", "102", "102", 1), kOtherIp);
	EXPECT_EQ(count("SIP/2.0 200"), 1u) << "a phone without a password is let in as before:\n" << dump();
}

TEST_F(EasyPhones, APhoneWithAPasswordMustProveItToCallInLearnMode)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);

	const std::string body = offer(kPhoneIp, "0\r\n");
	sip(request("INVITE", "101", "102", 1, body), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 401"), 1u) << dump();
	EXPECT_EQ(count("INVITE sip:102@"), 0u) << "the call went out without a password:\n" << dump();
	const std::string nonce = between(first("SIP/2.0 401"), "nonce=\"", "\"");
	sip(request("INVITE", "101", "102", 2, body, "correct horse", nonce), kPhoneIp);
	EXPECT_EQ(count("INVITE sip:102@"), 1u) << dump();
}

TEST_F(EasyPhones, A911CallIsNeverAskedForAPassword)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	dial911("101");
	EXPECT_EQ(count("SIP/2.0 401"), 0u) << dump();
	EXPECT_EQ(anchorDialed(), "911") << dump();
	EXPECT_TRUE(handler->hasLiveEmergencyCall());
}

TEST_F(EasyPhones, TurningThePasswordOffLetsThePhoneBackInAndForgetsIt)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	handler->adoptDeviceForTest("0200000000a1", "101", RequestsHandler::DeviceState::Secured);
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[{\"ext\":\"101\",\"name\":\"\",\"color\":0,\"password\":true,\"secured\":true,\"outside\":true}]}");

	EXPECT_EQ(bodyOf(http("POST", "/api/phones/password", "extension=101&password=")), "{\"status\":\"ok\",\"password\":false}");
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
	const auto rows = handler->getAdoptedDevices();
	ASSERT_EQ(rows.size(), 1u);
	EXPECT_EQ(rows[0].state, RequestsHandler::DeviceState::Learned);
	EXPECT_FALSE(rows[0].locked);
	sip(request("REGISTER", "101", "101", 1), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 200"), 1u) << dump();
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[{\"ext\":\"101\",\"name\":\"\",\"color\":0,\"password\":false,\"secured\":false,\"outside\":true}]}");
}

TEST_F(EasyPhones, WhileEveryPhoneNeedsAPasswordOneCannotBeTurnedOff)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	handler->setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
	const std::string r = http("POST", "/api/phones/password", "extension=101&password=");
	EXPECT_EQ(status(r), 409);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"every phone needs a password right now, so this one cannot be turned off\"}");
	EXPECT_TRUE(SipSecretStore::hasSecret("101"));
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
}

TEST_F(EasyPhones, APasswordIsEightToThirtyTwoPrintableCharacters)
{
	ASSERT_NO_FATAL_FAILURE(login());
	for (const std::string& bad : {std::string("short77"), std::string(33, 'a'), std::string("tab%09inside"), std::string("caf%C3%A9-cafe")})
		EXPECT_EQ(post("/api/phones/password", "extension=101&password=" + bad), 400) << bad;
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("101"));
	EXPECT_EQ(post("/api/phones/password", "extension=101&password=eight888"), 200);
	EXPECT_EQ(post("/api/phones/password", "extension=101&password=" + std::string(32, 'a')), 200);
}

TEST_F(EasyPhones, APasswordThatCouldNotBeSwitchedOnIsNotLeftBehind)
{
	ASSERT_NO_FATAL_FAILURE(login());
	PhoneBook::failNextSaveForTest();
	EXPECT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 500);
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("101"));
}

TEST_F(EasyPhones, AChangedPasswordThatCouldNotBeSwitchedOnIsAdmitted)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_TRUE(SipSecretStore::setSecret("101", "the old password"));   // stored, but not asked for
	PhoneBook::failNextSaveForTest();
	const std::string r = http("POST", "/api/phones/password", "extension=101&password=correct+horse");
	EXPECT_EQ(status(r), 500);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"the new password was saved, but asking for it could not be turned on, try again\"}");
	EXPECT_EQ(SipSecretStore::getHa1("101").value_or(""), SipDigest::computeHa1("101", "pocketdial", "correct horse"));
}

TEST_F(EasyPhones, PasswordsSetHereAreEnoughToSwitchToSecure)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	EXPECT_EQ(post("/api/registrar", "mode=secure"), 409) << "nobody could register";
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	EXPECT_EQ(post("/api/registrar", "mode=secure"), 200);
	EXPECT_EQ(handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Secure);
	sip(request("REGISTER", "101", "101", 1), kPhoneIp);
	const std::string nonce = between(first("SIP/2.0 401"), "nonce=\"", "\"");
	sip(request("REGISTER", "101", "101", 2, "", "correct horse", nonce), kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 200"), 1u) << dump();
}

TEST_F(EasyPhones, ProvisioningTellsAPhoneWithAPasswordToSendOne)
{
	handler->adoptDeviceForTest("0200000000a1", "101");
	ASSERT_TRUE(handler->findProvisioningInfo("0200000000a1").has_value());
	EXPECT_FALSE(handler->findProvisioningInfo("0200000000a1")->authRequired);
	ASSERT_EQ(PhoneBook::setNeedsPassword("101", true), PhoneBook::Status::Ok);
	EXPECT_TRUE(handler->findProvisioningInfo("0200000000a1")->authRequired);
}

// ── Names, removal, who may ask ──────────────────────────────────────────────

TEST_F(EasyPhones, EveryRouteNeedsALogin)
{
	for (const char* path : {"/api/phones", "/api/phones/ring"}) EXPECT_EQ(status(http("GET", path)), 401) << path;
	for (const char* path : {"/api/phones", "/api/phones/remove", "/api/phones/password", "/api/phones/outside", "/api/phones/ring", "/api/phones/code"})
		EXPECT_EQ(post(path, "extension=101&name=A&color=1&on=1&password=correct+horse"), 401) << path;
	ASSERT_NO_FATAL_FAILURE(login());
	csrf.clear();
	for (const char* path : {"/api/phones", "/api/phones/remove", "/api/phones/password", "/api/phones/outside", "/api/phones/ring", "/api/phones/code"})
		EXPECT_EQ(post(path, "extension=101&name=A&color=1&on=1&password=correct+horse"), 403) << path;
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[]}");
}

TEST_F(EasyPhones, NamesAndColorsAreListedAsJson)
{
	ASSERT_NO_FATAL_FAILURE(login());
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[]}");
	EXPECT_EQ(post("/api/phones", "extension=101&name=Mom%27s+%22den%22&color=3"), 200);
	EXPECT_EQ(post("/api/phones/outside", "extension=102&on=0"), 200);
	EXPECT_EQ(get("/api/phones"),
		"{\"phones\":[{\"ext\":\"101\",\"name\":\"Mom's \\\"den\\\"\",\"color\":3,\"password\":false,\"secured\":false,\"outside\":true},"
		"{\"ext\":\"102\",\"name\":\"\",\"color\":0,\"password\":false,\"secured\":false,\"outside\":false}]}");
	EXPECT_EQ(post("/api/phones", "extension=101&name=&color=3"), 400);
	EXPECT_EQ(post("/api/phones", "extension=101&name=A&color=6"), 400);
	EXPECT_EQ(post("/api/phones", "extension=101&name=A&color="), 400);
	EXPECT_EQ(post("/api/phones/outside", "extension=101&on=yes"), 400);
	EXPECT_EQ(bodyOf(http("POST", "/api/phones", "extension=101&color=3&name=" + std::string(33, 'a'))), "{\"error\":\"That name is too long.\"}");
	EXPECT_EQ(bodyOf(http("POST", "/api/phones", "extension=101&color=3&name=")), "{\"error\":\"Type a name first.\"}");
	EXPECT_EQ(bodyOf(http("POST", "/api/phones", "extension=101&color=3&name=a%0Ab")), "{\"error\":\"That name has a sign that cannot be used.\"}");
}

TEST_F(EasyPhones, AFullListOfLongNamesFitsTheAnswer)
{
	ASSERT_NO_FATAL_FAILURE(login());
	for (std::size_t i = 0; i < PhoneBook::kMaxPhones; ++i)
		ASSERT_EQ(PhoneBook::put("abcdefgh" + std::to_string(100 + i), std::string(32, '"'), 5), PhoneBook::Status::Ok);
	const std::string r = http("GET", "/api/phones");
	EXPECT_EQ(status(r), 200);
	size_t n = 0;
	for (size_t p = 0; (p = r.find("\"ext\"", p)) != std::string::npos; ++p) ++n;
	EXPECT_EQ(n, PhoneBook::kMaxPhones);
}

TEST_F(EasyPhones, ANumberTheBoxUsesItselfCannotBeAPhone)
{
	ASSERT_NO_FATAL_FAILURE(login());
	const auto check = [this](const char* ext, int want) {
		for (const char* path : {"/api/phones", "/api/phones/remove", "/api/phones/password", "/api/phones/outside", "/api/phones/ring", "/api/phones/code"})
			EXPECT_EQ(post(path, std::string("name=A&color=1&on=1&password=correct+horse&extension=") + ext), want) << path << " " << ext;
	};
	for (const char* taken : {"911", "933", "9911", "777", "999", "997", "888", "555", "440", "796", "700", "980", "pbx", "moh", "18005551234"})
		check(taken, 409);
	for (const char* malformed : {"%2B1800", "a+b", "123456789012", ""}) check(malformed, 400);
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[]}");
}

TEST_F(EasyPhones, ARingGroupsNumberCannotBecomeAPhone)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/group", "extension=600&members=101,102"), 200);
	for (const char* path : {"/api/phones", "/api/phones/password", "/api/phones/outside", "/api/phones/code"})
	{
		const std::string r = http("POST", path, "extension=600&name=A&color=1&on=0&password=correct+horse");
		EXPECT_EQ(status(r), 409) << path;
		EXPECT_EQ(bodyOf(r), "{\"error\":\"that number is a ring group, pick another one\"}") << path;
	}
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[]}");
	EXPECT_FALSE(SipSecretStore::hasSecret("600"));
}

TEST_F(EasyPhones, RemovingAPhoneForgetsEverythingAboutIt)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	ASSERT_EQ(post("/api/phones", "extension=102&name=Garage&color=2"), 200);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	handler->setVoicemail("101", true);
	handler->setDnd("101", true);
	for (const char* t : {"always", "busy", "noanswer"}) handler->setForward("101", t, "102");
	ASSERT_TRUE(handler->setNoAnswerSeconds("101", 45));
	handler->adoptDeviceForTest("0200000000a1", "101");
	handler->adoptDeviceForTest("0200000000a2", "101");
	handler->adoptDeviceForTest("0200000000b1", "102");

	EXPECT_EQ(post("/api/phones/remove", "extension=101"), 200);
	tick();
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[{\"ext\":\"102\",\"name\":\"Garage\",\"color\":2,\"password\":false,\"secured\":false,\"outside\":true}]}");
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
	EXPECT_TRUE(handler->getVoicemailExtensions().empty());
	EXPECT_TRUE(handler->getDndExtensions().empty());
	EXPECT_TRUE(handler->getForwards().empty());
	const auto rows = handler->getAdoptedDevices();
	ASSERT_EQ(rows.size(), 1u);
	EXPECT_EQ(rows[0].extension, "102");
	EXPECT_EQ(post("/api/phones/ring", "extension=101"), 409) << "its registration is gone too";
}

TEST_F(EasyPhones, ARemovedPhonesVoicemailIsErasedAndTheNextPhoneStartsEmpty)
{
	ASSERT_NO_FATAL_FAILURE(login());
	for (const char* ext : {"101", "102", "103"}) ASSERT_NO_FATAL_FAILURE(doRegister(ext));
	ASSERT_TRUE(handler->setVoicemail("101", true));
	static std::vector<std::string> asked;
	asked.clear();
	handler->setMailboxEraserForTest([](const char* ext, size_t) {
		asked.push_back(ext);
		return asked.size() < 3 ? vmarchive::MailboxErase::More : vmarchive::MailboxErase::Done; });
	ASSERT_NO_FATAL_FAILURE(leaveMessageFor101("102"));
	ASSERT_TRUE(handler->hangUp("102"));
	ASSERT_EQ(handler->voicemailFlushQueueDepthForTest(), 1u) << "one message on its way to the card";
	ASSERT_NO_FATAL_FAILURE(leaveMessageFor101("103"));   // and one caller still talking

	EXPECT_EQ(bodyOf(http("POST", "/api/phones/remove", "extension=101")), "{\"status\":\"ok\"}");
	EXPECT_EQ(asked, (std::vector<std::string>{"101", "101", "101"}));
	EXPECT_EQ(handler->voicemailFlushQueueDepthForTest(), 0u);
	ASSERT_TRUE(handler->hangUp("103"));
	EXPECT_EQ(handler->voicemailFlushQueueDepthForTest(), 0u) << "the message was for the phone that is gone";

	// The next phone with this number gets its own messages, on both legs.
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_TRUE(handler->setVoicemail("101", true));
	for (const char* ext : {"102", "103"})
	{
		ASSERT_NO_FATAL_FAILURE(leaveMessageFor101(ext));
		ASSERT_TRUE(handler->hangUp(ext));
	}
	EXPECT_EQ(handler->voicemailFlushQueueDepthForTest(), 2u);
}

TEST_F(EasyPhones, RemovingAPhoneKeepsTheMessagesOfTheOthers)
{
	ASSERT_NO_FATAL_FAILURE(login());
	for (const char* ext : {"101", "102"}) ASSERT_NO_FATAL_FAILURE(doRegister(ext));
	ASSERT_TRUE(handler->setVoicemail("101", true));
	ASSERT_NO_FATAL_FAILURE(leaveMessageFor101("102"));
	ASSERT_EQ(post("/api/phones/remove", "extension=103"), 200);
	ASSERT_TRUE(handler->hangUp("102"));
	EXPECT_EQ(handler->voicemailFlushQueueDepthForTest(), 1u);
	ASSERT_EQ(post("/api/phones/remove", "extension=102"), 200);
	EXPECT_EQ(handler->voicemailFlushQueueDepthForTest(), 1u);
}

TEST_F(EasyPhones, VoicemailThatCannotBeErasedIsSaidPlainly)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	handler->setMailboxEraserForTest([](const char*, size_t) { return vmarchive::MailboxErase::Failed; });
	std::string r = http("POST", "/api/phones/remove", "extension=101");
	EXPECT_EQ(status(r), 500);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"The phone is removed, but its old voicemail could not be erased. Check the memory card before "
		"another phone gets this number.\"}");
	EXPECT_EQ(get("/api/phones"), "{\"phones\":[]}");

	static size_t rounds;
	rounds = 0;
	handler->setMailboxEraserForTest([](const char*, size_t) { ++rounds; return vmarchive::MailboxErase::More; });
	r = http("POST", "/api/phones/remove", "extension=101");
	EXPECT_EQ(status(r), 200);
	EXPECT_EQ(bodyOf(r), "{\"status\":\"ok\",\"voicemail\":\"partial\"}");
	EXPECT_EQ(rounds, 10u) << "a card full of messages must not hold the request forever";
}

TEST_F(EasyPhones, ARemovedPhoneIsOffThe911AlertListAndOutOfTheRingGroups)
{
	ASSERT_NO_FATAL_FAILURE(login());
	handler->setE911Config("101,102", "5550100", "Dock 4");
	ASSERT_EQ(post("/api/group", "extension=600&members=101,102&mode=hunt"), 200);
	ASSERT_EQ(post("/api/group", "extension=601&members=101"), 200);
	ASSERT_EQ(post("/api/group", "extension=602&members=1011,103"), 200);

	ASSERT_EQ(post("/api/phones/remove", "extension=101"), 200);
	EXPECT_EQ(handler->getE911Config(), std::make_tuple(std::string("102"), std::string("5550100"), std::string("Dock 4")));
	EXPECT_TRUE(handler->isE911Configured());
	auto groups = handler->getRingGroups();
	std::sort(groups.begin(), groups.end());
	ASSERT_EQ(groups.size(), 2u) << "a group with nobody left in it is gone";
	EXPECT_EQ(groups[0], std::make_tuple(std::string("600"), std::string("hunt"), std::string("102")));
	EXPECT_EQ(groups[1], std::make_tuple(std::string("602"), std::string("ringall"), std::string("1011,103")));

	ASSERT_EQ(post("/api/phones/remove", "extension=102"), 200);
	EXPECT_EQ(std::get<0>(handler->getE911Config()), "");
	EXPECT_FALSE(handler->isE911Configured()) << "nobody is left to alert";
	EXPECT_EQ(handler->getRingGroups().size(), 1u);
}

TEST_F(EasyPhones, HangingUpAPhoneLeavesItConnectedAndAbleToDial911)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	(void)connectCall();
	sent.clear();
	EXPECT_EQ(post("/api/kill", "extension=101"), 200);
	tick();
	EXPECT_EQ(count("BYE sip:101@"), 1u) << dump();
	EXPECT_EQ(count("BYE sip:102@"), 1u) << dump();
	EXPECT_TRUE(handler->getActiveSessions().empty());
	EXPECT_TRUE(isConnected("101"));
	EXPECT_TRUE(isConnected("102"));

	dial911("101");
	EXPECT_EQ(count("SIP/2.0 403"), 0u) << dump();
	EXPECT_EQ(anchorDialed(), "911") << dump();
	ASSERT_TRUE(handler->hasLiveEmergencyCall());
	const std::string r = http("POST", "/api/kill", "extension=101");
	EXPECT_EQ(status(r), 409);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"extension is on an emergency call\"}");
	EXPECT_TRUE(handler->hasLiveEmergencyCall());
	EXPECT_TRUE(isConnected("101"));
}

TEST_F(EasyPhones, ACallOnHoldSaysSo)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	const std::string to = connectCall();
	std::string hold = request("INVITE", "101", "102", 2, offer(kPhoneIp, "0\r\na=sendonly\r\n"));
	const std::string bare = "To: <sip:102@server>";
	hold.replace(hold.find(bare), bare.size(), "To: " + to);
	sip(hold, kPhoneIp);
	tick();
	const std::string s = get("/api/status");
	EXPECT_EQ(between(s, "\"sessions\":[", "]").find("Unknown"), std::string::npos) << s;
	EXPECT_NE(between(s, "\"sessions\":[", "]").find("\"state\":\"Held\""), std::string::npos) << s << dump();
}

TEST_F(EasyPhones, ASwitchThatDidNotFitIsRefusedNotSwallowed)
{
	ASSERT_NO_FATAL_FAILURE(login());
	for (int i = 0; i < POCKETDIAL_MAX_CLIENTS; ++i)
	{
		const std::string ext = "extension=" + std::to_string(200 + i);
		ASSERT_EQ(post("/api/dnd", ext + "&on=1"), 200);
		ASSERT_EQ(post("/api/voicemail", ext + "&on=1"), 200);
		ASSERT_EQ(post("/api/forward", ext + "&trigger=busy&target=102"), 200);
	}
	const std::string full = "{\"error\":\"no room for one more phone with this turned on, turn it off on another phone first\"}";
	for (const auto& [path, body] : {std::pair<const char*, const char*>{"/api/dnd", "extension=101&on=1"},
		{"/api/voicemail", "extension=101&on=1"}, {"/api/forward", "extension=101&trigger=always&target=102"},
		{"/api/forward", "extension=101&trigger=timeout&target=30"}})
	{
		const std::string r = http("POST", path, body);
		EXPECT_EQ(status(r), 409) << path << " " << body;
		EXPECT_EQ(bodyOf(r), full) << path << " " << body;
	}
	// Changing or clearing one that is there, and clearing one that is not, still work.
	for (const auto& [path, body] : {std::pair<const char*, const char*>{"/api/dnd", "extension=200&on=1"}, {"/api/dnd", "extension=101&on=0"},
		{"/api/voicemail", "extension=200&on=1"}, {"/api/voicemail", "extension=101&on=0"},
		{"/api/forward", "extension=200&trigger=always&target=103"}, {"/api/forward", "extension=101&trigger=always&target="}})
		EXPECT_EQ(post(path, body), 200) << path << " " << body;
	EXPECT_EQ(handler->getDndExtensions().size(), static_cast<size_t>(POCKETDIAL_MAX_CLIENTS));
	EXPECT_EQ(handler->getVoicemailExtensions().size(), static_cast<size_t>(POCKETDIAL_MAX_CLIENTS));
	EXPECT_EQ(handler->getForwards().size(), static_cast<size_t>(POCKETDIAL_MAX_CLIENTS));
}

TEST_F(EasyPhones, APhoneOnA911CallCannotBeRemovedOrRung)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	dial911("101");
	ASSERT_TRUE(handler->hasLiveEmergencyCall());
	EXPECT_EQ(post("/api/phones/remove", "extension=101"), 409);
	EXPECT_EQ(post("/api/phones/ring", "extension=102"), 409);
	EXPECT_TRUE(handler->hasLiveEmergencyCall());
	PhoneBook::Phone p{};
	EXPECT_TRUE(PhoneBook::find("101", p));
}

// ── The ring test ────────────────────────────────────────────────────────────

TEST_F(EasyPhones, TheRingTestHandsThePhoneItsOwnAudioBack)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
	ASSERT_FALSE(handler->holdMusicLoaded()) << "it must not need a clip";
	const std::string invite = ring();
	EXPECT_NE(invite.find("From: \"Test call\" <sip:pbx@"), std::string::npos) << invite;
	EXPECT_NE(invite.find("Content-Length: 0\r\n\r\n"), std::string::npos) << "no offer of its own:\n" << invite;
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"ringing\"}");
	EXPECT_EQ(handler->mohPreviewExtension(), "") << "this is not a hold-music preview";

	answer(invite, "180 Ringing", "1 INVITE");
	EXPECT_EQ(count("SIP/2.0 404"), 0u) << dump();
	const std::string sdp = offer(kPhoneIp, "9 0 101\r\na=rtpmap:9 G722/8000\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n");
	answer(invite, "200 OK", "1 INVITE", sdp);
	ASSERT_EQ(count("ACK sip:101@"), 1u) << dump();
	const std::string ack = first("ACK sip:101@");
	const std::string kept = offer(kPhoneIp, "0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n");
	EXPECT_EQ(bodyOf(ack), kept);
	EXPECT_NE(ack.find("Content-Type: application/sdp\r\n"), std::string::npos) << ack;
	EXPECT_NE(ack.find("Content-Length: " + std::to_string(kept.size()) + "\r\n"), std::string::npos) << ack;
	EXPECT_NE(ack.find(">;tag=phone\r\n"), std::string::npos) << ack;
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"answered\"}");

	answer(invite, "200 OK", "1 INVITE", sdp);   // the ACK was lost
	ASSERT_EQ(count("ACK sip:101@"), 1u) << dump();
	EXPECT_EQ(bodyOf(first("ACK sip:101@")), kept);

	sent.clear();
	EXPECT_EQ(post("/api/phones/ring", "extension=101&stop=1"), 200);
	tick();
	EXPECT_EQ(count("BYE sip:101@"), 1u) << dump();
	EXPECT_EQ(count("CANCEL"), 0u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"answered\"}");
	handler->ageRingTestForTest(std::chrono::seconds(29));
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"answered\"}");
	handler->ageRingTestForTest(std::chrono::seconds(1));
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
}

TEST_F(EasyPhones, HangingUpEndsTheRingTestAndKeepsTheResult)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	const std::string invite = ring();
	answer(invite, "200 OK", "1 INVITE", offer(kPhoneIp, "0\r\n"));
	sip("BYE sip:pbx@192.168.60.1:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.60.11:5060;branch=z9hG4bKbye\r\n"
		"From: <sip:101@192.168.60.1>;tag=phone\r\nTo:" + between(invite, "\r\nFrom:", "\r\n") + "\r\n" + headerLine(invite, "Call-ID:") +
		"\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n", kPhoneIp);
	EXPECT_EQ(count("SIP/2.0 200"), 1u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"answered\"}");
	(void)ring();   // and the next one may start at once
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"ringing\"}");
}

TEST_F(EasyPhones, RemovingAPhoneEndsItsRingTest)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Old&color=1"), 200);
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	answer(ring(), "200 OK", "1 INVITE", offer(kPhoneIp, "0\r\n"));
	ASSERT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"answered\"}");
	sent.clear();
	ASSERT_EQ(post("/api/phones/remove", "extension=101"), 200);
	tick();
	EXPECT_EQ(count("BYE sip:101@"), 1u) << "the phone was left on the test call: " << dump();

	// The next phone on this number really rings.
	ASSERT_EQ(post("/api/phones", "extension=101&name=New&color=2"), 200);
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	(void)ring();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"ringing\"}");
}

TEST_F(EasyPhones, ARefusedRingTestIsAcknowledgedAndRemembered)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	const std::string invite = ring();
	answer(invite, "486 Busy Here", "1 INVITE");
	EXPECT_EQ(count("ACK sip:101@"), 1u) << dump();
	EXPECT_EQ(headerLine(first("ACK sip:101@"), "Via:"), headerLine(invite, "Via:")) << "same transaction";
	EXPECT_EQ(count("SIP/2.0 404"), 0u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"refused\"}");
	handler->ageRingTestForTest(std::chrono::seconds(30));
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
}

TEST_F(EasyPhones, StoppingWhileItRingsCancelsAndSeesItThrough)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	const std::string invite = ring();
	sent.clear();
	EXPECT_EQ(post("/api/phones/ring", "extension=101&stop=1"), 200);
	tick();
	EXPECT_EQ(count("CANCEL sip:101@"), 1u) << dump();
	EXPECT_EQ(headerLine(first("CANCEL"), "Via:"), headerLine(invite, "Via:"));
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
	answer(invite, "200 OK", "1 CANCEL");
	EXPECT_EQ(sent.size(), 0u) << dump();
	answer(invite, "487 Request Terminated", "1 INVITE");
	EXPECT_EQ(count("ACK sip:101@"), 1u) << dump();
	EXPECT_EQ(sent.size(), 1u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
}

TEST_F(EasyPhones, PickingUpJustAsItIsStoppedIsHungUp)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	const std::string invite = ring();
	ASSERT_EQ(post("/api/phones/ring", "extension=101&stop=1"), 200);
	tick();
	answer(invite, "200 OK", "1 INVITE", offer(kPhoneIp, "0\r\n"));
	EXPECT_EQ(count("ACK sip:101@"), 1u) << dump();
	tick();
	EXPECT_EQ(count("BYE sip:101@"), 1u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
}

TEST_F(EasyPhones, NobodyPickingUpEndsTheRingTest)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	(void)ring();
	handler->ageRingTestForTest(std::chrono::seconds(44));
	sent.clear();
	tick();
	EXPECT_EQ(count("CANCEL"), 0u) << dump();
	handler->ageRingTestForTest(std::chrono::seconds(1));
	tick();
	EXPECT_EQ(count("CANCEL sip:101@"), 1u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"refused\"}");
}

TEST_F(EasyPhones, APhoneWithNoUsableAudioIsHungUpAndSaidSo)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	const std::string invite = ring();
	answer(invite, "200 OK", "1 INVITE", offer(kPhoneIp, "9\r\na=rtpmap:9 G722/8000\r\n"));
	EXPECT_EQ(count("ACK sip:101@"), 1u) << dump();
	tick();
	EXPECT_EQ(count("BYE sip:101@"), 1u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"101\",\"state\":\"refused\"}");
}

TEST_F(EasyPhones, APhoneThatIsOfflineOrInACallIsNotRung)
{
	ASSERT_NO_FATAL_FAILURE(login());
	std::string r = http("POST", "/api/phones/ring", "extension=101");
	EXPECT_EQ(status(r), 409);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"this phone is not connected\"}");
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	sip(request("INVITE", "101", "777", 1, offer(kPhoneIp, "0\r\n")), kPhoneIp);
	ASSERT_EQ(count("SIP/2.0 200"), 1u) << dump();
	r = http("POST", "/api/phones/ring", "extension=101");
	EXPECT_EQ(status(r), 409);
	EXPECT_EQ(bodyOf(r), "{\"error\":\"this phone is in a call\"}");
	sent.clear();
	tick();
	EXPECT_EQ(count("INVITE"), 0u) << dump();
	EXPECT_EQ(ringState(), "{\"extension\":\"\",\"state\":\"idle\"}");
}

// ── Setup links ──────────────────────────────────────────────────────────────

TEST_F(EasyPhones, ASetupLinkGivesABrowserAPageAndLinphoneItsSettings)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen+%3Cb%3E&color=1"), 200);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	const std::string code = bodyOf(http("POST", "/api/phones/code", "extension=101"));
	const std::string path = between(code, "{\"path\":\"", "\"");
	ASSERT_EQ(path.size(), 3u + 24u) << code;
	EXPECT_EQ(code, "{\"path\":\"" + path + "\",\"seconds\":900}");
	EXPECT_EQ(path.substr(0, 3), "/p/");

	cookie.clear();   // the phone that scans it has no login
	csrf.clear();
	const std::string page = http("GET", path);
	EXPECT_EQ(status(page), 200);
	EXPECT_NE(page.find("Content-Type: text/html; charset=utf-8\r\n"), std::string::npos) << page;
	EXPECT_NE(page.find("<h1>Kitchen &lt;b&gt;</h1>"), std::string::npos) << page;
	EXPECT_NE(page.find("href=\"linphone-config:http://127.0.0.1:" + std::to_string(server->port()) + path + ".xml\""), std::string::npos) << page;
	EXPECT_NE(page.find("https://apps.apple.com/app/linphone/id360065638"), std::string::npos);
	EXPECT_NE(page.find("https://play.google.com/store/apps/details?id=org.linphone"), std::string::npos);
	EXPECT_EQ(page.find("<script"), std::string::npos);
	for (const char* words : {
		"<p>This makes this phone <b>Kitchen &lt;b&gt;</b>. Other phones dial <b>101</b> to reach it.</p>",
		"<p>Already have it? Go to step 2. If the store won't open, you are on the box's own Wi-Fi, which has no internet. "
		"Use your normal Wi-Fi or cell data to get the app, then join the box's Wi-Fi again and scan the code again.</p>",
		"<p>Be on the same Wi-Fi as the box.</p>",
		"<p>Nothing happened? Check that the Linphone app is installed, then tap the button again.</p>"})
		EXPECT_NE(page.find(words), std::string::npos) << words;

	const std::string xml = http("GET", path + ".xml");
	EXPECT_EQ(status(xml), 200);
	EXPECT_NE(xml.find("Content-Type: application/xml\r\n"), std::string::npos) << xml;
	EXPECT_NE(xml.find("\">&quot;Kitchen &lt;b&gt;&quot; &lt;sip:101@127.0.0.1&gt;</entry>"), std::string::npos) << xml;
	EXPECT_NE(xml.find("<entry name=\"ha1\" overwrite=\"true\">" + SipDigest::computeHa1("101", "pocketdial", "correct horse") + "</entry>"), std::string::npos) << xml;
	EXPECT_EQ(xml.find("correct horse"), std::string::npos);
	for (const char* app : {"X-Linphone-Provisioning: 1\r\n", "User-Agent: LinphoneAndroid/6.0\r\n", "User-Agent: belle-sip/5.3\r\n"})
		EXPECT_EQ(bodyOf(http("GET", path, "", app)), bodyOf(xml)) << app;
}

// The iPhone app (6.2.5) puts https:// in front of any linphone-config: link that lacks it, so
// that button can never work there. Its own code scanner takes our link as it is.
TEST_F(EasyPhones, AnIphoneIsToldToScanWithTheAppInsteadOfAButtonThatCannotWork)
{
	ASSERT_NO_FATAL_FAILURE(login());
	const std::string path = between(bodyOf(http("POST", "/api/phones/code", "extension=101")), "{\"path\":\"", "\"");
	for (const char* apple : {"iPhone; CPU iPhone OS 26_2 like Mac OS X", "iPad; CPU OS 16_7 like Mac OS X", "Macintosh; Intel Mac OS X 10_15_7"})
	{
		const std::string page = http("GET", path, "", std::string("User-Agent: Mozilla/5.0 (") + apple + ") AppleWebKit/605.1.15\r\n");
		EXPECT_EQ(status(page), 200) << apple;
		EXPECT_EQ(page.find("linphone-config:"), std::string::npos) << apple;
		EXPECT_NE(page.find("<b>Scan QR code</b>"), std::string::npos) << page;
		// The app says this when it cannot load the settings, whatever the reason.
		EXPECT_NE(page.find("<h2>It says Invalid URI?</h2>"), std::string::npos) << page;
		EXPECT_NE(page.find("<b>Local Network</b>"), std::string::npos) << page;
	}
	const std::string android = http("GET", path, "", "User-Agent: Mozilla/5.0 (Linux; Android 16; Pixel 9) Chrome/143.0\r\n");
	EXPECT_NE(android.find("href=\"linphone-config:"), std::string::npos) << android;
	EXPECT_EQ(android.find("Scan QR code"), std::string::npos) << android;
	EXPECT_EQ(android.find("Invalid URI"), std::string::npos) << android;
}

TEST_F(EasyPhones, ASetupLinkForAPhoneWithoutAPasswordCarriesNone)
{
	ASSERT_NO_FATAL_FAILURE(login());
	const std::string path = between(bodyOf(http("POST", "/api/phones/code", "extension=101")), "{\"path\":\"", "\"");
	const std::string xml = http("GET", path + ".xml");
	EXPECT_EQ(status(xml), 200);
	EXPECT_EQ(xml.find("auth_info_0"), std::string::npos) << xml;
	EXPECT_NE(xml.find("&quot;101&quot; &lt;sip:101@"), std::string::npos) << xml;
}

TEST_F(EasyPhones, ADeadSetupLinkSaysSoInPlainWords)
{
	ASSERT_NO_FATAL_FAILURE(login());
	const std::string path = between(bodyOf(http("POST", "/api/phones/code", "extension=101")), "{\"path\":\"", "\"");
	ASSERT_EQ(status(http("GET", path)), 200);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);   // its settings are out of date now
	for (const std::string& dead : {path, path + ".xml", std::string("/p/"), std::string("/p/aaaaaaaaaaaaaaaaaaaaaaaa")})
	{
		const std::string r = http("GET", dead);
		EXPECT_EQ(status(r), 404) << dead;
		EXPECT_NE(r.find("<h1>This code has run out</h1><p>This code is too old. On the Pocket-Dial page, tap the phone, "
			"show its setup code, and scan the new one.</p>"), std::string::npos) << dead;
	}
}

// The link dies before the new password is stored, not after: a refused change shows the order.
TEST_F(EasyPhones, ASetupLinkEndsBeforeThePasswordChanges)
{
	ASSERT_NO_FATAL_FAILURE(login());
	handler->setRegistrarMode(RequestsHandler::RegistrarMode::Secure);
	const std::string path = between(bodyOf(http("POST", "/api/phones/code", "extension=101")), "{\"path\":\"", "\"");
	ASSERT_EQ(status(http("GET", path)), 200);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password="), 409) << "every phone needs a password";
	EXPECT_EQ(status(http("GET", path + ".xml")), 404);
}

TEST_F(EasyPhones, ARefusalForLackOfABufferIsCounted)
{
	ASSERT_NO_FATAL_FAILURE(login());
	const std::string path = between(bodyOf(http("POST", "/api/phones/code", "extension=101")), "{\"path\":\"", "\"");
	const auto before = server->statusRefusals();
	server->setStatusBufsBusyForTest(true);
	EXPECT_EQ(status(http("GET", "/api/phones")), 503);
	EXPECT_EQ(status(http("GET", path + ".xml")), 503);
	server->setStatusBufsBusyForTest(false);
	EXPECT_EQ(server->statusRefusals(), before + 2);
	EXPECT_EQ(status(http("GET", "/api/phones")), 200);
	EXPECT_EQ(status(http("GET", path + ".xml")), 200);
}

TEST_F(EasyPhones, TheRequestLogNeverNamesASetupLink)
{
	char label[48];
	HttpServer::routeLabel("GET", "/p/SECRETTOKENSECRETTOKEN12.xml", label, sizeof(label));
	EXPECT_STREQ(label, "GET /p");
}

// ── Before setup is done ─────────────────────────────────────────────────────

TEST_F(EasyPhones, ConnectionChecksOpenTheSetupPageOnlyUntilSetupIsDone)
{
	const char* paths[] = {"/generate_204", "/gen_204", "/hotspot-detect.html", "/library/test/success.html", "/ncsi.txt",
		"/connecttest.txt", "/redirect", "/canonical.html", "/success.txt"};
	for (const char* path : paths)
	{
		const std::string r = http("GET", path);
		EXPECT_EQ(status(r), 302) << path;
		EXPECT_NE(r.find("\r\nLocation: http://127.0.0.1:" + std::to_string(server->port()) + "/\r\n"), std::string::npos) << r;
	}
	EXPECT_EQ(status(http("GET", "/something-else")), 404);
	ASSERT_NO_FATAL_FAILURE(login());
	for (const char* path : paths) EXPECT_EQ(status(http("GET", path)), 404) << path;
}

// ── Who rings for a call from outside ────────────────────────────────────────

TEST_F(EasyPhones, AQuietPhoneDoesNotRingForAnOutsideCall)
{
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(PhoneBook::setOutside("101", false), PhoneBook::Status::Ok);
	sent.clear();
	ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "p1", "5551234567").empty());
	tick();
	EXPECT_EQ(count("INVITE sip:101@"), 0u) << dump();
	EXPECT_EQ(count("INVITE sip:102@"), 1u) << dump();
}

TEST_F(EasyPhones, WhenEveryPhoneIsQuietTheyAllRing)
{
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(PhoneBook::setOutside("101", false), PhoneBook::Status::Ok);
	ASSERT_EQ(PhoneBook::setOutside("102", false), PhoneBook::Status::Ok);
	sent.clear();
	ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "p1", "5551234567").empty());
	tick();
	EXPECT_EQ(count("INVITE sip:101@"), 1u) << dump();
	EXPECT_EQ(count("INVITE sip:102@"), 1u) << dump();
}

TEST_F(EasyPhones, A911CallbackRingsAQuietPhone)
{
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(PhoneBook::setOutside("101", false), PhoneBook::Status::Ok);
	dial911("101");
	ASSERT_EQ(anchorDialed(), "911") << dump();
	sip("BYE sip:911@server SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.60.11:5060;branch=z9hG4bKe\r\nFrom: <sip:101@server>;tag=fINVITE101911\r\n"
		"To: <sip:911@server>;tag=srv\r\nCall-ID: INVITE101911\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n", kPhoneIp);
	ASSERT_FALSE(handler->hasLiveEmergencyCall());
	sent.clear();
	ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "psap", "PSAP").empty());
	tick();
	EXPECT_EQ(count("INVITE sip:101@"), 1u) << dump();
	EXPECT_EQ(count("INVITE sip:102@"), 1u) << dump();
}

TEST_F(EasyPhones, A911CallbackRingsEverybodyAfterTheCallerLosesItsRegistration)
{
	ASSERT_NO_FATAL_FAILURE(leaveA911CallFrom101());
	std::string bye = request("REGISTER", "101", "101", 2);
	bye.replace(bye.find(";expires=3600"), 13, ";expires=0");
	sip(bye, kPhoneIp);
	expectTheCallbackRingsEverybody();
}

TEST_F(EasyPhones, A911CallbackRingsEverybodyAfterTheCallerIsGoneFromTheList)
{
	ASSERT_EQ(PhoneBook::put("101", "Kitchen", 1), PhoneBook::Status::Ok);
	ASSERT_NO_FATAL_FAILURE(leaveA911CallFrom101());
	ASSERT_TRUE(handler->forceDisconnect("101"));
	ASSERT_EQ(PhoneBook::remove("101"), PhoneBook::Status::Ok);
	handler->forgetExtensionDevices("101");
	(void)handler->forgetExtensionMemberships("101");
	expectTheCallbackRingsEverybody();
}

TEST_F(EasyPhones, AQuietPhoneIsQuietAgainOnceThe911CallbackTimeIsOver)
{
	ASSERT_NO_FATAL_FAILURE(leaveA911CallFrom101());
	ASSERT_TRUE(handler->forceDisconnect("101"));
	handler->ageEmergencyCallbacksForTest(std::chrono::minutes(31));
	sent.clear();
	ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "p1", "5551234567").empty());
	tick();
	EXPECT_EQ(count("INVITE sip:102@"), 0u) << dump();
	EXPECT_EQ(count("INVITE sip:103@"), 1u) << dump();
	EXPECT_FALSE(handler->hasLiveEmergencyCall());
}

TEST_F(EasyPhones, APhoneThatJustCalled911KeepsItsPlaceItsPasswordAndItsQuiet)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	ASSERT_NO_FATAL_FAILURE(leaveA911CallFrom101());
	ASSERT_EQ(post("/api/phones/password", "extension=102&password=correct+horse"), 200) << "only the phone that called is held";
	handler->setVoicemail("101", true);
	const std::string before = get("/api/phones");
	const auto refused = [&](const char* path, const char* rest) {
		sent.clear();
		const std::string r = http("POST", path, std::string("extension=101") + rest);
		tick();
		EXPECT_EQ(status(r), 409) << path << rest;
		EXPECT_EQ(bodyOf(r), "{\"error\":\"This phone called 911 in the last 30 minutes, and they may call back. Try again later.\"}") << path << rest;
		EXPECT_EQ(count("INVITE sip:101@"), 0u) << dump();
	};
	refused("/api/phones/remove", "");
	refused("/api/phones/password", "&password=another+horse");
	refused("/api/phones/ring", "");
	EXPECT_FALSE(SipSecretStore::hasSecret("101"));
	ASSERT_TRUE(SipSecretStore::setSecret("101", "an older one"));
	ASSERT_EQ(PhoneBook::setNeedsPassword("101", true), PhoneBook::Status::Ok);
	const auto ha1 = SipSecretStore::getHa1("101");
	refused("/api/phones/password", "&password=another+horse");
	refused("/api/phones/password", "&password=");
	EXPECT_EQ(SipSecretStore::getHa1("101"), ha1);
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	ASSERT_EQ(PhoneBook::setNeedsPassword("101", false), PhoneBook::Status::Ok);
	EXPECT_EQ(get("/api/phones"), before);
	EXPECT_TRUE(isConnected("101"));
	EXPECT_EQ(handler->getVoicemailExtensions(), std::vector<std::string>{"101"});

	handler->ageEmergencyCallbacksForTest(std::chrono::minutes(31));
	EXPECT_EQ(post("/api/phones/password", "extension=101&password=another+horse"), 200);
	EXPECT_EQ(post("/api/phones/ring", "extension=101"), 200);
	EXPECT_EQ(post("/api/phones/remove", "extension=101"), 200);
}

TEST_F(EasyPhones, APhoneThatCouldNotBeRemovedStaysConnected)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_EQ(post("/api/phones", "extension=101&name=Kitchen&color=1"), 200);
	handler->setVoicemail("101", true);
	const std::string before = get("/api/phones");
	PhoneBook::failNextSaveForTest();
	EXPECT_EQ(post("/api/phones/remove", "extension=101"), 500);
	EXPECT_EQ(get("/api/phones"), before);
	EXPECT_TRUE(isConnected("101"));
	EXPECT_EQ(handler->getVoicemailExtensions(), std::vector<std::string>{"101"});
	EXPECT_EQ(post("/api/phones/remove", "extension=101"), 200);
	EXPECT_FALSE(isConnected("101"));
}

TEST_F(EasyPhones, TurningAPasswordOffDoesNotOpenANumberThatWasBoundToItsPhone)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	handler->adoptDeviceForTest("0200000000a1", "101", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	handler->adoptDeviceForTest("0200000000a2", "101", RequestsHandler::DeviceState::Secured, /*locked=*/true);
	handler->adoptDeviceForTest("0200000000a3", "101", RequestsHandler::DeviceState::Secured, /*locked=*/false);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password="), 200);
	auto rows = handler->getAdoptedDevices();
	ASSERT_EQ(rows.size(), 3u);
	for (const auto& row : rows)
	{
		EXPECT_EQ(row.state, RequestsHandler::DeviceState::Learned) << row.mac;
		EXPECT_EQ(row.locked, row.mac != "0200000000a3") << row.mac;
	}
}

TEST_F(EasyPhones, ABackupThatBringsPasswordsEndsTheSetupLinksMadeBefore)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	const std::string sealed = bodyOf(http("POST", "/api/config/export", "password=exportpass123"));
	const std::string plain = bodyOf(http("GET", "/api/config/export"));
	const std::string path = between(http("POST", "/api/phones/code", "extension=101"), "\"path\":\"", "\"");
	ASSERT_EQ(status(importFile(plain, "")), 200);
	EXPECT_EQ(status(http("GET", path)), 200) << "a file without passwords leaves the links alone";
	ASSERT_EQ(status(importFile(sealed, "exportpass123")), 200);
	EXPECT_EQ(status(http("GET", path)), 404);
}

TEST_F(EasyPhones, ANumberGivenToOnePhoneRingsItEvenWhenItIsQuiet)
{
	ASSERT_NO_FATAL_FAILURE(doRegister("101"));
	ASSERT_NO_FATAL_FAILURE(doRegister("102"));
	ASSERT_EQ(PhoneBook::setOutside("101", false), PhoneBook::Status::Ok);
	ASSERT_EQ(handler->setDidMapping("800", "101"), "");
	sent.clear();
	ASSERT_FALSE(handler->routeInboundAnchorCallForTest("800", "p1", "5551234567").empty());
	tick();
	EXPECT_EQ(count("INVITE sip:101@"), 1u) << dump();
	EXPECT_EQ(count("INVITE sip:102@"), 0u) << dump();
}

// ── Backup ───────────────────────────────────────────────────────────────────

TEST_F(EasyPhones, ABackupBringsPhonesBackAndAsksOnlyForPasswordsItAlsoBroughtBack)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones", "extension=101&name=Mom%27s+%22den%22&color=3"), 200);
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	ASSERT_EQ(post("/api/phones", "extension=102&name=Garage&color=5"), 200);
	ASSERT_EQ(post("/api/phones/outside", "extension=102&on=0"), 200);
	const std::string plain = bodyOf(http("GET", "/api/config/export"));
	EXPECT_NE(plain.find("\"phones\":[[\"101\",\"Mom's \\\"den\\\"\",3,1,1],[\"102\",\"Garage\",5,0,0]],"), std::string::npos) << plain;
	const std::string sealed = bodyOf(http("POST", "/api/config/export", "password=exportpass123"));
	ASSERT_NE(sealed.find("\"secretsEnc\""), std::string::npos) << sealed;
	const auto wipe = [] {
		ASSERT_TRUE(PhoneBook::clear());
		ASSERT_TRUE(SipSecretStore::clearAll());
		ASSERT_EQ(PhoneBook::put("300", "Not in the file", 0), PhoneBook::Status::Ok);
	};

	wipe();
	std::string r = importFile(plain, "");
	ASSERT_EQ(status(r), 200) << r;
	EXPECT_NE(r.find("phones (2)"), std::string::npos) << r;
	EXPECT_EQ(get("/api/phones"),
		"{\"phones\":[{\"ext\":\"101\",\"name\":\"Mom's \\\"den\\\"\",\"color\":3,\"password\":false,\"secured\":false,\"outside\":true},"
		"{\"ext\":\"102\",\"name\":\"Garage\",\"color\":5,\"password\":false,\"secured\":false,\"outside\":false}]}")
		<< "a readable file carries no password, so none may be asked for";

	wipe();
	r = importFile(sealed, "exportpass123");
	ASSERT_EQ(status(r), 200) << r;
	EXPECT_TRUE(SipSecretStore::hasSecret("101"));
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("102"));
	EXPECT_FALSE(PhoneBook::ringsOutside("102"));
	PhoneBook::Phone p{};
	EXPECT_FALSE(PhoneBook::find("300", p));
}

TEST_F(EasyPhones, ABackupMadeInSecureModeComesBackSecureWhenItsPhonesHavePasswords)
{
	ASSERT_NO_FATAL_FAILURE(login());
	ASSERT_EQ(post("/api/phones/password", "extension=101&password=correct+horse"), 200);
	ASSERT_EQ(post("/api/registrar", "mode=secure"), 200);
	const std::string sealed = bodyOf(http("POST", "/api/config/export", "password=exportpass123"));
	ASSERT_TRUE(PhoneBook::clear());
	ASSERT_TRUE(SipSecretStore::clearAll());
	handler->setRegistrarMode(RequestsHandler::RegistrarMode::Learn);
	const std::string r = importFile(sealed, "exportpass123");
	ASSERT_EQ(status(r), 200) << r;
	EXPECT_EQ(handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Secure) << r;
}
