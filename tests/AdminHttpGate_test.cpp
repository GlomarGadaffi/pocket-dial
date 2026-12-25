// AdminHttpGate_test.cpp — HttpServer's listen socket always accepts
// connections (a real hardware regression: a "dark by default once
// provisioned, DTMF-star-code-to-reopen" gate used to close the socket
// entirely, which meant the dashboard went unreachable ["connection
// refused"] the moment any client registered and the device counted itself
// as provisioned). Removed: the admin-facing session/credential gate
// (requireAdmin, tested in the WebHardening/Registrar suites below) is the
// intended authentication layer, not the raw socket.
//
// Also covers the credential model itself: a shipped default login
// (AdminAuth::kDefaultUsername/kDefaultPassword) that works until
// setLoginCredential() is called, and a separate DTMF admin PIN with no
// default at all (see the AdminAuth-suite tests below).
//
// Ports: this file owns 18080-18099. Issue #213: every HTTP test file owns a
// disjoint block so a lingering listener from one file can only ever fail its
// own tests. See CONTRIBUTING_FIRMWARE.md for the full table.

#include <gtest/gtest.h>
#include "HttpServer.hpp"
#include "OtaUpdater.hpp"
#include "RequestsHandler.hpp"
#include "SipMessage.hpp"
#include "AdminAuth.hpp"
#include "ArpLookup.hpp"     // Issue #826: the fetching host's MAC, for zero-touch
#include "JsonReader.hpp"    // Issue #430: parse /api/status in the DropProbe tests
#include "DmaFramePool.hpp"   // Issue #328: /api/status's l2Tx counters
#include "MediaTxStats.hpp"   // #985: the TCP_NODELAY switch
#include "SipSecretStore.hpp"
#include "ArpLookup.hpp"      // #882: host ARP stub, to build locked and shared Learn rows
#include "LoopbackAnchorClient.hpp"   // #652: the loopback emergency seam
#include "ResetGuard.hpp"
#include "index_html.h"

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

#include <chrono>
#include <stdexcept>
#include <cstdlib>
#include <thread>

namespace
{
	// True iff a TCP connect to 127.0.0.1:port succeeds within the OS's default
	// connect timeout. Used to observe HttpServer's actual listen state from the
	// outside, the same way a real admin browser would.
	bool canConnect(int port)
	{
#if defined(_WIN32) || defined(_WIN64)
		SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
		if (s == INVALID_SOCKET) return false;
#else
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0) return false;
#endif
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_port = htons(static_cast<uint16_t>(port));
		inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
		int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
#if defined(_WIN32) || defined(_WIN64)
		closesocket(s);
#else
		close(s);
#endif
		return rc == 0;
	}

	// Minimal blocking HTTP POST over a raw socket. Returns the full raw
	// response (status line + headers + body) so callers can extract a
	// Set-Cookie value, or just the status code. `cookie`, if non-empty, is
	// sent as a Cookie header. Used to drive HttpServer's real endpoints
	// end-to-end rather than just AdminAuth directly.
	std::string httpPostRaw(int port, const std::string& path, const std::string& body,
	                        const std::string& cookie = "",
	                        const std::string& csrf = "",
	                        const std::string& origin = "")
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
		std::string originHeader = origin.empty() ? "" : ("Origin: " + origin + "\r\n");
		std::string req = "POST " + path + " HTTP/1.1\r\n"
			"Host: 127.0.0.1\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n"
			"Content-Type: application/x-www-form-urlencoded\r\n" +
			cookieHeader + csrfHeader + originHeader +
			"Connection: close\r\n\r\n" + body;
		send(s, req.c_str(), static_cast<int>(req.size()), 0);
		std::string resp;
		char buf[512];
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

	// GET counterpart of httpPostRaw. `origin`, when set, exercises the
	// same-origin gate that the read endpoints (/api/pcap and friends) were
	// previously missing.
	std::string httpGetRaw(int port, const std::string& path,
	                       const std::string& cookie = "",
	                       const std::string& origin = "")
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
		std::string originHeader = origin.empty() ? "" : ("Origin: " + origin + "\r\n");
		std::string req = "GET " + path + " HTTP/1.1\r\n"
			"Host: 127.0.0.1\r\n" +
			cookieHeader + originHeader +
			"Connection: close\r\n\r\n";
		send(s, req.c_str(), static_cast<int>(req.size()), 0);
		std::string resp;
		char buf[512];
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

	// Pulls the per-session CSRF token out of the login response body
	// ({"status":"ok","authenticated":true,"csrf":"<32 hex>"}).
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

	int statusOf(const std::string& resp)
	{
		size_t sp1 = resp.find(' ');
		if (sp1 == std::string::npos) return -1;
		size_t sp2 = resp.find(' ', sp1 + 1);
		if (sp2 == std::string::npos) return -1;
		return std::atoi(resp.substr(sp1 + 1, sp2 - sp1 - 1).c_str());
	}

	// The response body, past the blank line ending the headers.
	std::string bodyOf(const std::string& resp)
	{
		size_t sep = resp.find("\r\n\r\n");
		if (sep == std::string::npos) return "";
		return resp.substr(sep + 4);
	}

	// Extracts just the VALUE from a "Set-Cookie: name=value; ..." response
	// header, empty if absent.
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

	int httpPostStatus(int port, const std::string& path, const std::string& body)
	{
		return statusOf(httpPostRaw(port, path, body));
	}

	// Issue #528: POST from a chosen loopback SOURCE address (127.0.0.2, ...),
	// so one test can play two clients against one server. Returns "" when
	// that source can't be bound (a stack that only answers on 127.0.0.1).
	std::string httpPostFrom(int port, const std::string& srcIp, const std::string& path,
	                         const std::string& body)
	{
#if defined(_WIN32) || defined(_WIN64)
		SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
		if (s == INVALID_SOCKET) return "";
#else
		int s = socket(AF_INET, SOCK_STREAM, 0);
		if (s < 0) return "";
#endif
		sockaddr_in src{};
		src.sin_family = AF_INET;
		src.sin_port = 0;
		inet_pton(AF_INET, srcIp.c_str(), &src.sin_addr);
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_port = htons(static_cast<uint16_t>(port));
		inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
		if (bind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src)) != 0 ||
			connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
		{
#if defined(_WIN32) || defined(_WIN64)
			closesocket(s);
#else
			close(s);
#endif
			return "";
		}
		std::string req = "POST " + path + " HTTP/1.1\r\n"
			"Host: 127.0.0.1\r\n"
			"Content-Length: " + std::to_string(body.size()) + "\r\n"
			"Content-Type: application/x-www-form-urlencoded\r\n"
			"Connection: close\r\n\r\n" + body;
		send(s, req.c_str(), static_cast<int>(req.size()), 0);
		std::string resp;
		char buf[512];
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

}

// ── Boot behavior ────────────────────────────────────────────────────────────

TEST(AdminHttpGate, Boot_Unprovisioned_ListensImmediately)
{
	AdminAuth::clearCredential();
	ASSERT_FALSE(AdminAuth::isProvisioned());

	HttpServer server("127.0.0.1", 18080, nullptr);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	EXPECT_TRUE(canConnect(18080));
}

TEST(AdminHttpGate, Boot_Provisioned_StillListensImmediately)
{
	// Regression pin for a real hardware bug: the dashboard used to go dark
	// ("connection refused") the instant a device counted itself provisioned
	// (e.g. any client registering), requiring a DTMF star-code from a specific
	// extension to reopen it. The socket must now accept connections
	// unconditionally; requireAdmin()'s per-route session/credential check is
	// what actually gates admin actions once a client can reach the page.
	AdminAuth::clearCredential();
	ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "realpassword123"));
	ASSERT_TRUE(AdminAuth::isProvisioned());

	HttpServer server("127.0.0.1", 18081, nullptr);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	EXPECT_TRUE(canConnect(18081));

	AdminAuth::clearCredential();
}

TEST(AdminHttpGate, SetCredential_DoesNotAffectReachability)
{
	AdminAuth::clearCredential();
	ASSERT_FALSE(AdminAuth::isProvisioned());

	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18083, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	ASSERT_TRUE(canConnect(18083));

	std::string loginResp = httpPostRaw(18083, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200);
	std::string cookie = cookieOf(loginResp, "pd_session");
	std::string csrf = csrfOf(loginResp);
	ASSERT_EQ(statusOf(httpPostRaw(18083, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);
	ASSERT_TRUE(AdminAuth::isProvisioned());
	EXPECT_TRUE(canConnect(18083));

	AdminAuth::clearCredential();
}

TEST(AdminHttpGate, AdminStatusReportsSessionRemainingSecOnlyWhileAuthenticated)
{
	// Issue #165's patch-bay dashboard header badge shows a real countdown
	// against this field rather than a client-invented one — pin its shape and
	// the "0 while logged out" contract here at the API level.
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18084, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	std::string loggedOut = httpGetRaw(18084, "/api/admin/status");
	ASSERT_EQ(statusOf(loggedOut), 200);
	EXPECT_NE(bodyOf(loggedOut).find("\"sessionRemainingSec\":0"), std::string::npos)
		<< bodyOf(loggedOut);

	std::string loginResp = httpPostRaw(18084, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200);
	std::string cookie = cookieOf(loginResp, "pd_session");
	std::string csrf = csrfOf(loginResp);
	ASSERT_EQ(statusOf(httpPostRaw(18084, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);

	std::string loggedIn = httpGetRaw(18084, "/api/admin/status", "pd_session=" + cookie);
	ASSERT_EQ(statusOf(loggedIn), 200);
	std::string body = bodyOf(loggedIn);
	EXPECT_NE(body.find("\"authenticated\":true"), std::string::npos) << body;
	size_t p = body.find("\"sessionRemainingSec\":");
	ASSERT_NE(p, std::string::npos) << body;
	int remaining = std::atoi(body.c_str() + p + std::string("\"sessionRemainingSec\":").size());
	// kSessionTtlMs is 30 minutes; a fresh session must report close to the
	// full TTL, never 0 and never longer than the configured ceiling.
	EXPECT_GT(remaining, 0);
	EXPECT_LE(remaining, 30 * 60);

	AdminAuth::clearCredential();
}

// ─────────────────────────────────────────────────────────────────────────────
// The default login credential + forced initial setup. AdminAuth-level (no
// HTTP round trip needed — see WebHardening below for the HTTP-layer
// enforcement) and the independent DTMF PIN, which has no default at all.
// ─────────────────────────────────────────────────────────────────────────────

TEST(AdminAuth, DefaultCredentialWorksUntilARealOneIsSet)
{
	AdminAuth::clearCredential();
	ASSERT_FALSE(AdminAuth::isProvisioned());
	ASSERT_TRUE(AdminAuth::needsInitialSetup());

	EXPECT_TRUE(AdminAuth::verifyCredential(AdminAuth::kDefaultUsername,
		AdminAuth::kDefaultPassword, "20.0.0.1"));
	EXPECT_FALSE(AdminAuth::verifyCredential(AdminAuth::kDefaultUsername, "wrong", "20.0.0.2"));

	ASSERT_TRUE(AdminAuth::setLoginCredential("boss", "realpassword123"));
	EXPECT_TRUE(AdminAuth::isProvisioned());
	EXPECT_FALSE(AdminAuth::needsInitialSetup());
	EXPECT_FALSE(AdminAuth::verifyCredential(AdminAuth::kDefaultUsername,
		AdminAuth::kDefaultPassword, "20.0.0.3"))
		<< "the default must stop working the instant a real credential is set";
	EXPECT_TRUE(AdminAuth::verifyCredential("boss", "realpassword123", "20.0.0.4"));

	AdminAuth::clearCredential();
	EXPECT_TRUE(AdminAuth::needsInitialSetup())
		<< "factory reset must return the device to the default-credential state";
}

TEST(AdminAuth, SetLoginCredentialRejectsOutOfBoundsFields)
{
	AdminAuth::clearCredential();
	EXPECT_FALSE(AdminAuth::setLoginCredential("", "realpassword123")) << "empty username";
	EXPECT_FALSE(AdminAuth::setLoginCredential("admin", "short")) << "password under the minimum length";
	EXPECT_FALSE(AdminAuth::setLoginCredential("bad user", "realpassword123")) << "whitespace in username";
	EXPECT_FALSE(AdminAuth::isProvisioned()) << "every rejected call above must be a no-op";
	AdminAuth::clearCredential();
}

TEST(AdminAuth, DtmfPinHasNoDefaultAndStaysDisabledUntilSet)
{
	AdminAuth::clearCredential();
	EXPECT_FALSE(AdminAuth::dtmfPinIsSet());
	EXPECT_FALSE(AdminAuth::verifyDtmfPin("0000")) << "no default -- an all-zero guess must not work";
	EXPECT_FALSE(AdminAuth::verifyDtmfPin(""));

	ASSERT_TRUE(AdminAuth::setDtmfPin("4321"));
	EXPECT_TRUE(AdminAuth::dtmfPinIsSet());
	EXPECT_TRUE(AdminAuth::verifyDtmfPin("4321"));
	EXPECT_FALSE(AdminAuth::verifyDtmfPin("0000"));

	AdminAuth::clearCredential();
	EXPECT_FALSE(AdminAuth::dtmfPinIsSet()) << "factory reset must wipe the DTMF PIN too";
}

TEST(AdminAuth, SetDtmfPinRejectsNonDigitsOrOutOfBoundsLength)
{
	AdminAuth::clearCredential();
	EXPECT_FALSE(AdminAuth::setDtmfPin("12a4")) << "letters aren't reachable from a phone keypad";
	EXPECT_FALSE(AdminAuth::setDtmfPin("123")) << "under the minimum length";
	EXPECT_TRUE(AdminAuth::setDtmfPin("123456"));
	AdminAuth::clearCredential();
}

TEST(AdminAuth, SetDtmfPinRefusesAPinAClassStarCodeWouldSwallow)
{
	// Issue #994: the keypad entry is *PIN#code, and *11 *60 *69 *72 *73 *80 are matched on
	// the same digit accumulator (DtmfFeatureCodes.cpp step 6) before a '#' has arrived. A
	// PIN that starts with one of those pairs fires the star code at its second digit and the
	// sequence is cleared, so it can never authenticate. Refuse it when it is set.
	AdminAuth::clearCredential();
	for (const char* pin : {"1123", "6012", "6912", "7212", "7312", "8012", "60000000"})
	{
		EXPECT_FALSE(AdminAuth::setDtmfPin(pin)) << pin << ": *" << pin << " is a CLASS star code before the PIN completes";
		EXPECT_FALSE(AdminAuth::dtmfPinIsSet()) << pin << ": a refused PIN must not have been stored";
	}
	for (const char* pin : {"4321", "1601", "0600", "7121", "445566"})
	{
		EXPECT_TRUE(AdminAuth::setDtmfPin(pin)) << pin << ": only the first two digits matter";
	}
	AdminAuth::clearCredential();
}

// ─────────────────────────────────────────────────────────────────────────────
// CSRF tokens, the centralised gate, and the security headers.
//
// The same-origin check admits a request with NO Origin header by design (curl,
// native clients and tests/http/test_api.sh send none), so on a provisioned
// device it is the per-session token — rendered into the page, never set as a
// cookie — that actually stops a same-site page from driving mutating calls.
// ─────────────────────────────────────────────────────────────────────────────

namespace
{
	// Log in with the shipped default credential, then immediately complete
	// setup with a real one -- requireAdmin() refuses every other admin-gated
	// route (including the ones under test here) while needsInitialSetup() is
	// true, and setLoginCredential() does not invalidate the session it was
	// called through, so the same cookie/csrf pair keeps working afterward.
	struct AdminSession { std::string cookie; std::string csrf; };

	AdminSession loginAndCompleteSetup(int port)
	{
		AdminSession a;
		std::string loginResp = httpPostRaw(port, "/api/admin/login",
			"username=admin&password=admin");
		EXPECT_EQ(statusOf(loginResp), 200);
		a.cookie = cookieOf(loginResp, "pd_session");
		a.csrf   = csrfOf(loginResp);

		std::string setupResp = httpPostRaw(port, "/api/admin/set-credential",
			"username=admin&password=realpassword123",
			"pd_session=" + a.cookie, a.csrf);
		EXPECT_EQ(statusOf(setupResp), 200);
		return a;
	}
}

TEST(WebHardening, APortAlreadyInUseIsAnErrorNotACrash)
{
	// Issue #540: a suite that lost its port to another suite must fail
	// cleanly. The constructor opens and binds the listen socket and throws on
	// failure; nothing is ever dereferenced after a failed bind.
	HttpServer first("127.0.0.1", 0, nullptr);
	const int taken = first.port();
	ASSERT_GT(taken, 0) << "port 0 must read back the OS-assigned port";
#if defined(_WIN32) || defined(_WIN64)
	// Windows SO_REUSEADDR lets a second socket bind a listening port, so the
	// collision cannot be forced here; the port-0 readback above still runs.
	GTEST_SKIP() << "SO_REUSEADDR does not refuse a second bind on Windows";
#else
	EXPECT_THROW(HttpServer("127.0.0.1", taken, nullptr), std::runtime_error);
#endif
}

TEST(WebHardening, Csrf_MissingToken_Rejected403)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);

	// A valid session but no token: the cookie alone must not be enough.
	std::string resp = httpPostRaw(port, "/api/ap-security", "regenerate=1",
	                               "pd_session=" + a.cookie);
	EXPECT_EQ(statusOf(resp), 403);

	AdminAuth::clearCredential();
}

TEST(WebHardening, Csrf_WrongToken_Rejected403)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);

	std::string resp = httpPostRaw(port, "/api/ap-security", "regenerate=1",
	                               "pd_session=" + a.cookie,
	                               "00000000000000000000000000000000");
	EXPECT_EQ(statusOf(resp), 403);

	AdminAuth::clearCredential();
}

TEST(WebHardening, Csrf_ValidToken_Accepted)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);
	ASSERT_EQ(a.csrf.size(), AdminAuth::kCsrfTokenHex);

	std::string resp = httpPostRaw(port, "/api/ap-security", "regenerate=1",
	                               "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(resp), 200);

	AdminAuth::clearCredential();
}

TEST(WebHardening, ConfiguringRequiresLoginThenSetupCompletion)
{
	// /api/configuring moves device state on a POST, so it takes the standard
	// admin gate like everything else: no session at all -> 401; a session on
	// the still-default credential -> 403 setup_required; only after
	// completing setup does it succeed. (Supersedes the old
	// Csrf_NotRequiredWhileUnprovisioned/Configuring_GatedOnceProvisioned pair
	// now that there is no more unauthenticated onboarding window at all --
	// the default credential IS the onboarding window.)
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	EXPECT_EQ(httpPostStatus(port, "/api/configuring", ""), 401);

	std::string loginResp = httpPostRaw(port, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200);
	std::string cookie = cookieOf(loginResp, "pd_session");
	std::string csrf = csrfOf(loginResp);

	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/configuring", "", "pd_session=" + cookie, csrf)), 403)
		<< "logged in on the default credential, but setup is not complete yet";

	ASSERT_EQ(statusOf(httpPostRaw(port, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);

	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/configuring", "", "pd_session=" + cookie, csrf)), 200);

	AdminAuth::clearCredential();
}

TEST(WebHardening, PcapAndTrace_RejectCrossOrigin)
{
	// Regression: these three served raw SIP bytes — Contact URIs, User-Agent
	// strings and Authorization digests — with a session check but no
	// same-origin check, because each route open-coded its own gate and this one
	// clause was missed. They now go through requireAdmin like everything else.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	// The same-origin check (requireAdmin step 1) runs before the session
	// check, so a cross-origin request is rejected whether or not a session
	// cookie is even presented.
	const std::string evil = "http://evil.example";
	EXPECT_EQ(statusOf(httpGetRaw(port, "/api/pcap", "", evil)), 403);
	EXPECT_EQ(statusOf(httpGetRaw(port, "/api/trace", "", evil)), 403);
	EXPECT_EQ(statusOf(httpGetRaw(port, "/api/diagnostics/pcap", "", evil)), 403);

	// Same-origin (no Origin header at all) reaches the session check next —
	// needs a real, fully-set-up login to get all the way through to the
	// handler and see 200.
	AdminSession a = loginAndCompleteSetup(port);
	EXPECT_EQ(statusOf(httpGetRaw(port, "/api/trace", "pd_session=" + a.cookie)), 200);

	AdminAuth::clearCredential();
}

TEST(WebHardening, SecurityHeadersOnEveryResponse)
{
	AdminAuth::clearCredential();
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	// A read endpoint and an error response: the headers are emitted centrally in
	// sendResponseWithHeader, so both must carry them.
	const std::string ok  = httpGetRaw(port, "/api/status");
	const std::string err = httpGetRaw(port, "/api/pcap", "", "http://evil.example");

	for (const std::string* r : {&ok, &err})
	{
		EXPECT_NE(r->find("Content-Security-Policy:"), std::string::npos);
		EXPECT_NE(r->find("X-Frame-Options: DENY"), std::string::npos);
		EXPECT_NE(r->find("X-Content-Type-Options: nosniff"), std::string::npos);
		EXPECT_NE(r->find("Cache-Control: no-store"), std::string::npos);
		EXPECT_NE(r->find("Referrer-Policy: same-origin"), std::string::npos);
		// No HSTS: the dashboard is plain HTTP on a LAN appliance, and pinning it
		// would make the host permanently unreachable over http://.
		EXPECT_EQ(r->find("Strict-Transport-Security"), std::string::npos);
	}

	AdminAuth::clearCredential();
}

TEST(WebHardening, LockoutCounterDoesNotResetOnTrip)
{
	// Regression: verifyCredential used to zero the failure counter when the
	// lockout engaged, so every cooldown handed the attacker a fresh window of
	// kMaxFailedAttempts — a steady ~5 guesses/minute for as long as they cared
	// to keep going. The trip count now survives, so each lockout is longer than
	// the last and only a correct credential clears it.
	AdminAuth::clearCredential();
	ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "realpassword123"));

	for (int i = 0; i < AdminAuth::kMaxFailedAttempts; ++i)
	{
		EXPECT_FALSE(AdminAuth::verifyCredential("admin", "000000", "10.0.0.1"));
	}
	EXPECT_TRUE(AdminAuth::isLockedOut("10.0.0.1"));

	// Even the correct credential is refused while the cooldown is engaged.
	EXPECT_FALSE(AdminAuth::verifyCredential("admin", "realpassword123", "10.0.0.1"));

	// ...and a different client is unaffected, which is the point of keying the
	// buckets: one guesser must not lock the real admin out of new logins.
	EXPECT_FALSE(AdminAuth::isLockedOut("10.0.0.2"));
	EXPECT_TRUE(AdminAuth::verifyCredential("admin", "realpassword123", "10.0.0.2"));

	AdminAuth::clearCredential();
}

TEST(WebHardening, GlobalBackstopBoundsSpoofedSourceAddresses)
{
	// Per-client buckets on their own would be a REGRESSION on a shared link:
	// a source address is trivially spoofable, so an attacker who rotates
	// addresses would get a fresh bucket — and a fresh escalation ladder — every
	// five guesses, which is a better position than the single global counter
	// this replaced. The aggregate backstop is what makes per-client accounting
	// safe to have: it bounds the total guess rate regardless of how many
	// identities the attacker invents.
	AdminAuth::clearCredential();
	ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "realpassword123"));

	// Burn the aggregate budget across several distinct "clients". Each one trips
	// its own bucket after kMaxFailedAttempts, so this is exactly the pattern a
	// spoofing attacker would use to sidestep per-client accounting.
	const int clients = AdminAuth::kMaxFailedAttemptsGlobal / AdminAuth::kMaxFailedAttempts;
	for (int c = 0; c < clients; ++c)
	{
		const std::string ip = "10.1.1." + std::to_string(c + 1);
		for (int i = 0; i < AdminAuth::kMaxFailedAttempts; ++i)
		{
			EXPECT_FALSE(AdminAuth::verifyCredential("admin", "000000", ip));
		}
	}

	// A brand-new address, with an empty bucket of its own, is refused anyway.
	EXPECT_TRUE(AdminAuth::isLockedOut("10.9.9.9"));
	EXPECT_FALSE(AdminAuth::verifyCredential("admin", "realpassword123", "10.9.9.9"));

	AdminAuth::clearCredential();
}

TEST(WebHardening, GlobalBackstopSitsWellAboveOrdinaryTypos)
{
	// The backstop must not resurrect the D-3 self-DoS: an operator fumbling
	// their password a handful of times must never lock the whole device. Only
	// that one client's short cooldown may engage.
	ASSERT_GT(AdminAuth::kMaxFailedAttemptsGlobal, AdminAuth::kMaxFailedAttempts);

	AdminAuth::clearCredential();
	ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "realpassword123"));

	for (int i = 0; i < AdminAuth::kMaxFailedAttempts; ++i)
	{
		EXPECT_FALSE(AdminAuth::verifyCredential("admin", "000000", "10.2.2.1"));
	}
	EXPECT_TRUE(AdminAuth::isLockedOut("10.2.2.1"));
	// Everyone else is still free to log in.
	EXPECT_FALSE(AdminAuth::isLockedOut("10.2.2.2"));
	EXPECT_TRUE(AdminAuth::verifyCredential("admin", "realpassword123", "10.2.2.2"));

	AdminAuth::clearCredential();
}

TEST(WebHardening, OneClientsLoginLockoutDoesNotLockOutAnotherOverHttp)
{
	// Issue #528: the tests above prove the per-client buckets at the AdminAuth
	// level, but the HTTP route never passed a client key -- req.clientIp was
	// set only on the OTA streaming branch -- so every login shared one ""
	// bucket and one guesser locked the real admin out. This drives the real
	// route from two loopback source addresses.
	AdminAuth::clearCredential();
	ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "realpassword123"));
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string first = httpPostFrom(port, "127.0.0.2", "/api/admin/login",
		"username=admin&password=wrong-0");
	if (first.empty())
	{
		AdminAuth::clearCredential();
		GTEST_SKIP() << "this stack can't use 127.0.0.2 as a source address";
	}
	EXPECT_EQ(statusOf(first), 401);
	for (int i = 1; i < AdminAuth::kMaxFailedAttempts; ++i)
	{
		const int st = statusOf(httpPostFrom(port, "127.0.0.2", "/api/admin/login",
			"username=admin&password=wrong-" + std::to_string(i)));
		EXPECT_TRUE(st == 401 || st == 429) << "attempt " << i << " got " << st;
	}

	// The guesser is locked out, even with the right password...
	EXPECT_EQ(statusOf(httpPostFrom(port, "127.0.0.2", "/api/admin/login",
		"username=admin&password=realpassword123")), 429);
	// ...and the real admin, from another address, is not.
	EXPECT_EQ(statusOf(httpPostFrom(port, "127.0.0.1", "/api/admin/login",
		"username=admin&password=realpassword123")), 200)
		<< "one client's lockout must not lock out another (#528)";

	AdminAuth::clearCredential();
}

// ─────────────────────────────────────────────────────────────────────────────
// Registrar admission mode + Learn-mode extension onboarding.
//
// Regression context: RequestsHandler::setRegistrarMode() was reachable ONLY
// from unit tests. SIP digest authentication was fully implemented, fully
// tested, and completely unreachable on a shipped device, because nothing in
// production ever wrote the persisted mode. These endpoints are what close that.
// ─────────────────────────────────────────────────────────────────────────────

// loginAndCompleteSetup() (defined above, in the WebHardening section) is
// reused here too: log in with the default credential, then complete initial
// setup, returning a session usable for the rest of the test.

TEST(Registrar, ModeRoundTripsThroughTheDashboard)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18100, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(18100);
	ASSERT_FALSE(a.cookie.empty());

	// Ships learn (#397); the open registrar is retired (#500).
	std::string get = httpGetRaw(18100, "/api/registrar", "pd_session=" + a.cookie);
	EXPECT_EQ(statusOf(get), 200);
	EXPECT_NE(get.find("\"mode\":\"learn\""), std::string::npos);
	EXPECT_NE(get.find("\"attached\":true"), std::string::npos);

	std::string set = httpPostRaw(18100, "/api/registrar", "mode=secure&confirm=LOCKOUT",
	                              "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(set), 200);
	EXPECT_NE(set.find("\"mode\":\"secure\""), std::string::npos);
	EXPECT_EQ(handler.getRegistrarMode(), RequestsHandler::RegistrarMode::Secure);

	// And it is readable back, not just accepted.
	get = httpGetRaw(18100, "/api/registrar", "pd_session=" + a.cookie);
	EXPECT_NE(get.find("\"mode\":\"secure\""), std::string::npos);

	set = httpPostRaw(18100, "/api/registrar", "mode=learn", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(set), 200);
	EXPECT_EQ(handler.getRegistrarMode(), RequestsHandler::RegistrarMode::Learn);

	AdminAuth::clearCredential();
}

TEST(Pnp, ModeIsAdminGatedAndRoundTrips)
{
	// #826: /api/pnp is gated like /api/registrar. Off is the default; a bad
	// mode is refused and changes nothing; a good one is applied and read back.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18261, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	EXPECT_EQ(statusOf(httpGetRaw(18261, "/api/pnp", "")), 401);

	AdminSession a = loginAndCompleteSetup(18261);
	ASSERT_FALSE(a.cookie.empty());
	std::string get = httpGetRaw(18261, "/api/pnp", "pd_session=" + a.cookie);
	EXPECT_EQ(statusOf(get), 200);
	EXPECT_NE(get.find("\"mode\":\"off\""), std::string::npos) << get;
	EXPECT_NE(get.find("\"devices\":[]"), std::string::npos) << get;

	EXPECT_EQ(statusOf(httpPostRaw(18261, "/api/pnp", "mode=discover", "pd_session=" + a.cookie, "")), 403)
		<< "a POST without the CSRF token must be refused";
	EXPECT_EQ(handler.pnp().mode(), PnpResponder::Mode::Off);

	std::string set = httpPostRaw(18261, "/api/pnp", "mode=on", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(set), 400) << set;
	EXPECT_EQ(handler.pnp().mode(), PnpResponder::Mode::Off);

	set = httpPostRaw(18261, "/api/pnp", "mode=discover", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(set), 200) << set;
	EXPECT_NE(set.find("\"mode\":\"discover\""), std::string::npos) << set;
	EXPECT_EQ(handler.pnp().mode(), PnpResponder::Mode::Discover);

	AdminAuth::clearCredential();
}

TEST(ZeroTouchHttp, AFetchByTheMacItselfGetsTheNextExtensionEndToEnd)
{
	// #826 part B over HTTP: open a window, then fetch /config/<mac>.cfg from a
	// host whose ARP entry IS that MAC (127.0.0.1 here, by the host stub). An
	// extension is assigned and served. A fetch for a MAC the peer is not gets
	// the same 404 as before, and nothing is assigned.
	AdminAuth::clearCredential();
	ArpLookup::clearMockMacs();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18262, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(18262);
	ASSERT_FALSE(a.cookie.empty());

	sockaddr_in self{};
	self.sin_family = AF_INET;
	inet_pton(AF_INET, "127.0.0.1", &self.sin_addr);
	ArpLookup::setMockMac(self, {0x02, 0x82, 0x60, 0x00, 0x00, 0x01});

	EXPECT_EQ(statusOf(httpGetRaw(18262, "/config/028260000001.cfg")), 404) << "no window yet";

	EXPECT_EQ(statusOf(httpPostRaw(18262, "/api/zero-touch", "open=1&lo=0201&hi=0299&minutes=10",
		"pd_session=" + a.cookie, a.csrf)), 400) << "a leading zero is refused";
	EXPECT_EQ(statusOf(httpPostRaw(18262, "/api/zero-touch", "open=1&lo=2001&hi=2600&minutes=10",
		"pd_session=" + a.cookie, a.csrf)), 400) << "wider than kMaxAssignSpan";
	std::string set = httpPostRaw(18262, "/api/zero-touch", "open=1&lo=2001&hi=2099&minutes=10",
		"pd_session=" + a.cookie, a.csrf);
	ASSERT_EQ(statusOf(set), 200) << set;
	EXPECT_NE(set.find("\"open\":true"), std::string::npos) << set;

	EXPECT_EQ(statusOf(httpGetRaw(18262, "/config/028260000002.cfg")), 404)
		<< "the peer is not that MAC";
	std::string cfg = httpGetRaw(18262, "/config/028260000001.cfg");
	ASSERT_EQ(statusOf(cfg), 200) << cfg;
	EXPECT_NE(cfg.find("account.1.user_name = 2001"), std::string::npos) << cfg;
	EXPECT_EQ(handler.autoAssignState().unclaimed, 1u);
	bool other = false;
	for (const auto& d : handler.getAdoptedDevices()) other = other || d.mac == "028260000002";
	EXPECT_FALSE(other);

	set = httpPostRaw(18262, "/api/zero-touch", "open=0", "pd_session=" + a.cookie, a.csrf);
	EXPECT_NE(set.find("\"open\":false"), std::string::npos) << set;
	ArpLookup::clearMockMacs();
	AdminAuth::clearCredential();
}

TEST(Registrar, OpenIsNotAModeAnyMore)
{
	// #500 (desmo, 2026-09-27): the open registrar is retired. The live setter
	// refuses it with 400 and changes nothing.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18104, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(18104);
	ASSERT_FALSE(a.cookie.empty());
	// Start from Secure, not the default, so "unchanged" proves something (#502 review).
	handler.setRegistrarMode(RequestsHandler::RegistrarMode::Secure);

	std::string set = httpPostRaw(18104, "/api/registrar", "mode=open",
	                              "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(set), 400) << set;
	EXPECT_NE(set.find("open is retired"), std::string::npos) << set;
	EXPECT_EQ(handler.getRegistrarMode(), RequestsHandler::RegistrarMode::Secure)
		<< "a refused mode must not change the mode";

	AdminAuth::clearCredential();
}

TEST(Registrar, SwitchingToSecureWithNothingSecuredNeedsConfirmation)
{
	// The foot-gun this guards: `secure` digest-challenges every REGISTER. On a
	// device that has never run Learn mode, no extension has a secret, so every
	// phone would fail to register at once — and the operator would have no
	// working handset left to notice with.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18101, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(18101);

	std::string blocked = httpPostRaw(18101, "/api/registrar", "mode=secure",
	                                  "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(blocked), 409);
	EXPECT_EQ(handler.getRegistrarMode(), RequestsHandler::RegistrarMode::Learn)
		<< "a refused switch must not have changed the mode";

	std::string forced = httpPostRaw(18101, "/api/registrar",
	                                 "mode=secure&confirm=LOCKOUT",
	                                 "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(forced), 200);
	EXPECT_EQ(handler.getRegistrarMode(), RequestsHandler::RegistrarMode::Secure);

	AdminAuth::clearCredential();
}

TEST(Registrar, RejectsUnknownModeAndUnknownDevice)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18102, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(18102);

	EXPECT_EQ(statusOf(httpPostRaw(18102, "/api/registrar", "mode=wide-open",
	                               "pd_session=" + a.cookie, a.csrf)), 400);
	EXPECT_EQ(statusOf(httpPostRaw(18102, "/api/registrar/device",
	                               "action=secure&target=aabbccddeeff",
	                               "pd_session=" + a.cookie, a.csrf)), 404);
	EXPECT_EQ(statusOf(httpPostRaw(18102, "/api/registrar/device",
	                               "action=explode&target=1001",
	                               "pd_session=" + a.cookie, a.csrf)), 400);
	EXPECT_EQ(statusOf(httpPostRaw(18102, "/api/registrar/device", "action=secure",
	                               "pd_session=" + a.cookie, a.csrf)), 400);

	AdminAuth::clearCredential();
}

TEST(Registrar, SecuringAnExtensionWithNoSipSecretIs409NotANotFound)
{
	// Registrar::secure() refuses an extension with no stored SIP secret (it
	// would lock the phone out). The route used to report that as 404 "no
	// adopted device", which sent the operator looking for the wrong problem.
	AdminAuth::clearCredential();
	SipSecretStore::clearSecret("1001");
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.adoptDeviceForTest("0200000000aa", "1001");
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);
	for (const char* target : {"1001", "0200000000aa"})
	{
		const std::string r = httpPostRaw(port, "/api/registrar/device",
			std::string("action=secure&target=") + target, "pd_session=" + a.cookie, a.csrf);
		EXPECT_EQ(statusOf(r), 409) << target << "\n" << r;
		EXPECT_NE(r.find("no SIP secret for ext 1001"), std::string::npos) << r;
	}

	AdminAuth::clearCredential();
}

TEST(Registrar, SecureOrForgetByAnExtensionTwoDevicesHoldIs409AndChangesNothing)
{
	// #820 item 3: two rows can hold one extension (the lock holder beside a later
	// claim that never locked, or a stale row). By extension the route acted on
	// whichever row the registrar ranked first; it now refuses and asks for the
	// MAC, which is what the dashboard sends.
	struct Cleanup
	{
		~Cleanup() { SipSecretStore::clearSecret("1002"); AdminAuth::clearCredential(); }
	} cleanup;   // also on a failed ASSERT
	AdminAuth::clearCredential();
	ASSERT_TRUE(SipSecretStore::setSecret("1002", "s3cret-1002"));   // secure is not refused for a missing secret
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.adoptDeviceForTest("0200000000b1", "1002", RequestsHandler::DeviceState::Learned, /*locked=*/true);
	handler.adoptDeviceForTest("0200000000b2", "1002");
	HttpServer server("127.0.0.1", 0, nullptr);
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);
	for (const char* action : {"secure", "forget"})
	{
		const std::string r = httpPostRaw(port, "/api/registrar/device",
			std::string("action=") + action + "&target=1002", "pd_session=" + a.cookie, a.csrf);
		EXPECT_EQ(statusOf(r), 409) << action << "\n" << r;
		EXPECT_NE(r.find("send its MAC"), std::string::npos) << r;
	}
	auto rows = handler.getAdoptedDevices();
	ASSERT_EQ(rows.size(), 2u) << "forget by an ambiguous extension removed a row";
	for (const auto& d : rows)
		EXPECT_EQ(d.state, RequestsHandler::DeviceState::Learned) << "secure by an ambiguous extension promoted " << d.mac;

	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/registrar/device", "action=forget&target=0200000000b2",
		"pd_session=" + a.cookie, a.csrf)), 200) << "by MAC the route acts on that row";
	rows = handler.getAdoptedDevices();
	ASSERT_EQ(rows.size(), 1u);
	EXPECT_EQ(rows[0].mac, "0200000000b1");
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/registrar/device", "action=secure&target=1002",
		"pd_session=" + a.cookie, a.csrf)), 200) << "one row holds 1002 now, so the extension is enough";
	rows = handler.getAdoptedDevices();
	ASSERT_EQ(rows.size(), 1u);
	EXPECT_EQ(rows[0].state, RequestsHandler::DeviceState::Secured);
}

TEST(Registrar, EachDeviceRowSaysWhetherItIsLockedOrShared)
{
	// #882 (S3 of the #852 review): the docs tell the operator to forget a shared
	// or stale row, and the roster did not say which row that is. Every row of
	// GET /api/registrar now carries the registrar's own `locked` and `shared`
	// flags, verbatim. The rows are built by real Learn REGISTERs (host ARP stub),
	// so the snapshot the endpoint reads is the one admitLearn() refreshed.
	struct Cleanup
	{
		~Cleanup() { ArpLookup::clearMockMacs(); AdminAuth::clearCredential(); }
	} cleanup;   // also on a failed ASSERT
	AdminAuth::clearCredential();
	ArpLookup::clearMockMacs();
	RequestsHandler handler("192.168.88.254", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.setRegistrarMode(RequestsHandler::RegistrarMode::Learn);
	handler.setLearnLockMinAgeForTest(std::chrono::seconds(0));   // these REGISTERs are microseconds apart

	int seq = 0;
	auto registerExt = [&](const std::string& ext, const std::string& ip, uint8_t macLast) {
		sockaddr_in src{};
		src.sin_family = AF_INET;
		src.sin_addr.s_addr = inet_addr(ip.c_str());
		src.sin_port = htons(5060);
		ArpLookup::setMockMac(src, ArpLookup::Mac{0x02, 0x00, 0x00, 0x00, 0x88, macLast});
		const std::string id = "r882-" + std::to_string(++seq);
		handler.handle(RequestsHandler::getMessageFromPool(
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bK" + id + "\r\n"
			"From: <sip:" + ext + "@server>;tag=" + id + "\r\nTo: <sip:" + ext + "@server>\r\n"
			"Call-ID: " + id + "\r\nCSeq: " + std::to_string(seq) + " REGISTER\r\n"
			"Contact: <sip:" + ext + "@" + ip + ":5060>;expires=3600\r\nContent-Length: 0\r\n\r\n", src));
	};
	auto macOf = [](uint8_t macLast) {
		return ArpLookup::toHex12(ArpLookup::Mac{0x02, 0x00, 0x00, 0x00, 0x88, macLast});
	};

	registerExt("5801", "192.168.88.1", 0x01);   // plain TOFU: seen once
	registerExt("5802", "192.168.88.2", 0x02);   // locked: the phone's own refresh
	registerExt("5802", "192.168.88.2", 0x02);
	registerExt("5803", "192.168.88.3", 0x03);   // shared: one MAC, two extensions
	registerExt("5804", "192.168.88.3", 0x03);
	// Secured. secure() leaves the flags as they were, and a Secured row is
	// MAC-locked and digest-enforced by its state whatever they say.
	handler.adoptDeviceForTest(macOf(0x04), "5805", RequestsHandler::DeviceState::Secured);
	handler.adoptDeviceForTest(macOf(0x05), "5806", RequestsHandler::DeviceState::Secured, /*locked=*/true);

	HttpServer server("127.0.0.1", 0, nullptr);
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	const std::string resp = httpGetRaw(port, "/api/registrar", "pd_session=" + a.cookie);
	ASSERT_EQ(statusOf(resp), 200) << resp;
	JsonReader::Value root;
	std::string err;
	ASSERT_TRUE(JsonReader::parse(bodyOf(resp), root, err)) << err << "\n" << resp;
	const auto& rows = root.arrayOr("devices");
	ASSERT_EQ(rows.size(), 5u) << resp;   // the shared MAC's second extension gets no row (#820)

	// 0 or 1; -1: the key is missing or is not a JSON boolean; -2: no such row.
	auto flag = [&](const std::string& mac, const char* key) {
		for (const auto& row : rows)
		{
			if (row.stringOr("mac") != mac) continue;
			const JsonReader::Value* v = row.find(key);
			return (v && v->type == JsonReader::Value::Type::Bool) ? (v->boolVal ? 1 : 0) : -1;
		}
		return -2;
	};
	struct Want { uint8_t mac; const char* what; int locked; int shared; };
	for (const Want& w : {Want{0x01, "plain TOFU", 0, 0}, Want{0x02, "locked", 1, 0},
	                      Want{0x03, "shared", 0, 1}, Want{0x04, "Secured, never locked", 0, 0},
	                      Want{0x05, "Secured, locked first", 1, 0}})
	{
		EXPECT_EQ(flag(macOf(w.mac), "locked"), w.locked) << w.what << "\n" << resp;
		EXPECT_EQ(flag(macOf(w.mac), "shared"), w.shared) << w.what << "\n" << resp;
	}

	// The other fields are as they were.
	for (const auto& row : rows)
	{
		if (row.stringOr("mac") != macOf(0x03)) continue;
		EXPECT_EQ(row.stringOr("extension"), "5803") << "a shared row keeps the extension it registered first";
		EXPECT_EQ(row.stringOr("state"), "learned");
		EXPECT_TRUE(row.boolOr("online"));
	}
}

namespace
{
	std::string indexPage()
	{
		std::string page;
		for (const auto& part : CGA_INDEX_HTML_PARTS) page.append(part.data, part.size);
		return page;
	}
	std::string jsFunction(const std::string& page, const std::string& name)
	{
		const size_t at = page.find("function " + name + "(");
		if (at == std::string::npos) return {};
		return page.substr(at, page.find("\n}\n", at) - at);
	}
}

TEST(Dashboard, MaintenanceButtonsGoThroughPostSoTheySendTheCsrfToken)
{
	// requireAdmin(..., true) answers 403 without X-CSRF. These four used raw
	// fetch() with no header, so they always failed while the UI said success.
	const std::string page = indexPage();
	for (const char* fn : {"factoryReset", "startApMode", "holdConfigMode", "otaReboot"})
	{
		const std::string body = jsFunction(page, fn);
		ASSERT_FALSE(body.empty()) << fn;
		EXPECT_NE(body.find("post(\"/api/"), std::string::npos) << body;
		EXPECT_EQ(body.find("fetch("), std::string::npos) << body;
	}
}

TEST(Dashboard, HttpMethodSurfacesTheServersErrorMessage)
{
	const std::string body = jsFunction(indexPage(), "httpMethod");
	ASSERT_FALSE(body.empty());
	EXPECT_NE(body.find("d.error||d.message||"), std::string::npos) << body;
	EXPECT_NE(body.find("e.status=r.status"), std::string::npos) << "postRegistrarMode keys on 409:\n" << body;
	EXPECT_NE(body.find("handleAuthExpired()"), std::string::npos) << body;
}

// Passwords can be set on each phone's page now, so Secure is offered. Turning it on cuts off
// every phone without a password: the page names those phones first and asks for a second press.
TEST(Dashboard, SecureNamesThePhonesItWouldCutOffAndNeedsTwoPresses)
{
	const std::string page = indexPage();
	EXPECT_NE(page.find("name=\"reg-mode\" value=\"secure\">"), std::string::npos);
	EXPECT_NE(page.find("Phones that have none stop working until you set one on their page."), std::string::npos);
	const std::string save = jsFunction(page, "devSaveMode");
	const size_t names = save.find("filter(p=>!p.password&&!p.secured).map(phoneName)");
	const size_t arm = save.find("ui.arm($(\"reg-mode-save\")");
	ASSERT_NE(names, std::string::npos) << save;
	ASSERT_NE(arm, std::string::npos) << save;
	EXPECT_LT(names, arm);
	EXPECT_NE(page.find("\"/api/phones/password\""), std::string::npos)
		<< "Secure is offered but no page can set a password";
}

TEST(Registrar, MutatingEndpointsRequireTheCsrfToken)
{
	// The registrar mode is the single most security-relevant setting exposed by
	// the dashboard: flipping it to `open` disables SIP authentication entirely.
	// It must not be reachable with a stolen cookie alone.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18103, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(18103);

	EXPECT_EQ(statusOf(httpPostRaw(18103, "/api/registrar", "mode=learn",
	                               "pd_session=" + a.cookie)), 403);
	EXPECT_EQ(statusOf(httpPostRaw(18103, "/api/registrar/device",
	                               "action=forget&target=1001",
	                               "pd_session=" + a.cookie)), 403);

	AdminAuth::clearCredential();
}

TEST(Registrar, ForgetLearnedNeedsCsrfAndKeepsSecuredDevices)
{
	// #515: one action forgets every Learned adoption (recovery from a flood of
	// fake MACs). Threats: a stolen cookie alone must not wipe the roster
	// (CSRF), and the bulk forget must never drop a Secured device, which would
	// let the next REGISTER re-learn its extension.
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.adoptDeviceForTest("0200000005b1", "5201");
	handler.adoptDeviceForTest("0200000005b2", "5202");
	handler.adoptDeviceForTest("0200000005bb", "5210", Registrar::DeviceState::Secured);
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/registrar/forget-learned", "")), 401);
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/registrar/forget-learned", "",
	                               "pd_session=" + a.cookie)), 403);
	EXPECT_EQ(handler.getAdoptedDevices().size(), 3u) << "a refused request must change nothing";

	const std::string r = httpPostRaw(port, "/api/registrar/forget-learned", "",
	                                  "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(r), 200) << r;
	const auto left = handler.getAdoptedDevices();
	ASSERT_EQ(left.size(), 1u);
	EXPECT_EQ(left[0].mac, "0200000005bb");
	EXPECT_NE(r.find("\"mac\":\"0200000005bb\""), std::string::npos) << r;
	EXPECT_EQ(r.find("0200000005b1"), std::string::npos) << r;

	AdminAuth::clearCredential();
}

// ─────────────────────────────────────────────────────────────────────────────
// Issue #207 — two read endpoints disclosed more than the threat model
// sanctioned. Both were found on the WIRE, not by reading the code: the code
// comments read as authoritative and only the live board disagreed.
//
//   /api/cdr     200  [{"caller":"1098","callee":"1099","startMs":78930,...
//   /api/status  200  ..."clients":[{"number":"1001","address":"192.168.12.181:5060"}]
//
// with no credentials, from any host on the LAN.
//
// THREAT_MODEL.md section 4 E-2 ENUMERATES the intentionally-unauthenticated
// reads — /api/status, /api/wifi/scan, /api/admin/status — and gives the reason:
// the dashboard needs them to render the LOGIN FORM. /api/cdr is in neither that
// list nor E-2's list of sensitive gated reads. It was ungated by analogy
// ("read-only, like /api/status"), and the analogy does not hold: a login form
// does not need call history.
//
// /api/status stays reachable, because E-2's justification is real. What it must
// not hand over is the extension roster — not what a login form needs, and a
// target list for the SIP INFO spoofing in E-4 of the same document, which notes
// there is no source-IP check on the DTMF admin parser and that From is free
// text.
// ─────────────────────────────────────────────────────────────────────────────

TEST(CdrDisclosure, CallHistoryNeedsASessionAndTheRosterIsWithheldWithoutOne)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18097, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	// ── Unauthenticated ──────────────────────────────────────────────────────
	const std::string cdrOut = httpGetRaw(18097, "/api/cdr");
	EXPECT_EQ(statusOf(cdrOut), 401)
		<< "unauthenticated /api/cdr must not return call history:\n" << cdrOut;

	// Still answers — the login form depends on it, and turning this into a 401
	// would be the opposite regression.
	const std::string statusOut = httpGetRaw(18097, "/api/status");
	ASSERT_EQ(statusOf(statusOut), 200)
		<< "/api/status must stay reachable for the login form:\n" << statusOut;
	const std::string body = bodyOf(statusOut);

	EXPECT_NE(body.find("\"clients\":[]"), std::string::npos)
		<< "roster must be withheld without a session:\n" << body;
	EXPECT_NE(body.find("\"rosterVisible\":false"), std::string::npos)
		<< "must distinguish 'withheld' from 'nobody registered':\n" << body;
	// The COUNT stays — operational status, no identity in it.
	EXPECT_NE(body.find("\"clientCount\":"), std::string::npos) << body;

	// ── Authenticated ────────────────────────────────────────────────────────
	// set-credential first: requireAdmin refuses every gated action until the
	// default is replaced, so a 403 setup_required would otherwise be mistaken
	// for the gate under test.
	const std::string loginResp = httpPostRaw(18097, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200) << loginResp;
	const std::string cookie = cookieOf(loginResp, "pd_session");
	const std::string csrf   = csrfOf(loginResp);
	ASSERT_EQ(statusOf(httpPostRaw(18097, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);

	EXPECT_EQ(statusOf(httpGetRaw(18097, "/api/cdr", "pd_session=" + cookie)), 200)
		<< "a logged-in operator must still get the call log";

	const std::string authed = bodyOf(httpGetRaw(18097, "/api/status", "pd_session=" + cookie));
	EXPECT_NE(authed.find("\"rosterVisible\":true"), std::string::npos)
		<< "a session must see the roster:\n" << authed;

	AdminAuth::clearCredential();
}

// The count is deliberately NOT withheld, and that is worth pinning: an empty
// array alone cannot distinguish "nobody is registered" from "you may not see
// who is", and a dashboard that cannot tell those apart renders "0 phones" at a
// logged-out operator staring at a working PBX.
TEST(CdrDisclosure, ClientCountStaysVisibleSoEmptyIsNotAmbiguous)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.2", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18098, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string body = bodyOf(httpGetRaw(18098, "/api/status"));
	EXPECT_NE(body.find("\"clientCount\":0"), std::string::npos) << body;
	EXPECT_NE(body.find("\"rosterVisible\":false"), std::string::npos) << body;
	// Issue #327: resetReason is another universally-present, unauthenticated
	// field (same category as clientCount/rosterVisible above) -- was already
	// wired to esp_reset_reason() on-device and "n/a" on host, but had no test
	// pinning either branch's presence in the actual JSON body.
	EXPECT_NE(body.find("\"resetReason\":\"n/a\""), std::string::npos)
		<< "host build must report a resetReason, not omit the key:\n" << body;
	// Issue #366: the connection-thread stack high-water mark is how the
	// kHttpConnStackBytes figure stays evidence-backed instead of an estimate,
	// so the key has to survive in the payload the dashboard/tooling parses.
	// Host has no FreeRTOS task to measure, hence null -- same convention as
	// the other stackHwm_* fields on this branch.
	EXPECT_NE(body.find("\"stackHwm_http_conn\":null"), std::string::npos)
		<< "host build must report stackHwm_http_conn, not omit the key:\n" << body;
	// Issue #405: the route beside that minimum. Host has no minimum, so null.
	EXPECT_NE(body.find("\"httpConnWorstRoute\":null"), std::string::npos)
		<< "host build must report httpConnWorstRoute, not omit the key:\n" << body;

	AdminAuth::clearCredential();
}

// Issue #405: the label stored beside stackHwm_http_conn is a route CLASS. It is
// served unauthenticated, and a provisioning fetch carries a phone's MAC in its
// path, so the raw path must never reach it.
TEST(HttpConnRouteLabel, IsARouteClassAndNeverTheRawPath)
{
	const auto label = [](const char* method, const char* path) {
		char out[HttpServer::kRouteLabelBytes];
		HttpServer::routeLabel(method, path, out, sizeof(out));
		return std::string(out);
	};
	EXPECT_EQ(label("GET", "/api/status"), "GET /api/status");
	EXPECT_EQ(label("GET", "/"), "GET /");
	EXPECT_EQ(label("GET", "/index.html"), "GET /");
	EXPECT_EQ(label("GET", "/metrics"), "GET /metrics");
	EXPECT_EQ(label("GET", "/api/coredump"), "GET /api/coredump");
	EXPECT_EQ(label("POST", "/api/coredump/erase"), "POST /api/coredump/erase");
	// A phone's config fetch: the MAC is not in the label.
	EXPECT_EQ(label("GET", "/config/aabbccddeeff.cfg"), "GET provisioning");
	// A numeric segment ends the label.
	EXPECT_EQ(label("POST", "/api/telephony-config/3/activate"), "POST /api/telephony-config");
	// Unknown shapes, a scan probe, an odd method, a segment that is not a word.
	EXPECT_EQ(label("GET", "/no-such-page"), "GET other");
	EXPECT_EQ(label("GET", "/api/"), "GET /api");
	EXPECT_EQ(label("get", "/api/status"), "? /api/status");
	EXPECT_EQ(label("GET", "/api/Status;x"), "GET /api");
	// Truncated to the buffer, always NUL-terminated.
	char tiny[8];
	HttpServer::routeLabel("DELETE", "/api/telephony-config", tiny, sizeof(tiny));
	EXPECT_EQ(std::string(tiny), "DELETE ");
}

// Issue #328. The MoH proof run could show hold music streaming at exactly
// 50 pkt/s and DMA heap collapsing underneath it, but not WHICH path carried
// the audio: HoldMusic::runLoop() falls back from the L2 bypass to sendto()
// silently. "The pool is working" and "it has been falling back the whole
// time" were externally indistinguishable, so the proof could only ever be an
// inference. poolAllocations is what settles it.
//
// This asserts the counter is LIVE, not merely present. A key that is always
// zero would satisfy a presence check while telling a future diagnostic run
// exactly nothing -- which is the failure mode this whole field exists to end.
TEST(L2TxCounters, PoolAllocationsAreLiveNotJustPresent)
{
	AdminAuth::clearCredential();
	l2rtp::DmaFramePool::init();
	l2rtp::DmaFramePool::resetStats();

	RequestsHandler handler("192.168.9.2", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	// Its own port: this file owns 18080-18099 and assigns one per test so a
	// lingering listener can only ever fail its own (see the header comment).
	HttpServer server("127.0.0.1", 18095, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string before = bodyOf(httpGetRaw(18095, "/api/status"));
	EXPECT_NE(before.find("\"l2Tx\":"), std::string::npos) << before;
	EXPECT_NE(before.find("\"poolAllocations\":0"), std::string::npos)
		<< "stats were just reset, so this must start at zero:\n" << before;
	// Off-device there is no pacing task to have failed a transmit, so these
	// report null rather than a misleading 0 -- same convention as stackHwm_*.
	EXPECT_NE(before.find("\"mohL2Errors\":null"), std::string::npos) << before;
	EXPECT_NE(before.find("\"mohSockErrors\":null"), std::string::npos) << before;

	// Borrow and return a frame, exactly as a transmit does.
	{
		auto frame = l2rtp::DmaFramePool::acquire();
		ASSERT_TRUE(static_cast<bool>(frame));
	}

	const std::string after = bodyOf(httpGetRaw(18095, "/api/status"));
	EXPECT_NE(after.find("\"poolAllocations\":1"), std::string::npos)
		<< "one acquire() must be visible through the API, or the counter is "
		   "decorative and a future #328 run learns nothing from it:\n" << after;
	// Returned to the pool, so nothing is outstanding and nothing was starved.
	EXPECT_NE(after.find("\"poolExhaustions\":0"), std::string::npos) << after;

	AdminAuth::clearCredential();
}

// Issue #366. The board was dropping HTTP connections with "pthread: Failed to
// create task!" while NOTHING was leaking: internal free sat flat at ~27.7 KB
// for twenty minutes, but largestFreeBlockInternal oscillated between 7924 and
// 9204 and a connection thread needed one contiguous block of
// CONFIG_PTHREAD_TASK_STACK_SIZE_DEFAULT (8192) to start. Sitting exactly on
// that boundary is what made the dashboard fail intermittently rather than
// outright.
//
// This pins the headroom, not the constant: the test is written against the
// worst largest-block figure actually measured on .244 so that raising the
// stack back toward that boundary fails here with the reason attached, rather
// than silently reintroducing the cliff on hardware nobody is watching.
TEST(HttpConnStack, FitsUnderTheWorstObservedFreeBlock)
{
	// Smallest largestFreeBlockInternal seen across the #366 control run.
	constexpr unsigned kWorstObservedLargestFreeBlock = 7924;

	EXPECT_LT(HttpServer::kHttpConnStackBytes, kWorstObservedLargestFreeBlock)
		<< "a connection thread must fit in the smallest contiguous internal-DRAM "
		   "block #366 observed, or the spawn failures come back";

	// And by a real margin, not a handful of bytes -- fragmentation is not going
	// to politely stop at the figure we happened to catch. 3 KB of that worst
	// block has to still be free once the stack is carved out of it, which also
	// fails the 6144 half-measure, not just a straight revert to 8192.
	EXPECT_LE(HttpServer::kHttpConnStackBytes + 3072u, kWorstObservedLargestFreeBlock)
		<< "leave at least 3 KB of the worst observed block unused by the stack";
}

// Issue #368. Each connection handler costs a task stack + TCB + socket buffers
// out of internal DRAM, which on device is the same pool the W5500 driver takes
// its DMA bounce buffer from. Unbounded, a burst of unauthenticated requests
// stops the board transmitting Ethernet frames -- measured on .244: 12
// concurrent GETs produced "Failed to allocate priv TX buffer" and dropped
// frames, 16 left 624 bytes of internal DRAM free.
//
// The slots are held here with sockets that connect and then say nothing, so
// each handler sits in recv() and the slot is genuinely occupied. A burst of
// ordinary requests would not do: on the host they finish in well under a
// millisecond and may never actually overlap, which would let this pass with
// the cap deleted.
TEST(HttpConnCap, OverTheCapIsRefused503AndSlotsAreReleased)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.2", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 18099, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	// Occupy every slot DETERMINISTICALLY. A burst of ordinary requests will not
	// do it: on the host they complete in well under a millisecond, so they may
	// never actually overlap and the test would pass with the cap deleted. These
	// sockets connect and then say nothing, so each handler sits in recv() until
	// its SO_RCVTIMEO -- the slot is genuinely held for the duration.
	// Issue #529: one source may hold only kMaxConnectionsPerSource of the slots,
	// so the holders come from two loopback sources (127.0.0.2 up to its share,
	// 127.0.0.3 for the rest) and the probe below from a third (127.0.0.1). That
	// way the refusal it gets is the GLOBAL cap's, not the per-source one.
	std::vector<int> held;
	for (int i = 0; i < HttpServer::kMaxConcurrentConnections; ++i)
	{
		int s = socket(AF_INET, SOCK_STREAM, 0);
		ASSERT_GE(s, 0);
		sockaddr_in src{};
		src.sin_family = AF_INET;
		inet_pton(AF_INET, i < HttpServer::kMaxConnectionsPerSource ? "127.0.0.2" : "127.0.0.3",
			&src.sin_addr);
		if (bind(s, reinterpret_cast<sockaddr*>(&src), sizeof(src)) != 0)
		{
#if defined(_WIN32) || defined(_WIN64)
			closesocket(s);
			for (int h : held) closesocket(h);
#else
			close(s);
			for (int h : held) close(h);
#endif
			GTEST_SKIP() << "this stack can't use 127.0.0.2/.3 as source addresses";
		}
		sockaddr_in addr{};
		addr.sin_family = AF_INET;
		addr.sin_port   = htons(18099);
		inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
		ASSERT_EQ(connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
		held.push_back(s);
	}
	// Let the accept loop pick all of them up and claim their slots.
	std::this_thread::sleep_for(std::chrono::milliseconds(300));

	// With every slot held, the next caller must be TOLD it is busy -- not have
	// its socket dropped silently, which is what an uncapped server does once the
	// thread spawn itself starts failing.
	const std::string refusedResp = httpGetRaw(18099, "/api/status");
	EXPECT_NE(refusedResp.find("503"), std::string::npos)
		<< "over the cap the server must answer 503, got:\n"
		<< refusedResp.substr(0, 200);
	EXPECT_NE(refusedResp.find("busy"), std::string::npos) << refusedResp.substr(0, 200);
	EXPECT_NE(refusedResp.find("too many concurrent connections"), std::string::npos)
		<< "this must be the global cap's refusal, not the per-source one (#529): "
		<< refusedResp.substr(0, 200);

	// Releasing the held sockets makes each blocked recv() return 0, so the
	// handlers exit promptly rather than waiting out the full timeout.
	for (int s : held)
	{
#if defined(_WIN32) || defined(_WIN64)
		closesocket(s);
#else
		close(s);
#endif
	}

	// The decisive part: the counter has to be RELEASED on every exit path. If it
	// leaked even once per request, the server would be permanently wedged at the
	// cap and this follow-up request would be refused forever after -- a worse
	// bug than the one being fixed.
	std::this_thread::sleep_for(std::chrono::milliseconds(300));
	const std::string after = httpGetRaw(18099, "/api/status");
	EXPECT_NE(after.find("200 OK"), std::string::npos)
		<< "after the burst drains, the server must accept requests again -- a "
		   "counter that is not released turns the cap into a permanent lockout:\n"
		<< after.substr(0, 200);

	AdminAuth::clearCredential();
}

// ── OTA Status & Updater Lifecycle (Issue #271) ──────────────────────────────
// Issue #271: /api/ota/status "running" is a partition label ("ota_0" or "host"),
// which JS treated as a truthy boolean causing the panel to permanently read
// "IN PROGRESS". The endpoint must emit a genuine boolean "inProgress": false
// while idle, and OtaUpdater must track session lifecycle.
TEST(OtaStatus, ReportsIdleWhenNoUploadInProgress)
{
	HttpServer server("127.0.0.1", 18099, nullptr);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string resp = httpGetRaw(18099, "/api/ota/status");
	ASSERT_EQ(statusOf(resp), 200) << "/api/ota/status must return 200:\n" << resp;
	const std::string body = bodyOf(resp);

	EXPECT_NE(body.find("\"inProgress\":false"), std::string::npos)
		<< "inProgress must be boolean false while idle:\n" << body;
	EXPECT_NE(body.find("\"running\":\"host\""), std::string::npos)
		<< "running partition label must be preserved:\n" << body;
	EXPECT_NE(body.find("\"runningPartition\":\"host\""), std::string::npos)
		<< "runningPartition alias must match running:\n" << body;
}

// #645: with no staged image, POST /api/ota/reboot is a plain restart. It used
// to answer 409, so the dashboard's confirmed Reboot button could not restart
// the device. The host's boot and running partitions are both "host", i.e.
// nothing staged; the admin gate (session + CSRF) must still hold, and a plain
// reboot needs confirm=1.
TEST(OtaReboot, NoStagedImageIsAPlainRestartNotA409)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	AdminSession a = loginAndCompleteSetup(port);

	// Gate still in front: a session without the CSRF token is refused.
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/ota/reboot", "", "pd_session=" + a.cookie)), 403);

	// With nothing staged, a plain reboot needs confirm=1: a stray authed POST
	// must not drop live calls.
	const std::string bare = httpPostRaw(port, "/api/ota/reboot", "", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(bare), 400) << bare;

	const std::string resp = httpPostRaw(port, "/api/ota/reboot", "confirm=1", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(resp), 200) << resp;
	EXPECT_NE(bodyOf(resp).find("\"staged\":false"), std::string::npos) << resp;

	AdminAuth::clearCredential();
}

// #985: POST /api/media-tx is the experimental switch for TCP_NODELAY on the anchor's audio
// socket. It changes how a live call's audio is sent, so it sits behind the owner session and
// the CSRF token, takes only 0 or 1, and lives in RAM: a reboot is always back to off.
TEST(MediaTxNodelayRoute, TheSwitchIsGatedStrictAndReadBackFromStatus)
{
	pd::MediaTx::resetForTest();
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	// No session at all.
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/media-tx", "nodelay=1")), 401);
	EXPECT_FALSE(pd::MediaTx::nodelay());

	AdminSession a = loginAndCompleteSetup(port);
	const std::string cookie = "pd_session=" + a.cookie;

	// A session without the CSRF token.
	EXPECT_EQ(statusOf(httpPostRaw(port, "/api/media-tx", "nodelay=1", cookie)), 403);
	EXPECT_FALSE(pd::MediaTx::nodelay());

	// Only 0 and 1 are values; a refusal changes nothing.
	for (const char* bad : { "", "nodelay=", "nodelay=2", "nodelay=on", "nodelay=10", "other=1" })
	{
		EXPECT_EQ(statusOf(httpPostRaw(port, "/api/media-tx", bad, cookie, a.csrf)), 400) << bad;
		EXPECT_FALSE(pd::MediaTx::nodelay()) << bad;
	}

	const std::string on = httpPostRaw(port, "/api/media-tx", "nodelay=1", cookie, a.csrf);
	EXPECT_EQ(statusOf(on), 200) << on;
	EXPECT_NE(bodyOf(on).find("\"nodelay\":1"), std::string::npos) << on;
	EXPECT_TRUE(pd::MediaTx::nodelay());
	// The flag is read back on the ungated status route, where a capture is labelled by it.
	EXPECT_NE(bodyOf(httpGetRaw(port, "/api/status")).find("\"mediaTx\":{\"nodelay\":1,"), std::string::npos);

	const std::string off = httpPostRaw(port, "/api/media-tx", "nodelay=0", cookie, a.csrf);
	EXPECT_EQ(statusOf(off), 200) << off;
	EXPECT_FALSE(pd::MediaTx::nodelay());
	EXPECT_NE(bodyOf(httpGetRaw(port, "/api/status")).find("\"mediaTx\":{\"nodelay\":0,"), std::string::npos);

	// There is no GET: reading is /api/status.
	EXPECT_EQ(statusOf(httpGetRaw(port, "/api/media-tx")), 404);

	pd::MediaTx::resetForTest();
	AdminAuth::clearCredential();
}

// #652: a reboot or factory reset drops every call, 911 included. While an
// emergency session is live both refuse with 409. The 911 goes to the host's
// loopback anchor posing as a real provider (the EmergencyRoute_test seam);
// nothing leaves the process.
TEST(OtaReboot, RebootAndFactoryResetAreRefusedDuringAnEmergencyCall)
{
	AdminAuth::clearCredential();
	resetguard::resetForTest();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.setAnchorPlacesRealCallsForTest(true);

	sockaddr_in hs{};
	hs.sin_family = AF_INET;
	hs.sin_addr.s_addr = inet_addr("192.168.4.11");
	hs.sin_port = htons(5060);
	handler.handle(RequestsHandler::getMessageFromPool(
		"REGISTER sip:server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK652r\r\n"
		"From: <sip:101@server>;tag=r652\r\nTo: <sip:101@server>\r\n"
		"Call-ID: reg-652\r\nCSeq: 1 REGISTER\r\n"
		"Contact: <sip:101@192.168.4.11:5060>;expires=3600\r\nContent-Length: 0\r\n\r\n", hs));
	const std::string sdp =
		"v=0\r\no=- 0 0 IN IP4 192.168.4.11\r\ns=-\r\nc=IN IP4 192.168.4.11\r\nt=0 0\r\n"
		"m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(
		"INVITE sip:911@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK652i\r\n"
		"From: <sip:101@server>;tag=i652\r\nTo: <sip:911@server>\r\n"
		"Call-ID: e911-652\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"
		"Contact: <sip:101@192.168.4.11:5060>\r\nContent-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp, hs));
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);
	ASSERT_EQ(loop->lastMakeCallDestination(), "911") << "precondition: the 911 session is up";

	HttpServer server("127.0.0.1", 0, nullptr);
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	static int erases = 0;
	erases = 0;
	resetguard::beforeFirstEraseHookForTest() = [] { ++erases; };

	const std::string reboot = httpPostRaw(port, "/api/ota/reboot", "confirm=1", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(reboot), 409) << reboot;
	EXPECT_NE(bodyOf(reboot).find("emergency call in progress"), std::string::npos) << reboot;

	const std::string reset = httpPostRaw(port, "/api/factory-reset", "confirm=ERASE", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(reset), 409) << reset;
	EXPECT_EQ(erases, 0) << "nothing may be erased";
	EXPECT_FALSE(resetguard::inProgress()) << "the reset must not even begin";
	EXPECT_FALSE(AdminAuth::needsInitialSetup()) << "the admin credential survives";

	resetguard::resetForTest();
	AdminAuth::clearCredential();
}

// #659: a PSAP callback after the 911 has ended is an emergency call too, so a
// reboot is refused while it is up. Loopback anchor only, as in #652's test.
TEST(OtaReboot, RebootIsRefusedDuringAPsapCallback)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.setAnchorPlacesRealCallsForTest(true);

	sockaddr_in hs{};
	hs.sin_family = AF_INET;
	hs.sin_addr.s_addr = inet_addr("192.168.4.11");
	hs.sin_port = htons(5060);
	handler.handle(RequestsHandler::getMessageFromPool(
		"REGISTER sip:server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK659r\r\n"
		"From: <sip:101@server>;tag=r659\r\nTo: <sip:101@server>\r\n"
		"Call-ID: reg-659\r\nCSeq: 1 REGISTER\r\n"
		"Contact: <sip:101@192.168.4.11:5060>;expires=3600\r\nContent-Length: 0\r\n\r\n", hs));
	const std::string sdp =
		"v=0\r\no=- 0 0 IN IP4 192.168.4.11\r\ns=-\r\nc=IN IP4 192.168.4.11\r\nt=0 0\r\n"
		"m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(
		"INVITE sip:911@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK659i\r\n"
		"From: <sip:101@server>;tag=i659\r\nTo: <sip:911@server>\r\n"
		"Call-ID: e911-659\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"
		"Contact: <sip:101@192.168.4.11:5060>\r\nContent-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp, hs));
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);
	ASSERT_EQ(loop->lastMakeCallDestination(), "911") << "precondition: the 911 was placed";
	handler.handle(RequestsHandler::getMessageFromPool(
		"BYE sip:911@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK659b\r\n"
		"From: <sip:101@server>;tag=i659\r\nTo: <sip:911@server>;tag=srv\r\n"
		"Call-ID: e911-659\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n", hs));
	ASSERT_FALSE(handler.hasLiveEmergencyCall()) << "precondition: the 911 has ended";
	ASSERT_FALSE(handler.routeInboundAnchorCallForTest("800", "psap-659", "PSAP").empty())
		<< "precondition: the callback rings 101";

	HttpServer server("127.0.0.1", 0, nullptr);
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	const std::string reboot = httpPostRaw(port, "/api/ota/reboot", "confirm=1", "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(reboot), 409) << reboot;
	EXPECT_NE(bodyOf(reboot).find("emergency call in progress"), std::string::npos) << reboot;

	AdminAuth::clearCredential();
}

// #986 (owner ruling, 2026-10-19): a firmware flash erases and writes flash, which stalls every task
// that runs from flash for up to ~300 ms (holds of 93, 190 and 296 ms were witnessed on the engine
// lock across three OTA flashes). POST /api/ota/upload is therefore refused, not deferred or buffered,
// while any call is up or ringing, 911/933 and PSAP callbacks included.
//
// The host stub answers 501 to an upload that gets past the guard and never touches OtaUpdater. So
// 501 is the "proceeds" branch, 409 is the refusal, and "the OTA state is untouched" is
// isUpdateInProgress() plus the partition labels. Only the 409 assertions can tell the two apart.
namespace
{
	sockaddr_in otaBusyAddr(const std::string& ip)
	{
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = inet_addr(ip.c_str());
		a.sin_port = htons(5060);
		return a;
	}

	void otaBusyRegister(RequestsHandler& h, const std::string& ext, const std::string& ip)
	{
		h.handle(RequestsHandler::getMessageFromPool(
			"REGISTER sip:server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP " + ip + ":5060;branch=z9hG4bKobr" + ext + "\r\n"
			"From: <sip:" + ext + "@server>;tag=obr" + ext + "\r\n"
			"To: <sip:" + ext + "@server>\r\n"
			"Call-ID: ob-reg-" + ext + "\r\nCSeq: 1 REGISTER\r\n"
			"Contact: <sip:" + ext + "@" + ip + ":5060>;expires=3600\r\n"
			"Content-Length: 0\r\n\r\n", otaBusyAddr(ip)));
	}

	std::string otaBusySdp(const std::string& ip)
	{
		return "v=0\r\no=- 0 0 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\n"
		       "m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
	}

	// 101 (at .11) calls 102 (at .12): an ordinary relayed call, so 102 rings until it answers.
	void otaBusyInvite(RequestsHandler& h, const std::string& callId)
	{
		const std::string sdp = otaBusySdp("192.168.4.11");
		h.handle(RequestsHandler::getMessageFromPool(
			"INVITE sip:102@server SIP/2.0\r\n"
			"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bK" + callId + "\r\n"
			"From: <sip:101@server>;tag=from" + callId + "\r\n"
			"To: <sip:102@server>\r\n"
			"Call-ID: " + callId + "\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"
			"Contact: <sip:101@192.168.4.11:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp,
			otaBusyAddr("192.168.4.11")));
	}

	// The whole header line (name included) from a raw SIP message, or "".
	std::string otaBusyLine(const std::string& raw, const std::string& name)
	{
		size_t pos = 0;
		while (pos < raw.size())
		{
			size_t eol = raw.find("\r\n", pos);
			if (eol == std::string::npos) eol = raw.size();
			if (raw.compare(pos, name.size(), name) == 0) return raw.substr(pos, eol - pos);
			pos = eol + 2;
		}
		return std::string();
	}

	std::string otaBusyRelayedInvite(const std::vector<std::string>& sent)
	{
		for (const std::string& s : sent)
			if (s.rfind("INVITE sip:102@", 0) == 0) return s;
		return std::string();
	}

	// 102's 200 OK to the INVITE the engine relayed to it (RFC 3261 section 8.2.6.2: Via, From,
	// Call-ID and CSeq copied from the request, a To-tag added).
	void otaBusyAnswer(RequestsHandler& h, const std::string& relayed)
	{
		const std::string sdp = otaBusySdp("192.168.4.12");
		h.handle(RequestsHandler::getMessageFromPool(
			"SIP/2.0 200 OK\r\n" + otaBusyLine(relayed, "Via:") + "\r\n" +
			otaBusyLine(relayed, "From:") + "\r\n" +
			otaBusyLine(relayed, "To:") + ";tag=ph102\r\n" +
			otaBusyLine(relayed, "Call-ID:") + "\r\n" +
			otaBusyLine(relayed, "CSeq:") + "\r\n"
			"Contact: <sip:102@192.168.4.12:5060>\r\n"
			"Content-Type: application/sdp\r\n"
			"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp,
			otaBusyAddr("192.168.4.12")));
	}

	// A tiny body: the whole request arrives in the first recv, so the server's early reply is
	// never racing an unread upload. The Owner gate admits a sysop session while no owner exists.
	std::string otaBusyUpload(int port, const std::string& cookie, const std::string& csrf)
	{
		return httpPostRaw(port, "/api/ota/upload", "not-a-real-firmware-image", cookie, csrf);
	}

	void expectOtaBusy(const std::string& resp)
	{
		EXPECT_EQ(statusOf(resp), 409) << resp;
		EXPECT_NE(bodyOf(resp).find("\"error\":\"busy\""), std::string::npos) << resp;
		EXPECT_NE(bodyOf(resp).find("call in progress"), std::string::npos) << resp;
		EXPECT_FALSE(OtaUpdater::isUpdateInProgress()) << "a refused upload opens no update session";
		EXPECT_EQ(OtaUpdater::bootPartitionLabel(), OtaUpdater::runningPartitionLabel())
			<< "a refused upload stages nothing";
	}
}

TEST(OtaUpload, IsRefusedWhileACallIsRinging)
{
	AdminAuth::clearCredential();
	std::vector<std::string> sent;
	RequestsHandler handler("192.168.4.1", 5060,
		[&sent](const sockaddr_in&, std::shared_ptr<SipMessage> m) { sent.push_back(m->toString()); });
	otaBusyRegister(handler, "101", "192.168.4.11");
	otaBusyRegister(handler, "102", "192.168.4.12");
	otaBusyInvite(handler, "ob-ring");
	const auto call = handler.getSession("Call-ID: ob-ring");
	ASSERT_TRUE(call.has_value()) << "precondition: the call exists";
	ASSERT_EQ(call.value()->getState(), Session::State::Invited) << "precondition: 102 is ringing";

	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	expectOtaBusy(otaBusyUpload(port, "pd_session=" + a.cookie, a.csrf));
	EXPECT_TRUE(handler.getSession("Call-ID: ob-ring").has_value()) << "the refusal leaves the call alone";

	AdminAuth::clearCredential();
}

TEST(OtaUpload, IsRefusedWhileACallIsConnected)
{
	AdminAuth::clearCredential();
	std::vector<std::string> sent;
	RequestsHandler handler("192.168.4.1", 5060,
		[&sent](const sockaddr_in&, std::shared_ptr<SipMessage> m) { sent.push_back(m->toString()); });
	otaBusyRegister(handler, "101", "192.168.4.11");
	otaBusyRegister(handler, "102", "192.168.4.12");
	otaBusyInvite(handler, "ob-conn");
	const std::string relayed = otaBusyRelayedInvite(sent);
	ASSERT_FALSE(relayed.empty()) << "precondition: the INVITE reached 102";
	otaBusyAnswer(handler, relayed);
	const auto call = handler.getSession("Call-ID: ob-conn");
	ASSERT_TRUE(call.has_value()) << "precondition: the call exists";
	ASSERT_EQ(call.value()->getState(), Session::State::Connected) << "precondition: 102 answered";

	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	expectOtaBusy(otaBusyUpload(port, "pd_session=" + a.cookie, a.csrf));
	EXPECT_EQ(handler.getSession("Call-ID: ob-conn").value()->getState(), Session::State::Connected)
		<< "the refusal leaves the call alone";

	AdminAuth::clearCredential();
}

// The 911 goes to the host's loopback anchor posing as a real provider (the #652 seam, as in
// OtaReboot above); nothing leaves the process. The guard has no emergency special case: a 911
// leg is a session like any other, which is the property this pins for the anchor path.
TEST(OtaUpload, IsRefusedDuringAnEmergencyCall)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	handler.setAnchorPlacesRealCallsForTest(true);
	otaBusyRegister(handler, "101", "192.168.4.11");
	const std::string sdp = otaBusySdp("192.168.4.11");
	handler.handle(RequestsHandler::getMessageFromPool(
		"INVITE sip:911@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.4.11:5060;branch=z9hG4bKob911\r\n"
		"From: <sip:101@server>;tag=iob911\r\nTo: <sip:911@server>\r\n"
		"Call-ID: ob-911\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n"
		"Contact: <sip:101@192.168.4.11:5060>\r\nContent-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp,
		otaBusyAddr("192.168.4.11")));
	auto* loop = dynamic_cast<LoopbackAnchorClient*>(handler.anchorClientForTest());
	ASSERT_NE(loop, nullptr);
	ASSERT_EQ(loop->lastMakeCallDestination(), "911") << "precondition: the 911 session is up";
	ASSERT_TRUE(handler.hasLiveEmergencyCall()) << "precondition: the 911 session is live";

	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	expectOtaBusy(otaBusyUpload(port, "pd_session=" + a.cookie, a.csrf));
	EXPECT_TRUE(handler.hasLiveEmergencyCall()) << "the refusal leaves the 911 alone";

	AdminAuth::clearCredential();
}

// The positive control: two registered phones and no call is an idle line, and the upload gets
// past the guard to the host stub's 501. Without this the three tests above would also pass
// against a guard that refused everything.
TEST(OtaUpload, ProceedsWithRegisteredPhonesAndNoCall)
{
	AdminAuth::clearCredential();
	RequestsHandler handler("192.168.4.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	otaBusyRegister(handler, "101", "192.168.4.11");
	otaBusyRegister(handler, "102", "192.168.4.12");

	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	const std::string resp = otaBusyUpload(port, "pd_session=" + a.cookie, a.csrf);
	EXPECT_EQ(statusOf(resp), 501) << resp;
	EXPECT_NE(bodyOf(resp).find("OTA only available on device"), std::string::npos) << resp;

	AdminAuth::clearCredential();
}

// The gate answers first: a caller without a session, or without the CSRF token, learns nothing
// about the line. 401 and 403 are not 409.
TEST(OtaUpload, AnUnauthenticatedUploadDuringACallIsStillRefusedByTheGate)
{
	AdminAuth::clearCredential();
	std::vector<std::string> sent;
	RequestsHandler handler("192.168.4.1", 5060,
		[&sent](const sockaddr_in&, std::shared_ptr<SipMessage> m) { sent.push_back(m->toString()); });
	otaBusyRegister(handler, "101", "192.168.4.11");
	otaBusyRegister(handler, "102", "192.168.4.12");
	otaBusyInvite(handler, "ob-gate");
	ASSERT_TRUE(handler.getSession("Call-ID: ob-gate").has_value()) << "precondition: the call exists";

	HttpServer server("127.0.0.1", 0, nullptr);   // #540: OS-assigned port
	const int port = server.port();
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));
	AdminSession a = loginAndCompleteSetup(port);

	EXPECT_EQ(statusOf(otaBusyUpload(port, "", "")), 401);
	EXPECT_EQ(statusOf(otaBusyUpload(port, "pd_session=" + a.cookie, "")), 403);

	AdminAuth::clearCredential();
}

TEST(OtaUpdater, ProgressFlagTracksSessionLifecycle)
{
	EXPECT_FALSE(OtaUpdater::isUpdateInProgress());
	{
		OtaUpdater updater;
		EXPECT_TRUE(updater.begin(1024));
		EXPECT_TRUE(OtaUpdater::isUpdateInProgress());
		EXPECT_TRUE(updater.isInProgress());
		updater.abort();
		EXPECT_FALSE(OtaUpdater::isUpdateInProgress());
		EXPECT_FALSE(updater.isInProgress());
	}
	EXPECT_FALSE(OtaUpdater::isUpdateInProgress());

	{
		OtaUpdater updater;
		EXPECT_TRUE(updater.begin(2048));
		EXPECT_TRUE(OtaUpdater::isUpdateInProgress());
		EXPECT_TRUE(updater.end());
		EXPECT_FALSE(OtaUpdater::isUpdateInProgress());
	}
	EXPECT_FALSE(OtaUpdater::isUpdateInProgress());
}

// Issue #430: /api/status splits packetsDropped by reason for everyone, but the
// per-drop source addresses and bytes are a session-only view, like the roster
// (#207). The keep-alive fed here is the #430 suspect: "\r\n\r\n" from a phone.
TEST(DropProbeStatus, CountsArePublicRecentDropsNeedASession)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	sockaddr_in phone{};
	phone.sin_family = AF_INET;
	phone.sin_port = htons(5062);
	inet_pton(AF_INET, "192.168.9.181", &phone.sin_addr);
	// #430: a CR/LF-only datagram is a keep-alive, not a drop, so the malformed
	// packet here is real junk; the ping is fed too, to pin its public counter.
	const std::string junk = "junk";
	handler.handle(RequestsHandler::getMessageFromPool(junk, phone), junk);
	const std::string ping = "\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(ping, phone), ping);

	HttpServer server("127.0.0.1", 18135, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string anon = bodyOf(httpGetRaw(18135, "/api/status"));
	EXPECT_NE(anon.find("\"packetsDropped\":1,"), std::string::npos) << anon;
	EXPECT_NE(anon.find("\"droppedInvalid\":1,"), std::string::npos) << anon;
	EXPECT_NE(anon.find("\"droppedRate\":0,"), std::string::npos) << anon;
	EXPECT_NE(anon.find("\"keepalivesCrlf\":1,"), std::string::npos)
		<< "the keep-alive is counted, publicly, and not as a drop:\n" << anon;
	EXPECT_NE(anon.find("\"recentDrops\":[]"), std::string::npos)
		<< "drop sources must be withheld without a session:\n" << anon;
	EXPECT_EQ(anon.find("192.168.9.181"), std::string::npos) << anon;

	const std::string loginResp = httpPostRaw(18135, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200) << loginResp;
	const std::string cookie = cookieOf(loginResp, "pd_session");
	const std::string csrf   = csrfOf(loginResp);
	ASSERT_EQ(statusOf(httpPostRaw(18135, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);

	const std::string authed = bodyOf(httpGetRaw(18135, "/api/status", "pd_session=" + cookie));
	EXPECT_NE(authed.find("\"reason\":\"invalid\",\"src\":\"192.168.9.181:5062\",\"len\":4,\"head\":\"6a756e6b\"}"),
	          std::string::npos)
		<< "a session must see who sent the dropped packet and its first bytes:\n" << authed;

	AdminAuth::clearCredential();
}

// Issue #430 review: the per-drop "head" hex must be exactly 2 x headLen
// characters and properly terminated at every length -- 0 (no wire bytes), 1,
// and the full kHeadBytes (a longer datagram is clamped). Parsed as JSON, so a
// stray byte past the hex (an unterminated buffer) fails the parse or the
// length check rather than slipping through a substring find().
TEST(DropProbeStatus, HeadHexIsExactAtZeroOneAndFullLength)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	sockaddr_in src{};
	src.sin_family = AF_INET;
	src.sin_port = htons(5070);
	inet_pton(AF_INET, "192.168.9.77", &src.sin_addr);

	const std::string ping = "\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(ping, src));          // no raw bytes: headLen 0
	const std::string one = "x";
	handler.handle(RequestsHandler::getMessageFromPool(one, src), one);      // headLen 1
	const std::string longJunk = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
	handler.handle(RequestsHandler::getMessageFromPool(longJunk, src), longJunk);   // clamped to 16
	ASSERT_EQ(handler.getDroppedInvalid(), 3u);

	HttpServer server("127.0.0.1", 18136, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string loginResp = httpPostRaw(18136, "/api/admin/login", "username=admin&password=admin");
	ASSERT_EQ(statusOf(loginResp), 200) << loginResp;
	const std::string cookie = cookieOf(loginResp, "pd_session");
	const std::string csrf   = csrfOf(loginResp);
	ASSERT_EQ(statusOf(httpPostRaw(18136, "/api/admin/set-credential",
		"username=admin&password=realpassword123", "pd_session=" + cookie, csrf)), 200);

	const std::string body = bodyOf(httpGetRaw(18136, "/api/status", "pd_session=" + cookie));
	JsonReader::Value root;
	std::string err;
	ASSERT_TRUE(JsonReader::parse(body, root, err)) << err << "\n" << body;
	const auto& drops = root.arrayOr("recentDrops");
	ASSERT_EQ(drops.size(), 3u) << body;

	EXPECT_EQ(drops[0].stringOr("head", "?"), "");
	EXPECT_EQ(drops[0].intOr("len", -1), 0);
	EXPECT_EQ(drops[1].stringOr("head"), "78");
	EXPECT_EQ(drops[1].intOr("len", -1), 1);
	EXPECT_EQ(drops[2].stringOr("head"), "4142434445464748494a4b4c4d4e4f50");
	EXPECT_EQ(drops[2].intOr("len", -1), 26);
	for (const auto& d : drops)
	{
		EXPECT_EQ(d.stringOr("reason"), "invalid");
		EXPECT_EQ(d.stringOr("src"), "192.168.9.77:5070");
	}

	AdminAuth::clearCredential();
}

// Issue #539: live calls are the CURRENT version of the call log (#207 gated
// /api/cdr), so who is calling whom needs a session. The counts stay public:
// the dashboard shows them before login, and the #401 soak reads them.
TEST(CdrDisclosure, LiveCallsNeedASessionButTheirCountDoesNot)
{
	AdminAuth::clearCredential();

	RequestsHandler handler("192.168.9.1", 5060,
		[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
	sockaddr_in phone{};
	phone.sin_family = AF_INET;
	phone.sin_port = htons(5060);
	inet_pton(AF_INET, "192.168.9.50", &phone.sin_addr);
	const std::string reg =
		"REGISTER sip:server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.9.50:5060;branch=z9hG4bKr539\r\n"
		"From: <sip:539@server>;tag=r539\r\n"
		"To: <sip:539@server>\r\n"
		"Call-ID: reg-539\r\n"
		"CSeq: 1 REGISTER\r\n"
		"Contact: <sip:539@192.168.9.50:5060>;expires=3600\r\n"
		"Content-Length: 0\r\n\r\n";
	handler.handle(RequestsHandler::getMessageFromPool(reg, phone));
	const std::string sdp =
		"v=0\r\no=- 0 0 IN IP4 192.168.9.50\r\ns=-\r\nc=IN IP4 192.168.9.50\r\nt=0 0\r\n"
		"m=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
	const std::string invite =
		"INVITE sip:777@server SIP/2.0\r\n"
		"Via: SIP/2.0/UDP 192.168.9.50:5060;branch=z9hG4bKi539\r\n"
		"From: <sip:539@server>;tag=f539\r\n"
		"To: <sip:777@server>\r\n"
		"Call-ID: echo-539\r\n"
		"CSeq: 1 INVITE\r\n"
		"Max-Forwards: 70\r\n"
		"Contact: <sip:539@192.168.9.50:5060>\r\n"
		"Content-Type: application/sdp\r\n"
		"Content-Length: " + std::to_string(sdp.size()) + "\r\n\r\n" + sdp;
	handler.handle(RequestsHandler::getMessageFromPool(invite, phone));
	handler.forceNextTickForTest();   // /api/status reads the snapshot tick() publishes
	handler.tick();

	HttpServer server("127.0.0.1", 18082, nullptr);
	server.attachHandler(&handler);
	server.start();
	std::this_thread::sleep_for(std::chrono::milliseconds(50));

	const std::string body = bodyOf(httpGetRaw(18082, "/api/status"));
	EXPECT_NE(body.find("\"sessionCount\":1"), std::string::npos)
		<< "the echo call must be counted publicly:\n" << body;
	EXPECT_NE(body.find("\"oldestSessionSec\":"), std::string::npos) << body;
	EXPECT_NE(body.find("\"sessions\":[]"), std::string::npos)
		<< "who is on the call must be withheld without a session:\n" << body;
	EXPECT_EQ(body.find("\"caller\":"), std::string::npos) << body;
	EXPECT_NE(body.find("\"parkedCalls\":[]"), std::string::npos) << body;
	EXPECT_NE(body.find("\"parkedCount\":0"), std::string::npos) << body;

	const AdminSession a = loginAndCompleteSetup(18082);
	const std::string authed = bodyOf(httpGetRaw(18082, "/api/status", "pd_session=" + a.cookie));
	EXPECT_NE(authed.find("\"caller\":\"539\""), std::string::npos)
		<< "a logged-in operator still sees who is calling:\n" << authed;

	AdminAuth::clearCredential();
}
