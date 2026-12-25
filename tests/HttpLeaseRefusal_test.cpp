// HttpLeaseRefusal_test.cpp -- issue #1033: the routes that answer from a fixed
// response buffer, when no buffer is free.
//
// Three registrar routes change something and echo the roster. They take the buffer
// BEFORE the change, so a 503 means nothing was done: an operator told "no" must not
// find the registrar switched to secure mode, or a phone forgotten.

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <thread>

#include "AdminAuth.hpp"
#include "HttpServer.hpp"
#include "RequestsHandler.hpp"

#if !defined(_WIN32) && !defined(_WIN64)   // socketpair(): POSIX host only

#include <sys/socket.h>
#include <unistd.h>

namespace
{
	class HttpLeaseRefusal : public ::testing::Test
	{
	protected:
		void SetUp() override
		{
			_handler = std::make_unique<RequestsHandler>("10.0.0.1", 5060,
				[](const sockaddr_in&, std::shared_ptr<SipMessage>) {});
			_server.attachHandler(_handler.get());
			AdminAuth::clearCredential();
			ASSERT_TRUE(AdminAuth::setLoginCredential("admin", "leasepassword123"));
			const std::string token = AdminAuth::createSession(AdminAuth::Role::Owner);
			_auth = "Cookie: pd_session=" + token + "\r\nX-CSRF: " + AdminAuth::sessionCsrf(token) + "\r\n";
		}
		void TearDown() override { AdminAuth::clearCredential(); }

		// Serves one request on this thread and returns the whole response.
		std::string serve(const std::string& method, const std::string& path, const std::string& body = "")
		{
			const std::string req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n"
				"Origin: http://127.0.0.1\r\n" + _auth +
				"Content-Type: application/x-www-form-urlencoded\r\n"
				"Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
			int sv[2];
			if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { ADD_FAILURE() << "socketpair"; return ""; }
			EXPECT_EQ(::send(sv[1], req.data(), req.size(), MSG_NOSIGNAL), static_cast<ssize_t>(req.size()));
			::shutdown(sv[1], SHUT_WR);
			std::string got;
			std::thread reader([&] {
				char buf[4096];
				for (ssize_t n; (n = ::recv(sv[1], buf, sizeof(buf), 0)) > 0;) got.append(buf, static_cast<size_t>(n));
			});
			_server.handleClientForTest(sv[0]);   // closes sv[0] itself
			reader.join();
			::close(sv[1]);
			return got;
		}
		static std::string statusLine(const std::string& resp) { return resp.substr(0, resp.find("\r\n")); }

		std::unique_ptr<RequestsHandler> _handler;
		HttpServer _server{"127.0.0.1", 28414, nullptr};   // never start()ed
		std::string _auth;
	};
}

TEST_F(HttpLeaseRefusal, ARegistrarChangeThatGets503ChangedNothing)
{
	const std::string mac = "0200000000b1";
	_handler->adoptDeviceForTest(mac, "1001");
	const struct { const char* path; std::string body; } changes[] = {
		{"/api/registrar", "mode=secure&confirm=LOCKOUT"},
		{"/api/registrar/device", "action=forget&target=" + mac},
		{"/api/registrar/forget-learned", ""},
	};

	_server.setStatusBufsBusyForTest(true);
	uint32_t refusals = _server.statusRefusals();
	for (const auto& c : changes)
	{
		EXPECT_EQ(statusLine(serve("POST", c.path, c.body)), "HTTP/1.1 503 Service Unavailable") << c.path;
		EXPECT_EQ(_server.statusRefusals(), ++refusals) << c.path;
		EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Learn) << c.path;
		EXPECT_EQ(_handler->getAdoptedDevices().size(), 1u) << c.path;
	}

	// The same requests with a buffer free: each one takes effect, and gives it back.
	_server.setStatusBufsBusyForTest(false);
	const std::string secured = serve("POST", changes[0].path, changes[0].body);
	EXPECT_EQ(statusLine(secured), "HTTP/1.1 200 OK") << secured;
	EXPECT_EQ(_handler->getRegistrarMode(), RequestsHandler::RegistrarMode::Secure);
	EXPECT_EQ(statusLine(serve("POST", changes[1].path, changes[1].body)), "HTTP/1.1 200 OK");
	EXPECT_TRUE(_handler->getAdoptedDevices().empty());
	for (int i = 0; i < HttpServer::kStatusBufCount + 1; ++i)
	{
		EXPECT_EQ(statusLine(serve("GET", "/api/registrar")), "HTTP/1.1 200 OK") << "a lease was not returned, round " << i;
	}
	EXPECT_EQ(_server.statusRefusals(), refusals);
}

#endif
