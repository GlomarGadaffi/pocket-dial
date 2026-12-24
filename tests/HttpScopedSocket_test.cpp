// HttpScopedSocket_test.cpp -- D-5: the connection thread closes the client
// socket after HttpServer::handleClient() returns, whatever path it returned by.
// The proof is EOF or a reset: a leaked descriptor leaves the client waiting for its
// receive timeout, which sendRaw() reports as a failure.

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>

#include "HttpServer.hpp"

#if defined(_WIN32) || defined(_WIN64)
#include <WinSock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{
	void closeFd(int s)
	{
#if defined(_WIN32) || defined(_WIN64)
		::closesocket(static_cast<SOCKET>(s));
#else
		::close(s);
#endif
	}

	int connectLoopback(int port)
	{
		const int s = static_cast<int>(::socket(AF_INET, SOCK_STREAM, 0));
		if (s < 0) return -1;
		sockaddr_in dst{};
		dst.sin_family = AF_INET;
		dst.sin_port = htons(static_cast<uint16_t>(port));
		::inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr);
		if (::connect(s, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) != 0)
		{
			closeFd(s);
			return -1;
		}
#if defined(_WIN32) || defined(_WIN64)
		DWORD ms = 3000;
		::setsockopt(static_cast<SOCKET>(s), SOL_SOCKET, SO_RCVTIMEO,
			reinterpret_cast<const char*>(&ms), sizeof(ms));
#else
		timeval tv{};
		tv.tv_sec = 3;
		::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
		return s;
	}

	std::string sendRaw(int port, const std::string& raw)
	{
		const int s = connectLoopback(port);
		if (s < 0) return "connect failed";
		if (!raw.empty())
		{
#if defined(_WIN32) || defined(_WIN64)
			::send(static_cast<SOCKET>(s), raw.data(), static_cast<int>(raw.size()), 0);
#else
			::send(s, raw.data(), raw.size(), MSG_NOSIGNAL);
#endif
		}
		else
		{
			::shutdown(s, 1);   // SHUT_WR / SD_SEND: the server reads 0 bytes, then must close
		}
		std::string got;
		char buf[2048];
		for (;;)
		{
#if defined(_WIN32) || defined(_WIN64)
			int n = ::recv(static_cast<SOCKET>(s), buf, sizeof(buf), 0);
#else
			ssize_t n = ::recv(s, buf, sizeof(buf), 0);
#endif
			// A reset is a close too: closing with request bytes unread sends RST.
#if defined(_WIN32) || defined(_WIN64)
			EXPECT_TRUE(n >= 0 || ::WSAGetLastError() == WSAECONNRESET) << "the server never closed this connection";
#else
			EXPECT_TRUE(n >= 0 || errno == ECONNRESET) << "the server never closed this connection";
#endif
			if (n <= 0) break;
			got.append(buf, static_cast<size_t>(n));
		}
		closeFd(s);
		return got;
	}

	bool waitZeroActive(const HttpServer& server)
	{
		for (int i = 0; i < 400; ++i)
		{
			if (server.activeConnectionsForTest() == 0) return true;
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
		}
		return false;
	}
}

TEST(HttpScopedSocket, EarlyExitsAndRejectedRequestsCloseCleanly)
{
	HttpServer server("127.0.0.1", 0, nullptr);
	server.setReadDeadlineMsForTest(3000);
	server.start();
	const int port = server.port();

	// Exercise every early-exit / rejected class 6 times (30 requests total):
	// empty disconnect, unauth GET (401), cross-origin POST (403),
	// zero-length streaming MoH upload (411? auth runs first -> 401), and >16 KB body (413).
	for (int round = 0; round < 6; ++round)
	{
		// 1. Empty read disconnect
		sendRaw(port, "");

		// 2. Unauthenticated gated GET
		const std::string r401 = sendRaw(port,
			"GET /api/moh HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
		EXPECT_EQ(r401.rfind("HTTP/1.1 401", 0), 0u) << r401.substr(0, 120);

		// 3. Cross-origin POST
		const std::string r403 = sendRaw(port,
			"POST /api/kill HTTP/1.1\r\nHost: 127.0.0.1\r\n"
			"Origin: http://evil.local\r\nContent-Length: 0\r\n\r\n");
		EXPECT_EQ(r403.rfind("HTTP/1.1 403", 0), 0u) << r403.substr(0, 120);

		// 4. Streaming upload early exit (rejected at auth gate)
		const std::string rOta = sendRaw(port,
			"POST /api/moh/upload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
			"Content-Length: 0\r\n\r\n");
		EXPECT_EQ(rOta.rfind("HTTP/1.1 401", 0), 0u) << rOta.substr(0, 120);

		// 5. Oversized Content-Length (413 early return)
		const std::string r413 = sendRaw(port,
			"POST /api/wifi/connect HTTP/1.1\r\nHost: 127.0.0.1\r\n"
			"Content-Length: 20000\r\n\r\n");
		EXPECT_EQ(r413.rfind("HTTP/1.1 413", 0), 0u) << r413.substr(0, 120);

		ASSERT_TRUE(waitZeroActive(server)) << "round " << round;
	}

	const std::string ok = sendRaw(port,
		"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
	EXPECT_EQ(ok.rfind("HTTP/1.1 200", 0), 0u) << ok.substr(0, 200);
	EXPECT_TRUE(waitZeroActive(server));
}
