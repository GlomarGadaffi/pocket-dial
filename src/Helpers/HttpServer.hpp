#ifndef HTTP_SERVER_HPP
#define HTTP_SERVER_HPP

#if defined(__linux__) || defined(ESP_PLATFORM)
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#elif defined _WIN32 || defined _WIN64
#include <WinSock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

#include <string>
#include <string_view>
#include <functional>
#include <atomic>
#include <mutex>
#include <thread>
#include <cstdint>

#if defined(ESP_PLATFORM)
#include "sdkconfig.h"     // CONFIG_SPIRAM: sizes the /api/status buffers below
#endif
// #410: /api/status output buffers, allocated once at construction. 24 KB
// covers a full small office (~15 KB, Globox's #410 inventory); with PSRAM,
// one per connection slot (3 x 24 KB = 72 KB, all in PSRAM). Without PSRAM
// they come from internal DRAM, so that profile gets 2 x 16 KB (32 KB): still
// fits an office-sized body, and a third concurrent poller gets a counted 503.
// Bigger bodies (32 ring groups of 32 members is ~96 KB) get a counted 500.
// ponytail: fixed buffers, not chunked streaming; stream if refusals show up.
#if defined(ESP_PLATFORM) && !(defined(CONFIG_SPIRAM) && CONFIG_SPIRAM)
#define PD_STATUS_BUF_BYTES_DEFAULT 16384
#define PD_STATUS_BUF_COUNT_DEFAULT 2
#else
#define PD_STATUS_BUF_BYTES_DEFAULT 24576
#define PD_STATUS_BUF_COUNT_DEFAULT 3   // one per connection slot: kMaxConcurrentConnections
#endif
#ifndef POCKETDIAL_HTTP_STATUS_BUF_BYTES
#define POCKETDIAL_HTTP_STATUS_BUF_BYTES PD_STATUS_BUF_BYTES_DEFAULT
#endif
#ifndef POCKETDIAL_HTTP_STATUS_BUF_COUNT
#define POCKETDIAL_HTTP_STATUS_BUF_COUNT PD_STATUS_BUF_COUNT_DEFAULT
#endif
#include "AdminAuth.hpp"   // AdminAuth::Role, used by requireAdmin()'s minRole param

// Forward declaration — the HttpServer queries the SIP engine via this
class RequestsHandler;

class HttpServer
{
public:
	// Stack for the per-connection handler thread. Deliberately NOT the
	// CONFIG_PTHREAD_TASK_STACK_SIZE_DEFAULT of 8192: that default is what
	// every std::thread in the firmware gets, and issue #366 measured the
	// board's largestFreeBlockInternal oscillating between 7924 and 9204
	// while total internal free sat flat at ~27.7 KB. Nothing was leaking --
	// a connection thread simply needs ONE contiguous block this big, and at
	// 8192 it sat right on top of the largest hole available, so requests
	// failed with "pthread: Failed to create task!" whenever the reading dipped
	// under. Halving it puts the requirement below the smallest largest-block
	// figure ever observed on .244, with room to spare.
	//
	// 4096 is supported by what actually runs on this thread: HttpServer has no
	// TLS at all (zero mbedtls/esp_tls references), declares no large stack
	// buffers, builds responses through heap-backed std::string/ostringstream,
	// and streams the multi-MB OTA/MoH uploads in chunks rather than buffering.
	// stackHwm_http_conn on /api/status reports the measured high-water mark so
	// this number stays evidence-backed rather than an estimate.
	//
	// It said 4096 was too little: POST /api/phones/remove on a phone in a parked call left
	// 232 bytes on .244 (2026-12-25), under the 512 the stack gate asks for. 4608 still
	// leaves 3 KB of that 7924 B block, and costs 512 B more for each of the few connections.
	static constexpr unsigned kHttpConnStackBytes = 4608;
	// Issue #405: the route that produced the stackHwm_http_conn minimum is
	// reported beside it as httpConnWorstRoute. Each connection thread keeps its
	// label in a buffer this big on its own stack (about 40 of its bytes).
	static constexpr size_t kRouteLabelBytes = 40;
	// Writes a route CLASS ("GET /api/status", "POST /api/coredump", "provisioning",
	// "other") into out[cap], NUL-terminated and truncated to fit. Never the raw
	// path: the label is served unauthenticated and a provisioning fetch carries a
	// phone's MAC. Public/static so it is host-testable on its own.
	static void routeLabel(std::string_view method, std::string_view path,
	                       char* out, size_t cap);
	// Issue #368: ceiling on simultaneously-running connection handler threads.
	//
	// Each handler costs a task stack + TCB + socket buffers out of INTERNAL
	// DRAM -- the same pool the W5500 driver allocates its DMA bounce buffer
	// from. Measured on .244 with the 8192-byte pthread default: 8 concurrent
	// requests drove minFreeHeapInternal to 7412 bytes, 12 produced
	// "spicommon_dma_setup_priv_buffer: Failed to allocate priv TX buffer" plus
	// dropped Ethernet frames, and 16 reached 624 bytes free. Unbounded, this
	// does not merely refuse dashboard requests -- it takes the network
	// interface down for the duration, which on a PBX means live call
	// signalling and audio.
	//
	// 3, down from 4 (#410, #328). A live connection holds a 4608 B stack, a TCB
	// and a TCP send queue of up to 5760 B (a send copies into heap pbufs) in
	// internal DRAM, and with four the .244 bench (the DRAM accounting image) read
	// minFreeHeapInternal at 4.5 KB under the dashboard load. The 4th concurrent
	// request now gets the 503 below. Tables sized from this (the per-source
	// counts, the connection slots, the read buffers) follow it.
	static constexpr int kMaxConcurrentConnections = 3;
	// Issue #529: those slots were cheap to hold. The only read timeout was
	// per recv() (5 s), and the buffered body loop runs BEFORE any auth check,
	// so one unauthenticated host could trickle a body a byte every few seconds
	// on every slot and keep the admin plane at 503 for hours. Two bounds:
	//  - one source address may hold at most kMaxConnectionsPerSource slots,
	//    so at least one is always left for everyone else;
	//  - everything read before dispatch (headers + buffered body) must arrive
	//    within kReadDeadlineMs of the accept, or the connection is dropped.
	// Authenticated streaming uploads (OTA, MoH) keep their own budgets: they
	// leave the buffered path after the auth check, before the body.
	static constexpr int kMaxConnectionsPerSource = kMaxConcurrentConnections - 1;
	static constexpr long kReadDeadlineMs = 10000;
	// Counted drops (#529), for /api/status.
	uint32_t readDeadlineDrops() const { return _readDeadlineDrops.load(std::memory_order_relaxed); }
	uint32_t perSourceRefusals() const { return _perSourceRefusals.load(std::memory_order_relaxed); }
	// #410: /api/status is formatted into one of kStatusBufCount fixed buffers
	// of kStatusBufBytes, allocated once in the constructor. A body that would
	// not fit is refused with a 500 (never truncated, never reallocated) and
	// counted here, as is a request that found no free buffer (503).
	static constexpr size_t kStatusBufBytes = POCKETDIAL_HTTP_STATUS_BUF_BYTES;
	static constexpr int kStatusBufCount = POCKETDIAL_HTTP_STATUS_BUF_COUNT;
	static_assert(kStatusBufCount >= 1 && kStatusBufCount <= kMaxConcurrentConnections, "#410");
	uint32_t statusRefusals() const { return _statusRefusals.load(std::memory_order_relaxed); }
	// #410/#328: a connection's recv buffer. One per connection slot, allocated once in
	// the constructor from PSRAM (psram::allocPreferPsram: internal RAM only when PSRAM
	// is full, counted in psram::internalFallbacks()), so a live connection holds its
	// task stack in internal DRAM and not a second 4 KB beside it. The stack stays
	// internal: the handlers write NVS. A build without PSRAM (esp32_constrained)
	// keeps a per-request heap buffer, as before: three reserved slots would hold 12 KB
	// of internal DRAM from boot instead of only while a request is in flight.
	static constexpr size_t kReadBufBytes = 4096;
#if defined(ESP_PLATFORM) && !(defined(CONFIG_SPIRAM) && CONFIG_SPIRAM)
	static constexpr bool kReadBufReserved = false;
#else
	static constexpr bool kReadBufReserved = true;
#endif
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (#529): a short deadline so a slow-client test runs in well
	// under a second instead of kReadDeadlineMs.
	void setReadDeadlineMsForTest(long ms) { _readDeadlineMs = ms; }
	// Handler threads still alive, so a test can wait for them before the
	// server (which they reference) is destroyed.
	int activeConnectionsForTest() const { return _activeConnections.load(std::memory_order_acquire); }
	// Test-only (#534 review, #616): make SO_RCVTIMEO and/or SO_SNDTIMEO sets
	// fail, so the "cannot bound this socket" paths can be driven deterministically.
	static void setFailSocketTimeoutsForTest(bool failRecv, bool failSend);
#endif

	HttpServer(const std::string& ip, int port, RequestsHandler* handler = nullptr);
	~HttpServer();

	void start();
	// The port this server listens on. Construct with port 0 and this reports
	// the one the OS assigned (issue #540).
	int port() const { return _port; }

	// Late-bind the live SIP registrar. The dashboard must be able to start
	// BEFORE the SIP stack exists — an unprovisioned device holds SIP dark
	// until an admin credential is committed *via this web UI*, so HttpServer
	// cannot wait for the handler (that ordering deadlocks onboarding on the
	// headless eth/wifi builds). All endpoints null-check, so until this is
	// called they serve empty datasets. Same idiom as SshServer::attachHandler.
	void attachHandler(RequestsHandler* h)
	{
		_handler.store(h, std::memory_order_release);
	}

	enum class ProvisioningPathType
	{
		Invalid = 0,
		Yealink,          // /config/<12 hex>.cfg
		Grandstream,      // /config/cfg<12 hex>.xml
		PolycomPhone,     // /config/<12 hex>-phone.cfg
		PolycomMaster,    // /config/000000000000.cfg
		CiscoSpaMac,      // /config/spa<12 hex>.cfg
		CiscoSpaModel,    // /config/spa<model>.cfg
		Snom              // /config/snom<12 hex>.xml, either case (Issue #826)
	};

	// Issue #35, #234: true iff `path` has a recognized phone auto-provisioning
	// shape: /config/<12 hex>.cfg (Yealink/default), /config/cfg<12 hex>.xml (Grandstream),
	// /config/<12 hex>-phone.cfg (Polycom per-phone), /config/000000000000.cfg (Polycom master),
	// /config/spa<12 hex>.cfg or /config/spa<model>.cfg (Cisco SPA), /config/snom<12 hex>.xml (snom).
	// Pure string-shape check; public/static so it's host-testable on its own.
	static bool isProvisioningConfigPath(std::string_view path);
	static ProvisioningPathType parseProvisioningPath(const std::string& path, std::string& outKey);

	// #410 phase 2: one byte range to be sent in place (see sendAllPieces()).
	// It IS struct iovec on POSIX and lwIP, so an array of them goes to
	// sendmsg() as is, with no second copy on the http_conn stack (#405).
#if defined _WIN32 || defined _WIN64
	struct SendPiece { void* iov_base; size_t iov_len; };   // iovec's shape; no sendmsg() on Winsock
#else
	using SendPiece = struct iovec;
#endif
	// After a (possibly short) write of `sent` bytes from v[first..n), skips
	// the ranges that went out whole and trims the one it stopped inside, in
	// place; returns the new `first` (== n once everything is out). Pure, so
	// the resume logic is testable at every split without a socket.
	static size_t consumeSent(SendPiece* v, size_t first, size_t n, size_t sent);

#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// Test-only (#410): serve one static page onto `sock` ON THE CALLING THREAD,
	// for a request carrying `cookieHeader`, so a test can count the page's heap
	// allocations with a per-thread AllocGuard (the real server answers on a
	// connection thread the guard cannot see). `page`: 0 = "/",
	// 9 = /setup/trunk. csrfForTest() does only the token derivation for the same
	// request, built the same way, so allocs(page) - allocs(token) is exactly
	// what serving the page costs on top of looking up its token.
	void servePageForTest(int sock, int page, const std::string& cookieHeader);
	std::string csrfForTest(const std::string& cookieHeader);
	// What the pre-#410 path put on the wire as a 200 text/html head for a body
	// of `len` bytes -- buildResponseHead() itself, so a test compares the
	// streamed page against the old head, not against a copy of it.
	static std::string legacyHtmlHeadForTest(size_t len);
	// #1044: the file-scope JSON string escapers, so a test can hold them to the old algorithm
	// for every byte value.
	static std::string jsonEscapeForTest(const std::string& s);
	static void jsonEscapeAppendForTest(std::string& out, const std::string& s);
	// #410 phase 2: sendResponseWithHeader() ON THE CALLING THREAD (it is
	// private), so a test can count its allocations with AllocGuard; and what
	// the pre-#410 path put on the wire for the same response --
	// buildResponseHead() + body -- to compare the two byte for byte.
	// #410 phase 3: GET /api/status ON THE CALLING THREAD, for AllocGuard; and a
	// smaller buffer capacity (<= kStatusBufBytes) so the refusal path is testable.
	void sendApiStatusForTest(int sock, bool authenticated) { sendApiStatus(sock, authenticated); }
	void setStatusCapForTest(size_t cap) { _statusCap = cap; }
	// #1033: mark every response buffer in use, or free, so a test can drive the 503.
	void setStatusBufsBusyForTest(bool busy) { for (auto& b : _statusBufBusy) b.store(busy, std::memory_order_release); }
	// #410 done-when 4 (route allocation gate): run one whole request ON THE
	// CALLING THREAD, and call `mark` once the request is read and parsed, just
	// before the route table. The gate counts route (dispatch + response)
	// allocations from there; request reading is done-when 2's business.
	void handleClientForTest(int sock) { handleClient(sock, _readBuf[0]); }
	// #410/#328: slot `slot`'s recv buffer; dropReadBufForTest() frees it and leaves
	// the slot null, so a test can drive the per-request heap fallback.
	const char* readBufForTest(int slot) const { return _readBuf[slot]; }
	void dropReadBufForTest(int slot);
	uint32_t busyRefusalsForTest() const { return _busyRefusals.load(std::memory_order_relaxed); }
	// #871: runs on each handler thread after its socket is closed and before
	// its slot is freed, so a test can hold threads in that window. Set before start().
	void setAfterCloseHookForTest(std::function<void()> f) { _afterCloseHookForTest = std::move(f); }
	std::function<void()> _afterCloseHookForTest;
	// #871: widen the accept loop's wait for a closed handler, so a test that
	// frees one on a timer is not at the mercy of a loaded host's scheduler.
	void setClosingWaitMsForTest(int ms) { _closingWaitMs.store(ms, std::memory_order_relaxed); }
	static void setDispatchMarkForTest(void (*mark)());
	void sendResponseForTest(int sock, int statusCode, std::string_view statusText,
	                   std::string_view contentType, std::string_view body,
	                   std::string_view extraHeader);
	static std::string legacyResponseForTest(int statusCode, const std::string& statusText,
	                   const std::string& contentType, const std::string& body,
	                   const std::string& extraHeader);
#endif

private:
	// Idempotent socket lifecycle, called only from this class's own thread
	// (the constructor, or acceptLoop() once running) — never from another
	// thread, so _listenSock needs no separate lock.
	bool openListenSocket();                    // no-op + true if already open
	void closeListenSocket();                   // no-op if already closed; used
	                                             // only by the destructor to unblock
	                                             // accept() during teardown.

	void acceptLoop();
	// readBuf: the connection slot's recv buffer (kReadBufBytes), or nullptr to take a
	// per-request heap buffer instead. routeOut (optional, kRouteLabelBytes) receives
	// the request's route label once it is parsed (#405).
	void handleClient(int clientSock, char* readBuf, char* routeOut = nullptr);
	// Issue #366: called on the connection thread once handleClient() has
	// returned, from the thread body rather than inside handleClient itself --
	// that function has many early returns and this way none of them can be
	// missed. `route` is the label handleClient() left (#405); it is stored with
	// the figure only when that figure is a new minimum. No-op on the host build
	// (no FreeRTOS).
	void recordConnStackHwm(const char* route);

	// HTTP request parsing
	//
	// #1048: the request line and the headers the server reads are views into the
	// text parseRequest() was given (the connection's read buffer, or the body
	// accumulator for a request that spans several reads). They are valid only
	// while that text is untouched, i.e. for the one request handleClient() is
	// serving, and nothing may keep one past it: whatever outlives the request
	// (a log line, a stored value) must be copied where it is stored. The body
	// stays a std::string: the form handlers take it by const reference and keep
	// slices of it.
	struct HttpRequest {
		std::string_view method;
		std::string_view path;
		std::string body;
		std::string_view origin;    // value of the Origin: header, if present
		std::string_view host;      // value of the Host: header, if present
		std::string_view cookie;    // value of the Cookie: header, if present
		std::string_view csrf;      // value of the X-CSRF: header, if present
		std::string_view userAgent; // value of the User-Agent: header, if present (Issue #234)
		bool linphone = false;      // X-Linphone-Provisioning: present: the app wants its settings file
		// Peer address, filled from getpeername() in handleClient(). Used only as
		// the brute-force accounting key for /api/admin/login, never for authz:
		// a source address is trivially spoofable on the shared link (see
		// docs/THREAT_MODEL.md), so it buys fairness between clients, not trust.
		// At most 15 characters, so it never leaves the string's own buffer.
		std::string clientIp;
	};
	HttpRequest parseRequest(std::string_view raw);

	// The single admission gate for every non-public endpoint. Replaces the
	// same-origin/auth block that used to be copy-pasted at each route — two
	// endpoints had already been missed that way (/api/configuring had no gate
	// at all; /api/pcap, /api/trace and /api/diagnostics/pcap had no same-origin
	// check despite serving raw SIP bytes including Authorization digests).
	//
	// Returns true if the handler may run. On false it has ALREADY written the
	// error response, so the caller must not write another.
	//
	// `needCsrf` should be true for every mutating request and false for reads;
	// the token is only checked when a session actually exists to bind it to.
	// `minRole` (issue #173) gates the THREE owner-only actions (factory reset,
	// config export WITH the encrypted secrets block, OTA upload) — pass
	// AdminAuth::Role::Owner for those three call sites only; every other call
	// site keeps the default (Sysop), unchanged. See AdminAuth::
	// sessionSatisfiesRole() for the no-owner-yet fallback this relies on.
	bool requireAdmin(int sock, const HttpRequest& req, bool needCsrf,
		AdminAuth::Role minRole = AdminAuth::Role::Sysop);
	// Answers "is this caller logged in?" WITHOUT answering the request, for
	// endpoints that serve everyone but disclose more to a session (#207).
	bool hasValidAdminSession(const HttpRequest& req) const;

	// Same-origin check only, for the pre-session endpoints (login, logout).
	// Same contract: on false the response has already been written.
	bool requireSameOrigin(int sock, const HttpRequest& req);

	// The pd_session cookie value, or "" if absent.
	// A view into req (see HttpRequest); empty when there is no such cookie.
	std::string_view sessionToken(const HttpRequest& req) const;

	// Response builders
	// string_view throughout (#410 phase 2): a literal status, content type or
	// error body no longer builds a std::string temporary at every call site,
	// and nothing here is copied -- see sendResponseWithHeader().
	// Views must outlive the call: pass temporaries straight in (they live to
	// the end of the statement), but NEVER store a view taken from one, e.g.
	// `std::string_view v = a + b; sendResponse(..., v);` dangles.
	void sendResponse(int sock, int statusCode, std::string_view statusText,
	                   std::string_view contentType, std::string_view body);
	// Same as sendResponse, but injects an extra raw header line (e.g.
	// "Set-Cookie: pd_session=...; HttpOnly; Path=/; SameSite=Strict"). The
	// extraHeader must NOT include the trailing CRLF.
	void sendResponseWithHeader(int sock, int statusCode, std::string_view statusText,
	                   std::string_view contentType, std::string_view body,
	                   std::string_view extraHeader);
#if !defined(ESP_PLATFORM) && !defined(ESP32) && !defined(ARDUINO)
	// The pre-#410 head as one std::string. Test-only now: every production
	// head goes through headPieces(); the tests compare against this.
	static std::string buildResponseHead(int statusCode, const std::string& statusText,
	                   const std::string& contentType, size_t contentLength,
	                   const std::string& extraHeader);
#endif
	static bool sendAllBytes(int sock, const char* ptr, size_t len);
	// #410 phase 2: the only two formatted numbers of a response head. Lives in
	// the caller's frame and must outlive the send.
	struct HeadNumbers
	{
		char status[24];   // "HTTP/1.1 %d "
		char length[44];   // "\r\nContent-Length: %zu\r\n"
	};
	// status, statusText, "Content-Type: ", type, length, kSecurityHeaders,
	// extra header, its CRLF, "Connection: close" -- headPieces() adds them in
	// that order and checks the count against this before returning.
	static constexpr size_t kHeadPieces = 9;
	// Every response's status line + headers (security headers included) as
	// in-place ranges: fills v[0..) -- at most kHeadPieces, never an empty one --
	// and returns how many; 0 only if formatting failed (then send nothing).
	// The single head builder for sendResponseWithHeader(), the streamed
	// /api/coredump download (#382) and the static pages (sendStaticHtml).
	static size_t headPieces(SendPiece* v, HeadNumbers& nums, int statusCode,
	                   std::string_view statusText, std::string_view contentType,
	                   size_t contentLength, std::string_view extraHeader);
	// #410 phase 2: writes v[0..n) back to back as one scatter-gather sendmsg()
	// on POSIX and lwIP, resuming after short writes via consumeSent(), which
	// trims `v` in place: no allocation, no copy of the ranges or the bytes.
	// False on a send error, like sendAllBytes().
	static bool sendAllPieces(int sock, SendPiece* v, size_t n);
	// #410: a static HTML page written straight from its flash-resident parts,
	// with the session's CSRF token substituted for the __PD_CSRF__ marker on the
	// way out. No copy of the page is ever made: a 200 head is formatted into a
	// small stack buffer (Content-Length computed up front), then each part is
	// sent in place and only the part holding the marker is split around it. The
	// marker is located per call by scanning the parts, never cached, so a page
	// edit that moves it cannot silently ship a literal marker and no token.
	static void sendStaticHtml(int sock, const char* const* parts, const size_t* sizes,
	                   size_t count, const std::string& token);
	void sendRedirect(int sock, const std::string& location);
	// Takes the request so the rendered page can carry this session's CSRF token.
	void sendHtml(int sock, const HttpRequest& req);
	// `authenticated` controls DISCLOSURE, not access: the endpoint always answers
	// (the dashboard needs it to render the login form) but withholds the
	// extension roster from an unauthenticated caller (#207).
	void sendApiStatus(int sock, bool authenticated);
	// Issue #184: GET /metrics — Prometheus text-exposition format over the same
	// thread-safe getters /api/status already reads. Intentionally ungated (the
	// full reasoning, including why a gated scrape endpoint would be a dead one,
	// is at sendApiMetrics's definition in the .cpp).
	void sendApiMetrics(int sock);
	// #410/#630: take a free /api/status output buffer (sets `busy`, which the
	// caller must clear once the send has finished), or nullptr if none is free.
	char* leaseStatusBuf(std::atomic<bool>*& busy);
	// #1033: one such buffer, held until this goes out of scope (after the send).
	struct StatusLease
	{
		StatusLease() = default;
		StatusLease(const StatusLease&) = delete;
		StatusLease& operator=(const StatusLease&) = delete;
		~StatusLease() { if (busy != nullptr) busy->store(false, std::memory_order_release); }
		std::atomic<bool>* busy = nullptr;
		char* buf = nullptr;
	};
	// Take a buffer for a response. False when none is free: the request has then been
	// answered with a counted 503, and the caller returns. A route that changes something
	// and echoes the result leases BEFORE the change, so a 503 always means "not done".
	bool leaseOrRefuse(int sock, StatusLease& lease);
	size_t statusCap() const { return _statusCap < kStatusBufBytes ? _statusCap : kStatusBufBytes; }
	// Send a JSON body written into a lease, or a counted 500 when it did not fit.
	void sendLeasedJson(int sock, bool full, std::string_view body);
	// SoftAP security (docs/THREAT_MODEL.md §6 / FEATURE_ROADMAP P0): report and
	// toggle WPA2 on the standalone AP, and show/rotate its passphrase. Turning
	// it on is a breaking change for already-associated phones, so it is an
	// explicit operator action rather than a default.
	void sendApiApSecurity(int sock);
	void sendApiApSecuritySet(int sock, const std::string& body);

	// SIP registrar admission mode + the Learn-mode adopted-extension roster.
	// Until these landed, RequestsHandler::setRegistrarMode() was called from unit
	// tests ONLY: digest authentication was fully implemented and fully unreachable
	// on a shipped device, because nothing in production ever wrote the persisted
	// mode. These endpoints (and the flash-time seed) are what make it operable.
	void sendApiRegistrar(int sock);
	void sendApiRegistrarSet(int sock, const std::string& body);
	void sendApiRegistrarDevice(int sock, const std::string& body);
	void sendApiRegistrarForgetLearned(int sock);
	// The body every registrar response shares, written into `lease`.
	void sendRegistrarState(int sock, RequestsHandler& handler, const StatusLease& lease);
	// Issue #826: SIP PnP mode (off/discover/provision) and the phones heard.
	void sendApiPnp(int sock);
	void sendApiPnpSet(int sock, const std::string& body);
	// Issue #826 part B: the zero-touch assignment window.
	void sendApiZeroTouch(int sock);
	void sendApiZeroTouchSet(int sock, const std::string& body);
	// "1001" -> 1001: 3 to (POCKETDIAL_MIN_PSTN_AOR_DIGITS - 1) digits, nothing
	// else. Pure; public for the host suite.
	static bool parseExtensionNumber(const std::string& s, uint32_t& out);
	void sendApiKill(int sock, const std::string& body);
	// Phase 2: read-only Call Detail Records (newest first). Ungated like /api/status.
	void sendApiCdr(int sock);
	// Issue #33: downloads the last POCKETDIAL_PCAP_RING_SIZE SIP signaling
	// packets as a .pcap. Session-gated by the caller in handleClient() (see the
	// dispatch entry) — unlike /api/cdr, this carries full message bytes
	// (Contact URIs, User-Agent, Authorization digests), not just call metadata.
	void sendApiPcap(int sock);
	// Issue #32: the same capture ring as JSON, for the dashboard's polling live
	// tracer. Session-gated by the caller, same as sendApiPcap.
	void sendApiTrace(int sock);
	// Issue #382: the panic handler's flash coredump (CoreDumpStore). Each is
	// reached only through requireAdmin(); the raw download is Owner-gated (with
	// #173's no-owner-yet fallback to sysop).
	void sendApiCoreDumpInfo(int sock);
	void sendApiCoreDump(int sock);
	void sendApiCoreDumpErase(int sock);

	// Issue #35, #234: Serves phone auto-provisioning config for supported vendors.
	void sendProvisioningResponse(int sock, const HttpRequest& req);
	// Phase 2: set per-extension Do Not Disturb. Mutating (same-origin + auth gated).
	void sendApiDnd(int sock, const std::string& body);
	// Issue #246: set per-extension voicemail-enabled, same shape and gate as
	// sendApiDnd (unlike DND, this one is NVS-persisted — see RequestsHandler::setVoicemail).
	void sendApiVoicemail(int sock, const std::string& body);
	// Class A sweep: set per-extension call forwarding (always/busy/noanswer) and
	// configure ring/hunt groups. Mutating (same-origin + auth gated), mirroring DND.
	void sendApiForward(int sock, const std::string& body);

	// The phones page (docs/plans/2026-12-24-easy-ui.md).
	// Both are off handleClient's own frame, which the config import runs on top of.
	bool answerConnectionCheck(int sock, const HttpRequest& req);   // true: answered
	bool routePhones(int sock, const HttpRequest& req);             // true: one of the routes below
	void sendApiPhones(int sock);
	void sendApiPhonePut(int sock, const std::string& body);
	void sendApiPhoneRemove(int sock, const std::string& body);
	void sendApiPhonePassword(int sock, const std::string& body);
	void sendApiPhoneOutside(int sock, const std::string& body);
	void sendApiPhoneRing(int sock, const std::string& body);
	void sendApiPhoneRingStatus(int sock);
	void sendApiPhoneCode(int sock, const std::string& body);
	void sendSetupLink(int sock, const HttpRequest& req);   // GET /p/<token>[.xml]: the token is the credential
	// The `extension` parameter, once it can be a phone; otherwise answers 400 and returns empty.
	std::string phoneParam(int sock, const std::string& body, bool adding);
	RequestsHandler* phoneSystem(int sock);
	std::string ownAddress() const;    // what a phone on the network reaches this box by
	std::string ownHttpHost() const;   // the same, with the port when it is not 80
	void sendApiGroup(int sock, const std::string& body);
	// Issue #69: upsert/delete one dial-plan rule. Same gate and same shape as
	// sendApiGroup — validation lives in RequestsHandler::setDialRule; this only
	// rejects the parameter-level mistakes it can name precisely (missing pattern,
	// bad action) so the operator gets a 400 instead of a silent server-side drop.
	void sendApiDialPlan(int sock, const std::string& body);
	// Telephony-API credential slots (ported from drawbridge). GET lists all
	// kSlots display-safe views (secrets masked); PUT sets one slot's fields
	// (an empty secret means "keep existing" -- TelephonyApiConfig::setSlot's
	// keepSecret contract); activate marks a slot as the boot-time provider
	// source. Same same-origin+auth gate as the other mutating PBX endpoints
	// above (POST for activate since it has no body to speak of, mirroring
	// sendApiKill's shape).
	void sendApiTelephonyConfigList(int sock);
	void sendApiTelephonyConfigSet(int sock, size_t slotIdx, const std::string& body, uint8_t role);
	void sendApiTelephonyConfigActivate(int sock, size_t slotIdx, const std::string& body, uint8_t role);
	void sendApiTelephonyConfigTest(int sock, size_t slotIdx);
	void sendApiTelephonyConfigDelete(int sock, size_t slotIdx);
	// DID -> extension inbound routing (new). GET lists all configured
	// mappings; PUT adds/updates one (extension validated against the same
	// dial-token charset + reserved-virtual-extension set sendApiDialPlan/
	// PbxFeatureConfig already enforce, not a new rule); DELETE removes one
	// (idempotent, per DidMapping::removeMapping's contract).
	void sendApiDidMappingList(int sock);
	// Issue #166 (Kari's Law): who gets alerted when 911 is dialed.
	void sendApiE911Get(int sock);
	void sendApiE911Set(int sock, const std::string& body);
	void sendApiSbcModeGet(int sock);
	void sendApiSbcModeSet(int sock, const std::string& body, uint8_t role);
	// Issue #800: multicast paging (997). Defined only when POCKETDIAL_MULTICAST_PAGING.
	void sendApiMulticastPagingGet(int sock);
	void sendApiMulticastPagingSet(int sock, const std::string& body);
	void sendApiDidMappingSet(int sock, const std::string& body);
	void sendApiDidMappingDelete(int sock, const std::string& body);
	void sendApiWifiScan(int sock);
	void sendApiWifiConnect(int sock, const std::string& body);
	void sendApiWifiModeAp(int sock);
	void sendApiConfiguring(int sock);
	void sendApiFactoryReset(int sock, const std::string& body);
	void send404(int sock);

	// --- Admin auth endpoints (PIN-gated session layer; see AdminAuth.hpp) ---
	void sendApiAdminStatus(int sock, const HttpRequest& req);
	void sendApiAdminSetCredential(int sock, const HttpRequest& req);
	// Issue #173: bootstrap/replace the OWNER principal. Dispatched with
	// requireAdmin(..., minRole=Owner) — which, via sessionSatisfiesRole()'s
	// no-owner-yet fallback, lets a sysop session bootstrap the FIRST owner
	// account but requires an existing owner to replace one.
	void sendApiAdminSetOwnerCredential(int sock, const HttpRequest& req);
	void sendApiAdminLogin(int sock, const HttpRequest& req);
	void sendApiAdminLogout(int sock, const HttpRequest& req);

	// --- Config export/import (issue #186) ---
	// GET/POST /api/config/export. `withSecrets`/`password` select the
	// password-gated "secretsEnc" block; the dispatch site in handleClient()
	// decides withSecrets from whether a `password` form field was sent (POST
	// only — the plain GET never carries one) and requires Owner only on the
	// withSecrets path (see requireAdmin's minRole).
	void sendApiConfigExport(int sock, bool withSecrets, const std::string& password);
	// POST /api/config/import. Body is form-encoded: blob=<url-encoded JSON
	// export>&password=<optional>&confirm=REPLACE. Sysop-level (default
	// minRole) with its own confirm-before-overwrite interlock, per #173's
	// "sysop gets add/change with a confirm-before-overwrite interlock" —
	// restoring secrets is not one of the three owner-only ACTIONS #173 names.
	void sendApiConfigImport(int sock, const std::string& body);

	// Music-on-hold panel (PBX settings). Status reports the BUILD capability and
	// the runtime state separately, so a client can tell "no card on this board"
	// from "no clip uploaded yet". Preview rings an extension and streams the clip
	// to it, which is how an operator checks a clip without parking a real call.
	void sendApiSyslogStatus(int sock);
	void sendApiSyslogSet(int sock, const std::string& body);

	// Issue #159 (SMTP client): GET never echoes the stored secret/private
	// key -- only hasPassword/hasGsaKey booleans (see EmailConfigStore.hpp's
	// top comment and EmailHttp_test.cpp's "never echoes secrets, even
	// authenticated" case). POST's `pass`/`gsaKey` form fields keep the
	// existing stored value when submitted empty. Test sends synchronously
	// through SmtpClient::sendAndWait() (the same bounded single-worker
	// queue a real voicemail-to-email send would use) and reports the
	// structured result inline -- this IS the "Send test message" button and
	// the `email test <addr>` terminal command's only backend.
	void sendApiEmailConfig(int sock);
	void sendApiEmailConfigSet(int sock, const std::string& body);
	void sendApiEmailTest(int sock, const std::string& body);

	// Issue #164: the ITSP trunk's configuration surface. The GET reports
	// `hasPassword` and never the password itself -- see TrunkConfigStore.hpp.
	void sendApiTrunkConfig(int sock);
	void sendApiTrunkConfigSet(int sock, const std::string& body);
	// GET /setup/email: 302 to the dashboard's own email page.
	void sendEmailSetupRedirect(int sock);

	// Issue #164: the standalone /setup/trunk admin page (PD_HTML_9). Ungated like
	// sendHtml(): the shell alone discloses nothing, only the DATA endpoints are
	// session-gated (docs/THREAT_MODEL.md §4 E-2).
	void sendTrunkSetupHtml(int sock, const HttpRequest& req);

	void sendApiMohStatus(int sock);
	void sendApiMohPreview(int sock, const std::string& body);
	void sendApiMohPreviewStop(int sock);

	// Streams an uploaded music-on-hold clip to /sdcard/moh.wav and reloads it.
	// Takes the same streaming treatment as the OTA image and for the same reason:
	// ~800 KB of audio must not go through the 16 KB buffered path. Writes to a
	// temporary name and renames on success, so a failed upload cannot leave a
	// half-written file that looks valid enough to loop a fragment. Replies 501 on
	// a build with no card. Admin + CSRF gated at the dispatch site.
	void handleMohUpload(int sock, const std::string& alreadyRead,
	                     size_t bodyStart, size_t contentLength);

	// --- OTA firmware-update endpoints (see OtaUpdater.hpp + docs/OTA.md) ---
	// Streams the request body straight into the inactive OTA slot. This MUST
	// bypass the 16 KB buffered path in handleClient(); see handleOtaUpload().
	// On host this is a stub that drains the body and replies 501.
	// `headerBytesRead` is the already-recv'd buffer (request line + headers and
	// possibly the first body bytes); `contentLength` is the parsed body size.
	void handleOtaUpload(int sock, const std::string& alreadyRead,
	                     size_t bodyStart, size_t contentLength);
	// Read-only JSON: running / boot / next partition, pending flag, last error.
	void sendApiOtaStatus(int sock);
	// Reboots into a staged image (device) or simulates it (host).
	void sendApiOtaReboot(int sock, const std::string& body);
	// #985: POST /api/media-tx nodelay=0|1, the experimental TCP_NODELAY A/B switch.
	void sendApiMediaTx(int sock, const std::string& body);
#if defined(POCKETDIAL_ANCHOR_BENCH_PROBE) && defined(ESP_PLATFORM)
	// #384 H1: GET/POST /api/bench/fault, the bench probe image only (docs/BENCH_PROBE.md).
	void sendApiBenchFault(int sock, const HttpRequest& req);
#endif

	// Streaming helper for the OTA upload: drains exactly `contentLength` bytes
	// from `sock`, feeding `chunkSink(ptr, len)` for each chunk. `prefix`/
	// `prefixLen` are body bytes already present in the initial header recv.
	// Returns true iff the full body was consumed. Used so the same draining
	// logic backs both the device write path and the host discard path.
	bool streamBody(int sock, const char* prefix, size_t prefixLen,
	                size_t contentLength,
	                const std::function<bool(const uint8_t*, size_t)>& chunkSink);

	// Returns true if the request has no Origin header (direct browser nav / curl)
	// or if the Origin host matches the Host header (same-origin). Blocks CSRF from
	// third-party pages on the same AP.
	bool isSameOrigin(const HttpRequest& req) const;

	// Extract the value of a named cookie (e.g. "pd_session") from the request's
	// Cookie header, or "" if absent.
	static std::string_view cookieValue(const HttpRequest& req, std::string_view name);

	// True iff the request carries a valid (live) pd_session cookie. Used to gate
	// the state-changing endpoints once a PIN has been provisioned.
	bool isAuthed(const HttpRequest& req) const;

	// Close a client socket portably
	void closeSocket(int sock);

	std::string _ip;
	int _port;
	int _listenSock;
	// Written by attachHandler() from the SIP task once the registrar exists;
	// read by the HTTP accept/worker threads. nullptr until then.
	std::atomic<RequestsHandler*> _handler;
	std::atomic<bool> _running;
	std::thread _acceptThread;

	// Issue #366: smallest free-stack figure any connection thread has reported
	// on its way out, in bytes; -1 until one has finished. Tracked as a minimum
	// rather than a last-value because the interesting case is the deepest
	// request the board has ever served, not the most recent one.
	std::atomic<long> _httpConnStackHwmBytes{-1};
	// Issue #405: the route that set that minimum. Guarded with the figure by
	// _httpConnWorstMutex so a reader never sees one connection's number with
	// another's route. Empty until a connection has finished.
	std::mutex _httpConnWorstMutex;
	char _httpConnWorstRoute[kRouteLabelBytes] = {0};
	// Issue #368: handler threads currently alive. Claimed by acceptLoop() before
	// the thread is created and released by the thread itself on exit, so a burst
	// arriving faster than threads can start cannot overshoot the cap.
	std::atomic<int> _activeConnections{0};
	// Issue #529: live connections per source address. Fixed size -- at most
	// kMaxConcurrentConnections distinct sources can be live at once -- so it
	// never allocates. The accept thread claims, the handler thread releases.
	struct SourceSlot { uint32_t addr = 0; int count = 0; };
	SourceSlot _sources[kMaxConcurrentConnections]{};
	std::mutex _sourcesMutex;
	bool claimSource(uint32_t addr);     // false: that source is at its cap
	void releaseSource(uint32_t addr);
	void releaseSourceLocked(uint32_t addr);   // _sourcesMutex held
	// #871: the connection each handler thread serves. closeSocket() on it
	// releases the source's share BEFORE the client can read EOF, and marks
	// the thread closing. The global slot stays held until the thread exits
	// (#368's thread bound, #540's destructor wait); the accept loop waits up
	// to kClosingWaitMs for a closing thread instead of refusing the same
	// client's next request with 503.
	struct ConnSlot { int sock = -1; uint32_t addr = 0; bool closing = false; };
	ConnSlot _conns[kMaxConcurrentConnections]{};
	std::atomic<int> _closingConnections{0};
	static constexpr int kClosingWaitMs = 50;
	std::atomic<int> _closingWaitMs{kClosingWaitMs};   // host tests may widen it (below)
	int  claimConnSlot(int sock, uint32_t addr);   // -1: none free (not reached under the cap)
	void finishConnSlot(int idx);                  // releases the source if no close did
	std::atomic<uint32_t> _busyRefusals{0};
	std::atomic<uint32_t> _readDeadlineDrops{0};
	std::atomic<uint32_t> _perSourceRefusals{0};
	// #410: /api/status output buffers, one per connection slot (see kStatusBufBytes).
	char* _statusBuf[kStatusBufCount]{};
	std::atomic<bool> _statusBufBusy[kStatusBufCount]{};
	std::atomic<uint32_t> _statusRefusals{0};
	size_t _statusCap = kStatusBufBytes;
	// #410/#328: slot i's recv buffer, owned by the handler thread that holds _conns[i]
	// (claimConnSlot() to finishConnSlot()). Null: no reserved buffer (see kReadBufReserved).
	char* _readBuf[kMaxConcurrentConnections]{};
	long _readDeadlineMs = kReadDeadlineMs;

	// Track server uptime
	uint64_t _startTime;
	uint64_t currentTimeMs() const;
};

#endif
