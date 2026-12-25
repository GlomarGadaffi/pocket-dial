// DashboardA11yText_test.cpp -- #642 (dashboard review #10). Wi-Fi scan rows were
// click-only <div>s, and .msg lines were not live regions. The page's JS is not
// host-executable; this pins the text.

#include <gtest/gtest.h>

#include <string>

#include "index_html.h"

static std::string page()
{
	std::string p;
	for (const auto& part : CGA_INDEX_HTML_PARTS) p.append(part.data, part.size);
	return p;
}

static std::string fnBody(const std::string& p, const char* sig)
{
	const size_t fn = p.find(sig);
	if (fn == std::string::npos) return "";
	return p.substr(fn, p.find("\n}\n", fn) - fn);
}

TEST(DashboardA11yText, WifiScanRowsAreButtons)
{
	const std::string body = fnBody(page(), "function renderWifi(nets){");
	ASSERT_FALSE(body.empty());
	// positive control: the row is still built here
	ASSERT_NE(body.find("row.className=\"wifi-net\""), std::string::npos);
	EXPECT_EQ(body.find("createElement(\"div\");row.className=\"wifi-net\""), std::string::npos)
		<< "Wi-Fi rows are click-only divs again";
	EXPECT_NE(body.find("createElement(\"button\");row.type=\"button\""), std::string::npos);
}

TEST(DashboardA11yText, MessagesAreLiveRegions)
{
	const std::string p = page();
	const std::string body = fnBody(p, "function setMsg(id,txt,cls){");
	ASSERT_FALSE(body.empty());
	EXPECT_NE(body.find("setAttribute(\"role\",cls===\"err\"?\"alert\":\"status\")"), std::string::npos)
		<< "setMsg does not mark errors role=alert / others role=status";
	EXPECT_NE(p.find("querySelectorAll(\".msg[id]\").forEach(function(e){e.setAttribute(\"role\",\"status\");})"),
		std::string::npos) << ".msg regions are not role=status before their first message";
}

// A button that erases or restarts takes two separate presses. A held Enter key or a double click is
// one press, and a button left half pressed must not carry over to the next phone's page.
TEST(DashboardA11yText, TwoPressesMeansTwo)
{
	const std::string p = page();
	const size_t at = p.find("ui.arm=(b,label,onExec)=>{");
	ASSERT_NE(at, std::string::npos);
	const std::string arm = p.substr(at, p.find("},20000);};", at) - at);
	EXPECT_NE(arm.find("Date.now()-b._armAt<500)return;"), std::string::npos) << arm;
	EXPECT_NE(p.find("e.repeat&&e.key===\"Enter\"&&e.target.closest(\"button\"))e.preventDefault()"), std::string::npos)
		<< "holding Enter goes straight through the question";
	const size_t nav = p.find("nav.show=(name,focus,replace)=>{");
	ASSERT_NE(nav, std::string::npos);
	EXPECT_NE(p.substr(nav, 900).find("ui.disarm(armCur)"), std::string::npos)
		<< "a half-pressed Remove carries over to another phone";
}

// Both actions can leave a phone that still looks fine but cannot dial, so the page says so first.
TEST(DashboardA11yText, RemovingAPhoneOrChangingItsPasswordNames911)
{
	const std::string p = page();
	EXPECT_NE(p.find("A phone you remove can\xE2\x80\x99t call anyone, 911 included, until you set it up again."), std::string::npos);
	EXPECT_NE(p.find("Until you do, it may not be able to call anyone, 911 included."), std::string::npos);
}
