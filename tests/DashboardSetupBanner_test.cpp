// DashboardSetupBanner_test.cpp -- #644 (dashboard review #8). While needsSetup
// is true, SIP is held off (esp_main.cpp's provisioning gate), but the page said
// nothing outside the admin modal, and fetchAdminStatus() dropped every error in
// an empty catch. The page's JS is not host-executable; this pins the text.

#include <gtest/gtest.h>

#include <string>

#include "index_html.h"

TEST(DashboardSetupBanner, NeedsSetupShowsABannerAndStatusErrorsAreShown)
{
	std::string p;
	for (const auto& part : CGA_INDEX_HTML_PARTS) p.append(part.data, part.size);

	EXPECT_NE(p.find("<div class=\"e911\" id=\"setup-banner\" role=\"alert\""), std::string::npos)
		<< "no setup banner element";

	const size_t fn = p.find("function fetchAdminStatus(){");
	ASSERT_NE(fn, std::string::npos);
	const std::string body = p.substr(fn, p.find("\n}\n", fn) - fn);

	// positive control: this is the function that reads needsSetup
	ASSERT_NE(body.find("adminState.needsSetup=!!d.needsSetup"), std::string::npos);
	EXPECT_EQ(body.find(".catch(function(){})"), std::string::npos)
		<< "fetchAdminStatus swallows its errors again";
	EXPECT_NE(body.find("setupBanner(adminState.needsSetup?"), std::string::npos)
		<< "needsSetup does not drive the banner";
	EXPECT_NE(body.find("Phones can’t connect until you choose a password."), std::string::npos);
	EXPECT_NE(body.find("Could not read admin status: "), std::string::npos);
}

namespace
{
	std::string page()
	{
		std::string p;
		for (const auto& part : CGA_INDEX_HTML_PARTS) p.append(part.data, part.size);
		return p;
	}
	// The body of `function name(...){`, up to the first line that is only `}`.
	std::string body(const std::string& p, const std::string& head)
	{
		const size_t fn = p.find(head);
		return fn == std::string::npos ? std::string() : p.substr(fn, p.find("\n}\n", fn) - fn);
	}
}

// Before setup there is no SIP engine and /api/status carries no emergencyRoute, but it does
// carry e911Configured:false. The page then said "A 911 call still routes out".
TEST(DashboardSetupBanner, NoClaimThat911WorksWhileSipIsOff)
{
	const std::string p = page();
	const std::string e911 = body(p, "function applyE911(d){");
	ASSERT_NE(e911.find("d.emergencyRoute===undefined"), std::string::npos)
		<< "the 911 banner does not tell a stopped SIP engine from a missing notify list";
	EXPECT_NE(e911.find("No call works, including 911."), std::string::npos);
	EXPECT_NE(body(p, "function fetchAdminStatus(){").find("No call works until then, including 911."),
		std::string::npos);
}

// One form: the page signs in with the factory login itself, then replaces it.
TEST(DashboardSetupBanner, SetupIsOneFormAndChecksThePinBeforeAnythingIsSent)
{
	const std::string p = page();
	EXPECT_EQ(p.find("setup-login-form"), std::string::npos) << "the separate factory-login step is back";
	const std::string setup = body(p, "function adminCompleteSetup(){");
	const size_t pin = setup.find("/^(11|60|69|72|73|80)/");
	const size_t signIn = setup.find("adminSignIn(\"admin\",\"admin\"");
	const size_t set = setup.find("/api/admin/set-credential");
	ASSERT_NE(pin, std::string::npos) << "a refused PIN would be reported after the login had already changed";
	ASSERT_NE(signIn, std::string::npos);
	ASSERT_NE(set, std::string::npos);
	EXPECT_LT(pin, signIn);
	EXPECT_LT(signIn, set);
}

TEST(DashboardSetupBanner, The911PageNeverPresentsARouteAsATestedCall)
{
	const std::string p = page();
	ASSERT_NE(p.find("<section id=\"sec-emergency\""), std::string::npos) << "no 911 page";
	EXPECT_NE(p.find("Until all four are done, use a cell phone for emergencies."), std::string::npos);
	EXPECT_NE(p.find("Even then, this page can’t prove that 911 works. Dial 933 to check."), std::string::npos);
	const std::string now = body(p, "function renderEmergency(d){");
	EXPECT_NE(now.find("d.emergencyRoute===\"anchor\""), std::string::npos)
		<< "the 911 step must read the live route";
	EXPECT_NE(now.find("Only a 933 test shows it really works."), std::string::npos)
		<< "a route that is set must not read as 911 that works";
	EXPECT_NE(now.find("d.emergencyRoute===undefined"), std::string::npos)
		<< "a stopped phone engine must not read as an unfinished step";
	// The settings list says the same thing in two words: a set route is never called working.
	const std::string list = body(p, "function setRender(){");
	EXPECT_NE(list.find("route===\"none\"?\"Not working\""), std::string::npos) << list;
	EXPECT_EQ(list.find("\"Working\""), std::string::npos) << list;
}

// Before setup there is no route strip, so this banner is the only 911 warning on the page.
TEST(DashboardSetupBanner, LosingTheBoxDoesNotTakeTheSetupWarningDown)
{
	const std::string online = body(page(), "function setOnline(ok){");
	ASSERT_FALSE(online.empty());
	EXPECT_NE(online.find("if(!ok&&!adminState.needsSetup)setupBanner(\"\");"), std::string::npos) << online;
	EXPECT_NE(online.find("if(back)fetchAdminStatus();"), std::string::npos) << online;
}
