// PhoneBook_test.cpp -- the owner's list of phones, and the setup links made for them.

#include <gtest/gtest.h>

#include <chrono>
#include <cstring>
#include <string>

#include "FactoryReset.hpp"
#include "PhoneBook.hpp"
#include "ResetGuard.hpp"
#include "SetupLink.hpp"
#include "SipSecretStore.hpp"

using PhoneBook::Status;

namespace
{
	class PhoneBookTest : public ::testing::Test
	{
	protected:
		void SetUp() override { clean(); }
		void TearDown() override { clean(); }
		static void clean()
		{
			EXPECT_TRUE(PhoneBook::clear());
			EXPECT_TRUE(SipSecretStore::clearAll());
			SetupLink::clear();
		}
		static std::size_t size()
		{
			PhoneBook::Phone p{};
			std::size_t n = 0;
			while (PhoneBook::at(n, p)) ++n;
			return n;
		}
		static std::string nameOf(const char* ext)
		{
			PhoneBook::Phone p{};
			return PhoneBook::find(ext, p) ? p.name : "(none)";
		}
	};
	class SetupLinkTest : public PhoneBookTest {};
}

TEST_F(PhoneBookTest, KeepsWhatWasPutInTheOrderItCame)
{
	EXPECT_EQ(PhoneBook::put("102", "Kitchen", 3), Status::Ok);
	EXPECT_EQ(PhoneBook::put("101", "Garage", 5), Status::Ok);
	EXPECT_EQ(PhoneBook::put("102", "Front door", 0), Status::Ok);   // a rename, not a second phone
	ASSERT_EQ(size(), 2u);
	PhoneBook::Phone p{};
	ASSERT_TRUE(PhoneBook::at(0, p));
	EXPECT_STREQ(p.ext, "102");
	EXPECT_STREQ(p.name, "Front door");
	EXPECT_EQ(p.color, 0);
	EXPECT_EQ(p.needsPassword, 0);
	EXPECT_EQ(p.outside, 1) << "a new phone rings for outside calls";
	ASSERT_TRUE(PhoneBook::at(1, p));
	EXPECT_STREQ(p.ext, "101");
	EXPECT_EQ(p.color, 5);
}

TEST_F(PhoneBookTest, RefusesWhatItCannotKeep)
{
	EXPECT_EQ(PhoneBook::put("", "A", 0), Status::BadExtension);
	EXPECT_EQ(PhoneBook::put("123456789012", "A", 0), Status::BadExtension);
	EXPECT_EQ(PhoneBook::put("1 1", "A", 0), Status::BadExtension);
	EXPECT_EQ(PhoneBook::put("101", "", 0), Status::BadName);
	EXPECT_EQ(PhoneBook::put("101", "A", 6), Status::BadColor);
	EXPECT_EQ(size(), 0u);
}

TEST_F(PhoneBookTest, ANameIsOneToThirtyTwoBytesOfPrintableUtf8)
{
	for (const char* good : {"A", "K\xC3\xBC" "che", "\xE2\x98\x8E", "\xF0\x9F\x93\x9E", "12345678901234567890123456789012"})
		EXPECT_TRUE(PhoneBook::isValidName(good)) << good;
	for (const char* bad : {"", "123456789012345678901234567890123", "a\nb", "a\x7F", "\xC3", "\xC0\xAF",
		"\xE0\x80\xAF", "\xED\xA0\x80", "\xF5\x80\x80\x80", "\xC2\x85", "\xEF\xBF\xBE", "\x80"})
		EXPECT_FALSE(PhoneBook::isValidName(bad)) << bad;
}

TEST_F(PhoneBookTest, AFullListRefusesOneMoreAndKeepsTheRest)
{
	for (std::size_t i = 0; i < PhoneBook::kMaxPhones; ++i)
		ASSERT_EQ(PhoneBook::put(std::to_string(200 + i), "P", 0), Status::Ok) << i;
	EXPECT_EQ(PhoneBook::put("999x", "P", 0), Status::Full);
	EXPECT_EQ(PhoneBook::setOutside("999x", false), Status::Full);
	EXPECT_EQ(PhoneBook::setNeedsPassword("999x", true), Status::Full);
	EXPECT_EQ(size(), PhoneBook::kMaxPhones);
	EXPECT_EQ(PhoneBook::remove("200"), Status::Ok);
	EXPECT_EQ(PhoneBook::put("999x", "P", 0), Status::Ok);
}

TEST_F(PhoneBookTest, AFailedSaveChangesNothing)
{
	ASSERT_EQ(PhoneBook::put("101", "Kitchen", 1), Status::Ok);
	PhoneBook::failNextSaveForTest();
	EXPECT_EQ(PhoneBook::put("101", "Garage", 2), Status::NotSaved);
	EXPECT_EQ(nameOf("101"), "Kitchen");
	PhoneBook::failNextSaveForTest();
	EXPECT_EQ(PhoneBook::setNeedsPassword("101", true), Status::NotSaved);
	EXPECT_FALSE(PhoneBook::needsPassword("101"));
	PhoneBook::failNextSaveForTest();
	EXPECT_EQ(PhoneBook::remove("101"), Status::NotSaved);
	EXPECT_EQ(nameOf("101"), "Kitchen");
}

TEST_F(PhoneBookTest, NothingIsWrittenWhileTheBoxIsBeingReset)
{
	resetguard::begin();
	const Status s = PhoneBook::put("101", "Kitchen", 1);
	resetguard::resetForTest();
	EXPECT_EQ(s, Status::NotSaved);
	EXPECT_EQ(size(), 0u);
}

TEST_F(PhoneBookTest, SwitchesAddThePhoneAndRemoveTakesThemWithIt)
{
	EXPECT_TRUE(PhoneBook::ringsOutside("101")) << "a phone nobody named still rings";
	EXPECT_FALSE(PhoneBook::needsPassword("101"));
	EXPECT_EQ(PhoneBook::setNeedsPassword("101", false), Status::Ok);
	EXPECT_EQ(size(), 0u) << "turning off what is off adds nothing";
	EXPECT_EQ(PhoneBook::setOutside("101", false), Status::Ok);
	EXPECT_EQ(PhoneBook::setNeedsPassword("101", true), Status::Ok);
	EXPECT_EQ(size(), 1u);
	EXPECT_FALSE(PhoneBook::ringsOutside("101"));
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	EXPECT_EQ(nameOf("101"), "");
	EXPECT_EQ(PhoneBook::put("101", "Kitchen", 1), Status::Ok);
	EXPECT_FALSE(PhoneBook::ringsOutside("101")) << "a rename must not touch the switches";
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	EXPECT_EQ(PhoneBook::remove("101"), Status::Ok);
	EXPECT_TRUE(PhoneBook::ringsOutside("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("101"));
	EXPECT_EQ(PhoneBook::remove("101"), Status::Ok) << "already gone is fine";
}

TEST_F(PhoneBookTest, AListThatCannotBeReadAsksForEveryStoredPasswordAndTheNextSaveKeepsThat)
{
	ASSERT_TRUE(SipSecretStore::setSecret("101", "password-101"));
	PhoneBook::loseListForTest();
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("102")) << "nothing stored, nothing to ask for";
	ASSERT_EQ(PhoneBook::put("102", "Kitchen", 1), Status::Ok);
	ASSERT_EQ(size(), 2u);
	PhoneBook::Phone p{};
	ASSERT_TRUE(PhoneBook::find("101", p));
	EXPECT_EQ(p.needsPassword, 1) << "written down, so it survives a restart";
	EXPECT_TRUE(PhoneBook::needsPassword("101"));
	EXPECT_FALSE(PhoneBook::needsPassword("102"));
}

TEST_F(PhoneBookTest, RestoreReplacesTheListAndLeavesOutWhatIsNotValid)
{
	ASSERT_EQ(PhoneBook::put("300", "Old", 0), Status::Ok);
	const char* exts[] = {"101", "1 2", "101", "102", "103"};
	const auto fill = [&](std::size_t i, PhoneBook::Phone& p) {
		if (i == 4) return false;
		std::strcpy(p.ext, exts[i]);
		std::strcpy(p.name, i == 0 ? "First" : "Other");
		p.color = 2;
		return true;
	};
	std::size_t kept = 99;
	EXPECT_EQ(PhoneBook::restore(5, fill, kept), Status::Ok);
	EXPECT_EQ(kept, 2u);
	EXPECT_EQ(size(), 2u);
	EXPECT_EQ(nameOf("101"), "First");
	EXPECT_EQ(nameOf("102"), "Other");
	EXPECT_EQ(nameOf("300"), "(none)");
}

TEST_F(PhoneBookTest, FactoryResetForgetsPhonesAndLinks)
{
	const auto now = std::chrono::steady_clock::now();
	ASSERT_EQ(PhoneBook::put("101", "Kitchen", 1), Status::Ok);
	const std::string token = SetupLink::make("101", now);
	ASSERT_EQ(token.size(), 24u);
	EXPECT_TRUE(FactoryReset::eraseStoredSecrets());
	EXPECT_EQ(size(), 0u);
	SetupLink::Ext ext{};
	EXPECT_FALSE(SetupLink::find(token, now, ext));
}

TEST_F(SetupLinkTest, WorksForFifteenMinutesAndNoLonger)
{
	const auto now = std::chrono::steady_clock::now();
	const std::string token = SetupLink::make("101", now);
	ASSERT_EQ(token.size(), 24u);
	SetupLink::Ext ext{};
	ASSERT_TRUE(SetupLink::find(token, now + std::chrono::seconds(899), ext));
	EXPECT_STREQ(ext.data(), "101");
	EXPECT_FALSE(SetupLink::find(token, now + std::chrono::seconds(900), ext));
	EXPECT_FALSE(SetupLink::find(token.substr(1), now, ext));
	EXPECT_FALSE(SetupLink::find(std::string(24, 'a'), now, ext));
	EXPECT_FALSE(SetupLink::find(std::string(24, '\0'), now, ext)) << "a free place is not a link";
	EXPECT_FALSE(SetupLink::find("", now, ext));
}

TEST_F(SetupLinkTest, ANewLinkReplacesThePhonesOldOneAndAFifthReplacesTheOldest)
{
	const auto now = std::chrono::steady_clock::now();
	SetupLink::Ext ext{};
	const std::string first = SetupLink::make("101", now);
	const std::string second = SetupLink::make("101", now);
	EXPECT_NE(first, second);
	EXPECT_FALSE(SetupLink::find(first, now, ext));
	EXPECT_TRUE(SetupLink::find(second, now, ext));

	const std::string b = SetupLink::make("102", now + std::chrono::seconds(1));
	(void)SetupLink::make("103", now + std::chrono::seconds(2));
	(void)SetupLink::make("104", now + std::chrono::seconds(3));
	const std::string e = SetupLink::make("105", now + std::chrono::seconds(4));
	EXPECT_FALSE(SetupLink::find(second, now, ext)) << "the oldest of four made room";
	EXPECT_TRUE(SetupLink::find(b, now, ext));
	EXPECT_TRUE(SetupLink::find(e, now, ext));
	SetupLink::drop("102");
	EXPECT_FALSE(SetupLink::find(b, now, ext));
}

TEST_F(SetupLinkTest, TheSettingsFileEscapesTheNameAndIsNeverCutShort)
{
	const SetupLink::Page page{"101", "A \"B\" <&>'\\", "192.168.4.1", "192.168.4.1", "tok", "", "pocketdial"};
	char buf[4096];
	const std::size_t n = SetupLink::writeSettings(buf, sizeof(buf), page);
	const std::string xml(buf, n);
	EXPECT_EQ(xml,
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
		"<config xmlns=\"http://www.linphone.org/xsds/lpconfig.xsd\">\n"
		" <section name=\"sip\">\n"
		"  <entry name=\"default_proxy\" overwrite=\"true\">0</entry>\n"
		" </section>\n"
		" <section name=\"proxy_0\">\n"
		"  <entry name=\"reg_proxy\" overwrite=\"true\">sip:192.168.4.1:5060;transport=udp</entry>\n"
		"  <entry name=\"reg_route\" overwrite=\"true\">sip:192.168.4.1:5060;transport=udp</entry>\n"
		"  <entry name=\"reg_identity\" overwrite=\"true\">&quot;A \\&quot;B\\&quot; &lt;&amp;&gt;&#39;\\\\&quot; &lt;sip:101@192.168.4.1&gt;</entry>\n"
		"  <entry name=\"reg_expires\" overwrite=\"true\">3600</entry>\n"
		"  <entry name=\"reg_sendregister\" overwrite=\"true\">1</entry>\n"
		"  <entry name=\"publish\" overwrite=\"true\">0</entry>\n"
		" </section>\n"
		"</config>\n");
	EXPECT_EQ(SetupLink::writeSettings(buf, n, page), n);
	EXPECT_EQ(SetupLink::writeSettings(buf, n - 1, page), 0u);
	EXPECT_EQ(SetupLink::writePage(buf, 100, page), 0u);
}
