// CallIdList: the fixed list of calls a tick() sweep is about to end (#1112).

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "CallIdList.hpp"
#include "support/AllocCounter.hpp"

namespace
{
	using List = CallIdList<3, 127>;

	std::vector<std::string> contents(const List& list)
	{
		return std::vector<std::string>(list.begin(), list.end());
	}
}

TEST(CallIdList, FillingItAgainAfterAnIdleTickAllocatesNothing)
{
	List list;
	const std::string a(127, 'a'), b(127, 'b'), c(127, 'c');
	bool ok = true;
	std::size_t allocs = 0;
	{
		AllocGuard guard;
		for (int pass = 0; pass < 3; ++pass)
		{
			list.clear();
			list.clear();   // a tick with nothing to end must not give the storage back
			ok = list.push(a) && list.push(b) && list.push(c) && ok;
		}
		allocs = guard.delta();
	}
	EXPECT_TRUE(ok);
	EXPECT_EQ(allocs, 0u);
	EXPECT_EQ(contents(list), (std::vector<std::string>{ a, b, c }));
}

TEST(CallIdList, AFullListRefusesAndKeepsWhatItHolds)
{
	List list;
	EXPECT_TRUE(list.push("one"));
	EXPECT_TRUE(list.push("two"));
	EXPECT_TRUE(list.push("three"));
	EXPECT_FALSE(list.push("four"));
	EXPECT_EQ(contents(list), (std::vector<std::string>{ "one", "two", "three" }));
	list.clear();
	EXPECT_EQ(list.size(), 0u);
	EXPECT_TRUE(list.push("four"));
	EXPECT_EQ(contents(list), (std::vector<std::string>{ "four" }));
}

// Only a 911/933 can carry one. Whole or not at all: a shortened key finds no session.
TEST(CallIdList, AnIdOverTheUsualLengthIsStoredWhole)
{
	List list;
	const std::string longId(400, 'k');
	EXPECT_TRUE(list.push(longId));
	EXPECT_EQ(contents(list), (std::vector<std::string>{ longId }));
}
