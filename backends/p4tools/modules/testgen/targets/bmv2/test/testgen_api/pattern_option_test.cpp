// SPDX-FileCopyrightText: 2026 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <vector>

#include "backends/p4tools/modules/testgen/targets/bmv2/test/gtest_utils.h"
#include "backends/p4tools/modules/testgen/targets/bmv2/test_backend/protobuf_ir.h"
#include "backends/p4tools/modules/testgen/testgen.h"

namespace P4::P4Tools::Test {

using testing::AllOf;
using testing::AnyOf;
using testing::Contains;
using testing::Each;
using testing::HasSubstr;
using testing::IsEmpty;
using testing::Not;
using testing::Optional;
using testing::SizeIs;

class P4TestgenPatternOptionTest : public P4TestgenBmv2Test {
 protected:
    /// Generates tests with @param pattern for a program, which has @param ingressBlock as the body
    /// of its ingress control. Returns the formatted tests or std::nullopt if the generation fails.
    static std::optional<std::vector<std::string>> generateTests(const std::string &ingressBlock,
                                                                 const std::string &pattern) {
        auto &testgenOptions = generateDefaultApiTestTestgenOptions();
        testgenOptions.pattern = pattern;
        auto testListOpt =
            P4Testgen::Testgen::generateTests(generateTestProgram(ingressBlock), testgenOptions);
        if (!testListOpt.has_value()) {
            return std::nullopt;
        }
        std::vector<std::string> tests;
        for (const auto *test : testListOpt.value()) {
            tests.push_back(
                test->checkedTo<P4Testgen::Bmv2::ProtobufIrTest>()->getFormattedTest());
        }
        return tests;
    }
};

/// Both an entry and the default action of the table can execute the same action.
constexpr const char *SHARED_ACTION = R"p4(
  action set_type(bit<16> type) {
      hdr.eth_hdr.ether_type = type;
  }
  table forward {
      key = { hdr.eth_hdr.dst_addr : exact; }
      actions = { set_type; }
      const default_action = set_type(0xAAAA);
  }
  apply {
      if (hdr.eth_hdr.src_addr == 0) {
          exit;
      }
      forward.apply();
  }
)p4";

/// Two independent tables.
constexpr const char *TWO_TABLES = R"p4(
  action set_type(bit<16> type) {
      hdr.eth_hdr.ether_type = type;
  }
  table first {
      key = { hdr.eth_hdr.dst_addr : exact; }
      actions = { set_type; @defaultonly NoAction; }
      const default_action = NoAction;
  }
  table second {
      key = { hdr.eth_hdr.src_addr : exact; }
      actions = { set_type; @defaultonly NoAction; }
      const default_action = NoAction;
  }
  apply {
      first.apply();
      second.apply();
  }
)p4";

/// The same table is applied twice, with a different key.
constexpr const char *TABLE_TWICE = R"p4(
  action set_source(bit<48> address) {
      hdr.eth_hdr.src_addr = address;
  }
  table twice {
      key = { hdr.eth_hdr.ether_type : exact; }
      actions = { set_source; @defaultonly NoAction; }
      const default_action = NoAction;
      const entries = { 0x0800 : set_source(1); }
  }
  apply {
      twice.apply();
      hdr.eth_hdr.ether_type = hdr.eth_hdr.dst_addr[15:0];
      twice.apply();
  }
)p4";

/// The second table is only applied if the first one misses.
constexpr const char *TABLE_IN_ELSE = R"p4(
  action set_type(bit<16> type) {
      hdr.eth_hdr.ether_type = type;
  }
  table first {
      key = { hdr.eth_hdr.dst_addr : exact; }
      actions = { set_type; @defaultonly NoAction; }
      const default_action = NoAction;
  }
  table second {
      key = { hdr.eth_hdr.src_addr : exact; }
      actions = { set_type; @defaultonly NoAction; }
      const default_action = NoAction;
  }
  apply {
      if (first.apply().hit) {
          hdr.eth_hdr.src_addr = 0;
      } else {
          second.apply();
      }
  }
)p4";

/// A failed assertion ends the path before it applies the table. The table has a global name.
constexpr const char *TABLE_AFTER_ASSERT = R"p4(
  action set_type(bit<16> type) {
      hdr.eth_hdr.ether_type = type;
  }
  @name(".global") table forward {
      key = { hdr.eth_hdr.dst_addr : exact; }
      actions = { set_type; @defaultonly NoAction; }
      const default_action = NoAction;
  }
  apply {
      assert(hdr.eth_hdr.src_addr != 0);
      forward.apply();
  }
)p4";

/// The traces of a test, in which the table hits an entry or executes its default action.
std::string hit(const std::string &table) { return "[Table Branch: " + table + " |"; }
std::string miss(const std::string &table) {
    return "[Table Branch: " + table + " Choosing default action";
}

TEST_F(P4TestgenPatternOptionTest, TableApplication) {
    // Applying the table is enough, it can either hit or miss.
    EXPECT_THAT(generateTests(SHARED_ACTION, "ingress.forward"),
                Optional(AllOf(SizeIs(2), Contains(HasSubstr(hit("ingress.forward"))),
                               Contains(HasSubstr(miss("ingress.forward"))))));
}

TEST_F(P4TestgenPatternOptionTest, TableHit) {
    // The default action executes the same action as the entry, but it is not a hit.
    for (const auto *pattern : {"ingress.forward(hit)", " ingress.forward( hit ) "}) {
        EXPECT_THAT(generateTests(SHARED_ACTION, pattern),
                    Optional(AllOf(SizeIs(1), Each(HasSubstr(hit("ingress.forward"))))));
    }
}

TEST_F(P4TestgenPatternOptionTest, ForbiddenTableHit) {
    // Either the table misses or the program exits before it applies the table.
    EXPECT_THAT(generateTests(SHARED_ACTION, "!ingress.forward(hit)"),
                Optional(AllOf(SizeIs(2), Each(Not(HasSubstr(hit("ingress.forward")))))));
}

TEST_F(P4TestgenPatternOptionTest, CombinedTableHits) {
    const auto hitFirst = HasSubstr(hit("ingress.first"));
    const auto hitSecond = HasSubstr(hit("ingress.second"));

    EXPECT_THAT(generateTests(TWO_TABLES, "ingress.first(hit);ingress.second(hit)"),
                Optional(AllOf(SizeIs(1), Each(AllOf(hitFirst, hitSecond)))));
    EXPECT_THAT(generateTests(TWO_TABLES, "ingress.first(hit)+ingress.second(hit)"),
                Optional(AllOf(SizeIs(3), Each(AnyOf(hitFirst, hitSecond)))));
    // The second table may still miss.
    EXPECT_THAT(generateTests(TWO_TABLES, "ingress.first(hit);ingress.second"),
                Optional(AllOf(SizeIs(2), Each(hitFirst), Contains(hitSecond),
                               Contains(Not(hitSecond)))));
    // The tables are applied in the opposite order.
    EXPECT_THAT(generateTests(TWO_TABLES, "ingress.second(hit);ingress.first(hit)"),
                Optional(IsEmpty()));
}

TEST_F(P4TestgenPatternOptionTest, RepeatedTable) {
    // Each position of the pattern needs its own hit.
    EXPECT_THAT(generateTests(TABLE_TWICE, "ingress.twice"), Optional(SizeIs(4)));
    EXPECT_THAT(generateTests(TABLE_TWICE, "ingress.twice(hit)"), Optional(SizeIs(3)));
    EXPECT_THAT(generateTests(TABLE_TWICE, "ingress.twice(hit);ingress.twice(hit)"),
                Optional(AllOf(SizeIs(1), Each(Not(HasSubstr(miss("ingress.twice")))))));
    EXPECT_THAT(
        generateTests(TABLE_TWICE, "ingress.twice(hit);ingress.twice(hit);ingress.twice(hit)"),
        Optional(IsEmpty()));
    EXPECT_THAT(generateTests(TABLE_TWICE, "!ingress.twice(hit)"), Optional(SizeIs(1)));
}

TEST_F(P4TestgenPatternOptionTest, TableInElseBranch) {
    const auto hitFirst = HasSubstr(hit("ingress.first"));
    const auto hitSecond = HasSubstr(hit("ingress.second"));

    EXPECT_THAT(generateTests(TABLE_IN_ELSE, "ingress.first(hit)+ingress.second(hit)"),
                Optional(AllOf(SizeIs(2), Contains(hitFirst), Contains(hitSecond))));
    EXPECT_THAT(generateTests(TABLE_IN_ELSE, "ingress.first;ingress.second(hit)"),
                Optional(AllOf(SizeIs(1), Each(hitSecond))));
}

TEST_F(P4TestgenPatternOptionTest, PathEndsBeforeTable) {
    EXPECT_THAT(generateTests(TABLE_AFTER_ASSERT, "global"),
                Optional(AllOf(SizeIs(2), Contains(HasSubstr(hit("global"))),
                               Contains(HasSubstr(miss("global"))))));
    // The leading dot of the name is optional.
    for (const auto *pattern : {"global(hit)", ".global(hit)"}) {
        EXPECT_THAT(generateTests(TABLE_AFTER_ASSERT, pattern),
                    Optional(AllOf(SizeIs(1), Each(HasSubstr(hit("global"))))));
    }
    // Either the assertion fails or the table misses.
    EXPECT_THAT(generateTests(TABLE_AFTER_ASSERT, "!global(hit)"),
                Optional(AllOf(SizeIs(2), Contains(HasSubstr(miss("global"))),
                               Each(Not(HasSubstr(hit("global")))))));
}

TEST_F(P4TestgenPatternOptionTest, UnknownName) {
    for (const auto *pattern :
         {"ingress.unknown", "ingress.unknown(hit)", "ingress.set_type(hit)"}) {
        EXPECT_EQ(generateTests(SHARED_ACTION, pattern), std::nullopt);
    }
}

}  // namespace P4::P4Tools::Test
