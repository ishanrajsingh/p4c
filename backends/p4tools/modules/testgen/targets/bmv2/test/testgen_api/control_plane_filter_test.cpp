// SPDX-FileCopyrightText: 2024 The P4 Language Consortium
//
// SPDX-License-Identifier: Apache-2.0

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <algorithm>

#include "backends/p4tools/modules/testgen/lib/test_framework.h"
#include "backends/p4tools/modules/testgen/options.h"
#include "backends/p4tools/modules/testgen/targets/bmv2/test/gtest_utils.h"
#include "backends/p4tools/modules/testgen/targets/bmv2/test_backend/protobuf_ir.h"
#include "backends/p4tools/modules/testgen/testgen.h"

namespace P4::P4Tools::Test {

using namespace P4::literals;

using testing::Contains;
using testing::HasSubstr;
using testing::Not;

namespace {

class P4TestgenControlPlaneFilterTest : public P4TestgenBmv2Test {};

TEST_F(P4TestgenControlPlaneFilterTest, GeneratesCorrectTests) {
    auto source = generateTestProgram(R"(
    // Drop the packet.
    action acl_drop() {
        mark_to_drop(sm);
    }

    table drop_table {
        key = {
            hdr.eth_hdr.dst_addr : ternary @name("dst_eth");
        }
        actions = {
            acl_drop();
            @defaultonly NoAction();
        }
    }

    apply {
        if (hdr.eth_hdr.isValid()) {
            drop_table.apply();
        }
    })");
    auto &testgenOptions = generateDefaultApiTestTestgenOptions();

    // First, we ensure that tests are generated correctly. We expect two tests.
    // One which exercises action acl_drop and one which exercises the default action, NoAction.
    auto testListOpt = P4Testgen::Testgen::generateTests(source, testgenOptions);

    ASSERT_TRUE(testListOpt.has_value());
    const auto &testList = testListOpt.value();
    ASSERT_EQ(testList.size(), 2);
    auto protobufIrTests = P4Tools::P4Testgen::convertAbstractTestsToConcreteTests<
        P4Tools::P4Testgen::Bmv2::ProtobufIrTest>(testList);
    // Iterate over each test and convert it to a string.
    // TODO: This should be a Proto.
    std::vector<const char *> protobufIrTestStrings;
    std::transform(protobufIrTests.begin(), protobufIrTests.end(),
                   std::back_inserter(protobufIrTestStrings),
                   [](const P4Tools::P4Testgen::Bmv2::ProtobufIrTest *test) {
                       return test->getFormattedTest().c_str();
                   });
    // TODO: Add .Times(1) here, but this requires a GoogleTest version update.
    EXPECT_THAT(protobufIrTestStrings, Contains(Not(HasSubstr(R"(expected_output_packet)"))));
    EXPECT_THAT(protobufIrTestStrings, Contains(HasSubstr(R"(expected_output_packet)")));
}

TEST_F(P4TestgenControlPlaneFilterTest, FiltersControlPlaneEntities) {
    auto source = generateTestProgram(R"(
    // Drop the packet.
    action acl_drop() {
        mark_to_drop(sm);
    }

    table drop_table {
        key = {
            hdr.eth_hdr.dst_addr : ternary @name("dst_eth");
        }
        actions = {
            acl_drop();
            @defaultonly NoAction();
        }
    }

    apply {
        if (hdr.eth_hdr.isValid()) {
            drop_table.apply();
        }
    })");
    auto &testgenOptions = generateDefaultApiTestTestgenOptions();

    // We install a filter.
    // Since we can not generate a config for the table we should only generate one test.
    testgenOptions.skippedControlPlaneEntities = {"ingress.drop_table"_cs};

    auto testListOpt = P4Testgen::Testgen::generateTests(source, testgenOptions);

    ASSERT_TRUE(testListOpt.has_value());
    const auto &testList = testListOpt.value();
    ASSERT_EQ(testList.size(), 1);
    const auto *test = testList[0];
    const auto *protobufIrTest = test->checkedTo<P4Tools::P4Testgen::Bmv2::ProtobufIrTest>();
    EXPECT_THAT(protobufIrTest->getFormattedTest(), Not(HasSubstr(R"(expected_packet)")));
}

TEST_F(P4TestgenControlPlaneFilterTest, IgnoresBogusControlPlaneEntities) {
    auto source = generateTestProgram(R"(
    // Drop the packet.
    action acl_drop() {
        mark_to_drop(sm);
    }

    table drop_table {
        key = {
            hdr.eth_hdr.dst_addr : ternary @name("dst_eth");
        }
        actions = {
            acl_drop();
            @defaultonly NoAction();
        }
    }

    apply {
        if (hdr.eth_hdr.isValid()) {
            drop_table.apply();
        }
    })");
    auto &testgenOptions = generateDefaultApiTestTestgenOptions();

    // This is a bogus control plane element, which is ignored. We expect two tests.
    // One which exercises action acl_drop and one which exercises the default action, NoAction.
    testgenOptions.skippedControlPlaneEntities = {"ingress.bogus_table"_cs};

    auto testListOpt = P4Testgen::Testgen::generateTests(source, testgenOptions);

    ASSERT_TRUE(testListOpt.has_value());
    const auto &testList = testListOpt.value();
    ASSERT_EQ(testList.size(), 2);
    auto protobufIrTests = P4Tools::P4Testgen::convertAbstractTestsToConcreteTests<
        P4Tools::P4Testgen::Bmv2::ProtobufIrTest>(testList);
    // Iterate over each test and convert it to a string.
    // TODO: This should be a Proto.
    std::vector<const char *> protobufIrTestStrings;
    std::transform(protobufIrTests.begin(), protobufIrTests.end(),
                   std::back_inserter(protobufIrTestStrings),
                   [](const P4Tools::P4Testgen::Bmv2::ProtobufIrTest *test) {
                       return test->getFormattedTest().c_str();
                   });
    // TODO: Add .Times(1) here, but this requires a GoogleTest version update.
    EXPECT_THAT(protobufIrTestStrings, Contains(Not(HasSubstr(R"(expected_output_packet)"))));
    EXPECT_THAT(protobufIrTestStrings, Contains(HasSubstr(R"(expected_output_packet)")));
}

TEST_F(P4TestgenControlPlaneFilterTest, FiltersMultipleControlPlaneEntities) {
    auto source = generateTestProgram(R"(
    // Drop the packet.
    action acl_drop() {
        mark_to_drop(sm);
    }

    table drop_table {
        key = {
            hdr.eth_hdr.dst_addr : ternary @name("dst_eth");
        }
        actions = {
            acl_drop();
            @defaultonly NoAction();
        }
    }

    // Assign an ether type.
    action assign_eth_type(bit<16> ether_type) {
        hdr.eth_hdr.ether_type = ether_type;
    }

    table set_eth_table {
        key = {
            hdr.eth_hdr.dst_addr : ternary @name("dst_eth");
        }
        actions = {
            assign_eth_type();
            @defaultonly NoAction();
        }
    }

    apply {
        if (hdr.eth_hdr.isValid()) {
            drop_table.apply();
            set_eth_table.apply();
        }
    })");
    auto &testgenOptions = generateDefaultApiTestTestgenOptions();

    // We install a filter.
    // Since we can not generate a config for the table we should only generate one test.
    testgenOptions.skippedControlPlaneEntities = {"ingress.drop_table"_cs,
                                                  "ingress.set_eth_table"_cs};

    auto testListOpt = P4Testgen::Testgen::generateTests(source, testgenOptions);

    ASSERT_TRUE(testListOpt.has_value());
    const auto &testList = testListOpt.value();
    ASSERT_EQ(testList.size(), 1);
    const auto *test = testList[0];
    const auto *protobufIrTest = test->checkedTo<P4Tools::P4Testgen::Bmv2::ProtobufIrTest>();
    EXPECT_THAT(protobufIrTest->getFormattedTest(), Not(HasSubstr(R"(expected_packet)")));
}

}  // namespace

}  // namespace P4::P4Tools::Test
