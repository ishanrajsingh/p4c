// SPDX-FileCopyrightText: 2023 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

#include "backends/p4tools/modules/testgen/targets/pna/dpdk/table_stepper.h"

#include <vector>

#include "ir/ir.h"
#include "lib/error.h"

#include "backends/p4tools/modules/testgen/lib/execution_state.h"
#include "backends/p4tools/modules/testgen/lib/test_spec.h"
#include "backends/p4tools/modules/testgen/targets/pna/shared_table_stepper.h"

namespace P4::P4Tools::P4Testgen::Pna {

using namespace P4::literals;

void PnaDpdkTableStepper::checkTargetProperties(
    const std::vector<const IR::ActionListElement *> &tableActionList) {
    SharedPnaTableStepper::checkTargetProperties(tableActionList);
    if (properties.tableIsTainted || properties.tableIsImmutable) {
        return;
    }

    // PNA leaves it to the target whether the control plane can add entries to an add-on-miss
    // table. DPDK rejects them, so only the data plane can add entries.
    const auto *addOnMiss = table->getBooleanProperty("add_on_miss"_cs);
    if (addOnMiss == nullptr || !addOnMiss->value) {
        return;
    }
    // Assume that the table is empty. This is a simplification, because the generated PTF tests
    // share a pipeline and a packet of an earlier test may have added an entry.
    // TODO: Cover learned hits with a preceding packet that adds the entry.
    warning(ErrorType::WARN_UNSUPPORTED,
            "%1%: The control plane cannot add entries to an add-on-miss table on DPDK. Assuming "
            "that the table is empty, only the default action is covered.",
            table);
    SharedPnaProperties.implementaton = TableImplementation::skip;
}

PnaDpdkTableStepper::PnaDpdkTableStepper(PnaDpdkExprStepper *stepper, const IR::P4Table *table)
    : SharedPnaTableStepper(stepper, table) {}

}  // namespace P4::P4Tools::P4Testgen::Pna
