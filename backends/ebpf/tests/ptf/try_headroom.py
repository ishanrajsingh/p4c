# SPDX-License-Identifier: GPL-2.0-only
# Reason-GPL: import-scapy
"""pass-to-kernel.p4 with an unused header, so that struct xdp2tc_metadata has 216 or 224 bytes."""

import test

from common import *


class AtLimit(test.PassToKernelStackTest):
    p4_file_path = PSA_PROGRAMS / "try-pass-to-kernel-padded.p4"


class OverLimit(AtLimit):
    p4c_additional_args = "-DOVER_LIMIT"
