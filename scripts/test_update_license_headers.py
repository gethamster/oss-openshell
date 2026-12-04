#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)
# SPDX-License-Identifier: Apache-2.0

"""Keep the SPDX gate strict while recognizing the fork's copyright owner."""

import runpy
import unittest
from pathlib import Path

script = runpy.run_path(str(Path(__file__).with_name("update_license_headers.py")))
has_header = script["has_header"]
make_header = script["make_header"]


class LicenseHeaderTests(unittest.TestCase):
    def test_recognized_owners_require_apache(self):
        for owner in (
            "NVIDIA CORPORATION & AFFILIATES. All rights reserved.",
            "Wheel Go Fast, Inc. (Hamster)",
            "Wheel Go Fast Ltd. (Hamster)",
            "Hamster",
            "Hamster. All rights reserved.",
        ):
            with self.subTest(owner=owner):
                copyright_line = (
                    f"// SPDX-FileCopyrightText: Copyright (c) 2026 {owner}"
                )
                self.assertTrue(
                    has_header(
                        [copyright_line, "// SPDX-License-Identifier: Apache-2.0"]
                    )
                )
                self.assertFalse(
                    has_header([copyright_line, "// SPDX-License-Identifier: GPL-3.0"])
                )

    def test_missing_or_unrecognized_copyright_fails(self):
        license_line = "# SPDX-License-Identifier: Apache-2.0"
        self.assertFalse(has_header([license_line]))
        for owner in ("Unknown", "Hamster Impersonator", "Hamster-MIT"):
            self.assertFalse(
                has_header(
                    [
                        f"# SPDX-FileCopyrightText: Copyright (c) 2026 {owner}",
                        license_line,
                    ]
                )
            )

    def test_header_must_be_near_the_start(self):
        self.assertFalse(
            has_header(
                ["" for _ in range(10)]
                + [
                    "# SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast Ltd. (Hamster)",
                    "# SPDX-License-Identifier: Apache-2.0",
                ]
            )
        )

    def test_new_headers_name_hamster(self):
        self.assertEqual(
            make_header("//"),
            "// SPDX-FileCopyrightText: Copyright (c) 2026 Wheel Go Fast, Inc. (Hamster)\n"
            "// SPDX-License-Identifier: Apache-2.0\n",
        )
        for comment in ("//", "#", "/*"):
            with self.subTest(comment=comment):
                self.assertTrue(has_header(make_header(comment).splitlines()))


if __name__ == "__main__":
    unittest.main()
