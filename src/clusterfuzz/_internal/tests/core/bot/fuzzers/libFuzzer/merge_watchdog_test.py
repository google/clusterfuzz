# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for Windows libFuzzer merge watchdog."""

import unittest

from clusterfuzz._internal.bot.fuzzers.libFuzzer import merge_watchdog


class MergeWatchdogTest(unittest.TestCase):
  """Tests for merge_watchdog helpers and WindowsMergeWatchdog."""

  # pylint: disable=protected-access

  def test_parse_libfuzzer_flags_and_stall_timeout(self) -> None:
    """Flag parsing matches FuzzerDriver.cpp and stall timeout applies floor."""
    flags = merge_watchdog._parse_libfuzzer_flags([
        '--ignored=1',
        '-timeout=5',
        '-timeout=25',
        '-merge_control_file=C:\\tmp\\a=b.txt',
        '-ignore_remaining_args=0',
        '-merge_inner=1',
        '-ignore_remaining_args=1',
        '-timeout=0',
    ])
    self.assertEqual(
        flags, {
            'timeout': '25',
            'merge_control_file': 'C:\\tmp\\a=b.txt',
            'ignore_remaining_args': '1',
            'merge_inner': '1',
        })
    self.assertEqual(merge_watchdog.compute_stall_timeout(5), 60.0)
    self.assertEqual(merge_watchdog.compute_stall_timeout(25), 68.0)
    self.assertEqual(merge_watchdog._parse_positive_int('25'), 25)
    for invalid in (None, 'abc', '0', '-5'):
      self.assertIsNone(merge_watchdog._parse_positive_int(invalid))


if __name__ == '__main__':
  unittest.main()
