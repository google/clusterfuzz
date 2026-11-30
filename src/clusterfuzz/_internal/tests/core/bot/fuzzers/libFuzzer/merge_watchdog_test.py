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
from unittest import mock

from clusterfuzz._internal.bot.fuzzers.libFuzzer import merge_watchdog


def _make_fake_proc(
    pid: int,
    cmdline: list[str],
    name: str = 'fuzzer.exe',
    ppid: int = 100,
    create_time: float = 1000.0,
    children: list[mock.MagicMock] | None = None,
    is_running: bool = True,
) -> mock.MagicMock:
  """Builds a fake psutil.Process for deterministic watchdog unit tests."""
  proc = mock.MagicMock()
  proc.pid = pid
  proc.ppid.return_value = ppid
  proc.name.return_value = name
  proc.cmdline.return_value = cmdline
  proc.create_time.return_value = create_time
  proc.children.return_value = list(children or [])
  proc.is_running.return_value = is_running
  return proc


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

  def test_find_merge_inner_process_selection(self) -> None:
    """Skips cmd.exe, picks top-most matched wrapper, and tie-breaks oldest."""
    cmd_proc = _make_fake_proc(
        200, ['cmd.exe', '/c', 'fuzzer.exe', '-merge_inner=1'],
        name='cmd.exe',
        ppid=100)
    wrapper = _make_fake_proc(
        300,
        ['wrapper.exe', '-merge_inner=1', '-merge_control_file=C:\\mcf.txt'],
        name='wrapper.exe',
        ppid=200,
        create_time=10.0)
    helper = _make_fake_proc(301, ['helper.exe'], name='helper.exe', ppid=300)
    # Earlier create_time than wrapper so ancestor filtering is required.
    real_inner = _make_fake_proc(
        302,
        ['fuzzer.exe', '-merge_inner=1', '-merge_control_file=C:\\other.txt'],
        ppid=301,
        create_time=9.0)
    zero_inner = _make_fake_proc(
        303, ['fuzzer.exe', '-merge_inner=0'], ppid=100, create_time=1.0)
    sibling = _make_fake_proc(
        304, ['fuzzer.exe', '-merge_inner=2', '-merge_control_file=C:\\s.txt'],
        ppid=200,
        create_time=12.0)

    root = _make_fake_proc(
        100, ['outer.exe', '-merge=1'],
        children=[cmd_proc, sibling, real_inner, helper, wrapper, zero_inner])
    match = merge_watchdog._find_merge_inner_process(root)
    self.assertIsNotNone(match)
    assert match is not None
    self.assertIs(match.proc, wrapper)
    self.assertEqual((match.pid, match.create_time), (300, 10.0))
    self.assertEqual(match.control_file, 'C:\\mcf.txt')


if __name__ == '__main__':
  unittest.main()
