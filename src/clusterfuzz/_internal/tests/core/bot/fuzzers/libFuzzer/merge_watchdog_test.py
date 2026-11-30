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

import os
import shutil
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import psutil

from clusterfuzz._internal.bot.fuzzers import libfuzzer
from clusterfuzz._internal.bot.fuzzers.libFuzzer import merge_watchdog
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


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

  def setUp(self) -> None:
    test_helpers.patch_environ(self)
    self.temp_dir = tempfile.mkdtemp()

  def tearDown(self) -> None:
    shutil.rmtree(self.temp_dir, ignore_errors=True)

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

  def test_progress_resets_stall_timer_and_reaps_on_stall(self) -> None:
    """Live EOF growth resets timer; stall kills children bottom-up then proc."""
    cf_path = os.path.join(self.temp_dir, 'mcf.txt')
    events: list[str] = []
    grandchild = _make_fake_proc(401, ['helper.exe'], ppid=300)
    grandchild.kill.side_effect = lambda: events.append('kill:401')
    # Pass a relative -merge_control_file to verify resolution against cwd.
    inner = _make_fake_proc(
        300, ['fuzzer.exe', '-merge_inner=1', '-merge_control_file=mcf.txt'],
        children=[grandchild])
    inner.kill.side_effect = lambda: events.append('kill:300')
    inner.wait.side_effect = lambda timeout=None: events.append('wait:300')
    root = _make_fake_proc(100, ['outer.exe', '-merge=1'], children=[inner])

    now = [0.0]
    watchdog = merge_watchdog.WindowsMergeWatchdog(
        100, unit_timeout=5, cwd=self.temp_dir, clock=lambda: now[0])
    watchdog._root_proc = root

    with open(cf_path, 'wb') as writer:
      writer.write(b'STARTED 0 4\n')
      writer.flush()
      self.assertTrue(watchdog._poll_once())

      # Control file growth at t=40 resets 60s timer so t=99 does not kill.
      now[0] = 40.0
      writer.write(b'FT 0 1 2\n')
      writer.flush()
      self.assertTrue(watchdog._poll_once())

      now[0] = 99.0
      self.assertTrue(watchdog._poll_once())
      self.assertEqual(events, [])

      # Stall for 60s since t=40 -> reaps grandchild first, then inner + wait.
      now[0] = 100.0
      self.assertTrue(watchdog._poll_once())
      self.assertEqual(events, ['kill:401', 'kill:300', 'wait:300'])

      # Pre-kill guard: does not kill if root died right before kill.
      events.clear()
      root.is_running.return_value = False
      now[0] = 160.0
      self.assertFalse(watchdog._poll_once())
      self.assertEqual(events, [])

  def test_missing_or_unreadable_control_file_is_fail_safe(self) -> None:
    """Missing/unreadable MCF never kills; transient None preserves timer."""
    cf_path = os.path.join(self.temp_dir, 'mcf.txt')
    inner = _make_fake_proc(
        300, ['fuzzer.exe', '-merge_inner=1', f'-merge_control_file={cf_path}'])
    root = _make_fake_proc(100, ['outer.exe', '-merge=1'], children=[inner])
    now = [0.0]
    watchdog = merge_watchdog.WindowsMergeWatchdog(
        100, unit_timeout=5, clock=lambda: now[0])
    watchdog._root_proc = root

    # File does not exist yet: never kills even past 60s stall timeout.
    self.assertTrue(watchdog._poll_once())
    now[0] = 100.0
    self.assertTrue(watchdog._poll_once())
    inner.kill.assert_not_called()

    # Once readable at t=110, 60s baseline starts at t=110.
    with open(cf_path, 'wb') as writer:
      writer.write(b'STARTED 0 4\n')
    now[0] = 110.0
    self.assertTrue(watchdog._poll_once())

    # Transient read failure at t=140 neither kills nor resets the t=110 timer.
    with mock.patch.object(
        merge_watchdog, '_get_live_file_size', return_value=None):
      now[0] = 140.0
      self.assertTrue(watchdog._poll_once())

    now[0] = 169.0
    self.assertTrue(watchdog._poll_once())
    inner.kill.assert_not_called()

    # Readable again at t=170 (60s since t=110) -> reaps.
    now[0] = 170.0
    self.assertTrue(watchdog._poll_once())
    inner.kill.assert_called_once()

  def test_circuit_breaker_counts_exact_no_progress_kills_and_resets(
      self) -> None:
    """Breaker stops after 3 unchanged kills, ignores NoSuchProcess, resets."""
    cf_path = os.path.join(self.temp_dir, 'mcf.txt')
    with open(cf_path, 'wb') as writer:
      writer.write(b'STARTED 0 4\n')

    now = [0.0]
    watchdog = merge_watchdog.WindowsMergeWatchdog(
        100, unit_timeout=5, clock=lambda: now[0])
    root = _make_fake_proc(100, ['outer.exe', '-merge=1'])
    watchdog._root_proc = root

    def _run_attempt(pid: int,
                     create_time: float,
                     kill_error: Exception | None = None) -> bool:
      inner = _make_fake_proc(
          pid,
          ['fuzzer.exe', '-merge_inner=1', f'-merge_control_file={cf_path}'],
          create_time=create_time)
      if kill_error is not None:
        inner.kill.side_effect = kill_error
      root.children.return_value = [inner]
      self.assertTrue(watchdog._poll_once())
      now[0] += 60.0
      return watchdog._poll_once()

    # Natural exit race (NoSuchProcess) does not count toward circuit breaker.
    self.assertTrue(
        _run_attempt(300, 1.0, kill_error=psutil.NoSuchProcess(300)))
    self.assertEqual(watchdog._consecutive_no_progress_kills, 0)

    # Kill 1 at size S0, then growth to S1 resets breaker on Kill 2.
    self.assertTrue(_run_attempt(301, 2.0))
    self.assertEqual(watchdog._consecutive_no_progress_kills, 1)
    with open(cf_path, 'ab') as writer:
      writer.write(b'STARTED 1 4\n')
    self.assertTrue(_run_attempt(302, 3.0))
    self.assertEqual(watchdog._consecutive_no_progress_kills, 1)

    # Two more kills at the same size S1 trip the breaker on exact kill #3.
    self.assertTrue(_run_attempt(303, 4.0))
    self.assertEqual(watchdog._consecutive_no_progress_kills, 2)
    self.assertFalse(_run_attempt(304, 5.0))
    self.assertEqual(watchdog._consecutive_no_progress_kills, 3)

  def test_end_to_end_recovers_hung_merge_inner_subprocess(self) -> None:
    """Real subprocess merge recovers when attempt 1 stalls after STARTED."""
    cf_path = os.path.join(self.temp_dir, 'merge_control.txt')
    out_dir = os.path.join(self.temp_dir, 'out')
    in_dir = os.path.join(self.temp_dir, 'in')
    os.makedirs(out_dir)
    os.makedirs(in_dir)

    script_path = os.path.join(self.temp_dir, 'fake_merge.py')
    with open(script_path, 'w', encoding='utf-8') as handle:
      handle.write(
          textwrap.dedent("""\
              import os
              import subprocess
              import sys
              import time

              mcf_arg = [a for a in sys.argv[1:]
                         if a.startswith('-merge_control_file=')][-1]
              mcf = mcf_arg.split('=', 1)[1]
              if any(a.startswith('-merge_inner=') for a in sys.argv[1:]):
                if not os.path.exists(mcf):
                  with open(mcf, 'ab') as f:
                    f.write(b'STARTED 0 4\\n')
                    f.flush()
                    time.sleep(30)
                with open(mcf, 'ab') as f:
                  f.write(b'FT 0 1 2\\n')
                  f.flush()
                sys.exit(0)

              cmd = [sys.executable, '-S', __file__, mcf_arg, '-merge_inner=1']
              rc1 = subprocess.call(cmd)
              print(f'attempt1_rc={rc1}', flush=True)
              rc2 = subprocess.call(cmd)
              print('MERGE-OUTER: recovered', flush=True)
              sys.exit(rc2)
          """))

    os.environ['OS_OVERRIDE'] = 'WINDOWS'
    runner = libfuzzer.LibFuzzerRunner(
        sys.executable, default_args=['-S', script_path, '-timeout=5'])
    with mock.patch.object(merge_watchdog, 'DEFAULT_POLL_INTERVAL_SEC',
                           0.05), mock.patch.object(
                               merge_watchdog,
                               'compute_stall_timeout',
                               return_value=0.8):
      result = runner.merge(
          [out_dir, in_dir],
          merge_timeout=15,
          additional_args=[],
          merge_control_file=cf_path)

    self.assertEqual(result.return_code, 0)
    self.assertFalse(result.timed_out)
    self.assertIsInstance(result.output, str)
    self.assertIn('attempt1_rc=', result.output)
    self.assertNotIn('attempt1_rc=0', result.output)
    self.assertIn('MERGE-OUTER: recovered', result.output)


if __name__ == '__main__':
  unittest.main()
