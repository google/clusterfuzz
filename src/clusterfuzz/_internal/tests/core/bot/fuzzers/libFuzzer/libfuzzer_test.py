# Copyright 2019 Google LLC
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
"""Tests for libFuzzer script."""
# pylint: disable=unused-argument

import os
import shutil
import unittest
from unittest import mock

from clusterfuzz._internal.bot.fuzzers import engine_common
from clusterfuzz._internal.bot.fuzzers import libfuzzer
from clusterfuzz._internal.bot.fuzzers import options as fuzzer_options
from clusterfuzz._internal.bot.fuzzers import strategy_selection
from clusterfuzz._internal.bot.fuzzers.libFuzzer import constants
from clusterfuzz._internal.bot.fuzzers.libFuzzer import fuzzer
from clusterfuzz._internal.bot.fuzzers.libFuzzer import merge_watchdog
from clusterfuzz._internal.fuzzing import strategy
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import new_process
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers

TESTDATA_PATH = os.path.join(os.path.dirname(__file__), 'libfuzzer_test_data')

BOT_NAME = 'test-bot'
BUILD_DIR = '/fake/build_dir'
FUZZ_INPUTS_DISK = '/fake/inputs-disk'
GSUTIL_PATH = '/fake/gsutil_path'
FAKE_ROOT_DIR = '/fake_root'

SCRIPT_DIR = os.path.abspath(os.path.dirname(__file__))


def _read_test_data(name):
  """Read test data."""
  data_path = os.path.join(TESTDATA_PATH, name)
  with open(data_path) as f:
    return f.read()


def read_data_from_file(file_path):
  """Reads data from file."""
  with open(file_path, 'rb') as file_handle:
    return file_handle.read().decode('utf-8')


def create_mock_popen(output,
                      corpus_path=None,
                      merge_corpus_path=None,
                      number_of_testcases=0,
                      return_code=0):
  """Creates a mock subprocess.Popen."""

  class MockPopen:
    """Mock subprocess.Popen."""
    commands = []
    testcases_written = []

    def __init__(self, command, *args, **kwargs):
      """Inits the MockPopen."""
      stdout = kwargs.pop('stdout', None)
      self.command = command
      self.commands.append(command)
      self.stdout = None
      self.return_code = return_code
      if hasattr(stdout, 'write'):
        self.stdout = stdout

    def _do_merge(self):
      """Mock merge."""
      if not corpus_path or not merge_corpus_path:
        return

      for filepath in os.listdir(corpus_path):
        shutil.copy(os.path.join(corpus_path, filepath), merge_corpus_path)

    def _write_fake_units(self):
      """Mock writing of new units."""
      for i in range(number_of_testcases):
        with open(os.path.join(corpus_path, str(i)), 'w') as f:
          f.write(str(i))

        self.testcases_written.append(str(i))

    def communicate(self, input_data=None):
      """Mock subprocess.Popen.communicate."""
      if '/fake/build_dir/fake_fuzzer' in self.command:
        if '-merge=1' in self.command:
          # Mock merge.
          self._do_merge()
        else:
          # Mock writing of new units.
          self._write_fake_units()

      if self.stdout:
        self.stdout.write(output)
      return None, None

    def poll(self, input_data=None):
      """Mock subprocess.Popen.poll."""
      return self.return_code

  return MockPopen


def mock_create_tmp_mount(base_dir):
  """Mock minijail._create_tmp_mount."""
  path = os.path.join(base_dir, 'TEMP')
  os.mkdir(path)
  return path


def mock_create_chroot_dir(base_dir):
  """Mock minijail._create_chroot_dir."""
  path = os.path.join(base_dir, 'CHROOT')
  os.mkdir(path)
  return path


def set_strategy_pool(strategies=None):
  """Helper method to create instances of strategy pools
  for patching use."""
  strategy_pool = strategy_selection.StrategyPool()

  if strategies is not None:
    for strategy_tuple in strategies:
      strategy_pool.add_strategy(strategy_tuple)
  return strategy_pool


class SelectGeneratorTest(unittest.TestCase):
  """Tests for _select_generator."""
  FUZZER_PATH = '/fake/fuzzer_path'

  def setUp(self):
    self.pool = strategy_selection.generate_default_strategy_pool(
        strategy_list=strategy.LIBFUZZER_STRATEGY_LIST, use_generator=True)
    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.fuzzers.engine_common.is_lpm_fuzz_target',
        'clusterfuzz._internal.bot.fuzzers.strategy_selection.StrategyPool.do_strategy'
    ])
    self.mock.is_lpm_fuzz_target.return_value = True
    self.mock.do_strategy.return_value = True

  def test_lpm_fuzz_target(self):
    self.assertEqual(engine_common.Generator.NONE,
                     engine_common.select_generator(self.pool,
                                                    self.FUZZER_PATH))  # pylint: disable=protected-access


class ShouldSetForkFlagTest(unittest.TestCase):
  """Tests for should_set_fork_flag."""

  def setUp(self):
    test_helpers.patch_environ(self)
    self.build_dir = os.path.join(SCRIPT_DIR, 'run_data', 'build_dir')

  def test_zero(self):
    """Tests that should_set_fork_flag doesn't return True when it is already
    set to 0."""
    fuzzer_path = os.path.join(self.build_dir, 'fake1_fuzzer')
    existing_arguments = fuzzer.get_arguments(fuzzer_path)

    class MockPool:

      def do_strategy(self, *args, **kwargs):
        del args
        del kwargs
        return True

    self.assertFalse(
        libfuzzer.should_set_fork_flag(existing_arguments, MockPool()))


class GetRunnerTest(unittest.TestCase):
  """Tests for get_runner."""

  def setUp(self):
    test_helpers.patch_environ(self)

  @mock.patch('os.chmod')
  def test_cwd_is_target_dir(self, _):
    """Test that FUZZ_TARGET_CWD_IS_TARGET_DIR causes cwd to be set to target directory."""
    environment.set_value('FUZZ_TARGET_CWD_IS_TARGET_DIR', True)
    environment.set_value('USE_MINIJAIL', False)

    runner = libfuzzer.get_runner('/fake/path/binary')

    self.assertIsInstance(runner, libfuzzer.LibFuzzerRunner)
    self.assertEqual(runner.cwd, '/fake/path')

  @mock.patch('os.chmod')
  def test_no_default_cwd(self, _):
    """Test that cwd is None when FUZZ_TARGET_CWD_IS_TARGET_DIR is not set."""
    environment.set_value('USE_MINIJAIL', False)

    runner = libfuzzer.get_runner('/fake/path/binary')

    self.assertIsInstance(runner, libfuzzer.LibFuzzerRunner)
    self.assertIsNone(runner.cwd)


class GetArgumentsTest(unittest.TestCase):
  """Tests for get_arguments."""

  def setUp(self):
    test_helpers.patch_environ(self)
    self.build_dir = os.path.join(SCRIPT_DIR, 'run_data', 'build_dir')

  @mock.patch(
      'clusterfuzz._internal.base.utils.is_chromium', return_value=False)
  @mock.patch(
      'clusterfuzz._internal.base.utils.default_project_name',
      return_value='test-project')
  def test_default_non_chromium(self, unused_project, unused_is_chromium):
    """Test default rss_limit_mb on non-Chromium/non-Google project."""
    fuzzer_path = os.path.join(self.build_dir, 'fake0_fuzzer')
    arguments = fuzzer.get_arguments(fuzzer_path)
    self.assertEqual(arguments[constants.RSS_LIMIT_FLAGNAME],
                     constants.DEFAULT_RSS_LIMIT_MB)

  @mock.patch('clusterfuzz._internal.base.utils.is_chromium', return_value=True)
  @mock.patch(
      'clusterfuzz._internal.base.utils.default_project_name',
      return_value='test-project')
  def test_default_chromium(self, unused_project, unused_is_chromium):
    """Test default rss_limit_mb on Chromium."""
    fuzzer_path = os.path.join(self.build_dir, 'fake0_fuzzer')
    arguments = fuzzer.get_arguments(fuzzer_path)
    self.assertEqual(arguments[constants.RSS_LIMIT_FLAGNAME], 0)

  @mock.patch(
      'clusterfuzz._internal.base.utils.is_chromium', return_value=False)
  @mock.patch(
      'clusterfuzz._internal.base.utils.default_project_name',
      return_value='google')
  def test_default_google_project(self, unused_project, unused_is_chromium):
    """Test default rss_limit_mb on Google project."""
    fuzzer_path = os.path.join(self.build_dir, 'fake0_fuzzer')
    arguments = fuzzer.get_arguments(fuzzer_path)
    self.assertEqual(arguments[constants.RSS_LIMIT_FLAGNAME], 0)

  @mock.patch(
      'clusterfuzz._internal.bot.fuzzers.libFuzzer.fuzzer.psutil.virtual_memory'
  )
  @mock.patch('clusterfuzz._internal.base.utils.is_chromium', return_value=True)
  def test_custom_options_override_chromium_default(self, unused_is_chromium,
                                                    mock_vm):
    """Test custom options override Chromium default."""
    mock_vm.return_value.total = 64 * (1024**3)
    fuzzer_path = os.path.join(self.build_dir, 'fake1_fuzzer')
    arguments = fuzzer.get_arguments(fuzzer_path)
    self.assertEqual(int(arguments[constants.RSS_LIMIT_FLAGNAME]), 12345)

  def test_explicit_rss_limit_zero(self):
    """Test explicit rss_limit_mb=0 in options is preserved."""
    target_options = mock.MagicMock()
    target_options.get_engine_arguments.return_value = fuzzer_options.FuzzerArguments(
        {
            'rss_limit_mb': 0
        })
    self.assertEqual(fuzzer.get_rss_limit_mb(target_options), 0)


class FixTimeoutArgumentForReproductionTest(unittest.TestCase):
  """Tests for fix_timeout_argument_for_reproduction."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_custom_timeout_reserve(self):
    """Uses TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING when set."""
    environment.set_value('TEST_TIMEOUT', 85)
    environment.set_value('TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING', 25)
    args = libfuzzer.fix_timeout_argument_for_reproduction(
        ['-arg=1', '-timeout=123'])
    self.assertCountEqual(['-arg=1', '-timeout=60'], args)

  def test_clamps_small_timeout_when_reserve_unset(self):
    """Clamps -timeout to 1 when TEST_TIMEOUT <= 5 and reserve is unset."""
    environment.set_value('TEST_TIMEOUT', 5)
    args = libfuzzer.fix_timeout_argument_for_reproduction(['-arg=1'])
    self.assertCountEqual(['-arg=1', '-timeout=1'], args)

  def test_invalid_timeout_configuration_raises(self):
    """Raises ValueError on non-int, negative, or >= TEST_TIMEOUT reserve."""
    invalid_envs = (
        {
            'TEST_TIMEOUT': '85',
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING': '25s'
        },
        {
            'TEST_TIMEOUT': '85',
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING': '-1'
        },
        {
            'TEST_TIMEOUT': 'invalid'
        },
        {
            'TEST_TIMEOUT': '0'
        },
        {
            'TEST_TIMEOUT': '25',
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING': '25'
        },
        {
            'TEST_TIMEOUT': '20',
            'TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING': '25'
        },
    )
    for env_case in invalid_envs:
      with self.subTest(env=env_case):
        os.environ.pop('TEST_TIMEOUT', None)
        os.environ.pop('TEST_TIMEOUT_RESERVE_FOR_STARTUP_AND_REPORTING', None)
        os.environ.update(env_case)
        with self.assertRaises(ValueError):
          libfuzzer.fix_timeout_argument_for_reproduction(['-arg=1'])


class LibFuzzerRunnerMergeWatchdogTest(unittest.TestCase):
  """Tests for LibFuzzerRunner Windows merge watchdog gating and cleanup."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_merge_watchdog_gating(self):
    """Watchdog runs only on Windows with positive -timeout and psutil."""
    runner = libfuzzer.LibFuzzerRunner('/fake/fuzzer')

    # Non-Windows delegates directly to run_and_wait.
    os.environ['OS_OVERRIDE'] = 'LINUX'
    with mock.patch.object(runner, 'run_and_wait') as mock_run_and_wait:
      runner.merge(
          ['/out', '/in'], merge_timeout=60, additional_args=['-timeout=5'])
      mock_run_and_wait.assert_called_once()

    # Windows without positive -timeout or without psutil delegates directly.
    os.environ['OS_OVERRIDE'] = 'WINDOWS'
    with mock.patch.object(runner, 'run_and_wait') as mock_run_and_wait:
      runner.merge(
          ['/out', '/in'], merge_timeout=60, additional_args=['-timeout=0'])
      runner.merge(['/out', '/in'], merge_timeout=60, additional_args=[])
      with mock.patch.object(merge_watchdog, 'psutil', None):
        runner.merge(
            ['/out', '/in'], merge_timeout=60, additional_args=['-timeout=5'])
      self.assertEqual(mock_run_and_wait.call_count, 3)

    # Windows with positive -timeout in default_args starts watchdog & decodes.
    runner_with_default = libfuzzer.LibFuzzerRunner(
        '/fake/fuzzer', default_args=['-timeout=15'], cwd='C:\\work')
    fake_proc = mock.MagicMock()
    fake_proc.popen.pid = 4321
    fake_proc.command = ['/fake/fuzzer', '-timeout=15', '-merge=1']
    fake_result = new_process.ProcessResult(
        command=None, return_code=0, output=b'ok', timed_out=False)

    with mock.patch.object(
        runner_with_default, 'run', return_value=fake_proc), mock.patch.object(
            new_process, 'wait_process',
            return_value=fake_result), mock.patch.object(
                merge_watchdog, 'WindowsMergeWatchdog') as mock_watchdog:
      result = runner_with_default.merge(
          ['/out', '/in'],
          merge_timeout=120,
          additional_args=[],
          merge_control_file='C:\\tmp\\mcf.txt')

    mock_watchdog.assert_called_once_with(
        4321,
        unit_timeout=15,
        fallback_control_file='C:\\tmp\\mcf.txt',
        cwd='C:\\work')
    mock_watchdog.return_value.__enter__.assert_called_once()
    mock_watchdog.return_value.__exit__.assert_called_once()
    self.assertEqual(result.command, fake_proc.command)
    self.assertEqual(result.output, 'ok')

  def test_merge_interrupt_stops_watchdog_and_kills_outer_process(self):
    """Interrupting merge stops watchdog before killing running outer process."""
    os.environ['OS_OVERRIDE'] = 'WINDOWS'
    runner = libfuzzer.LibFuzzerRunner('/fake/fuzzer')
    events = []
    fake_proc = mock.MagicMock()
    fake_proc.popen.pid = 5432
    fake_proc.poll.return_value = None
    fake_proc.kill.side_effect = lambda: events.append('kill_outer')

    fake_watchdog = mock.MagicMock()
    fake_watchdog.__enter__.return_value = fake_watchdog
    fake_watchdog.__exit__.side_effect = lambda *_: events.append('stop_wd')

    with mock.patch.object(
        runner, 'run', return_value=fake_proc), mock.patch.object(
            new_process, 'wait_process',
            side_effect=KeyboardInterrupt), mock.patch.object(
                merge_watchdog,
                'WindowsMergeWatchdog',
                return_value=fake_watchdog):
      with self.assertRaises(KeyboardInterrupt):
        runner.merge(
            ['/out', '/in'], merge_timeout=120, additional_args=['-timeout=5'])

    self.assertEqual(events, ['stop_wd', 'kill_outer'])


if __name__ == '__main__':
  unittest.main()
