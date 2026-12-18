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
"""Tests for corpus_pruning_task."""
import os
import shutil
import tempfile
import unittest
# pylint: disable=unused-argument
from unittest import mock

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.bot.fuzzers import init as fuzzers_init
from clusterfuzz._internal.bot.minimizer import errors as minimizer_errors
from clusterfuzz._internal.bot.tasks import setup
from clusterfuzz._internal.bot.tasks.utasks import minimize_task
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.crash_analysis import \
    crash_result as crash_result_lib
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import process_handler
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from clusterfuzz._internal.tests.test_libs import untrusted_runner_helpers

TEST_DIR = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), 'minimize_task_data')


@test_utils.with_cloud_emulators('datastore', 'pubsub')
class LibFuzzerMinimizeTaskTest(unittest.TestCase):
  """libFuzzer Minimize task tests."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task._run_libfuzzer_testcase',
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task._run_libfuzzer_tool',
        'clusterfuzz._internal.system.environment.platform',
    ])
    self.mock.platform.return_value = 'LINUX'

    test_utils.setup_pubsub(utils.get_application_id())

    environment.set_value('APP_ARGS', '%TESTCASE% fuzz_target')
    environment.set_value('APP_DIR', '/libfuzzer')
    environment.set_value('APP_NAME', '')
    environment.set_value('APP_PATH', '')
    environment.set_value('BOT_TMPDIR', '/bot_tmpdir')
    environment.set_value('CRASH_STACKTRACES_DIR', '/crash_stacks')
    environment.set_value('FUZZER_DIR', '/fuzzer_dir')
    environment.set_value('INPUT_DIR', '/input_dir')
    environment.set_value('JOB_NAME', 'libfuzzer_asan_test')
    environment.set_value('USER_PROFILE_IN_MEMORY', True)

  def test_libfuzzer_skip_minimization_initial_crash_state(self):
    """Test libFuzzer minimization skipping with a valid initial crash state."""
    # TODO(ochang): Fix circular import.
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult

    data_types.Job(name='libfuzzer_asan_job').put()
    testcase = data_types.Testcase(
        minimized_keys='',
        fuzzed_keys='FUZZED_KEY',
        job_type='libfuzzer_asan_job',
        security_flag=True)
    testcase.put()

    stacktrace = (
        '==14970==ERROR: AddressSanitizer: heap-buffer-overflow on address '
        '0x61b00001f7d0 at pc 0x00000064801b bp 0x7ffce478dbd0 sp '
        '0x7ffce478dbc8 READ of size 4 at 0x61b00001f7d0 thread T0\n'
        '#0 0x64801a in frame0() src/test.cpp:1819:15\n'
        '#1 0x647ac5 in frame1() src/test.cpp:1954:25\n'
        '#2 0xb1dee7 in frame2() src/test.cpp:160:9\n'
        '#3 0xb1ddd8 in frame3() src/test.cpp:148:34\n')
    self.mock._run_libfuzzer_testcase.return_value = CrashResult(  # pylint: disable=protected-access
        1, 1.0, stacktrace)

    self.mock._run_libfuzzer_tool.return_value = (None, None, None)  # pylint: disable=protected-access

    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput()
    output = minimize_task.do_libfuzzer_minimization(
        None, minimize_task_input, testcase, '/testcase_file_path')
    self.assertEqual(output.error_type,
                     uworker_msg_pb2.ErrorType.LIBFUZZER_MINIMIZATION_FAILED)
    crash_result_dict = output.minimize_task_output.last_crash_result_dict
    self.assertEqual('Heap-buffer-overflow', crash_result_dict['crash_type'])
    self.assertEqual('frame0\nframe1\nframe2\n',
                     crash_result_dict['crash_state'])
    self.assertEqual('0x61b00001f7d0', crash_result_dict['crash_address'])
    self.assertEqual(
        '+----------------------------------------Release Build Stacktrace'
        '----------------------------------------+\n%s' % stacktrace,
        crash_result_dict['crash_stacktrace'])

  def test_libfuzzer_minimization_pins_windows_asan_options(self):
    """Test that Windows minimization keeps handle_sigill and symbolize in
    ASAN_OPTIONS while still minimizing other options."""
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult

    data_types.Job(name='libfuzzer_asan_job').put()
    testcase = data_types.Testcase(
        minimized_keys='',
        fuzzed_keys='FUZZED_KEY',
        job_type='libfuzzer_asan_job',
        security_flag=True)
    testcase.put()

    stacktrace = (
        '==14970==ERROR: AddressSanitizer: heap-buffer-overflow on address '
        '0x61b00001f7d0 at pc 0x00000064801b bp 0x7ffce478dbd0 sp '
        '0x7ffce478dbc8 READ of size 4 at 0x61b00001f7d0 thread T0\n'
        '#0 0x64801a in frame0() src/test.cpp:1819:15\n'
        '#1 0x647ac5 in frame1() src/test.cpp:1954:25\n'
        '#2 0xb1dee7 in frame2() src/test.cpp:160:9\n')
    self.mock._run_libfuzzer_testcase.return_value = CrashResult(  # pylint: disable=protected-access
        1, 1.0, stacktrace)
    self.mock._run_libfuzzer_tool.return_value = (None, None, None)  # pylint: disable=protected-access

    environment.set_value(
        'ASAN_OPTIONS', 'alloc_dealloc_mismatch=0:handle_sigill=1:symbolize=0')

    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput()
    self.mock.platform.return_value = 'WINDOWS'
    output = minimize_task.do_libfuzzer_minimization(
        None, minimize_task_input, testcase, '/testcase_file_path')

    self.assertEqual(
        'handle_sigill=1:symbolize=0',
        output.minimize_task_output.memory_tool_options['ASAN_OPTIONS'])
    self.assertEqual({
        'handle_sigill': 1,
        'symbolize': 0
    },
                     testcase.get_metadata('env')['ASAN_OPTIONS'])
    self.assertEqual('handle_sigill=1:symbolize=0', os.environ['ASAN_OPTIONS'])
    # Initial crash run + one run testing removal of alloc_dealloc_mismatch.
    self.assertEqual(2, self.mock._run_libfuzzer_testcase.call_count)  # pylint: disable=protected-access

  def test_libfuzzer_minimization_minimizes_options_outside_windows_asan(self):
    """Test that handle_sigill and symbolize are still minimized on non-Windows
    and in non-ASAN_OPTIONS variables on Windows."""
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult

    data_types.Job(name='libfuzzer_asan_job').put()
    stacktrace = (
        '==14970==ERROR: AddressSanitizer: heap-buffer-overflow on address '
        '0x61b00001f7d0 at pc 0x00000064801b bp 0x7ffce478dbd0 sp '
        '0x7ffce478dbc8 READ of size 4 at 0x61b00001f7d0 thread T0\n'
        '#0 0x64801a in frame0() src/test.cpp:1819:15\n'
        '#1 0x647ac5 in frame1() src/test.cpp:1954:25\n'
        '#2 0xb1dee7 in frame2() src/test.cpp:160:9\n')
    self.mock._run_libfuzzer_testcase.return_value = CrashResult(  # pylint: disable=protected-access
        1, 1.0, stacktrace)
    self.mock._run_libfuzzer_tool.return_value = (None, None, None)  # pylint: disable=protected-access

    for platform_name, options_env_var in (
        ('LINUX', 'ASAN_OPTIONS'),
        ('WINDOWS', 'UBSAN_OPTIONS'),
    ):
      with self.subTest(
          platform=platform_name, options_env_var=options_env_var):
        os.environ.pop('ASAN_OPTIONS', None)
        os.environ.pop('UBSAN_OPTIONS', None)
        self.mock._run_libfuzzer_testcase.reset_mock()  # pylint: disable=protected-access
        self.mock.platform.return_value = platform_name
        environment.set_value(options_env_var, 'handle_sigill=1:symbolize=0')
        testcase = data_types.Testcase(
            minimized_keys='',
            fuzzed_keys='FUZZED_KEY',
            job_type='libfuzzer_asan_job',
            security_flag=True)
        testcase.put()

        output = minimize_task.do_libfuzzer_minimization(
            None, uworker_msg_pb2.MinimizeTaskInput(), testcase,
            '/testcase_file_path')

        self.assertEqual(
            '',
            output.minimize_task_output.memory_tool_options[options_env_var])
        self.assertEqual({}, testcase.get_metadata('env')[options_env_var])
        self.assertEqual('', os.environ[options_env_var])
        # Initial crash run + one run per removed option.
        self.assertEqual(3, self.mock._run_libfuzzer_testcase.call_count)  # pylint: disable=protected-access

  def _setup_deadline_test_case(self,
                                asan_options=None,
                                ubsan_options=None,
                                rounds=2):
    """Creates a testcase and configured env for deadline tests."""
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult

    data_types.Job(name='libfuzzer_asan_job').put()
    testcase = data_types.Testcase(
        minimized_keys='',
        fuzzed_keys='FUZZED_KEY',
        job_type='libfuzzer_asan_job',
        security_flag=False)
    testcase.put()

    if asan_options is not None:
      environment.set_memory_tool_options('ASAN_OPTIONS', asan_options)
    if ubsan_options is not None:
      environment.set_memory_tool_options('UBSAN_OPTIONS', ubsan_options)
    environment.set_value('LIBFUZZER_MINIMIZATION_TIMEOUT', 100)
    environment.set_value('LIBFUZZER_MINIMIZATION_ROUNDS', rounds)

    stacktrace = (
        '==14970==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n'
        '#0 0x1 in frame0() src/test.cpp:1:1\n')
    return testcase, CrashResult(1, 1.0, stacktrace)

  def test_libfuzzer_options_minimization_respects_deadline(self):
    """Options loop stops past deadline and skips remaining tools."""
    testcase, crash = self._setup_deadline_test_case(
        asan_options={
            'opt_a': '1',
            'opt_b': '2',
            'opt_c': '3'
        },
        ubsan_options={'u_opt': '1'},
        rounds=2)

    clock = [0.0]

    def run_testcase(*unused_args, **unused_kwargs):
      if self.mock._run_libfuzzer_testcase.call_count >= 2:  # pylint: disable=protected-access
        clock[0] = 950.0  # Past options_deadline (1000 - 100 = 900).
      return crash

    self.mock._run_libfuzzer_testcase.side_effect = run_testcase  # pylint: disable=protected-access
    self.mock._run_libfuzzer_tool.return_value = (  # pylint: disable=protected-access
        '/minimized_path', crash, 'MIN_KEY')

    with mock.patch(
        'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
        return_value=1000.0), mock.patch(
            'clusterfuzz._internal.bot.tasks.utasks.minimize_task.time.time',
            side_effect=lambda: clock[0]
        ), mock.patch(
            'clusterfuzz._internal.system.shell.clear_testcase_directories'):
      output = minimize_task.do_libfuzzer_minimization(
          None, uworker_msg_pb2.MinimizeTaskInput(), testcase,
          '/testcase_file_path')

    self.assertEqual(output.error_type, uworker_msg_pb2.ErrorType.NO_ERROR)
    self.assertEqual(output.minimize_task_output.minimized_keys, 'MIN_KEY')
    asan_opts = output.minimize_task_output.memory_tool_options['ASAN_OPTIONS']
    self.assertNotIn('opt_a', asan_opts)
    self.assertIn('opt_b=2', asan_opts)
    self.assertIn('opt_c=3', asan_opts)
    self.assertEqual(
        output.minimize_task_output.memory_tool_options['UBSAN_OPTIONS'],
        'u_opt=1')
    # 1 initial check + 1 test for opt_a; opt_b/opt_c and UBSAN_OPTIONS skipped.
    self.assertEqual(self.mock._run_libfuzzer_testcase.call_count, 2)  # pylint: disable=protected-access
    self.assertEqual(self.mock._run_libfuzzer_tool.call_count, 2)  # pylint: disable=protected-access

  def test_libfuzzer_mid_retry_option_deadline_preserves_option(self):
    """Mid-retry timeout restores interrupted option and still minimizes."""
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult

    testcase, crash = self._setup_deadline_test_case(
        asan_options={
            'opt_a': '1',
            'opt_b': '2'
        }, rounds=2)
    no_crash = CrashResult(0, 1.0, '')

    clock = [0.0]

    def run_testcase(*unused_args, **unused_kwargs):
      call_num = self.mock._run_libfuzzer_testcase.call_count  # pylint: disable=protected-access
      if call_num == 1:
        return crash
      # Retry #1 of opt_a runs, misses repro, and crosses options_deadline=900
      # so retry #2 aborts before running and restores opt_a=1.
      clock[0] = 950.0
      return no_crash

    self.mock._run_libfuzzer_testcase.side_effect = run_testcase  # pylint: disable=protected-access
    self.mock._run_libfuzzer_tool.return_value = (  # pylint: disable=protected-access
        '/minimized_path', crash, 'MIN_KEY')

    with mock.patch(
        'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
        return_value=1000.0), mock.patch(
            'clusterfuzz._internal.bot.tasks.utasks.minimize_task.time.time',
            side_effect=lambda: clock[0]
        ), mock.patch(
            'clusterfuzz._internal.system.shell.clear_testcase_directories'):
      output = minimize_task.do_libfuzzer_minimization(
          None, uworker_msg_pb2.MinimizeTaskInput(), testcase,
          '/testcase_file_path')

    self.assertEqual(output.error_type, uworker_msg_pb2.ErrorType.NO_ERROR)
    opts = output.minimize_task_output.memory_tool_options['ASAN_OPTIONS']
    self.assertIn('opt_a=1', opts)
    self.assertIn('opt_b=2', opts)
    self.assertEqual(self.mock._run_libfuzzer_testcase.call_count, 2)  # pylint: disable=protected-access
    self.assertEqual(self.mock._run_libfuzzer_tool.call_count, 2)  # pylint: disable=protected-access

  def test_libfuzzer_rounds_stop_past_task_deadline(self):
    """Minimization round loop exits cleanly once task_deadline expires."""
    testcase, crash = self._setup_deadline_test_case(rounds=3)

    clock = [500.0]

    def run_tool(*unused_args, **unused_kwargs):
      clock[0] = 1050.0
      return ('/minimized_path', crash, 'MIN_KEY')

    self.mock._run_libfuzzer_testcase.return_value = crash  # pylint: disable=protected-access
    self.mock._run_libfuzzer_tool.side_effect = run_tool  # pylint: disable=protected-access

    with mock.patch(
        'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
        return_value=1000.0), mock.patch(
            'clusterfuzz._internal.bot.tasks.utasks.minimize_task.time.time',
            side_effect=lambda: clock[0]
        ), mock.patch(
            'clusterfuzz._internal.system.shell.clear_testcase_directories'):
      output = minimize_task.do_libfuzzer_minimization(
          None, uworker_msg_pb2.MinimizeTaskInput(), testcase,
          '/testcase_file_path')

    self.assertEqual(output.error_type, uworker_msg_pb2.ErrorType.NO_ERROR)
    self.assertEqual(self.mock._run_libfuzzer_tool.call_count, 1)  # pylint: disable=protected-access

  def test_libfuzzer_all_rounds_skipped_past_task_deadline(self):
    """Returns clean failure metadata if task_deadline already passed pre-round."""
    testcase, crash = self._setup_deadline_test_case(
        asan_options={'opt_a': '1'}, rounds=2)

    clock = [500.0]

    def run_testcase(*unused_args, **unused_kwargs):
      clock[0] = 1050.0
      return crash

    self.mock._run_libfuzzer_testcase.side_effect = run_testcase  # pylint: disable=protected-access

    with mock.patch(
        'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
        return_value=1000.0), mock.patch(
            'clusterfuzz._internal.bot.tasks.utasks.minimize_task.time.time',
            side_effect=lambda: clock[0]):
      output = minimize_task.do_libfuzzer_minimization(
          None, uworker_msg_pb2.MinimizeTaskInput(), testcase,
          '/testcase_file_path')

    self.assertEqual(output.error_type,
                     uworker_msg_pb2.ErrorType.LIBFUZZER_MINIMIZATION_FAILED)
    self.assertEqual(
        output.minimize_task_output.memory_tool_options['ASAN_OPTIONS'],
        'opt_a=1')
    self.assertEqual(self.mock._run_libfuzzer_tool.call_count, 0)  # pylint: disable=protected-access


class MinimizeTaskTestUntrusted(
    untrusted_runner_helpers.UntrustedRunnerIntegrationTest):
  """Minimize task tests for untrusted."""

  def setUp(self):
    """Set up."""
    super().setUp()
    environment.set_value('JOB_NAME', 'libfuzzer_asan_job')
    environment.set_value('UWORKER', True)

    patcher = mock.patch(
        'clusterfuzz._internal.bot.fuzzers.libFuzzer.fuzzer.LibFuzzer.fuzzer_directory',
        new_callable=mock.PropertyMock)

    mock_fuzzer_directory = patcher.start()
    self.addCleanup(patcher.stop)

    mock_fuzzer_directory.return_value = os.path.join(
        environment.get_value('ROOT_DIR'), 'src', 'clusterfuzz', '_internal',
        'bot', 'fuzzers', 'libFuzzer')

    job = data_types.Job(
        name='libfuzzer_asan_job',
        environment_string=(
            'RELEASE_BUILD_BUCKET_PATH = '
            'gs://clusterfuzz-test-data/test_libfuzzer_builds/'
            'test-libfuzzer-build-([0-9]+).zip\n'
            'REVISION_VARS_URL = https://commondatastorage.googleapis.com/'
            'clusterfuzz-test-data/test_libfuzzer_builds/'
            'test-libfuzzer-build-%s.srcmap.json\n'))
    job.put()

    data_types.FuzzTarget(
        engine='libFuzzer', binary='test_fuzzer', project='test-project').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_test_fuzzer',
        engine='libFuzzer',
        job='libfuzzer_asan_job').put()

    environment.set_value('USE_MINIJAIL', True)
    data_types.Fuzzer(
        revision=1,
        file_size='builtin',
        source='builtin',
        name='libFuzzer',
        max_testcases=4,
        builtin=True).put()
    self.temp_dir = tempfile.mkdtemp(dir=environment.get_value('FUZZ_INPUTS'))

  def tearDown(self):
    super().tearDown()
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_minimize(self):
    """Test minimize."""
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url'
    ])
    self.mock.is_oss_fuzz.return_value = True

    # signing urls is not possible within tests, mock `upload_signed_url` to mimick blobs.write_blob behaviour.
    def upload_signed_url(data, signed_url):
      from clusterfuzz._internal.google_cloud_utils import storage
      storage.write_data(data, signed_url)

    self.mock.upload_signed_url.side_effect = upload_signed_url

    testcase_file_path = os.path.join(self.temp_dir, 'testcase')
    with open(testcase_file_path, 'wb') as f:
      f.write(b'EEE')

    with open(testcase_file_path) as f:
      fuzzed_keys = blobs.write_blob(f)

    testcase_path = os.path.join(self.temp_dir, 'testcase')

    testcase = data_types.Testcase(
        crash_type='Null-dereference WRITE',
        crash_address='',
        crash_state='Foo\n',
        crash_stacktrace='',
        crash_revision=1337,
        fuzzed_keys=fuzzed_keys,
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_test_fuzzer',
        job_type='libfuzzer_asan_job',
        absolute_path=testcase_path,
        minimized_arguments='%TESTCASE% test_fuzzer')
    testcase.put()

    data_types.FuzzTarget(engine='libFuzzer', binary='test_fuzzer').put()

    fuzzers_init.run()

    self._setup_env(job_type='libfuzzer_asan_job')
    environment.set_value('APP_ARGS', testcase.minimized_arguments)
    environment.set_value('LIBFUZZER_MINIMIZATION_ROUNDS', 3)
    environment.set_value('UBSAN_OPTIONS',
                          'unneeded_option=1:silence_unsigned_overflow=1')
    uworker_env = {
        'JOB_NAME': 'libfuzzer_chrome_asan',
        'TASK_NAME': 'progression'
    }
    uworker_input = minimize_task.utask_preprocess(
        str(testcase.key.id()), 'libfuzzer_asan_job', uworker_env)
    output = minimize_task.utask_main(uworker_input)
    output.uworker_input.CopyFrom(uworker_input)
    minimize_task.update_testcase(output)
    testcase = data_handler.get_testcase_by_id(testcase.key.id())

    self.assertNotEqual('', testcase.minimized_keys)
    self.assertNotEqual('NA', testcase.minimized_keys)
    self.assertNotEqual(testcase.fuzzed_keys, testcase.minimized_keys)
    self.assertEqual({
        'ASAN_OPTIONS': {},
        'UBSAN_OPTIONS': {
            'silence_unsigned_overflow': 1
        }
    }, testcase.get_metadata('env'))

    blobs.read_blob_to_disk(testcase.minimized_keys, testcase_path)

    with open(testcase_path, 'rb') as f:
      self.assertEqual(1, len(f.read()))


class ExtractCrashResultTest(unittest.TestCase):
  """Test _extract_crash_result."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task.CrashResult.get_stacktrace',
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task.CrashResult.get_symbolized_data',
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task.data_handler.filter_stacktrace',
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task.utils.get_crash_stacktrace_output',
    ])
    self.minimize_task_input = uworker_msg_pb2.MinimizeTaskInput()

  def test_nonnull_crash_result_returns(self):
    """Test a expected crash result input is extracted as expected."""
    from clusterfuzz._internal.crash_analysis.crash_result import CrashResult
    from clusterfuzz.stacktraces import CrashInfo
    stacktrace = (
        '==14970==ERROR: AddressSanitizer: heap-buffer-overflow on address '
        '0x61b00001f7d0 at pc 0x00000064801b bp 0x7ffce478dbd0 sp '
        '0x7ffce478dbc8 READ of size 4 at 0x61b00001f7d0 thread T0\n'
        '#0 0x64801a in frame0() src/test.cpp:1819:15\n'
        '#1 0x647ac5 in frame1() src/test.cpp:1954:25\n'
        '#2 0xb1dee7 in frame2() src/test.cpp:160:9\n'
        '#3 0xb1ddd8 in frame3() src/test.cpp:148:34\n')
    crash_result = CrashResult(1, 1.1, stacktrace)
    mock_min_state = CrashInfo()
    mock_min_state.crash_type = 'Heap-buffer-overflow'
    mock_min_state.crash_address = '0x61b00001f7d0'
    mock_min_state.crash_state = 'frame0\nframe1\nframe2\n'
    mock_min_state.crash_stacktrace = \
      '+----------------------------------------Release Build Stacktrace' \
      '----------------------------------------+\n%s' % stacktrace
    filtered_stacktrace = mock_min_state.crash_stacktrace

    self.mock.get_stacktrace.return_value = None  # This return value does not matter
    self.mock.get_crash_stacktrace_output.return_value = None  # This return value does not matter
    self.mock.get_symbolized_data.return_value = mock_min_state
    self.mock.filter_stacktrace.return_value = filtered_stacktrace
    command = ''  # This value does not matter
    expected = {
        'crash_type': 'Heap-buffer-overflow',
        'crash_address': '0x61b00001f7d0',
        'crash_state': 'frame0\nframe1\nframe2\n',
        'crash_stacktrace':
            '+----------------------------------------Release Build Stacktrace'
            '----------------------------------------+\n%s' % stacktrace,
    }
    self.assertEqual(
        expected,
        minimize_task._extract_crash_result(  # pylint: disable=protected-access
            crash_result, command, self.minimize_task_input))

  def test_null_crash_result_raises_error(self):
    """Test a null crash result input raises an error as expected."""
    crash_result = None
    command = ''

    with self.assertRaises(errors.BadStateError):
      minimize_task._extract_crash_result(  # pylint: disable=protected-access
          crash_result, command, self.minimize_task_input)


@test_utils.with_cloud_emulators('datastore')
class UTaskPostprocessTest(unittest.TestCase):
  """Tests for utask_postprocess."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.utasks.minimize_task.finalize_testcase',
        'clusterfuzz._internal.system.environment.is_engine_fuzzer_job',
        'clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
    ])

  def _get_generic_input(self):
    """Creates a generic uworker_input."""
    testcase = data_types.Testcase()
    testcase.put()
    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput(
        testcase_blob_name='testcase_blob_name',
        stacktrace_blob_name='stacktrace_blob_name')
    uworker_input = uworker_msg_pb2.Input(
        job_type='job_type',
        testcase_id=str(testcase.key.id()),
        minimize_task_input=minimize_task_input,
        testcase=uworker_io.entity_to_protobuf(testcase))
    return uworker_input

  def test_error_does_not_finalize_testcase(self):
    """Checks that an output with an error does not finalize a testcase."""
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self._get_generic_input(),
        error_type=uworker_msg_pb2.ErrorType.UNHANDLED)
    minimize_task.utask_postprocess(uworker_output)
    self.assertFalse(self.mock.finalize_testcase.called)
    self.mock.delete_blob.assert_has_calls(
        [mock.call('testcase_blob_name'),
         mock.call('stacktrace_blob_name')])

  def test_generic_output_finalizes_testcase(self):
    """Checks that an output with all critical fields finalizes a testcase."""
    self.mock.finalize_testcase.return_value = None
    self.mock.is_engine_fuzzer_job.return_value = False
    last_crash_result_dict = {
        'crash_type': 'type',
        'crash_state': 'state',
        'crash_stacktrace': 'BLOB_KEY=some-key1'
    }
    minimize_task_output = uworker_msg_pb2.MinimizeTaskOutput(
        last_crash_result_dict=last_crash_result_dict,
        minimized_keys='some-key2')
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self._get_generic_input(),
        minimize_task_output=minimize_task_output)

    minimize_task.utask_postprocess(uworker_output)

    self.assertTrue(self.mock.finalize_testcase.called)
    # delete_blob shouldn't be called here since minimize_task_output
    # contains blob keys for uploaded testcase and stacktrace.
    self.assertFalse(self.mock.delete_blob.called)

  def test_invalid_testcase_does_not_raise(self):
    """Checks that an output with a non-existent testcase id returns cleanly."""
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self._get_generic_input())
    uworker_output.uworker_input.testcase_id = '999999'
    minimize_task.utask_postprocess(uworker_output)
    self.assertFalse(self.mock.finalize_testcase.called)

  @mock.patch('clusterfuzz._internal.base.tasks.add_task')
  def test_zero_work_deadline_exceeded_reschedules_without_consuming_attempts(
      self, mock_add_task):
    """Tests zero-work deadline exceeded reschedules without using attempts."""
    testcase = data_types.Testcase(fuzzed_keys='NA', minimized_keys='')
    testcase.set_metadata(
        'minimization_phase',
        minimize_task.MinimizationPhase.MAIN_FILE,
        update_testcase=False)
    testcase.set_metadata(
        'minimization_deadline_exceeded_attempts', 3, update_testcase=False)
    testcase.put()
    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput(
        testcase_blob_name='testcase_blob_name',
        stacktrace_blob_name='stacktrace_blob_name')
    uworker_input = uworker_msg_pb2.Input(
        job_type='job_type',
        testcase_id=str(testcase.key.id()),
        minimize_task_input=minimize_task_input,
        testcase=uworker_io.entity_to_protobuf(testcase))
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=uworker_input,
        minimize_task_output=uworker_msg_pb2.MinimizeTaskOutput(),
        error_type=uworker_msg_pb2.ErrorType.
        MINIMIZE_DEADLINE_EXCEEDED_IN_MAIN_FILE_PHASE,
        error_message='Timed out before starting minimization phases.')

    minimize_task.utask_postprocess(uworker_output)

    self.mock.finalize_testcase.assert_not_called()
    self.mock.delete_blob.assert_has_calls(
        [mock.call('testcase_blob_name'),
         mock.call('stacktrace_blob_name')])
    mock_add_task.assert_called_once_with('minimize', str(testcase.key.id()),
                                          'job_type')
    updated = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertEqual(
        3, updated.get_metadata('minimization_deadline_exceeded_attempts'))
    self.assertEqual(minimize_task.MinimizationPhase.MAIN_FILE,
                     updated.get_metadata('minimization_phase'))
    self.assertEqual('', updated.minimized_keys)

  @mock.patch('clusterfuzz._internal.base.tasks.add_task')
  def test_gesture_timeout_increments_attempts_and_preserves_phase(
      self, mock_add_task):
    """Tests gesture timeout increments attempts and keeps phase at GESTURES."""
    testcase = data_types.Testcase(gestures=['click', 'scroll'])
    testcase.set_metadata(
        'minimization_phase',
        minimize_task.MinimizationPhase.GESTURES,
        update_testcase=False)
    testcase.put()
    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput(
        testcase_blob_name='testcase_blob_name',
        stacktrace_blob_name='stacktrace_blob_name')
    uworker_input = uworker_msg_pb2.Input(
        job_type='job_type',
        testcase_id=str(testcase.key.id()),
        minimize_task_input=minimize_task_input,
        testcase=uworker_io.entity_to_protobuf(testcase))
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=uworker_input,
        minimize_task_output=uworker_msg_pb2.MinimizeTaskOutput(
            gestures=['click']),
        error_type=uworker_msg_pb2.ErrorType.MINIMIZE_DEADLINE_EXCEEDED,
        error_message='Timed out during gesture minimization.')

    minimize_task.utask_postprocess(uworker_output)

    mock_add_task.assert_called_once_with('minimize', str(testcase.key.id()),
                                          'job_type')
    updated = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertEqual(
        1, updated.get_metadata('minimization_deadline_exceeded_attempts'))
    self.assertEqual(minimize_task.MinimizationPhase.GESTURES,
                     updated.get_metadata('minimization_phase'))
    self.assertEqual(['click'], updated.gestures)

  @mock.patch('clusterfuzz._internal.bot.tasks.task_creation.'
              'create_postminimize_tasks')
  @mock.patch('clusterfuzz._internal.base.tasks.add_task')
  def test_gesture_timeout_at_max_attempts_skips_minimization(
      self, mock_add_task, mock_create_postminimize_tasks):
    """Tests gesture timeout at retry cap skips minimization without retrying."""
    testcase = data_types.Testcase(
        fuzzed_keys='NA', minimized_keys='', gestures=['click', 'scroll'])
    testcase.set_metadata(
        'minimization_phase',
        minimize_task.MinimizationPhase.GESTURES,
        update_testcase=False)
    testcase.set_metadata(
        'minimization_deadline_exceeded_attempts',
        minimize_task.MAX_DEADLINE_EXCEEDED_ATTEMPTS,
        update_testcase=False)
    testcase.put()
    minimize_task_input = uworker_msg_pb2.MinimizeTaskInput(
        testcase_blob_name='testcase_blob_name',
        stacktrace_blob_name='stacktrace_blob_name')
    uworker_input = uworker_msg_pb2.Input(
        job_type='job_type',
        testcase_id=str(testcase.key.id()),
        minimize_task_input=minimize_task_input,
        testcase=uworker_io.entity_to_protobuf(testcase))
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=uworker_input,
        minimize_task_output=uworker_msg_pb2.MinimizeTaskOutput(
            gestures=['click']),
        error_type=uworker_msg_pb2.ErrorType.MINIMIZE_DEADLINE_EXCEEDED,
        error_message='Timed out during gesture minimization.')

    minimize_task.utask_postprocess(uworker_output)

    mock_add_task.assert_not_called()
    mock_create_postminimize_tasks.assert_called_once()
    updated = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertEqual('NA', updated.minimized_keys)
    self.assertEqual(minimize_task.MinimizationPhase.GESTURES,
                     updated.get_metadata('minimization_phase'))
    self.assertEqual(
        minimize_task.MAX_DEADLINE_EXCEEDED_ATTEMPTS,
        updated.get_metadata('minimization_deadline_exceeded_attempts'))
    self.assertEqual(['click'], updated.gestures)


@test_utils.with_cloud_emulators('datastore')
class UTaskMainTest(unittest.TestCase):
  """Tests for minimize_worker.UTaskMain."""

  def setUp(self):
    helpers.patch_environ(self)

  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.check_app_path',
      return_value=False)
  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.setup_build')
  @mock.patch('clusterfuzz._internal.bot.tasks.setup.preprocess_setup_testcase')
  @mock.patch('clusterfuzz._internal.bot.tasks.setup.setup_testcase')
  def test_check_app_path_exit(self, setup_testcase, preprocess_setup_testcase,
                               setup_build, check_app_path):
    """Tests that the path taken when check_app_path returns False, works as
    expected."""
    preprocess_setup_testcase.return_value = None
    setup_testcase.return_value = ([], '/path', None)
    del setup_build
    del check_app_path
    testcase = data_types.Testcase(trusted=True)
    testcase.put()
    environment.set_value('FAIL_WAIT', 10)
    uworker_input = uworker_msg_pb2.Input(
        testcase=uworker_io.entity_to_protobuf(testcase))
    uworker_output = minimize_task.utask_main(uworker_input)
    self.assertEqual(uworker_output.error_type,
                     uworker_msg_pb2.ErrorType.MINIMIZE_SETUP)

  @mock.patch('clusterfuzz._internal.base.utils.'
              'get_file_contents_with_fatal_error_on_failure')
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.minimize_gestures')
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.'
      'check_for_initial_crash',
      return_value=('state', False, [1.0]))
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.TestRunner.run',
      return_value=crash_result_lib.CrashResult(1, 1.0, 'stack'))
  @mock.patch(
      'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
      return_value=100.0)
  @mock.patch(
      'clusterfuzz._internal.system.environment.is_engine_fuzzer_job',
      return_value=False)
  @mock.patch(
      'clusterfuzz._internal.system.environment.is_libfuzzer_job',
      return_value=False)
  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.check_app_path',
      return_value=True)
  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.setup_build',
      return_value=True)
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.setup.setup_testcase',
      return_value=([], '/path', None))
  def test_timeout_during_gestures_does_not_advance_phase_to_main_file(
      self, mock_setup_testcase, mock_setup_build, mock_check_app_path,
      mock_is_libfuzzer, mock_is_engine, mock_get_deadline, mock_run,
      mock_check_initial_crash, mock_minimize_gestures, mock_get_file_contents):
    """Tests gesture timeout returns without advancing phase to MAIN_FILE."""
    del (mock_setup_testcase, mock_setup_build, mock_check_app_path,
         mock_is_libfuzzer, mock_is_engine, mock_get_deadline, mock_run,
         mock_check_initial_crash)
    current_time = {'value': 50.0}

    def fake_minimize_gestures(test_runner, testcase):
      del test_runner, testcase
      current_time['value'] = 200.0
      return ['click']

    mock_minimize_gestures.side_effect = fake_minimize_gestures
    environment.set_value('CRASH_RETRIES', 1)
    environment.set_value('WARMUP_TIMEOUT', 10)
    environment.set_value('FUZZ_INPUTS', '/tmp/inputs')
    testcase = data_types.Testcase(trusted=True, gestures=['click', 'scroll'])
    testcase.put()
    uworker_input = uworker_msg_pb2.Input(
        testcase_id=str(testcase.key.id()),
        job_type='job_type',
        minimize_task_input=uworker_msg_pb2.MinimizeTaskInput(),
        testcase=uworker_io.entity_to_protobuf(testcase))

    with mock.patch('time.time', side_effect=lambda: current_time['value']):
      output = minimize_task.utask_main(uworker_input)

    self.assertEqual(uworker_msg_pb2.ErrorType.MINIMIZE_DEADLINE_EXCEEDED,
                     output.error_type)
    self.assertFalse(output.minimize_task_output.HasField('minimization_phase'))
    self.assertEqual(['click'], list(output.minimize_task_output.gestures))
    mock_get_file_contents.assert_not_called()

  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.minimize_task.'
              'store_minimized_testcase')
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.minimize_main_file')
  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.minimize_task.'
              'check_for_initial_crash')
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.TestRunner.run',
      return_value=crash_result_lib.CrashResult(1, 1.0, 'stack'))
  @mock.patch(
      'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
      return_value=100.0)
  @mock.patch(
      'clusterfuzz._internal.system.environment.is_engine_fuzzer_job',
      return_value=False)
  @mock.patch(
      'clusterfuzz._internal.system.environment.is_libfuzzer_job',
      return_value=False)
  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.check_app_path',
      return_value=True)
  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.setup_build',
      return_value=True)
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.setup.setup_testcase',
      return_value=([], '/path', None))
  def test_post_warmup_expired_deadline_skips_phases_and_preserves_phase(
      self, mock_setup_testcase, mock_setup_build, mock_check_app_path,
      mock_is_libfuzzer, mock_is_engine, mock_get_deadline, mock_run,
      mock_check_initial_crash, mock_minimize_main_file, mock_store_minimized):
    """Tests post-warmup expired deadline skips phases and preserves phase."""
    del (mock_setup_testcase, mock_setup_build, mock_check_app_path,
         mock_is_libfuzzer, mock_is_engine, mock_get_deadline, mock_run)
    current_time = {'value': 50.0}

    def fake_initial_crash(*args, **kwargs):
      del args, kwargs
      current_time['value'] = 200.0
      return ('state', False, [1.0])

    mock_check_initial_crash.side_effect = fake_initial_crash
    environment.set_value('CRASH_RETRIES', 1)
    environment.set_value('WARMUP_TIMEOUT', 10)
    environment.set_value('FUZZ_INPUTS', '/tmp/inputs')
    testcase = data_types.Testcase(trusted=True, gestures=['click'])
    testcase.set_metadata(
        'minimization_phase',
        minimize_task.MinimizationPhase.MAIN_FILE,
        update_testcase=False)
    testcase.put()
    uworker_input = uworker_msg_pb2.Input(
        testcase_id=str(testcase.key.id()),
        job_type='job_type',
        minimize_task_input=uworker_msg_pb2.MinimizeTaskInput(),
        testcase=uworker_io.entity_to_protobuf(testcase))

    with mock.patch('time.time', side_effect=lambda: current_time['value']):
      output = minimize_task.utask_main(uworker_input)

    self.assertEqual(
        uworker_msg_pb2.ErrorType.MINIMIZE_DEADLINE_EXCEEDED_IN_MAIN_FILE_PHASE,
        output.error_type)
    self.assertFalse(output.minimize_task_output.HasField('minimization_phase'))
    self.assertFalse(output.minimize_task_output.HasField('minimized_keys'))
    mock_minimize_main_file.assert_not_called()
    mock_store_minimized.assert_not_called()

  @mock.patch(
      'clusterfuzz._internal.build_management.build_manager.setup_build')
  @mock.patch('clusterfuzz._internal.bot.tasks.setup.setup_testcase')
  @mock.patch('time.time', return_value=100.0)
  @mock.patch(
      'clusterfuzz._internal.base.tasks.get_task_completion_deadline',
      return_value=100.0)
  def test_expired_deadline_at_entry_returns_timeout_without_setup(
      self, mock_get_deadline, mock_time, mock_setup_testcase,
      mock_setup_build):
    """Tests expired deadline at entry returns timeout without running setup."""
    del mock_get_deadline, mock_time
    testcase = data_types.Testcase(trusted=True, gestures=['click'])
    testcase.set_metadata(
        'minimization_phase',
        minimize_task.MinimizationPhase.GESTURES,
        update_testcase=False)
    testcase.put()
    uworker_input = uworker_msg_pb2.Input(
        testcase_id=str(testcase.key.id()),
        job_type='job_type',
        minimize_task_input=uworker_msg_pb2.MinimizeTaskInput(),
        testcase=uworker_io.entity_to_protobuf(testcase))

    output = minimize_task.utask_main(uworker_input)

    self.assertEqual(
        uworker_msg_pb2.ErrorType.MINIMIZE_DEADLINE_EXCEEDED_IN_MAIN_FILE_PHASE,
        output.error_type)
    self.assertFalse(output.HasField('minimize_task_output'))
    mock_setup_testcase.assert_not_called()
    mock_setup_build.assert_not_called()


@test_utils.with_cloud_emulators('datastore')
class JsMinimizeTest(unittest.TestCase):
  """JS minimization unit tests."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_irreducible_input(self):
    """Test that unicode minimizer does nothing when
    the crash is due to escape."""

    def mock_test_function_unicode_dependent(data_file):
      """If crash -> False, otherwise -> True."""
      with open(data_file, 'rb') as f:
        data = f.read()

      if data == b'consol\\u0065.log(42);':
        return False
      return True

    self.assertEqual(
        minimize_task.do_js_minimization(mock_test_function_unicode_dependent,
                                         None, b'consol\\u0065.log(42);', None,
                                         1, 20, None),
        b'consol\\u0065.log(42);')

  def test_reducible_input(self):
    """Test that unicode minimizer removes escape
    if the crash is not due to it."""

    def mock_test_function_unicode_independent(data_file):
      """If crash -> False, otherwise -> True."""
      with open(data_file, 'rb') as f:
        data = f.read()

      if data in (b'consol\\u0065.log(42);', b'console.log(42);'):
        return False
      return True

    self.assertEqual(
        minimize_task.do_js_minimization(mock_test_function_unicode_independent,
                                         None, b'consol\\u0065.log(42);', None,
                                         1, 20, None), b'console.log(42);')

  @mock.patch(
      'clusterfuzz._internal.bot.minimizer.unicode_minimizer.UnicodeMinimizer._execute'
  )
  def test_unicode_minimizer_throws(self, mock_execute):
    """If there was an error in unicode minimizer, we simply return original data.
    The error shouldn't happen in production, but we don't want to block JS minimization pipeline on it in any case."""

    mock_execute.side_effect = minimizer_errors.TokenizationFailureError(
        'Unicode Minimizer')

    self.assertEqual(
        minimize_task.do_unicode_minimization(None, None, b'test data', None, 1,
                                              20, None), b'test data')

    mock_execute.assert_called_once()


@test_utils.with_cloud_emulators('datastore')
class UpdateTestcaseTest(unittest.TestCase):
  """Tests for update_testcase."""

  def test_gestures(self):
    """Test that gestures save correctly."""
    testcase = data_types.Testcase()
    testcase.put()
    gestures = ['mousemove_relative --sync,-86 -57']
    minimize_task_output = uworker_msg_pb2.MinimizeTaskOutput(
        gestures=['mousemove_relative --sync,-86 -57'])
    uworker_input = uworker_msg_pb2.Input(testcase_id=str(testcase.key.id()))
    output = uworker_msg_pb2.Output(
        minimize_task_output=minimize_task_output, uworker_input=uworker_input)
    minimize_task.update_testcase(output)
    testcase = testcase.key.get()
    self.assertEqual(gestures, testcase.gestures)


class UpdateTestcaseMemoryToolOptionsTest(unittest.TestCase):
  """Tests for _update_testcase_memory_tool_options."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.system.environment.platform',
    ])
    self.mock.platform.return_value = 'LINUX'
    self.testcase = data_types.Testcase()
    self.environ_before = dict(os.environ)

  def _update(self, memory_tool_options):
    minimize_task._update_testcase_memory_tool_options(  # pylint: disable=protected-access
        self.testcase, memory_tool_options)

  def test_memory_tool_options(self):
    """Test that memory tool options are stored as before, without changing the
    environment."""
    self._update({
        'ASAN_OPTIONS': 'redzone=64:symbolize=1',
        'UBSAN_OPTIONS': '',
    })
    self.assertEqual({
        'ASAN_OPTIONS': {
            'redzone': 64,
            'symbolize': 1
        },
        'UBSAN_OPTIONS': {},
    }, self.testcase.get_metadata('env'))
    self.assertEqual(self.environ_before, dict(os.environ))
    self.mock.error.assert_not_called()

  def test_unexpected_variable(self):
    """Test that variables other than memory tool options are dropped and that
    the environment is not changed."""
    self._update({
        'CF_TRIAGE_MARKER': 'marker=1',
        'ASAN_OPTIONS': 'redzone=64',
    })
    self.assertEqual({
        'ASAN_OPTIONS': {
            'redzone': 64
        }
    }, self.testcase.get_metadata('env'))
    self.assertNotIn('CF_TRIAGE_MARKER', os.environ)
    self.assertEqual(self.environ_before, dict(os.environ))
    self.mock.error.assert_called_once()

  def test_only_unexpected_variables(self):
    """Test that no env metadata is stored if only unexpected variables are
    passed."""
    self._update({'CF_TRIAGE_MARKER': 'marker=1'})
    self.assertIsNone(self.testcase.get_metadata('env'))
    self.assertEqual(self.environ_before, dict(os.environ))

  def test_malformed_value(self):
    """Test that a malformed value does not raise and is not stored."""
    self._update({
        'ASAN_OPTIONS': 'marker',
        'UBSAN_OPTIONS': 'halt_on_error=1',
    })
    self.assertEqual({
        'UBSAN_OPTIONS': {
            'halt_on_error': 1
        }
    }, self.testcase.get_metadata('env'))
    self.assertEqual(self.environ_before, dict(os.environ))
    self.mock.error.assert_called_once()

  def test_non_string_value(self):
    """Test that a value that is not a string does not raise and is not
    stored."""
    self._update({
        'ASAN_OPTIONS': b'\xff',
        'UBSAN_OPTIONS': 'halt_on_error=1',
    })
    self.assertEqual({
        'UBSAN_OPTIONS': {
            'halt_on_error': 1
        }
    }, self.testcase.get_metadata('env'))
    self.assertEqual(self.environ_before, dict(os.environ))
    self.mock.error.assert_called_once()

  def test_rejected_value(self):
    """Test that a value with an invalid character or an invalid option name
    is dropped, without changing the environment."""
    for value in ('a=b\x00c', 'a=1\nb=2', '=1',
                  '__type__=date:year=2020:month=1:day=1'):
      with self.subTest(value=value):
        self.testcase = data_types.Testcase()
        self.mock.error.reset_mock()
        self._update({
            'ASAN_OPTIONS': value,
            'UBSAN_OPTIONS': 'halt_on_error=1',
        })
        self.assertEqual({
            'UBSAN_OPTIONS': {
                'halt_on_error': 1
            }
        }, self.testcase.get_metadata('env'))
        self.assertEqual(self.environ_before, dict(os.environ))
        self.mock.error.assert_called_once()

  def test_round_trip_with_setup(self):
    """Test that whatever is stored can be applied by setup without raising,
    that only the stored memory tool options change the environment, and that
    the default options are used exactly when nothing valid was stored."""
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.'
        'reset_current_memory_tool_options',
    ])
    cases = [
        ('valid', {
            'ASAN_OPTIONS': 'redzone=64',
            'UBSAN_OPTIONS': '',
        }, False, {
            'ASAN_OPTIONS': 'redzone=64'
        }, ['UBSAN_OPTIONS']),
        ('mixed', {
            'CF_TRIAGE_MARKER': 'marker=1',
            'ASAN_OPTIONS': 'a=b\x00c',
            'UBSAN_OPTIONS': 'halt_on_error=1',
        }, False, {
            'UBSAN_OPTIONS': 'halt_on_error=1'
        }, ['ASAN_OPTIONS', 'CF_TRIAGE_MARKER']),
        ('only_invalid', {
            'CF_TRIAGE_MARKER': 'marker=1',
            'ASAN_OPTIONS': '=1',
            'MSAN_OPTIONS': 'a=1\nb=2',
        }, True, {}, ['ASAN_OPTIONS', 'MSAN_OPTIONS', 'CF_TRIAGE_MARKER']),
    ]
    for (name, memory_tool_options, expect_reset, expected_set,
         expected_absent) in cases:
      with self.subTest(name=name):
        os.environ.clear()
        os.environ.update(self.environ_before)
        self.testcase = data_types.Testcase()
        self.mock.reset_current_memory_tool_options.reset_mock()
        self._update(memory_tool_options)
        setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
        self.assertEqual(expect_reset,
                         self.mock.reset_current_memory_tool_options.called)
        if expect_reset:
          self.mock.reset_current_memory_tool_options.assert_called_once()

        for key, value in expected_set.items():
          self.assertEqual(value, os.environ.get(key))
        for key in expected_absent:
          self.assertNotIn(key, os.environ)
        expected_environ = dict(self.environ_before)
        for key in expected_absent:
          expected_environ.pop(key, None)
        expected_environ.update(expected_set)
        self.assertEqual(expected_environ, dict(os.environ))


class CalculatePerTestTimeoutTest(unittest.TestCase):
  """Verifies per-test minimization timeout calculation from warmup crashes."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_adds_crash_analysis_overhead_and_buffer(self):
    """Verifies the timeout equals the slowest warmup crash plus crash analysis
    time and a 1s buffer when LSAN is disabled."""
    environment.set_value('LSAN', False)

    timeout = minimize_task._calculate_per_test_timeout(  # pylint: disable=protected-access
        crash_times=[3.2, 4.7, 4.1],
        max_timeout=10.0)

    self.assertEqual(timeout, 4.7 + process_handler.CRASH_ANALYSIS_TIME + 1)

  def test_adds_lsan_overhead_when_lsan_enabled(self):
    """Verifies the timeout also adds LSAN analysis time on top of standard
    crash analysis time when LSAN is enabled."""
    environment.set_value('LSAN', True)

    timeout = minimize_task._calculate_per_test_timeout(  # pylint: disable=protected-access
        crash_times=[3.2, 4.7],
        max_timeout=10.0)

    self.assertEqual(
        timeout, 4.7 + process_handler.CRASH_ANALYSIS_TIME +
        process_handler.LSAN_ANALYSIS_TIME + 1)

  def test_caps_timeout_at_max_timeout(self):
    """Verifies slow warmup crashes cap the base timeout at the job limit
    before adding the 1s buffer."""
    environment.set_value('LSAN', False)

    timeout = minimize_task._calculate_per_test_timeout(  # pylint: disable=protected-access
        crash_times=[8.5, 9.2],
        max_timeout=10.0)

    self.assertEqual(timeout, 10.0 + 1)
