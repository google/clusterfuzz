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
"""Tests testcase_manager."""
import datetime
import os
import queue
import shutil
import tempfile
import unittest
from unittest import mock

from pyfakefs import fake_filesystem_unittest

from clusterfuzz import stacktraces
from clusterfuzz._internal.bot import testcase_manager
from clusterfuzz._internal.bot.fuzzers.libFuzzer import \
    constants as libfuzzer_constants
from clusterfuzz._internal.bot.fuzzers.libFuzzer import \
    engine as libfuzzer_engine
from clusterfuzz._internal.bot.untrusted_runner import file_host
from clusterfuzz._internal.build_management import build_manager
from clusterfuzz._internal.crash_analysis.crash_result import CrashResult
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.platforms import android
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from clusterfuzz._internal.tests.test_libs import untrusted_runner_helpers
from clusterfuzz.fuzz import engine


class CreateTestcaseListFileTest(fake_filesystem_unittest.TestCase):
  """Tests for create_testcase_list_file."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)
    environment.set_value('FAIL_RETRIES', 1)

  def test_create(self):
    """Tests creation of testcase list file."""
    self.fs.create_file('/test/aa/bb.txt', contents='')
    self.fs.create_file('/test/aa/cc.txt', contents='')
    self.fs.create_file('/test/aa/aa/dd.txt', contents='')
    self.fs.create_file('/test/aa/aa/files.info', contents='')
    self.fs.create_file('/test/aa/bb/files.chrome.info', contents='')

    testcase_manager.create_testcase_list_file('/test/aa')

    testcase_list_file_path = '/test/aa/files.info'
    self.assertTrue(os.path.exists(testcase_list_file_path))

    expected_files_list = {
        'bb.txt',
        'cc.txt',
        'aa/dd.txt',
    }
    actual_files_list = set(
        open(testcase_list_file_path, encoding='utf-8').read().splitlines())
    self.assertEqual(expected_files_list, actual_files_list)


# pylint: disable=protected-access
class UploadTestcaseOutputTest(fake_filesystem_unittest.TestCase):
  """Tests for logs uploading."""

  def setUp(self):
    """Setup for upload testcase output test."""
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)
    self.testcase_path = '/test/fuzzer/testcase'
    self.fs.create_file(self.testcase_path, contents='')

    environment.set_value('FUZZ_LOGS_BUCKET', 'fake-gcs-logs')
    environment.set_value('FUZZER_NAME', 'fuzzer')
    environment.set_value('JOB_NAME', 'job')
    environment.set_value('APP_REVISION', '123')

    # To be used for generation of date and time when uploading a log.
    fake_utcnow = datetime.datetime(2017, 5, 15, 16, 10, 28, 374119)

    # Original utcfromtimestamp needs to be preserved, as test_helpres does not
    # allow to patch only datetime.datetime.utcnow.
    orig_utcfromtimestamp = datetime.datetime.utcfromtimestamp

    test_helpers.patch(self, [
        'clusterfuzz._internal.build_management.revisions.get_component_range_list',
        'clusterfuzz._internal.google_cloud_utils.storage.write_data',
        'datetime.datetime',
    ])

    self.mock.datetime.utcnow.return_value = fake_utcnow
    self.mock.datetime.utcfromtimestamp.side_effect = orig_utcfromtimestamp
    self.mock.get_component_range_list.return_value = [{
        'component': 'Component',
        'link_text': 'REVISION',
    }, {
        'component': 'Component2',
        'link_text': 'REVISION2',
    }]

  def test_upload_with_timestamp_from_stats(self):
    """Log name should be generated using timestamp value from the stats."""
    mock_gsutil = mock.MagicMock()
    self.mock.write_data.return_value = mock_gsutil

    self.fs.create_file(
        self.testcase_path + '.stats2',
        contents='{"stat": 1000, "timestamp": 1472846341.017923, "kind": '
        '"TestcaseRun", "job": "job", "fuzzer": "fuzzer", '
        '"build_revision": 123}\n')

    environment.set_value('BOT_NAME', 'hostname.company.com')
    crash_result = CrashResult(
        return_code=1, crash_time=5, output='fake output')

    log_time = testcase_manager._get_testcase_time(self.testcase_path)
    testcase_manager.upload_log(crash_result.get_stacktrace(),
                                crash_result.return_code, log_time)

    # Date and time below is derived from 1472846341 timestamp value.
    self.mock.write_data.assert_called_once_with(
        b'Component revisions (build r123):\n'
        b'Component: REVISION\nComponent2: REVISION2\n\n'
        b'Bot name: hostname.company.com\n'
        b'Return code: 1\n\nfake output',
        'gs://fake-gcs-logs/fuzzer/job/2016-09-02/19:59:01:017923.log')

  def test_upload_with_hostname(self):
    """Log name should be generated using current (mocked) timestamp value."""
    mock_gsutil = mock.MagicMock()
    self.mock.write_data.return_value = mock_gsutil
    environment.set_value('BOT_NAME', 'hostname.company.com')

    self.fs.create_file(
        self.testcase_path + '.stats2',
        contents='{"stat": 1000, "kind": "TestcaseRun", "job": "job", '
        '"fuzzer": "fuzzer", "build_revision": 123}\n')

    crash_result = CrashResult(return_code=None, crash_time=None, output=None)
    log_time = testcase_manager._get_testcase_time(self.testcase_path)
    testcase_manager.upload_log(crash_result.get_stacktrace(),
                                crash_result.return_code, log_time)
    self.mock.write_data.assert_called_once_with(
        b'Component revisions (build r123):\n'
        b'Component: REVISION\nComponent2: REVISION2\n\n'
        b'Bot name: hostname.company.com\n'
        b'Return code: None\n\nNo output!',
        'gs://fake-gcs-logs/fuzzer/job/2017-05-15/16:10:28:374119.log')

  def test_upload_with_hostname_and_serial(self):
    """Log name should be generated using current (mocked) timestamp value."""
    mock_gsutil = mock.MagicMock()
    self.mock.write_data.return_value = mock_gsutil
    environment.set_value('BOT_NAME', 'hostname.company.com')
    environment.set_value('OS_OVERRIDE', 'ANDROID_KERNEL')
    environment.set_value('ANDROID_SERIAL', '123456789')

    self.fs.create_file(
        self.testcase_path + '.stats2',
        contents='{"stat": 1000, "kind": "TestcaseRun", "job": "job", '
        '"fuzzer": "fuzzer", "build_revision": 123}\n')

    crash_result = CrashResult(return_code=None, crash_time=None, output=None)
    log_time = testcase_manager._get_testcase_time(self.testcase_path)
    testcase_manager.upload_log(crash_result.get_stacktrace(),
                                crash_result.return_code, log_time)
    self.mock.write_data.assert_called_once_with(
        b'Component revisions (build r123):\n'
        b'Component: REVISION\nComponent2: REVISION2\n\n'
        b'Bot name: hostname.company.com\n'
        b'Device serial: 123456789\n'
        b'Return code: None\n\nNo output!',
        'gs://fake-gcs-logs/fuzzer/job/2017-05-15/16:10:28:374119.log')

  def test_upload_without_timestamp(self):
    """Log name should be generated using current (mocked) timestamp value."""
    mock_gsutil = mock.MagicMock()
    self.mock.write_data.return_value = mock_gsutil

    self.fs.create_file(
        self.testcase_path + '.stats2',
        contents='{"stat": 1000, "kind": "TestcaseRun", "job": "job", '
        '"fuzzer": "fuzzer", "build_revision": 123}\n')

    environment.set_value('BOT_NAME', 'hostname.company.com')
    crash_result = CrashResult(return_code=None, crash_time=None, output=None)
    log_time = testcase_manager._get_testcase_time(self.testcase_path)
    testcase_manager.upload_log(crash_result.get_stacktrace(),
                                crash_result.return_code, log_time)
    self.mock.write_data.assert_called_once_with(
        b'Component revisions (build r123):\n'
        b'Component: REVISION\nComponent2: REVISION2\n\n'
        b'Bot name: hostname.company.com\n'
        b'Return code: None\n\nNo output!',
        'gs://fake-gcs-logs/fuzzer/job/2017-05-15/16:10:28:374119.log')

  def test_upload_without_component_revisions(self):
    """Log should contain message on empty component revisions."""
    self.mock.get_component_range_list.return_value = []

    mock_gsutil = mock.MagicMock()
    self.mock.write_data.return_value = mock_gsutil

    self.fs.create_file(
        self.testcase_path + '.stats2',
        contents='{"stat": 1000, "timestamp": 1472846341.017923, "kind": '
        '"TestcaseRun", "job": "job", "fuzzer": "fuzzer", '
        '"build_revision": 123}\n')

    environment.set_value('BOT_NAME', 'hostname.company.com')
    crash_result = CrashResult(
        return_code=1, crash_time=5, output='fake output')
    log_time = testcase_manager._get_testcase_time(self.testcase_path)
    testcase_manager.upload_log(crash_result.get_stacktrace(),
                                crash_result.return_code, log_time)

    # Date and time below is derived from 1472846341 timestamp value.
    self.mock.write_data.assert_called_once_with(
        b'Component revisions (build r123):\n'
        b'Not available.\n\n'
        b'Bot name: hostname.company.com\n'
        b'Return code: 1\n\nfake output',
        'gs://fake-gcs-logs/fuzzer/job/2016-09-02/19:59:01:017923.log')

  def test_upload_skips_prepare_when_bucket_unset(self):
    """upload_log should skip revision lookup when FUZZ_LOGS_BUCKET is unset."""
    environment.remove_key('FUZZ_LOGS_BUCKET')
    testcase_manager.upload_log('fake output', 0, datetime.datetime(2026, 7, 1))
    self.mock.get_component_range_list.assert_not_called()
    self.mock.write_data.assert_not_called()

  def test_upload_uses_provided_header_prefix(self):
    """upload_log should use a provided header_prefix instead of rebuilding
    the header."""
    testcase_manager.upload_log(
        'fake output',
        1,
        datetime.datetime.utcnow(),
        header_prefix='Shared header\n')

    self.mock.get_component_range_list.assert_not_called()
    self.mock.write_data.assert_called_once_with(
        b'Shared header\nReturn code: 1\n\nfake output',
        'gs://fake-gcs-logs/fuzzer/job/2017-05-15/16:10:28:374119.log')


class ConvertDependencyUrlToLocalPathTest(unittest.TestCase):
  """Tests convert_dependency_url_to_local_path."""

  def setUp(self):
    test_helpers.patch_environ(self)
    environment.set_value('FUZZ_INPUTS', '/mnt/scratch0')

    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.webserver.http_server.get_absolute_testcase_file',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.base.utils.normalize_path',
    ])
    self.mock.normalize_path.side_effect = lambda x: x

  def test_file_match_android(self):
    """Tests matching a file URL."""
    self.mock.platform.return_value = 'ANDROID'
    testcases_dir = android.app.get_testcases_directory()
    self.assertEqual(
        '/mnt/scratch0/test.html',
        testcase_manager.convert_dependency_url_to_local_path(
            f'file://{testcases_dir}/test.html'))
    self.mock.normalize_path.assert_called_once_with('/mnt/scratch0/test.html')

  def test_file_match_linux(self):
    """Tests matching a file URL."""
    self.mock.platform.return_value = 'LINUX'
    self.assertEqual(
        '/mnt/scratch0/test.html',
        testcase_manager.convert_dependency_url_to_local_path(
            'file:///mnt/scratch0/test.html'))
    self.mock.normalize_path.assert_called_once_with('/mnt/scratch0/test.html')

  def test_file_match_windows(self):
    """Tests matching a file URL."""
    self.mock.platform.return_value = 'WINDOWS'
    self.assertEqual(
        'C:/test/test.html',
        testcase_manager.convert_dependency_url_to_local_path(
            'file:///C:/test/test.html'))
    self.mock.normalize_path.assert_called_once_with('C:/test/test.html')

  def test_url_match_any_ip_and_port(self):
    """Tests matching a URL (any ip and port)."""
    self.mock.get_absolute_testcase_file.return_value = '/path'
    self.assertEqual(
        '/path',
        testcase_manager.convert_dependency_url_to_local_path(
            'http://10.240.1.237:8002/test/test.html'))
    self.mock.get_absolute_testcase_file.assert_called_once_with(
        '/test/test.html')
    self.mock.normalize_path.assert_called_once_with('/path')

  def test_url_match_localhost(self):
    """Tests matching a URL (localhost)."""
    self.mock.get_absolute_testcase_file.return_value = '/path'
    self.assertEqual(
        '/path',
        testcase_manager.convert_dependency_url_to_local_path(
            'http://localhost/test/test.html'))
    self.mock.get_absolute_testcase_file.assert_called_once_with(
        '/test/test.html')
    self.mock.normalize_path.assert_called_once_with('/path')

  def test_url_match_127_0_0_1(self):
    """Tests matching a URL (127.0.0.1)."""
    self.mock.get_absolute_testcase_file.return_value = '/path'
    self.assertEqual(
        '/path',
        testcase_manager.convert_dependency_url_to_local_path(
            'http://127.0.0.1/test/test.html'))
    self.mock.get_absolute_testcase_file.assert_called_once_with(
        '/test/test.html')
    self.mock.normalize_path.assert_called_once_with('/path')

  def test_url_match_127_0_0_1_with_port(self):
    """Tests matching a URL (127.0.0.1)."""
    self.mock.get_absolute_testcase_file.return_value = '/path'
    self.assertEqual(
        '/path',
        testcase_manager.convert_dependency_url_to_local_path(
            'http://127.0.0.1:8000/test/test.html'))
    self.mock.get_absolute_testcase_file.assert_called_once_with(
        '/test/test.html')
    self.mock.normalize_path.assert_called_once_with('/path')

  def test_not_match(self):
    """Tests not matching."""
    self.assertIsNone(
        testcase_manager.convert_dependency_url_to_local_path(
            'http://www.google.com/test.'))
    self.assertIsNone(
        testcase_manager.convert_dependency_url_to_local_path('random'))
    self.assertEqual(0, self.mock.normalize_path.call_count)


class GetResourcePathsTest(unittest.TestCase):
  """Tests get_resource_paths."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.testcase_manager.convert_dependency_url_to_local_path',
    ])
    self.mock.convert_dependency_url_to_local_path.side_effect = lambda x: x

  def test_get(self):
    """Tests getting resource paths."""
    # pylint: disable=line-too-long
    output = (
        '[54110:54110:0802/103321.557701:VERBOSE1:gles2_cmd_decoder.cc(3412)] GL_EXT_packed_depth_stencil supported.\n'
        '[54110:54110:0802/103321.577720:VERBOSE1:gles2_cmd_decoder.cc(3412)] GL_EXT_packed_depth_stencil supported.\n'
        '[54041:54075:0802/103321.618566:VERBOSE1:network_delegate.cc(31)] NetworkDelegate::NotifyBeforeURLRequest: '
        'file:///projects/chromium/src/third_party/WebKit/LayoutTests/paint/invalidation/resources/text-based-repaint.js\n'
        '[54041:54075:0802/103321.618677:VERBOSE1:network_delegate.cc(31)] NetworkDelegate::NotifyBeforeURLRequest: '
        'file:///projects/chromium/src/third_party/WebKit/LayoutTests/paint/invalidation/resources/text-based-repaint.js\n'
        '[54041:54075:0802/103321.618765:VERBOSE1:network_delegate.cc(31)] NetworkDelegate::NotifyBeforeURLRequest: '
        'file:///projects/chromium/src/third_party/WebKit/LayoutTests/resources/test-harness.js\n'
        '[1:1:0802/103321.658122:VERBOSE1:script_context.cc(110)] Created context:\r\n'
        '[3408:4060:0807/053137.661:54090359:VERBOSE1:network_delegate.cc(31)] NetworkDelegate::NotifyBeforeURLRequest: '
        'http://127.0.0.1:8000/fuzzer-common-data-bundles/webkit/layouttests/fast/canvas/fuzz-http-11.html\r\n'
        'V/chromium( 8530): [VERBOSE1:network_delegate.cc(31)] NetworkDelegate::NotifyBeforeURLRequest: https://en.m.wikipedia.org\n'
        '[36633:36655:1008/094348.879824:VERBOSE1:file_url_loader_factory.cc(441)] FileURLLoader::Start: file:///tmp/test.js'
    )

    result = testcase_manager.get_resource_paths(output)
    self.assertEqual(5, len(result))
    self.assertEqual({
        'file:///projects/chromium/src/third_party/WebKit/LayoutTests/paint/invalidation/resources/text-based-repaint.js',
        'file:///projects/chromium/src/third_party/WebKit/LayoutTests/resources/test-harness.js',
        'http://127.0.0.1:8000/fuzzer-common-data-bundles/webkit/layouttests/fast/canvas/fuzz-http-11.html',
        'https://en.m.wikipedia.org',
        'file:///tmp/test.js',
    }, set(result))
    self.mock.convert_dependency_url_to_local_path.assert_has_calls([
        mock.call(
            'file:///projects/chromium/src/third_party/WebKit/LayoutTests/paint/invalidation/resources/text-based-repaint.js'
        ),
        mock.call(
            'file:///projects/chromium/src/third_party/WebKit/LayoutTests/resources/test-harness.js'
        ),
        mock.call(
            'http://127.0.0.1:8000/fuzzer-common-data-bundles/webkit/layouttests/fast/canvas/fuzz-http-11.html'
        ),
        mock.call('https://en.m.wikipedia.org')
    ])
    # pylint: enable=line-too-long


class GetCrashOutputTest(unittest.TestCase):
  """Tests _get_crash_output."""

  def test_none(self):
    self.assertEqual(None, testcase_manager._get_crash_output(None))  # pylint: disable=protected-access

  def test_no_end_marker(self):
    self.assertEqual('abc\ndef', testcase_manager._get_crash_output('abc\ndef'))  # pylint: disable=protected-access

  def test_end_marker(self):
    self.assertEqual(
        'abc\ndef\n',
        testcase_manager._get_crash_output(  # pylint: disable=protected-access
            'abc\ndef\nCRASH OUTPUT ENDS HERE\nghi'))


def mock_get_crash_data(output, symbolize_flag=True):  # pylint: disable=unused-argument
  """Mock get_crash_data."""
  if 'crash' in output:
    stack_analyzer_state = stacktraces.CrashInfo()
    stack_analyzer_state.crash_state = 'state'
    stack_analyzer_state.crash_type = 'Null-dereference'
    stack_analyzer_state.crash_stacktrace = output
    return stack_analyzer_state

  return stacktraces.CrashInfo()


@test_utils.with_cloud_emulators('datastore')
class TestcaseRunningTest(fake_filesystem_unittest.TestCase):
  """Tests for running testcases."""

  GREYBOX_FUZZER_NO_CRASH = 'Command: cmd\nTime ran: 0\n\noutput'
  GREYBOX_FUZZER_CRASH = 'Command: cmd\nTime ran: 1\n\ncrash'

  def setUp(self):
    """Setup for testcase running test."""
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)

    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.fuzzers.engine_common.find_fuzzer_path',
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_analyzer.get_crash_data',
        'clusterfuzz._internal.system.process_handler.run_process',
        'clusterfuzz._internal.system.process_handler.'
        'terminate_stale_application_instances',
        'clusterfuzz.fuzz.engine.get',
        'clusterfuzz._internal.metrics.logs.info',
    ])

    os.environ['CRASH_RETRIES'] = '3'
    os.environ['FAIL_RETRIES'] = '3'
    os.environ['BOT_TMPDIR'] = '/bot/tmp'
    os.environ['TEST_TMPDIR'] = '/bot/tmp'
    os.environ['USER_PROFILE_ROOT_DIR'] = '/user-profiles'
    os.environ['APP_NAME'] = 'app_name'
    os.environ['APP_PATH'] = '/build_dir/app_name'
    os.environ['BUILD_DIR'] = os.environ['APP_DIR'] = '/build_dir'
    os.environ['CRASH_STACKTRACES_DIR'] = '/crashes'
    os.environ['INPUT_DIR'] = '/input'
    os.environ['FUZZER_DIR'] = '/fuzzer'
    os.environ['WARMUP_TIMEOUT'] = '120'
    os.environ['BOT_NAME'] = 'bot_name'
    os.environ['TASK_NAME'] = 'fuzz'

    data_types.FuzzTarget(engine='engine', project=None, binary='target').put()

    self.blackbox_testcase = data_types.Testcase(
        crash_state='state', overridden_fuzzer_name='fuzzer')
    self.greybox_testcase = data_types.Testcase(
        crash_state='state', overridden_fuzzer_name='engine_target')
    self.mock.find_fuzzer_path.return_value = '/build_dir/target'
    self.mock.run_process.return_value = (0, 0, 'output')
    self.mock.get.return_value = None

    self.mock.get_crash_data.side_effect = mock_get_crash_data
    self.fs.create_file('/flags-testcase', contents='-arg1 -arg2')
    self.fs.create_dir('/bot/tmp')

  def test_test_for_crash_with_retries_blackbox_fail(self):
    """Test test_for_crash_with_retries failing to reproduce a crash
    (blackbox)."""
    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.blackbox_testcase),
        self.blackbox_testcase, '/fuzz-testcase', 10)
    self.assertEqual(0, crash_result.return_code)
    self.assertEqual(0, crash_result.crash_time)
    self.assertEqual('output', crash_result.output)
    self.assertEqual(3, self.mock.run_process.call_count)
    self.mock.run_process.assert_has_calls([
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=120),
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=10),
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=10),
    ])
    self.mock.info.assert_has_calls([
        mock.call('No crash occurred (round 1).', output='output'),
        mock.call('No crash occurred (round 2).', output='output'),
        mock.call('No crash occurred (round 3).', output='output'),
        mock.call("Didn't crash at all.")
    ])

  def test_test_for_crash_with_retries_greybox_fail(self):
    """Test test_for_crash_with_retries failing to reproduce a crash
    (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.return_value = engine.ReproduceResult(['cmd'], 0, 0,
                                                                'output')
    self.mock.get.return_value = mock_engine

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        self.greybox_testcase, '/fuzz-testcase', 10)
    self.assertEqual(0, crash_result.return_code)
    self.assertEqual(0, crash_result.crash_time)
    self.assertEqual(self.GREYBOX_FUZZER_NO_CRASH, crash_result.output)
    self.assertEqual(3, mock_engine.reproduce.call_count)
    mock_engine.reproduce.assert_has_calls([
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  120),
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  10),
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  10),
    ])
    self.mock.info.assert_has_calls(
        [
            mock.call(
                'No crash occurred (round 1).',
                output=self.GREYBOX_FUZZER_NO_CRASH),
            mock.call(
                'No crash occurred (round 2).',
                output=self.GREYBOX_FUZZER_NO_CRASH),
            mock.call(
                'No crash occurred (round 3).',
                output=self.GREYBOX_FUZZER_NO_CRASH),
            mock.call("Didn't crash at all.")
        ])

  def test_test_for_crash_with_retries_preserves_raw_return_code(self):
    """Ensures fatal exit codes like 127 survive retry normalization."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.return_value = engine.ReproduceResult(
        ['cmd'], 127, 0.01,
        '/build_dir/target: error while loading shared libraries: libfoo.so')
    self.mock.get.return_value = mock_engine

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        self.greybox_testcase, '/fuzz-testcase', 10)
    self.assertEqual(0, crash_result.return_code)
    self.assertEqual(127, crash_result.raw_return_code)
    self.assertFalse(crash_result.is_crash())

  def test_test_for_crash_with_retries_blackbox_succeed(self):
    """Test test_for_crash_with_retries reproducing a crash (blackbox)."""
    self.mock.run_process.side_effect = [
        (0, 0, 'output'),
        (1, 1, 'crash'),
    ]

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.blackbox_testcase),
        self.blackbox_testcase, '/fuzz-testcase', 10)
    self.assertEqual(1, crash_result.return_code)
    self.assertEqual(1, crash_result.crash_time)
    self.assertEqual('crash', crash_result.output)
    self.assertEqual(2, self.mock.run_process.call_count)

    self.mock.run_process.assert_has_calls([
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=120),
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=10),
    ])
    self.mock.info.assert_has_calls([
        mock.call('No crash occurred (round 1).', output='output'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash'),
        mock.call('Crash stacktrace is similar to original stacktrace.')
    ])

  def test_test_for_crash_with_retries_blackbox_succeed_no_comparison(self):
    """Test test_for_crash_with_retries reproducing a crash with compare_crash
    set to False (blackbox)."""
    self.mock.run_process.side_effect = [
        (0, 0, 'output'),
        (1, 1, 'crash'),
    ]

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.blackbox_testcase),
        self.blackbox_testcase,
        '/fuzz-testcase',
        10,
        compare_crash=False)
    self.assertEqual(1, crash_result.return_code)
    self.assertEqual(1, crash_result.crash_time)
    self.assertEqual('crash', crash_result.output)
    self.assertEqual(2, self.mock.run_process.call_count)

    self.mock.run_process.assert_has_calls([
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=120),
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=10),
    ])
    self.mock.info.assert_has_calls([
        mock.call('No crash occurred (round 1).', output='output'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash'),
        mock.call('Crash stacktrace comparison skipped.')
    ])

  def test_test_for_crash_with_retries_blackbox_stack_overflow(self):
    """Test test_for_crash_with_retries reproducing a Stack-overflow crash."""
    self.mock.run_process.side_effect = [
        (0, 0, 'output'),
        (1, 1, 'crash'),
    ]

    self.blackbox_testcase.crash_type = 'Stack-overflow'
    self.blackbox_testcase.put()

    # compare_crash should be overridden to False.
    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.blackbox_testcase),
        self.blackbox_testcase,
        '/fuzz-testcase',
        10,
        compare_crash=True)
    self.assertEqual(1, crash_result.return_code)
    self.assertEqual(1, crash_result.crash_time)
    self.assertEqual('crash', crash_result.output)
    self.assertEqual(2, self.mock.run_process.call_count)

    self.mock.run_process.assert_has_calls([
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=120),
        mock.call(
            '/build_dir/app_name -arg1 -arg2',
            current_working_directory='/build_dir',
            gestures=[],
            timeout=10),
    ])
    self.mock.info.assert_has_calls([
        mock.call('No crash occurred (round 1).', output='output'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash'),
        mock.call('Crash stacktrace comparison skipped.')
    ])

  def test_test_for_crash_with_retries_greybox_succeed(self):
    """Test test_for_crash_with_retries reproducing a crash (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.side_effect = [
        engine.ReproduceResult(['cmd'], 0, 0, 'output'),
        engine.ReproduceResult(['cmd'], 1, 1, 'crash'),
    ]
    self.mock.get.return_value = mock_engine

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        self.greybox_testcase, '/fuzz-testcase', 10)
    self.assertEqual(1, crash_result.return_code)
    self.assertEqual(1, crash_result.crash_time)
    self.assertEqual(self.GREYBOX_FUZZER_CRASH, crash_result.output)
    self.assertEqual(2, mock_engine.reproduce.call_count)
    mock_engine.reproduce.assert_has_calls([
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  120),
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  10),
    ])
    self.mock.info.assert_has_calls([
        mock.call(
            'No crash occurred (round 1).',
            output=self.GREYBOX_FUZZER_NO_CRASH),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call('Crash stacktrace is similar to original stacktrace.')
    ])

  def test_test_for_crash_with_retries_greybox_succeed_no_comparison(self):
    """Test test_for_crash_with_retries reproducing a crash with compare_crash
    set to False (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.side_effect = [
        engine.ReproduceResult(['cmd'], 0, 0, 'output'),
        engine.ReproduceResult(['cmd'], 1, 1, 'crash'),
    ]
    self.mock.get.return_value = mock_engine

    crash_result = testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        self.greybox_testcase,
        '/fuzz-testcase',
        10,
        compare_crash=False)
    self.assertEqual(1, crash_result.return_code)
    self.assertEqual(1, crash_result.crash_time)
    self.assertEqual(self.GREYBOX_FUZZER_CRASH, crash_result.output)
    self.assertEqual(2, mock_engine.reproduce.call_count)
    mock_engine.reproduce.assert_has_calls([
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  120),
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  10),
    ])
    self.mock.info.assert_has_calls([
        mock.call(
            'No crash occurred (round 1).',
            output=self.GREYBOX_FUZZER_NO_CRASH),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call('Crash stacktrace comparison skipped.')
    ])

  def test_test_for_crash_with_retries_greybox_legacy(self):
    """Test test_for_crash_with_retries reproducing a legacy crash (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.side_effect = [
        engine.ReproduceResult(['cmd'], 1, 1, 'crash'),
    ]
    self.mock.get.return_value = mock_engine

    with open('/flags-testcase', 'w', encoding='utf-8') as f:
      f.write('%TESTCASE% target -arg1 -arg2')

    testcase_manager.test_for_crash_with_retries(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        self.greybox_testcase, '/fuzz-testcase', 10)
    mock_engine.reproduce.assert_has_calls([
        mock.call('/build_dir/target', '/fuzz-testcase', ['-arg1', '-arg2'],
                  120),
    ])
    self.mock.info.assert_has_calls([
        mock.call(
            'Crash occurred in 1 seconds (round 1). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call('Crash stacktrace is similar to original stacktrace.')
    ])

  def test_test_for_reproducibility_blackbox_succeed(self):
    """Test test_for_reproducibility with success on all runs (blackbox)."""
    self.mock.run_process.return_value = (1, 1, 'crash')
    fuzz_target = _get_fuzz_target_from_preprocess(self.blackbox_testcase)
    result = testcase_manager.test_for_reproducibility(
        fuzz_target,
        '/fuzz-testcase',
        'type',
        'state',
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertTrue(result)

    # Only 2/3 runs needed to verify reproducibility.
    self.assertEqual(2, self.mock.run_process.call_count)
    self.mock.info.assert_has_calls([
        mock.call(
            'Crash occurred in 1 seconds (round 1). State:\nstate',
            output='crash'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash'),
        mock.call('Crash is reproducible.'),
    ])

  def test_test_for_reproducibility_with_ignore_pattern(self):
    """Test test_for_reproducibility fails when ignore signatures match."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.crash_analyzer.ignore_stacktrace'
    ])
    self.mock.ignore_stacktrace.return_value = True
    self.mock.run_process.return_value = (1, 1,
                                          'crash\nCaught harmless ASan fault')
    fuzz_target = _get_fuzz_target_from_preprocess(self.blackbox_testcase)
    result = testcase_manager.test_for_reproducibility(
        fuzz_target,
        '/fuzz-testcase',
        'type',
        'state',
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertFalse(result)

    # Bails out after 2 runs because it needs at least 2 successes out of 3.
    self.assertEqual(2, self.mock.run_process.call_count)
    self.mock.info.assert_has_calls([
        mock.call('Beginning a reproducibility test.'),
        mock.call(
            'Crash occurred in 1 seconds (round 1). State:\nstate',
            output='crash\nCaught harmless ASan fault'),
        mock.call('Crash stacktrace matched ignore signatures, ignored.'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash\nCaught harmless ASan fault'),
        mock.call('Crash stacktrace matched ignore signatures, ignored.'),
        mock.call('Crash is not reproducible. Crash count: 0/3.')
    ])

  def test_test_for_reproducibility_succeed_after_ignored_run(self):
    """Test test_for_reproducibility properly updates expected_state when start
    is empty and first run is ignored."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.crash_analyzer.ignore_stacktrace'
    ])

    # Mock get_crash_data to return a state representation from the output.
    def custom_get_crash_data(output, symbolize_flag=True):  # pylint: disable=unused-argument
      state = stacktraces.CrashInfo()
      state.crash_state = output.strip()
      # Pick any type from CRASH_TYPES_NON_SECURITY to match expected_security_flag=False.
      state.crash_type = 'Timeout'
      state.crash_stacktrace = output.strip()
      return state

    self.mock.get_crash_data.side_effect = custom_get_crash_data

    # Scenario: Run 1 encounters an ignorable crash. Runs 2 & 3 encounter the real crash.
    self.mock.ignore_stacktrace.side_effect = [True, False, False]
    self.mock.run_process.side_effect = [
        (1, 1, 'AAAAA'),
        (1, 1, 'BBBBB'),
        (1, 1, 'BBBBB'),
    ]
    fuzz_target = _get_fuzz_target_from_preprocess(self.blackbox_testcase)

    result = testcase_manager.test_for_reproducibility(
        fuzz_target,
        '/fuzz-testcase',
        'type',
        None,
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertTrue(result)

  def test_test_for_reproducibility_blackbox_succeed_after_multiple_tries(self):
    """Test test_for_reproducibility with failure on first run and then succeed
    on remaining runs (blackbox)."""
    self.mock.run_process.side_effect = [
        (0, 0, 'output'),
        (1, 1, 'crash'),
        (1, 1, 'crash'),
    ]
    result = testcase_manager.test_for_reproducibility(
        _get_fuzz_target_from_preprocess(self.blackbox_testcase),
        '/fuzz-testcase',
        'type',
        'state',
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertTrue(result)

    self.assertEqual(3, self.mock.run_process.call_count)
    self.mock.info.assert_has_calls([
        mock.call('No crash occurred (round 1).', output='output'),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output='crash'),
        mock.call(
            'Crash occurred in 1 seconds (round 3). State:\nstate',
            output='crash'),
        mock.call('Crash is reproducible.'),
    ])

  def test_test_for_reproducibility_greybox_succeed(self):
    """Test test_for_reproducibility with success on all runs (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.return_value = engine.ReproduceResult(['cmd'], 1, 1,
                                                                'crash')
    self.mock.get.return_value = mock_engine

    result = testcase_manager.test_for_reproducibility(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        '/fuzz-testcase',
        'type',
        'state',
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertTrue(result)

    # Only 2/3 runs needed to verify reproducibility.
    self.assertEqual(2, mock_engine.reproduce.call_count)
    self.mock.info.assert_has_calls([
        mock.call(
            'Crash occurred in 1 seconds (round 1). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call('Crash is reproducible.'),
    ])

  def test_test_for_reproducibility_greybox_succeed_after_multiple_tries(self):
    """Test test_for_reproducibility with with failure on first run and then
    succeed on remaining runs  (greybox)."""
    mock_engine = mock.Mock()
    mock_engine.reproduce.side_effect = [
        engine.ReproduceResult(['cmd'], 0, 0, 'output'),
        engine.ReproduceResult(['cmd'], 1, 1, 'crash'),
        engine.ReproduceResult(['cmd'], 1, 1, 'crash'),
    ]
    self.mock.get.return_value = mock_engine

    result = testcase_manager.test_for_reproducibility(
        _get_fuzz_target_from_preprocess(self.greybox_testcase),
        '/fuzz-testcase',
        'type',
        'state',
        expected_security_flag=False,
        test_timeout=10,
        http_flag=False,
        gestures=None)
    self.assertTrue(result)

    self.assertEqual(3, mock_engine.reproduce.call_count)
    self.mock.info.assert_has_calls([
        mock.call(
            'No crash occurred (round 1).',
            output=self.GREYBOX_FUZZER_NO_CRASH),
        mock.call(
            'Crash occurred in 1 seconds (round 2). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call(
            'Crash occurred in 1 seconds (round 3). State:\nstate',
            output=self.GREYBOX_FUZZER_CRASH),
        mock.call('Crash is reproducible.'),
    ])


class RunTestcaseAndReturnResultInQueueTest(fake_filesystem_unittest.TestCase):
  """Tests for run_testcase_and_return_result_in_queue."""

  def setUp(self):
    """Setup for run_testcase_and_return_result_in_queue tests."""
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.testcase_manager.run_testcase',
        'clusterfuzz._internal.bot.testcase_manager._get_testcase_time',
        'clusterfuzz._internal.bot.testcase_manager.upload_testcase',
        'clusterfuzz._internal.bot.testcase_manager.upload_log',
        'clusterfuzz._internal.crash_analysis.crash_analyzer.is_crash',
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_analyzer.get_crash_data',
        'clusterfuzz._internal.datastore.ndb_init.context',
        'clusterfuzz._internal.metrics.logs.error',
    ])
    os.environ['CRASH_STACKTRACES_DIR'] = '/crashes'
    os.environ['ROOT_DIR'] = '/root'
    os.environ['FAIL_RETRIES'] = '1'
    os.environ['FAIL_WAIT'] = '1'
    os.environ['BOT_TMPDIR'] = '/bot_tmp'
    os.environ['FUZZ_LOGS_BUCKET'] = 'fake-gcs-logs'
    self.fs.create_dir('/crashes')
    self.fs.create_dir('/root/bot/logs')
    self.fs.create_dir('/bot_tmp')
    self.fs.create_dir('/usr/local/google/home/ibarba/clusterfuzz/.worktrees/'
                       'issue-2-blackbox-raw-logs/bot/logs')

  def test_run_no_crash(self):
    """Verify run_testcase_and_return_result_in_queue returns unsymbolized output
    written to file and puts path in queue without uploading when no crash."""
    crash_queue = queue.Queue()
    self.mock.run_testcase.return_value = (0, 1.5, 'raw_output_trace')
    self.mock.is_crash.return_value = False
    self.mock._get_testcase_time.return_value = datetime.datetime(2026, 7, 10)
    mock_unsymbolized_info = mock.MagicMock()
    mock_unsymbolized_info.crash_stacktrace = 'unsymbolized_raw_trace'
    self.mock.get_crash_data.return_value = mock_unsymbolized_info

    testcase_manager.run_testcase_and_return_result_in_queue(
        crash_queue=crash_queue,
        thread_index=0,
        file_path='/testcase',
        gestures=[],
        env_copy={})

    self.assertEqual(0, self.mock.error.call_count,
                     f'Unexpected error: {self.mock.error.call_args_list}')
    self.assertFalse(crash_queue.empty())
    result = crash_queue.get()

    self.assertIsNone(result.crash)
    fuzzer_run_output_data = result.fuzzer_run_output_data
    self.assertTrue(
        isinstance(fuzzer_run_output_data._file_path, str) and
        os.path.exists(fuzzer_run_output_data._file_path))
    self.assertEqual('unsymbolized_raw_trace',
                     fuzzer_run_output_data.get_output())
    self.assertIsNone(fuzzer_run_output_data.crash_path)
    self.assertEqual(0, fuzzer_run_output_data.return_code)
    self.assertEqual(
        datetime.datetime(2026, 7, 10), fuzzer_run_output_data.log_time)
    self.assertEqual(0, self.mock.upload_testcase.call_count)
    self.assertEqual(0, self.mock.upload_log.call_count)

  def test_run_with_crash(self):
    """Verify run_testcase_and_return_result_in_queue returns crash and log file
    path without direct uploads on crash."""
    crash_queue = queue.Queue()
    self.mock.run_testcase.return_value = (1, 2.0, 'raw_crash_trace')
    self.mock.is_crash.return_value = True
    self.mock._get_testcase_time.return_value = datetime.datetime(2026, 7, 10)
    mock_unsymbolized_info = mock.MagicMock()
    mock_unsymbolized_info.crash_stacktrace = 'unsymbolized_crash_trace'
    self.mock.get_crash_data.return_value = mock_unsymbolized_info

    testcase_manager.run_testcase_and_return_result_in_queue(
        crash_queue=crash_queue,
        thread_index=0,
        file_path='/testcase',
        gestures=[],
        env_copy={})

    self.assertEqual(0, self.mock.error.call_count,
                     f'Unexpected error: {self.mock.error.call_args_list}')
    self.assertFalse(crash_queue.empty())
    result = crash_queue.get()

    self.assertIsNotNone(result.crash)
    self.assertEqual('/testcase', result.crash.file_path)
    fuzzer_run_output_data = result.fuzzer_run_output_data
    self.assertTrue(
        isinstance(fuzzer_run_output_data._file_path, str) and
        os.path.exists(fuzzer_run_output_data._file_path))
    self.assertEqual('unsymbolized_crash_trace',
                     fuzzer_run_output_data.get_output())
    self.assertEqual('/testcase', fuzzer_run_output_data.crash_path)
    self.assertEqual(1, fuzzer_run_output_data.return_code)
    self.assertEqual(
        datetime.datetime(2026, 7, 10), fuzzer_run_output_data.log_time)
    self.assertEqual(0, self.mock.upload_testcase.call_count)
    self.assertEqual(0, self.mock.upload_log.call_count)

  def test_run_no_crash_without_fuzz_logs_bucket(self):
    """Verify non-crashing runs skip log file creation and queueing when
    FUZZ_LOGS_BUCKET is unset."""
    environment.remove_key('FUZZ_LOGS_BUCKET')
    crash_queue = queue.Queue()
    self.mock.run_testcase.return_value = (0, 1.5, 'raw_output_trace')
    self.mock.is_crash.return_value = False

    testcase_manager.run_testcase_and_return_result_in_queue(
        crash_queue=crash_queue,
        thread_index=0,
        file_path='/testcase',
        gestures=[],
        env_copy={})

    self.assertEqual(0, self.mock.error.call_count)
    self.assertTrue(crash_queue.empty())
    self.mock._get_testcase_time.assert_not_called()
    self.mock.get_crash_data.assert_not_called()
    self.assertEqual([], os.listdir('/bot_tmp'))

  def test_run_with_crash_without_fuzz_logs_bucket(self):
    """Verify crashing runs still queue the crash without staging fuzzer logs
    when FUZZ_LOGS_BUCKET is unset."""
    environment.remove_key('FUZZ_LOGS_BUCKET')
    crash_queue = queue.Queue()
    self.mock.run_testcase.return_value = (1, 2.0, 'raw_crash_trace')
    self.mock.is_crash.return_value = True
    mock_unsymbolized_info = mock.MagicMock()
    mock_unsymbolized_info.crash_state = 'frame1\n'
    self.mock.get_crash_data.return_value = mock_unsymbolized_info

    testcase_manager.run_testcase_and_return_result_in_queue(
        crash_queue=crash_queue,
        thread_index=0,
        file_path='/testcase',
        gestures=[],
        env_copy={})

    self.assertEqual(0, self.mock.error.call_count)
    self.assertFalse(crash_queue.empty())
    result = crash_queue.get()
    self.assertIsNotNone(result.crash)
    self.assertEqual('/testcase', result.crash.file_path)
    self.assertIsNone(result.fuzzer_run_output_data)
    self.mock._get_testcase_time.assert_not_called()
    self.mock.get_crash_data.assert_called_once_with(
        'raw_crash_trace', symbolize_flag=False)
    self.assertEqual([], os.listdir('/bot_tmp'))


def _get_fuzz_target_from_preprocess(testcase):
  uworker_input = uworker_msg_pb2.Input()
  testcase_manager.preprocess_testcase_manager(testcase, uworker_input)
  return testcase_manager.get_fuzz_target_from_input(uworker_input)


class UntrustedEngineReproduceTest(
    untrusted_runner_helpers.UntrustedRunnerIntegrationTest):
  """Engine reproduction tests for untrusted."""

  def setUp(self):
    """Set up."""
    super().setUp()
    environment.set_value('JOB_NAME', 'libfuzzer_asan_job')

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

    self.temp_dir = tempfile.mkdtemp(dir=environment.get_value('FUZZ_INPUTS'))

  def tearDown(self):
    super().tearDown()
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_reproduce(self):
    """Test reproduce."""
    testcase_file_path = os.path.join(self.temp_dir, 'testcase')
    with open(testcase_file_path, 'wb') as f:
      f.write(b'EEE')

    self._setup_env(job_type='libfuzzer_asan_job')

    build_manager.setup_build(fuzz_target='test_fuzzer')
    result = testcase_manager.engine_reproduce(
        libfuzzer_engine.Engine(), 'test_fuzzer', testcase_file_path, [], 30)

    self.assertEqual([
        os.path.join(environment.get_value('BUILD_DIR'), 'test_fuzzer'),
        '-rss_limit_mb=2560', '-runs=100',
        file_host.rebase_to_worker_root(testcase_file_path)
    ], result.command)
    self.assertEqual(result.return_code,
                     libfuzzer_constants.TARGET_ERROR_EXITCODE)
    self.assertGreater(result.time_executed, 0)
    self.assertIn('Running 1 inputs 100 time(s) each', result.output)
    self.assertIn('AddressSanitizer: SEGV on unknown address 0x000000000000',
                  result.output)

  def test_target_not_found(self):
    """Test target not found."""
    testcase_file_path = os.path.join(self.temp_dir, 'testcase')
    with open(testcase_file_path, 'wb') as f:
      f.write(b'EEE')

    self._setup_env(job_type='libfuzzer_asan_job')

    build_manager.setup_build()
    with self.assertRaises(testcase_manager.TargetNotFoundError):
      testcase_manager.engine_reproduce(libfuzzer_engine.Engine(),
                                        'does_not_exist', testcase_file_path,
                                        [], 30)


class GetCommandLineFlagsTest(fake_filesystem_unittest.TestCase):
  """get_command_line_flags tests."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)

    os.environ['FAIL_WAIT'] = '0'
    os.environ['FAIL_RETRIES'] = '1'
    os.environ['TASK_NAME'] = 'fuzz'

    self.fs.create_file('/fuzz-testcase')

  def test_both_args_and_additional(self):
    """Test both APP_ARGS and additional args."""
    os.environ['APP_ARGS'] = 'arg1'
    self.fs.create_file('/flags-testcase', contents='arg2')
    self.assertEqual('arg1 arg2',
                     testcase_manager.get_command_line_flags('/fuzz-testcase'))

  def test_only_args(self):
    """Test both APP_ARGS and additional args."""
    os.environ['APP_ARGS'] = 'arg1'
    self.assertEqual('arg1',
                     testcase_manager.get_command_line_flags('/fuzz-testcase'))

  def test_only_additional(self):
    """Test both APP_ARGS and additional args."""
    self.fs.create_file('/flags-testcase', contents='arg2')
    self.assertEqual('arg2',
                     testcase_manager.get_command_line_flags('/fuzz-testcase'))

  def test_no_args_and_additional(self):
    """Test both APP_ARGS and additional args."""
    self.assertEqual('',
                     testcase_manager.get_command_line_flags('/fuzz-testcase'))

  def test_ignores_flags_file_for_non_fuzz_tasks(self):
    """Tests that disk flags-<suffix> files are only read during fuzz tasks."""
    os.environ['ADDITIONAL_COMMAND_LINE_FLAGS'] = '--env-flag'
    self.fs.create_file('/fuzz-x___0')
    self.fs.create_file('/flags-x___0', contents='--injected')
    self.fs.create_file('/flags-testcase', contents='--injected')

    for task_name in ('minimize', 'analyze', 'progression', 'variant', '',
                      None):
      with self.subTest(task_name=task_name):
        if task_name is None:
          os.environ.pop('TASK_NAME', None)
        else:
          os.environ['TASK_NAME'] = task_name
        self.assertEqual(
            '--env-flag',
            testcase_manager.get_additional_command_line_flags('/fuzz-x___0'))
        self.assertEqual(
            '--env-flag',
            testcase_manager.get_additional_command_line_flags(
                '/fuzz-testcase'))

    os.environ['TASK_NAME'] = 'fuzz'
    self.assertEqual(
        '--env-flag --injected',
        testcase_manager.get_additional_command_line_flags('/fuzz-testcase'))


class GetCommandLineHttpUrlQuotingTest(fake_filesystem_unittest.TestCase):
  """Tests HTTP URL percent-encoding in get_command_line_for_application."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)
    os.environ['APP_PATH'] = '/app/chrome'
    os.environ['APP_NAME'] = 'chrome'
    os.environ['APP_DIR'] = '/app'
    os.environ['INPUT_DIR'] = '/input'
    os.environ['FUZZ_INPUTS'] = '/input/fuzzed-testcases'
    os.environ['CRASH_STACKTRACES_DIR'] = '/stacks'
    os.environ['FUZZER_DIR'] = '/fuzzer'
    os.environ['ROOT_DIR'] = '/root'
    os.environ['BOT_TMPDIR'] = '/bot-tmp'
    os.environ['USER_PROFILE_IN_MEMORY'] = 'True'
    os.environ['APP_ARGS'] = '%TESTCASE_FILE_URL%'
    self.fs.create_dir('/app')
    self.fs.create_dir('/bot-tmp')

  def test_http_url_percent_encodes_shell_metacharacters(self):
    """Tests that testcase_http_url encodes quotes and shell characters."""
    file_path = "/input/fuzzed-testcases/fuzz-' ; id ; '$(x)#?.html"
    self.fs.create_file(file_path, contents='<html></html>')

    command = testcase_manager.get_command_line_for_application(
        file_to_run=file_path, needs_http=True)

    self.assertEqual(
        '/app/chrome http://127.0.0.1:8000/fuzzed-testcases/'
        'fuzz-%27%20%3B%20id%20%3B%20%27%24%28x%29%23%3F.html', command)

  def test_android_http_launch_command_does_not_break_single_quotes(self):
    """Tests that Android APP_LAUNCH_COMMAND stays quoted on HTTP retry."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['PKG_NAME'] = 'org.chromium.chrome'
    os.environ['APP_LAUNCH_COMMAND'] = (
        "shell am start -a android.intent.action.MAIN -n %PKG_NAME%/.Main "
        "'%TESTCASE_FILE_URL%'")
    file_path = "/input/fuzzed-testcases/fuzz-' ; id ; '.html"
    self.fs.create_file(file_path, contents='<html></html>')

    command = testcase_manager.get_command_line_for_application(
        file_to_run=file_path, needs_http=True)

    self.assertEqual(
        "shell am start -a android.intent.action.MAIN "
        "-n org.chromium.chrome/.Main "
        "'http://127.0.0.1:8000/fuzzed-testcases/"
        "fuzz-%27%20%3B%20id%20%3B%20%27.html'", command)

  def test_http_url_handles_surrogateescape_filenames(self):
    """Tests surrogateescape, unpaired surrogate, and UTF-8 filenames do not
    crash when needs_http is False or True."""
    for filename, expected_encoded in [
        ('fuzz-\udcff.html', 'fuzz-%FF.html'),
        ('fuzz-\ud800.html', 'fuzz-%ED%A0%80.html'),
        ('fuzz-caf\u00e9.html', 'fuzz-caf%C3%A9.html'),
    ]:
      with self.subTest(filename=filename):
        file_path = f'/input/fuzzed-testcases/{filename}'
        self.fs.create_file(file_path, contents='<html></html>')

        os.environ['APP_ARGS'] = '%TESTCASE%'
        command_no_http = testcase_manager.get_command_line_for_application(
            file_to_run=file_path, needs_http=False)
        self.assertEqual(f'/app/chrome {file_path}', command_no_http)

        os.environ['APP_ARGS'] = '%TESTCASE_FILE_URL%'
        command_http = testcase_manager.get_command_line_for_application(
            file_to_run=file_path, needs_http=True)
        self.assertEqual(
            f'/app/chrome http://127.0.0.1:8000/fuzzed-testcases/'
            f'{expected_encoded}', command_http)


@test_utils.with_cloud_emulators('datastore')
class PreprocessTestcaseManagerTest(unittest.TestCase):
  """Tests for preprocess_testcase_manager."""

  def setUp(self):
    self.fuzz_target = data_types.FuzzTarget(engine='engine', binary='target')
    self.fuzz_target.put()

  def test_engine_fuzzer_target(self):
    """Tests that everything works properly when a testcase was found by a
    target using an engine fuzzer."""
    greybox_testcase = data_types.Testcase(
        crash_state='state', overridden_fuzzer_name='engine_target')
    greybox_testcase.put()
    uworker_input = uworker_msg_pb2.Input()
    testcase_manager.preprocess_testcase_manager(greybox_testcase,
                                                 uworker_input)
    actual_target = testcase_manager.get_fuzz_target_from_input(uworker_input)
    name = actual_target.fully_qualified_name()
    self.assertEqual(name, self.fuzz_target.fully_qualified_name())

  @mock.patch('clusterfuzz.fuzz.engine.get', return_value=mock.Mock())
  def test_engine_fuzzer_no_target(self, _):
    """Tests that a TargetNotFoundError is thrown when the target doesn't
    exist."""
    testcase = data_types.Testcase(
        crash_state='state', overridden_fuzzer_name='engine_target_nonexistent')
    testcase.put()
    uworker_input = uworker_msg_pb2.Input()
    with self.assertRaises(testcase_manager.TargetNotFoundError):
      testcase_manager.preprocess_testcase_manager(testcase, uworker_input)

  def test_blackbox_fuzzer_no_target(self):
    """Tests that fuzz_target is not set on the output proto"""
    blackbox_testcase = data_types.Testcase(
        crash_state='state', fuzzer_name='nonengine')
    blackbox_testcase.put()
    uworker_input = uworker_msg_pb2.Input()
    testcase_manager.preprocess_testcase_manager(blackbox_testcase,
                                                 uworker_input)
    self.assertFalse(uworker_input.HasField('fuzz_target'))


class FuzzerRunOutputDataTest(fake_filesystem_unittest.TestCase):
  """Tests for FuzzerRunOutputData output retrieval and file cleanup behavior."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_utils.set_up_pyfakefs(self)

  def test_get_output_from_memory_str(self):
    """Tests that get_output returns in-memory string output repeatably."""
    output_data = testcase_manager.FuzzerRunOutputData.from_memory(
        output='test output')
    self.assertEqual(output_data.get_output(), 'test output')
    self.assertEqual(output_data.get_output(), 'test output')

  def test_get_output_from_memory_bytes(self):
    """Tests that get_output decodes and caches in-memory bytes output as string."""
    output_data = testcase_manager.FuzzerRunOutputData.from_memory(
        output=b'test bytes output')
    self.assertEqual(output_data.get_output(), 'test bytes output')
    self.assertEqual(output_data.get_output(), 'test bytes output')

  def test_get_output_from_file_path(self):
    """Tests that get_output reads file content, deletes the file, and caches output for subsequent calls."""
    file_path = '/tmp/fuzzer_output.txt'
    self.fs.create_file(file_path, contents='file content')

    output_data = testcase_manager.FuzzerRunOutputData.from_file_path(file_path)
    self.assertEqual(output_data.get_output(), 'file content')
    self.assertFalse(os.path.exists(file_path))
    self.assertEqual(output_data.get_output(), 'file content')

  def test_get_output_from_missing_file_path(self):
    """Tests that get_output returns None when the backed file path does not exist."""
    file_path = '/tmp/nonexistent.txt'
    output_data = testcase_manager.FuzzerRunOutputData.from_file_path(file_path)
    self.assertIsNone(output_data.get_output())
    self.assertIsNone(output_data.get_output())

  def test_get_output_empty(self):
    """Tests that get_output returns None when neither output nor file path is set."""
    output_data = testcase_manager.FuzzerRunOutputData()
    self.assertIsNone(output_data.get_output())


class CheckForBadBuildTest(unittest.TestCase):
  """Tests for check_for_bad_build."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.bot.testcase_manager.get_command_line_for_application',
        'clusterfuzz._internal.platforms.android.app.get_package_name',
        'clusterfuzz._internal.platforms.android.util.is_package_running',
        'clusterfuzz._internal.platforms.android.app.stop',
        'clusterfuzz._internal.system.process_handler.run_process',
        'clusterfuzz._internal.system.process_handler.terminate_stale_application_instances',
    ])
    self.mock.get_command_line_for_application.return_value = 'adb shell am start ...'
    environment.set_value('BAD_BUILD_CHECK', True)
    environment.set_value('APP_NAME', 'chrome.apk')
    environment.set_value('APP_PATH', '/path/to/chrome.apk')

  def test_android_invalid_apk_not_running(self):
    """Test that an Android APK that dies on launch is detected as a bad build."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (
        0, 1.0, 'Starting: Intent ...\nProcess org.chromium.chrome has died')
    self.mock.get_package_name.return_value = 'org.chromium.chrome'
    self.mock.is_package_running.return_value = False

    build_data = testcase_manager.check_for_bad_build(
        job_type='aluminium_asan_chrome_public', crash_revision=123)

    self.assertTrue(build_data.is_bad_build)
    self.assertEqual(build_data.revision, 123)

  def test_android_valid_apk_running(self):
    """A running Android APK is not a bad build. run_process must leave the app
    alive for the liveness check, and the app is stopped right after it."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (0, 1.0, 'Starting: Intent ...')
    self.mock.get_package_name.return_value = 'org.chromium.chrome'
    self.mock.is_package_running.return_value = True
    call_order = mock.Mock()
    call_order.attach_mock(self.mock.run_process, 'run_process')
    call_order.attach_mock(self.mock.is_package_running, 'is_package_running')
    call_order.attach_mock(self.mock.stop, 'stop')

    build_data = testcase_manager.check_for_bad_build(
        job_type='aluminium_asan_chrome_public', crash_revision=123)

    self.assertFalse(build_data.is_bad_build)
    self.assertEqual(build_data.revision, 123)
    self.assertTrue(
        self.mock.run_process.call_args.kwargs['dont_terminate_android_app'])
    self.assertEqual(['run_process', 'is_package_running', 'stop'],
                     [name for name, _, _ in call_order.mock_calls])

  def test_android_no_package_name_skips_process_check(self):
    """Test that Android fuzzing without an APK package (e.g. a native binary
    target) does not run the package process-liveness check at all. Expects
    is_package_running to never be called and, with a clean run, the build not
    to be flagged as bad."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (0, 1.0, 'Running 1 inputs...')
    self.mock.get_package_name.return_value = None

    build_data = testcase_manager.check_for_bad_build(
        job_type='android_libfuzzer_target', crash_revision=123)

    self.mock.is_package_running.assert_not_called()
    self.mock.stop.assert_not_called()
    self.assertFalse(build_data.is_bad_build)
    self.assertEqual(build_data.revision, 123)

  def test_android_no_package_name_still_detects_crash(self):
    """Test that skipping the package check does not disable generic bad build
    detection: an Android run with no APK package that crashes on startup must
    still be flagged as a bad build via the crash result path."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (
        1, 1.0,
        'ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000')
    self.mock.get_package_name.return_value = None

    build_data = testcase_manager.check_for_bad_build(
        job_type='android_libfuzzer_target', crash_revision=123)

    self.mock.is_package_running.assert_not_called()
    self.assertTrue(build_data.is_bad_build)
    self.assertEqual(build_data.revision, 123)

  def test_android_apk_running_still_detects_crash(self):
    """Test that a live APK process does not mask a real startup crash: when
    the process is running but the run produced a memory tool crash, the build
    must still be reported as bad through the crash result path."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (
        1, 1.0,
        'ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000')
    self.mock.get_package_name.return_value = 'org.chromium.chrome'
    self.mock.is_package_running.return_value = True

    build_data = testcase_manager.check_for_bad_build(
        job_type='aluminium_asan_chrome_public', crash_revision=123)

    self.assertTrue(build_data.is_bad_build)

  def test_android_app_stopped_when_liveness_check_raises(self):
    """If the liveness check raises (e.g. adb failure), the error propagates
    and the app left running by run_process is still stopped."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.mock.run_process.return_value = (0, 1.0, 'Starting: Intent ...')
    self.mock.get_package_name.return_value = 'org.chromium.chrome'
    self.mock.is_package_running.side_effect = RuntimeError('adb error')

    with self.assertRaises(RuntimeError):
      testcase_manager.check_for_bad_build(
          job_type='aluminium_asan_chrome_public', crash_revision=123)

    self.mock.stop.assert_called_once_with()
