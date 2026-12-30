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
"""Tests for analyze task."""

import datetime
import json
import os
import tempfile
import unittest
from unittest import mock

import parameterized

from clusterfuzz._internal.bot.tasks.utasks import analyze_task
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from clusterfuzz._internal.tests.test_libs import utask_helpers


@test_utils.with_cloud_emulators('datastore')
class AddDefaultIssueMetadataTest(unittest.TestCase):
  """Test _add_default_issue_metadata."""

  def setUp(self):
    helpers.patch(
        self,
        [
            # Disable logging.
            'clusterfuzz._internal.datastore.data_types.Testcase._post_put_hook',
            'clusterfuzz._internal.metrics.logs.info',
        ])

  def test_union(self):
    """Test union of current testcase metadata and default issue metadata."""
    issue_metadata = {
        'issue_owners': 'dev1@example1.com, dev2@example2.com',
        'issue_components': 'component1',
        'issue_labels': 'label1, label2 ,label3'
    }

    testcase = test_utils.create_generic_testcase()
    testcase.set_metadata('issue_owners', 'dev3@example3.com,dev2@example2.com')
    testcase.set_metadata('issue_components', 'component2')
    testcase.set_metadata('issue_labels', 'label4,label5, label2,')

    analyze_task._add_default_issue_metadata(testcase, issue_metadata)  # pylint: disable=protected-access
    self.assertEqual('dev1@example1.com,dev2@example2.com,dev3@example3.com',
                     testcase.get_metadata('issue_owners'))
    self.assertEqual('component1,component2',
                     testcase.get_metadata('issue_components'))
    self.assertEqual('label1,label2,label3,label4,label5',
                     testcase.get_metadata('issue_labels'))
    self.assertEqual(3, self.mock.info.call_count)

  def test_no_testcase_metadata(self):
    """Test when we only have default issue metadata and no testcase
    metadata."""
    issue_metadata = {}

    testcase = test_utils.create_generic_testcase()
    testcase.set_metadata('issue_owners', 'dev1@example1.com,dev2@example2.com')
    testcase.set_metadata('issue_components', 'component1')
    testcase.set_metadata('issue_labels', 'label1,label2,label3')

    analyze_task._add_default_issue_metadata(testcase, issue_metadata)  # pylint: disable=protected-access
    self.assertEqual('dev1@example1.com,dev2@example2.com',
                     testcase.get_metadata('issue_owners'))
    self.assertEqual('component1', testcase.get_metadata('issue_components'))
    self.assertEqual('label1,label2,label3',
                     testcase.get_metadata('issue_labels'))
    self.assertEqual(0, self.mock.info.call_count)

  def test_no_default_issue_metadata(self):
    """Test when we only have testcase metadata and no default issue
    metadata."""
    issue_metadata = {
        'issue_owners': 'dev1@example1.com,dev2@example2.com',
        'issue_components': 'component1',
        'issue_labels': 'label1,label2,label3'
    }

    testcase = test_utils.create_generic_testcase()

    analyze_task._add_default_issue_metadata(testcase, issue_metadata)  # pylint: disable=protected-access
    self.assertEqual('dev1@example1.com,dev2@example2.com',
                     testcase.get_metadata('issue_owners'))
    self.assertEqual('component1', testcase.get_metadata('issue_components'))
    self.assertEqual('label1,label2,label3',
                     testcase.get_metadata('issue_labels'))
    self.assertEqual(3, self.mock.info.call_count)

  def test_same_testcase_and_default_issue_metadata(self):
    """Test when we have same testcase metadata and default issue metadata."""
    issue_metadata = {
        'issue_owners': 'dev1@example1.com,dev2@example2.com',
        'issue_components': 'component1',
        'issue_labels': 'label1,label2,label3'
    }

    testcase = test_utils.create_generic_testcase()
    testcase.set_metadata('issue_owners', 'dev1@example1.com,dev2@example2.com')
    testcase.set_metadata('issue_components', 'component1')
    testcase.set_metadata('issue_labels', 'label1,label2,label3')

    analyze_task._add_default_issue_metadata(testcase, issue_metadata)  # pylint: disable=protected-access
    self.assertEqual('dev1@example1.com,dev2@example2.com',
                     testcase.get_metadata('issue_owners'))
    self.assertEqual('component1', testcase.get_metadata('issue_components'))
    self.assertEqual('label1,label2,label3',
                     testcase.get_metadata('issue_labels'))
    self.assertEqual(0, self.mock.info.call_count)

  def test_add_default_issue_metadata_sanitizes_untrusted_keys(self):
    """Test that untrusted issue metadata cannot inject build_url."""
    testcase = test_utils.create_generic_testcase()
    testcase.set_metadata('build_url', 'gs://bucket/original.zip')
    analyze_task._add_default_issue_metadata(  # pylint: disable=protected-access
        testcase, {
            'build_url': 'javascript:alert(1)',
            'build_key': 'spoofed-key',
            'gn_args': 'spoofed-args',
            'last_tested_revision': '<script>alert(1)</script>',
            'issue_labels': 'Found-By-Fuzzer',
        })
    testcase = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertEqual('gs://bucket/original.zip',
                     testcase.get_metadata('build_url'))
    self.assertIsNone(testcase.get_metadata('build_key'))
    self.assertIsNone(testcase.get_metadata('gn_args'))
    self.assertIsNone(testcase.get_metadata('last_tested_revision'))
    self.assertEqual('Found-By-Fuzzer', testcase.get_metadata('issue_labels'))
    with mock.patch('clusterfuzz._internal.metrics.logs.warning') as mock_warn:
      analyze_task._add_default_issue_metadata(testcase, ['not', 'a', 'dict'])  # pylint: disable=protected-access
      analyze_task._add_default_issue_metadata(testcase, None)  # pylint: disable=protected-access
    mock_warn.assert_not_called()


@test_utils.with_cloud_emulators('datastore')
class SetupTestcaseAndBuildTest(unittest.TestCase):
  """Tests for setup_testcase_and_build."""

  def setUp(self):
    """Do setup for tests."""
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.setup.setup_testcase',
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task.setup_build',
    ])
    helpers.patch_environ(self)
    self.testcase_path = '/fake-testcase-path'
    self.build_url = 'https://build.zip'
    self.mock.setup_testcase.return_value = (None, self.testcase_path, None)
    self.gn_args = ('is_asan = true\n'
                    'use_goma = true\n'
                    'v8_enable_verify_heap = true')

    def setup_build(*args, **kwargs):  # pylint: disable=useless-return
      del args
      del kwargs
      os.environ['BUILD_URL'] = self.build_url
      return None

    self.mock.setup_build.side_effect = setup_build

  @unittest.skip('Metadata isn\'t set properly in tests.')
  def test_field_setting(self):
    """Tests that the correct fields are set after setting up the build.
    Especially testcase.metadata."""
    testcase = data_types.Testcase()
    testcase.put()
    with tempfile.NamedTemporaryFile() as gn_args_path:
      os.environ['GN_ARGS_PATH'] = gn_args_path.name
      gn_args_path.write(bytes(self.gn_args, 'utf-8'))
      gn_args_path.seek(0)
      result = analyze_task.setup_testcase_and_build(testcase, 'job', None, [],
                                                     None)
      metadata = json.loads(testcase.additional_metadata)
      self.assertEqual(metadata['gn_args'], self.gn_args)
    self.assertEqual(result, (self.testcase_path, None))
    self.assertEqual(testcase.absolute_path, self.testcase_path)
    self.assertEqual(metadata['build_url'], self.build_url)
    self.assertEqual(testcase.platform, 'linux')


@test_utils.with_cloud_emulators('datastore')
class AnalyzeTaskIntegrationTest(utask_helpers.UtaskIntegrationTest):
  """Integration tests for analyze_task."""

  def setUp(self):
    super().setUp()
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
    ])
    self.uworker_env['TASK_NAME'] = 'analyze'
    self.uworker_env['JOB_NAME'] = 'libfuzzer_chrome_asan'

  def test_analyze_reproducible(self):
    """Tests that analyze_task handles reproducible testcases properly."""
    self.execute(analyze_task, str(self.testcase.key.id()), self.job_type,
                 self.uworker_env)
    # TODO(metzman): Figure out why this test doesn't crash in CI. The reenable the checks.
    # For now, it's good to check that (de)serialization doesn't exception.
    # testcase = self.testcase.key.get(use_cache=False, use_memcache=False)
    # self.assertTrue(testcase.status, 'Processed')
    # self.assertIn('SCARINESS', testcase.crash_stacktrace)


@test_utils.with_cloud_emulators('datastore')
class UTaskPostprocessTest(unittest.TestCase):
  """Tests for analyze_task.utask_postprocess."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task._ERROR_HANDLER.handle',
        'clusterfuzz._internal.bot.tasks.task_creation.create_tasks',
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task._add_default_issue_metadata',
        'clusterfuzz._internal.datastore.data_handler.update_testcase_comment',
    ])
    self.testcase = test_utils.create_generic_testcase()
    self.testcase_metadata = data_types.TestcaseUploadMetadata(
        testcase_id=self.testcase.key.id())
    self.testcase_metadata.put()
    self.uworker_input = uworker_msg_pb2.Input(
        testcase_id=str(self.testcase.key.id()))

  def test_error_handling_called_on_error(self):
    """Checks that an output with an error is handled properly."""
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        error_type=uworker_msg_pb2.ErrorType.UNHANDLED)
    analyze_task.utask_postprocess(uworker_output)
    self.assertTrue(self.mock.handle.called)

  def test_processed_testcase_flow(self):
    """Tests utask_postprocess behaviour when there is a crash on latest revision."""
    analyze_task_output = uworker_msg_pb2.AnalyzeTaskOutput(
        crash_revision=123,
        absolute_path='absolute_path',
        minimized_arguments='minimized_arguments')
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        analyze_task_output=analyze_task_output,
        issue_metadata='{}')

    testcase = data_handler.get_testcase_by_id(
        uworker_output.uworker_input.testcase_id)
    self.assertEqual(testcase.crash_revision, 1)
    self.assertEqual(testcase.absolute_path, '/a/b/c/test.html')
    self.assertEqual(testcase.minimized_arguments, '')
    analyze_task.utask_postprocess(uworker_output)
    testcase = data_handler.get_testcase_by_id(
        uworker_output.uworker_input.testcase_id)
    self.assertFalse(self.mock.handle.called)
    # Make sure the testcase is updated with analyze_task output
    self.assertEqual(testcase.crash_revision, 123)
    self.assertEqual(testcase.absolute_path, 'absolute_path')
    self.assertEqual(testcase.minimized_arguments, 'minimized_arguments')
    self.assertTrue(self.mock._add_default_issue_metadata.called)  # pylint: disable=protected-access
    self.assertTrue(self.mock.create_tasks.called)

  @parameterized.parameterized.expand([
      (False, 'Testcase crashed in 13.0 of 17.0 seconds (r123)'),
      (True, 'Testcase crashed in 13.0 of 17.0 seconds (r123), but is flaky'),
  ])
  def test_crash_time_test_timeout_in_log_message(self, is_flaky,
                                                  expected_message):
    """Test log message of crashed analyze tasks."""
    analyze_task_output = uworker_msg_pb2.AnalyzeTaskOutput(
        crash_revision=123, one_time_crasher_flag=is_flaky)
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        analyze_task_output=analyze_task_output,
        crash_time=13,
        test_timeout=17,
        issue_metadata='{}')

    analyze_task.utask_postprocess(uworker_output)
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.mock.update_testcase_comment.assert_called_with(
        testcase, 'finished', expected_message)

  def test_postprocess_drops_malicious_build_url(self):
    """Test that untrusted javascript: build URLs are not persisted."""
    analyze_task_output = uworker_msg_pb2.AnalyzeTaskOutput(
        crash_revision=123,
        absolute_path='absolute_path',
        build_url='javascript:alert(1)')
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        analyze_task_output=analyze_task_output,
        issue_metadata='{}')

    analyze_task.utask_postprocess(uworker_output)
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertIsNone(testcase.get_metadata('build_url'))

  def test_postprocess_persists_valid_build_url(self):
    """Test that valid gs:// build URLs are persisted."""
    analyze_task_output = uworker_msg_pb2.AnalyzeTaskOutput(
        crash_revision=123,
        absolute_path='absolute_path',
        build_url='gs://bucket/builds/asan-123.zip')
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        analyze_task_output=analyze_task_output,
        issue_metadata='{}')

    analyze_task.utask_postprocess(uworker_output)
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual('gs://bucket/builds/asan-123.zip',
                     testcase.get_metadata('build_url'))

  def test_postprocess_handles_null_issue_metadata_without_warning(self):
    """Test that blackbox null issue_metadata produces no warning logs."""
    analyze_task_output = uworker_msg_pb2.AnalyzeTaskOutput(
        crash_revision=123,
        absolute_path='absolute_path',
        build_url='gs://bucket/builds/asan-123.zip')
    uworker_output = uworker_msg_pb2.Output(
        uworker_input=self.uworker_input,
        analyze_task_output=analyze_task_output,
        issue_metadata='null')

    with mock.patch('clusterfuzz._internal.metrics.logs.warning') as mock_warn:
      analyze_task.utask_postprocess(uworker_output)
    mock_warn.assert_not_called()
    self.mock._add_default_issue_metadata.assert_called_once_with(  # pylint: disable=protected-access
        mock.ANY, None)


@test_utils.with_cloud_emulators('datastore')
class HandleEventEmissionNonCrashTest(unittest.TestCase):
  """Tests for handle_noncrash."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.datastore.data_handler.is_first_attempt_for_task',
        'clusterfuzz._internal.datastore.data_handler.mark_invalid_uploaded_testcase',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
    ])
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)  # pylint: disable=protected-access
    self.testcase = test_utils.create_generic_testcase()
    self.testcase_metadata = data_types.TestcaseUploadMetadata(
        testcase_id=self.testcase.key.id())
    self.testcase_metadata.put()
    uworker_input = uworker_msg_pb2.Input(
        testcase_id=str(self.testcase.key.id()))
    self.uworker_output = uworker_msg_pb2.Output(uworker_input=uworker_input)

  def test_event_emission_handle_noncrash_first_attempt(self):
    """Test that a non-crashing testcase is retried on the first attempt."""
    self.mock.is_first_attempt_for_task.return_value = True
    analyze_task.handle_noncrash(self.uworker_output)
    self.mock.emit.assert_called_once_with(
        events.TestcaseRejectionEvent(
            testcase=self.testcase,
            rejection_reason=events.RejectionReason.
            ANALYZE_FLAKE_ON_FIRST_ATTEMPT))

  def test_event_emission_handle_noncrash_second_attempt(self):
    """Test that a non-crashing testcase is marked invalid after the second attempt."""
    self.mock.is_first_attempt_for_task.return_value = False
    analyze_task.handle_noncrash(self.uworker_output)
    self.mock.emit.assert_called_once_with(
        events.TestcaseRejectionEvent(
            testcase=self.testcase,
            rejection_reason=events.RejectionReason.ANALYZE_NO_REPRO))


@test_utils.with_cloud_emulators('datastore')
class StacktraceUploadUrlTest(unittest.TestCase):
  """Tests signed stacktrace upload URL plumbing in analyze_task."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.build_management.build_manager.get_job_bad_revisions',
        'clusterfuzz._internal.google_cloud_utils.blobs.generate_new_blob_name',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_signed_upload_url',
    ])
    self.mock.get_job_bad_revisions.return_value = [100]
    self.mock.generate_new_blob_name.return_value = 'stacktrace-blob'
    self.mock.get_signed_upload_url.return_value = 'https://signed-upload-url'
    self.written_blob_data = None
    self.bot_tmpdir = None

  def _capture_write_blob(self, file_handle_or_path):
    """Captures the bytes passed to blobs.write_blob before the temporary file
    is closed and deleted by filter_stacktrace."""
    self.written_blob_data = file_handle_or_path.read()
    return 'direct-blob'

  def _run_utask_main(self, analyze_task_input):
    """Runs _utask_main with a stacktrace longer than STACKTRACE_LENGTH_LIMIT,
    keeping data_handler.filter_stacktrace real."""
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task.prepare_env_for_main',
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task.setup_testcase_and_build',
        'clusterfuzz._internal.bot.tasks.utasks.analyze_task.test_for_crash_with_retries',
        'clusterfuzz._internal.bot.testcase_manager.get_command_line_for_application',
        'clusterfuzz._internal.bot.testcase_manager.get_fuzz_target_from_input',
        'clusterfuzz._internal.google_cloud_utils.blobs.write_blob',
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url',
        'clusterfuzz._internal.metrics.monitoring_metrics.ANALYZE_TASK_REPRODUCIBILITY.increment',
    ])
    self.mock.upload_signed_url.return_value = True
    self.mock.write_blob.side_effect = self._capture_write_blob

    length_limit_patcher = mock.patch.object(data_types,
                                             'STACKTRACE_LENGTH_LIMIT', 10)
    length_limit_patcher.start()
    self.addCleanup(length_limit_patcher.stop)

    bot_tmpdir = tempfile.TemporaryDirectory()
    self.addCleanup(bot_tmpdir.cleanup)
    self.bot_tmpdir = bot_tmpdir.name
    os.environ['BOT_TMPDIR'] = self.bot_tmpdir
    os.environ['APP_REVISION'] = '1234'
    os.environ['TEST_TIMEOUT'] = '10'

    testcase = test_utils.create_generic_testcase()
    upload_metadata = data_types.TestcaseUploadMetadata(
        testcase_id=testcase.key.id())
    upload_metadata.put()

    self.mock.get_fuzz_target_from_input.return_value = None
    self.mock.setup_testcase_and_build.return_value = ('/fake/testcase', None)
    self.mock.get_command_line_for_application.return_value = 'app /fake/testcase'
    crash_result = mock.MagicMock()
    crash_result.is_crash.return_value = False
    crash_result.get_crash_time.return_value = 0.0
    crash_result.get_symbolized_data.return_value = mock.MagicMock(
        crash_stacktrace='sym-stack')
    crash_result.get_stacktrace.return_value = 'raw-stack'
    self.mock.test_for_crash_with_retries.return_value = (crash_result, False)

    uworker_input = uworker_msg_pb2.Input(
        testcase=uworker_io.entity_to_protobuf(testcase),
        testcase_upload_metadata=uworker_io.entity_to_protobuf(upload_metadata),
        testcase_id=str(testcase.key.id()),
        job_type='linux_asan_chrome',
        fuzzer_name='fuzzer',
        analyze_task_input=analyze_task_input,
    )
    return analyze_task._utask_main(uworker_input)  # pylint: disable=protected-access

  def test_get_analyze_task_input_includes_signed_stacktrace_upload_url(self):
    """Ensure get_analyze_task_input populates stacktrace upload URL fields."""
    task_input = analyze_task.get_analyze_task_input()
    self.assertEqual(list(task_input.bad_revisions), [100])
    self.assertEqual(task_input.stacktrace_blob_name, 'stacktrace-blob')
    self.assertEqual(task_input.stacktrace_upload_url,
                     'https://signed-upload-url')
    self.mock.get_signed_upload_url.assert_called_once_with('stacktrace-blob')

  def test_utask_main_uploads_long_stacktrace_via_signed_url(self):
    """Ensure a long stacktrace is uploaded via the signed URL."""
    output = self._run_utask_main(analyze_task.get_analyze_task_input())

    self.mock.upload_signed_url.assert_called_once_with(
        mock.ANY, 'https://signed-upload-url')
    uploaded_data = self.mock.upload_signed_url.call_args[0][0]
    self.assertIn(b'sym-stack', uploaded_data)
    self.mock.write_blob.assert_not_called()
    self.assertEqual(output.analyze_task_output.crash_stacktrace,
                     f'{data_types.BLOBSTORE_STACK_PREFIX}stacktrace-blob')

  def test_utask_main_falls_back_to_write_blob_when_upload_url_unset(self):
    """Ensure inputs without upload URL fields fall back to blobs.write_blob."""
    output = self._run_utask_main(
        uworker_msg_pb2.AnalyzeTaskInput(bad_revisions=[100]))  # pylint: disable=no-member

    self.mock.upload_signed_url.assert_not_called()
    self.mock.write_blob.assert_called_once()
    self.assertIn(b'sym-stack', self.written_blob_data)
    self.assertFalse(
        os.path.exists(os.path.join(self.bot_tmpdir, 'stacktrace.tmp')))
    self.assertEqual(output.analyze_task_output.crash_stacktrace,
                     f'{data_types.BLOBSTORE_STACK_PREFIX}direct-blob')
