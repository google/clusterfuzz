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
# pylint: disable=unused-argument
# pylint: disable=protected-access

import datetime
import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from google.cloud import exceptions as gcs_exceptions

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.bot.fuzzers import options
from clusterfuzz._internal.bot.fuzzers.centipede import \
    engine as centipede_engine
from clusterfuzz._internal.bot.fuzzers.libFuzzer import \
    engine as libFuzzer_engine
from clusterfuzz._internal.bot.tasks import commands
from clusterfuzz._internal.bot.tasks.utasks import corpus_pruning_task
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from clusterfuzz.fuzz import engine

TEST_DIR = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), 'corpus_pruning_task_data')

TEST_GLOBAL_BUCKET = 'clusterfuzz-test-global-bundle'
TEST2_BACKUP_BUCKET = 'clusterfuzz-test2-backup-bucket'


class BaseTest:
  """Base corpus pruning tests."""

  def setUp(self):
    """Setup."""
    helpers.patch_environ(self)
    self.local_gcs_buckets_path = tempfile.mkdtemp()
    os.environ['LOCAL_GCS_BUCKETS_PATH'] = self.local_gcs_buckets_path
    os.environ['TEST_BLOBS_BUCKET'] = 'blobs-bucket'
    storage._provider().create_bucket('blobs-bucket', None, None, None)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.fuzzers.engine_common.unpack_seed_corpus_if_needed',
        'clusterfuzz._internal.bot.tasks.task_creation.create_tasks',
        'clusterfuzz._internal.bot.tasks.setup.update_fuzzer_and_data_bundles',
        'clusterfuzz._internal.bot.tasks.setup.preprocess_update_fuzzer_and_data_bundles',
        'clusterfuzz._internal.fuzzing.corpus_manager.backup_corpus',
        'clusterfuzz._internal.fuzzing.corpus_manager.FuzzTargetCorpus.rsync_to_disk',
        ('proto_rsync_to_disk',
         'clusterfuzz._internal.fuzzing.corpus_manager.ProtoFuzzTargetCorpus.rsync_to_disk'
        ),
        'clusterfuzz._internal.fuzzing.corpus_manager.FuzzTargetCorpus.rsync_from_disk',
        ('proto_rsync_from_disk',
         'clusterfuzz._internal.fuzzing.corpus_manager.ProtoFuzzTargetCorpus.rsync_from_disk'
        ),
        'clusterfuzz.fuzz.engine.get',
    ])
    self.mock.get.return_value = libFuzzer_engine.Engine()
    self.mock.rsync_to_disk.side_effect = self._mock_rsync_to_disk
    self.mock.proto_rsync_to_disk.side_effect = self._mock_rsync_to_disk
    self.mock.rsync_from_disk.side_effect = self._mock_rsync_from_disk
    self.mock.proto_rsync_from_disk.side_effect = self._mock_rsync_from_disk
    self.mock.update_fuzzer_and_data_bundles.return_value = True
    self.mock.preprocess_update_fuzzer_and_data_bundles.return_value = None
    self.mock.backup_corpus.return_value = True

    def mocked_unpack_seed_corpus_if_needed(*args, **kwargs):
      """Mock's assert called methods are not powerful enough to ensure that
      unpack_seed_corpus_if_needed was called once with force_unpack=True.
      Instead, just assert that it was called once and during the call assert
      that it was called correctly.
      """
      self.assertTrue(kwargs.get('force_unpack', False))

    self.mock.unpack_seed_corpus_if_needed.side_effect = (
        mocked_unpack_seed_corpus_if_needed)

    data_types.FuzzTarget(
        engine='libFuzzer', binary='test_fuzzer', project='test-project').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_test_fuzzer',
        engine='libFuzzer',
        job='libfuzzer_asan_job').put()

    self.fuzz_inputs_disk = tempfile.mkdtemp()
    self.bot_tmpdir = tempfile.mkdtemp()
    self.build_dir = os.path.join(TEST_DIR, 'build')
    self.corpus_bucket = tempfile.mkdtemp()
    self.corpus_dir = os.path.join(self.corpus_bucket, 'corpus')
    self.quarantine_dir = os.path.join(self.corpus_bucket, 'quarantine')
    self.shared_corpus_dir = os.path.join(self.corpus_bucket, 'shared')
    self.quarantine_call_count = 0

    shutil.copytree(os.path.join(TEST_DIR, 'corpus'), self.corpus_dir)
    shutil.copytree(os.path.join(TEST_DIR, 'quarantine'), self.quarantine_dir)
    shutil.copytree(os.path.join(TEST_DIR, 'shared'), self.shared_corpus_dir)

    os.environ['BOT_TMPDIR'] = self.bot_tmpdir
    os.environ['FUZZ_INPUTS'] = self.fuzz_inputs_disk
    os.environ['FUZZ_INPUTS_DISK'] = self.fuzz_inputs_disk
    os.environ['CORPUS_BUCKET'] = 'bucket'
    os.environ['QUARANTINE_BUCKET'] = 'bucket-quarantine'
    os.environ['JOB_NAME'] = 'libfuzzer_asan_job'
    os.environ['FAIL_RETRIES'] = '1'
    os.environ['APP_REVISION'] = '1337'

  def tearDown(self):
    shutil.rmtree(self.fuzz_inputs_disk, ignore_errors=True)
    shutil.rmtree(self.bot_tmpdir, ignore_errors=True)
    shutil.rmtree(self.corpus_bucket, ignore_errors=True)
    shutil.rmtree(self.local_gcs_buckets_path, ignore_errors=True)

  def _mock_setup_build(self, revision=None, fuzz_target=None):
    os.environ['BUILD_DIR'] = self.build_dir
    return True

  def _mock_rsync_to_disk(self, _, sync_dir, timeout=None, delete=None):
    """Mock rsync_to_disk."""
    if 'quarantine' in sync_dir:
      corpus_dir = self.quarantine_dir
    else:
      corpus_dir = self.corpus_dir

    if os.path.exists(sync_dir):
      shutil.rmtree(sync_dir, ignore_errors=True)

    shutil.copytree(corpus_dir, sync_dir)
    return True

  def _mock_rsync_from_disk(self, _, sync_dir, timeout=None, delete=None):
    """Mock rsync_from_disk."""
    self.quarantine_call_count += 1
    if 'quarantine' in sync_dir:
      corpus_dir = self.quarantine_dir
    else:
      corpus_dir = self.corpus_dir

    if os.path.exists(corpus_dir):
      shutil.rmtree(corpus_dir, ignore_errors=True)

    shutil.copytree(sync_dir, corpus_dir)
    return True


@test_utils.supported_platforms('LINUX')
@test_utils.with_cloud_emulators('datastore')
class CorpusPruningTest(unittest.TestCase, BaseTest):
  """Corpus pruning tests."""

  def setUp(self):
    BaseTest.setUp(self)
    helpers.patch(self, [
        'clusterfuzz._internal.build_management.build_manager.setup_build',
        'clusterfuzz._internal.base.utils.get_application_id',
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
        'clusterfuzz._internal.datastore.data_handler.get_task_status',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now'
    ])
    self.mock.setup_build.side_effect = self._mock_setup_build
    self.mock.get_application_id.return_value = 'project'
    self.maxDiff = None
    self.backup_bucket = os.environ['BACKUP_BUCKET'] or ''
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)

  def test_preprocess_existing_task_running(self):
    """Preprocess test when another task is running."""
    self.mock.update_task_status.return_value = False
    self.assertIsNone(
        corpus_pruning_task.utask_preprocess('libFuzzer_test_fuzzer',
                                             'libfuzzer_asan_job', {}))

  def test_preprocess_missing_fuzz_target(self):
    """Preprocess returns None cleanly when the FuzzTarget does not exist."""
    self.assertIsNone(
        corpus_pruning_task.utask_preprocess('libFuzzer_deleted_target',
                                             'libfuzzer_asan_job', {}))
    self.mock.preprocess_update_fuzzer_and_data_bundles.assert_not_called()
    self.mock.update_task_status.assert_not_called()

  def test_preprocess_invalid_fuzzer(self):
    """Preprocess returns None without setting task status on InvalidFuzzerError."""
    self.mock.preprocess_update_fuzzer_and_data_bundles.side_effect = (
        errors.InvalidFuzzerError())
    self.assertIsNone(
        corpus_pruning_task.utask_preprocess('libFuzzer_test_fuzzer',
                                             'libfuzzer_asan_job', {}))
    self.mock.update_task_status.assert_not_called()

  def test_select_targets_and_jobs_for_pollination_skips_missing_target(self):
    """Cross-pollination skips orphaned FuzzTargetJob with missing FuzzTarget."""
    valid_target = data_types.FuzzTarget(
        engine='libFuzzer', binary='valid_other', project='test-project')
    valid_target.put()
    valid_target_job = data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_valid_other',
        engine='libFuzzer',
        job='libfuzzer_asan_job')
    valid_target_job.put()
    # Orphaned FuzzTargetJob with no corresponding FuzzTarget entity.
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_deleted_other',
        engine='libFuzzer',
        job='libfuzzer_asan_job').put()

    selected = corpus_pruning_task._select_targets_and_jobs_for_pollination(
        'libFuzzer', 'libFuzzer_test_fuzzer')
    self.assertEqual([(valid_target, valid_target_job)], selected)

  def test_preprocess(self):
    """Basic preprocess test."""
    fuzzer_name = 'libFuzzer_test_fuzzer'
    job_type = 'libfuzzer_asan_job'
    self.mock.update_task_status.return_value = True
    self.mock.get_task_status.return_value = data_types.TaskStatus(
        status=data_types.TaskState.ERROR)
    uworker_input = corpus_pruning_task.utask_preprocess(
        fuzzer_name, job_type, {})
    self.assertEqual(uworker_input.job_type, job_type)
    self.assertEqual(uworker_input.fuzzer_name, fuzzer_name)
    fuzz_target = data_handler.get_fuzz_target(fuzzer_name)
    self.assertEqual(
        uworker_io.entity_from_protobuf(
            uworker_input.corpus_pruning_task_input.fuzz_target,
            data_types.FuzzTarget), fuzz_target)
    self.assertTrue(
        uworker_input.corpus_pruning_task_input.last_execution_failed)

  def test_fuzzer_setup_failure(self):
    """CORPUS_PRUNING_FUZZER_SETUP_FAILED test."""
    self.mock.update_fuzzer_and_data_bundles.return_value = False
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})
    result = corpus_pruning_task.utask_main(uworker_input)
    self.assertEqual(result.error_type,
                     uworker_msg_pb2.CORPUS_PRUNING_FUZZER_SETUP_FAILED)

  def test_prune(self):
    """Basic pruning test."""
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})
    output = corpus_pruning_task.utask_main(uworker_input)
    self.assertFalse(output.HasField('error_type'))
    output.uworker_input.CopyFrom(uworker_input)
    corpus_pruning_task.utask_postprocess(output)
    quarantined = os.listdir(self.quarantine_dir)
    self.assertEqual(quarantined,
                     ['crash-7acd6a2b3fe3c5ec97fa37e5a980c106367491fa'])

    corpus = os.listdir(self.corpus_dir)
    self.assertCountEqual([
        '7d157d7c000ae27db146575c08ce30df893d3a64',
        '6fa8c57336628a7d733f684dc9404fbd09020543',
    ], corpus)

    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual('Null-dereference WRITE', testcases[0].crash_type)
    self.assertEqual('Foo\ntest_fuzzer.cc\n', testcases[0].crash_state)
    self.assertEqual(1337, testcases[0].crash_revision)
    self.assertEqual('test_fuzzer',
                     testcases[0].get_metadata('fuzzer_binary_name'))
    self.assertEqual('label1,label2', testcases[0].get_metadata('issue_labels'))
    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcases[0],
            creation_origin=events.TestcaseOrigin.CORPUS_PRUNING,
            uploader=None))

    today = datetime.datetime.utcnow().date()
    # get_coverage_information on test_fuzzer rather than libFuzzer_test_fuzzer
    # since the libfuzzer_ prefix is removed when saving coverage info.
    coverage_info = data_handler.get_coverage_information('test_fuzzer', today)

    self.assertDictEqual(
        {
            'corpus_backup_location':
                uworker_input.corpus_pruning_task_input.dated_backup_gcs_url,
            'corpus_location':
                'gs://bucket/libFuzzer/test_fuzzer/',
            'corpus_size_bytes':
                4,
            'corpus_size_units':
                2,
            'date':
                today,
            # Coverage numbers are expected to be None as they come from fuzzer
            # coverage cron task (see src/go/server/cron/coverage.go).
            'edges_covered':
                None,
            'edges_total':
                None,
            'functions_covered':
                None,
            'functions_total':
                None,
            'fuzzer':
                'test_fuzzer',
            'html_report_url':
                None,
            'quarantine_location':
                'gs://bucket-quarantine/libFuzzer/test_fuzzer/',
            'quarantine_size_bytes':
                2,
            'quarantine_size_units':
                1,
        },
        coverage_info.to_dict())

    self.assertEqual(self.mock.unpack_seed_corpus_if_needed.call_count, 1)

  def test_postprocess_ignores_untrusted_coverage_fields(self):
    """Tests that postprocess derives project name and corpus URLs from trusted
    uworker_input without mutating input protos in place."""
    fixed_now = datetime.datetime(2026, 11, 18, 23, 59, 59)
    fixed_today = fixed_now.date()
    data_types.FuzzTarget(
        engine='libFuzzer', binary='other_fuzzer',
        project='other-project').put()
    with patch(
        'clusterfuzz._internal.base.utils.utcnow', return_value=fixed_now):
      uworker_input = corpus_pruning_task.utask_preprocess(
          job_type='libfuzzer_asan_job',
          fuzzer_name='libFuzzer_test_fuzzer',
          uworker_env={})
      output = corpus_pruning_task.utask_main(uworker_input)
      output.uworker_input.CopyFrom(uworker_input)
      output.uworker_input.corpus_pruning_task_input.corpus.ClearField('engine')
      output.uworker_input.corpus_pruning_task_input.corpus.ClearField(
          'project_qualified_target_name')

      cov_proto = output.corpus_pruning_task_output.coverage_info
      cov_proto.project_name = 'other-project_other_fuzzer'
      cov_proto.corpus_location = '"><img src=x onerror=alert(1)>'
      cov_proto.corpus_backup_location = 'javascript:alert(1)'
      cov_proto.quarantine_location = 'https://evil.example/quarantine'
      cov_proto.timestamp.FromDatetime(fixed_now)

      os.environ['CORPUS_FUZZER_NAME_OVERRIDE'] = 'afl'
      corpus_pruning_task.utask_postprocess(output)

    self.assertFalse(
        output.uworker_input.corpus_pruning_task_input.corpus.HasField(
            'engine'))
    self.assertIsNone(
        data_handler.get_coverage_information('other-project_other_fuzzer',
                                              fixed_today))
    coverage_info = data_handler.get_coverage_information(
        'test_fuzzer', fixed_today)
    self.assertIsNotNone(coverage_info)
    self.assertEqual('gs://bucket/libFuzzer/test_fuzzer/',
                     coverage_info.corpus_location)
    self.assertEqual('gs://bucket-quarantine/libFuzzer/test_fuzzer/',
                     coverage_info.quarantine_location)
    self.assertEqual(
        uworker_input.corpus_pruning_task_input.dated_backup_gcs_url,
        coverage_info.corpus_backup_location)

  def test_postprocess_oss_fuzz_prefixed_target_and_override_engine(self):
    """Tests non-default OSS-Fuzz prefixed targets and engine name overrides."""
    fixed_now = datetime.datetime(2026, 11, 18, 23, 59, 59)
    fixed_today = fixed_now.date()
    data_types.FuzzTarget(
        engine='libFuzzer', binary='test_fuzzer', project='ffmpeg').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_ffmpeg_test_fuzzer',
        engine='libFuzzer',
        job='libfuzzer_ffmpeg_asan').put()
    os.environ['JOB_NAME'] = 'libfuzzer_ffmpeg_asan'
    os.environ['CORPUS_BUCKET'] = 'ffmpeg-corpus'
    os.environ['QUARANTINE_BUCKET'] = 'ffmpeg-quarantine'
    os.environ['BACKUP_BUCKET'] = 'ffmpeg-backup'
    os.environ['CORPUS_FUZZER_NAME_OVERRIDE'] = 'libfuzzer'

    with patch(
        'clusterfuzz._internal.base.utils.utcnow', return_value=fixed_now):
      uworker_input = corpus_pruning_task.utask_preprocess(
          job_type='libfuzzer_ffmpeg_asan',
          fuzzer_name='libFuzzer_ffmpeg_test_fuzzer',
          uworker_env={})
      output = corpus_pruning_task.utask_main(uworker_input)
      output.uworker_input.CopyFrom(uworker_input)
      output.corpus_pruning_task_output.coverage_info.project_name = (
          'test_fuzzer')
      output.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          fixed_now)
      corpus_pruning_task.utask_postprocess(output)

    cov = data_handler.get_coverage_information('ffmpeg_test_fuzzer',
                                                fixed_today)
    self.assertIsNotNone(cov)
    self.assertEqual('gs://ffmpeg-corpus/libfuzzer/ffmpeg_test_fuzzer/',
                     cov.corpus_location)
    self.assertEqual('gs://ffmpeg-quarantine/libfuzzer/ffmpeg_test_fuzzer/',
                     cov.quarantine_location)
    self.assertTrue(
        cov.corpus_backup_location.startswith(
            'gs://ffmpeg-backup/corpus/libfuzzer/ffmpeg_test_fuzzer/'))

  def test_postprocess_skips_backup_location_when_backup_fails_or_unset(self):
    """Tests that failed or unconfigured corpus backups leave backup URL None."""
    fixed_now = datetime.datetime(2026, 11, 18, 23, 59, 59)
    fixed_today = fixed_now.date()
    self.mock.backup_corpus.return_value = False
    with patch(
        'clusterfuzz._internal.base.utils.utcnow', return_value=fixed_now):
      uworker_input = corpus_pruning_task.utask_preprocess(
          job_type='libfuzzer_asan_job',
          fuzzer_name='libFuzzer_test_fuzzer',
          uworker_env={})
      output = corpus_pruning_task.utask_main(uworker_input)
      self.assertFalse(output.corpus_pruning_task_output.corpus_backup_uploaded)
      output.uworker_input.CopyFrom(uworker_input)
      output.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          fixed_now)
      corpus_pruning_task.utask_postprocess(output)

    cov = data_handler.get_coverage_information('test_fuzzer', fixed_today)
    self.assertIsNotNone(cov)
    self.assertIsNone(cov.corpus_backup_location)

    os.environ['BACKUP_BUCKET'] = ''
    self.mock.backup_corpus.return_value = True
    with patch(
        'clusterfuzz._internal.base.utils.utcnow', return_value=fixed_now):
      uworker_input_no_bkp = corpus_pruning_task.utask_preprocess(
          job_type='libfuzzer_asan_job',
          fuzzer_name='libFuzzer_test_fuzzer',
          uworker_env={})
      output_no_bkp = corpus_pruning_task.utask_main(uworker_input_no_bkp)
      output_no_bkp.uworker_input.CopyFrom(uworker_input_no_bkp)
      output_no_bkp.corpus_pruning_task_output.coverage_info.corpus_backup_location = (
          'gs://evil/backup.zip')
      output_no_bkp.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          fixed_now)
      corpus_pruning_task.utask_postprocess(output_no_bkp)

    cov_after = data_handler.get_coverage_information('test_fuzzer',
                                                      fixed_today)
    self.assertIsNone(cov_after.corpus_backup_location)

  def test_postprocess_clamps_forged_dates_and_preserves_coverage_fields(self):
    """Tests date clamping across boundaries and preservation of coverage fields."""
    fixed_now = datetime.datetime(2026, 11, 18, 23, 59, 59)
    fixed_today = fixed_now.date()
    yesterday = fixed_today - datetime.timedelta(days=1)
    tomorrow = fixed_today + datetime.timedelta(days=1)

    existing = data_handler.get_coverage_information(
        'test_fuzzer', fixed_today, create_if_needed=True)
    existing.edges_covered = 120
    existing.edges_total = 200
    existing.functions_covered = 30
    existing.functions_total = 50
    existing.html_report_url = 'https://storage.googleapis.com/cov/index.html'
    existing.put()

    with patch(
        'clusterfuzz._internal.base.utils.utcnow', return_value=fixed_now):
      uworker_input = corpus_pruning_task.utask_preprocess(
          job_type='libfuzzer_asan_job',
          fuzzer_name='libFuzzer_test_fuzzer',
          uworker_env={})
      output = corpus_pruning_task.utask_main(uworker_input)
      output.uworker_input.CopyFrom(uworker_input)

      forged_date = datetime.datetime(2020, 1, 1, 0, 0, 0)
      output.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          forged_date)
      corpus_pruning_task.utask_postprocess(output)

      self.assertIsNone(
          data_handler.get_coverage_information('test_fuzzer',
                                                forged_date.date()))
      merged = data_handler.get_coverage_information('test_fuzzer', fixed_today)
      self.assertEqual(120, merged.edges_covered)
      self.assertEqual(200, merged.edges_total)
      self.assertEqual(30, merged.functions_covered)
      self.assertEqual(50, merged.functions_total)
      self.assertEqual('https://storage.googleapis.com/cov/index.html',
                       merged.html_report_url)
      self.assertEqual(2, merged.corpus_size_units)

      midnight_dt = datetime.datetime.combine(yesterday, datetime.time(23, 58))
      output.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          midnight_dt)
      corpus_pruning_task.utask_postprocess(output)
      self.assertIsNotNone(
          data_handler.get_coverage_information('test_fuzzer', yesterday))

      tomorrow_dt = datetime.datetime.combine(tomorrow, datetime.time(0, 1))
      output.corpus_pruning_task_output.coverage_info.timestamp.FromDatetime(
          tomorrow_dt)
      corpus_pruning_task.utask_postprocess(output)
      self.assertIsNotNone(
          data_handler.get_coverage_information('test_fuzzer', tomorrow))

      output.corpus_pruning_task_output.coverage_info.ClearField('timestamp')
      self.assertEqual(
          fixed_today,
          corpus_pruning_task._resolve_coverage_date(  # pylint: disable=protected-access
              output.corpus_pruning_task_output.coverage_info))

  def test_get_libfuzzer_flags(self):
    """Test get_libfuzzer_flags logic."""
    fuzz_target = data_handler.get_fuzz_target('libFuzzer_test_fuzzer')
    context = corpus_pruning_task.Context(uworker_msg_pb2.Input(), fuzz_target,
                                          [])

    runner = corpus_pruning_task.LibFuzzerRunner(self.build_dir, context)
    flags = runner.get_fuzzer_flags()
    expected_default_flags = [
        '-timeout=5', '-rss_limit_mb=2560', '-max_len=5242880',
        '-detect_leaks=1', '-use_value_profile=1'
    ]
    self.assertCountEqual(flags, expected_default_flags)

    with patch(
        'clusterfuzz._internal.base.utils.is_chromium', return_value=True):
      flags = runner.get_fuzzer_flags()
      expected_chromium_flags = [
          '-timeout=5', '-rss_limit_mb=0', '-max_len=5242880',
          '-detect_leaks=1', '-use_value_profile=1'
      ]
      self.assertCountEqual(flags, expected_chromium_flags)

    runner.fuzzer_options = options.FuzzerOptions(
        os.path.join(self.build_dir, 'test_get_libfuzzer_flags.options'))
    with patch(
        'clusterfuzz._internal.bot.fuzzers.libFuzzer.fuzzer.psutil.virtual_memory'
    ) as mock_vm:
      mock_vm.return_value.total = 64 * (1024**3)
      flags = runner.get_fuzzer_flags()
      expected_custom_flags = [
          '-timeout=5', '-rss_limit_mb=31337', '-max_len=1337',
          '-detect_leaks=0', '-use_value_profile=1'
      ]
      self.assertCountEqual(flags, expected_custom_flags)

  def test_rsync_from_disk_when_quarantine_corpus_is_nonzero(self):
    """
    do_corpus_pruning() calls rsync_from_disk() three times in total — twice
    with the minimized corpus and once with the quarantine corpus. The fix introduces
    a check to determine whether the quarantine corpus is empty before calling
    rsync_from_disk(), as this was not being verified anywhere in the control flow.

    When the quarantine corpus is not empty, we expect rsync_from_disk() to be called
    three times. If the quarantine corpus is empty, we expect it to be called twice, as
    the fix ensures that the call to rsync_from_disk() is skipped.
    """

    self.quarantine_call_count = 0
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})

    corpus_pruning_task.utask_main(uworker_input)
    self.assertEqual(self.quarantine_call_count, 3)

  @patch('clusterfuzz._internal.system.shell.get_directory_file_count')
  def test_rsync_from_disk_when_quarantine_corpus_is_zero(
      self, mock_get_directory_file_count):
    """
    do_corpus_pruning() calls rsync_from_disk() three times in total — twice
    with the minimized corpus and once with the quarantine corpus. The fix introduces
    a check to determine whether the quarantine corpus is empty before calling
    rsync_from_disk(), as this was not being verified anywhere in the control flow.

    When the quarantine corpus is not empty, we expect rsync_from_disk() to be called
    three times. If the quarantine corpus is empty, we expect it to be called twice, as
    the fix ensures that the call to rsync_from_disk() is skipped.
    """

    self.quarantine_call_count = 0
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})

    mock_get_directory_file_count.return_value = 0

    corpus_pruning_task.utask_main(uworker_input)
    self.assertEqual(self.quarantine_call_count, 2)


class CorpusPruningTestMinijail(CorpusPruningTest):
  """Tests for corpus pruning (minijail)."""

  def setUp(self):
    if environment.platform() != 'LINUX':
      self.skipTest('Minijail tests are only applicable for linux platform.')

    super().setUp()
    os.environ['USE_MINIJAIL'] = 'True'


@unittest.skipIf(
    not environment.get_value('FUCHSIA_TESTS'),
    'Temporarily disabling the Fuchsia test until build size reduced.')
@test_utils.with_cloud_emulators('datastore')
@test_utils.integration
class CorpusPruningTestFuchsia(unittest.TestCase, BaseTest):
  """Corpus pruning test for fuchsia."""

  def setUp(self):
    BaseTest.setUp(self)
    self.fuchsia_corpus_dir = os.path.join(self.corpus_bucket, 'fuchsia')
    shutil.copytree(os.path.join(TEST_DIR, 'fuchsia'), self.fuchsia_corpus_dir)
    self.temp_dir = tempfile.mkdtemp()
    builds_dir = os.path.join(self.temp_dir, 'builds')
    os.mkdir(builds_dir)
    urls_dir = os.path.join(self.temp_dir, 'urls')
    os.mkdir(urls_dir)

    environment.set_value('BUILDS_DIR', builds_dir)
    environment.set_value('BUILD_URLS_DIR', urls_dir)
    environment.set_value('QUEUE_OVERRIDE', 'FUCHSIA')
    environment.set_value('OS_OVERRIDE', 'FUCHSIA')

    env_string = ('RELEASE_BUILD_BUCKET_PATH = '
                  'gs://clusterfuchsia-builds-test/libfuzzer/'
                  'fuchsia-([0-9]+).zip')
    commands.update_environment_for_job(env_string)

    data_types.Job(
        name='libfuzzer_asan_fuchsia',
        platform='FUCHSIA',
        environment_string=env_string).put()
    data_types.FuzzTarget(
        binary='example-fuzzers/crash_fuzzer',
        engine='libFuzzer',
        project='fuchsia').put()

    environment.set_value('UNPACK_ALL_FUZZ_TARGETS_AND_FILES', True)
    helpers.patch(self, [
        'clusterfuzz._internal.system.shell.clear_temp_directory',
    ])

  def tearDown(self):
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_prune(self):
    """Basic pruning test."""
    self.corpus_dir = self.fuchsia_corpus_dir
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_fuchsia',
        fuzzer_name='libFuzzer_fuchsia_example-fuzzers-crash_fuzzer',
        uworker_env={})
    corpus_pruning_task.utask_main(uworker_input)
    corpus = os.listdir(self.corpus_dir)
    self.assertEqual(2, len(corpus))
    self.assertCountEqual([
        '801c34269f74ed383fc97de33604b8a905adb635',
        '7cf184f4c67ad58283ecb19349720b0cae756829'
    ], corpus)
    quarantine = os.listdir(self.quarantine_dir)
    self.assertEqual(1, len(quarantine))
    self.assertCountEqual(['crash-7a8dc3985d2a90fb6e62e94910fc11d31949c348'],
                          quarantine)


@test_utils.supported_platforms('LINUX')
@test_utils.with_cloud_emulators('datastore')
class CorpusPruningTestCentipede(unittest.TestCase, BaseTest):
  """Tests for centipede corpus pruning."""

  def setUp(self):
    """Set up."""
    BaseTest.setUp(self)
    helpers.patch(self, [
        'clusterfuzz._internal.build_management.build_manager.setup_build',
        'clusterfuzz._internal.base.utils.get_application_id',
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
        'clusterfuzz._internal.datastore.data_handler.get_task_status',
        'clusterfuzz._internal.bot.fuzzers.centipede.engine.Engine.minimize_corpus',
        'clusterfuzz._internal.bot.tasks.utasks.corpus_pruning_task.Context._create_temp_corpus_directory',
    ])

    self.default_path = '/tmp/arbitrary/path'
    self.mock._create_temp_corpus_directory.return_value = self.default_path
    self.engine = centipede_engine.Engine()
    self.mock.setup_build.side_effect = self._mock_setup_build
    self.mock.get_application_id.return_value = 'project'
    self.mock.minimize_corpus.return_value = engine.FuzzResult(
        '', '', [], None, '', '')
    self.mock.get.return_value = self.engine
    self.maxDiff = None
    self.backup_bucket = os.environ['BACKUP_BUCKET'] or ''

    data_types.FuzzTarget(
        engine='centipede',
        binary='clusterfuzz_format_target',
        project='test-project').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='centipede_clusterfuzz_format_target',
        engine='centipede',
        job='centipede_asan_job').put()

  def test_prune(self):
    """Test pruning."""
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='centipede_asan_job',
        fuzzer_name='centipede_clusterfuzz_format_target',
        uworker_env={})
    output = corpus_pruning_task.utask_main(uworker_input)
    output.uworker_input.CopyFrom(uworker_input)
    corpus_pruning_task.utask_postprocess(output)

    # Mocking some inputs to simplify
    # We should recover the random directory name for
    # asserting here
    self.mock.minimize_corpus.assert_called_with(
        self.engine, os.path.join(TEST_DIR, 'build/clusterfuzz_format_target'),
        [], [self.default_path], self.default_path, self.default_path, 79200)
    # It should be called again on the CrossPolinator
    self.assertEqual(self.mock.minimize_corpus.call_count, 2)


class GetProtoTimestampTest(unittest.TestCase):

  def test_get_proto_timestamp_utcnow(self):
    """Tests that _get_proto_timestamp works with utcnow. It should not be used
    with date()."""
    corpus_pruning_task._get_proto_timestamp(datetime.datetime.utcnow())


@test_utils.supported_platforms('LINUX')
@test_utils.with_cloud_emulators('datastore')
class CrashProcessingTest(unittest.TestCase, BaseTest):
  """Tests uploading corpus crashes zip from utask_main."""

  def setUp(self):
    """Set up."""
    BaseTest.setUp(self)
    (self.corpus_crashes_blob_name,
     self.corpus_crashes_upload_url) = blobs.get_blob_signed_upload_url()
    self.temp_dir = tempfile.mkdtemp()

  def _make_crash_output(self,
                         crashes,
                         blob_name=None,
                         job_type='libfuzzer_asan_job',
                         fuzzer_name='libFuzzer_test_fuzzer',
                         fuzzer_binary_name='test_fuzzer',
                         issue_metadata='',
                         platform='',
                         platform_id=''):
    """Builds a minimal Output proto for _process_corpus_crashes tests."""
    if blob_name is None:
      blob_name = self.corpus_crashes_blob_name
    uworker_input = uworker_msg_pb2.Input(
        job_type=job_type,
        fuzzer_name=fuzzer_name,
        corpus_pruning_task_input=uworker_msg_pb2.CorpusPruningTaskInput(
            corpus_crashes_blob_name=blob_name,
            corpus_crashes_upload_url=self.corpus_crashes_upload_url))
    return uworker_msg_pb2.Output(
        uworker_input=uworker_input,
        issue_metadata=issue_metadata,
        platform=platform,
        platform_id=platform_id,
        corpus_pruning_task_output=uworker_msg_pb2.CorpusPruningTaskOutput(
            fuzzer_binary_name=fuzzer_binary_name,
            crash_revision=1337,
            crashes=crashes))

  def _write_crashes_zip(self, members, blob_name=None):
    """Writes a zip archive with |members| ({name: bytes}) to the blob."""
    if blob_name is None:
      blob_name = self.corpus_crashes_blob_name
    zip_path = os.path.join(self.temp_dir, f'{blob_name}.zip')
    with zipfile.ZipFile(zip_path, 'w') as zf:
      for name, content in members.items():
        zf.writestr(name, content)
    storage.copy_file_to(zip_path, blobs.get_gcs_path(blob_name))

  def test_upload_corpus_crashes_zip(self):
    """Test that _upload_corpus_crashes_zip works as expected."""
    dir_a = os.path.join(self.temp_dir, 'a', 'b')
    os.makedirs(dir_a)
    unit1_path = os.path.join(dir_a, 'unit1')
    with open(unit1_path, 'w') as f:
      f.write('unit1_contents')

    crash1 = uworker_msg_pb2.CrashInfo(
        crash_state='crash_state1',
        crash_type='crash_type1',
        crash_address='crash_address1',
        crash_stacktrace='crash_stacktrace1',
        unit_path=unit1_path,
        security_flag=False)

    dir_c = os.path.join(self.temp_dir, 'c', 'd')
    os.makedirs(dir_c)
    unit2_path = os.path.join(dir_c, 'unit2')
    with open(unit2_path, 'w') as f:
      f.write('unit2_contents')

    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='crash_state2',
        crash_type='crash_type2',
        crash_address='crash_address2',
        crash_stacktrace='crash_stacktrace2',
        unit_path=unit2_path,
        security_flag=False)

    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[crash1, crash2],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
        result, self.corpus_crashes_upload_url)
    self.assertEqual([crash1, crash2], uploaded)
    self.assertEqual([], os.listdir(self.bot_tmpdir))

    corpus_crashes_zip_local_path = os.path.join(
        self.temp_dir, f'{self.corpus_crashes_blob_name}.zip')
    storage.copy_file_from(
        blobs.get_gcs_path(self.corpus_crashes_blob_name),
        corpus_crashes_zip_local_path)

    extract_dir = os.path.join(self.temp_dir, 'extracted')
    os.makedirs(extract_dir)
    with archive.open(corpus_crashes_zip_local_path) as zip_reader:
      members = zip_reader.list_members()
      self.assertEqual(2, len(members))
      zip_reader.extract_all(extract_dir)

      with open(os.path.join(extract_dir, os.path.basename(unit1_path)),
                'r') as f:
        self.assertEqual('unit1_contents', f.read())

      with open(os.path.join(extract_dir, os.path.basename(unit2_path)),
                'r') as f:
        self.assertEqual('unit2_contents', f.read())

  def test_upload_corpus_crashes_zip_no_crashes(self):
    """Test that _upload_corpus_crashes_zip skips upload when crashes empty."""
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    with patch('clusterfuzz._internal.google_cloud_utils.storage.'
               'upload_signed_url') as mock_upload:
      uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
          result, self.corpus_crashes_upload_url)
      self.assertEqual([], uploaded)
      mock_upload.assert_not_called()

  def test_upload_corpus_crashes_zip_skips_missing_and_dedups_units(self):
    """Test missing unit files are skipped and duplicate basenames deduped."""
    unit_path = os.path.join(self.temp_dir, 'same_sha')
    with open(unit_path, 'w') as f:
      f.write('crash_bytes')

    missing_crash = uworker_msg_pb2.CrashInfo(
        crash_state='missing_state',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace0',
        unit_path=os.path.join(self.temp_dir, 'does_not_exist'),
        security_flag=False)
    crash1 = uworker_msg_pb2.CrashInfo(
        crash_state='state1',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace1',
        unit_path=unit_path,
        security_flag=False)
    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='state2',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace2',
        unit_path=unit_path,
        security_flag=False)

    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[missing_crash, crash1, crash2],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
        result, self.corpus_crashes_upload_url)
    self.assertEqual([crash1, crash2], uploaded)
    self.assertEqual([], os.listdir(self.bot_tmpdir))

    zip_path = os.path.join(self.temp_dir, 'downloaded.zip')
    storage.copy_file_from(
        blobs.get_gcs_path(self.corpus_crashes_blob_name), zip_path)
    with archive.open(zip_path) as zip_reader:
      self.assertEqual(['same_sha'],
                       [m.name for m in zip_reader.list_members()])

  def test_upload_corpus_crashes_zip_all_missing_or_empty_url(self):
    """Test no upload happens when all files are missing or upload URL empty."""
    missing_crash = uworker_msg_pb2.CrashInfo(
        crash_state='missing_state',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace0',
        unit_path=os.path.join(self.temp_dir, 'does_not_exist'),
        security_flag=False)
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[missing_crash],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    with patch('clusterfuzz._internal.google_cloud_utils.storage.'
               'upload_signed_url') as mock_upload:
      self.assertEqual([],
                       corpus_pruning_task._upload_corpus_crashes_zip(
                           result, self.corpus_crashes_upload_url))
      self.assertEqual([],
                       corpus_pruning_task._upload_corpus_crashes_zip(
                           result, ''))
      mock_upload.assert_not_called()

  def test_upload_corpus_crashes_zip_colliding_basename_skipped(self):
    """Test colliding basenames from different paths are skipped safely."""
    dir1 = os.path.join(self.temp_dir, 'd1')
    dir2 = os.path.join(self.temp_dir, 'd2')
    os.makedirs(dir1)
    os.makedirs(dir2)
    unit1_path = os.path.join(dir1, 'dup_name')
    unit2_path = os.path.join(dir2, 'dup_name')
    with open(unit1_path, 'w') as f:
      f.write('bytes1')
    with open(unit2_path, 'w') as f:
      f.write('bytes2')

    crash1 = uworker_msg_pb2.CrashInfo(
        crash_state='state1',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace1',
        unit_path=unit1_path,
        security_flag=False)
    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='state2',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace2',
        unit_path=unit2_path,
        security_flag=False)
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[crash1, crash2],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
        result, self.corpus_crashes_upload_url)
    self.assertEqual([crash1], uploaded)

  def test_upload_corpus_crashes_zip_upload_returns_false(self):
    """Test upload_signed_url returning False clears uploaded crashes."""
    unit_path = os.path.join(self.temp_dir, 'unit1')
    with open(unit_path, 'w') as f:
      f.write('crash_bytes')
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='state1',
        crash_type='Null-dereference',
        crash_address='0x0',
        crash_stacktrace='trace1',
        unit_path=unit_path,
        security_flag=False)
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[crash],
        fuzzer_binary_name='fuzzer_binary_name',
        revision='1234',
        cross_pollination_stats=None)

    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url',
        return_value=False):
      uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
          result, self.corpus_crashes_upload_url)
    self.assertEqual([], uploaded)
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_utask_main_upload_failure_does_not_fail_pruning(self):
    """Test that crash zip upload failures do not fail pruning or latest.zip."""
    helpers.patch(self, [
        'clusterfuzz._internal.build_management.build_manager.setup_build',
        'clusterfuzz._internal.base.utils.get_application_id',
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
        'clusterfuzz._internal.datastore.data_handler.get_task_status',
        'clusterfuzz._internal.google_cloud_utils.storage.copy_blob',
    ])
    self.mock.setup_build.side_effect = self._mock_setup_build
    self.mock.get_application_id.return_value = 'project'
    self.mock.get_task_status.return_value = data_types.TaskStatus(
        status=data_types.TaskState.FINISHED)
    self.mock.copy_blob.return_value = True

    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})
    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url',
        side_effect=RuntimeError('upload failed')) as mock_upload:
      output = corpus_pruning_task.utask_main(uworker_input)
      mock_upload.assert_called_once()

    self.assertFalse(output.HasField('error_type'))
    self.assertTrue(output.corpus_pruning_task_output.corpus_backup_uploaded)
    self.assertEqual(0, len(output.corpus_pruning_task_output.crashes))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

    output.uworker_input.CopyFrom(uworker_input)
    corpus_pruning_task.utask_postprocess(output)
    self.mock.copy_blob.assert_called_once_with(
        uworker_input.corpus_pruning_task_input.dated_backup_gcs_url,
        uworker_input.corpus_pruning_task_input.latest_backup_gcs_url)
    self.mock.update_task_status.assert_any_call(
        'corpus_pruning_libFuzzer_test_fuzzer_libfuzzer_asan_job',
        data_types.TaskState.FINISHED)
    self.assertEqual(0, len(list(data_types.Testcase.query())))

  def test_process_corpus_crashes_empty_zip_blob(self):
    """Test rolling-deploy safety when crashes zip blob is 0 bytes."""
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='Foo\ntest_fuzzer.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='stacktrace',
        unit_path='crash-abc',
        security_flag=False)
    output = self._make_crash_output([crash])

    # blobs.get_blob_signed_upload_url() created a 0-byte placeholder blob,
    # matching an in-flight pre-fix uworker that never uploaded a zip.
    with patch('clusterfuzz._internal.google_cloud_utils.storage.copy_file_from'
              ) as mock_copy:
      corpus_pruning_task._process_corpus_crashes(output)
      mock_copy.assert_not_called()

    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertIsNone(
        storage.get(blobs.get_gcs_path(self.corpus_crashes_blob_name)))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_process_corpus_crashes_missing_blob_and_gcs_not_found(self):
    """Test missing blob skips copy/delete and handles GCS NotFound race."""
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='Foo\ntest_fuzzer.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='stacktrace',
        unit_path='crash-abc',
        security_flag=False)

    # Empty blob name should return cleanly without raising ValueError.
    corpus_pruning_task._process_corpus_crashes(
        self._make_crash_output([crash], blob_name=''))

    # Already-deleted blob should skip copy_file_from and delete_blob.
    blobs.delete_blob(self.corpus_crashes_blob_name)
    output = self._make_crash_output([crash])
    with patch('clusterfuzz._internal.google_cloud_utils.storage.copy_file_from'
              ) as mock_copy, patch(
                  'clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
              ) as mock_delete:
      corpus_pruning_task._process_corpus_crashes(output)
      mock_copy.assert_not_called()
      mock_delete.assert_not_called()

    # Simulate real GCS race: get_object_size() returns non-zero, then
    # copy_file_from raises google.cloud.exceptions.NotFound. delete_blob
    # should be skipped on 404.
    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.get_object_size',
        return_value=128), patch(
            'clusterfuzz._internal.google_cloud_utils.storage.copy_file_from',
            side_effect=gcs_exceptions.NotFound('missing')), patch(
                'clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
            ) as mock_delete:
      corpus_pruning_task._process_corpus_crashes(output)
      mock_delete.assert_not_called()

    # Simulate FileSystemProvider returning False from copy_file_from.
    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.get_object_size',
        return_value=128), patch(
            'clusterfuzz._internal.google_cloud_utils.storage.copy_file_from',
            return_value=False), patch(
                'clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
            ) as mock_delete:
      corpus_pruning_task._process_corpus_crashes(output)
      mock_delete.assert_called_once_with(self.corpus_crashes_blob_name)
    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_process_corpus_crashes_corrupt_zip_blob(self):
    """Test corrupt zip blob is handled gracefully and cleaned up."""
    storage.write_data(b'not a valid zip file',
                       blobs.get_gcs_path(self.corpus_crashes_blob_name))
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='Foo\ntest_fuzzer.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='stacktrace',
        unit_path='crash-abc',
        security_flag=False)
    output = self._make_crash_output([crash])

    corpus_pruning_task._process_corpus_crashes(output)

    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertIsNone(
        storage.get(blobs.get_gcs_path(self.corpus_crashes_blob_name)))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

    # Also handle UnicodeDecodeError from archive.open on malformed zip.
    blob_name2, _ = blobs.get_blob_signed_upload_url()
    storage.write_data(b'PK\x03\x04invalid', blobs.get_gcs_path(blob_name2))
    output2 = self._make_crash_output([crash], blob_name=blob_name2)
    with patch(
        'clusterfuzz._internal.system.archive.open',
        side_effect=UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'invalid')):
      corpus_pruning_task._process_corpus_crashes(output2)
    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertIsNone(storage.get(blobs.get_gcs_path(blob_name2)))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_extract_crash_blob_streaming_limits_and_invalid_members(self):
    """Test _extract_crash_blob bounds decompressed size and rejects bad
    members."""
    zip_path = os.path.join(self.temp_dir, 'bomb.zip')
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
      zf.writestr('exact_unit', b'A' * 1024)
      zf.writestr('oversized_unit', b'\x00' * (100 * 1024))
      zf.writestr('dir_member/', '')

    with patch.object(corpus_pruning_task, 'MAX_CORPUS_CRASH_UNIT_SIZE', 1024):
      with archive.open(zip_path) as zip_reader:
        # Exact boundary succeeds.
        key = corpus_pruning_task._extract_crash_blob(zip_reader, 'exact_unit',
                                                      self.bot_tmpdir)
        self.assertIsNotNone(key)
        self.assertEqual(b'A' * 1024, blobs.read_key(key))

        # Highly compressed zip-bomb member exceeding the limit is rejected.
        with patch('clusterfuzz._internal.google_cloud_utils.blobs.write_blob'
                  ) as mock_write:
          self.assertIsNone(
              corpus_pruning_task._extract_crash_blob(
                  zip_reader, 'oversized_unit', self.bot_tmpdir))
          mock_write.assert_not_called()

        # Directory / missing / invalid member names are rejected.
        for bad_name in ('', '.', '..', 'dir_member', 'dir_member/', 'sub/unit',
                         'bad\x00name', 'missing_unit'):
          self.assertIsNone(
              corpus_pruning_task._extract_crash_blob(zip_reader, bad_name,
                                                      self.bot_tmpdir))

    # Archive reader returning None from open() (e.g. non-regular tar member).
    class FakeZipReader:

      def open(self, member):
        del member

    self.assertIsNone(
        corpus_pruning_task._extract_crash_blob(FakeZipReader(), 'non_regular',
                                                self.bot_tmpdir))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_process_corpus_crashes_caps_crash_count_and_zip_size(self):
    """Test untrusted crash count and zip size caps bound tworker work."""
    # Oversized zip blob rejected pre-download via storage.get_object_size
    # without calling copy_file_from, while still cleaning up the blob.
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='state_0',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace',
        unit_path='unit1',
        security_flag=False)
    output_oversized = self._make_crash_output([crash])
    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.get_object_size',
        return_value=corpus_pruning_task.MAX_CORPUS_CRASHES_ZIP_SIZE + 1
    ), patch('clusterfuzz._internal.google_cloud_utils.storage.copy_file_from'
            ) as mock_copy:
      corpus_pruning_task._process_corpus_crashes(output_oversized)
      mock_copy.assert_not_called()
    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertIsNone(
        storage.get(blobs.get_gcs_path(self.corpus_crashes_blob_name)))

    # Post-download TOCTOU oversized zip rejected before archive.open.
    blob_name_toctou, _ = blobs.get_blob_signed_upload_url()
    storage.write_data(b'A' * 2048, blobs.get_gcs_path(blob_name_toctou))
    output_toctou = self._make_crash_output([crash], blob_name=blob_name_toctou)
    with patch.object(
        corpus_pruning_task, 'MAX_CORPUS_CRASHES_ZIP_SIZE', 1024), patch(
            'clusterfuzz._internal.google_cloud_utils.storage.'
            'get_object_size',
            return_value=512), patch(
                'clusterfuzz._internal.system.archive.open') as mock_open:
      corpus_pruning_task._process_corpus_crashes(output_toctou)
      mock_open.assert_not_called()
    self.assertIsNone(storage.get(blobs.get_gcs_path(blob_name_toctou)))

    # Unbounded crash count referencing one member is capped at
    # MAX_CORPUS_CRASHES.
    blob_name_cap, _ = blobs.get_blob_signed_upload_url()
    zip_path = os.path.join(self.temp_dir, 'many_crashes.zip')
    with zipfile.ZipFile(zip_path, 'w') as zf:
      zf.writestr('shared_unit', b'crash_bytes')
    storage.copy_file_to(zip_path, blobs.get_gcs_path(blob_name_cap))
    many_crashes = [
        uworker_msg_pb2.CrashInfo(
            crash_state=f'unique_state_{i}',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace',
            unit_path='shared_unit',
            security_flag=False) for i in range(5)
    ]
    output_cap = self._make_crash_output(many_crashes, blob_name=blob_name_cap)
    with patch.object(corpus_pruning_task, 'MAX_CORPUS_CRASHES', 2):
      corpus_pruning_task._process_corpus_crashes(output_cap)
    testcases = list(data_types.Testcase.query())
    self.assertEqual(2, len(testcases))
    self.assertEqual({'unique_state_0', 'unique_state_1'},
                     {tc.crash_state for tc in testcases})
    self.assertIsNone(storage.get(blobs.get_gcs_path(blob_name_cap)))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_upload_corpus_crashes_zip_caps_count_and_oversized_unit(self):
    """Test _upload_corpus_crashes_zip caps crash count and skips large
    units."""
    small_unit = os.path.join(self.temp_dir, 'small_unit')
    large_unit = os.path.join(self.temp_dir, 'large_unit')
    with open(small_unit, 'wb') as f:
      f.write(b'ok')
    with open(large_unit, 'wb') as f:
      f.write(b'X' * 2048)

    crashes = [
        uworker_msg_pb2.CrashInfo(
            crash_state='large',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace',
            unit_path=large_unit,
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='small1',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace',
            unit_path=small_unit,
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='small2',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace',
            unit_path=small_unit,
            security_flag=False),
    ]
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=crashes,
        fuzzer_binary_name='test_fuzzer',
        revision='1337',
        cross_pollination_stats=None)

    with patch.object(corpus_pruning_task, 'MAX_CORPUS_CRASHES',
                      2), patch.object(corpus_pruning_task,
                                       'MAX_CORPUS_CRASH_UNIT_SIZE', 1024):
      uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
          result, self.corpus_crashes_upload_url)
    self.assertEqual([crashes[1]], uploaded)

  def test_missing_and_empty_bot_tmpdir(self):
    """Test missing BOT_TMPDIR is created and empty BOT_TMPDIR falls back."""
    missing_tmpdir = os.path.join(self.temp_dir, 'nonexistent_tmpdir')
    os.environ['BOT_TMPDIR'] = missing_tmpdir
    unit_path = os.path.join(self.temp_dir, 'unit_missing_tmp')
    with open(unit_path, 'wb') as f:
      f.write(b'crash_data')
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='state_tmp',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace',
        unit_path=unit_path,
        security_flag=False)
    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[crash],
        fuzzer_binary_name='test_fuzzer',
        revision=1337,
        cross_pollination_stats=None)

    uploaded = corpus_pruning_task._upload_corpus_crashes_zip(
        result, self.corpus_crashes_upload_url)
    self.assertEqual([crash], uploaded)
    self.assertTrue(os.path.isdir(missing_tmpdir))

    # Empty BOT_TMPDIR should fall back to system temp without failing.
    os.environ['BOT_TMPDIR'] = ''
    output = self._make_crash_output([crash])
    corpus_pruning_task._process_corpus_crashes(output)
    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual(b'crash_data', blobs.read_key(testcases[0].fuzzed_keys))

  def test_process_corpus_crashes_extract_failure_preserves_bot_tmpdir(self):
    """Test extract failure never reads or deletes pre-existing BOT_TMPDIR
    files and rejects invalid/directory unit names."""
    decoy_path = os.path.join(self.bot_tmpdir, 'decoy.txt')
    with open(decoy_path, 'wb') as f:
      f.write(b'sensitive_tworker_file')

    zip_path = os.path.join(self.temp_dir, 'bad_members.zip')
    with zipfile.ZipFile(zip_path, 'w') as zf:
      zf.writestr('dir_member/', '')
      zf.writestr('valid_unit', b'valid_crash_bytes')
    storage.copy_file_to(zip_path,
                         blobs.get_gcs_path(self.corpus_crashes_blob_name))

    crashes = [
        uworker_msg_pb2.CrashInfo(
            crash_state=f'state_{idx}',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='stacktrace',
            unit_path=unit_path,
            security_flag=False) for idx, unit_path in enumerate([
                'decoy.txt', '..', '.', '', 'dir_member', 'missing_member',
                'valid_unit'
            ])
    ]
    output = self._make_crash_output(crashes)

    corpus_pruning_task._process_corpus_crashes(output)

    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual('state_6', testcases[0].crash_state)
    self.assertEqual(b'valid_crash_bytes',
                     blobs.read_key(testcases[0].fuzzed_keys))
    self.assertTrue(os.path.exists(decoy_path))
    with open(decoy_path, 'rb') as f:
      self.assertEqual(b'sensitive_tworker_file', f.read())
    self.assertEqual(['decoy.txt'], os.listdir(self.bot_tmpdir))

  def test_process_corpus_crashes_isolates_mid_loop_and_delete_errors(self):
    """Test a failure on one crash or delete_blob does not drop other crashes
    or block TaskState.FINISHED."""
    helpers.patch(self, [
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
        'clusterfuzz._internal.metrics.events.emit',
    ])
    unit1_path = os.path.join(self.temp_dir, 'unit1')
    unit2_path = os.path.join(self.temp_dir, 'unit2')
    with open(unit1_path, 'wb') as f:
      f.write(b'crash1')
    with open(unit2_path, 'wb') as f:
      f.write(b'crash2')

    crash1 = uworker_msg_pb2.CrashInfo(
        crash_state='state1',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace1',
        unit_path=unit1_path,
        security_flag=False)
    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='state2',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace2',
        unit_path=unit2_path,
        security_flag=False)

    result = corpus_pruning_task.CorpusPruningResult(
        coverage_info=None,
        crashes=[crash1, crash2],
        fuzzer_binary_name='test_fuzzer',
        revision=1337,
        cross_pollination_stats=None)
    corpus_pruning_task._upload_corpus_crashes_zip(
        result, self.corpus_crashes_upload_url)
    output = self._make_crash_output([crash1, crash2])

    original_store = data_handler.store_testcase
    call_count = {'n': 0}

    def flaky_store(*args, **kwargs):
      call_count['n'] += 1
      if call_count['n'] == 1:
        raise RuntimeError('transient datastore error')
      return original_store(*args, **kwargs)

    with patch(
        'clusterfuzz._internal.datastore.data_handler.store_testcase',
        side_effect=flaky_store), patch(
            'clusterfuzz._internal.google_cloud_utils.blobs.delete_blob',
            side_effect=RuntimeError('transient delete error')):
      corpus_pruning_task.utask_postprocess(output)

    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual('state2', testcases[0].crash_state)
    self.assertEqual(b'crash2', blobs.read_key(testcases[0].fuzzed_keys))
    self.mock.emit.assert_called_once()
    self.mock.update_task_status.assert_called_once_with(
        'corpus_pruning_libFuzzer_test_fuzzer_libfuzzer_asan_job',
        data_types.TaskState.FINISHED)
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_utask_postprocess_isolates_outer_process_crashes_exception(self):
    """Test unexpected exception in _process_corpus_crashes still sets
    TaskState.FINISHED and preserves the blob."""
    helpers.patch(self, [
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
    ])
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='state1',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace1',
        unit_path='unit1',
        security_flag=False)
    output = self._make_crash_output([crash])

    with patch(
        'clusterfuzz._internal.google_cloud_utils.storage.get_object_size',
        side_effect=RuntimeError('transient storage error')):
      corpus_pruning_task.utask_postprocess(output)

    self.mock.update_task_status.assert_called_once_with(
        'corpus_pruning_libFuzzer_test_fuzzer_libfuzzer_asan_job',
        data_types.TaskState.FINISHED)
    self.assertIsNotNone(
        storage.get(blobs.get_gcs_path(self.corpus_crashes_blob_name)))

  def test_process_corpus_crashes_windows_unit_path_on_linux(self):
    """Test Windows uworker paths resolve to zip basenames on Linux tworkers."""
    sha1 = '7acd6a2b3fe3c5ec97fa37e5a980c106367491fa'
    self._write_crashes_zip({sha1: b'windows_crash_bytes'})

    crashes = [
        uworker_msg_pb2.CrashInfo(
            crash_state='WinCrash\nfoo.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace_win',
            unit_path=rf'C:\fuzz_inputs_disk\test_fuzzer_quarantine\{sha1}',
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='BadTraversal\nfoo.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace_bad1',
            unit_path=r'C:\fuzz_inputs_disk\..',
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='BadTrailing\nfoo.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace_bad2',
            unit_path='C:\\fuzz_inputs_disk\\',
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='BadDriveOnly\nfoo.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace_bad3',
            unit_path='C:',
            security_flag=False),
    ]
    output = self._make_crash_output(crashes)
    corpus_pruning_task._process_corpus_crashes(output)

    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual('WinCrash\nfoo.cc\n', testcases[0].crash_state)
    self.assertEqual(b'windows_crash_bytes',
                     blobs.read_key(testcases[0].fuzzed_keys))

    # _extract_crash_blob must reject invalid basenames, backslashes, and colons
    # before calling zip_reader.open().
    class UnexpectedOpenReader:

      def open(self, member):
        raise AssertionError(f'Unexpected open({member!r})')

    reader = UnexpectedOpenReader()
    for bad_unit in ('..', '', r'sub\unit', 'C:foo', 'foo:bar'):
      self.assertIsNone(
          corpus_pruning_task._extract_crash_blob(reader, bad_unit,
                                                  self.bot_tmpdir))
    self.assertEqual([], os.listdir(self.bot_tmpdir))

  def test_process_corpus_crashes_dedup_only_same_target(self):
    """Test DEDUP_ONLY_SAME_TARGET passes fully qualified target name."""
    os.environ['DEDUP_ONLY_SAME_TARGET'] = 'True'
    # Existing open testcase for the same target (should deduplicate).
    data_types.Testcase(
        project_name='test-project',
        crash_type='Null-dereference WRITE',
        crash_state='SameTarget\ntest_fuzzer.cc\n',
        security_flag=False,
        status='Processed',
        open=True,
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_test_fuzzer').put()
    # Existing open testcase for a different target (must NOT deduplicate).
    data_types.Testcase(
        project_name='test-project',
        crash_type='Null-dereference WRITE',
        crash_state='OtherTarget\nother_fuzzer.cc\n',
        security_flag=False,
        status='Processed',
        open=True,
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_other_fuzzer').put()

    self._write_crashes_zip({
        'unit_dup': b'dup_bytes',
        'unit_new': b'new_bytes',
    })
    crashes = [
        uworker_msg_pb2.CrashInfo(
            crash_state='SameTarget\ntest_fuzzer.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace1',
            unit_path='/tmp/q/unit_dup',
            security_flag=False),
        uworker_msg_pb2.CrashInfo(
            crash_state='OtherTarget\nother_fuzzer.cc\n',
            crash_type='Null-dereference WRITE',
            crash_address='0x0',
            crash_stacktrace='trace2',
            unit_path='/tmp/q/unit_new',
            security_flag=False),
    ]
    output = self._make_crash_output(crashes)
    corpus_pruning_task._process_corpus_crashes(output)

    same_target_tcs = list(
        data_types.Testcase.query(
            data_types.Testcase.crash_state == 'SameTarget\ntest_fuzzer.cc\n'))
    self.assertEqual(1, len(same_target_tcs))

    other_target_tcs = list(
        data_types.Testcase.query(data_types.Testcase.crash_state ==
                                  'OtherTarget\nother_fuzzer.cc\n'))
    self.assertEqual(2, len(other_target_tcs))
    created = [
        tc for tc in other_target_tcs
        if tc.overridden_fuzzer_name == 'libFuzzer_test_fuzzer'
    ]
    self.assertEqual(1, len(created))
    self.assertEqual(b'new_bytes', blobs.read_key(created[0].fuzzed_keys))

    # Also cover OSS-Fuzz project-prefixed targets under DEDUP_ONLY_SAME_TARGET.
    data_types.Job(
        name='libfuzzer_ffmpeg_asan',
        environment_string='PROJECT_NAME = ffmpeg\n').put()
    data_types.FuzzTarget(
        engine='libFuzzer', binary='test_fuzzer', project='ffmpeg').put()
    data_types.Testcase(
        project_name='ffmpeg',
        crash_type='Null-dereference WRITE',
        crash_state='PrefixedTarget\nffmpeg.cc\n',
        security_flag=False,
        status='Processed',
        open=True,
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_ffmpeg_test_fuzzer').put()

    blob_oss, _ = blobs.get_blob_signed_upload_url()
    self._write_crashes_zip({'unit_oss_dup': b'oss_bytes'}, blob_name=blob_oss)
    oss_crash = uworker_msg_pb2.CrashInfo(
        crash_state='PrefixedTarget\nffmpeg.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_oss',
        unit_path='/tmp/q/unit_oss_dup',
        security_flag=False)
    oss_output = self._make_crash_output(
        [oss_crash],
        blob_name=blob_oss,
        job_type='libfuzzer_ffmpeg_asan',
        fuzzer_name='libFuzzer_ffmpeg_test_fuzzer')
    corpus_pruning_task._process_corpus_crashes(oss_output)
    oss_tcs = list(
        data_types.Testcase.query(
            data_types.Testcase.crash_state == 'PrefixedTarget\nffmpeg.cc\n'))
    self.assertEqual(1, len(oss_tcs))

  def test_process_corpus_crashes_propagates_platform_and_platform_id(self):
    """Test uworker platform and platform_id are stored on created testcases."""
    self._write_crashes_zip({'unit_android': b'android_bytes'})
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='AndroidCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_android',
        unit_path='/tmp/q/unit_android',
        security_flag=False)
    output = self._make_crash_output(
        [crash], platform='android', platform_id='android:pixel6:userdebug')
    corpus_pruning_task._process_corpus_crashes(output)

    # Also verify empty platform/platform_id falls back to environment defaults.
    blob2, _ = blobs.get_blob_signed_upload_url()
    self._write_crashes_zip({'unit_default': b'default_bytes'}, blob_name=blob2)
    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='DefaultPlatformCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_default',
        unit_path='/tmp/q/unit_default',
        security_flag=False)
    output2 = self._make_crash_output([crash2], blob_name=blob2)
    corpus_pruning_task._process_corpus_crashes(output2)

    android_tc = data_types.Testcase.query(
        data_types.Testcase.crash_state == 'AndroidCrash\nf.cc\n').get()
    self.assertEqual('android', android_tc.platform)
    self.assertEqual('android:pixel6:userdebug', android_tc.platform_id)

    # Android sub-platforms (e.g. android_emulator) pair with 'android:...' ids.
    blob_sub, _ = blobs.get_blob_signed_upload_url()
    self._write_crashes_zip({'unit_emu': b'emu_bytes'}, blob_name=blob_sub)
    crash_sub = uworker_msg_pb2.CrashInfo(
        crash_state='AndroidEmuCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_emu',
        unit_path='/tmp/q/unit_emu',
        security_flag=False)
    output_sub = self._make_crash_output(
        [crash_sub],
        blob_name=blob_sub,
        platform='android_emulator',
        platform_id='android:sdk_gphone64_x86_64:35')
    corpus_pruning_task._process_corpus_crashes(output_sub)

    emu_tc = data_types.Testcase.query(
        data_types.Testcase.crash_state == 'AndroidEmuCrash\nf.cc\n').get()
    self.assertEqual('android_emulator', emu_tc.platform)
    self.assertEqual('android:sdk_gphone64_x86_64:35', emu_tc.platform_id)

    default_tc = data_types.Testcase.query(
        data_types.Testcase.crash_state ==
        'DefaultPlatformCrash\nf.cc\n').get()
    self.assertEqual(environment.platform().lower(), default_tc.platform)
    self.assertEqual(environment.get_platform_id(), default_tc.platform_id)

    # Mismatched or malformed platform values fall back cleanly to defaults.
    for idx, (bad_platform, bad_platform_id) in enumerate([
        ('windows', 'android:pixel6:userdebug'),
        ('', ':foo'),
        ('linux\ninjected', ''),
    ]):
      blob_bad, _ = blobs.get_blob_signed_upload_url()
      self._write_crashes_zip(
          {
              f'unit_badp_{idx}': b'bytes'
          }, blob_name=blob_bad)
      state = f'BadPlatform{idx}\nf.cc\n'
      bad_crash = uworker_msg_pb2.CrashInfo(
          crash_state=state,
          crash_type='Null-dereference WRITE',
          crash_address='0x0',
          crash_stacktrace='trace',
          unit_path=f'/tmp/q/unit_badp_{idx}',
          security_flag=False)
      bad_output = self._make_crash_output(
          [bad_crash],
          blob_name=blob_bad,
          platform=bad_platform,
          platform_id=bad_platform_id)
      corpus_pruning_task._process_corpus_crashes(bad_output)
      tc = data_types.Testcase.query(
          data_types.Testcase.crash_state == state).get()
      self.assertEqual(environment.platform().lower(), tc.platform)
      self.assertEqual(environment.get_platform_id(), tc.platform_id)

  def test_process_corpus_crashes_trusted_binary_name_and_issue_metadata(self):
    """Test fuzzer_binary_name comes from FuzzTarget and bad metadata is safe."""
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.events.emit',
    ])
    # 1) Untrusted fuzzer_binary_name, disallowed control keys, and wrong-typed
    # values are rejected while valid allowlisted issue metadata is preserved.
    self._write_crashes_zip({'unit_meta': b'meta_bytes'})
    crash1 = uworker_msg_pb2.CrashInfo(
        crash_state='MetaCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_meta',
        unit_path='/tmp/q/unit_meta',
        security_flag=False)
    output1 = self._make_crash_output(
        [crash1],
        fuzzer_binary_name='spoofed_output_binary',
        issue_metadata=json.dumps({
            'fuzzer_binary_name': 'spoofed_metadata_binary',
            'env': {
                'LD_PRELOAD': '/tmp/evil.so'
            },
            'app_launch_command': 'evil-cmd',
            'additional_required_app_args': '--evil',
            'skip_minimization': True,
            'fuzzer_was_deleted': True,
            'issue_labels': 'label1,label2',
            'issue_components': 123,
            'issue_owners': ['not-a-string@example.com'],
            'issue_metadata': {
                'additional_fields': {
                    'Acknowledgements': ['Alice', 'Bob'],
                    'Answer': 42,
                },
                'assignee': 'dev@example.com',
            },
        }))
    corpus_pruning_task._process_corpus_crashes(output1)

    tc1 = data_types.Testcase.query(
        data_types.Testcase.crash_state == 'MetaCrash\nf.cc\n').get()
    self.assertIsNotNone(tc1)
    self.assertEqual('test_fuzzer', tc1.get_metadata('fuzzer_binary_name'))
    self.assertEqual('label1,label2', tc1.get_metadata('issue_labels'))
    self.assertEqual({
        'additional_fields': {
            'Acknowledgements': ['Alice', 'Bob'],
            'Answer': 42,
        },
        'assignee': 'dev@example.com',
    }, tc1.get_metadata('issue_metadata'))
    for disallowed_key in ('env', 'app_launch_command',
                           'additional_required_app_args', 'skip_minimization',
                           'fuzzer_was_deleted', 'issue_components',
                           'issue_owners'):
      self.assertIsNone(tc1.get_metadata(disallowed_key))
    self.mock.create_tasks.assert_called_once_with(tc1)
    self.mock.emit.assert_called_once()

    # 2) Malformed, overflowing, deeply nested, or wrong-typed nested JSON must
    # not raise, create zombie testcases, or skip create_tasks / event emit.
    bad_metadata_cases = [
        ('BadJsonCrash', '{not-valid-json'),
        ('OverflowCrash', '{"last_tested_revision": 1e500}'),
        ('NestedOverflowCrash',
         '{"issue_metadata": {"additional_fields": {"x": 1e500}}}'),
        ('NestedDepthCrash', '{"issue_metadata": {"additional_fields": {"x": ' +
         '[' * 40 + '1' + ']' * 40 + '}}}'),
        ('InfinityCrash',
         '{"issue_metadata": {"additional_fields": {"x": Infinity}}}'),
        ('NanCrash', '{"issue_metadata": {"additional_fields": {"x": NaN}}}'),
        ('DeepNestedCrash', '[' * 2000 + ']' * 2000),
        ('NonDictNestedCrash', json.dumps({
            'issue_metadata': 'not-a-dict'
        })),
        ('BadNestedFieldsCrash',
         json.dumps({
             'issue_metadata': {
                 'additional_fields': ['not-a-dict'],
                 'assignee': 123,
             }
         })),
    ]
    for idx, (state_prefix, raw_metadata) in enumerate(bad_metadata_cases):
      self.mock.create_tasks.reset_mock()
      self.mock.emit.reset_mock()
      blob_i, _ = blobs.get_blob_signed_upload_url()
      self._write_crashes_zip(
          {
              f'unit_badmeta_{idx}': b'bytes'
          }, blob_name=blob_i)
      state = f'{state_prefix}\nf.cc\n'
      crash_i = uworker_msg_pb2.CrashInfo(
          crash_state=state,
          crash_type='Null-dereference WRITE',
          crash_address='0x0',
          crash_stacktrace='trace_badmeta',
          unit_path=f'/tmp/q/unit_badmeta_{idx}',
          security_flag=False)
      output_i = self._make_crash_output(
          [crash_i], blob_name=blob_i, issue_metadata=raw_metadata)
      corpus_pruning_task._process_corpus_crashes(output_i)

      tc = data_types.Testcase.query(
          data_types.Testcase.crash_state == state).get()
      self.assertIsNotNone(tc)
      self.assertEqual('test_fuzzer', tc.get_metadata('fuzzer_binary_name'))
      self.assertIsNone(tc.get_metadata('issue_metadata'))
      self.assertIsNone(tc.get_metadata('last_tested_revision'))
      self.mock.create_tasks.assert_called_once_with(tc)
      self.mock.emit.assert_called_once()

  def test_process_corpus_crashes_uses_uworker_input_job_type(self):
    """Test job_type comes from uworker_input rather than ambient JOB_NAME."""
    data_types.Job(
        name='custom_project_job',
        environment_string='PROJECT_NAME = custom-project\n').put()
    os.environ['JOB_NAME'] = 'stale_tworker_job'
    self._write_crashes_zip({'unit_job': b'job_bytes'})
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='JobTypeCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_job',
        unit_path='/tmp/q/unit_job',
        security_flag=False)
    output = self._make_crash_output([crash], job_type='custom_project_job')
    corpus_pruning_task._process_corpus_crashes(output)

    tc = data_types.Testcase.query(
        data_types.Testcase.crash_state == 'JobTypeCrash\nf.cc\n').get()
    self.assertIsNotNone(tc)
    self.assertEqual('custom_project_job', tc.job_type)
    self.assertEqual('custom-project', tc.project_name)

    # Empty job_type should skip processing and clean up the orphaned blob.
    blob2, _ = blobs.get_blob_signed_upload_url()
    self._write_crashes_zip({'unit_empty_job': b'bytes'}, blob_name=blob2)
    crash2 = uworker_msg_pb2.CrashInfo(
        crash_state='EmptyJobCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_empty_job',
        unit_path='/tmp/q/unit_empty_job',
        security_flag=False)
    output2 = self._make_crash_output([crash2], blob_name=blob2, job_type='')
    with patch('clusterfuzz._internal.google_cloud_utils.storage.copy_file_from'
              ) as mock_copy:
      corpus_pruning_task._process_corpus_crashes(output2)
      mock_copy.assert_not_called()
    self.assertIsNone(
        data_types.Testcase.query(
            data_types.Testcase.crash_state == 'EmptyJobCrash\nf.cc\n').get())
    self.assertIsNone(storage.get(blobs.get_gcs_path(blob2)))

    # If the blob is already absent when job_type is empty, skip delete_blob.
    with patch('clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
              ) as mock_delete:
      corpus_pruning_task._process_corpus_crashes(output2)
      mock_delete.assert_not_called()

  def test_process_corpus_crashes_missing_fuzz_target(self):
    """Test missing FuzzTarget skips crash processing and cleans up blob."""
    helpers.patch(self, [
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
    ])
    self._write_crashes_zip({'unit_deleted': b'deleted_target_bytes'})
    crash = uworker_msg_pb2.CrashInfo(
        crash_state='DeletedTargetCrash\nf.cc\n',
        crash_type='Null-dereference WRITE',
        crash_address='0x0',
        crash_stacktrace='trace_deleted',
        unit_path='/tmp/q/unit_deleted',
        security_flag=False)
    output = self._make_crash_output(
        [crash], fuzzer_name='libFuzzer_deleted_target')

    with patch('clusterfuzz._internal.google_cloud_utils.storage.copy_file_from'
              ) as mock_copy:
      corpus_pruning_task.utask_postprocess(output)
      mock_copy.assert_not_called()

    self.assertEqual(0, len(list(data_types.Testcase.query())))
    self.assertIsNone(
        storage.get(blobs.get_gcs_path(self.corpus_crashes_blob_name)))
    self.mock.update_task_status.assert_called_once_with(
        'corpus_pruning_libFuzzer_deleted_target_libfuzzer_asan_job',
        data_types.TaskState.FINISHED)

    # If the blob is already absent when fuzz_target is missing, skip delete.
    with patch('clusterfuzz._internal.google_cloud_utils.blobs.delete_blob'
              ) as mock_delete:
      corpus_pruning_task._process_corpus_crashes(output)
      mock_delete.assert_not_called()

  def tearDown(self):
    """Tear Down."""
    BaseTest.tearDown(self)
    shutil.rmtree(self.temp_dir, ignore_errors=True)


@test_utils.supported_platforms('LINUX')
@test_utils.with_cloud_emulators('datastore')
class CorpusPruningUnmockedRsyncTest(unittest.TestCase):
  """Regression test with unmocked ProtoFuzzTargetCorpus.rsync_from_disk."""

  def setUp(self):
    helpers.patch_environ(self)
    self.local_gcs_buckets_path = tempfile.mkdtemp()
    self.fuzz_inputs_disk = tempfile.mkdtemp()
    self.bot_tmpdir = tempfile.mkdtemp()
    self.build_dir = os.path.join(TEST_DIR, 'build')

    os.environ['LOCAL_GCS_BUCKETS_PATH'] = self.local_gcs_buckets_path
    os.environ['TEST_BLOBS_BUCKET'] = 'blobs-bucket'
    os.environ['CORPUS_BUCKET'] = 'bucket'
    os.environ['QUARANTINE_BUCKET'] = 'bucket-quarantine'
    os.environ['BACKUP_BUCKET'] = ''
    os.environ['BOT_TMPDIR'] = self.bot_tmpdir
    os.environ['FUZZ_INPUTS'] = self.fuzz_inputs_disk
    os.environ['FUZZ_INPUTS_DISK'] = self.fuzz_inputs_disk
    os.environ['JOB_NAME'] = 'libfuzzer_asan_job'
    os.environ['FAIL_RETRIES'] = '1'
    os.environ['APP_REVISION'] = '1337'

    for bucket_name in ('blobs-bucket', 'bucket', 'bucket-quarantine'):
      storage._provider().create_bucket(bucket_name, None, None, None)

    for fname in os.listdir(os.path.join(TEST_DIR, 'corpus')):
      storage.copy_file_to(
          os.path.join(TEST_DIR, 'corpus', fname),
          f'gs://bucket/libFuzzer/test_fuzzer/{fname}')
    for fname in os.listdir(os.path.join(TEST_DIR, 'quarantine')):
      storage.copy_file_to(
          os.path.join(TEST_DIR, 'quarantine', fname),
          f'gs://bucket-quarantine/libFuzzer/test_fuzzer/{fname}')

    helpers.patch(self, [
        'clusterfuzz._internal.bot.fuzzers.engine_common.unpack_seed_corpus_if_needed',
        'clusterfuzz._internal.bot.tasks.task_creation.create_tasks',
        'clusterfuzz._internal.bot.tasks.setup.update_fuzzer_and_data_bundles',
        'clusterfuzz._internal.bot.tasks.setup.preprocess_update_fuzzer_and_data_bundles',
        'clusterfuzz._internal.build_management.build_manager.setup_build',
        'clusterfuzz._internal.base.utils.get_application_id',
        'clusterfuzz._internal.datastore.data_handler.update_task_status',
        'clusterfuzz._internal.datastore.data_handler.get_task_status',
        'clusterfuzz._internal.google_cloud_utils.storage.use_async_http',
        'clusterfuzz.fuzz.engine.get',
    ])
    self.mock.get.return_value = libFuzzer_engine.Engine()
    self.mock.update_fuzzer_and_data_bundles.return_value = True
    self.mock.preprocess_update_fuzzer_and_data_bundles.return_value = None
    self.mock.get_application_id.return_value = 'project'
    self.mock.update_task_status.return_value = True
    self.mock.get_task_status.return_value = data_types.TaskStatus(
        status=data_types.TaskState.FINISHED)
    self.mock.use_async_http.return_value = False
    self.mock.setup_build.side_effect = self._mock_setup_build

    data_types.FuzzTarget(
        engine='libFuzzer', binary='test_fuzzer', project='test-project').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_test_fuzzer',
        engine='libFuzzer',
        job='libfuzzer_asan_job').put()

  def tearDown(self):
    shutil.rmtree(self.fuzz_inputs_disk, ignore_errors=True)
    shutil.rmtree(self.bot_tmpdir, ignore_errors=True)
    shutil.rmtree(self.local_gcs_buckets_path, ignore_errors=True)

  def _mock_setup_build(self, revision=None, fuzz_target=None):
    os.environ['BUILD_DIR'] = self.build_dir
    return True

  def test_prune_uploads_crashes_after_real_quarantine_rsync(self):
    """Regression test for b/421159107 where real rsync_from_disk renames
    quarantined crash files to their SHA-1 hash before zipping crashes."""
    uworker_input = corpus_pruning_task.utask_preprocess(
        job_type='libfuzzer_asan_job',
        fuzzer_name='libFuzzer_test_fuzzer',
        uworker_env={})
    output = corpus_pruning_task.utask_main(uworker_input)

    self.assertFalse(output.HasField('error_type'))
    self.assertEqual(1, len(output.corpus_pruning_task_output.crashes))
    self.assertEqual(
        '7acd6a2b3fe3c5ec97fa37e5a980c106367491fa',
        os.path.basename(
            output.corpus_pruning_task_output.crashes[0].unit_path))

    output.uworker_input.CopyFrom(uworker_input)
    corpus_pruning_task.utask_postprocess(output)

    testcases = list(data_types.Testcase.query())
    self.assertEqual(1, len(testcases))
    self.assertEqual('Null-dereference WRITE', testcases[0].crash_type)
    self.assertEqual('Foo\ntest_fuzzer.cc\n', testcases[0].crash_state)
    self.assertEqual(1337, testcases[0].crash_revision)
    with open(os.path.join(TEST_DIR, 'corpus', 'E'), 'rb') as f:
      expected_crash_bytes = f.read()
    self.assertEqual(expected_crash_bytes,
                     blobs.read_key(testcases[0].fuzzed_keys))
    self.mock.create_tasks.assert_called_once_with(testcases[0])
    self.mock.update_task_status.assert_any_call(
        'corpus_pruning_libFuzzer_test_fuzzer_libfuzzer_asan_job',
        data_types.TaskState.FINISHED)
    self.assertIsNone(
        storage.get(
            blobs.get_gcs_path(
                uworker_input.corpus_pruning_task_input.corpus_crashes_blob_name
            )))
    self.assertEqual([], os.listdir(self.bot_tmpdir))
