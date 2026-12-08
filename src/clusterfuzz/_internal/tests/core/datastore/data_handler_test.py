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
"""Tests for data_handler."""

import datetime
import json
import os
import shlex
from typing import Generator
import unittest
from unittest import mock

from google.cloud import ndb
import parameterized
from pyfakefs import fake_filesystem_unittest

from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


class SetInitialTestcaseMetadata(fake_filesystem_unittest.TestCase):
  """Tests for set_initial_testcase_metadata."""

  def setUp(self):
    test_utils.set_up_pyfakefs(self)
    helpers.patch_environ(self)

  def test_testcase_metadata_from_env(self):
    """Tests the initial testcase metadata set from the env vars."""
    os.environ['FAIL_RETRIES'] = '3'
    os.environ['FAIL_WAIT'] = '3'
    os.environ['BUILD_KEY'] = 'build_key_value'
    os.environ['BUILD_URL'] = 'https://storage.googleapis.com/bucket/build.zip'
    os.environ['APP_DIR'] = 'app_dir_value'
    os.environ['GN_ARGS_PATH'] = 'app_dir_value/args.gn'
    self.fs.create_file(
        'app_dir_value/args.gn',
        contents=('is_asan = true\n'
                  'goma_dir = /home/user/goma\n'
                  'use_goma = true\n'
                  'v8_enable_verify_heap = true'))

    testcase = data_types.Testcase()
    data_handler.set_initial_testcase_metadata(testcase)

    metadata = json.loads(testcase.additional_metadata)
    self.assertEqual('build_key_value', metadata['build_key'])
    self.assertEqual('https://storage.googleapis.com/bucket/build.zip',
                     metadata['build_url'])
    self.assertEqual(
        'is_asan = true\nuse_goma = true\nv8_enable_verify_heap = true',
        metadata['gn_args'])

  def test_testcase_metadata_from_args(self):
    """Tests that testcase build metadata is set from args."""
    build_key = 'build_key_test'
    build_url = 'gs://bucket/build_url_test.zip'
    os.environ['GN_ARGS_PATH'] = 'app_dir_value/args.gn'
    self.fs.create_file(
        'app_dir_value/args.gn',
        contents=('is_asan = true\n'
                  'goma_dir = /home/user/goma\n'
                  'use_goma = false\n'
                  'v8_enable_verify_heap = true'))
    gn_args = data_handler.get_filtered_gn_args()
    del os.environ['GN_ARGS_PATH']

    testcase = data_types.Testcase()
    data_handler.set_build_metadata_to_testcase(
        testcase, build_key=build_key, build_url=build_url, gn_args=gn_args)
    metadata = json.loads(testcase.additional_metadata)

    self.assertEqual('build_key_test', metadata['build_key'])
    self.assertEqual('gs://bucket/build_url_test.zip', metadata['build_url'])
    self.assertEqual(
        'is_asan = true\nuse_goma = false\nv8_enable_verify_heap = true',
        metadata['gn_args'])

  def test_testcase_metadata_ignores_invalid_build_url(self):
    """Tests that invalid build URLs are not stored in testcase metadata."""
    testcase = data_types.Testcase()
    data_handler.set_build_metadata_to_testcase(
        testcase,
        build_key='build_key_test',
        build_url='javascript:alert(1)',
        gn_args='is_asan = true')

    self.assertEqual('build_key_test', testcase.get_metadata('build_key'))
    self.assertIsNone(testcase.get_metadata('build_url'))
    self.assertEqual('is_asan = true', testcase.get_metadata('gn_args'))

  @parameterized.parameterized.expand([
      ('', 'ANDROID:sdk_gphone64_x86_64:35', 'android',
       'android:sdk_gphone64_x86_64:35'),
      ('WINDOWS', '', 'windows', 'windows'),
  ])
  def test_derives_missing_platform_field(
      self, platform, platform_id, expected_platform, expected_platform_id):
    """Tests single-sided platform/platform_id derivation over host defaults."""
    os.environ['OS_OVERRIDE'] = 'LINUX'
    testcase = data_types.Testcase()

    data_handler.set_initial_testcase_metadata(
        testcase, platform=platform, platform_id=platform_id)

    self.assertEqual(testcase.platform, expected_platform)
    self.assertEqual(testcase.platform_id, expected_platform_id)


@test_utils.with_cloud_emulators('datastore')
class DataHandlerTest(unittest.TestCase):
  """Tests for various data_handler functions."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.default_project_name',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.config.local_config.ProjectConfig',
        ('get_storage_provider',
         'clusterfuzz._internal.google_cloud_utils.storage._provider'),
        'clusterfuzz._internal.google_cloud_utils.storage.create_discovery_storage_client',
        'clusterfuzz._internal.google_cloud_utils.storage.get_bucket_iam_policy',
    ])

    self.mock.default_project_name.return_value = 'project'

    self.storage_provider = mock.Mock()
    self.mock.get_storage_provider.return_value = self.storage_provider

    self.project_config = {}
    self.mock.ProjectConfig.return_value = self.project_config

    # Disable artificial delay when creating buckets.
    storage.CREATE_BUCKET_DELAY = 0

    self.job = data_types.Job(
        name='linux_asan_chrome',
        environment_string=('SUMMARY_PREFIX = project\n'
                            'PROJECT_NAME = project\n'
                            'HELP_URL = help_url\n'))
    self.job2 = data_types.Job(
        name='windows_asan_chrome',
        environment_string=('SUMMARY_PREFIX = project\n'
                            'PROJECT_NAME = project\n'
                            'HELP_URL = help_url\n'))
    self.testcase = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libfuzzer_binary_name',
        crash_type='Crash-type',
        crash_address='0x1337',
        crash_state='A\nB\nC\n',
        crash_revision=1337)
    self.testcase.set_metadata(
        'fuzzer_binary_name', 'binary_name', update_testcase=False)

    self.testcase_assert = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libfuzzer_binary_name',
        crash_type='ASSERT',
        crash_address='0x1337',
        crash_state='foo != bar\nB\nC\n',
        crash_revision=1337)
    self.testcase_assert.set_metadata(
        'fuzzer_binary_name', 'binary_name', update_testcase=False)

    self.testcase_null = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='fuzzer1',
        crash_type='UNKNOWN',
        crash_address='0x1337',
        crash_state='NULL',
        crash_revision=1337)

    self.testcase_empty = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='fuzzer2',
        crash_type='',
        crash_address='',
        crash_state='',
        crash_revision=1337)

    self.testcase_bad_cast = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='fuzzer3',
        crash_type='Bad-cast',
        crash_address='0x1337',
        crash_state=(
            'Bad-cast to blink::LayoutBlock from blink::LayoutTableSection\n'
            'blink::LayoutObject::ContainerForFixedPosition\n'
            'blink::LayoutObject::Container\n'),
        crash_revision=1337)

    self.testcase_bad_cast_without_crash_function = data_types.Testcase(
        job_type='linux_asan_chrome',
        fuzzer_name='fuzzer3',
        crash_type='Bad-cast',
        crash_address='0x1337',
        crash_state=(
            'Bad-cast to blink::LayoutBlock from blink::LayoutTableSection\n'),
        crash_revision=1337)

    self.local_data_bundle = data_types.DataBundle(name='local_data_bundle')
    self.cloud_data_bundle = data_types.DataBundle(name='cloud_data_bundle')

    self.fuzzer1 = data_types.Fuzzer(
        name='fuzzer1', data_bundle_name=None, jobs=['linux_asan_chrome'])
    self.fuzzer2 = data_types.Fuzzer(
        name='fuzzer2',
        data_bundle_name='local_data_bundle',
        jobs=['linux_asan_chrome'])
    self.fuzzer3 = data_types.Fuzzer(
        name='fuzzer3',
        data_bundle_name='cloud_data_bundle',
        jobs=['linux_asan_chrome'])

    entities_to_put = [
        self.testcase, self.testcase_assert, self.testcase_null,
        self.testcase_empty, self.testcase_bad_cast,
        self.testcase_bad_cast_without_crash_function, self.job, self.job2,
        self.local_data_bundle, self.cloud_data_bundle, self.fuzzer1,
        self.fuzzer2, self.fuzzer3
    ]
    for entity in entities_to_put:
      entity.put()

    environment.set_value('FUZZ_DATA', '/tmp/inputs/fuzzer-common-data-bundles')
    environment.set_value('FUZZERS_DIR', '/tmp/inputs/fuzzers')

  def test_find_testcase(self):
    """Ensure that find_testcase behaves as expected."""
    crash_type = 'find_testcase_test_type'
    crash_state = 'find_testcase_test_state'
    security_flag = True

    nonsecurity = test_utils.create_generic_testcase()

    reproducible_with_bug = test_utils.create_generic_testcase()
    reproducible_with_bug.bug_information = '123456'
    reproducible_with_bug.one_time_crasher_flag = False

    reproducible_no_bug = test_utils.create_generic_testcase()
    reproducible_no_bug.bug_information = ''
    reproducible_no_bug.one_time_crasher_flag = False

    unreproducible_with_bug = test_utils.create_generic_testcase()
    unreproducible_with_bug.bug_information = '123456'
    unreproducible_with_bug.one_time_crasher_flag = True

    unreproducible_no_bug = test_utils.create_generic_testcase()
    unreproducible_no_bug.bug_information = ''
    unreproducible_no_bug.one_time_crasher_flag = True

    testcases = [
        nonsecurity,
        reproducible_with_bug,
        reproducible_no_bug,
        unreproducible_with_bug,
        unreproducible_no_bug,
    ]

    # Apply generic information to each test case, and put.
    for testcase in testcases:
      testcase.crash_type = crash_type
      testcase.crash_state = crash_state
      testcase.security_flag = security_flag
      testcase.put()

    # We also want to test one non-security issue, so update it.
    nonsecurity.security_flag = False
    nonsecurity.put()

    # Ensure that we don't return anything if we search for an unused state or
    # type.
    self.assertIsNone(
        data_handler.find_testcase('project', crash_type, 'missing_state',
                                   security_flag))
    self.assertIsNone(
        data_handler.find_testcase('project', 'missing type', crash_state,
                                   security_flag))

    # Ensure that we respect security flag when searching.
    result = data_handler.find_testcase('project', crash_type, crash_state,
                                        False)
    self.assertTrue(test_utils.entities_equal(result, nonsecurity))

    # Ensure that we properly prioritize issues.
    no_constraint_result = data_handler.find_testcase(
        'project', crash_type, crash_state, security_flag)
    self.assertTrue(
        test_utils.entities_equal(no_constraint_result, reproducible_with_bug))

    # Favor reproducibility over having a bug filed, and ensure that test cases
    # can be excluded from results.
    exclude_result = data_handler.find_testcase(
        'project',
        crash_type,
        crash_state,
        security_flag,
        testcase_to_exclude=reproducible_with_bug)
    self.assertTrue(
        test_utils.entities_equal(exclude_result, reproducible_no_bug))

  @parameterized.parameterized.expand([
      ('engine1_target_test1', True),  # Same fuzz_target.
      ('engine2_target_test1', True),  # Same fuzz_target with diff engine.
      ('engine1_target_test3', False)  # Not matching any fuzz_target.
  ])
  @mock.patch('clusterfuzz._internal.fuzzing.ENGINES', ['engine1', 'engine2'])
  def test_find_testcase_with_fuzz_target_deduplication(self, fuzz_target,
                                                        should_find):
    """Test find_testcase with fuzz_target deduplication enabled."""
    environment.set_value('DEDUP_ONLY_SAME_TARGET', True)

    # Create testcases with different fuzz targets.
    testcase1 = test_utils.create_generic_testcase()
    testcase1.one_time_crasher_flag = False  # higher priority
    testcase1.project_name = 'project'
    testcase1.crash_type = 'type'
    testcase1.crash_state = 'state'
    testcase1.security_flag = True
    testcase1.overridden_fuzzer_name = 'engine1_target_test1'
    testcase1.fuzzer_name = 'engine1'
    testcase1.status = 'Processed'
    testcase1.open = True
    testcase1.put()

    testcase2 = test_utils.create_generic_testcase()
    testcase1.one_time_crasher_flag = True  # lower priority
    testcase2.project_name = 'project'
    testcase2.crash_type = 'type'
    testcase2.crash_state = 'state'
    testcase2.security_flag = True
    testcase2.overridden_fuzzer_name = 'engine2_target_test1'
    testcase2.fuzzer_name = 'engine2'
    testcase2.status = 'Processed'
    testcase2.open = True
    testcase2.put()

    testcase3 = test_utils.create_generic_testcase()
    testcase3.one_time_crasher_flag = False
    testcase3.project_name = 'project'
    testcase3.crash_type = 'type'
    testcase3.crash_state = 'state'
    testcase3.security_flag = True
    testcase3.overridden_fuzzer_name = 'engine1_target_test2'
    testcase3.fuzzer_name = 'engine1'
    testcase3.status = 'Processed'
    testcase3.open = True
    testcase3.put()

    result = data_handler.find_testcase(
        'project', 'type', 'state', True, fuzz_target=fuzz_target)
    if should_find:
      # Uses testcase1 as it has the highest priority.
      self.assertTrue(test_utils.entities_equal(result, testcase1))
    else:
      self.assertIsNone(result)

  @parameterized.parameterized.expand([
      'unknown_target_test2',  # Engine in fuzz_target not found.
      'engine1'  # fuzz_target malformatted.
  ])
  @mock.patch('clusterfuzz._internal.fuzzing.ENGINES', ['engine1', 'engine2'])
  def test_find_testcase_with_fuzz_target_deduplication_exceptions(
      self, fuzz_target):
    """Test handled failures in find_testcase with fuzz_target dedup enabled."""
    environment.set_value('DEDUP_ONLY_SAME_TARGET', True)

    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.project_name = 'project'
    testcase.crash_type = 'type'
    testcase.crash_state = 'state'
    testcase.security_flag = True
    testcase.overridden_fuzzer_name = 'engine1_target_test2'
    testcase.fuzzer_name = 'engine1'
    testcase.status = 'Processed'
    testcase.open = True
    testcase.put()

    result = data_handler.find_testcase(
        'project', 'type', 'state', True, fuzz_target=fuzz_target)
    self.assertIsNone(result)

  def test_get_issue_description_oom(self):
    """Test get_issue_description for an oom testcase."""
    self.mock.get().name = 'chromium'

    self.testcase.crash_type = 'Out-of-memory'
    self.testcase.crash_stacktrace = (
        'Line1\n'
        'Command: /fuzzer -rss_limit_mb=2048 -timeout=25 -max_len=10 /testcase')
    self.testcase.job_type = 'windows_asan_chrome'
    self.testcase.one_time_crasher_flag = True
    self.testcase.put()

    description = data_handler.get_issue_description(self.testcase)
    self.assertEqual(
        description, 'Detailed Report: https://test-clusterfuzz.appspot.com/'
        'testcase?key=1\n\n'
        'Fuzzing Engine: libFuzzer\n'
        'Fuzz Target: binary_name\n'
        'Job Type: windows_asan_chrome\n'
        'Crash Type: Out-of-memory (exceeds 2048 MB)\n'
        'Crash Address: 0x1337\n'
        'Crash State:\n  A\n  B\n  C\n  \n'
        'Sanitizer: address (ASAN)\n\n'
        'Crash Revision: https://test-clusterfuzz.appspot.com/revisions?'
        'job=windows_asan_chrome&revision=1337\n\n'
        'Reproducer Testcase: '
        'https://test-clusterfuzz.appspot.com/download?testcase_id=1\n\n'
        'See help_url for instructions to reproduce this bug locally.\n\n'
        '%s' % data_handler.FILE_UNREPRODUCIBLE_TESTCASE_TEXT)

  def test_get_issue_description_timeout(self):
    """Test get_issue_description for a timeout testcase."""
    self.mock.get().name = 'chromium'

    self.testcase.crash_type = 'Timeout'
    self.testcase.crash_stacktrace = (
        'Line1\n'
        'Command: /fuzzer -rss_limit_mb=2048 -timeout=25 -max_len=10 /testcase')
    self.testcase.regression = '1337:1338'
    self.testcase.put()

    description = data_handler.get_issue_description(self.testcase)
    self.assertEqual(
        description, 'Detailed Report: https://test-clusterfuzz.appspot.com/'
        'testcase?key=1\n\n'
        'Fuzzing Engine: libFuzzer\n'
        'Fuzz Target: binary_name\n'
        'Job Type: linux_asan_chrome\n'
        'Crash Type: Timeout (exceeds 25 secs)\n'
        'Crash Address: 0x1337\n'
        'Crash State:\n  A\n  B\n  C\n  \n'
        'Sanitizer: address (ASAN)\n\n'
        'Regressed: https://test-clusterfuzz.appspot.com/revisions?'
        'job=linux_asan_chrome&range=1337:1338\n\n'
        'Reproducer Testcase: '
        'https://test-clusterfuzz.appspot.com/download?testcase_id=1\n\n'
        'See help_url for instructions to reproduce this bug locally.')

  def test_get_issue_description_different_project(self):
    """Test get_issue_description with a differing project name."""
    self.mock.default_project_name.return_value = 'oss-fuzz'
    self.mock.get().url = 'url'

    description = data_handler.get_issue_description(self.testcase)
    self.assertEqual(
        description, 'Detailed Report: https://test-clusterfuzz.appspot.com/'
        'testcase?key=1\n\n'
        'Project: project\n'
        'Fuzzing Engine: libFuzzer\n'
        'Fuzz Target: binary_name\n'
        'Job Type: linux_asan_chrome\n'
        'Crash Type: Crash-type\n'
        'Crash Address: 0x1337\n'
        'Crash State:\n  A\n  B\n  C\n  \n'
        'Sanitizer: address (ASAN)\n\n'
        'Crash Revision: https://test-clusterfuzz.appspot.com/revisions?'
        'job=linux_asan_chrome&revision=1337\n\n'
        'Reproducer Testcase: '
        'https://test-clusterfuzz.appspot.com/download?testcase_id=1\n\n'
        'See help_url for instructions to reproduce this bug locally.')

  def test_get_issue_description_blackbox_fuzzer_testcase(self):
    """Test get_issue_description with a blackbox fuzzer testcase."""
    self.mock.default_project_name.return_value = 'oss-fuzz'
    self.mock.get().url = 'url'

    description = data_handler.get_issue_description(self.testcase_null)
    self.assertEqual(
        description, 'Detailed Report: https://test-clusterfuzz.appspot.com/'
        'testcase?key=3\n\n'
        'Project: project\n'
        'Fuzzer: fuzzer1\n'
        'Job Type: linux_asan_chrome\n'
        'Crash Type: UNKNOWN\n'
        'Crash Address: 0x1337\n'
        'Crash State:\n  NULL\n'
        'Sanitizer: address (ASAN)\n\n'
        'Crash Revision: https://test-clusterfuzz.appspot.com/revisions?'
        'job=linux_asan_chrome&revision=1337\n\n'
        'Reproducer Testcase: https://test-clusterfuzz.appspot.com/'
        'download?testcase_id=3\n\n'
        'See help_url for instructions to reproduce this bug locally.')

  def test_get_issue_description_additional_issue_fields(self):
    """Test get_issue_description with additional fields set in metadata."""
    self.mock.get().name = 'chromium'

    self.testcase.crash_type = 'Out-of-memory'
    self.testcase.crash_stacktrace = (
        'Line1\n'
        'Command: /fuzzer -rss_limit_mb=2048 -timeout=25 -max_len=10 /testcase')
    self.testcase.job_type = 'windows_asan_chrome'
    self.testcase.one_time_crasher_flag = True
    self.testcase.set_metadata(
        'issue_metadata', {
            'additional_fields': {
                'Acknowledgements': ['Alice', 'Bob', 'Eve', 'Mallory'],
                'Answer': 42,
            }
        })
    self.testcase.put()

    description = data_handler.get_issue_description(self.testcase)
    self.assertEqual(
        description, 'Detailed Report: https://test-clusterfuzz.appspot.com/'
        'testcase?key=1\n\n'
        'Fuzzing Engine: libFuzzer\n'
        'Fuzz Target: binary_name\n'
        'Job Type: windows_asan_chrome\n'
        'Crash Type: Out-of-memory (exceeds 2048 MB)\n'
        'Crash Address: 0x1337\n'
        'Crash State:\n  A\n  B\n  C\n  \n'
        'Sanitizer: address (ASAN)\n\n'
        'Crash Revision: https://test-clusterfuzz.appspot.com/revisions?'
        'job=windows_asan_chrome&revision=1337\n\n'
        'Reproducer Testcase: '
        'https://test-clusterfuzz.appspot.com/download?testcase_id=1\n\n'
        'See help_url for instructions to reproduce this bug locally.\n\n'
        '%s\n\n'
        'Acknowledgements: [\'Alice\', \'Bob\', \'Eve\', \'Mallory\']\n'
        'Answer: 42' % data_handler.FILE_UNREPRODUCIBLE_TESTCASE_TEXT)

  def test_get_issue_summary_with_no_prefix(self):
    """Test get_issue_description on jobs with no prefix."""
    self.job.environment_string = 'HELP_URL = help_url\n'
    self.job.put()
    summary = data_handler.get_issue_summary(self.testcase_assert)
    self.assertEqual(summary, 'binary_name: ASSERT: foo != bar')

    summary = data_handler.get_issue_summary(self.testcase)
    self.assertEqual(summary, 'binary_name: Crash-type in A')

  def test_get_issue_summary_with_non_project_prefix(self):
    """Test get_issue_description on jobs with prefix not equal to project."""
    self.job.environment_string = ('SUMMARY_PREFIX = prefix\n'
                                   'HELP_URL = help_url\n')
    self.job.put()
    summary = data_handler.get_issue_summary(self.testcase_assert)
    self.assertEqual(summary, 'prefix:binary_name: ASSERT: foo != bar')

    summary = data_handler.get_issue_summary(self.testcase)
    self.assertEqual(summary, 'prefix:binary_name: Crash-type in A')

  def test_get_issue_summary_with_project_prefix(self):
    """Test get_issue_description with project name as prefix."""
    summary = data_handler.get_issue_summary(self.testcase_assert)
    self.assertEqual(summary, 'project:binary_name: ASSERT: foo != bar')

    summary = data_handler.get_issue_summary(self.testcase)
    self.assertEqual(summary, 'project:binary_name: Crash-type in A')

  def test_get_issue_summary_null(self):
    """Test get_issue_summary for null crash state."""
    summary = data_handler.get_issue_summary(self.testcase_null)
    self.assertEqual(summary, 'project: Crash with empty stacktrace')

  def test_get_issue_summary_empty(self):
    """Test get_issue_summary for empty crash state and empty crash type."""
    summary = data_handler.get_issue_summary(self.testcase_empty)
    self.assertEqual(summary, 'project: Unknown error with empty stacktrace')

  def test_get_issue_summary_bad_cast(self):
    """Test get_issue_summary for bad cast."""
    summary = data_handler.get_issue_summary(self.testcase_bad_cast)
    self.assertEqual(
        summary, 'project: Bad-cast to blink::LayoutBlock from '
        'blink::LayoutTableSection in '
        'blink::LayoutObject::ContainerForFixedPosition')

  def test_get_issue_summary_bad_cast_without_crash_function(self):
    """Test get_issue_summary for bad cast without crash function."""
    summary = data_handler.get_issue_summary(
        self.testcase_bad_cast_without_crash_function)
    self.assertEqual(
        summary, 'project: Bad-cast to blink::LayoutBlock from '
        'blink::LayoutTableSection')

  def test_create_data_bundle_bucket_and_iams(self):
    self.storage_provider.get_bucket.return_value = None
    self.storage_provider.create_bucket.return_value = True

    self.assertTrue(data_handler.create_data_bundle_bucket_and_iams('test', []))

    self.storage_provider.create_bucket.assert_called_with(
        'test-corpus.test-clusterfuzz.appspot.com', None, None, None)

  def test_create_data_bundle_bucket_and_iams_with_location(self):
    self.storage_provider.get_bucket.return_value = None
    self.storage_provider.create_bucket.return_value = True

    self.project_config['data_bundle_bucket_location'] = 'NORTH-POLE'

    self.assertTrue(data_handler.create_data_bundle_bucket_and_iams('test', []))

    self.storage_provider.create_bucket.assert_called_with(
        'test-corpus.test-clusterfuzz.appspot.com', None, None, 'NORTH-POLE')

  def test_get_data_bundle_name_default(self):
    """Test getting the default data bundle bucket name."""
    self.assertEqual('test-corpus.test-clusterfuzz.appspot.com',
                     data_handler.get_data_bundle_bucket_name('test'))

  def test_get_data_bundle_name_custom_suffix(self):
    """Test getting the data bundle bucket name with custom suffix."""
    self.project_config['bucket_domain_suffix'] = 'custom.suffix.com'
    self.assertEqual('test-corpus.custom.suffix.com',
                     data_handler.get_data_bundle_bucket_name('test'))

  def test_critical_tasks_pending_chrome_regression_fail(self):
    """Tests that in Chrome, if regression is 'NA', impact doesn't block filing
    (i.e., critical_tasks_completed returns True if other conditions are
    met). We need to ensure this because impact cannot run without
    regression. This was only intended to create a dependence from impact
    on regression. It is not supposed to block issue filing."""
    self.mock.is_chromium.return_value = True
    testcase = data_types.Testcase()
    testcase.minimized_keys = 'fake'
    # Regression ran but failed.
    testcase.regression = 'NA'
    testcase.is_impact_set_flag = False
    testcase.analyze_pending = False

    self.assertTrue(data_handler.critical_tasks_completed(testcase))

    # Now ensure the original behavior, where testcases that did not regression
    # or ran it successfully wait for impact to file an issue.
    testcase.regression = None
    self.assertFalse(data_handler.critical_tasks_completed(testcase))

    testcase.regression = 'nots NA'
    self.assertFalse(data_handler.critical_tasks_completed(testcase))

  def test_critical_tasks_completed_swarming_job_skips_impact(self):
    """Tests that in Chrome, impact only blocks filing for Swarming jobs while
    SWARMING_REMOTE_EXECUTION is disabled, since impact tasks are not run for
    Swarming jobs once it is enabled."""
    self.mock.is_chromium.return_value = True
    data_types.Job(
        name='swarming_job',
        platform='ANDROID_EMULATOR',
        environment_string='IS_SWARMING_JOB = True\n').put()
    testcase = data_types.Testcase(job_type='swarming_job')
    testcase.minimized_keys = 'fake'
    testcase.regression = '100:200'
    testcase.is_impact_set_flag = False
    testcase.analyze_pending = False

    flag = data_types.FeatureFlag(id='swarming_remote_execution', enabled=False)
    flag.put()
    self.assertFalse(data_handler.critical_tasks_completed(testcase))

    flag.enabled = True
    flag.put()
    self.assertTrue(data_handler.critical_tasks_completed(testcase))


class FilterStackTraceTest(fake_filesystem_unittest.TestCase):
  """Tests for data_handler.filter_stacktrace."""

  def setUp(self):
    test_utils.set_up_pyfakefs(self)
    self.limit = data_types.STACKTRACE_LENGTH_LIMIT
    data_types.STACKTRACE_LENGTH_LIMIT = 1
    helpers.patch_environ(self)
    os.environ['LOCAL_GCS_BUCKETS_PATH'] = '/local'
    helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.storage.get_signed_upload_url'
    ])

    def get_signed_upload_url(gcs_path):
      return gcs_path

    self.mock.get_signed_upload_url.side_effect = get_signed_upload_url

  def test_filter_stack_trace_upload(self):
    """tests data_handler.filter_stacktrace behaviour when stacktrace length
    exceeds limit and an upload_url is provided."""
    blob_name = blobs.generate_new_blob_name()
    blobs_bucket = 'blobs_bucket'
    storage._provider().create_bucket(blobs_bucket, None, None, None)  # pylint: disable=protected-access

    gcs_path = storage.get_cloud_storage_file_path(blobs_bucket, blob_name)
    signed_upload_url = storage.get_signed_upload_url(gcs_path)
    result = data_handler.filter_stacktrace('abcde', blob_name,
                                            signed_upload_url)

    self.assertTrue(result.startswith(data_types.BLOBSTORE_STACK_PREFIX))
    blob_key = result.strip(data_types.BLOBSTORE_STACK_PREFIX)

    resulting_stacktrace_gcs_path = storage.get_cloud_storage_file_path(
        blobs_bucket, blob_key)
    data = storage.read_data(resulting_stacktrace_gcs_path)
    self.assertEqual(b'abcde', data)

  def tearDown(self):
    data_types.STACKTRACE_LENGTH_LIMIT = self.limit


class SanitizeIssueMetadataTest(unittest.TestCase):
  """Test sanitize_issue_metadata."""

  def test_non_revision_keys_pass_through(self):
    """Ensure keys that are not revisions are left alone."""
    metadata = {'issue_labels': 'a,b', 'issue_owners': 'someone@example.com'}
    self.assertEqual(metadata, data_handler.sanitize_issue_metadata(metadata))

  def test_revision_keys_coerced_to_int(self):
    """Ensure revision keys are coerced to int."""
    sanitized = data_handler.sanitize_issue_metadata({
        'last_tested_crash_revision': '1337',
        'last_progression_min': 42,
    })
    self.assertEqual({
        'last_tested_crash_revision': 1337,
        'last_progression_min': 42,
    }, sanitized)

  def test_non_integer_revisions_dropped(self):
    """Ensure revision values that are not integers are dropped.

    These end up interpolated into REVISION_VARS_URL and rendered on the
    testcase detail page, so an untrusted worker must not control them."""
    for value in [
        'refs/changes/12/12345/1/x/DEPS?format=text#',
        '<img src=x onerror=alert(1)>',
        None,
        ['1337'],
        {},
    ]:
      for key in data_handler.NUMERIC_METADATA_KEYS:
        sanitized = data_handler.sanitize_issue_metadata({key: value})
        self.assertEqual({}, sanitized, f'{key}={value!r} was not dropped')

  def test_non_string_keys_dropped(self):
    """Ensure non-string keys are dropped."""
    self.assertEqual({}, data_handler.sanitize_issue_metadata({1: 'a'}))

  def test_non_mapping_dropped(self):
    """Ensure metadata that is not a mapping, e.g. JSON from a worker that is
    not an object, is dropped instead of raising."""
    for metadata in [None, [], ['issue_labels'], 'issue_labels', 1]:
      with self.subTest(metadata=metadata):
        self.assertEqual({}, data_handler.sanitize_issue_metadata(metadata))

  def test_env_dropped(self):
    """Ensure env, which holds the memory tool options later tasks apply to
    their environment, is dropped."""
    metadata = {'env': {'ASAN_OPTIONS': {'redzone': 64}}, 'issue_labels': 'a'}
    self.assertEqual({
        'issue_labels': 'a'
    }, data_handler.sanitize_issue_metadata(metadata))

  def test_predator_result_dropped(self):
    """Ensure predator_result, which holds the suspected CLs linked on the
    testcase detail page, is dropped."""
    metadata = {
        'predator_result': {
            'result': {
                'found': True,
                'suspected_cls': [{
                    'url': 'javascript:alert(1)'
                }],
                'feedback_url': 'javascript:alert(2)',
            }
        },
        'issue_labels': 'a',
    }
    self.assertEqual({
        'issue_labels': 'a'
    }, data_handler.sanitize_issue_metadata(metadata))

  def test_disallowed_build_metadata_keys_dropped(self):
    """Ensure untrusted issue metadata cannot set or hijack build fields."""
    for key in ('build_url', 'build_key', 'gn_args'):
      for value in [
          'gs://bucket/path/build.zip',
          'https://evil.example/fake-build.zip',
          'javascript:alert(1)',
          'JaVaScRiPt:alert("gs://")',
          'data:text/html,<script>alert(1)</script>',
          'vbscript:msgbox(1)',
          'file:///etc/passwd',
          'some-value',
          None,
          123,
      ]:
        self.assertEqual({}, data_handler.sanitize_issue_metadata({
            key: value
        }), f'{key}={value!r} was not dropped')


class SanitizeBuildUrlTest(unittest.TestCase):
  """Tests for sanitize_build_url and get_build_url_for_display."""

  def test_valid_build_urls(self):
    """Verify gs, http, and https URLs are accepted and normalized."""
    cases = [
        ('gs://bucket/path/build.zip', 'gs://bucket/path/build.zip',
         'https://storage.cloud.google.com/bucket/path/build.zip'),
        ('gs://bucket/path/build.zip?generation=1#v2',
         'gs://bucket/path/build.zip?generation=1#v2',
         'https://storage.cloud.google.com/bucket/path/build.zip?generation=1#v2'
        ),
        ('GS://bucket/path/build.zip', 'gs://bucket/path/build.zip',
         'https://storage.cloud.google.com/bucket/path/build.zip'),
        ('https://storage.googleapis.com/bucket/build.zip',
         'https://storage.googleapis.com/bucket/build.zip',
         'https://storage.googleapis.com/bucket/build.zip'),
        ('  HTTPS://Example.com/build.zip  ', 'https://Example.com/build.zip',
         'https://Example.com/build.zip'),
        ('http://127.0.0.1:8080/build.zip', 'http://127.0.0.1:8080/build.zip',
         'http://127.0.0.1:8080/build.zip'),
    ]
    for raw_url, expected_sanitized, expected_display in cases:
      self.assertEqual(expected_sanitized,
                       data_handler.sanitize_build_url(raw_url))
      self.assertEqual(expected_display,
                       data_handler.get_build_url_for_display(raw_url))

  def test_invalid_build_urls_rejected(self):
    """Verify dangerous schemes, control chars, and malformed URLs fail."""
    invalid_urls = [
        None,
        '',
        '   ',
        123,
        ['https://example.com/build.zip'],
        'javascript:alert(1)',
        'JaVaScRiPt:alert(1)',
        '  javascript:alert(1)  ',
        'javascript:alert("gs://")',
        'java\tscript:alert(1)',
        'java\nscript:alert(1)',
        '\x01javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:msgbox(1)',
        'file:///etc/passwd',
        '//evil.com/build.zip',
        'https://',
        'gs://',
        'gs:///bucket/build.zip',
        'https://:80/build.zip',
        'https://user@/build.zip',
        'https://evil.com\\@good.com/build.zip',
        'https://a"b/build.zip',
        'https://a<script>alert(1)</script>/build.zip',
        'https://example.com/\ufeffbuild.zip',
        'https://[invalid/build.zip',
        'https://example.com/with space.zip',
        'https:example.com/build.zip',
        'relative/path/build.zip',
    ]
    for raw_url in invalid_urls:
      self.assertIsNone(
          data_handler.sanitize_build_url(raw_url),
          f'Unexpectedly accepted {raw_url!r}')
      self.assertEqual('', data_handler.get_build_url_for_display(raw_url),
                       f'Unexpected display URL for {raw_url!r}')


@test_utils.with_cloud_emulators('datastore')
class AddBuildMetadataTest(unittest.TestCase):
  """Test add_build_metadata."""

  def setUp(self):
    helpers.patch_environ(self)
    os.environ['BOT_NAME'] = 'bot'

  def _test(self, is_bad_build):
    """Test."""
    data_handler.add_build_metadata(
        job_type='job',
        is_bad_build=is_bad_build,
        crash_revision=1234,
        console_output='console')

    builds = list(data_types.BuildMetadata.query())
    self.assertEqual(1, len(builds))
    self.assertEqual(is_bad_build, builds[0].bad_build)
    self.assertEqual('bot', builds[0].bot_name)
    self.assertEqual('console', builds[0].console_output)
    self.assertEqual('job', builds[0].job_type)
    self.assertEqual(1234, builds[0].revision)

  def test_good(self):
    """Test good build."""
    self._test(True)

  def test_bad(self):
    """Test bad build."""
    self._test(False)


@test_utils.with_cloud_emulators('datastore')
class GetIssueTrackerNameTest(unittest.TestCase):
  """Test get_issue_tracker_name."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_get_from_job(self):
    """Test getting from job."""
    data_types.Job(
        name='job',
        environment_string=('ISSUE_TRACKER = from_job\n'
                            'HELP_URL = help_url\n')).put()
    self.assertEqual('from_job', data_handler.get_issue_tracker_name('job'))

  def test_get_default(self):
    """Test getting default issue tracker."""
    os.environ['ISSUE_TRACKER'] = 'test-issue-tracker'
    self.assertEqual('test-issue-tracker',
                     data_handler.get_issue_tracker_name('job'))


@test_utils.with_cloud_emulators('datastore')
class GetProjectNameTest(unittest.TestCase):
  """Test get_project_name."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_get_from_job(self):
    """Test getting from job."""
    data_types.Job(
        name='job',
        environment_string=('PROJECT_NAME = from_internal_project\n'
                            'HELP_URL = help_url\n')).put()
    self.assertEqual('from_internal_project',
                     data_handler.get_project_name('job'))

  def test_get_from_default(self):
    """Test getting from local config."""
    self.assertEqual('test-project', data_handler.get_project_name('job'))


class GetSecuritySeverityTest(unittest.TestCase):
  """Test _get_security_severity."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.severity_analyzer.get_security_severity',
    ])
    self.gestures = ''
    self.mock.get_security_severity.return_value = 'Low'
    self.crash = mock.Mock(
        crash_type='type', crash_stacktrace='trace', security_flag=False)

  def test_none(self):
    """Test when security_flag is False."""
    self.crash.security_flag = False
    result = data_handler._get_security_severity(  # pylint: disable=protected-access
        self.crash, 'job', self.gestures)
    self.assertIsNone(result)
    self.assertEqual(0, self.mock.get_security_severity.call_count)

  def test_get(self):
    """Test when security_flag is True."""
    self.crash.security_flag = True
    result = data_handler._get_security_severity(  # pylint: disable=protected-access
        self.crash, 'job', self.gestures)

    self.assertEqual('Low', result)
    self.mock.get_security_severity.assert_called_with('type', 'trace', 'job',
                                                       False)


class UpdateTestcaseCommentTest(unittest.TestCase):
  """Update testcase comment tests."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.current_date_time',
    ])

    os.environ['BOT_NAME'] = 'bot'
    os.environ['TASK_NAME'] = 'progression'
    self.testcase = mock.Mock()
    self.testcase.comments = ''
    self.mock.current_date_time.return_value = datetime.datetime(2019, 1, 1)

  def test_update_comment_empty(self):
    """Basic test on a testcase with empty comments."""
    data_handler.update_testcase_comment(
        self.testcase, data_types.TaskState.STARTED, 'message')
    self.assertEqual(
        '[2019-01-01 00:00:00] bot: Progression task started: message.\n',
        self.testcase.comments)

  def test_update_comment_clear(self):
    """Basic test on a testcase with existing comments, and clearing old
    progression messages."""
    self.testcase.comments = (
        '[2018-01-01 00:00:00] bot: Foo.\n'
        '[2018-01-01 00:00:00] bot: Progression task started: message.\n'
        '[2018-01-01 00:00:00] bot: Bar.\n'
        '[2018-01-01 00:00:00] bot: Progression task finished.\n'
        '[2018-01-01 00:00:00] bot: Blah.\n')
    data_handler.update_testcase_comment(
        self.testcase, data_types.TaskState.STARTED, 'message')
    self.assertEqual(
        ('[2018-01-01 00:00:00] bot: Foo.\n'
         '[2018-01-01 00:00:00] bot: Bar.\n'
         '[2018-01-01 00:00:00] bot: Blah.\n'
         '[2019-01-01 00:00:00] bot: Progression task started: message.\n'),
        self.testcase.comments)

  def test_update_comment_truncate(self):
    """Test truncating long comments."""
    self.testcase.comments = '\n' * data_types.TESTCASE_COMMENTS_LENGTH_LIMIT
    data_handler.update_testcase_comment(
        self.testcase, data_types.TaskState.STARTED, 'message')

    self.assertEqual(data_types.TESTCASE_COMMENTS_LENGTH_LIMIT,
                     len(self.testcase.comments))
    expected_new = (
        '[2019-01-01 00:00:00] bot: Progression task started: message.\n')
    expected = (
        '\n' * (data_types.TESTCASE_COMMENTS_LENGTH_LIMIT - len(expected_new)) +
        expected_new)
    self.assertEqual(expected, self.testcase.comments)


@test_utils.with_cloud_emulators('datastore')
class GetFormattedReproductionHelpTest(unittest.TestCase):
  """Test get_formatted_reproduction_help."""

  def setUp(self):
    helpers.patch_environ(self)

    job = data_types.Job()
    job.name = 'job_with_help_format'
    job.environment_string = (
        'HELP_FORMAT = -%TESTCASE%\\n-%FUZZER_NAME%\\n-%FUZZ_TARGET%\\n'
        '-%PROJECT%\\n-%REVISION%\\n-%ENGINE%\\n-%SANITIZER%\\n%ARGS%\\n'
        '%SANITIZER_OPTIONS%\n'
        'PROJECT_NAME = test_project')
    job.put()

    job = data_types.Job()
    job.name = 'ubsan_job_without_help_format'
    job.environment_string = (
        'PROJECT_NAME = test_project\n'
        'APP_ARGS = '
        '--disable-logging --disable-experiments --testcase=%TESTCASE_HTTP_URL%'
    )
    job.put()

    job = data_types.Job()
    job.name = 'job'
    job.environment_string = (
        'PROJECT_NAME = test_project\n'
        'HELP_FORMAT = https://source.corp.google.com/file:google3//a/b/c')
    job.put()

    fuzz_target = data_types.FuzzTarget(id='libFuzzer_test_project_test_fuzzer')
    fuzz_target.binary = 'test_fuzzer'
    fuzz_target.project = 'test_project'
    fuzz_target.engine = 'libFuzzer'
    fuzz_target.put()

  def test_libfuzzer_testcase(self):
    """Test the function with a libFuzzer test case."""
    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'libFuzzer'
    testcase.overridden_fuzzer_name = 'libFuzzer_test_project_test_fuzzer'
    testcase.job_type = 'job_with_help_format'
    testcase.crash_revision = 1337
    testcase.minimized_arguments = '%TESTCASE% test_fuzzer -runs=100'
    testcase.put()

    self.assertEqual(
        data_handler.get_formatted_reproduction_help(testcase),
        ('-{id}\n-libFuzzer\n-test_fuzzer\n-test_project\n-1337\n'
         '-libFuzzer\n-ASAN\n-runs=100\n').format(id=testcase.key.id()))

  def test_blackbox_fuzzer_testcase(self):
    """Test the function with a blackbox fuzzer test case."""
    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'simple_fuzzer'
    testcase.job_type = 'job_with_help_format'
    testcase.crash_revision = 1337
    testcase.minimized_arguments = '--disable-logging %TESTCASE_FILE_URL%'
    testcase.put()
    testcase.set_metadata('last_tested_crash_revision', 1338)

    self.assertEqual(
        data_handler.get_formatted_reproduction_help(testcase),
        ('-{id}\n-simple_fuzzer\n-NA\n-test_project\n-1338\n'
         '-NA\n-ASAN\n--disable-logging\n').format(id=testcase.key.id()))

  def test_blackbox_fuzzer_testcase_with_default_help_format(self):
    """Test the function with a blackbox fuzzer test case, with HELP_FORMAT
    set in environment."""
    environment.set_value(
        'HELP_FORMAT',
        '-%TESTCASE%\\n-%FUZZER_NAME%\\n-%FUZZ_TARGET%\\n-%PROJECT%\\n'
        '-%REVISION%\\n-%ENGINE%\\n-%SANITIZER%\\n%ARGS%\\n'
        '%SANITIZER_OPTIONS% ./binary')

    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'simple_fuzzer'
    testcase.job_type = 'ubsan_job_without_help_format'
    testcase.crash_revision = 1337
    testcase.put()

    testcase.set_metadata(
        'env', {
            'ASAN_OPTIONS': {
                'handle_abort': 1,
                'symbolize': 0,
                'redzone': 512,
            },
            'UBSAN_OPTIONS': {
                'halt_on_error': 1,
                'symbolize': 0,
            },
            'OTHER_OPTIONS': {
                'symbolize': 1
            }
        })

    self.assertEqual(
        data_handler.get_formatted_reproduction_help(testcase),
        ('-{id}\n-simple_fuzzer\n-NA\n-test_project\n-1337\n'
         '-NA\n-UBSAN\n--disable-logging --disable-experiments\n'
         'ASAN_OPTIONS=handle_abort=1:redzone=512 '
         'UBSAN_OPTIONS=halt_on_error=1 ./binary').format(id=testcase.key.id()))

  def test_bazel_test_args(self):
    """Test bazel test args with a libFuzzer test case"""
    environment.set_value('HELP_FORMAT', 'bazel test %BAZEL_TEST_ARGS%')

    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'libFuzzer'
    testcase.overridden_fuzzer_name = 'libFuzzer_test_project_test_fuzzer'
    testcase.job_type = 'ubsan_job_without_help_format'
    testcase.crash_revision = 1337
    testcase.minimized_arguments = (
        '%TESTCASE% test_fuzzer -arg1=val1 -arg2="val2 val3"')
    testcase.put()

    testcase.set_metadata(
        'env', {
            'ASAN_OPTIONS': {
                'handle_abort': 1,
                'symbolize': 0,
                'redzone': 512,
            },
            'UBSAN_OPTIONS': {
                'halt_on_error': 1,
                'symbolize': 0,
            },
            'OTHER_OPTIONS': {
                'symbolize': 1
            }
        })

    self.assertEqual(
        data_handler.get_formatted_reproduction_help(testcase), 'bazel test '
        '--test_env=ASAN_OPTIONS=handle_abort=1:redzone=512 '
        '--test_env=UBSAN_OPTIONS=halt_on_error=1 '
        '--test_arg=-arg1=val1 '
        '--test_arg=\'-arg2=val2 val3\'')

  def test_multi_target_binary(self):
    """Test multi target binaries."""
    fuzz_target = data_types.FuzzTarget()
    fuzz_target.binary = 'base_fuzzer@blah'
    fuzz_target.project = 'test_project'
    fuzz_target.engine = 'googlefuzztest'
    fuzz_target.put()
    environment.set_value('HELP_FORMAT', '%BASE_FUZZ_TARGET%\n%FUZZ_TEST_NAME%')

    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'googlefuzztest'
    testcase.job_type = 'jobtype'
    testcase.overridden_fuzzer_name = 'googlefuzztest_test_project_base_fuzzer-blah'
    testcase.put()

    self.assertEqual(
        data_handler.get_formatted_reproduction_help(testcase),
        'base_fuzzer\nblah')

  def test_url_replacement(self):
    """Test url replacement."""
    testcase = data_types.Testcase()
    testcase.job_type = 'job'
    testcase.fuzzer_name = 'fuzzer'
    testcase.put()
    self.assertEqual('https://source.corp.google.com/file:google3/a/b/c',
                     data_handler.get_formatted_reproduction_help(testcase))

  def _get_help_with_env(self, env, help_format):
    """Return the formatted reproduction help for a testcase with |env| as
    its env metadata."""
    environment.set_value('HELP_FORMAT', help_format)
    testcase = data_types.Testcase()
    testcase.fuzzer_name = 'simple_fuzzer'
    testcase.job_type = 'ubsan_job_without_help_format'
    testcase.crash_revision = 1337
    testcase.minimized_arguments = '%TESTCASE%'
    testcase.put()
    testcase.set_metadata('env', env)
    return data_handler.get_formatted_reproduction_help(testcase)

  def test_unexpected_env_variable_not_shown(self):
    """Test that env metadata variables other than memory tool options are
    not shown."""
    self.assertEqual(
        'ASAN_OPTIONS=redzone=64',
        self._get_help_with_env({
            'CF_TRIAGE_MARKER': {
                'marker': 1
            },
            'ASAN_OPTIONS': {
                'redzone': 64
            },
        }, '%SANITIZER_OPTIONS%'))

  def test_env_not_a_dict_not_shown(self):
    """Test that env metadata that is not a dict does not raise and shows
    nothing."""
    self.assertEqual(
        '',
        self._get_help_with_env('ASAN_OPTIONS=redzone=64',
                                '%SANITIZER_OPTIONS%'))

  def test_options_not_a_dict_not_shown(self):
    """Test that options that are not a dict do not raise and are not
    shown."""
    self.assertEqual(
        '',
        self._get_help_with_env({
            'ASAN_OPTIONS': 'redzone=64',
            'UBSAN_OPTIONS': None,
        }, '%SANITIZER_OPTIONS%'))

  def test_options_shell_quoted(self):
    """Test that options with shell characters are emitted exactly as
    shlex.quote gives them."""
    env = {'ASAN_OPTIONS': {'marker': "a b$(c)`d`'e"}}
    quoted = shlex.quote("marker=a b$(c)`d`'e")
    self.assertEqual(f'ASAN_OPTIONS={quoted}',
                     self._get_help_with_env(env, '%SANITIZER_OPTIONS%'))
    self.assertEqual(
        f'bazel test --test_env=ASAN_OPTIONS={quoted}',
        self._get_help_with_env(env, 'bazel test %BAZEL_TEST_ARGS%'))


@test_utils.with_cloud_emulators('datastore')
class RecordFuzzTargetTest(unittest.TestCase):
  """Tests for record_fuzz_target."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.utcnow',
    ])

    self.mock.is_oss_fuzz.return_value = False
    self.mock.utcnow.return_value = datetime.datetime(2018, 1, 1)

  def test_record_fuzz_target(self):
    """Test that record_fuzz_target works."""
    data_handler.record_fuzz_target('libFuzzer', 'child', 'job')
    fuzz_target = ndb.Key(data_types.FuzzTarget, 'libFuzzer_child').get()
    self.assertDictEqual({
        'binary': 'child',
        'engine': 'libFuzzer',
        'project': 'test-project',
    }, fuzz_target.to_dict())

    job_mapping = ndb.Key(data_types.FuzzTargetJob, 'libFuzzer_child/job').get()
    self.assertDictEqual({
        'fuzz_target_name': 'libFuzzer_child',
        'job': 'job',
        'engine': 'libFuzzer',
        'last_run': datetime.datetime(2018, 1, 1, 0, 0),
        'weight': 1.0,
    }, job_mapping.to_dict())

    self.assertEqual('libFuzzer_child', fuzz_target.fully_qualified_name())
    self.assertEqual('child', fuzz_target.project_qualified_name())

  def test_record_fuzz_target_existing(self):
    """Test that record_fuzz_target works when updating an existing entity."""
    data_types.FuzzTarget(
        binary='child', engine='libFuzzer', project='test-project').put()
    data_types.FuzzTargetJob(
        fuzz_target_name='libFuzzer_child',
        job='job',
        engine='libFuzzer',
        last_run=datetime.datetime(2017, 12, 31, 0, 0)).put()

    data_handler.record_fuzz_target('libFuzzer', 'child', 'job')
    fuzz_target = ndb.Key(data_types.FuzzTarget, 'libFuzzer_child').get()
    self.assertDictEqual({
        'binary': 'child',
        'engine': 'libFuzzer',
        'project': 'test-project',
    }, fuzz_target.to_dict())

    job_mapping = ndb.Key(data_types.FuzzTargetJob, 'libFuzzer_child/job').get()
    self.assertDictEqual({
        'fuzz_target_name': 'libFuzzer_child',
        'job': 'job',
        'engine': 'libFuzzer',
        'last_run': datetime.datetime(2018, 1, 1, 0, 0),
        'weight': 1.0,
    }, job_mapping.to_dict())

    self.assertEqual('libFuzzer_child', fuzz_target.fully_qualified_name())
    self.assertEqual('child', fuzz_target.project_qualified_name())

  @parameterized.parameterized.expand(['child', 'proj_child'])
  def test_record_fuzz_target_ossfuzz(self, binary_name):
    """Test that record_fuzz_target works with OSS-Fuzz projects."""
    self.mock.is_oss_fuzz.return_value = True
    data_types.Job(name='job', environment_string='PROJECT_NAME = proj\n').put()

    data_handler.record_fuzz_target('libFuzzer', binary_name, 'job')
    fuzz_target = ndb.Key(data_types.FuzzTarget, 'libFuzzer_proj_child').get()
    self.assertDictEqual({
        'binary': binary_name,
        'engine': 'libFuzzer',
        'project': 'proj',
    }, fuzz_target.to_dict())

    job_mapping = ndb.Key(data_types.FuzzTargetJob,
                          'libFuzzer_proj_child/job').get()
    self.assertDictEqual({
        'fuzz_target_name': 'libFuzzer_proj_child',
        'job': 'job',
        'engine': 'libFuzzer',
        'last_run': datetime.datetime(2018, 1, 1, 0, 0),
        'weight': 1.0,
    }, job_mapping.to_dict())

    self.assertEqual('libFuzzer_proj_child', fuzz_target.fully_qualified_name())
    self.assertEqual('proj_child', fuzz_target.project_qualified_name())


@test_utils.with_cloud_emulators('datastore')
class TestTrustedVsUntrusted(unittest.TestCase):
  """Tests that helpers for creating testcases handle the untrusted field
  correctly."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
    ])
    self.job = data_types.Job(
        name='job', environment_string='PROJECT_NAME = proj\n')

  def test_user_uploaded(self):
    """Tests that user uploaded testcases are marked as such."""
    gestures = []
    testcase_id = data_handler.create_user_uploaded_testcase(
        None, None, None, None, None, None, self.job, None, None, gestures,
        None, None, None, None, None, None, None, None, None, None, None, None,
        None)
    self.assertFalse(data_handler.get_testcase_by_id(testcase_id).trusted)

  def test_user_uploaded_trusted(self):
    """Tests that uploads from a signed trusted agreement are trusted."""
    gestures = []
    testcase_id = data_handler.create_user_uploaded_testcase(
        None,
        None,
        None,
        None,
        None,
        None,
        self.job,
        None,
        None,
        gestures,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        trusted=True)
    self.assertTrue(data_handler.get_testcase_by_id(testcase_id).trusted)

  def test_user_uploaded_sanitizes_build_url(self):
    """Tests that uploaded additional_metadata validates build_url."""
    malicious_id = data_handler.create_user_uploaded_testcase(
        None,
        None,
        None,
        None,
        None,
        None,
        self.job,
        None,
        None, [],
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        additional_metadata={
            'build_url': 'javascript:alert(1)',
            'custom_key': 'custom_value',
        })
    malicious_tc = data_handler.get_testcase_by_id(malicious_id)
    self.assertIsNone(malicious_tc.get_metadata('build_url'))
    self.assertEqual('custom_value', malicious_tc.get_metadata('custom_key'))

    valid_id = data_handler.create_user_uploaded_testcase(
        None,
        None,
        None,
        None,
        None,
        None,
        self.job,
        None,
        None, [],
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        additional_metadata={'build_url': 'GS://bucket/upload.zip'})
    valid_tc = data_handler.get_testcase_by_id(valid_id)
    self.assertEqual('gs://bucket/upload.zip',
                     valid_tc.get_metadata('build_url'))

  def test_fuzzer_created(self):
    """Tests that fuzzer created testcases are marked as such."""
    crash = mock.Mock(
        crash_type='heap-buffer-overflow',
        crash_address='0x0',
        crash_state='BAD',
        crash_stacktrace='s\na\nd\n',
        security_flag=True,
        crash_categories=[])
    gestures = ''
    timeout_multiplier = 1
    testcase_id = data_handler.store_testcase(
        crash, None, None, None, None, None, None, None, None, gestures, None,
        self.job.name, None, None, None, None, None, None, None,
        timeout_multiplier, None, True)
    self.assertTrue(data_handler.get_testcase_by_id(testcase_id).trusted)


@test_utils.with_cloud_emulators('datastore')
class GetEntitiesTest(unittest.TestCase):
  """Test retrieving entities from datastore."""

  class GetEntitiesTestModel(data_types.Model):
    """Generic model for get_entities tests."""
    name = ndb.StringProperty()
    value = ndb.IntegerProperty()
    timestamp = ndb.DateTimeProperty()

  def setUp(self):
    self.entity1 = self.GetEntitiesTestModel(
        name='a', value=1, timestamp=datetime.datetime(2023, 1, 1, 0, 0, 1))
    self.entity1.put()
    self.entity2 = self.GetEntitiesTestModel(
        name='b', value=2, timestamp=datetime.datetime(2023, 1, 1, 0, 0, 2))
    self.entity2.put()
    self.entity3 = self.GetEntitiesTestModel(
        name='c', value=1, timestamp=datetime.datetime(2023, 1, 1, 0, 0, 3))
    self.entity3.put()
    self.entity4 = self.GetEntitiesTestModel(
        name='d', value=3, timestamp=datetime.datetime(2023, 1, 1, 0, 0, 4))
    self.entity4.put()

  def test_get_all(self):
    """Verify that all entities are returned when no filters are applied."""
    result = data_handler.get_entities(self.GetEntitiesTestModel)
    expected_entities = [self.entity1, self.entity2, self.entity3, self.entity4]
    self.assertCountEqual(expected_entities, result)

  def test_keys_only(self):
    """Verify that get_entities_ids returns only the ids."""
    result = data_handler.get_entities_ids(
        self.GetEntitiesTestModel, order_by=['timestamp'])
    expected_entities = [
        self.entity1.key.id(),
        self.entity2.key.id(),
        self.entity3.key.id(),
        self.entity4.key.id()
    ]
    self.assertCountEqual(result, expected_entities)

  def test_with_equality_filters(self):
    """Verify that only entities matching the equality filters are returned."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel, equality_filters={'value': 1})
    expected_entities = [self.entity1, self.entity3]
    self.assertCountEqual(result, expected_entities)

  @parameterized.parameterized.expand([
      (['value', 'name'], ['entity1', 'entity3', 'entity2', 'entity4']),
      (['-name'], ['entity4', 'entity3', 'entity2', 'entity1']),
  ])
  def test_with_order_by(self, order_by, expected_order_keys):
    """Verify that entities are returned in the specified order."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel, order_by=order_by)
    expected_entities = [getattr(self, key) for key in expected_order_keys]
    self.assertSequenceEqual(list(result), expected_entities)

  def test_with_equality_filters_and_order(self):
    """Verify that filtering and ordering can be combined."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel,
        equality_filters={'value': 1},
        order_by=['-name'])
    expected_entities = [self.entity3, self.entity1]
    self.assertSequenceEqual(list(result), expected_entities)

  def test_non_existent_filter_property(self):
    """Verify that filtering on a non-existent property returns all entities."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel, equality_filters={'non_existent': 1})
    expected_entities = [self.entity1, self.entity2, self.entity3, self.entity4]
    self.assertCountEqual(expected_entities, result)

  def test_non_existent_order_property(self):
    """Verify that ordering by a non-existent property returns all entities."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel, order_by=['non_existent'])
    expected_entities = [self.entity1, self.entity2, self.entity3, self.entity4]
    self.assertCountEqual(expected_entities, result)

  def test_no_entities_found(self):
    """Verify that an empty generator is returned when no entities match."""
    result = data_handler.get_entities(
        self.GetEntitiesTestModel, equality_filters={'value': 5})
    self.assertIsInstance(result, Generator)
    self.assertCountEqual(result, [])


class GetValueFromJobDefinitionTest(unittest.TestCase):
  """Tests for get_value_from_job_definition."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_uworker',
        'clusterfuzz._internal.system.environment.get_value',
        'clusterfuzz._internal.datastore.data_types.Job.query',
    ])

  def test_uworker_bypass(self):
    """Test that uworker environment skips Datastore and uses environment."""
    self.mock.is_uworker.return_value = True
    self.mock.get_value.return_value = 'env_value'

    result = data_handler.get_value_from_job_definition(
        'job_name', 'VAR_PATTERN', default='default_val')

    self.assertEqual(result, 'env_value')
    self.mock.get_value.assert_called_once_with('VAR_PATTERN', 'default_val')
    self.mock.query.assert_not_called()
