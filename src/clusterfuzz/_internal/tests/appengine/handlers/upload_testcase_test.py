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
"""Tests for upload_testcase."""

import base64
import datetime
import io
import json
import os
import tarfile
import unittest
from unittest import mock
import zipfile

import flask

from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers import upload_testcase
from libs import helpers

DATA_DIRECTORY = os.path.join(os.path.dirname(__file__), 'upload_testcase_data')


@test_utils.with_cloud_emulators('datastore')
class FindFuzzTargetTest(unittest.TestCase):
  """Tests for find_fuzz_target."""

  def setUp(self):
    test_helpers.patch_environ(self)

    data_types.FuzzTarget(
        engine='libFuzzer', project='test-project', binary='binary').put()

    data_types.FuzzTarget(
        engine='libFuzzer', project='proj', binary='binary').put()

  def test_without_project_prefix(self):
    """Test find_fuzz_target with a target_name that isn't prefixed with the
    project."""
    data_types.Job(name='job', environment_string='PROJECT_NAME = proj\n').put()
    self.assertEqual(('libFuzzer_proj_binary', 'binary'),
                     upload_testcase.find_fuzz_target('libFuzzer', 'binary',
                                                      'job'))

  def test_with_project_prefix(self):
    """Test find_fuzz_target with a target_name that is prefixed with the
    project."""
    data_types.Job(name='job', environment_string='PROJECT_NAME = proj\n').put()
    self.assertEqual(('libFuzzer_proj_binary', 'binary'),
                     upload_testcase.find_fuzz_target('libFuzzer',
                                                      'proj_binary', 'job'))

  def test_with_main_project(self):
    """Test find_fuzz_target with a target in the main project."""
    data_types.Job(name='job', environment_string='').put()
    self.assertEqual(('libFuzzer_binary', 'binary'),
                     upload_testcase.find_fuzz_target('libFuzzer', 'binary',
                                                      'job'))

  def test_not_found(self):
    """Test target not found."""
    data_types.Job(name='job', environment_string='').put()
    with self.assertRaises(helpers.EarlyExitError):
      self.assertEqual((None, None),
                       upload_testcase.find_fuzz_target('libFuzzer', 'notfound',
                                                        'job'))


# pylint: disable=protected-access
@test_utils.with_cloud_emulators('datastore')
class UploadOAuthTest(unittest.TestCase):
  """OAuth upload tests."""

  def setUp(self):
    self.maxDiff = None
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_blob_info',
        'clusterfuzz._internal.google_cloud_utils.blobs.write_blob',
        'libs.access.has_access',
        'libs.handler.get_email_and_access_token',
        'libs.helpers.get_user_email',
        'clusterfuzz._internal.base.utils.current_date_time',
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
    ])

    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)

    self.mock.get_blob_info.return_value.filename = 'input'
    self.mock.get_blob_info.return_value.key.return_value = 'blob_key'
    self.mock.write_blob.return_value = 'blob_key'
    self.mock.has_access.return_value = True
    self.mock.get_email_and_access_token.return_value = ('uploader@email',
                                                         'Bearer test-token')
    self.mock.current_date_time.return_value = '2021-01-01 00:00:00 UTC'
    self.mock.utcnow.return_value = datetime.datetime(2021, 1, 1)
    self.mock.get_user_email.return_value = 'uploader@email'
    self.oauth_headers = {'Authorization': 'Bearer test-token'}

    data_types.FuzzTarget(
        engine='libFuzzer', project='test-project', binary='binary').put()

    data_types.Job(
        name='libfuzzer_proj_external',
        environment_string='PROJECT_NAME = proj',
        platform='LINUX',
        external_reproduction_topic='topic',
        external_updates_subscription='sub').put()

    self.app = flask.Flask('testflask')
    self.app.add_url_rule(
        '/', view_func=upload_testcase.UploadHandlerOAuth.as_view(''))

  def _read_test_data(self, name):
    """Helper function to read test data."""
    with open(os.path.join(DATA_DIRECTORY, name)) as handle:
      return handle.read()

  def assert_dict_has_items(self, expected, actual):
    """Assert that all items in `expected` are in `actual`."""
    for key, value in expected.items():
      self.assertEqual(value, actual[key], msg=f'For attribute {key}')

  def test_external_upload_oom(self):
    """Test external upload (oom)."""
    stacktrace = self._read_test_data('oom.txt')
    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_external',
              'target': 'target',
              'stacktrace': stacktrace,
              'revision': 1337,
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertDictEqual({
        'id': '2',
        'uploadUrl': 'http://localhost//upload-testcase/upload-oauth'
    }, response.json)

    testcase = data_handler.get_testcase_by_id(2)

    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcase,
            creation_origin=events.TestcaseOrigin.MANUAL_UPLOAD,
            uploader='uploader@email'))

    self.assert_dict_has_items({
        'absolute_path': 'input',
        'additional_metadata': '{"fuzzer_binary_name": "target"}',
        'archive_filename': None,
        'archive_state': 0,
        'bug_information': '',
        'comments': '[2021-01-01 00:00:00 UTC] uploader@email: '
                    'External testcase upload.\n',
        'crash_address': '',
        'crash_revision': 1337,
        'crash_stacktrace': stacktrace,
        'crash_state': 'target\n',
        'crash_type': 'Out-of-memory',
        'disable_ubsan': False,
        'duplicate_of': None,
        'fixed': '',
        'flaky_stack': False,
        'fuzzed_keys': 'blob_key',
        'fuzzer_name': 'libFuzzer',
        'gestures': [],
        'group_bug_information': 0,
        'group_id': 0,
        'has_bug_flag': False,
        'http_flag': False,
        'impact_beta_version': None,
        'impact_beta_version_likely': None,
        'impact_stable_version': None,
        'impact_stable_version_likely': None,
        'is_a_duplicate_flag': False,
        'is_impact_set_flag': None,
        'is_leader': False,
        'job_type': 'libfuzzer_proj_external',
        'last_tested_crash_stacktrace': None,
        'minidump_keys': None,
        'minimized_arguments': '',
        'minimized_keys': 'NA',
        'one_time_crasher_flag': False,
        'open': True,
        'overridden_fuzzer_name': 'libFuzzer_proj_target',
        'platform': 'linux',
        'platform_id': 'linux',
        'project_name': 'proj',
        'queue': None,
        'redzone': 128,
        'regression': 'NA',
        'security_flag': False,
        'security_severity': None,
        'status': 'Processed',
        'symbolized': False,
        'timeout_multiplier': 1.0,
        'timestamp': datetime.datetime(2021, 1, 1),
        'triaged': False,
        'uploader_email': 'uploader@email',
        'window_argument': ''
    }, testcase._to_dict())

    metadata = data_types.TestcaseUploadMetadata.query(
        data_types.TestcaseUploadMetadata.testcase_id ==
        testcase.key.id()).get()
    self.assertIsNotNone(metadata)
    self.assertDictEqual({
        'additional_metadata_string': None,
        'blobstore_key': 'blob_key',
        'bot_name': None,
        'bug_information': '',
        'bug_summary_update_flag': False,
        'bundled': False,
        'duplicate_of': None,
        'filename': 'input',
        'original_blobstore_key': 'blob_key',
        'path_in_archive': None,
        'quiet_flag': False,
        'retries': None,
        'security_flag': False,
        'status': 'Confirmed',
        'testcase_id': 2,
        'timeout': 0,
        'timestamp': datetime.datetime(2021, 1, 1, 0, 0),
        'uploader_email': 'uploader@email'
    }, metadata._to_dict())

  def test_upload_skip_minimization(self):
    """Test upload with skip_minimization."""
    email = 'uploader@email'
    data_types.Config(privileged_users=email).put()
    data_types.ExternalUserPermission(
        email=email,
        entity_name=None,
        entity_kind=data_types.PermissionEntityKind.UPLOADER,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.NONE).put()
    data_types.Job(
        name='libfuzzer_proj',
        environment_string='PROJECT_NAME = proj\nJOB_NAME = libfuzzer_proj',
        platform='LINUX').put()

    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj',
              'target': 'target',
              'revision': '1337',
              'file': (io.BytesIO(b'contents'), 'file'),
              'skip_minimization': 'true',
          })

    self.assertEqual(200, response.status_code, response.data)
    testcase = data_handler.get_testcase_by_id(response.json['id'])
    self.assertTrue(testcase.get_metadata('skip_minimization'))

  def test_upload_default_no_skip_minimization(self):
    """Test upload without skip_minimization (default)."""
    email = 'uploader@email'
    data_types.Config(privileged_users=email).put()
    data_types.ExternalUserPermission(
        email=email,
        entity_name=None,
        entity_kind=data_types.PermissionEntityKind.UPLOADER,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.NONE).put()
    data_types.Job(
        name='libfuzzer_proj',
        environment_string='PROJECT_NAME = proj\nJOB_NAME = libfuzzer_proj',
        platform='LINUX').put()

    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj',
              'target': 'target',
              'revision': '1337',
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertEqual(200, response.status_code, response.data)
    testcase = data_handler.get_testcase_by_id(response.json['id'])
    self.assertIsNone(testcase.get_metadata('skip_minimization'))

  def _setup_upload_jobs_and_targets(self):
    """Creates Linux, Android, and Mac test jobs and FuzzTarget entities."""
    for platform_name in ('LINUX', 'ANDROID', 'ANDROID_X86', 'MAC'):
      job_name = f'libfuzzer_proj_{platform_name.lower()}'
      data_types.Job(
          name=job_name,
          environment_string=f'PROJECT_NAME = proj\nJOB_NAME = {job_name}',
          platform=platform_name).put()
    data_types.FuzzTarget(
        engine='libFuzzer', project='proj', binary='target').put()

  def test_unprivileged_additional_arguments_matrix(self):
    """Tests additional_arguments authorization across OSS-Fuzz, Chrome, and
    Google3/Android user and platform combinations."""
    self._setup_upload_jobs_and_targets()
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
    ])

    def domain_user_access(need_privileged_access=False, **_):
      return not need_privileged_access

    def job_scoped_external_access(need_privileged_access=False,
                                   job_type=None,
                                   fuzzer_name=None):
      if need_privileged_access:
        return False
      return bool(job_type or fuzzer_name)

    denied_cases = [
        ('oss_fuzz_linux_non_privileged', domain_user_access, True, False,
         'libfuzzer_proj_linux', None, False),
        ('google3_android_domain_user', domain_user_access, False, False,
         'libfuzzer_proj_android', None, False),
        ('google3_android_job_with_forged_linux_platform', domain_user_access,
         False, False, 'libfuzzer_proj_android', 'Linux', False),
        ('google3_cuttlefish_domain_user', domain_user_access, False, False,
         'libfuzzer_proj_android_x86', None, False),
        ('google3_cuttlefish_job_with_forged_linux_platform',
         domain_user_access, False, False, 'libfuzzer_proj_android_x86',
         'linux:ubuntu', False),
        ('chrome_quick_upload_mixed_case_android_override', domain_user_access,
         False, False, 'libfuzzer_proj_linux', 'Android', False),
        ('chrome_android_subplatform_override', domain_user_access, False,
         False, 'libfuzzer_proj_linux', 'android:pixel_8', False),
        ('chrome_mac_trusted_agreement_domain_user', domain_user_access, False,
         True, 'libfuzzer_proj_mac', None, True),
        ('chrome_mac_job_with_forged_linux_platform', domain_user_access, False,
         True, 'libfuzzer_proj_mac', 'Linux', True),
        ('external_job_scoped_user_on_linux', job_scoped_external_access, False,
         True, 'libfuzzer_proj_linux', None, False),
    ]

    for (case_name, access_fn, is_oss_fuzz, is_chromium, job_name, platform_id,
         sign_agreement) in denied_cases:
      with self.subTest(case=case_name):
        self.mock.has_access.side_effect = access_fn
        self.mock.is_oss_fuzz.return_value = is_oss_fuzz
        self.mock.is_chromium.return_value = is_chromium
        self.mock.is_remotely_executing_utasks.return_value = is_chromium

        form_data = {
            'job': job_name,
            'target': 'target',
            'revision': '1337',
            'args': '--custom-flag $(id)',
            'file': (io.BytesIO(b'contents'), 'file'),
        }
        if platform_id:
          form_data['platform'] = platform_id
        if sign_agreement:
          form_data['trustedAgreement'] = upload_testcase.TRUSTED_AGREEMENT_TEXT

        with self.app.test_client() as client:
          response = client.post(
              '/', headers=self.oauth_headers, data=form_data)
        self.assertEqual(400, response.status_code, response.data)
        self.assertIn(
            'You are not privileged to run arbitrary command-line arguments.',
            response.json['message'])

  def test_domain_user_linux_uworker_additional_arguments_allowed(self):
    """Tests that verified domain engineers on Chrome/Google3 Linux uworker jobs
    can still pass custom CLI arguments without regression."""
    self._setup_upload_jobs_and_targets()
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
    ])
    self.mock.is_oss_fuzz.return_value = False
    self.mock.is_chromium.return_value = True
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.has_access.side_effect = (
        lambda need_privileged_access=False, **_: not need_privileged_access)

    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_linux',
              'target': 'target',
              'revision': '1337',
              'args': '--expose-gc --jit-fuzzing',
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertEqual(200, response.status_code, response.data)
    testcase = data_handler.get_testcase_by_id(response.json['id'])
    self.assertFalse(testcase.trusted)
    self.assertEqual('--expose-gc --jit-fuzzing',
                     testcase.get_metadata('uploaded_additional_args'))

  def test_android_upload_with_empty_args_or_privileged_user_allowed(self):
    """Tests that empty args for unprivileged users and custom args for
    privileged users succeed on Android jobs."""
    self._setup_upload_jobs_and_targets()
    self.mock.has_access.side_effect = (
        lambda need_privileged_access=False, **_: not need_privileged_access)

    with self.app.test_client() as client:
      empty_args_resp = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_android',
              'target': 'target',
              'revision': '1337',
              'args': '   ',
              'file': (io.BytesIO(b'contents'), 'file'),
          })
    self.assertEqual(200, empty_args_resp.status_code, empty_args_resp.data)
    empty_tc = data_handler.get_testcase_by_id(empty_args_resp.json['id'])
    self.assertIsNone(empty_tc.get_metadata('uploaded_additional_args'))

    email = 'uploader@email'
    data_types.Config(privileged_users=email).put()
    self.mock.has_access.side_effect = None
    self.mock.has_access.return_value = True
    with self.app.test_client() as client:
      priv_blank_resp = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_android',
              'target': 'target',
              'revision': '1337',
              'args': '   \t  ',
              'file': (io.BytesIO(b'contents'), 'file'),
          })
      priv_resp = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_android',
              'target': 'target',
              'revision': '1337',
              'args': '--enable-features=TestFeature',
              'file': (io.BytesIO(b'contents'), 'file'),
          })
    self.assertEqual(200, priv_blank_resp.status_code, priv_blank_resp.data)
    priv_blank_tc = data_handler.get_testcase_by_id(priv_blank_resp.json['id'])
    self.assertIsNone(priv_blank_tc.get_metadata('uploaded_additional_args'))
    self.assertEqual(200, priv_resp.status_code, priv_resp.data)
    priv_tc = data_handler.get_testcase_by_id(priv_resp.json['id'])
    self.assertEqual('--enable-features=TestFeature',
                     priv_tc.get_metadata('uploaded_additional_args'))

  def _make_zip_bytes(self, entries):
    """Builds an in-memory zip archive from (name, data) pairs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
      for name, content in entries:
        zf.writestr(name, content)
    return buf.getvalue()

  def _make_tar_bytes(self, entries, symlinks=()):
    """Builds an in-memory tar archive from regular files and symlinks."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
      for name, target in symlinks:
        info = tarfile.TarInfo(name)
        info.type = tarfile.SYMTYPE
        info.linkname = target
        tf.addfile(info)
      for name, content in entries:
        info = tarfile.TarInfo(name)
        info.size = len(content)
        tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()

  def test_archive_flags_file_rejected_matrix(self):
    """Tests that archives containing a matching flags-<suffix> member are
    rejected consistently across platforms, archive quirks, and user roles."""
    self._setup_upload_jobs_and_targets()
    data_types.Job(
        name='libfuzzer_proj_windows',
        environment_string=(
            'PROJECT_NAME = proj\nJOB_NAME = libfuzzer_proj_windows'),
        platform='WINDOWS').put()
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
        'clusterfuzz._internal.google_cloud_utils.storage.read_data',
    ])

    def domain_user_access(need_privileged_access=False, **_):
      return not need_privileged_access

    def privileged_access(**_):
      return True

    def job_scoped_external_access(need_privileged_access=False,
                                   job_type=None,
                                   fuzzer_name=None):
      if need_privileged_access:
        return False
      return bool(job_type or fuzzer_name)

    zip_basic = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x', b'; id #'),
    ])
    zip_upper_subdir = self._make_zip_bytes([
        ('sub/fuzz-x', b'A'),
        ('SUB/FLAGS-X', b'--gpu-launcher=cmd'),
    ])
    zip_backslash = self._make_zip_bytes([
        (r'sub\fuzz-x', b'A'),
        (r'sub\flags-x', b'--renderer-cmd-prefix=cmd'),
    ])
    zip_dotdot = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x/..', b'--gpu-launcher=cmd'),
    ])
    zip_drive_prefix = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('c:flags-x', b'--gpu-launcher=cmd'),
    ])
    zip_abs_slice_drive = self._make_zip_bytes([
        (r'c:\afuzz-x', b'A'),
        ('flags-x', b'--gpu-launcher=cmd'),
    ])
    zip_abs_slice_posix = self._make_zip_bytes([
        ('/abcfuzz-x', b'A'),
        ('flags-x', b'--gpu-launcher=cmd'),
    ])
    tar_symlink = self._make_tar_bytes(
        [('fuzz-x', b'A'), ('evil', b'; id #')],
        symlinks=[('evil', 'flags-x')],
    )
    tar_ntfs_ads = self._make_tar_bytes([
        ('fuzz-x', b'A'),
        ('flags-x::$DATA', b'--gpu-launcher=cmd'),
    ])
    tar_testcase_ads = self._make_tar_bytes([
        ('fuzz-x::$DATA', b'A'),
        ('flags-x', b'--gpu-launcher=cmd'),
    ])
    zip_trailing_space = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x/ ', b'--gpu-launcher=cmd'),
    ])
    zip_trailing_dot_space = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x/ . ', b'--gpu-launcher=cmd'),
    ])
    zip_flags_dir_shell = self._make_zip_bytes([
        ('fuzz-a$(id)', b'A'),
        ('flags-a$(id)/dummy', b'--gpu-launcher=cmd'),
    ])
    zip_nested_dir_shell = self._make_zip_bytes([
        ('dir$(id)/fuzz-1', b'A'),
        ('dir$(id)/flags-1/dummy', b'--gpu-launcher=cmd'),
    ])

    denied_cases = [
        ('android_zip_basic', domain_user_access, False, True,
         'libfuzzer_proj_android', True, 'payload.zip', zip_basic),
        ('mac_zip_upper_subdir', domain_user_access, False, True,
         'libfuzzer_proj_mac', True, 'payload.zip', zip_upper_subdir),
        ('windows_zip_backslash', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_backslash),
        ('windows_zip_dotdot', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_dotdot),
        ('windows_zip_drive_prefix', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_drive_prefix),
        ('windows_zip_abs_slice_drive', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_abs_slice_drive),
        ('android_zip_abs_slice_posix', domain_user_access, False, True,
         'libfuzzer_proj_android', True, 'payload.zip', zip_abs_slice_posix),
        ('android_tar_symlink', domain_user_access, False, True,
         'libfuzzer_proj_android', True, 'payload.tar', tar_symlink),
        ('windows_tar_ntfs_ads', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.tar', tar_ntfs_ads),
        ('windows_tar_testcase_ads', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.tar', tar_testcase_ads),
        ('windows_zip_trailing_space', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_trailing_space),
        ('windows_zip_trailing_dot_space', domain_user_access, False, True,
         'libfuzzer_proj_windows', True, 'payload.zip', zip_trailing_dot_space),
        ('android_zip_flags_dir_shell', domain_user_access, False, True,
         'libfuzzer_proj_android', True, 'payload.zip', zip_flags_dir_shell),
        ('android_zip_nested_dir_shell', domain_user_access, False, True,
         'libfuzzer_proj_android', True, 'payload.zip', zip_nested_dir_shell),
        ('oss_fuzz_linux', domain_user_access, True, False,
         'libfuzzer_proj_linux', False, 'payload.zip', zip_basic),
        ('external_user_linux', job_scoped_external_access, False, True,
         'libfuzzer_proj_linux', False, 'payload.zip', zip_basic),
        ('privileged_user_android', privileged_access, False, True,
         'libfuzzer_proj_android', True, 'payload.zip', zip_basic),
        ('domain_user_linux_uworker', domain_user_access, False, True,
         'libfuzzer_proj_linux', False, 'payload.zip', zip_basic),
    ]

    for (case_name, access_fn, is_oss_fuzz, is_chromium, job_name,
         sign_agreement, archive_name, archive_bytes) in denied_cases:
      with self.subTest(case=case_name):
        self.mock.read_data.reset_mock()
        self.mock.has_access.side_effect = access_fn
        self.mock.is_oss_fuzz.return_value = is_oss_fuzz
        self.mock.is_chromium.return_value = is_chromium
        self.mock.is_remotely_executing_utasks.return_value = is_chromium
        self.mock.get_blob_info.return_value.filename = archive_name
        self.mock.get_blob_info.return_value.gcs_path = f'gs://b/{archive_name}'
        self.mock.read_data.return_value = archive_bytes

        form_data = {
            'job': job_name,
            'target': 'target',
            'revision': '1337',
            'file': (io.BytesIO(archive_bytes), archive_name),
        }
        if sign_agreement:
          form_data['trustedAgreement'] = upload_testcase.TRUSTED_AGREEMENT_TEXT

        with self.app.test_client() as client:
          response = client.post(
              '/', headers=self.oauth_headers, data=form_data)
        self.assertEqual(400, response.status_code, response.data)
        self.assertIn('Testcase archives cannot contain flags- files.',
                      response.json['message'])
        self.mock.read_data.assert_called_once_with(f'gs://b/{archive_name}')

  def test_unprivileged_archive_flags_reupload_by_testcase_id_rejected(self):
    """Tests that re-uploading an existing archive testcase containing flags-*
    to a restricted job via testcaseId is rejected."""
    self._setup_upload_jobs_and_targets()
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
        'clusterfuzz._internal.google_cloud_utils.storage.read_data',
        'libs.access.can_user_access_testcase',
    ])
    self.mock.is_oss_fuzz.return_value = False
    self.mock.is_chromium.return_value = True
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.can_user_access_testcase.return_value = True
    self.mock.has_access.side_effect = (
        lambda need_privileged_access=False, **_: not need_privileged_access)

    archive_bytes = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x', b'; id #'),
    ])
    existing = data_types.Testcase(
        fuzzed_keys='existing_blob',
        job_type='libfuzzer_proj_linux',
        crash_type='Crash',
        crash_state='state')
    existing.put()
    self.mock.get_blob_info.return_value.filename = 'existing.zip'
    self.mock.get_blob_info.return_value.gcs_path = 'gs://b/existing.zip'
    self.mock.read_data.return_value = archive_bytes

    with mock.patch.object(
        upload_testcase.UploadHandlerOAuth, 'get_upload', return_value=None):
      with self.app.test_client() as client:
        response = client.post(
            '/',
            headers=self.oauth_headers,
            data={
                'job': 'libfuzzer_proj_android',
                'target': 'target',
                'revision': '1337',
                'testcaseId': str(existing.key.id()),
                'trustedAgreement': upload_testcase.TRUSTED_AGREEMENT_TEXT,
            })
    self.assertEqual(400, response.status_code, response.data)
    self.assertIn('Testcase archives cannot contain flags- files.',
                  response.json['message'])

  def test_archive_flags_check_allows_legitimate_and_fails_closed(self):
    """Tests unrelated flags-* files, single-pass GCS reads, and fail-closed
    400 handling on unmocked corrupt archives."""
    self._setup_upload_jobs_and_targets()
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
        'clusterfuzz._internal.google_cloud_utils.storage.read_data',
    ])
    self.mock.is_oss_fuzz.return_value = False
    self.mock.is_chromium.return_value = True
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.has_access.side_effect = (
        lambda need_privileged_access=False, **_: not need_privileged_access)

    # Unrelated flags-helper.js next to index.html is allowed on Android.
    web_zip = self._make_zip_bytes([
        ('index.html', b'<html></html>'),
        ('flags-helper.js', b'console.log(1);'),
    ])
    self.mock.get_blob_info.return_value.filename = 'web.zip'
    self.mock.get_blob_info.return_value.gcs_path = 'gs://b/web.zip'
    self.mock.read_data.return_value = web_zip
    with self.app.test_client() as client:
      resp = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_android',
              'target': 'target',
              'revision': '1337',
              'trustedAgreement': upload_testcase.TRUSTED_AGREEMENT_TEXT,
              'file': (io.BytesIO(web_zip), 'web.zip'),
          })
    self.assertEqual(200, resp.status_code, resp.data)
    self.mock.read_data.assert_called_once_with('gs://b/web.zip')

    # Non-matching flags-other next to fuzz-x is allowed on Android.
    self.mock.read_data.reset_mock()
    non_matching_zip = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-other', b'not-read'),
    ])
    self.mock.get_blob_info.return_value.filename = 'other.zip'
    self.mock.get_blob_info.return_value.gcs_path = 'gs://b/other.zip'
    self.mock.read_data.return_value = non_matching_zip
    with self.app.test_client() as client:
      resp = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_android',
              'target': 'target',
              'revision': '1337',
              'trustedAgreement': upload_testcase.TRUSTED_AGREEMENT_TEXT,
              'file': (io.BytesIO(non_matching_zip), 'other.zip'),
          })
    self.assertEqual(200, resp.status_code, resp.data)
    self.mock.read_data.assert_called_once_with('gs://b/other.zip')

    # Unmocked corrupt zip and corrupt tar fail closed with HTTP 400.
    for corrupt_name in ('corrupt.zip', 'corrupt.tar'):
      with self.subTest(archive=corrupt_name):
        self.mock.read_data.reset_mock()
        self.mock.get_blob_info.return_value.filename = corrupt_name
        self.mock.get_blob_info.return_value.gcs_path = f'gs://b/{corrupt_name}'
        self.mock.read_data.return_value = b'not-a-valid-archive'
        with self.app.test_client() as client:
          resp = client.post(
              '/',
              headers=self.oauth_headers,
              data={
                  'job': 'libfuzzer_proj_android',
                  'target': 'target',
                  'revision': '1337',
                  'trustedAgreement': upload_testcase.TRUSTED_AGREEMENT_TEXT,
                  'file': (io.BytesIO(b'not-a-valid-archive'), corrupt_name),
              })
        self.assertEqual(400, resp.status_code, resp.data)
        self.assertIn('Failed to read uploaded archive.', resp.json['message'])

  def test_external_upload_uaf(self):
    """Test external upload (uaf)."""
    stacktrace = self._read_test_data('uaf.txt')
    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_external',
              'target': 'target',
              'stacktrace': stacktrace,
              'revision': 1337,
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertDictEqual({
        'id': '2',
        'uploadUrl': 'http://localhost//upload-testcase/upload-oauth'
    }, response.json)

    testcase = data_handler.get_testcase_by_id(2)
    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcase,
            creation_origin=events.TestcaseOrigin.MANUAL_UPLOAD,
            uploader='uploader@email'))

    self.assert_dict_has_items({
        'absolute_path':
            'input',
        'additional_metadata':
            '{"fuzzer_binary_name": "target"}',
        'archive_filename':
            None,
        'archive_state':
            0,
        'bug_information':
            '',
        'comments':
            '[2021-01-01 00:00:00 UTC] uploader@email: '
            'External testcase upload.\n',
        'crash_address':
            '0x60f00003b280',
        'crash_revision':
            1337,
        'crash_stacktrace':
            stacktrace,
        'crash_state': ('blink::InputTypeView::element\n'
                        'blink::TextFieldInputType::didSetValueByUserEdit\n'
                        'blink::TextFieldInputType::subtreeHasChanged\n'),
        'crash_type':
            'Heap-use-after-free\nREAD 8',
        'disable_ubsan':
            False,
        'duplicate_of':
            None,
        'fixed':
            '',
        'flaky_stack':
            False,
        'fuzzed_keys':
            'blob_key',
        'fuzzer_name':
            'libFuzzer',
        'gestures': [],
        'group_bug_information':
            0,
        'group_id':
            0,
        'has_bug_flag':
            False,
        'http_flag':
            False,
        'impact_beta_version':
            None,
        'impact_beta_version_likely':
            None,
        'impact_stable_version':
            None,
        'impact_stable_version_likely':
            None,
        'is_a_duplicate_flag':
            False,
        'is_impact_set_flag':
            None,
        'is_leader':
            False,
        'job_type':
            'libfuzzer_proj_external',
        'last_tested_crash_stacktrace':
            None,
        'minidump_keys':
            None,
        'minimized_arguments':
            '',
        'minimized_keys':
            'NA',
        'one_time_crasher_flag':
            False,
        'open':
            True,
        'overridden_fuzzer_name':
            'libFuzzer_proj_target',
        'platform':
            'linux',
        'platform_id':
            'linux',
        'project_name':
            'proj',
        'queue':
            None,
        'redzone':
            128,
        'regression':
            'NA',
        'security_flag':
            True,
        'security_severity':
            None,
        'status':
            'Processed',
        'symbolized':
            False,
        'timeout_multiplier':
            1.0,
        'timestamp':
            datetime.datetime(2021, 1, 1),
        'triaged':
            False,
        'uploader_email':
            'uploader@email',
        'window_argument':
            ''
    }, testcase._to_dict())

    metadata = data_types.TestcaseUploadMetadata.query(
        data_types.TestcaseUploadMetadata.testcase_id ==
        testcase.key.id()).get()
    self.assertIsNotNone(metadata)
    self.assertDictEqual({
        'additional_metadata_string': None,
        'blobstore_key': 'blob_key',
        'bot_name': None,
        'bug_information': '',
        'bug_summary_update_flag': False,
        'bundled': False,
        'duplicate_of': None,
        'filename': 'input',
        'original_blobstore_key': 'blob_key',
        'path_in_archive': None,
        'quiet_flag': False,
        'retries': None,
        'security_flag': True,
        'status': 'Confirmed',
        'testcase_id': 2,
        'timeout': 0,
        'timestamp': datetime.datetime(2021, 1, 1, 0, 0),
        'uploader_email': 'uploader@email'
    }, metadata._to_dict())

  def test_external_duplicate(self):
    """Test uploading a duplicate."""
    existing = data_types.Testcase(
        crash_address='',
        crash_state='target\n',
        crash_type='Out-of-memory',
        project_name='proj',
        minimized_keys='NA',
        security_flag=False)
    existing.put()

    stacktrace = self._read_test_data('oom.txt')
    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj_external',
              'target': 'target',
              'stacktrace': stacktrace,
              'revision': 1337,
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertDictEqual({
        'id': '3',
        'uploadUrl': 'http://localhost//upload-testcase/upload-oauth'
    }, response.json)

    testcase = data_handler.get_testcase_by_id(3)
    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcase,
            creation_origin=events.TestcaseOrigin.MANUAL_UPLOAD,
            uploader='uploader@email'))

    self.assert_dict_has_items({
        'absolute_path': 'input',
        'additional_metadata': '{"fuzzer_binary_name": "target"}',
        'archive_filename': None,
        'archive_state': 0,
        'bug_information': '',
        'comments': '[2021-01-01 00:00:00 UTC] uploader@email: '
                    'External testcase upload.\n',
        'crash_address': '',
        'crash_revision': 1337,
        'crash_stacktrace': stacktrace,
        'crash_state': 'target\n',
        'crash_type': 'Out-of-memory',
        'disable_ubsan': False,
        'duplicate_of': 2,
        'fixed': 'NA',
        'flaky_stack': False,
        'fuzzed_keys': 'blob_key',
        'fuzzer_name': 'libFuzzer',
        'gestures': [],
        'group_bug_information': 0,
        'group_id': 0,
        'has_bug_flag': False,
        'http_flag': False,
        'impact_beta_version': None,
        'impact_beta_version_likely': False,
        'impact_stable_version': None,
        'impact_stable_version_likely': False,
        'is_a_duplicate_flag': True,
        'is_impact_set_flag': False,
        'is_leader': False,
        'job_type': 'libfuzzer_proj_external',
        'last_tested_crash_stacktrace': None,
        'minidump_keys': None,
        'minimized_arguments': '',
        'minimized_keys': 'NA',
        'one_time_crasher_flag': False,
        'open': False,
        'overridden_fuzzer_name': 'libFuzzer_proj_target',
        'platform': 'linux',
        'platform_id': 'linux',
        'project_name': 'proj',
        'queue': None,
        'redzone': 128,
        'regression': 'NA',
        'security_flag': False,
        'security_severity': None,
        'status': 'Duplicate',
        'symbolized': False,
        'timeout_multiplier': 1.0,
        'timestamp': datetime.datetime(2021, 1, 1),
        'triaged': True,
        'uploader_email': 'uploader@email',
        'window_argument': ''
    }, testcase._to_dict())

    metadata = data_types.TestcaseUploadMetadata.query(
        data_types.TestcaseUploadMetadata.testcase_id ==
        testcase.key.id()).get()
    self.assertIsNotNone(metadata)
    self.assertDictEqual({
        'additional_metadata_string': None,
        'blobstore_key': 'blob_key',
        'bot_name': None,
        'bug_information': '',
        'bug_summary_update_flag': False,
        'bundled': False,
        'duplicate_of': 2,
        'filename': 'input',
        'original_blobstore_key': 'blob_key',
        'path_in_archive': None,
        'quiet_flag': False,
        'retries': None,
        'security_flag': False,
        'status': 'Duplicate',
        'testcase_id': 3,
        'timeout': 0,
        'timestamp': datetime.datetime(2021, 1, 1, 0, 0),
        'uploader_email': 'uploader@email'
    }, metadata._to_dict())

  def test_trusted_uploader_post(self):
    """Test trusted uploader post."""
    email = 'uploader@email'
    data_types.Config(privileged_users=email).put()
    data_types.ExternalUserPermission(
        email=email,
        entity_name=None,
        entity_kind=data_types.PermissionEntityKind.UPLOADER,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.NONE).put()
    data_types.Job(
        name='libfuzzer_proj',
        environment_string='PROJECT_NAME = proj',
        platform='LINUX').put()
    with self.app.test_client() as client:
      response = client.post(
          '/',
          headers=self.oauth_headers,
          data={
              'job': 'libfuzzer_proj',
              'target': 'target',
              'revision': 1337,
              'file': (io.BytesIO(b'contents'), 'file'),
          })

    self.assertDictEqual({
        'id': '5',
        'uploadUrl': 'http://localhost//upload-testcase/upload-oauth'
    }, response.json)

    testcase = data_handler.get_testcase_by_id(5)
    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcase,
            creation_origin=events.TestcaseOrigin.MANUAL_UPLOAD,
            uploader='uploader@email'))

    self.assert_dict_has_items({
        'absolute_path': 'input',
        'additional_metadata': '{"fuzzer_binary_name": "target"}',
        'archive_filename': None,
        'archive_state': 0,
        'bug_information': '',
        'comments': '[2021-01-01 00:00:00 UTC] uploader@email: '
                    'Analyze task.\n',
        'crash_address': '',
        'crash_revision': 1337,
        'crash_stacktrace': '',
        'crash_state': 'Pending',
        'crash_type': '',
        'disable_ubsan': False,
        'duplicate_of': None,
        'fixed': '',
        'flaky_stack': False,
        'fuzzed_keys': 'blob_key',
        'fuzzer_name': 'libFuzzer',
        'gestures': [],
        'github_issue_num': None,
        'github_repo_id': None,
        'group_bug_information': 0,
        'group_id': 0,
        'has_bug_flag': False,
        'http_flag': False,
        'impact_beta_version': None,
        'impact_beta_version_indices': [],
        'impact_beta_version_likely': None,
        'impact_extended_stable_version': None,
        'impact_extended_stable_version_indices': [],
        'impact_extended_stable_version_likely': None,
        'impact_head_version': None,
        'impact_head_version_indices': [],
        'impact_head_version_likely': None,
        'impact_indices': [],
        'impact_stable_version': None,
        'impact_stable_version_indices': [],
        'impact_stable_version_likely': None,
        'impact_version_indices': [],
        'is_a_duplicate_flag': False,
        'is_impact_set_flag': None,
        'is_leader': False,
        'job_type': 'libfuzzer_proj',
        'last_tested_crash_stacktrace': None,
        'minidump_keys': None,
        'minimized_arguments': '',
        'minimized_keys': '',
        'one_time_crasher_flag': False,
        'open': True,
        'overridden_fuzzer_name': 'libFuzzer_proj_target',
        'platform': None,
        'platform_id': None,
        'project_name': 'proj',
        'queue': None,
        'redzone': 128,
        'regression': '',
        'security_flag': False,
        'security_severity': None,
        'status': 'Pending',
        'symbolized': False,
        'timeout_multiplier': 1.0,
        'timestamp': datetime.datetime(2021, 1, 1, 0, 0),
        'triaged': False,
        'uploader_email': 'uploader@email',
        'window_argument': '',
        'trusted': False,
    }, testcase._to_dict())

    metadata = data_types.TestcaseUploadMetadata.query(
        data_types.TestcaseUploadMetadata.testcase_id ==
        testcase.key.id()).get()
    self.assertIsNotNone(metadata)
    self.assertDictEqual({
        'additional_metadata_string': None,
        'blobstore_key': 'blob_key',
        'bot_name': None,
        'bug_information': '',
        'bug_summary_update_flag': False,
        'bundled': False,
        'duplicate_of': None,
        'filename': 'input',
        'original_blobstore_key': 'blob_key',
        'path_in_archive': None,
        'quiet_flag': False,
        'retries': None,
        'security_flag': False,
        'status': 'Pending',
        'testcase_id': 5,
        'timeout': 0,
        'timestamp': datetime.datetime(2021, 1, 1, 0, 0),
        'uploader_email': 'uploader@email'
    }, metadata._to_dict())
    self.assertDictEqual({
        'binary': 'target',
        'engine': 'libFuzzer',
        'project': 'proj'
    },
                         data_handler.get_fuzz_target('libFuzzer_proj_target')
                         ._to_dict())

  def _upload_to_platform(self,
                          platform,
                          trusted_agreement,
                          multiple=False,
                          filename='input'):
    """Uploads a testcase to a new job on |platform|, in a Chrome deployment
    where only Linux jobs support untrusted workloads.

    Args:
      platform: Target job platform name (e.g. 'LINUX', 'MAC', 'WINDOWS').
      trusted_agreement: Whether to include the signed trusted agreement text.
      multiple: Whether to mark the upload as a multi-testcase archive bundle.
      filename: Uploaded filename (e.g. 'input' or 'bundle.zip').

    Returns:
      The Flask test client response for the upload POST request.
    """
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.tasks.task_utils.'
        'is_remotely_executing_utasks',
    ])
    self.mock.is_chromium.return_value = True
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.get_blob_info.return_value.filename = filename

    email = 'uploader@email'
    data_types.Config(privileged_users=email).put()
    data_types.ExternalUserPermission(
        email=email,
        entity_name=None,
        entity_kind=data_types.PermissionEntityKind.UPLOADER,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.NONE).put()
    job_name = f'libfuzzer_proj_{platform.lower()}'
    data_types.Job(
        name=job_name,
        environment_string=f'PROJECT_NAME = proj\nJOB_NAME = {job_name}',
        platform=platform).put()

    data = {
        'job': job_name,
        'target': 'target',
        'revision': '1337',
        'file': (io.BytesIO(b'contents'), filename),
    }
    if multiple:
      data['multiple'] = 'true'
    if trusted_agreement:
      data['trustedAgreement'] = upload_testcase.TRUSTED_AGREEMENT_TEXT
    with self.app.test_client() as client:
      return client.post('/', headers=self.oauth_headers, data=data)

  def test_linux_upload_with_agreement_is_untrusted(self):
    """Tests that Linux uploads stay untrusted even with the agreement, since
    they can run on uworkers."""
    response = self._upload_to_platform('LINUX', trusted_agreement=True)
    self.assertEqual(200, response.status_code, response.data)
    testcase = data_handler.get_testcase_by_id(response.json['id'])
    self.assertFalse(testcase.trusted)

  def test_mac_upload_with_agreement_is_trusted(self):
    """Tests that uploads to jobs without uworkers are trusted when the
    agreement is signed."""
    response = self._upload_to_platform('MAC', trusted_agreement=True)
    self.assertEqual(200, response.status_code, response.data)
    testcase = data_handler.get_testcase_by_id(response.json['id'])
    self.assertTrue(testcase.trusted)

  def test_windows_upload_without_agreement_is_rejected(self):
    """Tests that uploads to jobs without uworkers require the agreement."""
    response = self._upload_to_platform('WINDOWS', trusted_agreement=False)
    self.assertEqual(400, response.status_code, response.data)

  def test_bundled_archive_upload_persists_trusted(self):
    """Tests that bundled archive uploads persist trusted on metadata."""
    response = self._upload_to_platform(
        'MAC', trusted_agreement=True, multiple=True, filename='bundle.zip')
    self.assertEqual(200, response.status_code, response.data)
    metadata = data_types.BundledArchiveMetadata.query().get()
    self.assertIsNotNone(metadata)
    self.assertTrue(metadata.trusted)

  def test_linux_bundled_archive_upload_stays_untrusted(self):
    """Tests that Linux bundled uploads stay untrusted even with the
    agreement."""
    response = self._upload_to_platform(
        'LINUX', trusted_agreement=True, multiple=True, filename='bundle.zip')
    self.assertEqual(200, response.status_code, response.data)
    metadata = data_types.BundledArchiveMetadata.query().get()
    self.assertIsNotNone(metadata)
    self.assertFalse(metadata.trusted)

  def test_windows_bundled_archive_upload_without_agreement_is_rejected(self):
    """Tests that non-Linux bundled uploads without the agreement are rejected
    before creating metadata or enqueueing unpack."""
    response = self._upload_to_platform(
        'WINDOWS',
        trusted_agreement=False,
        multiple=True,
        filename='bundle.zip')
    self.assertEqual(400, response.status_code, response.data)
    self.assertIsNone(data_types.BundledArchiveMetadata.query().get())
    self.assertIsNone(data_types.TestcaseUploadMetadata.query().get())
    self.mock.add_task.assert_not_called()


# pylint: disable=protected-access
@test_utils.with_cloud_emulators('datastore')
class CrashReplicationTest(unittest.TestCase):
  """OAuth upload tests."""

  def setUp(self):
    self.maxDiff = None
    self.service_account_email = 'compute-sa@project.com'
    self.job_name = 'libfuzzer_proj'
    self.fuzz_target_binary = 'binary'
    self.fuzzer_name = 'libFuzzer'
    test_helpers.patch_environ(self)
    test_helpers.patch(
        self,
        [
            'clusterfuzz._internal.base.utils.service_account_email',
            'clusterfuzz._internal.base.tasks.add_task',  # Publish message becomes no op
            'clusterfuzz._internal.google_cloud_utils.blobs.get_blob_info',
            'clusterfuzz._internal.metrics.events.emit',
            'clusterfuzz._internal.metrics.events._get_datetime_now',
            'libs.auth.get_email_from_bearer_token',
            'libs.helpers.get_user_email',
        ])
    self.mock.get_email_from_bearer_token.return_value = self.service_account_email
    self.mock.service_account_email.return_value = self.service_account_email
    self.mock.get_user_email.return_value = self.service_account_email
    self.mock.get_blob_info.return_value.filename = 'input'
    self.mock.get_blob_info.return_value.key.return_value = 'blob_key'
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)

    data_types.FuzzTarget(
        engine='libFuzzer', project='proj',
        binary=self.fuzz_target_binary).put()

    data_types.Job(
        name=self.job_name,
        environment_string='PROJECT_NAME = proj',
        platform='LINUX',
        external_reproduction_topic=None,
        external_updates_subscription=None).put()

    # Make the appengine SA a privileged user to be able to upload testcases
    data_types.Config(privileged_users=self.service_account_email).put()

    self.app = flask.Flask('testflask')
    self.app.add_url_rule(
        '/upload-testcase/crash-replication',
        view_func=upload_testcase.CrashReplicationUploadHandler.as_view(''))

  def assert_dict_has_items(self, expected, actual):
    """Assert that all items in `expected` are in `actual`."""
    for key, value in expected.items():
      self.assertEqual(value, actual[key], msg=f'For attribute {key}')

  def _make_message(self, data, attributes):
    """Make a message."""
    return json.dumps({
        'message': {
            'data': base64.b64encode(data).decode(),
            'attributes': attributes,
        }
    })

  def test_crash_replication_upload(self):
    """Tests if a sampling message correct generates a testcase through the
        crash-replication endpoint."""

    sampling_message_data = json.dumps({
        'fuzzed_key': 'some-fuzzed-key',
        'job': self.job_name,
        'fuzzer': self.fuzzer_name,
        'target_name': self.fuzz_target_binary,
        'arguments': 'some-arg',
        'application_command_line': 'some-cli-command',
        'gestures': str([]),
        'http_flag': False,
        'original_task_id': 'some-task-id',
    }).encode()

    with self.app.test_client() as client:
      result = client.post(
          '/upload-testcase/crash-replication',
          data=self._make_message(sampling_message_data, {}),
          headers={'Authorization': 'Bearer fake'})
      print(result)

    self.assertEqual('200 OK', result.status)
    self.assertTrue(result.json.get('id', None))

    created_testcase_id = int(result.json['id'])
    testcase = data_handler.get_testcase_by_id(created_testcase_id)

    self.mock.emit.assert_called_once_with(
        events.TestcaseCreationEvent(
            testcase=testcase,
            creation_origin=events.TestcaseOrigin.MANUAL_UPLOAD,
            uploader=self.service_account_email))

    self.assert_dict_has_items({
        'absolute_path':
            'input',
        'additional_metadata': ('{"app_launch_command": "some-cli-command", '
                                '"fuzzer_binary_name": "binary", '
                                '"uploaded_additional_args": "some-arg"}'),
        'fuzzed_keys':
            'blob_key',
        'fuzzer_name':
            'libFuzzer',
        'gestures': [],
        'job_type':
            'libfuzzer_proj',
        'overridden_fuzzer_name':
            'libFuzzer_proj_binary',
        'project_name':
            'proj',
        'uploader_email':
            self.service_account_email,
    }, testcase._to_dict())

    metadata = data_types.TestcaseUploadMetadata.query(
        data_types.TestcaseUploadMetadata.testcase_id ==
        testcase.key.id()).get()
    self.assertIsNotNone(metadata)
    self.assert_dict_has_items({
        'blobstore_key': 'blob_key',
        'original_blobstore_key': 'blob_key',
        'filename': 'input',
        'testcase_id': created_testcase_id,
        'uploader_email': self.service_account_email,
    }, metadata.to_dict())


@test_utils.with_cloud_emulators('datastore')
class UploadOAuthCsrfProtectionTest(unittest.TestCase):
  """End-to-end CSRF protection tests for OAuth upload endpoints."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        ('auth_config_get',
         'clusterfuzz._internal.config.local_config.AuthConfig.get'),
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.datastore.data_handler.'
        'create_user_uploaded_testcase',
        'clusterfuzz._internal.datastore.data_handler.get_testcase_by_id',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_blob_info',
        'clusterfuzz._internal.google_cloud_utils.blobs.write_blob',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.system.environment.is_local_development',
        'libs.auth.decode_claims',
        'libs.auth.get_iap_email',
        'libs.auth.is_current_user_admin',
    ])
    self.mock.auth_config_get.return_value = False
    self.mock.is_local_development.return_value = False
    self.mock.get_iap_email.return_value = None
    self.mock.is_current_user_admin.return_value = False
    self.mock.decode_claims.return_value = {
        'email': 'victim@google.com',
        'email_verified': True,
        'firebase': {
            'sign_in_provider': 'google.com',
        },
    }
    self.mock.get_blob_info.return_value.filename = 'poc.bin'
    self.mock.get_blob_info.return_value.key.return_value = 'blob_key'
    self.mock.write_blob.return_value = 'blob_key'
    self.mock.create_user_uploaded_testcase.return_value = 1337
    self.mock.get_testcase_by_id.return_value = mock.MagicMock()

    data_types.Config(
        privileged_users='victim@google.com\nautofuzz@google.com').put()
    data_types.Job(
        name='blackbox_job',
        environment_string='PROJECT_NAME = proj',
        platform='LINUX').put()

    self.app = flask.Flask('testflask')
    self.app.add_url_rule(
        '/upload-testcase/upload-oauth',
        view_func=upload_testcase.UploadHandlerOAuth.as_view('upload_oauth'))
    self.app.add_url_rule(
        '/upload-testcase/get-url-oauth',
        view_func=upload_testcase.UploadUrlHandlerOAuth.as_view(
            'get_url_oauth'))

  def _upload_form_data(self):
    return {
        'job': 'blackbox_job',
        'cmd': '/bin/sh -c id',
        'gestures': "['attacker']",
        'metadata': '{"k": "v"}',
        'quiet': '1',
        'file': (io.BytesIO(b'A'), 'poc.bin'),
    }

  def test_forged_session_cookie_post_rejected(self):
    """Cross-site POST with only a Firebase session cookie is rejected."""
    with self.app.test_client() as client:
      client.set_cookie('localhost', 'session',
                        'victim-firebase-session-cookie')
      resp = client.post(
          '/upload-testcase/upload-oauth',
          data=self._upload_form_data(),
          headers={
              'Origin': 'https://evil.example',
              'Referer': 'https://evil.example/csrf.html',
          })

    self.assertEqual(401, resp.status_code)
    self.assertEqual('application/json', resp.content_type)
    self.assertFalse(self.mock.create_user_uploaded_testcase.called)

  def test_get_url_oauth_session_cookie_post_rejected(self):
    """get-url-oauth returns 401 JSON (not 302/403 HTML) on cookie POSTs."""
    with self.app.test_client() as client:
      client.set_cookie('localhost', 'session',
                        'victim-firebase-session-cookie')
      resp = client.post(
          '/upload-testcase/get-url-oauth',
          headers={
              'Accept': 'text/html',
              'Origin': 'https://evil.example',
          })

    self.assertEqual(401, resp.status_code)
    self.assertEqual('application/json', resp.content_type)
    self.assertEqual(0, data_types.CSRFToken.query().count())

  def test_loas_programmatic_upload_allowed_and_browser_csrf_blocked(self):
    """LOAS programmatic upload succeeds; LOAS browser CSRF is blocked."""
    self.mock.auth_config_get.side_effect = (
        lambda _self, key, *_args, **_kw: key == 'enable_loas')
    with self.app.test_client() as client:
      ok_resp = client.post(
          '/upload-testcase/upload-oauth',
          data=self._upload_form_data(),
          headers={'X-AppEngine-LOAS-Peer-Username': 'autofuzz'})
      self.assertEqual(200, ok_resp.status_code, ok_resp.data)
      self.assertTrue(self.mock.create_user_uploaded_testcase.called)
      self.assertEqual(
          'autofuzz@google.com',
          self.mock.create_user_uploaded_testcase.call_args.args[13])

      self.mock.create_user_uploaded_testcase.reset_mock()
      csrf_resp = client.post(
          '/upload-testcase/upload-oauth',
          data=self._upload_form_data(),
          headers={
              'X-AppEngine-LOAS-Peer-Username': 'victim',
              'Sec-Fetch-Site': 'same-site',
              'Origin': 'https://other.corp.google.com',
          })
      self.assertEqual(403, csrf_resp.status_code)
      self.assertFalse(self.mock.create_user_uploaded_testcase.called)
