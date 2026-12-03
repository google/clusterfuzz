# Copyright 2023 Google LLC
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
"""Swarming tests."""
import os
import unittest
from unittest import mock

from google.api_core import exceptions as api_exceptions
from google.cloud.ndb import exceptions as ndb_exceptions

from clusterfuzz._internal import swarming
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.protos import swarming_pb2
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class SwarmingTest(unittest.TestCase):
  """Tests for swarming utils."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.post_url',
        'clusterfuzz._internal.swarming._get_task_name',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_scoped_service_account_credentials',
        'google.auth.transport.requests.Request',
        'clusterfuzz._internal.swarming.FeatureFlags',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.get',
    ])
    helpers.patch_environ(self)
    self.mock._get_task_name.return_value = 'task_name'  # pylint: disable=protected-access
    self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled = True
    self.mock.get.return_value = None
    self.maxDiff = None
    os.environ.pop('DEPLOYMENT_ZIP', None)
    os.environ.pop('DEPLOYMENT_BUCKET', None)
    os.environ.pop('PROJECT_NAME', None)
    os.environ.pop('HOST_JOB_SELECTION', None)

  def test_is_swarming_enabled_flag_enabled(self):
    """Tests that is_swarming_enabled returns True when the flag is enabled."""
    self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled = True
    self.assertTrue(swarming.is_swarming_enabled())

  def test_is_swarming_enabled_flag_disabled(self):
    """Tests that is_swarming_enabled returns False when the flag is disabled."""
    self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled = False
    self.assertFalse(swarming.is_swarming_enabled())

  def test_is_swarming_enabled_permission_denied(self):
    """Tests that is_swarming_enabled returns False on PermissionDenied."""
    type(self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION).enabled = (
        mock.PropertyMock(
            side_effect=api_exceptions.PermissionDenied('Denied')))
    self.assertFalse(swarming.is_swarming_enabled())

  def test_is_swarming_enabled_ndb_context_error(self):
    """Tests that is_swarming_enabled returns False on NDB ContextError."""
    type(self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION).enabled = (
        mock.PropertyMock(side_effect=ndb_exceptions.ContextError()))
    self.assertFalse(swarming.is_swarming_enabled())

  def test_has_swarming_env_vars_empty_env(self):
    """Tests that empty environment returns False."""
    self.assertFalse(swarming.has_swarming_env_vars({}))

  def test_has_swarming_env_vars_is_swarming_job_true(self):
    """Tests that IS_SWARMING_JOB=True returns True."""
    self.assertTrue(swarming.has_swarming_env_vars({'IS_SWARMING_JOB': 'True'}))
    self.assertTrue(swarming.has_swarming_env_vars({'IS_SWARMING_JOB': 'true'}))
    self.assertTrue(swarming.has_swarming_env_vars({'IS_SWARMING_JOB': '1'}))

  def test_has_swarming_env_vars_is_swarming_job_false(self):
    """Tests that IS_SWARMING_JOB=False returns False."""
    self.assertFalse(
        swarming.has_swarming_env_vars({
            'IS_SWARMING_JOB': 'False'
        }))
    self.assertFalse(swarming.has_swarming_env_vars({'IS_SWARMING_JOB': '0'}))

  def test_has_swarming_env_vars_swarming_dimensions(self):
    """Tests that SWARMING_DIMENSIONS returns True."""
    self.assertTrue(
        swarming.has_swarming_env_vars({
            'SWARMING_DIMENSIONS': 'os:linux'
        }))

  def test_has_swarming_env_vars_empty_dimensions_and_false_job(self):
    """Tests that SWARMING_DIMENSIONS={} and IS_SWARMING_JOB=False returns False."""
    self.assertFalse(
        swarming.has_swarming_env_vars({
            'SWARMING_DIMENSIONS': {},
            'IS_SWARMING_JOB': 'False'
        }))

  def test_has_swarming_env_vars_both(self):
    """Tests that both variables return True."""
    self.assertTrue(
        swarming.has_swarming_env_vars({
            'IS_SWARMING_JOB': 'True',
            'SWARMING_DIMENSIONS': 'os:linux'
        }))

  def test_get_spec_from_config_with_docker_image(self):
    """Tests that create_new_task_request works as expected."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    job.put()
    spec = swarming.create_new_task_request('corpus_pruning', job.name,
                                            'https://download_url')
    expected_spec = swarming_pb2.NewTaskRequest(
        name='task_name',
        priority=1,
        realm='realm-name',
        service_account='test-clusterfuzz-service-account-email',
        tags=['spec_name:clusterfuzz.linux:corpus_pruning'],
        task_slices=[
            swarming_pb2.TaskSlice(
                expiration_secs=86400,
                properties=swarming_pb2.TaskProperties(
                    command=[
                        'luci-auth', 'context', '--', './linux_entry_point.sh'
                    ],
                    dimensions=[
                        swarming_pb2.StringPair(
                            key='os', value=str(job.platform).capitalize()),
                        swarming_pb2.StringPair(key='pool', value='pool-name')
                    ],
                    cipd_input=swarming_pb2.CipdInput(),  # pylint: disable=no-member
                    cas_input_root=swarming_pb2.CASReference(
                        cas_instance=
                        'projects/server-name/instances/instance_name',
                        digest=swarming_pb2.Digest(
                            hash='linux_entry_point_archive_hash',
                            size_bytes=1234)),
                    execution_timeout_secs=86400,
                    env=[
                        swarming_pb2.StringPair(
                            key='DOCKER_IMAGE',
                            value=
                            'gcr.io/clusterfuzz-images/base:a2f4dd6-202202070654'
                        ),
                        swarming_pb2.StringPair(key='UWORKER', value='True'),
                        swarming_pb2.StringPair(
                            key='SWARMING_BOT', value='True'),
                        swarming_pb2.StringPair(key='LOG_TO_GCP', value='True'),
                        swarming_pb2.StringPair(key='IS_K8S_ENV', value='True'),
                        swarming_pb2.StringPair(
                            key='DISABLE_MOUNTS', value='True'),
                        swarming_pb2.StringPair(
                            key='LOGGING_CLOUD_PROJECT_ID', value='project_id'),
                        swarming_pb2.StringPair(
                            key='DOCKER_ENV_VARS',
                            value=
                            ('{"DOCKER_IMAGE": "gcr.io/clusterfuzz-images/'
                             'base:a2f4dd6-202202070654", "UWORKER": "True", '
                             '"SWARMING_BOT": "True", "LOG_TO_GCP": "True", '
                             '"IS_K8S_ENV": "True", "DISABLE_MOUNTS": "True", '
                             '"LOGGING_CLOUD_PROJECT_ID": "project_id"}')),
                    ],
                    secret_bytes='https://download_url'.encode('utf-8')))
        ])
    self.assertEqual(spec, expected_spec)

  def test_get_spec_from_config_returns_none_on_unknown_config(self):
    """Tests that create_new_task_request returns None when there's no mapping for the config."""
    job = data_types.Job(name='some_job_name', platform='UNKNOWN-PLATFORM')
    job.put()
    spec = swarming.create_new_task_request('corpus_pruning', job.name,
                                            'https://download_url')
    self.assertIsNone(spec)

  def test_get_spec_from_config_without_docker_image(self):
    """Tests that create_new_task_request works as expected (without a docker image)."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='MAC')
    job.put()
    spec = swarming.create_new_task_request('corpus_pruning', job.name,
                                            'https://download_url')
    expected_spec = swarming_pb2.NewTaskRequest(
        name='task_name',
        priority=1,
        realm='realm-name',
        service_account='test-clusterfuzz-service-account-email',
        tags=['spec_name:clusterfuzz.mac:corpus_pruning'],
        task_slices=[
            swarming_pb2.TaskSlice(
                expiration_secs=86400,
                properties=swarming_pb2.TaskProperties(
                    command=[
                        'luci-auth', 'context', '--', './mac_entry_point.sh'
                    ],
                    dimensions=[
                        swarming_pb2.StringPair(
                            key='os', value=str(job.platform).capitalize()),
                        swarming_pb2.StringPair(key='pool', value='pool-name'),
                        swarming_pb2.StringPair(key='key1', value='value1'),
                        swarming_pb2.StringPair(key='key2', value='value2'),
                    ],
                    cipd_input=swarming_pb2.CipdInput(packages=[
                        swarming_pb2.CipdPackage(
                            package_name='package1_name',
                            version='package1_version',
                            path='package_install_path'),
                        swarming_pb2.CipdPackage(
                            package_name='package2_name',
                            version='package2_version',
                            path='package_install_path'),
                    ]),
                    cas_input_root=swarming_pb2.CASReference(
                        cas_instance=
                        'projects/server-name/instances/instance_name',
                        digest=swarming_pb2.Digest(
                            hash='mac_entry_point_archive_hash',
                            size_bytes=456)),
                    execution_timeout_secs=86400,
                    env=[
                        swarming_pb2.StringPair(key='DOCKER_IMAGE', value=''),
                        swarming_pb2.StringPair(key='UWORKER', value='True'),
                        swarming_pb2.StringPair(
                            key='SWARMING_BOT', value='True'),
                        swarming_pb2.StringPair(key='LOG_TO_GCP', value='True'),
                        swarming_pb2.StringPair(key='IS_K8S_ENV', value='True'),
                        swarming_pb2.StringPair(
                            key='DISABLE_MOUNTS', value='True'),
                        swarming_pb2.StringPair(
                            key='LOGGING_CLOUD_PROJECT_ID', value='project_id'),
                        swarming_pb2.StringPair(key='ENV_VAR1', value='VALUE1'),
                        swarming_pb2.StringPair(key='ENV_VAR2', value='VALUE2'),
                        swarming_pb2.StringPair(
                            key='DOCKER_ENV_VARS',
                            value=(
                                '{"DOCKER_IMAGE": "", "UWORKER": "True", '
                                '"SWARMING_BOT": "True", "LOG_TO_GCP": "True", '
                                '"IS_K8S_ENV": "True", "DISABLE_MOUNTS": "True", '
                                '"LOGGING_CLOUD_PROJECT_ID": "project_id", '
                                '"ENV_VAR1": "VALUE1", "ENV_VAR2": "VALUE2"}')),
                    ],
                    env_prefixes=[
                        swarming_pb2.StringListPair(
                            key='PATH',
                            value=[
                                'package_install_path',
                                'package_install_path/bin'
                            ])
                    ],
                    secret_bytes='https://download_url'.encode('utf-8')))
        ])
    self.assertEqual(spec, expected_spec)

  def test_get_spec_from_config_for_fuzz_task(self):
    """Tests that create_new_task_request works as expected for fuzz commands."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    job.put()
    spec = swarming.create_new_task_request('fuzz', job.name,
                                            'https://download_url')
    expected_spec = swarming_pb2.NewTaskRequest(
        name='task_name',
        priority=11,
        realm='realm-name',
        service_account='test-clusterfuzz-service-account-email',
        tags=['spec_name:clusterfuzz.linux:fuzz'],
        task_slices=[
            swarming_pb2.TaskSlice(
                expiration_secs=86400,
                properties=swarming_pb2.TaskProperties(
                    command=[
                        'luci-auth', 'context', '--', './linux_entry_point.sh'
                    ],
                    dimensions=[
                        swarming_pb2.StringPair(
                            key='os', value=str(job.platform).capitalize()),
                        swarming_pb2.StringPair(key='pool', value='pool-name')
                    ],
                    cipd_input=swarming_pb2.CipdInput(),  # pylint: disable=no-member
                    cas_input_root=swarming_pb2.CASReference(
                        cas_instance=
                        'projects/server-name/instances/instance_name',
                        digest=swarming_pb2.Digest(
                            hash='linux_entry_point_archive_hash',
                            size_bytes=1234)),
                    execution_timeout_secs=12345,
                    env=[
                        swarming_pb2.StringPair(
                            key='DOCKER_IMAGE',
                            value=
                            'gcr.io/clusterfuzz-images/base:a2f4dd6-202202070654'
                        ),
                        swarming_pb2.StringPair(key='UWORKER', value='True'),
                        swarming_pb2.StringPair(
                            key='SWARMING_BOT', value='True'),
                        swarming_pb2.StringPair(key='LOG_TO_GCP', value='True'),
                        swarming_pb2.StringPair(key='IS_K8S_ENV', value='True'),
                        swarming_pb2.StringPair(
                            key='DISABLE_MOUNTS', value='True'),
                        swarming_pb2.StringPair(
                            key='LOGGING_CLOUD_PROJECT_ID', value='project_id'),
                        swarming_pb2.StringPair(
                            key='DOCKER_ENV_VARS',
                            value=
                            ('{"DOCKER_IMAGE": "gcr.io/clusterfuzz-images/'
                             'base:a2f4dd6-202202070654", "UWORKER": "True", '
                             '"SWARMING_BOT": "True", "LOG_TO_GCP": "True", '
                             '"IS_K8S_ENV": "True", "DISABLE_MOUNTS": "True", '
                             '"LOGGING_CLOUD_PROJECT_ID": "project_id"}')),
                    ],
                    secret_bytes='https://download_url'.encode('utf-8')))
        ])
    self.assertEqual(spec, expected_spec)

  def test_fuzz_priority_capped_at_max(self):
    """Tests that fuzz task priority is capped at MAX_SWARMING_PRIORITY."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    job.put()

    config = swarming.get_swarming_config()
    instance_spec = dict(swarming._get_instance_spec(config, job))  # pylint: disable=protected-access
    instance_spec['priority'] = swarming.MAX_SWARMING_PRIORITY - 5

    with mock.patch(
        'clusterfuzz._internal.swarming._get_instance_spec',
        return_value=instance_spec):
      fuzz_spec = swarming.create_new_task_request('fuzz', job.name,
                                                   'https://download_url')
      non_fuzz_spec = swarming.create_new_task_request('analyze', job.name,
                                                       'https://download_url')

    self.assertEqual(fuzz_spec.priority, swarming.MAX_SWARMING_PRIORITY)
    self.assertEqual(non_fuzz_spec.priority, swarming.MAX_SWARMING_PRIORITY - 5)

  def test_get_spec_from_config_for_android_emulator(self):
    """Tests that create_new_task_request overrides dimensions with (os=Linux)
    and environment with (OS_OVERRIDE=ANDROID_EMULATOR)
    for ANDROID_EMULATOR platform tasks."""
    job = data_types.Job(
        name='libfuzzer_chrome_asan', platform='ANDROID_EMULATOR')
    job.put()
    spec = swarming.create_new_task_request('corpus_pruning', job.name,
                                            'https://download_url')
    expected_spec = swarming_pb2.NewTaskRequest(
        name='task_name',
        priority=1,
        realm='realm-name',
        service_account='test-clusterfuzz-service-account-email',
        tags=['spec_name:clusterfuzz.android_emulator:corpus_pruning'],
        task_slices=[
            swarming_pb2.TaskSlice(
                expiration_secs=86400,
                properties=swarming_pb2.TaskProperties(
                    command=[
                        'luci-auth', 'context', '--', './linux_entry_point.sh'
                    ],
                    dimensions=[
                        swarming_pb2.StringPair(key='os', value='Linux'),
                        swarming_pb2.StringPair(key='pool', value='pool-name')
                    ],
                    cipd_input=swarming_pb2.CipdInput(),  # pylint: disable=no-member
                    cas_input_root=swarming_pb2.CASReference(
                        cas_instance=
                        'projects/server-name/instances/instance_name',
                        digest=swarming_pb2.Digest(
                            hash='linux_entry_point_archive_hash',
                            size_bytes=1234)),
                    execution_timeout_secs=86400,
                    env=[
                        swarming_pb2.StringPair(
                            key='DOCKER_IMAGE',
                            value=
                            'gcr.io/clusterfuzz-images/base:a2f4dd6-202202070654'
                        ),
                        swarming_pb2.StringPair(key='UWORKER', value='True'),
                        swarming_pb2.StringPair(
                            key='SWARMING_BOT', value='True'),
                        swarming_pb2.StringPair(key='LOG_TO_GCP', value='True'),
                        swarming_pb2.StringPair(key='IS_K8S_ENV', value='True'),
                        swarming_pb2.StringPair(
                            key='DISABLE_MOUNTS', value='True'),
                        swarming_pb2.StringPair(
                            key='LOGGING_CLOUD_PROJECT_ID', value='project_id'),
                        swarming_pb2.StringPair(
                            key='OS_OVERRIDE', value='ANDROID_EMULATOR'),
                        swarming_pb2.StringPair(
                            key='DOCKER_ENV_VARS',
                            value=
                            ('{"DOCKER_IMAGE": "gcr.io/clusterfuzz-images/'
                             'base:a2f4dd6-202202070654", "UWORKER": "True", '
                             '"SWARMING_BOT": "True", "LOG_TO_GCP": "True", '
                             '"IS_K8S_ENV": "True", "DISABLE_MOUNTS": "True", '
                             '"LOGGING_CLOUD_PROJECT_ID": "project_id", '
                             '"OS_OVERRIDE": "ANDROID_EMULATOR"}')),
                    ],
                    secret_bytes='https://download_url'.encode('utf-8')))
        ])
    self.assertEqual(spec, expected_spec)

  def test_is_swarming_job(self):
    """Tests that is_swarming_job depends on the IS_SWARMING_JOB env var."""
    job = data_types.Job(
        name='libfuzzer_chrome_asan',
        platform='LINUX',
        environment_string='IS_SWARMING_JOB = True')
    job.put()
    self.assertTrue(swarming.is_swarming_job(job.name))

    job.environment_string = 'IS_SWARMING_JOB = False'
    job.put()
    self.assertFalse(swarming.is_swarming_job(job.name))

    job.environment_string = ''
    job.put()
    self.assertFalse(swarming.is_swarming_job(job.name))

  def test_is_swarming_job_with_job_instance(self):
    """Tests that is_swarming_job avoids DB query when job is provided."""
    # Mock query to prove that passing a job instance bypasses the Datastore query.
    helpers.patch(self,
                  ['clusterfuzz._internal.datastore.data_types.Job.query'])
    job = data_types.Job(
        name='libfuzzer_chrome_asan',
        platform='LINUX',
        environment_string='IS_SWARMING_JOB = True')
    job.put()  # Ensure it's valid, though it won't be queried

    # Call with job instance
    self.assertTrue(swarming.is_swarming_job(job.name, job=job))
    self.mock.query.assert_not_called()

  def test_is_swarming_job_without_job_instance(self):
    """Tests that is_swarming_job queries the DB when job is not provided."""
    helpers.patch(self,
                  ['clusterfuzz._internal.datastore.data_types.Job.query'])
    job = data_types.Job(
        name='libfuzzer_chrome_asan',
        platform='LINUX',
        environment_string='IS_SWARMING_JOB = True')
    job.put()

    mock_query_obj = mock.Mock()
    mock_query_obj.get.return_value = job
    self.mock.query.return_value = mock_query_obj

    self.assertTrue(swarming.is_swarming_job(job.name))
    self.mock.query.assert_called_once()

  def test_is_swarming_job_ignores_feature_flag(self):
    """Tests that is_swarming_job only depends on the job, and not on whether
    swarming is enabled."""
    self.mock.FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled = False
    job = data_types.Job(
        name='libfuzzer_chrome_asan',
        platform='LINUX',
        environment_string='IS_SWARMING_JOB = True')
    job.put()
    self.assertTrue(swarming.is_swarming_job(job.name))

  def test_is_swarming_job_unmapped_platform(self):
    """Tests that is_swarming_job returns False when the job platform has no
    mapping in the swarming config."""
    job = data_types.Job(
        name='some_job_name',
        platform='UNKNOWN-PLATFORM',
        environment_string='IS_SWARMING_JOB = True')
    job.put()
    self.assertFalse(swarming.is_swarming_job(job.name))

  def test_is_swarming_job_not_found(self):
    """Tests that is_swarming_job returns False when the job doesn't exist."""
    self.assertFalse(swarming.is_swarming_job('non_existent_job'))

  def test_get_swarming_job_platform(self):
    """Tests that get_swarming_job_platform returns the platform for swarming
    jobs and None otherwise."""
    mac_job = data_types.Job(
        name='mac_arm64_swarming',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = True')
    mac_job.put()
    self.assertEqual(
        swarming.get_swarming_job_platform(mac_job.name), 'MAC_ARM64')

    non_swarming_job = data_types.Job(
        name='mac_arm64_local',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = False')
    non_swarming_job.put()
    self.assertIsNone(swarming.get_swarming_job_platform(non_swarming_job.name))

    unmapped_job = data_types.Job(
        name='unmapped_swarming',
        platform='UNKNOWN-PLATFORM',
        environment_string='IS_SWARMING_JOB = True')
    unmapped_job.put()
    self.assertIsNone(swarming.get_swarming_job_platform(unmapped_job.name))

    self.assertIsNone(swarming.get_swarming_job_platform('non_existent_job'))

  def test_get_swarming_job_platform_with_job_instance(self):
    """Tests that get_swarming_job_platform avoids DB query when job is
    provided."""
    helpers.patch(self,
                  ['clusterfuzz._internal.datastore.data_types.Job.query'])
    job = data_types.Job(
        name='mac_arm64_swarming',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = True')
    self.assertEqual(
        swarming.get_swarming_job_platform(job.name, job=job), 'MAC_ARM64')
    self.mock.query.assert_not_called()

  def test_get_supported_platforms(self):
    """Tests that get_supported_platforms returns configured platforms."""
    self.assertCountEqual(swarming.get_supported_platforms(),
                          ['LINUX', 'ANDROID_EMULATOR', 'MAC', 'MAC_ARM64'])

    with mock.patch(
        'clusterfuzz._internal.swarming.get_swarming_config') as mock_cfg:
      mock_cfg.return_value.get.return_value = {'LINUX': {}, 'MAC': None}
      self.assertEqual(swarming.get_supported_platforms(), ['LINUX'])

      mock_cfg.return_value.get.return_value = None
      self.assertEqual(swarming.get_supported_platforms(), [])

  def test_get_task_dimensions_with_env_var(self):
    """Tests that _get_task_dimensions handles SWARMING_DIMENSIONS env var."""
    environment.set_value('SWARMING_DIMENSIONS', {
        'cpu': 'x86',
        'os': 'windows'
    })
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    dimensions = swarming._get_task_dimensions(job, [])  # pylint: disable=protected-access

    expected_dimensions = [
        swarming_pb2.StringPair(key='os', value='windows'),
        swarming_pb2.StringPair(key='pool', value='pool-name'),
        swarming_pb2.StringPair(key='cpu', value='x86'),
    ]
    self.assertCountEqual(dimensions, expected_dimensions)

  def test_get_task_dimensions_job_precedence(self):
    """Tests that job swarming dimensions have more precedence than platform ones."""
    # Use 'MAC' platform which has static dimensions (key1, key2) in swarming.yaml.
    job = data_types.Job(name='mac_job', platform='MAC')
    job.put()

    # Platform dimensions for MAC are: key1: value1, key2: value2.
    # We set SWARMING_DIMENSIONS in the environment to override key1.
    environment.set_value('SWARMING_DIMENSIONS', {'key1': 'job_value1'})

    spec = swarming.create_new_task_request('fuzz', job.name,
                                            'https://download_url')
    dimensions = spec.task_slices[0].properties.dimensions

    expected_dimensions = [
        swarming_pb2.StringPair(key='os', value='Mac'),
        swarming_pb2.StringPair(key='pool', value='pool-name'),
        swarming_pb2.StringPair(key='key1', value='job_value1'),
        swarming_pb2.StringPair(key='key2', value='value2'),
    ]
    self.assertCountEqual(dimensions, expected_dimensions)

  def test_get_env_vars_with_metadata_server(self):
    """Tests that _get_env_vars uses values from the metadata server when available."""

    def metadata_get(path):
      if path == 'project/attributes/deployment-bucket':
        return 'test-bucket-from-metadata'
      return None

    self.mock.get.side_effect = metadata_get
    instance_spec = {
        "docker_image": "gcr.io/clusterfuzz-images/base:a2f4dd6-202202070654"
    }
    env = swarming._get_env_vars('project_id', instance_spec)  # pylint: disable=protected-access

    expected_env = [
        swarming_pb2.StringPair(
            key='DOCKER_IMAGE',
            value='gcr.io/clusterfuzz-images/base:a2f4dd6-202202070654'),
        swarming_pb2.StringPair(key='UWORKER', value='True'),
        swarming_pb2.StringPair(key='SWARMING_BOT', value='True'),
        swarming_pb2.StringPair(key='LOG_TO_GCP', value='True'),
        swarming_pb2.StringPair(key='IS_K8S_ENV', value='True'),
        swarming_pb2.StringPair(key='DISABLE_MOUNTS', value='True'),
        swarming_pb2.StringPair(
            key='LOGGING_CLOUD_PROJECT_ID', value='project_id'),
        swarming_pb2.StringPair(
            key='DEPLOYMENT_BUCKET', value='test-bucket-from-metadata'),
        swarming_pb2.StringPair(
            key='DOCKER_ENV_VARS',
            value=(
                '{"DOCKER_IMAGE": "gcr.io/clusterfuzz-images/base:a2f4dd6-'
                '202202070654", "UWORKER": "True", "SWARMING_BOT": "True", '
                '"LOG_TO_GCP": "True", "IS_K8S_ENV": "True", "DISABLE_MOUNTS": '
                '"True", "LOGGING_CLOUD_PROJECT_ID": "project_id", '
                '"DEPLOYMENT_BUCKET": "test-bucket-from-metadata"}')),
    ]
    self.assertEqual(env, expected_env)

  def test_get_env_vars_platform_precedence_and_deduplication(self):
    """Tests that platform-specific env vars override scheduler host/metadata
    defaults without producing duplicate keys."""
    os.environ['DEPLOYMENT_ZIP'] = 'linux-3.zip'

    def metadata_get(path):
      if path == 'project/attributes/deployment-bucket':
        return 'default-linux-bucket'
      return None

    self.mock.get.side_effect = metadata_get
    instance_spec = {
        'env': [
            {
                'key': 'DEPLOYMENT_BUCKET',
                'value': 'mac-arm64-bucket'
            },
            {
                'key': 'DEPLOYMENT_ZIP',
                'value': 'macos_arm64-3.zip'
            },
            {
                'key': 'UWORKER',
                'value': 'True'
            },
        ],
    }

    env = swarming._get_env_vars('project_id', instance_spec)  # pylint: disable=protected-access
    keys = [pair.key for pair in env]
    self.assertEqual(len(keys), len(set(keys)))

    env_by_key = {pair.key: pair.value for pair in env}
    self.assertEqual(env_by_key['DEPLOYMENT_BUCKET'], 'mac-arm64-bucket')
    self.assertEqual(env_by_key['DEPLOYMENT_ZIP'], 'macos_arm64-3.zip')
    self.assertEqual(env_by_key['UWORKER'], 'True')
    self.assertIn('"DEPLOYMENT_ZIP": "macos_arm64-3.zip"',
                  env_by_key['DOCKER_ENV_VARS'])
    self.assertIn('"DEPLOYMENT_BUCKET": "mac-arm64-bucket"',
                  env_by_key['DOCKER_ENV_VARS'])

  def test_get_spec_from_config_for_mac_arm64(self):
    """Tests that create_new_task_request maps MAC_ARM64 to os:Mac, cpu:arm,
    and preserves macos_arm64-3.zip over Linux scheduler defaults."""
    os.environ['DEPLOYMENT_ZIP'] = 'linux-3.zip'
    job = data_types.Job(
        name='libfuzzer_chrome_asan_mac_arm64',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = True')
    job.put()

    spec = swarming.create_new_task_request('fuzz', job.name,
                                            'https://download_url')
    self.assertIsNotNone(spec)
    self.assertEqual(spec.priority, 1 + swarming.FUZZ_PRIORITY_PENALTY)
    self.assertEqual(spec.tags, ['spec_name:clusterfuzz.mac_arm64:fuzz'])

    props = spec.task_slices[0].properties
    self.assertCountEqual(
        props.dimensions,
        [
            swarming_pb2.StringPair(key='os', value='Mac'),
            swarming_pb2.StringPair(key='pool', value='pool-name'),
            swarming_pb2.StringPair(key='gce', value='0'),
            swarming_pb2.StringPair(key='cpu', value='arm'),
        ],
    )
    env_by_key = {pair.key: pair.value for pair in props.env}
    self.assertEqual(env_by_key['DEPLOYMENT_ZIP'], 'macos_arm64-3.zip')
    self.assertEqual(env_by_key['DEPLOYMENT_BUCKET'],
                     'mac-arm64-deployment-bucket')

  def test_create_new_task_request_execution_timeout_by_command(self):
    """Sets execution_timeout_secs per command and preserves fuzz_task_duration."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    job.put()

    regression_spec = swarming.create_new_task_request('regression', job.name,
                                                       'https://download_url')
    analyze_spec = swarming.create_new_task_request('analyze', job.name,
                                                    'https://download_url')
    minimize_spec = swarming.create_new_task_request('minimize', job.name,
                                                     'https://download_url')
    fuzz_spec = swarming.create_new_task_request('fuzz', job.name,
                                                 'https://download_url')

    self.assertEqual(
        86400, regression_spec.task_slices[0].properties.execution_timeout_secs)
    self.assertEqual(
        21600, analyze_spec.task_slices[0].properties.execution_timeout_secs)
    self.assertEqual(
        21600, minimize_spec.task_slices[0].properties.execution_timeout_secs)
    self.assertEqual(12345,
                     fuzz_spec.task_slices[0].properties.execution_timeout_secs)

  def test_create_new_task_request_caps_execution_timeout_at_platform_limit(
      self):
    """Caps non-fuzz execution_timeout_secs at instance_spec limit when lower."""
    job = data_types.Job(name='libfuzzer_chrome_asan', platform='LINUX')
    job.put()

    config = swarming.get_swarming_config()
    instance_spec = dict(swarming._get_instance_spec(config, job))  # pylint: disable=protected-access
    instance_spec['execution_timeout_secs'] = 10000

    with mock.patch(
        'clusterfuzz._internal.swarming._get_instance_spec',
        return_value=instance_spec):
      regression_spec = swarming.create_new_task_request(
          'regression', job.name, 'https://download_url')
      minimize_spec = swarming.create_new_task_request('minimize', job.name,
                                                       'https://download_url')
      fuzz_spec = swarming.create_new_task_request('fuzz', job.name,
                                                   'https://download_url')

    self.assertEqual(
        10000, regression_spec.task_slices[0].properties.execution_timeout_secs)
    self.assertEqual(
        10000, minimize_spec.task_slices[0].properties.execution_timeout_secs)
    self.assertEqual(12345,
                     fuzz_spec.task_slices[0].properties.execution_timeout_secs)
