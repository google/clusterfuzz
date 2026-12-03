# Copyright 2024 Google LLC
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
"""Tests for schedule_fuzz.py"""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from clusterfuzz._internal.base import tasks as base_tasks
from clusterfuzz._internal.cron import schedule_fuzz
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import test_utils

# pylint: disable=protected-access


@test_utils.with_cloud_emulators('datastore')
class OssfuzzFuzzTaskScheduler(unittest.TestCase):
  """Tests for OssfuzzFuzzTaskScheduler."""

  def setUp(self):
    self.maxDiff = None

  def test_get_fuzz_tasks(self):
    """"Tests that get_fuzz_tasks uses weights as intended."""
    # A lot of set up.
    job_name = 'myjob'
    project_name = 'myproject'
    dead_job = data_types.Job(
        name='dead_job',
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
    )
    dead_job.put()
    job = data_types.Job(
        name=job_name,
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
    )
    job.put()

    dead_project_job = data_types.Job(
        name='dead_project_job',
        environment_string='PROJECT_NAME = dead_project',
        platform='LINUX',
    )
    dead_project_job.put()

    dead_job = data_types.FuzzerJob(
        job='dead_job', weight=0.0, platform='LINUX', fuzzer='libFuzzer')
    dead_job.put()
    job = data_types.FuzzerJob(
        job=job_name, platform='LINUX', fuzzer='libFuzzer')
    job.put()
    dead_project_job = data_types.FuzzerJob(
        job='dead_project_job', platform='LINUX', fuzzer='libFuzzer')
    dead_project_job.put()
    data_types.OssFuzzProject(name=project_name).put()
    data_types.OssFuzzProject(name='dead_project', cpu_weight=0.0).put()

    num_tasks = 5
    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    tasks = provider.get_fuzz_tasks(num_tasks)
    comparable_results = []
    for task in tasks:
      comparable_results.append((task.command, task.argument, task.job))

    expected_results = [('fuzz', 'libFuzzer', 'myjob')] * 5
    self.assertListEqual(comparable_results, expected_results)

  def test_os_version_precedence_project_over_job(self):
    """Tests that project version is prioritized over job version."""
    job_name = 'myjob'
    project_name = 'myproject'
    data_types.Job(
        name='dead_job',
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
    ).put()
    data_types.Job(
        name=job_name,
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
        base_os_version='job-version',
    ).put()
    data_types.Job(
        name='dead_project_job',
        environment_string='PROJECT_NAME = dead_project',
        platform='LINUX',
    ).put()

    data_types.FuzzerJob(
        job='dead_job', weight=0.0, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job=job_name, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job='dead_project_job', platform='LINUX', fuzzer='libFuzzer').put()

    data_types.OssFuzzProject(
        name=project_name, base_os_version='project-version').put()
    data_types.OssFuzzProject(name='dead_project', cpu_weight=0.0).put()

    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    tasks = provider.get_fuzz_tasks(num_tasks=1)
    self.assertEqual(len(tasks), 1)
    task = tasks[0]

    self.assertEqual(task.job, job_name)
    self.assertEqual(task.extra_info.get('base_os_version'), 'project-version')

  def test_os_version_fallback_to_job(self):
    """Tests that job version is used as a fallback."""
    job_name = 'myjob'
    project_name = 'myproject'
    data_types.Job(
        name='dead_job',
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
    ).put()
    data_types.Job(
        name=job_name,
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
        base_os_version='job-version',
    ).put()
    data_types.Job(
        name='dead_project_job',
        environment_string='PROJECT_NAME = dead_project',
        platform='LINUX',
    ).put()

    data_types.FuzzerJob(
        job='dead_job', weight=0.0, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job=job_name, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job='dead_project_job', platform='LINUX', fuzzer='libFuzzer').put()

    data_types.OssFuzzProject(name=project_name).put()
    data_types.OssFuzzProject(name='dead_project', cpu_weight=0.0).put()

    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    tasks = provider.get_fuzz_tasks(num_tasks=1)
    self.assertEqual(len(tasks), 1)
    task = tasks[0]

    self.assertEqual(task.job, job_name)
    self.assertEqual(task.extra_info.get('base_os_version'), 'job-version')

  def test_os_version_no_version(self):
    """Tests that no os version is set when neither project nor job has one."""
    job_name = 'myjob'
    project_name = 'myproject'
    data_types.Job(
        name='dead_job',
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
    ).put()
    data_types.Job(
        name=job_name,
        environment_string=f'PROJECT_NAME = {project_name}',
        platform='LINUX',
        base_os_version=None,
    ).put()
    data_types.Job(
        name='dead_project_job',
        environment_string='PROJECT_NAME = dead_project',
        platform='LINUX',
    ).put()

    data_types.FuzzerJob(
        job='dead_job', weight=0.0, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job=job_name, platform='LINUX', fuzzer='libFuzzer').put()
    data_types.FuzzerJob(
        job='dead_project_job', platform='LINUX', fuzzer='libFuzzer').put()

    data_types.OssFuzzProject(name=project_name).put()
    data_types.OssFuzzProject(name='dead_project', cpu_weight=0.0).put()

    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    tasks = provider.get_fuzz_tasks(num_tasks=1)
    self.assertEqual(len(tasks), 1)
    task = tasks[0]

    self.assertEqual(task.job, job_name)
    self.assertIsNone(task.extra_info.get('base_os_version'))


@test_utils.with_cloud_emulators('datastore')
class ChromeFuzzTaskSchedulerTest(unittest.TestCase):
  """Tests for ChromeFuzzTaskScheduler."""

  def setUp(self):
    self.maxDiff = None
    self.job_name = 'myjob'

  def _setup_chrome_entities(self, job_os_version=None):
    """Set up entities for Chrome tests."""
    data_types.Job(
        name=self.job_name,
        project='chrome',
        platform='LINUX',
        base_os_version=job_os_version).put()
    data_types.FuzzerJob(
        job=self.job_name, platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()

  def _run_and_get_task(self):
    """Runs the scheduler and returns the single task created."""
    jobs = list(data_types.Job.query())
    provider = schedule_fuzz.ChromeFuzzTaskProvider(jobs)
    tasks = provider.get_fuzz_tasks(num_tasks=1)
    self.assertEqual(len(tasks), 1)
    return tasks[0]

  def test_os_version_from_job(self):
    """Tests that the os version is correctly read from the job."""
    self._setup_chrome_entities(job_os_version='job-version')
    task = self._run_and_get_task()
    self.assertEqual(task.extra_info.get('base_os_version'), 'job-version')

  def test_os_version_job_without_version(self):
    """Tests that no os version is set when the job has none."""
    self._setup_chrome_entities()
    task = self._run_and_get_task()
    self.assertIsNone(task.extra_info.get('base_os_version'))


class GetQueueSizeTest(unittest.TestCase):
  """Tests for get_queue_size."""

  def setUp(self):
    patcher = mock.patch('google.cloud.monitoring_v3.MetricServiceClient')
    self.mock_monitoring = patcher.start()
    self.addCleanup(patcher.stop)

  def test_filters_by_project(self):
    """Tests that the query only matches subscriptions in the given project,
    since the metrics scope can include other projects."""
    mock_point = mock.Mock()
    mock_point.value.int64_value = 42
    mock_series = mock.Mock()
    mock_series.points = [mock_point]
    mock_client = self.mock_monitoring.return_value
    mock_client.list_time_series.return_value = [mock_series]

    size = schedule_fuzz.get_queue_size(
        mock.Mock(),
        'test-project',
        'preprocess-swarming',
        __memoize_force__=True)

    self.assertEqual(size, 42)
    request = mock_client.list_time_series.call_args[1]['request']
    self.assertEqual(request['name'], 'projects/test-project')
    self.assertIn('resource.labels.project_id="test-project"',
                  request['filter'])
    self.assertIn('resource.labels.subscription_id="preprocess-swarming"',
                  request['filter'])

  def test_escapes_filter_special_characters(self):
    """Tests quotes, backslashes, and control chars are escaped safely."""
    mock_client = self.mock_monitoring.return_value
    mock_client.list_time_series.return_value = []

    schedule_fuzz.get_queue_size(
        mock.Mock(),
        'proj"a\\b',
        'sub" OR metric.type="evil\\x\n\x00',
        __memoize_force__=True)

    request = mock_client.list_time_series.call_args[1]['request']
    self.assertIn(r'resource.labels.project_id="proj\"a\\b"', request['filter'])
    self.assertIn(
        r'resource.labels.subscription_id="sub\" OR metric.type=\"evil\\x\n\u0000"',
        request['filter'])


@test_utils.with_cloud_emulators('datastore')
class ScheduleChromeFuzzTasksSwarmingTest(unittest.TestCase):
  """Tests for per-platform Swarming queue routing in schedule_fuzz."""

  def setUp(self):
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()
    data_types.Job(
        name='linux_batch_job', project='chromium', platform='LINUX').put()
    data_types.Job(
        name='mac_legacy_intel_job', project='chromium', platform='MAC').put()
    data_types.Job(
        name='android_emu_swarming_job',
        project='chromium',
        platform='ANDROID_EMULATOR',
        environment_string='IS_SWARMING_JOB = True').put()
    data_types.Job(
        name='mac_arm64_swarming_job',
        project='chromium',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = True').put()

    for job_name, platform in [
        ('linux_batch_job', 'LINUX'),
        ('mac_legacy_intel_job', 'MAC'),
        ('android_emu_swarming_job', 'ANDROID_EMULATOR'),
        ('mac_arm64_swarming_job', 'MAC_ARM64'),
    ]:
      data_types.FuzzerJob(
          job=job_name, platform=platform, fuzzer='libFuzzer',
          weight=1.0).put()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_schedules_swarming_jobs_into_isolated_platform_queues(
      self, unused_mock_creds, unused_mock_queue_size, mock_bulk_add):
    """Tests that MAC_ARM64 fuzz tasks publish to preprocess-swarming-mac-arm64
    while ANDROID_EMULATOR fuzz tasks publish to preprocess-swarming, and legacy
    MAC jobs are untouched."""
    schedule_fuzz.schedule_chrome_fuzz_tasks()

    jobs_by_queue = {}
    for call in mock_bulk_add.call_args_list:
      scheduled_tasks = call.args[0]
      queue_name = call.kwargs['queue']
      jobs_by_queue[queue_name] = {task.job for task in scheduled_tasks}

    self.assertEqual(jobs_by_queue['preprocess'], {'linux_batch_job'})
    self.assertEqual(jobs_by_queue['preprocess-swarming'],
                     {'android_emu_swarming_job'})
    self.assertEqual(jobs_by_queue['preprocess-swarming-mac-arm64'],
                     {'mac_arm64_swarming_job'})

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_mac_arm64_zero_flag_halts_only_mac_arm64_scheduling(
      self, unused_mock_creds, unused_mock_queue_size, mock_bulk_add):
    """Tests that setting swarming_preprocess_queue_size_limit_mac_arm64=0
    stops MAC_ARM64 fuzz scheduling without impacting preprocess-swarming."""
    data_types.FeatureFlag(
        id='swarming_preprocess_queue_size_limit_mac_arm64',
        enabled=True,
        value=0.0).put()

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    scheduled_queues = {
        call.kwargs['queue'] for call in mock_bulk_add.call_args_list
    }
    self.assertIn('preprocess', scheduled_queues)
    self.assertIn('preprocess-swarming', scheduled_queues)
    self.assertNotIn('preprocess-swarming-mac-arm64', scheduled_queues)

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_skips_empty_swarming_queue(self, unused_mock_creds, mock_queue_size,
                                      mock_bulk_add):
    """Tests that queues with no configured Swarming jobs are skipped without
    calling get_queue_size or bulk_add_tasks."""
    mac_arm64_job = data_types.Job.query(
        data_types.Job.name == 'mac_arm64_swarming_job').get()
    mac_arm64_job.key.delete()

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_queues = {call.args[2] for call in mock_queue_size.call_args_list}
    scheduled_queues = {
        call.kwargs['queue'] for call in mock_bulk_add.call_args_list
    }
    self.assertEqual(queried_queues, {'preprocess', 'preprocess-swarming'})
    self.assertEqual(scheduled_queues, {'preprocess', 'preprocess-swarming'})

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  @mock.patch(
      'clusterfuzz._internal.swarming.get_supported_platforms', return_value=[])
  def test_empty_supported_platforms_skips_swarming_scheduling(
      self, unused_mock_platforms, unused_mock_creds, mock_queue_size,
      mock_bulk_add):
    """Tests that an empty supported-platform list avoids Job.platform.IN([])
    and skips all Swarming queues."""
    schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_queues = {call.args[2] for call in mock_queue_size.call_args_list}
    scheduled_queues = {
        call.kwargs['queue'] for call in mock_bulk_add.call_args_list
    }
    self.assertEqual(queried_queues, {'preprocess'})
    self.assertEqual(scheduled_queues, {'preprocess'})


@test_utils.with_cloud_emulators('datastore')
class ScheduleFuzzOsSubscriptionResolutionTest(unittest.TestCase):
  """Tests OS-versioned preprocess subscription resolution in schedule_fuzz."""

  def setUp(self):
    self.maxDiff = None
    self._config_tempdir = tempfile.TemporaryDirectory()
    self.addCleanup(self._config_tempdir.cleanup)
    test_config_dir = os.path.join(environment.get_root_directory(), 'configs',
                                   'test')
    shutil.copytree(
        test_config_dir, self._config_tempdir.name, dirs_exist_ok=True)
    os.makedirs(
        os.path.join(self._config_tempdir.name, 'pubsub'), exist_ok=True)
    with open(
        os.path.join(self._config_tempdir.name, 'pubsub', 'queues.yaml'),
        'w',
        encoding='utf-8') as handle:
      handle.write('resources:\n'
                   '  - name: preprocess\n'
                   '    type: queue.jinja\n'
                   '    properties:\n'
                   '      supported_os_versions:\n'
                   '        - ubuntu-24-04\n'
                   '  - name: preprocess-swarming\n'
                   '    type: queue.jinja\n')
    env_patcher = mock.patch.dict(os.environ, {
        'CONFIG_DIR_OVERRIDE': self._config_tempdir.name,
        'BASE_OS_VERSION': '',
    })
    env_patcher.start()
    self.addCleanup(env_patcher.stop)

    data_types.FeatureFlag(
        id='preprocess_queue_size_limit', enabled=True, value=100.0).put()
    base_tasks._load_configured_os_versions.cache_clear()
    self.addCleanup(base_tasks._load_configured_os_versions.cache_clear)

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  @mock.patch('clusterfuzz._internal.base.utils.is_oss_fuzz', return_value=True)
  def test_oss_fuzz_all_u24_queries_only_u24_subscription_and_ignores_dead_u20(
      self, unused_mock_oss_fuzz, unused_mock_creds, mock_queue_size,
      mock_bulk_add):
    """Tests that 100% U24 OSS-Fuzz ignores legacy preprocess even when huge."""
    data_types.OssFuzzProject(
        name='active_u24', cpu_weight=1.0,
        base_os_version='ubuntu-24-04').put()
    data_types.OssFuzzProject(
        name='dead_u20', cpu_weight=0.0, base_os_version=None).put()
    data_types.Job(
        name='u24_job',
        environment_string='PROJECT_NAME = active_u24',
        platform='LINUX').put()
    data_types.Job(
        name='dead_u20_job',
        environment_string='PROJECT_NAME = dead_u20',
        platform='LINUX').put()
    data_types.FuzzerJob(
        job='u24_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()
    data_types.FuzzerJob(
        job='dead_u20_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()

    sizes = {'preprocess': 999999, 'preprocess-ubuntu-24-04': 30}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess-ubuntu-24-04'])
    mock_bulk_add.assert_called_once()
    self.assertEqual(mock_bulk_add.call_args.kwargs['queue'], 'preprocess')
    self.assertEqual(len(mock_bulk_add.call_args.args[0]), 70)

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  @mock.patch('clusterfuzz._internal.base.utils.is_oss_fuzz', return_value=True)
  def test_oss_fuzz_stops_scheduling_when_u24_subscription_is_full(
      self, unused_mock_oss_fuzz, unused_mock_creds, mock_queue_size,
      mock_bulk_add):
    """Tests that full preprocess-ubuntu-24-04 halts scheduling even if legacy is 0."""
    data_types.OssFuzzProject(
        name='active_u24', cpu_weight=1.0,
        base_os_version='ubuntu-24-04').put()
    data_types.Job(
        name='u24_job',
        environment_string='PROJECT_NAME = active_u24',
        platform='LINUX').put()
    data_types.FuzzerJob(
        job='u24_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()

    sizes = {'preprocess': 0, 'preprocess-ubuntu-24-04': 120}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess-ubuntu-24-04'])
    mock_bulk_add.assert_not_called()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_chrome_mixed_u20_and_u24_uses_max_across_active_subscriptions(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests mixed U20+U24 Chrome uses max size without double-counting."""
    data_types.Job(
        name='chrome_u20_job', project='chromium', platform='LINUX').put()
    data_types.Job(
        name='chrome_u24_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.FuzzerJob(
        job='chrome_u20_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()
    data_types.FuzzerJob(
        job='chrome_u24_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()

    sizes = {'preprocess': 40, 'preprocess-ubuntu-24-04': 25}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess', 'preprocess-ubuntu-24-04'])
    mock_bulk_add.assert_called_once()
    self.assertEqual(mock_bulk_add.call_args.kwargs['queue'], 'preprocess')
    self.assertEqual(len(mock_bulk_add.call_args.args[0]), 60)

    mock_queue_size.reset_mock()
    mock_bulk_add.reset_mock()
    sizes = {'preprocess': 10, 'preprocess-ubuntu-24-04': 85}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    self.assertEqual(len(mock_bulk_add.call_args.args[0]), 15)

    mock_queue_size.reset_mock()
    mock_bulk_add.reset_mock()
    sizes = {'preprocess': 10, 'preprocess-ubuntu-24-04': 120}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    mock_bulk_add.assert_not_called()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_chrome_all_u24_queries_only_u24_and_swarming_stays_unsuffixed(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests 100% U24 Chrome jobs query only preprocess-ubuntu-24-04 while
    Swarming jobs still query unsuffixed preprocess-swarming."""
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()
    data_types.Job(
        name='chrome_u24_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.Job(
        name='swarming_u24_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04',
        environment_string='IS_SWARMING_JOB = True').put()
    data_types.FuzzerJob(
        job='chrome_u24_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()
    data_types.FuzzerJob(
        job='swarming_u24_job',
        platform='LINUX',
        fuzzer='libFuzzer',
        weight=1.0).put()

    sizes = {
        'preprocess': 999999,
        'preprocess-ubuntu-24-04': 20,
        'preprocess-swarming': 3,
    }
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs,
                     ['preprocess-ubuntu-24-04', 'preprocess-swarming'])
    scheduled = {
        call.kwargs['queue']: len(call.args[0])
        for call in mock_bulk_add.call_args_list
    }
    self.assertEqual(scheduled, {'preprocess': 80, 'preprocess-swarming': 7})

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_dev_config_without_supported_os_versions_falls_back_to_unsuffixed(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests configs without supported_os_versions query unsuffixed queue."""
    data_types.Job(
        name='u24_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.FuzzerJob(
        job='u24_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()

    with tempfile.TemporaryDirectory() as dev_cfg:
      os.makedirs(os.path.join(dev_cfg, 'pubsub'))
      with open(
          os.path.join(dev_cfg, 'pubsub', 'queues.yaml'), 'w',
          encoding='utf-8') as handle:
        handle.write('resources:\n'
                     '  - name: preprocess\n'
                     '    type: queue.jinja\n')

      with mock.patch.dict(os.environ, {'CONFIG_DIR_OVERRIDE': dev_cfg}):
        schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess'])
    mock_bulk_add.assert_called_once()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_cron_container_base_os_env_never_leaks_into_subscription_resolution(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests cron pod BASE_OS_VERSION does not affect U20 or empty candidates."""
    data_types.Job(
        name='legacy_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-20-04').put()
    data_types.FuzzerJob(
        job='legacy_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()

    with mock.patch.dict(os.environ, {'BASE_OS_VERSION': 'ubuntu-24-04'}):
      schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess'])
    mock_bulk_add.assert_called_once()

    mock_queue_size.reset_mock()
    mock_bulk_add.reset_mock()
    for entity in data_types.FuzzerJob.query():
      entity.weight = 0.0
      entity.put()

    with mock.patch.dict(os.environ, {'BASE_OS_VERSION': 'ubuntu-24-04'}):
      schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess'])
    mock_bulk_add.assert_not_called()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_target_size_zero_short_circuits_datastore_and_monitoring(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests target_size <= 0 skips provider Datastore load and Monitoring."""
    data_types.FeatureFlag(
        id='preprocess_queue_size_limit', enabled=True, value=0.0).put()

    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    with mock.patch.object(provider, '_load_candidates') as mock_load:
      schedule_fuzz._fill_queue(schedule_fuzz.PREPROCESS_QUEUE, provider)

    mock_load.assert_not_called()
    mock_queue_size.assert_not_called()
    mock_bulk_add.assert_not_called()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_oss_fuzz_provider_loads_datastore_candidates_only_once(
      self, unused_mock_creds, unused_mock_queue_size, mock_bulk_add):
    """Tests OssfuzzFuzzTaskProvider caches candidates across capacity and fill."""
    data_types.OssFuzzProject(
        name='proj', cpu_weight=1.0, base_os_version='ubuntu-24-04').put()
    data_types.Job(
        name='proj_job',
        environment_string='PROJECT_NAME = proj',
        platform='LINUX').put()
    data_types.FuzzerJob(
        job='proj_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()

    provider = schedule_fuzz.OssfuzzFuzzTaskProvider()
    with mock.patch.object(
        provider, '_load_candidates',
        wraps=provider._load_candidates) as mock_load:
      schedule_fuzz._fill_queue(schedule_fuzz.PREPROCESS_QUEUE, provider)

    mock_load.assert_called_once()
    mock_bulk_add.assert_called_once()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  @mock.patch('clusterfuzz._internal.base.utils.is_oss_fuzz', return_value=True)
  def test_oss_fuzz_handles_unknown_project_orphaned_job_and_bad_weights(
      self, unused_mock_oss_fuzz, unused_mock_creds, mock_queue_size,
      mock_bulk_add):
    """Tests OSS-Fuzz ignores unknown projects, orphaned FuzzerJobs, and bad weights."""
    data_types.OssFuzzProject(
        name='valid_u24', cpu_weight=1.0, base_os_version='ubuntu-24-04').put()
    data_types.OssFuzzProject(
        name='null_weight', cpu_weight=None, base_os_version=None).put()
    data_types.OssFuzzProject(
        name='neg_weight', cpu_weight=-2.0, base_os_version=None).put()
    data_types.Job(
        name='valid_u24_job',
        environment_string='PROJECT_NAME = valid_u24',
        platform='LINUX').put()
    data_types.Job(
        name='unregistered_project_job',
        environment_string='PROJECT_NAME = unknown_proj',
        platform='LINUX').put()
    data_types.Job(
        name='null_weight_job',
        environment_string='PROJECT_NAME = null_weight',
        platform='LINUX').put()
    data_types.FuzzerJob(
        job='valid_u24_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()
    data_types.FuzzerJob(
        job='unregistered_project_job',
        platform='LINUX',
        fuzzer='libFuzzer',
        weight=1.0).put()
    data_types.FuzzerJob(
        job='null_weight_job',
        platform='LINUX',
        fuzzer='libFuzzer',
        weight=-5.0).put()
    data_types.FuzzerJob(
        job='deleted_job_orphan',
        platform='LINUX',
        fuzzer='libFuzzer',
        weight=1.0).put()

    sizes = {'preprocess': 999999, 'preprocess-ubuntu-24-04': 20}
    mock_queue_size.side_effect = lambda _creds, _proj, sub: sizes[sub]

    schedule_fuzz.schedule_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess-ubuntu-24-04'])
    mock_bulk_add.assert_called_once()
    scheduled_jobs = {task.job for task in mock_bulk_add.call_args.args[0]}
    self.assertEqual(scheduled_jobs, {'valid_u24_job'})

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch(
      'clusterfuzz._internal.cron.schedule_fuzz.get_queue_size', return_value=0)
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_zero_and_negative_weight_candidates_do_not_crash_random_choices(
      self, unused_mock_creds, unused_mock_queue_size, mock_bulk_add):
    """Tests zero and negative weights skip or filter cleanly without ValueError."""
    data_types.Job(
        name='zero_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.Job(name='neg_job', project='chromium', platform='LINUX').put()
    data_types.FuzzerJob(
        job='zero_job', platform='LINUX', fuzzer='libFuzzer', weight=0.0).put()
    data_types.FuzzerJob(
        job='neg_job', platform='LINUX', fuzzer='libFuzzer', weight=-1.0).put()

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    mock_bulk_add.assert_not_called()

    data_types.Job(
        name='pos_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.FuzzerJob(
        job='pos_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()

    schedule_fuzz.schedule_chrome_fuzz_tasks()

    mock_bulk_add.assert_called_once()
    scheduled_jobs = {task.job for task in mock_bulk_add.call_args.args[0]}
    self.assertEqual(scheduled_jobs, {'pos_job'})

  @mock.patch('google.cloud.monitoring_v3.MetricServiceClient')
  def test_get_queue_size_memoize_separates_distinct_subscriptions(
      self, mock_client_cls):
    """Tests get_queue_size memoize keys separate distinct subscriptions."""
    mock_client = mock_client_cls.return_value
    responses = {
        'preprocess': 42,
        'preprocess-ubuntu-24-04': 7,
    }

    def fake_list_time_series(request):
      query_filter = request['filter']
      for sub_id, val in responses.items():
        if f'resource.labels.subscription_id="{sub_id}"' in query_filter:
          point = mock.Mock()
          point.value.int64_value = val
          series = mock.Mock()
          series.points = [point]
          return [series]
      return []

    mock_client.list_time_series.side_effect = fake_list_time_series
    creds = mock.Mock()
    project_id = f'memoize-project-{id(self)}'

    self.assertEqual(
        schedule_fuzz.get_queue_size(creds, project_id, 'preprocess'), 42)
    self.assertEqual(
        schedule_fuzz.get_queue_size(creds, project_id,
                                     'preprocess-ubuntu-24-04'), 7)
    self.assertEqual(
        schedule_fuzz.get_queue_size(creds, project_id, 'preprocess'), 42)
    self.assertEqual(mock_client.list_time_series.call_count, 2)

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  @mock.patch('clusterfuzz._internal.base.utils.is_oss_fuzz', return_value=True)
  def test_missing_queues_yaml_fails_closed_and_ignores_untrusted_os(
      self, unused_mock_oss_fuzz, unused_mock_creds, mock_queue_size,
      mock_bulk_add):
    """Tests missing queues.yaml fails closed to unsuffixed subscription."""
    data_types.OssFuzzProject(
        name='u24_proj', cpu_weight=1.0, base_os_version='ubuntu-24-04').put()
    data_types.OssFuzzProject(
        name='malformed_proj',
        cpu_weight=1.0,
        base_os_version='bad" OR true\\x').put()
    data_types.Job(
        name='u24_job',
        environment_string='PROJECT_NAME = u24_proj',
        platform='LINUX').put()
    data_types.Job(
        name='malformed_job',
        environment_string='PROJECT_NAME = malformed_proj',
        platform='LINUX').put()
    data_types.FuzzerJob(
        job='u24_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()
    data_types.FuzzerJob(
        job='malformed_job', platform='LINUX', fuzzer='libFuzzer',
        weight=1.0).put()

    mock_queue_size.return_value = 100

    with tempfile.TemporaryDirectory() as missing_cfg_dir:
      with mock.patch.dict(os.environ,
                           {'CONFIG_DIR_OVERRIDE': missing_cfg_dir}):
        schedule_fuzz.schedule_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess'])
    mock_bulk_add.assert_not_called()

  @mock.patch('clusterfuzz._internal.base.tasks.bulk_add_tasks')
  @mock.patch('clusterfuzz._internal.cron.schedule_fuzz.get_queue_size')
  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
      return_value=(mock.Mock(), 'test-project'))
  def test_unset_config_dir_fails_closed_to_unsuffixed_subscription(
      self, unused_mock_creds, mock_queue_size, mock_bulk_add):
    """Tests unset ROOT_DIR and CONFIG_DIR_OVERRIDE fail closed to preprocess."""
    data_types.Job(
        name='u24_job',
        project='chromium',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()
    data_types.FuzzerJob(
        job='u24_job', platform='LINUX', fuzzer='libFuzzer', weight=1.0).put()
    mock_queue_size.return_value = 100

    with mock.patch.dict(
        os.environ, {
            'CONFIG_DIR_OVERRIDE': '',
            'ROOT_DIR': '',
            'GAE_ENV': '',
            'SERVER_SOFTWARE': '',
        }):
      schedule_fuzz.schedule_chrome_fuzz_tasks()

    queried_subs = [call.args[2] for call in mock_queue_size.call_args_list]
    self.assertEqual(queried_subs, ['preprocess'])
    mock_bulk_add.assert_not_called()
