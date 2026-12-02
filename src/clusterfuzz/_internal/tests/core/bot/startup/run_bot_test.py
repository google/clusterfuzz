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
"""run_bot tests."""
# pylint: disable=protected-access
import os
import unittest
from unittest import mock

from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.base import tasks as taskslib
from clusterfuzz._internal.base.tasks import pub_sub_task_queue
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import monitor
from clusterfuzz._internal.metrics import monitoring_metrics
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from python.bot.startup import run_bot


class MonitorTest(unittest.TestCase):
  """Test _Monitor."""

  def setUp(self):
    self.time = helpers.MockTime()
    monitor.metrics_store().reset_for_testing()

  def test_succeed(self):
    """Test succeed."""
    task = mock.Mock()
    task.command = 'task'
    task.job = 'job'

    with run_bot._Monitor(task, time_module=self.time):
      self.time.advance(5)

    self.assertEqual(
        1, monitoring_metrics.TASK_COUNT.get({
            'task': 'task',
            'job': 'job'
        }))

  def test_empty(self):
    """Test empty."""
    task = mock.Mock()
    task.command = None
    task.job = None

    with run_bot._Monitor(task, time_module=self.time):
      self.time.advance(5)

    self.assertEqual(1,
                     monitoring_metrics.TASK_COUNT.get({
                         'task': '',
                         'job': ''
                     }))

  def test_exception(self):
    """Test raising exception."""
    task = mock.Mock()
    task.command = 'task'
    task.job = 'job'

    with self.assertRaises(Exception):
      with run_bot._Monitor(task, time_module=self.time):
        self.time.advance(5)
        raise RuntimeError('test')

    self.assertEqual(
        1, monitoring_metrics.TASK_COUNT.get({
            'task': 'task',
            'job': 'job'
        }))


class TaskLoopTest(unittest.TestCase):
  """Test task_loop."""

  def _setup_metric_mocks(self):
    """Mock out system queries used to populate tracking metric labels."""
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.update_task.get_local_source_revision',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.base.utils.get_clusterfuzz_release',
        'platform.release',
    ])
    self.mock.get_local_source_revision.return_value = 'test-revision'
    self.mock.platform.return_value = 'test-os'
    self.mock.release.return_value = 'test-version'
    self.mock.get_clusterfuzz_release.return_value = 'test-release'

  def setUp(self):
    helpers.patch_environ(self)
    self._setup_metric_mocks()
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.get_task',
        'clusterfuzz._internal.bot.tasks.commands.process_command',
        'clusterfuzz._internal.bot.tasks.update_task.run',
        'python.bot.startup.run_bot.update_task_enabled',
    ])
    self.mock.update_task_enabled.return_value = True

    monitor.metrics_store().reset_for_testing()

    self.task = mock.MagicMock()
    self.task.payload.return_value = 'payload'
    self.mock.get_task.return_value = self.task
    self.task.lease.__enter__ = mock.Mock(return_value=None)
    self.task.lease.__exit = mock.Mock(return_value=False)

    os.environ['FAIL_WAIT'] = '1'

  def test_exception(self):
    """Test that exceptions are properly reported."""
    self.mock.process_command.side_effect = Exception('text')
    exception, clean_exit, payload = run_bot.task_loop()
    self.assertIn('Exception: text', exception)
    self.assertFalse(clean_exit)
    self.assertEqual('payload', payload)
    self.assertEqual(
        1,
        monitoring_metrics.BOT_COUNT.get({
            'revision': 'test-revision',
            'os_type': 'test-os',
            'os_version': 'test-version',
            'release': 'test-release',
        }))

  def test_max_executions(self):
    """Test that the loop breaks after MAX_TASK_EXECUTIONS iterations."""
    from clusterfuzz._internal.system import environment
    environment._initial_environment = None
    os.environ['MAX_TASK_EXECUTIONS'] = '3'

    _, clean_exit, payload = run_bot.task_loop()

    self.assertEqual(3, self.mock.process_command.call_count)
    self.assertTrue(clean_exit)
    self.assertEqual('payload', payload)
    self.assertEqual(
        1,
        monitoring_metrics.BOT_COUNT.get({
            'revision': 'test-revision',
            'os_type': 'test-os',
            'os_version': 'test-version',
            'release': 'test-release',
        }))

  @mock.patch('clusterfuzz._internal.metrics.logs.log_fatal_and_exit')
  def test_max_executions_invalid(self, mock_log_fatal_and_exit):
    """Test that an invalid MAX_TASK_EXECUTIONS logs a fatal error and exits."""
    from clusterfuzz._internal.system import environment
    environment._initial_environment = None
    os.environ['MAX_TASK_EXECUTIONS'] = 'invalid'
    mock_log_fatal_and_exit.side_effect = SystemExit

    with self.assertRaises(SystemExit):
      run_bot.task_loop()

    mock_log_fatal_and_exit.assert_any_call(
        'Invalid value for MAX_TASK_EXECUTIONS: invalid')
    self.assertEqual(0, self.mock.process_command.call_count)

  @mock.patch('time.sleep')
  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.uworker_bot_main')
  @mock.patch('clusterfuzz._internal.system.environment.is_uworker')
  def test_uworker_clean_exit_skips_fail_wait(
      self, mock_is_uworker, mock_uworker_bot_main, mock_sleep):
    """Tests that a clean uworker exit (code 0) breaks without sleeping
    FAIL_WAIT."""
    mock_is_uworker.return_value = True
    mock_uworker_bot_main.return_value = 0

    _, clean_exit, payload = run_bot.task_loop()

    self.assertTrue(clean_exit)
    self.assertIsNone(payload)
    mock_uworker_bot_main.assert_called_once()
    mock_sleep.assert_not_called()

  @mock.patch('time.sleep')
  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.uworker_bot_main')
  @mock.patch('clusterfuzz._internal.system.environment.is_uworker')
  def test_uworker_error_exit_waits_fail_wait(
      self, mock_is_uworker, mock_uworker_bot_main, mock_sleep):
    """Tests that a non-zero uworker exit sleeps FAIL_WAIT before breaking."""
    mock_is_uworker.return_value = True
    mock_uworker_bot_main.return_value = 1

    _, clean_exit, payload = run_bot.task_loop()

    self.assertFalse(clean_exit)
    self.assertIsNone(payload)
    mock_uworker_bot_main.assert_called_once()
    mock_sleep.assert_called_once()

  @mock.patch('time.sleep')
  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.uworker_bot_main')
  @mock.patch('clusterfuzz._internal.system.environment.is_uworker')
  def test_uworker_exception_waits_fail_wait(self, mock_is_uworker,
                                             mock_uworker_bot_main, mock_sleep):
    """Tests that a uworker exception sleeps FAIL_WAIT before breaking."""
    mock_is_uworker.return_value = True
    mock_uworker_bot_main.side_effect = RuntimeError('uworker failure')

    exception, clean_exit, payload = run_bot.task_loop()

    self.assertIn('RuntimeError: uworker failure', exception)
    self.assertFalse(clean_exit)
    self.assertIsNone(payload)
    mock_uworker_bot_main.assert_called_once()
    mock_sleep.assert_called_once()

  @mock.patch('time.sleep')
  @mock.patch('clusterfuzz._internal.system.environment.is_uworker')
  def test_non_uworker_system_exit_zero_waits_fail_wait(self, mock_is_uworker,
                                                        mock_sleep):
    """Tests that SystemExit(0) on a non-uworker still sleeps FAIL_WAIT."""
    mock_is_uworker.return_value = False
    self.mock.run.side_effect = SystemExit(0)

    _, clean_exit, payload = run_bot.task_loop()

    self.assertTrue(clean_exit)
    self.assertIsNone(payload)
    mock_sleep.assert_called_once()


class UpdateTaskEnabledTest(unittest.TestCase):
  """Test update_task_enabled check"""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_uworker',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.is_gce',
        'requests.get',
    ])
    self.mock.is_uworker.return_value = False
    self.mock.is_gce.return_value = True

  def test_off_gce(self):
    """Test that bots off GCE fallback gracefully without triggering requests."""
    self.mock.is_gce.return_value = False

    self.assertTrue(run_bot.update_task_enabled())
    # We shouldn't have made a request to the metadata server.
    self.assertEqual(0, self.mock.get.call_count)


class LeaseAllTasksTest(unittest.TestCase):
  """Tests for lease_all_tasks."""

  def test_lease_all_tasks_on_pubsubtasks(self):
    """Tests that lease_all_tasks works with PubSubTasks."""
    message = mock.Mock(
        attributes={
            'command': 'fuzz',
            'argument': 'libFuzzer',
            'job': 'libfuzzer_chrome_asan',
            'eta': 1
        })
    with mock.patch(
        'clusterfuzz._internal.base.tasks.PubSubTask.lease') as lease:
      tasks = [taskslib.PubSubTask(message)]
      with run_bot.lease_all_tasks(tasks):
        pass
    lease.assert_called_with()


@test_utils.with_cloud_emulators('datastore')
class ScheduleUtaskMainsTest(unittest.TestCase):
  """Tests for schedule_utask_mains."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.get_utask_mains',
        'clusterfuzz._internal.remote_task.remote_task_gate.RemoteTaskGate',
    ])

  def test_schedule_tasks_requeue_uncreated(self):
    """Test that uncreated tasks are not acked."""
    mock_task = mock.MagicMock()
    mock_task.command = 'command'
    mock_task.job = 'job'
    mock_task.argument = 'argument'
    mock_task.lease.return_value.__enter__.return_value = None
    mock_task.lease.return_value.__exit__.return_value = None

    self.mock.get_utask_mains.side_effect = [[mock_task], []]

    # Simulate that the tasks were not created and returned back.
    self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.side_effect = lambda tasks: tasks

    run_bot.schedule_utask_mains()

    self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.assert_called_once(
    )

    # Verify that cancel_lease_ack was called on the pubsub task.
    mock_task.cancel_lease_ack.assert_called_once()

  def test_schedule_tasks_success(self):
    """Test scheduling tasks successfully."""
    mock_task = mock.MagicMock()
    mock_task.command = 'command'
    mock_task.job = 'job'
    mock_task.argument = 'argument'
    mock_task.lease.return_value.__enter__.return_value = None
    mock_task.lease.return_value.__exit__.return_value = None

    self.mock.get_utask_mains.side_effect = [[mock_task], []]
    self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.return_value = []

    run_bot.schedule_utask_mains()

    self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.assert_called_once(
    )

  def test_schedule_tasks_all_queues(self):
    """Test that schedule_utask_mains picks up and dispatches tasks from
    utask_main and all platform Swarming utask_main queues independently."""
    regular_task = mock.MagicMock(
        command='command1', job='job1', argument='argument1')
    swarming_task = mock.MagicMock(
        command='command2', job='job2', argument='argument2')
    mac_arm64_task = mock.MagicMock(
        command='fuzz', job='mac_arm64_job', argument='argument3')
    data_types.FeatureFlag(
        id=feature_flags.FeatureFlags.SWARMING_REMOTE_EXECUTION.value,
        enabled=True).put()

    self.mock.get_utask_mains.side_effect = [
        [regular_task],
        [swarming_task],
        [mac_arm64_task],
    ]
    self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.return_value = []

    run_bot.schedule_utask_mains()

    self.mock.get_utask_mains.assert_has_calls([
        mock.call(pub_sub_task_queue.UTASK_MAIN_QUEUE.name),
        mock.call(pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT.name),
        mock.call(pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_MAC_ARM64.name),
    ])
    self.assertEqual(self.mock.get_utask_mains.call_count, 3)
    self.mock.RemoteTaskGate.assert_called_once()
    create_calls = (
        self.mock.RemoteTaskGate.return_value.create_utask_main_jobs.
        call_args_list)
    self.assertEqual(len(create_calls), 3)
    self.assertEqual(create_calls[0].args[0][0].pubsub_task, regular_task)
    self.assertEqual(create_calls[1].args[0][0].pubsub_task, swarming_task)
    self.assertEqual(create_calls[2].args[0][0].pubsub_task, mac_arm64_task)

  def test_schedule_tasks_empty_queues_skips_gate_init(self):
    """Test that RemoteTaskGate is not instantiated when all queues are empty."""
    data_types.FeatureFlag(
        id=feature_flags.FeatureFlags.SWARMING_REMOTE_EXECUTION.value,
        enabled=True).put()
    self.mock.get_utask_mains.return_value = []

    run_bot.schedule_utask_mains()

    self.assertEqual(self.mock.get_utask_mains.call_count, 3)
    self.mock.RemoteTaskGate.assert_not_called()

  def test_schedule_tasks_filters_by_supported_platforms(self):
    """Test that only deduplicated Swarming queues for configured platforms are
    polled, skipping unmapped platforms (e.g. legacy MAC) and unconfigured ones
    (e.g. MAC_ARM64 before swarming.yaml enables it)."""
    data_types.FeatureFlag(
        id=feature_flags.FeatureFlags.SWARMING_REMOTE_EXECUTION.value,
        enabled=True).put()
    self.mock.get_utask_mains.return_value = []

    with mock.patch(
        'clusterfuzz._internal.swarming.get_supported_platforms',
        return_value=['LINUX', 'ANDROID_EMULATOR', 'MAC']):
      run_bot.schedule_utask_mains()

    self.assertEqual(
        self.mock.get_utask_mains.call_args_list,
        [
            mock.call(pub_sub_task_queue.UTASK_MAIN_QUEUE.name),
            mock.call(
                pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT.name),
        ],
    )

    self.mock.get_utask_mains.reset_mock()
    with mock.patch(
        'clusterfuzz._internal.swarming.get_supported_platforms',
        return_value=[]):
      run_bot.schedule_utask_mains()

    self.assertEqual(
        self.mock.get_utask_mains.call_args_list,
        [mock.call(pub_sub_task_queue.UTASK_MAIN_QUEUE.name)],
    )


class TworkerGetTaskTest(unittest.TestCase):
  """Tests for tworker_get_task."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.get_value',
        'clusterfuzz._internal.system.environment.is_tworker',
        'clusterfuzz._internal.base.tasks.get_regular_task',
        'clusterfuzz._internal.base.tasks.get_postprocess_task',
        'clusterfuzz._internal.base.tasks.get_preprocess_task',
        'clusterfuzz._internal.base.tasks.random.random',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.is_gce',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.get',
    ])
    self.mock.is_tworker.return_value = True
    self.mock.is_gce.return_value = False

  def test_override_queue_set(self):
    """Test that tworker_get_task returns a task from the override queue."""
    self.mock.get_value.return_value = 'override_queue'
    override = run_bot._get_tworker_queue_override(__memoize_force__=True)  # pylint: disable=protected-access
    mock_task = mock.Mock()
    self.mock.get_regular_task.return_value = mock_task

    result = taskslib.tworker_get_task(override_queue=override)

    self.assertEqual(result, mock_task)
    self.mock.get_regular_task.assert_called_once_with(queue='override_queue')

  def test_override_queue_not_set(self):
    """Test that tworker_get_task falls back to random choice when override queue is not set."""
    self.mock.get_value.return_value = None
    override = run_bot._get_tworker_queue_override(__memoize_force__=True)  # pylint: disable=protected-access
    self.mock.random.return_value = 0.4
    mock_task = mock.Mock()
    self.mock.get_postprocess_task.return_value = mock_task

    result = taskslib.tworker_get_task(override_queue=override)

    self.assertEqual(result, mock_task)
    self.mock.get_postprocess_task.assert_called_once()

  def test_override_queue_empty(self):
    """Test that tworker_get_task falls back to random choice when override queue is empty."""
    self.mock.get_value.return_value = ''
    override = run_bot._get_tworker_queue_override(__memoize_force__=True)  # pylint: disable=protected-access
    self.mock.random.return_value = 0.6
    mock_task = mock.Mock()
    self.mock.get_preprocess_task.return_value = mock_task

    result = taskslib.tworker_get_task(override_queue=override)

    self.assertEqual(result, mock_task)
    self.mock.get_preprocess_task.assert_called_once()

  def test_override_queue_from_metadata_success(self):
    """Test that tworker_get_task returns a task from the override queue in metadata."""
    self.mock.get_value.return_value = None
    self.mock.is_gce.return_value = True
    self.mock.get.return_value = ' metadata_override '
    override = run_bot._get_tworker_queue_override(__memoize_force__=True)  # pylint: disable=protected-access
    mock_task = mock.Mock()
    self.mock.get_regular_task.return_value = mock_task

    result = taskslib.tworker_get_task(override_queue=override)

    self.assertEqual(result, mock_task)
    self.mock.get_regular_task.assert_called_once_with(
        queue='metadata_override')

  def test_override_queue_from_metadata_exception(self):
    """Test that tworker_get_task falls back to original behavior when metadata fetch fails."""
    from requests import exceptions
    self.mock.get_value.return_value = None
    self.mock.is_gce.return_value = True
    self.mock.get.side_effect = exceptions.RequestException("Failed")
    override = run_bot._get_tworker_queue_override(__memoize_force__=True)  # pylint: disable=protected-access
    self.mock.random.return_value = 0.4
    mock_task = mock.Mock()
    self.mock.get_postprocess_task.return_value = mock_task

    result = taskslib.tworker_get_task(override_queue=override)

    self.assertEqual(result, mock_task)
    self.mock.get_postprocess_task.assert_called_once()


class MainOpenFileLimitTest(unittest.TestCase):
  """Tests open-file limit initialization during run_bot.main."""

  def test_main_ensures_open_file_limit(self):
    """Test run_bot.main raises RLIMIT_NOFILE before starting tasks."""
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.configure',
        'clusterfuzz._internal.system.environment.get_value',
        'clusterfuzz._internal.base.dates.initialize_timezone_from_environment',
        'clusterfuzz._internal.system.environment.set_bot_environment',
        'clusterfuzz._internal.system.environment.ensure_open_file_limit',
        'clusterfuzz._internal.metrics.profiler.start_if_needed',
    ])
    self.mock.get_value.return_value = '/bot'
    self.mock.start_if_needed.return_value = False

    with self.assertRaises(SystemExit):
      run_bot.main()

    self.mock.ensure_open_file_limit.assert_called_once_with()
