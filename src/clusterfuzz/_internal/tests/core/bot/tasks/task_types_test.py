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
"""Tests for task_types."""

import datetime
import inspect
import os
import unittest
from unittest import mock

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base.tasks import pub_sub_task_queue
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.bot.tasks import commands
from clusterfuzz._internal.bot.tasks import task_types
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class IsRemoteUtaskTest(unittest.TestCase):
  """Tests for is_remote_utask."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_mac(self):
    job_name = 'libfuzzer_mac_asan'

    with mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True):
      data_types.Job(name=job_name, platform='MAC').put()
      self.assertFalse(task_types.is_remote_utask('variant', job_name))

  @unittest.skip('No remote utasks')
  def test_linux(self):
    job_name = 'libfuzzer_linux_asan'

    with mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True):
      data_types.Job(name=job_name, platform='LINUX').put()
      self.assertTrue(task_types.is_remote_utask('progression', job_name))

  def test_trusted(self):
    job_name = 'libfuzzer_linux_asan'

    with mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True):
      data_types.Job(name=job_name, platform='LINUX').put()
      self.assertFalse(task_types.is_remote_utask('impact', job_name))

  def test_uworker(self):
    """Tests that is_remote_utask returns True when running on a uworker."""
    environment.set_value('UWORKER', True)

    result = task_types.is_remote_utask('fuzz', 'any_job')

    self.assertTrue(result)

  def test_linux_fuzz_tworker(self):
    """Tests that on an orchestration tworker, is_remote_utask evaluates 'fuzz'
    as remote when configured for batch, ensuring signed URLs are generated
    during preprocess."""
    mock_remotely_executing = mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True)
    mock_is_remote_task = mock.patch(
        'clusterfuzz._internal.batch.service.is_remote_task', return_value=True)
    environment.set_value('TWORKER', True)

    with mock_remotely_executing, mock_is_remote_task:
      result = task_types.is_remote_utask('fuzz', 'linux_asan_chrome')

    self.assertTrue(result)

  def test_linux_fuzz_tworker_neither_batch_nor_swarming(self):
    """Tests that on an orchestration tworker (TWORKER=True), is_remote_utask
    returns False if the job is not configured for Cloud Batch or Swarming.

    Context:
    - Bot environment: Orchestration tworker VM
    - Job config: A job targeting neither Cloud Batch nor Swarming (e.g. jobs
      configured for legacy pooled execution).
    - Expected behavior: Even though tworkers escalate fuzz tasks to UTask,
      is_remote_utask must return False because no untrusted remote backend
      (Batch or Swarming) is targeted, ensuring signed GCS URLs are not
      unnecessarily generated.
    """
    mock_remotely_executing = mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True)
    mock_is_remote_task = mock.patch(
        'clusterfuzz._internal.batch.service.is_remote_task',
        return_value=False)
    mock_is_swarming = mock.patch(
        'clusterfuzz._internal.swarming.get_swarming_job_platform',
        return_value=None)
    environment.set_value('TWORKER', True)

    with mock_remotely_executing, mock_is_remote_task, mock_is_swarming:
      result = task_types.is_remote_utask('fuzz', 'linux_asan_chrome')

    self.assertFalse(result)

  def test_android_al_fuzz_tworker_swarming(self):
    """Tests that on an orchestration tworker (TWORKER=True), is_remote_utask
    returns True for fuzz when the job targets Swarming.

    Context:
    - Bot environment: Orchestration tworker VM running preprocess.
    - Job config: Swarming jobs such as Android Aluminium (AL) emulators
      configured via IS_SWARMING_JOB or SWARMING_DIMENSIONS (is_swarming_job=True).
    - Expected behavior: The tworker identifies this as an untrusted remote
      uworker execution, returning True so signed GCS URLs are generated during
      preprocess for data bundles and corpus assets.
    """
    mock_remotely_executing = mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True)
    mock_is_swarming = mock.patch(
        'clusterfuzz._internal.swarming.get_swarming_job_platform',
        return_value='ANDROID_EMULATOR')
    environment.set_value('TWORKER', True)

    with mock_remotely_executing, mock_is_swarming, mock.patch(
        'clusterfuzz._internal.batch.service.is_remote_task',
        return_value=False) as mock_is_remote_task:
      result = task_types.is_remote_utask('fuzz', 'android_asan_chrome')

    self.assertTrue(result)
    # Swarming takes precedence, so the Batch config lookup is skipped.
    mock_is_remote_task.assert_not_called()

  def test_linux_fuzz_trusted_pooled_bot(self):
    """Tests that on a trusted pooled bot (TWORKER=False, UWORKER=False),
    is_remote_utask always evaluates to False regardless of job config.

    Context:
    - Bot environment: Long-lived trusted pooled bot (e.g. Windows GCE VMs
      like clusterfuzz_windows_pre, bare-metal Mac bots, or legacy Linux VMs).
    - Job config: Even if the job has batch enabled (is_remote_task=True).
    - Expected behavior: Because the bot running this task is a pooled bot
      (not a tworker), fuzz tasks must execute end-to-end locally in-memory
      via UTaskLocalExecutor with direct GCS access (gsutil/gcloud), rather
      than treating the task as remote. This prevents the regression from
      PR #4965 where pooled bots crashed trying to run remote UTasks.
    """
    mock_remotely_executing = mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True)
    mock_is_remote_task = mock.patch(
        'clusterfuzz._internal.batch.service.is_remote_task', return_value=True)
    environment.set_value('TWORKER', False)
    environment.set_value('UWORKER', False)

    with mock_remotely_executing, mock_is_remote_task:
      result = task_types.is_remote_utask('fuzz', 'linux_asan_chrome')

    self.assertFalse(result)

  def test_trusted_tworker(self):
    """Tests that on an orchestration tworker, is_remote_utask returns False non
    fuzz tasks on batch."""
    mock_remotely_executing = mock.patch(
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        return_value=True)
    mock_is_remote_task = mock.patch(
        'clusterfuzz._internal.batch.service.is_remote_task', return_value=True)
    environment.set_value('TWORKER', True)

    with mock_remotely_executing, mock_is_remote_task:
      result = task_types.is_remote_utask('impact', 'linux_asan_chrome')

    self.assertFalse(result)


@test_utils.with_cloud_emulators('datastore')
class TaskMainRunsOnUworkerTest(unittest.TestCase):
  """Tests for task_main_runs_on_uworker."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        'clusterfuzz._internal.batch.service.is_remote_task',
    ])
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.is_remote_task.return_value = True

  def test_fuzz_tworker(self):
    """Tests that task_main_runs_on_uworker returns True during preprocess on
    an orchestration tworker for a batch fuzz task, triggering signed URL
    generation for data bundles."""
    environment.set_value('TASK_NAME', 'fuzz')
    environment.set_value('JOB_NAME', 'linux_asan_chrome')
    environment.set_value('TWORKER', True)

    result = task_types.task_main_runs_on_uworker()

    self.assertTrue(result)

  def test_fuzz_trusted_pooled_bot(self):
    """Tests that task_main_runs_on_uworker returns False on trusted pooled bots
    """
    environment.set_value('TASK_NAME', 'fuzz')
    environment.set_value('JOB_NAME', 'linux_asan_chrome')
    environment.set_value('TWORKER', False)
    environment.set_value('UWORKER', False)

    result = task_types.task_main_runs_on_uworker()

    self.assertFalse(result)

  def test_trusted_task(self):
    """Tests that task_main_runs_on_uworker returns False for trusted tasks
    (e.g. impact) even on orchestration tworkers."""
    environment.set_value('TASK_NAME', 'impact')
    environment.set_value('JOB_NAME', 'linux_asan_chrome')
    environment.set_value('TWORKER', True)

    result = task_types.task_main_runs_on_uworker()

    self.assertFalse(result)


@test_utils.with_cloud_emulators('datastore')
class TrustedTaskEventTest(unittest.TestCase):
  # pylint: disable=protected-access
  """Tests for emitting task execution events in trusted tasks."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
    ])
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)
    os.environ['CF_TASK_ID'] = 'f61826c3-ca9a-4b97-9c1e-9e6f4e4f8868'
    os.environ['CF_TASK_NAME'] = 'mock_task'

  def tearDown(self):
    task_utils._TESTCASE_BASED_TASKS.discard('mock')

  def test_task_event_emit(self):
    """Tests that task events are emitted during a successfull execution."""
    module = mock.MagicMock(__name__='mock_task')
    task_utils._TESTCASE_BASED_TASKS.add('mock')

    task = task_types.TrustedTask(module)
    task.execute(task_argument='1', job_type='job1', uworker_env={})
    module.execute_task.assert_called_once_with('1', 'job1')

    # Asserts for task execution events emitted.
    event_data = {
        'task_job': 'job1',
        'testcase_id': 1,
        'task_stage': events.TaskStage.NA
    }
    event_started = events.TaskExecutionEvent(
        **event_data, task_status=events.TaskStatus.STARTED)
    event_finished = events.TaskExecutionEvent(
        **event_data, task_status=events.TaskStatus.FINISHED)

    self.assertTrue(self.mock.emit.call_count, 2)
    self.mock.emit.assert_any_call(event_started)
    self.mock.emit.assert_any_call(event_finished)

  def test_event_emit_during_exception(self):
    """Tests that task events are emitted during a unhandled exception."""
    module = mock.MagicMock(__name__='mock_task')
    task_utils._TESTCASE_BASED_TASKS.add('mock')

    module.execute_task.side_effect = ValueError
    task = task_types.TrustedTask(module)
    try:
      task.execute(task_argument='1', job_type='job1', uworker_env={})
    except:
      pass

    module.execute_task.assert_called_once_with('1', 'job1')

    # Asserts for task execution events emitted.
    event_data = {
        'task_job': 'job1',
        'testcase_id': 1,
        'task_stage': events.TaskStage.NA
    }
    event_started = events.TaskExecutionEvent(
        **event_data, task_status=events.TaskStatus.STARTED)
    event_finished = events.TaskExecutionEvent(
        **event_data,
        task_status=events.TaskStatus.EXCEPTION,
        task_outcome=events.TaskOutcome.UNHANDLED_EXCEPTION)

    self.assertTrue(self.mock.emit.call_count, 2)
    self.mock.emit.assert_any_call(event_started)
    self.mock.emit.assert_any_call(event_finished)

  def test_uworker_cannot_execute_trusted_task(self):
    """Tests that TrustedTask refuses to execute on a uworker."""
    os.environ['UWORKER'] = 'True'
    module = mock.MagicMock(__name__='mock_task')
    task = task_types.TrustedTask(module)
    with self.assertRaises(AssertionError):
      task.execute(task_argument='1', job_type='job1', uworker_env={})
    module.execute_task.assert_not_called()

  def test_tworker_can_execute_trusted_task(self):
    """Tests that TrustedTask executes on a tworker."""
    os.environ['TWORKER'] = 'True'
    module = mock.MagicMock(__name__='mock_task')
    task = task_types.TrustedTask(module)
    task.execute(task_argument='1', job_type='job1', uworker_env={})
    module.execute_task.assert_called_once_with('1', 'job1')


@test_utils.with_cloud_emulators('datastore')
class UTaskExecuteTest(unittest.TestCase):
  """Tests for UTask execution."""

  def setUp(self):
    self.mock_module = mock.Mock()
    self.mock_module.__name__ = 'module'
    self.utask = task_types.UTask(self.mock_module)

    patchers = [
        mock.patch(
            'clusterfuzz._internal.base.tasks.task_utils.get_command_from_module',
            return_value='command'),
        mock.patch(
            'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
            return_value=True),
        mock.patch(
            'clusterfuzz._internal.batch.service.is_remote_task',
            return_value=True),
        mock.patch('clusterfuzz._internal.metrics.logs.info'),
    ]
    for patcher in patchers:
      patcher.start()
      self.addCleanup(patcher.stop)

  def test_execute_raises_queue_limit_reached(self):
    """Tests that QueueLimitReachedError is raised when limit is exceeded."""
    with mock.patch(
        'clusterfuzz._internal.bot.tasks.task_types.tasks.get_utask_main_queue_size'
    ) as mock_size:
      mock_size.return_value = 10001

      with mock.patch(
          'clusterfuzz._internal.bot.tasks.task_types.environment.is_tworker',
          return_value=False):
        with self.assertRaises(errors.QueueLimitReachedError):
          self.utask.execute('arg', 'job', {})

  def test_execute_proceeds_below_limit(self):
    """Tests that execution proceeds when queue size is within limit."""
    self.utask.preprocess = mock.Mock(return_value=None)  # Stop execution flow

    with mock.patch(
        'clusterfuzz._internal.bot.tasks.task_types.tasks.get_utask_main_queue_size'
    ) as mock_size:
      mock_size.return_value = 9999

      with mock.patch(
          'clusterfuzz._internal.bot.tasks.task_types.environment.is_tworker',
          return_value=False):
        self.utask.execute('arg', 'job', {})
        self.utask.preprocess.assert_called()

  def test_swarming_non_fuzz_gets_higher_queue_limit(self):
    """Tests that Swarming non-fuzz tasks get headroom above fuzz, yet stay capped."""
    self.utask.preprocess = mock.Mock(return_value=None)

    with mock.patch(
        'clusterfuzz._internal.bot.tasks.task_types.swarming.'
        'get_swarming_job_platform',
        return_value='LINUX'), mock.patch(
            'clusterfuzz._internal.bot.tasks.task_types.environment.is_tworker',
            return_value=True), mock.patch(
                'clusterfuzz._internal.bot.tasks.task_types.tasks.'
                'get_utask_main_queue_size') as mock_size:
      mock_size.return_value = 26
      with mock.patch(
          'clusterfuzz._internal.base.tasks.task_utils.get_command_from_module',
          return_value='fuzz'):
        with self.assertRaises(errors.QueueLimitReachedError):
          self.utask.execute('arg', 'job', {})

      with mock.patch(
          'clusterfuzz._internal.base.tasks.task_utils.get_command_from_module',
          return_value='analyze'):
        self.utask.execute('arg', 'job', {})
        self.utask.preprocess.assert_called_once()

        mock_size.return_value = 51
        with self.assertRaises(errors.QueueLimitReachedError):
          self.utask.execute('arg', 'job', {})


class TaskExecuteLocalOrRemoteTest(unittest.TestCase):
  """Tests that executing a task either runs it locally or queues it for remote
  execution, for every kind of task module in COMMAND_TYPES."""

  # Tasks that run untrusted code, and thus can have their uworker_main shipped
  # off to batch or swarming.
  UTASK_COMMANDS = sorted(
      command for command, task_type in task_types.COMMAND_TYPES.items()
      if issubclass(task_type, task_types.BaseUTask))

  # Utasks that are only remotely executed when a tworker forces it, see
  # commands.get_command_object().
  TWORKER_ONLY_REMOTE_COMMANDS = sorted(
      command for command, task_type in task_types.COMMAND_TYPES.items()
      if task_type is task_types.UTaskLocalExecutor)

  # Tasks that always run in this process, they are never remotely executed.
  TRUSTED_COMMANDS = sorted(
      command for command, task_type in task_types.COMMAND_TYPES.items()
      if task_type is task_types.TrustedTask)

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_utask_main',
        'clusterfuzz._internal.base.tasks.get_utask_main_queue_size',
        'clusterfuzz._internal.base.tasks.pub_sub_task_queue.PubSubTaskQueue.get_max_target_size',
        'clusterfuzz._internal.base.tasks.pub_sub_task_queue.get_swarming_queue_limit',
        'clusterfuzz._internal.base.tasks.task_utils.is_remotely_executing_utasks',
        'clusterfuzz._internal.batch.service.is_remote_task',
        'clusterfuzz._internal.bot.tasks.task_types.BaseUTask.execute_locally',
        'clusterfuzz._internal.bot.tasks.task_types.UTask.preprocess',
        'clusterfuzz._internal.datastore.data_types.Job.query',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.swarming.get_swarming_job_platform',
    ])

    # Defaults: nothing is remote and the utask_main queue is empty.
    self.mock.is_remotely_executing_utasks.return_value = False
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = None
    self.mock.get_utask_main_queue_size.return_value = 0
    self.mock.get_max_target_size.return_value = 1000
    self.mock.get_swarming_queue_limit.return_value = 2000
    self.mock.preprocess.return_value = 'https://download-url'
    # Job platform lookup used only for missing-backend error diagnostics.
    self.mock.query.return_value.get.return_value = mock.Mock(platform='MAC')

  def _execute(self, command):
    """Executes `command` through the real command dispatch, which is what
    decides the task class to use (e.g. tworkers force utasks into UTask)."""
    self.mock.execute_locally.reset_mock()
    self.mock.preprocess.reset_mock()
    self.mock.add_utask_main.reset_mock()
    self.mock.get_utask_main_queue_size.reset_mock()
    self.mock.error.reset_mock()
    self.mock.is_remote_task.reset_mock()
    self.mock.get_swarming_job_platform.reset_mock()
    commands.get_command_object(command).execute('1', 'job', {})

  def _assert_executed_locally(self):
    """Asserts the utask was executed locally, and not queued for remote
    execution."""
    self.mock.execute_locally.assert_called_once()
    self.mock.add_utask_main.assert_not_called()

  def _assert_queued_on(self, queue_name):
    """Asserts the utask was queued on `queue_name`, and not executed
    locally."""
    self.mock.execute_locally.assert_not_called()
    self.mock.get_utask_main_queue_size.assert_called_once_with(queue_name)
    self.mock.add_utask_main.assert_called_once()
    # Bind the recorded call to add_utask_main()'s signature, so that the queue
    # is looked up by name instead of by position.
    call = self.mock.add_utask_main.call_args
    arguments = inspect.signature(self.mock.add_utask_main).bind(
        *call.args, **call.kwargs).arguments
    self.assertEqual(queue_name, arguments['queue_name'])

  def test_executes_locally_when_remote_execution_is_disabled(self):
    """Tests that utasks run locally when remote execution is disabled."""
    self.mock.is_remotely_executing_utasks.return_value = False

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_executed_locally()

  def test_executes_locally_when_job_is_not_remote(self):
    """Tests that utasks run locally when the job is neither a batch nor a
    swarming job."""
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = None

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_executed_locally()

  def test_routes_batch_jobs_to_the_utask_main_queue(self):
    """Tests that a utask on a batch job is queued on the utask_main queue."""
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.is_remote_task.return_value = True
    self.mock.get_swarming_job_platform.return_value = None

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        if command in self.TWORKER_ONLY_REMOTE_COMMANDS:
          self._assert_executed_locally()
        else:
          self._assert_queued_on(pub_sub_task_queue.UTASK_MAIN_QUEUE.name)
          # The remote backend is resolved exactly once per execution.
          self.mock.get_swarming_job_platform.assert_called_once()
          self.mock.is_remote_task.assert_called_once()

  def test_tworker_routes_batch_jobs_to_the_utask_main_queue(self):
    """Tests that on a tworker every utask on a batch job is queued on the
    utask_main queue, including the ones that run locally elsewhere."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = True
    self.mock.get_swarming_job_platform.return_value = None

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_queued_on(pub_sub_task_queue.UTASK_MAIN_QUEUE.name)

  def test_tworker_routes_swarming_jobs_to_the_swarming_queue(self):
    """Tests that on a tworker every utask on a swarming job is queued on the
    swarming utask_main queue, including the ones that run locally
    elsewhere."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = 'LINUX'

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_queued_on(
            pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT.name)

  def test_tworker_prefers_swarming_over_batch_when_both_configured(self):
    """Tests that on a tworker a job configured for both Swarming and Batch is
    queued on the swarming queue without looking up the Batch config."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = True
    self.mock.get_swarming_job_platform.return_value = 'LINUX'

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_queued_on(
            pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT.name)
        self.mock.is_remote_task.assert_not_called()

  def test_routes_swarming_jobs_to_the_swarming_queue_when_disabled(self):
    """Tests that utasks on a swarming job are queued on the swarming
    utask_main queue even if swarming is disabled, so that they are kept there
    until swarming is enabled instead of being executed somewhere else."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = 'LINUX'

    with mock.patch(
        'clusterfuzz._internal.base.feature_flags.FeatureFlags.enabled',
        new_callable=mock.PropertyMock,
        return_value=False):
      for command in self.UTASK_COMMANDS:
        with self.subTest(command=command):
          self._execute(command)
          self._assert_queued_on(
              pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT.name)

  def test_tworker_routes_mac_arm64_swarming_jobs_to_mac_arm64_queue(self):
    """Tests that on a tworker every utask on a MAC_ARM64 swarming job is
    queued on utask_main-swarming-mac-arm64."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = 'MAC_ARM64'

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self._assert_queued_on(
            pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_MAC_ARM64.name)

  def test_trusted_tasks_are_not_queued_for_remote_execution(self):
    """Tests that trusted tasks run in this process and are never queued, even
    on a job that is remote for utasks."""
    self.mock.is_remotely_executing_utasks.return_value = True
    self.mock.is_remote_task.return_value = True
    self.mock.get_swarming_job_platform.return_value = 'LINUX'

    for command in self.TRUSTED_COMMANDS:
      with self.subTest(command=command):
        with mock.patch(f'clusterfuzz._internal.bot.tasks.{command}_task'
                        '.execute_task') as execute_task:
          self._execute(command)
          execute_task.assert_called_once_with('1', 'job')
        self.mock.execute_locally.assert_not_called()
        self.mock.add_utask_main.assert_not_called()

  def test_neither_when_preprocess_fails(self):
    """Tests that nothing is queued when preprocess returns no download url."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = True
    self.mock.preprocess.return_value = None

    for command in self.UTASK_COMMANDS:
      with self.subTest(command=command):
        self._execute(command)
        self.mock.execute_locally.assert_not_called()
        self.mock.add_utask_main.assert_not_called()

  def test_tworker_drops_stateless_tasks_without_remote_backend_before_preprocess(
      self):
    """Tests that a tworker raises NonRetryableError (and logs an error) before
    checking queue size or running preprocess when a stateless task's job has
    no Batch, K8s, or Swarming backend (b/594527968)."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = None

    stateless_commands = [
        command for command in self.UTASK_COMMANDS
        if task_utils.is_stateless_task(command)
    ]
    self.assertEqual({'corpus_pruning', 'fuzz'}, set(stateless_commands))

    for command in stateless_commands:
      with self.subTest(command=command):
        with self.assertRaises(errors.NonRetryableError) as ctx:
          self._execute(command)
        self.assertIn(repr(command), str(ctx.exception))
        self.assertIn("'job'", str(ctx.exception))
        self.assertIn("'MAC'", str(ctx.exception))
        self.assertIn('K8s', str(ctx.exception))
        self.mock.error.assert_called_once_with(
            str(ctx.exception),
            command=command,
            job_type='job',
            job_platform='MAC')
        self.mock.get_utask_main_queue_size.assert_not_called()
        self.mock.preprocess.assert_not_called()
        self.mock.add_utask_main.assert_not_called()
        self.mock.execute_locally.assert_not_called()

  def test_tworker_raises_retryable_error_for_stateful_tasks_without_remote_backend(
      self):
    """Tests that stateful utasks without a remote backend fail fast before
    preprocess with a retryable errors.Error rather than dropping the task."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = None

    stateful_commands = [
        command for command in self.UTASK_COMMANDS
        if not task_utils.is_stateless_task(command)
    ]
    self.assertTrue(stateful_commands)

    for command in stateful_commands:
      with self.subTest(command=command):
        with self.assertRaises(errors.Error) as ctx:
          self._execute(command)
        self.assertNotIsInstance(ctx.exception, errors.NonRetryableError)
        self.assertIn(repr(command), str(ctx.exception))
        self.assertIn("'job'", str(ctx.exception))
        self.assertIn("'MAC'", str(ctx.exception))
        self.assertIn('K8s', str(ctx.exception))
        # run_bot already logs an error when a retryable errors.Error
        # propagates, so execute() must not double-log.
        self.mock.error.assert_not_called()
        self.mock.get_utask_main_queue_size.assert_not_called()
        self.mock.preprocess.assert_not_called()
        self.mock.add_utask_main.assert_not_called()
        self.mock.execute_locally.assert_not_called()

  def test_tworker_missing_backend_handles_missing_job_and_datastore_error(
      self):
    """Tests that the best-effort job platform lookup never masks the missing
    backend error, whether the job is missing or datastore fails."""
    os.environ['TWORKER'] = 'True'
    self.mock.is_remote_task.return_value = False
    self.mock.get_swarming_job_platform.return_value = None

    cases = {
        'missing_job': {
            'return_value': None
        },
        'datastore_error': {
            'side_effect': RuntimeError('db down')
        },
    }
    for case, get_config in cases.items():
      with self.subTest(case=case):
        self.mock.query.return_value.get = mock.Mock(**get_config)
        with self.assertRaises(errors.NonRetryableError) as ctx:
          self._execute('fuzz')
        self.assertIn('(platform None)', str(ctx.exception))
        self.mock.error.assert_called_once_with(
            str(ctx.exception),
            command='fuzz',
            job_type='job',
            job_platform=None)
        self.mock.preprocess.assert_not_called()
        self.mock.add_utask_main.assert_not_called()
