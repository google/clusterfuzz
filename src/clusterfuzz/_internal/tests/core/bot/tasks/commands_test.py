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
"""commands tests."""
import datetime
import os
import unittest
from unittest import mock
import uuid

from google.cloud import ndb

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base.tasks import task_rate_limiting
from clusterfuzz._internal.bot.tasks import commands
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@commands.set_task_payload
def dummy(*args, **kwargs):
  """A dummy function."""
  del args
  del kwargs
  return os.environ['TASK_PAYLOAD']


def dummy_wrapper():
  return dummy('payload', 'argument', 'jobname', False, preprocess=False)


@commands.set_task_payload
def dummy_exception(*args, **kwargs):
  """A dummy function."""
  raise RuntimeError(os.environ['TASK_PAYLOAD'])


class SetTaskPayloadTest(unittest.TestCase):
  """Test set_task_payload."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, ['clusterfuzz._internal.base.tasks.construct_payload'])
    self.mock.construct_payload.return_value = 'payload something'

  def test_set(self):
    """Test set."""
    self.assertEqual('payload something', dummy_wrapper())
    self.assertIsNone(os.getenv('TASK_PAYLOAD'))

  def test_exc(self):
    """Test when exception occurs."""
    task = mock.Mock()
    task.payload.return_value = 'payload something'
    with self.assertRaises(Exception) as cm:
      self.assertEqual('payload something', dummy_exception(
          'task', 'arg', 'job'))
      self.assertEqual('payload something', str(cm.exception))
    self.assertEqual({'task_payload': 'payload something'}, cm.exception.extras)
    self.assertIsNone(os.getenv('TASK_PAYLOAD'))


@test_utils.with_cloud_emulators('datastore')
class RunCommandTest(unittest.TestCase):
  """Tests for run_command."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        ('fuzz_utask_main',
         'clusterfuzz._internal.bot.tasks.utasks.fuzz_task.utask_main'),
        ('progression_utask_main',
         'clusterfuzz._internal.bot.tasks.utasks.progression_task.utask_main'),
        ('progression_utask_preprocess',
         'clusterfuzz._internal.bot.tasks.utasks.progression_task.utask_preprocess'
        ),
        ('corpus_pruning_utask_main',
         'clusterfuzz._internal.bot.tasks.utasks.corpus_pruning_task.utask_main'
        ),
        ('corpus_pruning_utask_preprocess',
         'clusterfuzz._internal.bot.tasks.utasks.corpus_pruning_task.utask_preprocess'
        ),
        'clusterfuzz._internal.bot.tasks.commands.cleanup_task_state',
        'clusterfuzz._internal.bot.tasks.utasks.tworker_postprocess_no_io',
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.bot.tasks.setup.preprocess_update_fuzzer_and_data_bundles',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_signed_upload_url',
    ])

    self.mock.get_signed_upload_url.return_value = 'https://upload'

    os.environ['BOT_NAME'] = 'bot_name'
    os.environ['TASK_LEASE_SECONDS'] = '60'
    os.environ['FAIL_WAIT'] = '60'
    os.environ['TEST_TIMEOUT'] = '10'
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME

  def test_run_command_postprocess(self):
    """Tests that the postprocess command is executed properly."""
    worker_output_url = '/worker-output'
    with mock.patch('clusterfuzz._internal.bot.tasks.utasks.tworker_postprocess'
                   ) as postprocess:
      commands.run_command('postprocess', worker_output_url, 'none', {})
    postprocess.assert_called_with(worker_output_url)

  def test_run_command_fuzz(self):
    """Test run_command with a normal command."""
    self.mock.preprocess_update_fuzzer_and_data_bundles.return_value = (
        uworker_msg_pb2.SetupInput())

    job_name = 'libfuzzer_job'
    os.environ['JOB_NAME'] = job_name
    commands.run_command('fuzz', 'fuzzer', job_name, {})

    uworker_input = self.mock.fuzz_utask_main.call_args_list[0][0][0]
    self.assertEqual(1, self.mock.fuzz_utask_main.call_count)
    self.assertEqual(uworker_input.fuzzer_name, 'fuzzer')
    self.assertEqual(uworker_input.job_type, job_name)

    # Fuzz task should not create any TaskStatus entities.
    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(0, len(task_status_entities))

  def test_run_command_progression(self):
    """Test run_command with a progression task."""

    self.mock.progression_utask_preprocess.return_value = uworker_msg_pb2.Input(
        job_type='job', testcase_id='123')
    commands.run_command('progression', '123', 'job', {})

    self.assertEqual(1, self.mock.progression_utask_main.call_count)
    uworker_input = self.mock.progression_utask_main.call_args_list[0][0][0]
    self.assertEqual(uworker_input.testcase_id, '123')
    self.assertEqual(uworker_input.job_type, 'job')

    # TaskStatus should indicate success.
    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))

    task_status = task_status_entities[0]
    self.assertEqual(
        ndb.Key(data_types.TaskStatus, 'progression 123 job'), task_status.key)

    self.assertDictEqual({
        'bot_name': 'bot_name',
        'status': 'finished',
        'time': test_utils.CURRENT_TIME,
    }, task_status.to_dict())

  def test_run_command_exception(self):
    """Test run_command with an exception."""
    self.mock.progression_utask_main.side_effect = Exception

    with self.assertRaises(Exception):
      commands.run_command('progression', '123', 'job', {})

    # TaskStatus should indicate failure.
    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))

    task_status = task_status_entities[0]
    self.assertDictEqual({
        'bot_name': 'bot_name',
        'status': 'errored out',
        'time': test_utils.CURRENT_TIME,
    }, task_status.to_dict())

  def test_run_command_invalid_testcase(self):
    """Test run_command with an invalid testcase exception."""
    self.mock.progression_utask_preprocess.side_effect = errors.InvalidTestcaseError(
        123)
    commands.run_command('progression', '123', 'job', {})

    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))

    task_status = task_status_entities[0]
    self.assertDictEqual({
        'bot_name': 'bot_name',
        'status': 'errored out',
        'time': test_utils.CURRENT_TIME,
    }, task_status.to_dict())

  def test_run_command_invalid_fuzzer(self):
    """Test that run_command returns normally (so the task is not retried) but
    records a failure when the testcase's fuzzer no longer exists."""
    self.mock.progression_utask_preprocess.side_effect = (
        errors.InvalidFuzzerError())
    with mock.patch.object(task_rate_limiting.TaskRateLimiter,
                           'record_task') as record_task:
      result = commands.run_command('progression', '123', 'job', {})

    self.assertIsNone(result)
    record_task.assert_called_once_with(success=False)
    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))
    self.assertEqual('errored out', task_status_entities[0].status)

  def test_run_command_already_running(self):
    """Test run_command with another instance currently running."""
    data_types.TaskStatus(
        id='progression 123 job',
        bot_name='another_bot',
        time=test_utils.CURRENT_TIME,
        status='started').put()

    with self.assertRaises(commands.AlreadyRunningError):
      commands.run_command('progression', '123', 'job', {})

    self.assertEqual(0, self.mock.progression_utask_main.call_count)

    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))

    task_status = task_status_entities[0]
    self.assertDictEqual({
        'bot_name': 'another_bot',
        'status': 'started',
        'time': test_utils.CURRENT_TIME,
    }, task_status.to_dict())

  def test_process_command_impl_short_circuit_deleted_testcase(self):
    """Test process_command_impl short-circuits for non-existent testcase."""
    job_name = 'job'
    data_types.Job(name=job_name, platform='LINUX').put()

    result = commands.process_command_impl(
        task_name='progression',
        task_argument='99999',
        job_name=job_name,
        high_end=False,
        is_command_override=False)

    self.assertIsNone(result)
    self.assertEqual(0, self.mock.progression_utask_preprocess.call_count)

  def test_process_command_impl_corpus_pruning_not_short_circuited(self):
    """Test process_command_impl does not short-circuit for corpus_pruning."""
    job_name = 'job'
    data_types.Job(name=job_name, platform='LINUX').put()
    self.mock.corpus_pruning_utask_preprocess.return_value = (
        uworker_msg_pb2.Input(job_type=job_name, fuzzer_name='libfuzzer_proj'))

    commands.process_command_impl(
        task_name='corpus_pruning',
        task_argument='libfuzzer_proj',
        job_name=job_name,
        high_end=False,
        is_command_override=False)

    self.assertEqual(1, self.mock.corpus_pruning_utask_preprocess.call_count)

  @mock.patch(
      'clusterfuzz._internal.bot.tasks.commands.start_web_server_if_needed')
  @mock.patch('clusterfuzz._internal.bot.tasks.utasks.minimize_task.utask_main')
  @mock.patch(
      'clusterfuzz._internal.bot.tasks.utasks.minimize_task.utask_preprocess')
  def test_process_command_impl_minimize_job_override(self, minimize_preprocess,
                                                      minimize_main, _):
    """Verifies minimize tasks run and record status under the override job.

    When a job sets MINIMIZE_JOB_OVERRIDE, process_command_impl must pass the
    override job name and its environment to minimize preprocessing and save
    TaskStatus under the override job rather than the original job.
    """
    data_types.Job(
        name='linux_asan_d8',
        platform='LINUX',
        environment_string='MINIMIZE_JOB_OVERRIDE = linux_asan_d8_min\n').put()
    data_types.Job(
        name='linux_asan_d8_min',
        platform='LINUX',
        environment_string='MIN_VAR = 2\n').put()
    testcase = data_types.Testcase(
        fuzzer_name='js_fuzzer', job_type='linux_asan_d8')
    testcase.put()
    testcase_id = str(testcase.key.id())
    minimize_preprocess.return_value = uworker_msg_pb2.Input(
        job_type='linux_asan_d8_min', testcase_id=testcase_id)

    commands.process_command_impl(
        task_name='minimize',
        task_argument=testcase_id,
        job_name='linux_asan_d8',
        high_end=False,
        is_command_override=False)

    self.assertEqual(1, minimize_preprocess.call_count)
    preprocess_args = minimize_preprocess.call_args[0]
    self.assertEqual(testcase_id, preprocess_args[0])
    self.assertEqual('linux_asan_d8_min', preprocess_args[1])
    self.assertEqual('linux_asan_d8_min', preprocess_args[2]['JOB_NAME'])
    self.assertEqual('2', preprocess_args[2]['MIN_VAR'])
    self.assertEqual(1, minimize_main.call_count)

    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))
    self.assertEqual(
        ndb.Key(data_types.TaskStatus,
                'minimize %s linux_asan_d8_min' % testcase_id),
        task_status_entities[0].key)
    self.assertEqual('finished', task_status_entities[0].status)

  def test_run_command_already_running_expired(self):
    """Test run_command with another instance currently running, but its lease
    has expired."""
    data_types.TaskStatus(
        id='progression 123 job',
        bot_name='another_bot',
        time=datetime.datetime(1970, 1, 1),
        status='started').put()

    self.mock.progression_utask_preprocess.return_value = uworker_msg_pb2.Input(
        job_type='job', testcase_id='123')
    commands.run_command('progression', '123', 'job', {})
    self.assertEqual(1, self.mock.progression_utask_main.call_count)

    task_status_entities = list(data_types.TaskStatus.query())
    self.assertEqual(1, len(task_status_entities))

    task_status = task_status_entities[0]
    self.assertDictEqual({
        'bot_name': 'bot_name',
        'status': 'finished',
        'time': test_utils.CURRENT_TIME,
    }, task_status.to_dict())


class UpdateEnvironmentForJobTest(unittest.TestCase):
  """update_environment_for_job tests."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_basic(self):
    """Basic tests."""
    commands.update_environment_for_job('FUZZ_TEST_TIMEOUT = 123\n'
                                        'MAX_TESTCASES = 5\n'
                                        'B = abcdef\n')
    self.assertEqual(123, environment.get_value('FUZZ_TEST_TIMEOUT'))
    self.assertEqual(5, environment.get_value('MAX_TESTCASES'))
    self.assertEqual('abcdef', environment.get_value('B'))

  def test_timeout_overrides(self):
    """Test timeout overrides."""
    environment.set_value('FUZZ_TEST_TIMEOUT_OVERRIDE', 9001)
    environment.set_value('MAX_TESTCASES_OVERRIDE', 42)
    commands.update_environment_for_job(
        'FUZZ_TEST_TIMEOUT = 123\nMAX_TESTCASES = 5\n')
    self.assertEqual(9001, environment.get_value('FUZZ_TEST_TIMEOUT'))
    self.assertEqual(42, environment.get_value('MAX_TESTCASES'))


@test_utils.with_cloud_emulators('datastore')
class UpdateEnvironmentForTaskTest(unittest.TestCase):
  """Tests setting the process and uworker environment for a task."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_sets_task_job_and_fuzzer_env_for_standalone_caller(self):
    """Populates process env and uworker_env with task, job, and fuzzer vars."""
    job = data_types.Job(name='linux_asan_d8', environment_string='JOB_VAR = 1')
    job.put()
    data_types.Fuzzer(
        name='js_fuzzer',
        additional_environment_string=('FUZZER_DEFAULT = abc\n'
                                       'linux_asan_d8:FUZZER_JOB = xyz\n'
                                       'other_job:IGNORED = nope\n')).put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'fuzz', 'js_fuzzer', job, None, task_id)

    self.assertEqual('linux_asan_d8', job_name)
    self.assertEqual('fuzz', environment.get_value('TASK_NAME'))
    self.assertEqual('js_fuzzer', environment.get_value('TASK_ARGUMENT'))
    self.assertEqual('linux_asan_d8', environment.get_value('JOB_NAME'))
    self.assertEqual(str(task_id), environment.get_value('CF_TASK_ID'))
    self.assertEqual('fuzz', environment.get_value('CF_TASK_NAME'))
    self.assertEqual('js_fuzzer', environment.get_value('CF_TASK_ARGUMENT'))
    self.assertEqual('linux_asan_d8', environment.get_value('CF_TASK_JOB_NAME'))
    self.assertEqual(1, environment.get_value('JOB_VAR'))
    self.assertEqual('abc', environment.get_value('FUZZER_DEFAULT'))
    self.assertEqual('xyz', environment.get_value('FUZZER_JOB'))
    self.assertIsNone(environment.get_value('IGNORED'))
    self.assertEqual('fuzz', uworker_env['TASK_NAME'])
    self.assertEqual('js_fuzzer', uworker_env['TASK_ARGUMENT'])
    self.assertEqual('linux_asan_d8', uworker_env['JOB_NAME'])
    self.assertEqual(task_id, uworker_env['CF_TASK_ID'])
    self.assertEqual('fuzz', uworker_env['CF_TASK_NAME'])
    self.assertEqual('js_fuzzer', uworker_env['CF_TASK_ARGUMENT'])
    self.assertEqual('linux_asan_d8', uworker_env['CF_TASK_JOB_NAME'])
    self.assertEqual('1', uworker_env['JOB_VAR'])
    self.assertEqual('abc', uworker_env['FUZZER_DEFAULT'])
    self.assertEqual('xyz', uworker_env['FUZZER_JOB'])
    self.assertNotIn('IGNORED', uworker_env)

  def test_minimize_job_override_updates_process_and_uworker_env(self):
    """Applies minimize job override to both process env and uworker_env."""
    original_job = data_types.Job(
        name='linux_asan_d8',
        environment_string='MINIMIZE_JOB_OVERRIDE = linux_asan_d8_min\n')
    original_job.put()
    data_types.Job(
        name='linux_asan_d8_min', environment_string='MIN_VAR = 2\n').put()
    testcase = data_types.Testcase(
        fuzzer_name='js_fuzzer', job_type='linux_asan_d8')
    testcase.put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'minimize', str(testcase.key.id()), original_job, testcase, task_id)

    self.assertEqual('linux_asan_d8_min', job_name)
    self.assertEqual('linux_asan_d8_min', environment.get_value('JOB_NAME'))
    self.assertEqual('linux_asan_d8', environment.get_value('CF_TASK_JOB_NAME'))
    self.assertEqual('linux_asan_d8',
                     environment.get_value('ORIGINAL_JOB_NAME'))
    self.assertEqual(2, environment.get_value('MIN_VAR'))
    self.assertEqual('linux_asan_d8_min', uworker_env['JOB_NAME'])
    self.assertEqual('linux_asan_d8_min', uworker_env['CF_TASK_JOB_NAME'])
    self.assertEqual('linux_asan_d8', uworker_env['ORIGINAL_JOB_NAME'])
    self.assertEqual('2', uworker_env['MIN_VAR'])

  def test_minimize_job_override_missing_job_falls_back_to_original_job(self):
    """Verifies minimize falls back when the override job is not in Datastore.

    When MINIMIZE_JOB_OVERRIDE points to a nonexistent job, asserts the
    returned job name, process env, and uworker_env keep the original job's
    name and variables, and ORIGINAL_JOB_NAME is not set.
    """
    original_job = data_types.Job(
        name='linux_asan_d8',
        environment_string=('MINIMIZE_JOB_OVERRIDE = missing_min_job\n'
                            'ORIG_VAR = 1\n'))
    original_job.put()
    testcase = data_types.Testcase(
        fuzzer_name='js_fuzzer', job_type='linux_asan_d8')
    testcase.put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'minimize', str(testcase.key.id()), original_job, testcase, task_id)

    self.assertEqual('linux_asan_d8', job_name)
    self.assertEqual('linux_asan_d8', environment.get_value('JOB_NAME'))
    self.assertEqual('linux_asan_d8', environment.get_value('CF_TASK_JOB_NAME'))
    self.assertEqual(1, environment.get_value('ORIG_VAR'))
    self.assertIsNone(environment.get_value('ORIGINAL_JOB_NAME'))
    self.assertEqual('linux_asan_d8', uworker_env['JOB_NAME'])
    self.assertEqual('1', uworker_env['ORIG_VAR'])
    self.assertNotIn('ORIGINAL_JOB_NAME', uworker_env)

  def test_minimize_fuzzer_override_uses_override_fuzzer_env(self):
    """Verifies MINIMIZE_FUZZER_OVERRIDE replaces the testcase's fuzzer env.

    When a minimize job defines MINIMIZE_FUZZER_OVERRIDE, asserts the override
    fuzzer's additional env vars are added to process env and uworker_env while
    the testcase's original fuzzer env vars are ignored.
    """
    job = data_types.Job(
        name='linux_asan_d8',
        environment_string='MINIMIZE_FUZZER_OVERRIDE = override_fuzzer\n')
    job.put()
    data_types.Fuzzer(
        name='orig_fuzzer',
        additional_environment_string='ORIG_FUZZER_VAR = no\n').put()
    data_types.Fuzzer(
        name='override_fuzzer',
        additional_environment_string='OVERRIDE_FUZZER_VAR = yes\n').put()
    testcase = data_types.Testcase(
        fuzzer_name='orig_fuzzer', job_type='linux_asan_d8')
    testcase.put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'minimize', str(testcase.key.id()), job, testcase, task_id)

    self.assertEqual('linux_asan_d8', job_name)
    self.assertEqual('yes', environment.get_value('OVERRIDE_FUZZER_VAR'))
    self.assertEqual('yes', uworker_env['OVERRIDE_FUZZER_VAR'])
    self.assertIsNone(environment.get_value('ORIG_FUZZER_VAR'))
    self.assertNotIn('ORIG_FUZZER_VAR', uworker_env)

  def test_engine_fuzzer_job_skips_fuzzer_additional_env(self):
    """Verifies engine-fuzzer jobs (e.g. libFuzzer) ignore fuzzer env vars.

    Asserts the job's own environment variables are still applied, while the
    fuzzer's additional env vars are omitted from process env and uworker_env.
    """
    job = data_types.Job(
        name='libfuzzer_asan_linux', environment_string='JOB_VAR = 1\n')
    job.put()
    data_types.Fuzzer(
        name='libFuzzer',
        additional_environment_string='FUZZER_VAR = skipped\n').put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'fuzz', 'libFuzzer', job, None, task_id)

    self.assertEqual('libfuzzer_asan_linux', job_name)
    self.assertEqual(1, environment.get_value('JOB_VAR'))
    self.assertIsNone(environment.get_value('FUZZER_VAR'))
    self.assertNotIn('FUZZER_VAR', uworker_env)

  def test_minimize_job_override_applies_overridden_job_fuzzer_env(self):
    """Verifies job-prefixed fuzzer env vars match the minimize override job.

    Fuzzer additional env strings support `job_name:VAR = value` lines. When a
    minimize job overrides the job, asserts default vars and vars prefixed with
    the override job are applied, while vars prefixed with the original job are
    ignored.
    """
    original_job = data_types.Job(
        name='linux_asan_d8',
        environment_string='MINIMIZE_JOB_OVERRIDE = linux_asan_d8_min\n')
    original_job.put()
    data_types.Job(name='linux_asan_d8_min', environment_string='').put()
    data_types.Fuzzer(
        name='js_fuzzer',
        additional_environment_string=(
            'FUZZER_DEFAULT = shared\n'
            'linux_asan_d8:ORIG_ONLY = no\n'
            'linux_asan_d8_min:MIN_ONLY = yes\n')).put()
    testcase = data_types.Testcase(
        fuzzer_name='js_fuzzer', job_type='linux_asan_d8')
    testcase.put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    uworker_env, job_name = commands.update_environment_for_task(
        'minimize', str(testcase.key.id()), original_job, testcase, task_id)

    self.assertEqual('linux_asan_d8_min', job_name)
    self.assertEqual('shared', environment.get_value('FUZZER_DEFAULT'))
    self.assertEqual('yes', environment.get_value('MIN_ONLY'))
    self.assertIsNone(environment.get_value('ORIG_ONLY'))
    self.assertEqual('shared', uworker_env['FUZZER_DEFAULT'])
    self.assertEqual('yes', uworker_env['MIN_ONLY'])
    self.assertNotIn('ORIG_ONLY', uworker_env)

  def test_skips_redundant_task_env_writes(self):
    """Verifies task env vars are only written when unset or changed.

    Asserts environment.set_value is called once for TASK_NAME and JOB_NAME on
    a fresh environment, skipped when called again with identical values, and
    called only for changed keys when a value differs.
    """
    job = data_types.Job(name='linux_asan_d8', environment_string='JOB_VAR = 1')
    job.put()
    other_job = data_types.Job(
        name='linux_asan_v8', environment_string='JOB_VAR = 1')
    other_job.put()
    task_id = uuid.UUID('12345678-1234-5678-1234-567812345678')

    with mock.patch.object(
        environment, 'set_value', wraps=environment.set_value) as set_value:
      commands.update_environment_for_task('fuzz', 'js_fuzzer', job, None,
                                           task_id)

    written_keys = [call.args[0] for call in set_value.call_args_list]
    self.assertEqual(1, written_keys.count('TASK_NAME'))
    self.assertEqual(1, written_keys.count('JOB_NAME'))

    with mock.patch.object(
        environment, 'set_value', wraps=environment.set_value) as set_value:
      commands.update_environment_for_task('fuzz', 'js_fuzzer', job, None,
                                           task_id)

    rewritten_keys = [call.args[0] for call in set_value.call_args_list]
    self.assertNotIn('TASK_NAME', rewritten_keys)
    self.assertNotIn('JOB_NAME', rewritten_keys)

    with mock.patch.object(
        environment, 'set_value', wraps=environment.set_value) as set_value:
      commands.update_environment_for_task('fuzz', 'js_fuzzer', other_job, None,
                                           task_id)

    updated_keys = [call.args[0] for call in set_value.call_args_list]
    self.assertNotIn('TASK_NAME', updated_keys)
    self.assertEqual(1, updated_keys.count('JOB_NAME'))


class IsSupportedCpuArchForJobTest(unittest.TestCase):
  """Tests for is_supported_cpu_arch_for_job."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.get_target_cpu_arch',
    ])

  def test_no_bot_cpu_arch(self):
    """Test when no cpu arch is defined on bot."""
    self.mock.get_target_cpu_arch.return_value = None
    environment.set_value('CPU_ARCH', 'arm64')
    self.assertTrue(commands.is_supported_cpu_arch_for_job())

  def test_no_job_cpu_arch_requirement(self):
    """Test when job specifies no CPU_ARCH requirement."""
    self.mock.get_target_cpu_arch.return_value = 'arm64'
    environment.set_value('CPU_ARCH', None)
    self.assertTrue(commands.is_supported_cpu_arch_for_job())

  def test_matching_single_string(self):
    """Test when job specifies matching single string CPU_ARCH."""
    self.mock.get_target_cpu_arch.return_value = 'arm64'
    environment.set_value('CPU_ARCH', 'arm64')
    self.assertTrue(commands.is_supported_cpu_arch_for_job())

  def test_non_matching_single_string(self):
    """Test when job specifies non-matching single string CPU_ARCH."""
    self.mock.get_target_cpu_arch.return_value = 'arm64'
    environment.set_value('CPU_ARCH', 'x86_64')
    self.assertFalse(commands.is_supported_cpu_arch_for_job())

  def test_matching_comma_separated_string(self):
    """Test when job specifies comma-separated CPU_ARCH."""
    self.mock.get_target_cpu_arch.return_value = 'arm64'
    environment.set_value('CPU_ARCH', 'x86_64, arm64')
    self.assertTrue(commands.is_supported_cpu_arch_for_job())

  def test_matching_list(self):
    """Test when job specifies a list of supported architectures."""
    self.mock.get_target_cpu_arch.return_value = 'arm64'
    environment.set_value('CPU_ARCH', ['x86_64', 'arm64'])
    self.assertTrue(commands.is_supported_cpu_arch_for_job())


@test_utils.with_cloud_emulators('datastore')
class TworkerNonFuzzGuardsCommandTest(unittest.TestCase):
  """Tests for tworker non-fuzz preprocessing guards."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.base.tasks.add_utask_main',
        'clusterfuzz._internal.base.tasks.get_utask_main_queue_size',
        'clusterfuzz._internal.bot.tasks.commands.cleanup_task_state',
        'clusterfuzz._internal.bot.tasks.commands.start_web_server_if_needed',
        'clusterfuzz._internal.bot.tasks.utasks.tworker_preprocess',
        'clusterfuzz._internal.system.environment.get_platform_id',
        'clusterfuzz._internal.system.environment.get_target_cpu_arch',
        'clusterfuzz._internal.system.environment.platform',
        'time.sleep',
    ])
    self.mock.get_utask_main_queue_size.return_value = 0
    self.mock.get_platform_id.return_value = 'linux'
    self.mock.get_target_cpu_arch.return_value = 'x86_64'
    self.mock.platform.return_value = 'LINUX'
    self.mock.tworker_preprocess.return_value = (
        'https://example.com/uworker_in', 'https://example.com/uworker_out')

    os.environ['BOT_NAME'] = 'clusterfuzz-android-emulator-1'
    os.environ['FAIL_WAIT'] = '1'

    data_types.Job(
        name='android_emu_swarming',
        platform='ANDROID_EMULATOR',
        environment_string='IS_SWARMING_JOB = True\nCPU_ARCH = arm64\n').put()
    self.testcase = test_utils.create_generic_testcase()
    self.testcase.job_type = 'android_emu_swarming'
    self.testcase.platform = 'android'
    self.testcase.platform_id = 'android:aluminium'
    self.testcase.put()

  def test_tworker_preprocesses_non_linux_arm64_testcase(self):
    """Tests that a Linux x86_64 tworker preprocesses an Android arm64 UTask."""
    os.environ['TWORKER'] = 'True'

    commands.process_command_impl(
        task_name='minimize',
        task_argument=str(self.testcase.key.id()),
        job_name='android_emu_swarming',
        high_end=False,
        is_command_override=False,
        queue='jobs-android-emulator')

    self.mock.add_task.assert_not_called()
    self.mock.tworker_preprocess.assert_called_once()
    self.mock.add_utask_main.assert_called_once_with(
        'minimize', 'https://example.com/uworker_in', 'android_emu_swarming',
        None, 'utask_main-swarming')

  def test_tworker_preprocesses_mac_arm64_testcase_into_platform_queue(self):
    """Tests that a Linux x86_64 tworker pulling from jobs-mac-arm64 routes
    preprocessed MAC_ARM64 UTasks to utask_main-swarming-mac-arm64."""
    os.environ['TWORKER'] = 'True'
    data_types.Job(
        name='mac_arm64_swarming',
        platform='MAC_ARM64',
        environment_string='IS_SWARMING_JOB = True\n').put()
    testcase = test_utils.create_generic_testcase()
    testcase.job_type = 'mac_arm64_swarming'
    testcase.platform = 'mac'
    testcase.platform_id = 'mac'
    testcase.put()

    commands.process_command_impl(
        task_name='minimize',
        task_argument=str(testcase.key.id()),
        job_name='mac_arm64_swarming',
        high_end=False,
        is_command_override=False,
        queue='jobs-mac-arm64')

    self.mock.add_task.assert_not_called()
    self.mock.get_utask_main_queue_size.assert_called_once_with(
        'utask_main-swarming-mac-arm64')
    self.mock.tworker_preprocess.assert_called_once()
    self.mock.add_utask_main.assert_called_once_with(
        'minimize', 'https://example.com/uworker_in', 'mac_arm64_swarming',
        None, 'utask_main-swarming-mac-arm64')

  @mock.patch('clusterfuzz._internal.datastore.data_handler.update_task_status')
  @mock.patch('clusterfuzz._internal.bot.tasks.impact_task.execute_task')
  def test_tworker_trusted_task_is_dropped(self, mock_impact_execute,
                                           mock_update_status):
    """Tests that a non-Swarming TrustedTask on a tworker is dropped."""
    os.environ['TWORKER'] = 'True'
    data_types.Job(name='linux_batch_job', platform='LINUX').put()
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()

    result = commands.run_command('impact', str(self.testcase.key.id()),
                                  'linux_batch_job', {})
    self.assertIsNone(result)
    mock_impact_execute.assert_not_called()
    mock_update_status.assert_not_called()

  @mock.patch(
      'clusterfuzz._internal.base.tasks.full_utask_task_model',
      return_value=False)
  def test_wrong_platform_requeues_to_target_platform_topic_on_os_versioned_bot(
      self, unused_mock_utask):
    """Tests platform mismatch on Ubuntu 24.04 bot re-queues to target topic."""
    os.environ['BASE_OS_VERSION'] = 'ubuntu-24-04'
    data_types.Job(name='windows_asan_chrome', platform='WINDOWS').put()

    result = commands.process_command_impl(
        task_name='minimize',
        task_argument=str(self.testcase.key.id()),
        job_name='windows_asan_chrome',
        high_end=False,
        is_command_override=False,
        queue='jobs-linux')

    self.assertIsNone(result)
    self.mock.add_task.assert_called_once_with('minimize',
                                               str(self.testcase.key.id()),
                                               'windows_asan_chrome',
                                               'jobs-windows')

  @mock.patch(
      'clusterfuzz._internal.base.tasks.full_utask_task_model',
      return_value=False)
  def test_wrong_subqueue_platform_requeues_preserving_subqueue_suffix(
      self, unused_mock_utask):
    """Tests subqueue platform mismatch preserves full subqueue topic suffix."""
    os.environ['BASE_OS_VERSION'] = 'ubuntu-24-04'
    data_types.Job(name='windows_gpu_chrome', platform='WINDOWS:GPU').put()

    result = commands.process_command_impl(
        task_name='minimize',
        task_argument=str(self.testcase.key.id()),
        job_name='windows_gpu_chrome',
        high_end=True,
        is_command_override=False,
        queue='high-end-jobs-linux')

    self.assertIsNone(result)
    self.mock.add_task.assert_called_once_with('minimize',
                                               str(self.testcase.key.id()),
                                               'windows_gpu_chrome',
                                               'high-end-jobs-windows-gpu')

  @mock.patch('clusterfuzz._internal.datastore.data_handler.update_task_status')
  @mock.patch('clusterfuzz._internal.bot.tasks.impact_task.execute_task')
  def test_tworker_swarming_trusted_task_dropped_when_flag_disabled(
      self, mock_impact_execute, mock_update_status):
    """Tests that a Swarming TrustedTask is dropped when the flag is off."""
    os.environ['TWORKER'] = 'True'
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=False).put()

    result = commands.run_command('impact', str(self.testcase.key.id()),
                                  'android_emu_swarming', {})
    self.assertIsNone(result)
    mock_impact_execute.assert_not_called()
    mock_update_status.assert_not_called()

  @mock.patch(
      'clusterfuzz._internal.datastore.data_handler.update_task_status',
      return_value=True)
  @mock.patch('clusterfuzz._internal.bot.tasks.impact_task.execute_task')
  def test_tworker_executes_swarming_trusted_task(self, mock_impact_execute,
                                                  mock_update_status):
    """Tests that a Linux x86_64 tworker runs a Swarming TrustedTask through
    full command processing."""
    os.environ['TWORKER'] = 'True'
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()

    commands.process_command_impl(
        task_name='impact',
        task_argument=str(self.testcase.key.id()),
        job_name='android_emu_swarming',
        high_end=False,
        is_command_override=False,
        queue='jobs-android-emulator')

    self.mock.add_task.assert_not_called()
    self.assertEqual('arm64', environment.get_value('CPU_ARCH'))
    mock_impact_execute.assert_called_once_with(
        str(self.testcase.key.id()), 'android_emu_swarming')
    self.assertEqual(2, mock_update_status.call_count)

  @mock.patch(
      'clusterfuzz._internal.datastore.data_handler.update_task_status',
      return_value=True)
  @mock.patch('clusterfuzz._internal.bot.tasks.unpack_task.execute_task')
  def test_tworker_executes_swarming_unpack_task(self, mock_unpack_execute,
                                                 mock_update_status):
    """Tests that a Linux x86_64 tworker runs non-testcase-based unpack through
    full command processing."""
    os.environ['TWORKER'] = 'True'
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()

    commands.process_command_impl(
        task_name='unpack',
        task_argument='999',
        job_name='android_emu_swarming',
        high_end=False,
        is_command_override=False,
        queue='jobs-android-emulator')

    self.mock.add_task.assert_not_called()
    self.assertEqual('arm64', environment.get_value('CPU_ARCH'))
    mock_unpack_execute.assert_called_once_with('999', 'android_emu_swarming')
    self.assertEqual(2, mock_update_status.call_count)


@test_utils.with_cloud_emulators('datastore')
class ProcessCommandImplTaskDurationTest(unittest.TestCase):
  """Tests for TASK_LEASE_SECONDS propagation in process_command_impl."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.commands.cleanup_task_state',
        'clusterfuzz._internal.bot.tasks.commands.run_command',
        'clusterfuzz._internal.bot.tasks.commands.start_web_server_if_needed',
    ])
    os.environ['TWORKER'] = 'True'
    os.environ['BOT_NAME'] = 'bot_name'
    os.environ['FAIL_WAIT'] = '1'
    self.testcase = test_utils.create_generic_testcase()
    self.testcase.put()

  def test_sets_default_task_lease_seconds_by_command(self):
    """Populates uworker_env TASK_LEASE_SECONDS from command duration."""
    data_types.Job(name='default_job', platform='LINUX').put()

    commands.process_command_impl(
        task_name='regression',
        task_argument=str(self.testcase.key.id()),
        job_name='default_job',
        high_end=False,
        is_command_override=False)
    regression_env = self.mock.run_command.call_args[0][3]
    self.assertEqual('86400', regression_env['TASK_LEASE_SECONDS'])

    commands.process_command_impl(
        task_name='minimize',
        task_argument=str(self.testcase.key.id()),
        job_name='default_job',
        high_end=False,
        is_command_override=False)
    minimize_env = self.mock.run_command.call_args[0][3]
    self.assertEqual('21600', minimize_env['TASK_LEASE_SECONDS'])

  def test_preserves_job_task_lease_seconds_override(self):
    """Preserves explicit TASK_LEASE_SECONDS configured on the job."""
    data_types.Job(
        name='override_job',
        platform='LINUX',
        environment_string='TASK_LEASE_SECONDS = 43200\n').put()

    commands.process_command_impl(
        task_name='regression',
        task_argument=str(self.testcase.key.id()),
        job_name='override_job',
        high_end=False,
        is_command_override=False)
    override_env = self.mock.run_command.call_args[0][3]
    self.assertEqual('43200', override_env['TASK_LEASE_SECONDS'])

  def test_overwrites_invalid_job_task_lease_seconds_with_default(self):
    """Overwrites blank or malformed job TASK_LEASE_SECONDS with command default."""
    for idx, env_str in enumerate([
        'TASK_LEASE_SECONDS = \n',
        'TASK_LEASE_SECONDS = invalid\n',
        'TASK_LEASE_SECONDS = 0\n',
        'TASK_LEASE_SECONDS = True\n',
    ]):
      with self.subTest(env_str=env_str):
        job_name = f'invalid_lease_job_{idx}'
        data_types.Job(
            name=job_name, platform='LINUX', environment_string=env_str).put()

        commands.process_command_impl(
            task_name='regression',
            task_argument=str(self.testcase.key.id()),
            job_name=job_name,
            high_end=False,
            is_command_override=False)
        env = self.mock.run_command.call_args[0][3]
        self.assertEqual('86400', env['TASK_LEASE_SECONDS'])

  def test_preserves_env_task_lease_seconds_on_non_tworker(self):
    """Preserves TASK_LEASE_SECONDS from os.environ on a local non-tworker bot."""
    os.environ.pop('TWORKER', None)
    os.environ['OS_OVERRIDE'] = 'LINUX'
    os.environ['TASK_LEASE_SECONDS'] = '43200'
    self.testcase.platform_id = None
    self.testcase.put()
    data_types.Job(name='local_job', platform='LINUX').put()

    commands.process_command_impl(
        task_name='minimize',
        task_argument=str(self.testcase.key.id()),
        job_name='local_job',
        high_end=False,
        is_command_override=False)
    local_env = self.mock.run_command.call_args[0][3]
    self.assertEqual('43200', local_env['TASK_LEASE_SECONDS'])


class CleanupTaskStateTest(unittest.TestCase):
  """Tests for cleanup_task_state."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.python_gc',
        'clusterfuzz._internal.fuzzing.leak_blacklist.clear_local_blacklist_if_exists',
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.clear_cache',
        'clusterfuzz._internal.system.environment.reset_current_memory_tool_options',
        'clusterfuzz._internal.system.process_handler.cleanup_stale_processes',
        'clusterfuzz._internal.system.shell.clear_build_urls_directory',
        'clusterfuzz._internal.system.shell.clear_crash_stacktraces_directory',
        'clusterfuzz._internal.system.shell.clear_device_temp_directories',
        'clusterfuzz._internal.system.shell.clear_system_temp_directory',
        'clusterfuzz._internal.system.shell.clear_temp_directory',
        'clusterfuzz._internal.system.shell.clear_testcase_directories',
    ])

  def test_clears_apk_symbol_resolver_cache_on_non_tworker(self):
    """Clears the APK symbol resolver cache on non-tworker bots."""
    os.environ.pop('TWORKER', None)

    commands.cleanup_task_state()

    self.mock.clear_cache.assert_called_once_with()

  def test_does_not_clear_apk_symbol_resolver_cache_on_tworker(self):
    """Skips cleanup, including APK cache clearing, on tworker bots."""
    os.environ['TWORKER'] = 'True'

    commands.cleanup_task_state()

    self.mock.clear_cache.assert_not_called()
