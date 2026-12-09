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
"""Tests for tasks."""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import pubsub
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils

# Retry every task for 3 times by default to capture non-deterministic crashes.
_NUM_TRIALS = 3


class RedoTestcaseTest(unittest.TestCase):
  """Test redo_testcase()."""

  def test_invalid_task(self):
    """Raise an exception on an invalid task."""
    with self.assertRaises(tasks.InvalidRedoTask) as cm:
      tasks.redo_testcase(None, ['blame', 'rand'], 'test@user.com')

    self.assertEqual("The task 'rand' is invalid.", str(cm.exception))


@test_utils.integration
@test_utils.with_cloud_emulators('datastore', 'pubsub')
class GetTaskTest(unittest.TestCase):
  """GetTask tests."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.persistent_cache.get_value',
        'clusterfuzz._internal.base.persistent_cache.set_value',
        'clusterfuzz._internal.base.utils.utcnow',
        'time.sleep',
    ])

    self.mock.get_value.return_value = None
    self.mock.sleep.return_value = None
    data_types.Job(name='job').put()

    client = pubsub.PubSubClient()
    topic = pubsub.topic_name('test-clusterfuzz', 'jobs-linux')
    client.create_topic(topic)
    client.create_subscription(
        pubsub.subscription_name('test-clusterfuzz', 'jobs-linux'), topic)

    topic = pubsub.topic_name('test-clusterfuzz', 'high-end-jobs-linux')
    client.create_topic(topic)
    client.create_subscription(
        pubsub.subscription_name('test-clusterfuzz', 'high-end-jobs-linux'),
        topic)

    self.mock.utcnow.return_value = test_utils.CURRENT_TIME.replace(
        microsecond=0)

  def test_high_end(self):
    """Test high end tasks."""
    environment.set_value('THREAD_MULTIPLIER', 4)
    tasks.add_task(
        'test', 'high', 'job', queue='high-end-jobs-linux', wait_time=0)
    tasks.add_task('test', 'normal', 'job', queue='jobs-linux', wait_time=0)

    task = tasks.get_task()
    self.assertEqual('test', task.command)
    self.assertEqual('high', task.argument)
    self.assertEqual('job', task.job)
    self.assertEqual('high-end-jobs-linux', task.queue)
    self.assertEqual('test high job high-end-jobs-linux', task.payload())

  def test_regular(self):
    """Test regular tasks."""
    environment.set_value('THREAD_MULTIPLIER', 1)
    tasks.add_task(
        'test', 'high', 'job', queue='high-end-jobs-linux', wait_time=0)
    tasks.add_task('test', 'normal', 'job', queue='jobs-linux', wait_time=0)

    task = tasks.get_task()
    self.assertEqual('test', task.command)
    self.assertEqual('normal', task.argument)
    self.assertEqual('job', task.job)
    self.assertEqual('jobs-linux', task.queue)
    self.assertEqual('test normal job jobs-linux', task.payload())

  def test_preemptible(self):
    """Test preemptible bot tasks."""
    environment.set_value('PREEMPTIBLE', True)
    environment.set_value('THREAD_MULTIPLIER', 1)
    tasks.add_task(
        'test', 'high', 'job', queue='high-end-jobs-linux', wait_time=0)
    tasks.add_task('test', 'normal', 'job', queue='jobs-linux', wait_time=0)

    task = tasks.get_task()
    self.assertIsNone(task)

  def test_defer(self):
    """Test deferring tasks which shouldn't be run yet."""
    tasks.add_task('test', 'normal1', 'job', wait_time=60)
    tasks.add_task('test', 'normal2', 'job', wait_time=600)
    tasks.add_task('test', 'normal3', 'job', wait_time=700)
    tasks.add_task('test', 'normal4', 'job', wait_time=0)

    with mock.patch.object(pubsub.ReceivedMessage,
                           'modify_ack_deadline') as mock_modify:
      task = tasks.get_task()
      self.assertEqual('test', task.command)
      self.assertEqual('normal4', task.argument)
      self.assertEqual('job', task.job)
      self.assertEqual('jobs-linux', task.queue)
      self.assertEqual('test normal4 job jobs-linux', task.payload())

      self.assertEqual(3, mock_modify.call_count)
      mock_modify.assert_has_calls([
          mock.call(60),
          mock.call(600),
          mock.call(600),
      ])

  def test_command_override(self):
    """Test command override."""
    environment.set_value('COMMAND_OVERRIDE', 'test override job')
    tasks.add_task('test', 'normal', 'job', wait_time=0)

    task = tasks.get_task()
    self.assertEqual('test', task.command)
    self.assertEqual('override', task.argument)
    self.assertEqual('job', task.job)
    self.assertEqual(None, task.queue)
    self.assertEqual('test override job None', task.payload())


class LeaseTaskTest(unittest.TestCase):
  """Tests for leasing tasks."""

  def setUp(self):
    helpers.patch_environ(self)

    helpers.patch(self, [
        'clusterfuzz._internal.datastore.data_handler.update_heartbeat',
        'time.time',
    ])

    self.temp_dir = tempfile.mkdtemp()
    os.environ['CACHE_DIR'] = self.temp_dir
    self.mock.time.return_value = 1337

  def tearDown(self):
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_lease_finish_before_latest(self):
    """Test leasing a task and finishing before the latest time."""
    message = mock.MagicMock()
    message.attributes = {
        'command': 'cmd',
        'argument': 'arg',
        'job': 'job',
        'eta': time.time(),
    }

    task = tasks.PubSubTask(message)
    self.mock.time.side_effect = [0, 0, 0, 600, 1200]

    with task.lease() as thread:
      self.assertEqual('21600', os.environ['TASK_LEASE_SECONDS'])

    self.assertEqual(1, message.modify_ack_deadline.call_count)
    message.modify_ack_deadline.assert_has_calls([
        mock.call(600),
    ])

    self.assertFalse(thread.is_alive())
    self.assertEqual(1, message.ack.call_count)

  def test_lease_reach_latest(self):
    """Test leasing a task and reaching the maximum lease time."""
    message = mock.MagicMock()
    message.attributes = {
        'command': 'cmd',
        'argument': 'arg',
        'job': 'job',
        'eta': time.time(),
    }

    task = tasks.PubSubTask(message)

    event = mock.MagicMock()
    event.wait.side_effect = [False, False, False]
    self.mock.time.side_effect = [
        0, 0, 0, 600, tasks.TASK_LEASE_SECONDS - 30, tasks.TASK_LEASE_SECONDS
    ]

    with task.lease(_event=event) as thread:
      self.assertEqual('21600', os.environ['TASK_LEASE_SECONDS'])
      thread.join()

    self.assertEqual(3, message.modify_ack_deadline.call_count)
    # Last extension should be until TASK_LEASE_SECONDS.
    message.modify_ack_deadline.assert_has_calls([
        mock.call(600),
        mock.call(600),
        mock.call(30),
    ])

    self.assertEqual(1, message.ack.call_count)
    self.assertFalse(thread.is_alive())

  def test_lease_exception(self):
    """Test lease with an exception during the task."""
    message = mock.MagicMock()
    message.attributes = {
        'command': 'cmd',
        'argument': 'arg',
        'job': 'job',
        'eta': time.time(),
    }

    task = tasks.PubSubTask(message)

    class Error(Exception):
      """Fake error."""

    with self.assertRaises(Error):
      with task.lease() as thread:
        raise Error

    self.assertFalse(thread.is_alive())
    self.assertEqual(0, message.ack.call_count)


@test_utils.with_cloud_emulators('datastore')
class QueueForTestcaseTest(unittest.TestCase):
  """Tests for queue_for_testcase."""

  def setUp(self):
    helpers.patch_environ(self)

    data_types.Job(name='job_linux', platform='LINUX').put()
    data_types.Job(name='job_project', platform='PROJECT_LINUX_LIB').put()

  def test_regular_queue(self):
    """Test testcase with regular queue."""
    t = data_types.Testcase(job_type='job_linux', queue='old')
    self.assertEqual('jobs-linux', tasks.queue_for_testcase(t))

    t = data_types.Testcase(job_type='job_project', queue='old')
    self.assertEqual('jobs-project-linux-lib', tasks.queue_for_testcase(t))

  def test_high_end_queue(self):
    """Test testcase with high end queue."""
    t = data_types.Testcase(job_type='job_linux', queue='high-end-jobs')
    self.assertEqual('high-end-jobs-linux', tasks.queue_for_testcase(t))

    t = data_types.Testcase(job_type='job_project', queue='high-end-jobs')
    self.assertEqual('high-end-jobs-project-linux-lib',
                     tasks.queue_for_testcase(t))


@test_utils.with_cloud_emulators('datastore', 'pubsub')
class ExternalTasksTest(unittest.TestCase):
  """Tests for adding external tasks."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.blobs.read_key',
    ])

    self.mock.read_key.return_value = b'reproducer'

    self.client = pubsub.PubSubClient()
    self.topic = pubsub.topic_name('proj', 'repro')
    self.client.create_topic(self.topic)
    self.subscription = pubsub.subscription_name('proj', 'repro')
    self.client.create_subscription(self.subscription, self.topic)

    data_types.Job(
        name='libfuzzer_asan_blah_external',
        platform='LINUX',
        environment_string=(
            'RELEASE_BUILD_BUCKET_PATH = gs://bucket/a/b/release-([0-9]+).zip\n'
            'PROJECT_NAME = proj\n'),
        external_reproduction_topic=self.topic,
        external_updates_subscription='projects/proj/subscriptions/updates'
    ).put()

    data_types.Job(
        name='libfuzzer_msan_blah_external',
        platform='LINUX',
        environment_string=('FUZZ_TARGET_BUILD_BUCKET_PATH = '
                            'gs://bucket/a/b/%TARGET%/release-([0-9]+).zip\n'
                            'PROJECT_NAME = proj\n'),
        external_reproduction_topic=self.topic,
        external_updates_subscription='projects/proj/subscriptions/updates'
    ).put()

    data_types.FuzzTarget(
        id='libFuzzer_abc', engine='libFuzzer', binary='abc').put()

    self.testcase_0 = data_types.Testcase(
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_abc',
        crash_revision=1336,
        minimized_keys='key')
    self.testcase_0.set_metadata('last_tested_revision', 1337)
    self.testcase_0.put()

    self.testcase_1 = data_types.Testcase(
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='libFuzzer_abc',
        crash_revision=1336,
        fuzzed_keys='key')
    self.testcase_1.put()

  def test_progression_0(self):
    """Test adding a ASAN progression (reproduction) task."""
    tasks.add_task('progression', self.testcase_0.key.id(),
                   'libfuzzer_asan_blah_external')

    messages = self.client.pull_from_subscription(
        self.subscription, max_messages=1)
    self.assertEqual(1, len(messages))

    message = messages[0]
    self.assertEqual(b'reproducer', message.data)
    self.assertDictEqual({
        'buildPath': 'gs://bucket/a/b/release-([0-9]+).zip',
        'fuzzer': 'libFuzzer',
        'job': 'libfuzzer_asan_blah_external',
        'minRevisionAbove': '1337',
        'project': 'proj',
        'sanitizer': 'address',
        'target': 'abc',
        'testcaseId': str(self.testcase_0.key.id()),
        'numTrials': str(_NUM_TRIALS),
    }, message.attributes)

  def test_progression_1(self):
    """Test adding an MSAN progression (reproduction) task."""
    tasks.add_task('progression', self.testcase_1.key.id(),
                   'libfuzzer_msan_blah_external')

    messages = self.client.pull_from_subscription(
        self.subscription, max_messages=1)
    self.assertEqual(1, len(messages))

    message = messages[0]
    self.assertEqual(b'reproducer', message.data)
    self.assertDictEqual({
        'buildPath': 'gs://bucket/a/b/%TARGET%/release-([0-9]+).zip',
        'fuzzer': 'libFuzzer',
        'job': 'libfuzzer_msan_blah_external',
        'minRevisionAbove': '1336',
        'project': 'proj',
        'sanitizer': 'memory',
        'target': 'abc',
        'testcaseId': str(self.testcase_1.key.id()),
        'numTrials': str(_NUM_TRIALS),
    }, message.attributes)

  def test_not_progression(self):
    """Test trying to add a task that isn't progression."""
    tasks.add_task('impact', self.testcase_1.key.id(),
                   'libfuzzer_msan_blah_external')

    messages = self.client.pull_from_subscription(
        self.subscription, max_messages=1)
    self.assertEqual(0, len(messages))


@test_utils.with_cloud_emulators('datastore', 'pubsub')
class RedoTestcaseSwarmingTest(unittest.TestCase):
  """Tests for redo_testcase on Swarming jobs."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.base.utils.current_date_time',
    ])
    self.mock.current_date_time.return_value = '2026-01-01 00:00:00 UTC'
    data_types.Job(
        name='android_emu_swarming',
        platform='ANDROID_EMULATOR',
        environment_string='IS_SWARMING_JOB = True\n').put()
    self.testcase = test_utils.create_generic_testcase()
    self.testcase.job_type = 'android_emu_swarming'
    self.testcase.queue = 'jobs-android-emulator'
    self.testcase.is_impact_set_flag = True
    self.testcase.set_metadata('potentially_flaky', True, update_testcase=False)
    self.testcase.set_metadata('blame_pending', False, update_testcase=False)
    self.testcase.put()

  def test_redo_schedules_impact_and_blame_when_swarming_enabled(self):
    """Tests that redoing impact and blame schedules them on Swarming jobs."""
    data_types.FeatureFlag(id='swarming_remote_execution', enabled=True).put()

    tasks.redo_testcase(self.testcase, ['impact', 'blame'], 'user@example.com')

    self.assertEqual([
        mock.call(
            'impact',
            self.testcase.key.id(),
            'android_emu_swarming',
            'jobs-android-emulator',
            wait_time=0),
        mock.call(
            'blame',
            self.testcase.key.id(),
            'android_emu_swarming',
            'jobs-android-emulator',
            wait_time=0),
    ], self.mock.add_task.call_args_list)
    testcase = self.testcase.key.get()
    self.assertFalse(testcase.is_impact_set_flag)
    self.assertTrue(testcase.get_metadata('blame_pending'))


@test_utils.with_cloud_emulators('datastore', 'pubsub')
class OsVersionedTopicAndSubscriptionIntegrationTest(unittest.TestCase):
  """End-to-end Pub/Sub emulator tests for OS-versioned worker routing."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.persistent_cache.get_value',
        'clusterfuzz._internal.base.persistent_cache.set_value',
        'clusterfuzz._internal.base.tasks.full_utask_task_model',
        'clusterfuzz._internal.base.utils.utcnow',
        'time.sleep',
    ])
    self.mock.get_value.return_value = None
    self.mock.full_utask_task_model.return_value = False
    self.mock.sleep.return_value = None
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME.replace(
        microsecond=0)

    os.environ['OS_OVERRIDE'] = 'LINUX'
    os.environ['BASE_OS_VERSION'] = 'ubuntu-24-04'
    os.environ['THREAD_MULTIPLIER'] = '1'
    os.environ['FAIL_WAIT'] = '1'

    data_types.Job(
        name='libfuzzer_asan_g3_u24',
        platform='LINUX',
        base_os_version='ubuntu-24-04').put()

    self.client = pubsub.PubSubClient()
    jobs_topic = pubsub.topic_name('test-clusterfuzz', 'jobs-linux')
    self.client.create_topic(jobs_topic)
    self.client.create_subscription(
        pubsub.subscription_name('test-clusterfuzz', 'jobs-linux-ubuntu-24-04'),
        jobs_topic)

    high_end_topic = pubsub.topic_name('test-clusterfuzz',
                                       'high-end-jobs-linux')
    self.client.create_topic(high_end_topic)
    self.client.create_subscription(
        pubsub.subscription_name('test-clusterfuzz',
                                 'high-end-jobs-linux-ubuntu-24-04'),
        high_end_topic)

  def test_add_task_with_none_queue_publishes_to_base_topic_and_pulls_u24(self):
    """Tests queue=None publishes to topics/jobs-linux and pulls from u24 sub."""
    tasks.add_task('minimize', '555', 'libfuzzer_asan_g3_u24', wait_time=0)

    pulled = tasks.get_task()
    self.assertIsNotNone(pulled)
    self.assertEqual('minimize', pulled.command)
    self.assertEqual('555', pulled.argument)
    self.assertEqual('libfuzzer_asan_g3_u24', pulled.job)
    self.assertEqual('jobs-linux', pulled.queue)
    self.assertEqual({'base_os_version': 'ubuntu-24-04'}, pulled.extra_info)

  def test_high_end_worker_publishes_to_base_high_end_topic_and_pulls_u24(self):
    """Tests THREAD_MULTIPLIER>1 worker publishes to base high-end topic."""
    os.environ['THREAD_MULTIPLIER'] = '4'

    tasks.add_task('regression', '777', 'libfuzzer_asan_g3_u24', wait_time=0)

    pulled = tasks.get_task()
    self.assertIsNotNone(pulled)
    self.assertEqual('regression', pulled.command)
    self.assertEqual('high-end-jobs-linux', pulled.queue)
    self.assertTrue(pulled.high_end)
    self.assertEqual({'base_os_version': 'ubuntu-24-04'}, pulled.extra_info)

  def test_explicit_suffixed_queue_is_normalized_to_base_topic(self):
    """Tests passing a suffixed subscription name still publishes to base topic."""
    tasks.add_task(
        'progression',
        '888',
        'libfuzzer_asan_g3_u24',
        queue='jobs-linux-ubuntu-24-04',
        wait_time=0)

    pulled = tasks.get_task()
    self.assertIsNotNone(pulled)
    self.assertEqual('progression', pulled.command)
    self.assertEqual('888', pulled.argument)
    self.assertEqual('jobs-linux', pulled.queue)

  def test_u24_worker_requeuing_legacy_job_delivers_to_unsuffixed_subscription(
      self):
    """Tests U24 worker publishing a legacy job routes to unsuffixed jobs-linux."""
    data_types.Job(
        name='libfuzzer_asan_legacy_u20',
        platform='LINUX',
        base_os_version=None).put()
    self.client.create_subscription(
        pubsub.subscription_name('test-clusterfuzz', 'jobs-linux'),
        pubsub.topic_name('test-clusterfuzz', 'jobs-linux'))

    tasks.add_task('minimize', '999', 'libfuzzer_asan_legacy_u20', wait_time=0)

    os.environ['BASE_OS_VERSION'] = ''
    pulled = tasks.get_task()
    self.assertIsNotNone(pulled)
    self.assertEqual('minimize', pulled.command)
    self.assertEqual('999', pulled.argument)
    self.assertEqual('jobs-linux', pulled.queue)
    self.assertEqual({}, pulled.extra_info)


class GetTaskTimeoutAndDeadlineTest(unittest.TestCase):
  """Tests for get_task_lease_timeout and get_task_completion_deadline."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, ['time.time'])
    self.mock.time.return_value = 100000.0
    os.environ.pop('TASK_LEASE_SECONDS', None)
    os.environ.pop('TASK_NAME', None)
    os.environ.pop('UWORKER_UPLOAD_EXPIRATION_TIMESTAMP', None)

  def test_get_task_lease_timeout_falls_back_to_command_duration(self):
    """Falls back to command duration when TASK_LEASE_SECONDS is unset."""
    self.assertEqual(86400, tasks.get_task_lease_timeout('regression'))
    self.assertEqual(21600, tasks.get_task_lease_timeout('minimize'))
    self.assertEqual(21600, tasks.get_task_lease_timeout())

  def test_get_task_lease_timeout_respects_env_override(self):
    """Prefers explicit TASK_LEASE_SECONDS over command duration."""
    os.environ['TASK_LEASE_SECONDS'] = '43200'
    self.assertEqual(43200, tasks.get_task_lease_timeout('regression'))

    os.environ['TASK_LEASE_SECONDS'] = '43200.9'
    self.assertEqual(43200, tasks.get_task_lease_timeout('regression'))

  def test_get_task_lease_timeout_ignores_invalid_env_values(self):
    """Falls back to command duration when TASK_LEASE_SECONDS is invalid."""
    invalid_values = [
        'True',
        'False',
        '0',
        '-10',
        '-1.5',
        '0.5',
        '1e309',
        '',
        '   ',
        'not_a_number',
    ]
    for invalid_value in invalid_values:
      with self.subTest(value=invalid_value):
        os.environ['TASK_LEASE_SECONDS'] = invalid_value
        self.assertEqual(86400, tasks.get_task_lease_timeout('regression'))
        self.assertEqual(21600, tasks.get_task_lease_timeout('minimize'))

  def test_get_task_completion_deadline_uses_task_name_fallback(self):
    """Falls back to TASK_NAME when TASK_LEASE_SECONDS is unset."""
    start = 100000.0
    buffer_secs = tasks.TASK_COMPLETION_BUFFER

    os.environ['TASK_NAME'] = 'regression'
    self.assertEqual(start + 86400 - buffer_secs,
                     tasks.get_task_completion_deadline())

    os.environ['TASK_NAME'] = 'minimize'
    self.assertEqual(start + 21600 - buffer_secs,
                     tasks.get_task_completion_deadline())

    os.environ['TASK_NAME'] = 'regression'
    os.environ['TASK_LEASE_SECONDS'] = '43200'
    self.assertEqual(start + 43200 - buffer_secs,
                     tasks.get_task_completion_deadline())

  def test_get_task_completion_deadline_caps_at_upload_expiration_on_uworker(
      self):
    """Caps completion deadline at UWORKER_UPLOAD_EXPIRATION_TIMESTAMP minus buffer."""
    start = 100000.0
    self.mock.time.return_value = start
    buffer_secs = 90 * 60
    one_hour = 60 * 60

    # Regression (24h) with 0h queue wait uses start + 24h - 90m.
    os.environ['TASK_LEASE_SECONDS'] = str(24 * one_hour)
    os.environ['UWORKER_UPLOAD_EXPIRATION_TIMESTAMP'] = str(start +
                                                            24 * one_hour)
    self.assertEqual(start + 24 * one_hour - buffer_secs,
                     tasks.get_task_completion_deadline())

    # Regression (24h) with 3h queue wait caps at upload_expiration - 90m.
    upload_expiration = start - 3 * one_hour + 24 * one_hour
    os.environ['UWORKER_UPLOAD_EXPIRATION_TIMESTAMP'] = str(upload_expiration)
    self.assertEqual(upload_expiration - buffer_secs,
                     tasks.get_task_completion_deadline())

    # Minimize (6h) with 3h queue wait still uses start + 6h - 90m.
    os.environ['TASK_LEASE_SECONDS'] = str(6 * one_hour)
    os.environ['UWORKER_UPLOAD_EXPIRATION_TIMESTAMP'] = str(upload_expiration)
    self.assertEqual(start + 6 * one_hour - buffer_secs,
                     tasks.get_task_completion_deadline())

  def test_get_task_completion_deadline_without_upload_expiration(self):
    """Uses start + lease_timeout - buffer when UWORKER_UPLOAD_EXPIRATION_TIMESTAMP is unset."""
    start = 100000.0
    self.mock.time.return_value = start
    buffer_secs = 90 * 60
    one_hour = 60 * 60

    os.environ['TASK_LEASE_SECONDS'] = str(24 * one_hour)
    os.environ.pop('UWORKER_UPLOAD_EXPIRATION_TIMESTAMP', None)
    self.assertEqual(start + 24 * one_hour - buffer_secs,
                     tasks.get_task_completion_deadline())

  def test_get_task_completion_deadline_already_expired_after_long_wait(self):
    """Returns past deadline when upload_expiration minus buffer is earlier than start."""
    start = 100000.0
    self.mock.time.return_value = start
    buffer_secs = 90 * 60
    upload_expiration = start + 30 * 60

    os.environ['TASK_LEASE_SECONDS'] = str(24 * 60 * 60)
    os.environ['UWORKER_UPLOAD_EXPIRATION_TIMESTAMP'] = str(upload_expiration)
    deadline = tasks.get_task_completion_deadline()
    self.assertEqual(upload_expiration - buffer_secs, deadline)
    self.assertLess(deadline, start)
