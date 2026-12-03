# Copyright 2026 Google LLC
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
"""Tests for SwarmingService."""

import unittest
from unittest import mock

from clusterfuzz._internal.protos import swarming_pb2
from clusterfuzz._internal.remote_task import remote_task_types
from clusterfuzz._internal.swarming import service
from clusterfuzz._internal.swarming.api import SwarmingApiError
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class SwarmingServiceTest(unittest.TestCase):
  """Tests for SwarmingService."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.swarming.is_swarming_enabled',
        'clusterfuzz._internal.swarming.is_swarming_job',
        'clusterfuzz._internal.swarming.api.SwarmingApi.create',
        'clusterfuzz._internal.swarming.create_new_task_request',
        'clusterfuzz._internal.base.tasks.task_utils.get_command_from_module',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.get',
    ])
    self.mock_api = mock.MagicMock()
    self.mock.create.return_value = self.mock_api
    self.mock.is_swarming_enabled.return_value = True
    self.service = service.SwarmingService()

    self.mock_request = swarming_pb2.NewTaskRequest(task_slices=[
        swarming_pb2.TaskSlice(
            properties=swarming_pb2.TaskProperties(dimensions=[
                swarming_pb2.StringPair(key='os', value='Linux'),
                swarming_pb2.StringPair(
                    key='pool', value='chrome-sec-clusterfuzz'),
            ]))
    ])
    self.mock.create_new_task_request.return_value = self.mock_request

    self.mock.get.return_value = None
    self.mock_api = mock.MagicMock()
    self.service._api = self.mock_api  # pylint: disable=protected-access
    self.mock_api.count_tasks.return_value = swarming_pb2.TasksCount(count=0)

  def test_create_utask_main_job_success(self):
    """Test creating a single task successfully."""
    self.mock.get_command_from_module.return_value = 'fuzz'
    self.mock.is_swarming_job.return_value = True

    result = self.service.create_utask_main_job('fuzz_task', 'job_type',
                                                'http://url')

    # Success returns None in this interface (consistent with GcpBatchService)
    self.assertIsNone(result)

    self.mock_api.push_task.assert_called_once_with(self.mock_request)

  def test_create_utask_main_job_failure(self):
    """Test creating a single task that is not a swarming task."""
    self.mock.get_command_from_module.return_value = 'fuzz'
    self.mock.is_swarming_job.return_value = False

    result = self.service.create_utask_main_job('fuzz_task', 'job_type',
                                                'http://url')

    # Failure returns the task itself
    self.assertIsInstance(result, remote_task_types.RemoteTask)
    self.assertEqual(result.command, 'fuzz')
    self.mock_api.push_task.assert_not_called()

  def test_create_utask_main_jobs_mixed_results(self):
    """Test creating multiple tasks with mixed success/failure."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
        remote_task_types.RemoteTask('fuzz', 'job3', 'url3'),
    ]

    # job1 succeeds, job2 fails (not a swarming task), job3 succeeds
    self.mock.is_swarming_job.side_effect = [True, False, True]

    self.mock_api.push_task.return_value = swarming_pb2.TaskRequestResponse(
        task_id='123')

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(len(unscheduled), 1)
    self.assertEqual(unscheduled[0].job_type, 'job2')

    self.assertEqual(self.mock_api.push_task.call_count, 2)
    self.mock_api.push_task.assert_has_calls([
        mock.call(self.mock_request),
        mock.call(self.mock_request),
    ])

  def test_create_utask_main_jobs_all_success(self):
    """Test creating multiple tasks where all succeed."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
    ]
    self.mock.is_swarming_job.return_value = True

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(unscheduled, [])
    self.assertEqual(self.mock_api.push_task.call_count, 2)

  def test_create_utask_main_jobs_all_fail(self):
    """Test creating multiple tasks where all fail."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
    ]
    self.mock.is_swarming_job.return_value = False

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(unscheduled, tasks)
    self.mock_api.push_task.assert_not_called()

  def test_create_utask_main_jobs_empty(self):
    """Test creating tasks with an empty list."""
    unscheduled = self.service.create_utask_main_jobs([])
    self.assertEqual(unscheduled, [])
    self.mock_api.push_task.assert_not_called()

  def test_create_utask_main_jobs_swarming_disabled(self):
    """Test that all tasks are returned as unscheduled when swarming is
    disabled."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
    ]
    self.mock.is_swarming_enabled.return_value = False

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(unscheduled, tasks)
    self.mock_api.push_task.assert_not_called()

  def test_create_utask_main_jobs_returns_unscheduled_on_empty_response(self):
    """Verifies that tasks are returned when swarming didn't schedule them due to empty response."""
    tasks = [remote_task_types.RemoteTask('fuzz', 'job1', 'url1')]
    self.mock.is_swarming_job.return_value = True
    self.mock_api.push_task.return_value = None

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(unscheduled, tasks)
    self.assertEqual(self.mock_api.push_task.call_count, 1)

  def test_create_utask_main_jobs_returns_unscheduled_on_no_task_id(self):
    """Verifies that tasks are returned when swarming didn't schedule them due to missing task_id."""
    tasks = [remote_task_types.RemoteTask('fuzz', 'job1', 'url1')]
    self.mock.is_swarming_job.return_value = True

    mock_response = swarming_pb2.TaskRequestResponse()
    self.mock_api.push_task.return_value = mock_response

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(unscheduled, tasks)
    self.assertEqual(self.mock_api.push_task.call_count, 1)

  def test_init_no_config(self):
    """Test that __init__ raises ValueError when config is missing."""
    self.mock.create.return_value = None
    with self.assertRaises(ValueError):
      service.SwarmingService()

  def test_create_utask_main_jobs_exception(self):
    """Test creating tasks when push_swarming_task raises an exception."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
    ]

    self.mock.is_swarming_job.return_value = True
    self.mock_api.push_task.side_effect = Exception('error')

    with self.assertRaises(Exception):
      self.service.create_utask_main_jobs(tasks)

  def test_create_utask_main_jobs_handles_api_error(self):
    """Test that a SwarmingApiError raised by push_task is caught and the task is returned as unscheduled."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
    ]

    self.mock.is_swarming_job.return_value = True
    self.mock_api.push_task.side_effect = SwarmingApiError('api error')

    unscheduled = self.service.create_utask_main_jobs(tasks)

    # Assert that the task is returned as unscheduled because of the caught error.
    self.assertEqual(unscheduled, tasks)

  def test_create_utask_main_jobs_backpressure(self):
    """Test that backpressure stops scheduling when queue is full."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
    ]
    self.mock.is_swarming_job.return_value = True

    # 25 is the limit
    self.mock_api.count_tasks.side_effect = [
        swarming_pb2.TasksCount(count=24),
        swarming_pb2.TasksCount(count=25)
    ]

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(len(unscheduled), 1)
    self.assertEqual(unscheduled[0].job_type, 'job2')

    self.assertEqual(self.mock_api.push_task.call_count, 1)
    self.mock_api.push_task.assert_called_once_with(self.mock_request)

  def test_create_utask_main_jobs_backpressure_does_not_block_non_fuzz_or_os(
      self):
    """Tests two-tier backpressure across fuzz, non-fuzz, and different OSes."""
    mac_request = swarming_pb2.NewTaskRequest(task_slices=[
        swarming_pb2.TaskSlice(
            properties=swarming_pb2.TaskProperties(dimensions=[
                swarming_pb2.StringPair(key='os', value='Mac'),
                swarming_pb2.StringPair(
                    key='pool', value='chrome-sec-clusterfuzz'),
            ]))
    ])
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'linux_job1', 'url1'),
        remote_task_types.RemoteTask('analyze', 'linux_job2', 'url2'),
        remote_task_types.RemoteTask('fuzz', 'linux_job3', 'url3'),
        remote_task_types.RemoteTask('analyze', 'linux_job4', 'url4'),
        remote_task_types.RemoteTask('fuzz', 'mac_job', 'url5'),
    ]
    self.mock.is_swarming_job.return_value = True
    self.mock.create_new_task_request.side_effect = [
        self.mock_request,
        self.mock_request,
        self.mock_request,
        self.mock_request,
        mac_request,
    ]
    self.mock_api.count_tasks.side_effect = [
        swarming_pb2.TasksCount(count=25),  # linux fuzz hits 25 cap
        swarming_pb2.TasksCount(count=25),  # linux analyze passes (< 50)
        swarming_pb2.TasksCount(count=50),  # linux analyze hits 50 cap
        swarming_pb2.TasksCount(count=0),  # mac fuzz passes (< 25)
    ]
    self.mock_api.push_task.return_value = swarming_pb2.TaskRequestResponse(
        task_id='123')

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual([t.job_type for t in unscheduled],
                     ['linux_job1', 'linux_job3', 'linux_job4'])
    self.mock_api.push_task.assert_has_calls([
        mock.call(self.mock_request),
        mock.call(mac_request),
    ])
    self.assertEqual(self.mock_api.push_task.call_count, 2)
    self.assertEqual(self.mock_api.count_tasks.call_count, 4)

  def test_create_utask_main_jobs_count_tasks_failure(self):
    """Test that count_tasks failure fails closed (not scheduling) when 
    the api call fails."""
    tasks = [
        remote_task_types.RemoteTask('fuzz', 'job1', 'url1'),
        remote_task_types.RemoteTask('fuzz', 'job2', 'url2'),
    ]
    self.mock.is_swarming_job.return_value = True
    self.mock_api.count_tasks.side_effect = SwarmingApiError('api error')

    unscheduled = self.service.create_utask_main_jobs(tasks)

    self.assertEqual(len(unscheduled), 2)
    self.assertEqual(unscheduled[0].job_type, 'job1')
    self.assertEqual(unscheduled[1].job_type, 'job2')

    self.mock_api.push_task.assert_not_called()

  def test_create_utask_main_job_missing_dimensions(self):
    """Test that a task with missing dimensions is discarded (returns None).
    All tasks not returned by this method will be marked as ACK, hence discarding it.
    """

    self.mock.get_command_from_module.return_value = 'fuzz'
    self.mock.is_swarming_job.return_value = True

    # Request with missing dimensions (e.g., missing 'os')
    invalid_request = swarming_pb2.NewTaskRequest(task_slices=[
        swarming_pb2.TaskSlice(
            properties=swarming_pb2.TaskProperties(dimensions=[
                swarming_pb2.StringPair(
                    key='pool', value='chrome-sec-clusterfuzz'),
            ]))
    ])
    self.mock.create_new_task_request.return_value = invalid_request

    result = self.service.create_utask_main_job('fuzz_task', 'job_type',
                                                'http://url')

    # Discarded task doesn't needs to return to the queue, hence we return None.
    self.assertIsNone(result)
    self.mock_api.push_task.assert_not_called()
