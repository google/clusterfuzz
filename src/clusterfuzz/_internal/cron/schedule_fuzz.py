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
"""Cron job to schedule fuzz tasks that run on batch."""

from abc import ABC
from abc import abstractmethod
import collections
import json
import random
import time
from typing import Optional

from google.cloud import monitoring_v3

from clusterfuzz._internal import swarming
from clusterfuzz._internal.base import memoize
from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.base.feature_flags import FeatureFlags
from clusterfuzz._internal.base.tasks import pub_sub_task_queue
from clusterfuzz._internal.base.tasks.pub_sub_task_queue import PREPROCESS_QUEUE
from clusterfuzz._internal.base.tasks.pub_sub_task_queue import PubSubTaskQueue
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.metrics import logs


def _format_monitoring_filter_literal(value: str) -> str:
  """Formats a string literal for Cloud Monitoring filter expressions."""
  return json.dumps(str(value))


@memoize.wrap(memoize.InMemory(60))
def get_queue_size(creds, project_id, subscription_id):
  """Returns the size of the queue (unacked messages)."""
  # TODO(metzman): Not all of these are fuzz_tasks. Deal with that.
  metric = 'pubsub.googleapis.com/subscription/num_undelivered_messages'
  project_literal = _format_monitoring_filter_literal(project_id)
  subscription_literal = _format_monitoring_filter_literal(subscription_id)
  query_filter = (f'metric.type="{metric}" AND '
                  f'resource.labels.project_id={project_literal} AND '
                  f'resource.labels.subscription_id={subscription_literal}')
  time_now = time.time()
  # Get the last 5 minutes.
  time_interval = monitoring_v3.TimeInterval(
      end_time={'seconds': int(time_now)},
      start_time={'seconds': int(time_now - 5 * 60)},
  )
  client = monitoring_v3.MetricServiceClient(credentials=creds)
  results = client.list_time_series(
      request={
          'filter': query_filter,
          'interval': time_interval,
          'name': f'projects/{project_id}',
          'view': monitoring_v3.ListTimeSeriesRequest.TimeSeriesView.FULL,
      })
  # Get the latest point.
  for result in results:
    if len(result.points) == 0:
      continue
    size = int(result.points[0].value.int64_value)
    logs.info(f'Unacked in {subscription_id}: {result}')
    return size
  return 0


class BaseFuzzTaskProvider(ABC):
  """Base fuzz task provider for any deployment of ClusterFuzz."""

  @abstractmethod
  def get_fuzz_tasks(self, num_tasks: int) -> list[tasks.Task]:
    """Returns a list of fuzz tasks."""

  @abstractmethod
  def get_active_os_versions(self) -> set[Optional[str]]:
    """Returns distinct base OS versions across positive-weight candidates."""


class FuzzTaskCandidate:
  """Data class that holds more info about FuzzerJobs than the ndb.Models do.
  Something like this would probably not be needed if we were using SQL and
  could use joins."""

  def __init__(self,
               job,
               project,
               fuzzer=None,
               weight=None,
               base_os_version=None):
    self.job = job
    self.project = project
    self.fuzzer = fuzzer
    self.weight = weight
    self.base_os_version = base_os_version

  def copy(self):
    return FuzzTaskCandidate(
        job=self.job,
        project=self.project,
        fuzzer=self.fuzzer,
        weight=self.weight,
        base_os_version=self.base_os_version)


def _positive_weight_candidates(
    candidates: list[FuzzTaskCandidate]) -> list[FuzzTaskCandidate]:
  """Returns candidates with strictly positive numeric weights."""
  return [
      candidate for candidate in candidates
      if candidate.weight and candidate.weight > 0
  ]


def _active_os_versions_for_candidates(
    candidates: list[FuzzTaskCandidate]) -> set[Optional[str]]:
  """Returns distinct base OS versions for candidates with positive weight."""
  return {
      candidate.base_os_version
      for candidate in _positive_weight_candidates(candidates)
  }


def _select_weighted_candidates(
    candidates: list[FuzzTaskCandidate],
    num_tasks: int,
) -> list[FuzzTaskCandidate]:
  """Samples weighted fuzz task candidates with strictly positive weights."""
  positive_candidates = _positive_weight_candidates(candidates)
  if not positive_candidates or num_tasks <= 0:
    return []
  weights = [candidate.weight for candidate in positive_candidates]
  return random.choices(positive_candidates, weights=weights, k=num_tasks)


def _resolve_ossfuzz_base_os_version(
    project: Optional[data_types.OssFuzzProject],
    job: data_types.Job,
) -> Optional[str]:
  """Resolves an OSS-Fuzz candidate base OS version, prioritizing project."""
  if project and project.base_os_version:
    return project.base_os_version
  if job.base_os_version:
    return job.base_os_version
  return None


class OssfuzzFuzzTaskProvider(BaseFuzzTaskProvider):
  """Fuzz task provider for OSS-Fuzz."""

  def __init__(self):
    self._candidates: Optional[list[FuzzTaskCandidate]] = None

  def _get_candidates(self) -> list[FuzzTaskCandidate]:
    """Returns cached weighted fuzz task candidates, loading once on demand."""
    if self._candidates is None:
      self._candidates = self._load_candidates()
    return self._candidates

  def get_active_os_versions(self) -> set[Optional[str]]:
    """Returns distinct base OS versions across positive-weight candidates."""
    return _active_os_versions_for_candidates(self._get_candidates())

  def _load_candidates(self) -> list[FuzzTaskCandidate]:
    """Loads and weights OSS-Fuzz fuzz task candidates from Datastore."""
    projects = list(
        ndb_utils.get_all_from_query(data_types.OssFuzzProject.query()))

    logs.info(f'Got {len(projects)} projects.')
    project_cpu_weights = {
        project.name: max(0.0, project.cpu_weight or 0.0)
        for project in projects
    }
    total_cpu_weight = sum(project_cpu_weights.values())
    if total_cpu_weight <= 0:
      return []

    project_weights = {
        name: cpu_weight / total_cpu_weight
        for name, cpu_weight in project_cpu_weights.items()
    }
    projects_by_name = {project.name: project for project in projects}

    logs.info('Getting jobs.')
    candidates_by_job = {}
    for job in ndb_utils.get_all_from_query(data_types.Job.query()):
      project = projects_by_name.get(job.project)
      base_os_version = _resolve_ossfuzz_base_os_version(project, job)
      candidates_by_job[job.name] = FuzzTaskCandidate(
          job=job.name, project=job.project, base_os_version=base_os_version)

    fuzzer_job_weight_by_project = collections.defaultdict(float)
    fuzz_task_candidates = []
    fuzzer_job_query = ndb_utils.get_all_from_query(
        data_types.FuzzerJob.query())

    for fuzzer_job in fuzzer_job_query:
      candidate_template = candidates_by_job.get(fuzzer_job.job)
      if candidate_template is None:
        logs.warning(f'Skipping FuzzerJob for unknown job {fuzzer_job.job}.')
        continue
      actual_weight = max(0.0, fuzzer_job.actual_weight or 0.0)
      fuzz_task_candidate = candidate_template.copy()
      fuzz_task_candidate.fuzzer = fuzzer_job.fuzzer
      fuzz_task_candidate.weight = actual_weight
      fuzz_task_candidates.append(fuzz_task_candidate)

      fuzzer_job_weight_by_project[fuzz_task_candidate.project] += actual_weight

    for fuzz_task_candidate in fuzz_task_candidates:
      project_weight = project_weights.get(fuzz_task_candidate.project)
      if project_weight is None:
        logs.info(f'No project weight for {fuzz_task_candidate.project}. '
                  'Not scheduling.')
        fuzz_task_candidate.weight = 0
        continue
      total_project_weight = fuzzer_job_weight_by_project[
          fuzz_task_candidate.project]
      if total_project_weight <= 0:
        fuzz_task_candidate.weight = 0
        continue
      fuzz_task_candidate.weight = (
          fuzz_task_candidate.weight / total_project_weight) * project_weight

    return fuzz_task_candidates

  def get_fuzz_tasks(self, num_tasks: int) -> list[tasks.Task]:
    """Returns weighted fuzz tasks for OSS-Fuzz."""
    choices = _select_weighted_candidates(self._get_candidates(), num_tasks)
    if not choices:
      return []

    logs.info(f'Scheduling {num_tasks} fuzz tasks for OSS-Fuzz.')

    return [
        tasks.Task(
            'fuzz',
            fuzz_task_candidate.fuzzer,
            fuzz_task_candidate.job,
            extra_info={'base_os_version': fuzz_task_candidate.base_os_version})
        for fuzz_task_candidate in choices
    ]


class ChromeFuzzTaskProvider(BaseFuzzTaskProvider):
  """Fuzz task provider for Chrome."""

  _candidates: list[FuzzTaskCandidate]

  def __init__(self, jobs: list[data_types.Job]):
    self._candidates = _create_candidates_from_jobs(jobs)

  def get_active_os_versions(self) -> set[Optional[str]]:
    """Returns distinct base OS versions across positive-weight candidates."""
    return _active_os_versions_for_candidates(self._candidates)

  def get_fuzz_tasks(self, num_tasks: int) -> list[tasks.Task]:
    """Returns fuzz tasks for chrome, weighted by job weight."""
    logs.info('Getting jobs for Chrome.')
    logs.info(f'Scheduling {num_tasks} fuzz tasks for Chrome.')

    choices = _select_weighted_candidates(self._candidates, num_tasks)
    if not choices:
      return []

    fuzz_tasks = [
        tasks.Task(
            'fuzz',
            candidate.fuzzer,
            candidate.job,
            extra_info={'base_os_version': candidate.base_os_version})
        for candidate in choices
    ]
    return fuzz_tasks


def _get_jobs_for_platforms(platforms: list[str]) -> list[data_types.Job]:
  """Returns all jobs for the given platforms."""
  return list(data_types.Job.query(data_types.Job.platform.IN(platforms)))


def _get_swarming_jobs():
  """Returns all jobs that have swarming environment variables."""
  platforms = swarming.get_supported_platforms()
  if not platforms:
    return []
  jobs = _get_jobs_for_platforms(platforms)
  return [
      job for job in jobs
      if swarming.has_swarming_env_vars(job.get_environment())
  ]


def _resolve_subscriptions_for_queue(
    queue_name: str,
    active_os_versions: set[Optional[str]],
) -> tuple[str, ...]:
  """Resolves deduplicated Pub/Sub subscription IDs for candidate OSes."""
  if not active_os_versions:
    return (queue_name,) if queue_name else ()

  subscriptions = {
      tasks.subscription_name_for_os_version(queue_name, os_version)
      for os_version in active_os_versions
  }
  return tuple(sorted(sub for sub in subscriptions if sub))


def _remaining_queue_capacity(
    queue: PubSubTaskQueue,
    provider: BaseFuzzTaskProvider,
) -> int:
  """Returns the remaining capacity of the given queue."""
  target_size = queue.get_max_target_size()
  if target_size <= 0:
    logs.info(f'Queue {queue.name} target size is {target_size}. '
              'Skipping capacity check.')
    return 0

  project = utils.get_application_id()
  creds = credentials.get_default()[0]
  subscriptions = _resolve_subscriptions_for_queue(
      queue.name, provider.get_active_os_versions())
  sizes_by_subscription = {
      subscription_id: get_queue_size(creds, project, subscription_id)
      for subscription_id in subscriptions
  }
  preprocess_queue_size = max(sizes_by_subscription.values(), default=0)

  num_tasks = target_size - preprocess_queue_size
  subscriptions_display = ', '.join(
      f'{sub}={size}' for sub, size in sizes_by_subscription.items())
  logs.info(f'Queue {queue.name} size: {preprocess_queue_size} '
            f'(subscriptions: {subscriptions_display}). '
            f'Target: {target_size}. Needed: {num_tasks}.')

  return num_tasks


def _fill_queue(queue: PubSubTaskQueue, provider: BaseFuzzTaskProvider):
  """Fills the given queue with tasks from the provider."""
  start = time.time()
  num_tasks = _remaining_queue_capacity(queue, provider)

  if num_tasks <= 0:
    logs.info('Queue size met or exceeded. Not scheduling tasks.')
    return

  fuzz_tasks = provider.get_fuzz_tasks(num_tasks)
  if not fuzz_tasks:
    logs.error(f'No fuzz tasks found to schedule in queue {queue.name}.')
    return

  logs.info(f'Adding {len(fuzz_tasks)} tasks to queue {queue.name}.')
  tasks.bulk_add_tasks(fuzz_tasks, queue=queue.name, eta_now=True)
  logs.info(f'Scheduled {len(fuzz_tasks)} tasks on queue {queue.name}.')

  end = time.time()
  total = end - start
  logs.info(f'Task scheduling took {total} seconds.')


def _create_candidates_from_jobs(
    jobs: list[data_types.Job]) -> list[FuzzTaskCandidate]:
  """Create candidates from jobs & assign weights to them."""
  if not jobs:
    return []

  jobs_by_name = {job.name: job for job in jobs}
  fuzzer_job_query = ndb_utils.get_all_from_query(
      data_types.FuzzerJob.query(
          data_types.FuzzerJob.job.IN(list(jobs_by_name.keys()))))
  fuzz_task_candidates = []

  for fuzzer_job in fuzzer_job_query:
    job = jobs_by_name[fuzzer_job.job]
    fuzz_task_candidate = FuzzTaskCandidate(
        job=job.name,
        project=job.project,
        base_os_version=job.base_os_version,
        fuzzer=fuzzer_job.fuzzer,
        weight=fuzzer_job.actual_weight,
    )
    fuzz_task_candidates.append(fuzz_task_candidate)

  return fuzz_task_candidates


def schedule_chrome_fuzz_tasks():
  """Schedules fuzz tasks for Chrome."""
  default_jobs = _get_jobs_for_platforms(['LINUX'])
  default_provider = ChromeFuzzTaskProvider(default_jobs)
  _fill_queue(PREPROCESS_QUEUE, default_provider)

  if not FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled:
    return

  swarming_jobs = _get_swarming_jobs()
  # TODO(b/591905081): Replace static queue dict/tuple with dynamic
  # pub_sub_task_queue helpers.
  jobs_by_queue = collections.defaultdict(list)
  for job in swarming_jobs:
    queue = pub_sub_task_queue.SWARMING_PREPROCESS_QUEUES_BY_PLATFORM.get(
        job.platform, pub_sub_task_queue.SWARMING_PREPROCESS_QUEUE_DEFAULT)
    jobs_by_queue[queue].append(job)

  for queue in pub_sub_task_queue.SWARMING_PREPROCESS_QUEUES:
    queue_jobs = jobs_by_queue.get(queue)
    if not queue_jobs:
      logs.info(f'No swarming jobs found for queue {queue.name}. Skipping.')
      continue
    swarming_provider = ChromeFuzzTaskProvider(queue_jobs)
    _fill_queue(queue, swarming_provider)


def schedule_fuzz_tasks():
  """Schedules fuzz tasks based on deployment type."""
  if utils.is_oss_fuzz():
    _fill_queue(PREPROCESS_QUEUE, OssfuzzFuzzTaskProvider())
  else:
    schedule_chrome_fuzz_tasks()


def main():
  schedule_fuzz_tasks()
  return True
