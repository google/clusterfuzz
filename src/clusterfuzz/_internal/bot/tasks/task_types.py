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
"""Types of tasks. This needs to be seperate from commands.py because
base/tasks.py depends on this module and many things commands.py imports depend
on base/tasks.py (i.e. avoiding circular imports)."""

from clusterfuzz._internal import swarming
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.base.tasks import pub_sub_task_queue
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.batch import service as batch_service
from clusterfuzz._internal.bot.tasks import utasks
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.system import environment


class BaseTask:
  """Base module for tasks."""

  @staticmethod
  def is_execution_remote(command=None):
    del command
    return False

  def __init__(self, module):
    self.module = module

  def execute(self, task_argument, job_type, uworker_env):
    """Executes a task."""
    raise NotImplementedError('Child class must implement.')


class TrustedTask(BaseTask):
  """Implementation of a task that is run on a single machine. These tasks were
  the original ones in ClusterFuzz."""

  @logs.task_stage_context(logs.Stage.NA)
  def execute(self, task_argument, job_type, uworker_env):
    # Simple tasks can just use the environment they don't need the uworker env.
    del uworker_env
    assert not environment.is_uworker()
    task_utils.reset_task_stage_env()

    task_command = task_utils.get_command_from_module(self.module.__name__)
    event_data = task_utils.get_task_execution_event_data(
        task_command, task_argument, job_type)
    events.emit_task_event(task_command, event_data, events.TaskStatus.STARTED)

    try:
      self.module.execute_task(task_argument, job_type)
    except Exception as e:
      events.emit_task_event(
          task_command,
          event_data,
          events.TaskStatus.EXCEPTION,
          task_outcome=events.TaskOutcome.UNHANDLED_EXCEPTION)
      raise e

    events.emit_task_event(task_command, event_data, events.TaskStatus.FINISHED)


class BaseUTask(BaseTask):
  """Base class representing an untrusted task. Children must decide to execute
  locally or remotely."""

  def execute(self, task_argument, job_type, uworker_env):
    """Executes a task."""
    raise NotImplementedError('Child class must implement.')

  def execute_locally(self, task_argument, job_type, uworker_env):
    """Executes the utask locally (on this machine, not on batch)."""
    assert not environment.is_tworker()
    uworker_input = utasks.tworker_preprocess_no_io(self.module, task_argument,
                                                    job_type, uworker_env)
    if uworker_input is None:
      return
    uworker_output = utasks.uworker_main_no_io(self.module, uworker_input)
    if uworker_output is None:
      return
    utasks.tworker_postprocess_no_io(self.module, uworker_output, uworker_input)
    logs.info('Utask local: done.')

  def preprocess(self, task_argument, job_type, uworker_env):
    """Executes preprocessing."""
    raise NotImplementedError('Child class must implement.')


def is_no_privilege_workload(command, job):
  if not COMMAND_TYPES[command].is_execution_remote(command):
    return False
  return batch_service.is_remote_task(command, job)


def _get_remote_utask_main_queue(
    command: str, job: str) -> pub_sub_task_queue.PubSubTaskQueue | None:
  """Returns the utask_main Pub/Sub queue for a remote backend, or None.

  Preserves Swarming-over-Batch/K8s precedence so Swarming jobs skip the
  Batch config lookup.
  """
  # TODO(b/564999007): Consolidate remote backend resolution across
  # task_types, utasks, and remote_task into a single source of truth.
  swarming_platform = swarming.get_swarming_job_platform(job)
  if swarming_platform is not None:
    # TODO(b/591905081): Replace dict lookup with a dynamic
    # pub_sub_task_queue helper backed by tasks.swarming_queue_for_platform().
    return pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUES_BY_PLATFORM.get(
        swarming_platform, pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUE_DEFAULT)
  if batch_service.is_remote_task(command, job):
    return pub_sub_task_queue.UTASK_MAIN_QUEUE
  return None


def _get_job_platform(job_type: str) -> str | None:
  """Best-effort lookup of a job's platform for error diagnostics."""
  try:
    job = data_types.Job.query(data_types.Job.name == job_type).get()
    return job.platform if job else None
  except Exception:  # pylint: disable=broad-except
    return None


def is_remote_utask(command, job):
  """Returns True if the task execution is meant to happen remotely.

  Remote execution indicates that the main portion of this task will run on an
  untrusted worker without privileges, requiring the trusted worker to
  provision resources via signed URLs."""
  if environment.is_uworker():
    # Return True even if we can't query the db.
    return True

  task_cls = COMMAND_TYPES[command]
  if command == 'fuzz' and environment.is_tworker():
    # Fuzz tasks run locally on pooled bots (as UTaskLocalExecutor), but on
    # orchestration tworkers they are escalated to remote UTasks.
    is_remote = UTask.is_execution_remote(command)
  else:
    is_remote = task_cls.is_execution_remote(command)

  if not is_remote:
    return False

  return _get_remote_utask_main_queue(command, job) is not None


def task_main_runs_on_uworker():
  """Returns True if the uworker_main portion of this task is unprivileged.

  Determining this accurately is critical for data provisioning. If this returns
  False during prepocess on a tworker, signed GCS URLs for datasets (like data
  bundles) are skipped. If the task is then executed on a Cloud Batch uworker,
  bucket downloads will silently fail (resulting in an empty corpus)."""
  command = environment.get_value('TASK_NAME')
  job = environment.get_value('JOB_NAME')
  return is_remote_utask(command, job)


class UTaskLocalExecutor(BaseUTask):
  """Represents an untrusted task. Executes it entirely locally and in
  memory."""

  def execute(self, task_argument, job_type, uworker_env):
    """Executes a utask locally in-memory."""
    self.execute_locally(task_argument, job_type, uworker_env)

  def preprocess(self, task_argument, job_type, uworker_env):
    """Executes preprocessing."""
    raise NotImplementedError('Only needed for utasks.')


class UTask(BaseUTask):
  """Represents an untrusted task. Executes preprocess on this machine, main on
  an untrusted machine, and postprocess on another trusted machine if
  opted-in. Otherwise executes locally."""

  @staticmethod
  def is_execution_remote(command=None):
    return task_utils.is_remotely_executing_utasks()

  def execute(self, task_argument, job_type, uworker_env):
    """Executes a utask."""
    logs.info('Executing utask.')
    command = task_utils.get_command_from_module(self.module.__name__)
    # TODO(metzman): This is really complicated because of the need to test
    # remote execution. This is no longer a need, so simplify this.
    is_tworker = environment.is_tworker()
    # Resolve the remote backend once (instead of calling is_remote_utask()
    # first) before inspecting queue depth or running preprocess, so unroutable
    # tasks fail fast without uploading orphaned uworker_input blobs to GCS
    # (b/594527968, b/564999007).
    queue = None
    if is_tworker or self.is_execution_remote(command):
      queue = _get_remote_utask_main_queue(command, job_type)

    if queue is None:
      if not is_tworker:
        self.execute_locally(task_argument, job_type, uworker_env)
        return
      job_platform = _get_job_platform(job_type)
      error_message = (
          'No remote execution backend (Batch, K8s, or Swarming) configured '
          f'for command {command!r}, job {job_type!r} '
          f'(platform {job_platform!r}).')
      if task_utils.is_stateless_task(command):
        # Log an error explicitly because commands.run_command() only logs a
        # warning before acking NonRetryableError, so without this platform
        # drift would silently drop tasks without firing LOG_ERROR_COUNT.
        logs.error(
            error_message,
            command=command,
            job_type=job_type,
            job_platform=job_platform)
        # Stateless tasks are periodically re-scheduled; drop stale messages
        # instead of looping on Pub/Sub redelivery when job config drifts.
        raise errors.NonRetryableError(error_message)
      raise errors.Error(error_message)

    utask_main_queue_size = tasks.get_utask_main_queue_size(queue.name)
    utask_main_queue_limit = queue.get_max_target_size()
    if queue in pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUES:
      utask_main_queue_limit = pub_sub_task_queue.get_swarming_queue_limit(
          utask_main_queue_limit, command)

    if utask_main_queue_size > utask_main_queue_limit:
      display_queue_name = tasks.subscription_name_for_queue(queue.name)
      raise errors.QueueLimitReachedError(utask_main_queue_size,
                                          display_queue_name)

    logs.info('Preprocessing utask.')
    download_url = self.preprocess(task_argument, job_type, uworker_env)
    if download_url is None:
      return

    logs.info(
        f'Queueing task for remote execution in {queue.name}',
        queue_name=queue.name,
        download_url=download_url,
        command=command,
        job_type=job_type,
    )
    try:
      tasks.add_utask_main(command, download_url, job_type, None, queue.name)
    except errors.InvalidJobError as e:
      original_job_name = (uworker_env or {}).get('ORIGINAL_JOB_NAME')
      if original_job_name and original_job_name != job_type:
        raise errors.Error(
            f'Override job "{job_type}" no longer exists; retrying with '
            f'original job "{original_job_name}".') from e
      raise

  @logs.task_stage_context(logs.Stage.PREPROCESS)
  def preprocess(self, task_argument, job_type, uworker_env):
    result = utasks.tworker_preprocess(self.module, task_argument, job_type,
                                       uworker_env)
    if not result:
      return None

    download_url, _ = result
    if not download_url:
      logs.error('No download_url returned from preprocess.')
      return None
    logs.info('Utask: done with preprocess.')
    return download_url


class PostprocessTask(BaseTask):
  """Represents postprocessing of an untrusted task."""

  def __init__(self, module):
    del module
    # We don't need a module, postprocess isn't a real task, it's one part of
    # many different tasks.
    super().__init__('none')

  @logs.task_stage_context(logs.Stage.POSTPROCESS)
  def execute(self, task_argument, job_type, uworker_env):
    """Executes postprocessing of a utask."""
    # These values are None for now.
    del job_type
    del uworker_env
    input_path = task_argument
    utasks.tworker_postprocess(input_path)


class UworkerMainTask(BaseTask):
  """Represents uworker main of an untrusted task. This should only be used for
  tasks that cannot use Google Cloud batch (e.g. Mac)."""

  # TODO(metzman): Merge with PostprocessTask.
  def __init__(self, module):
    # We don't need a module, uworker_main isn't a real task, it's one part of
    # many different tasks.
    del module
    super().__init__('none')

  @logs.task_stage_context(logs.Stage.MAIN)
  def execute(self, task_argument, job_type, uworker_env):
    """Executes uworker_main of a utask."""
    # These values are None for now.
    del job_type
    del uworker_env
    input_path = task_argument
    utasks.uworker_main(input_path)


COMMAND_TYPES = {
    'analyze': UTask,
    'blame': TrustedTask,
    'corpus_pruning': UTask,
    'fuzz': UTaskLocalExecutor,
    'impact': TrustedTask,
    'minimize': UTask,
    'progression': UTask,
    'regression': UTask,
    'symbolize': UTask,
    'unpack': TrustedTask,
    'postprocess': PostprocessTask,
    'uworker_main': UworkerMainTask,
    'variant': UTask,
}
