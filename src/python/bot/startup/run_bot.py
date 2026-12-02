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
"""Bot startup script."""

# Before any other imports, we must fix the path. Some libraries might expect
# to be able to import dependencies directly, but we must store these in
# subdirectories of common so that they are shared with App Engine.
from clusterfuzz._internal.base import modules

modules.fix_module_search_paths()

import contextlib
import multiprocessing
import os
import sys
import time
import traceback

import requests
from requests import exceptions

from clusterfuzz._internal import swarming
from clusterfuzz._internal.base import dates
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.base import memoize
from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.base import untrusted
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.base.tasks import pub_sub_task_queue
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.bot.fuzzers import init as fuzzers_init
from clusterfuzz._internal.bot.tasks import update_task
from clusterfuzz._internal.bot.tasks import utasks
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import ndb_init
from clusterfuzz._internal.google_cloud_utils import compute_metadata
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.metrics import monitor
from clusterfuzz._internal.metrics import monitoring_metrics
from clusterfuzz._internal.metrics import profiler
from clusterfuzz._internal.remote_task import remote_task_gate
from clusterfuzz._internal.remote_task import remote_task_types
from clusterfuzz._internal.system import environment


class _Monitor:
  """Monitor one task."""

  def __init__(self, task, time_module=time):
    self.task = task
    self.time_module = time_module
    self.start_time = None

  def __enter__(self):
    monitoring_metrics.TASK_COUNT.increment({
        'task': self.task.command or '',
        'job': self.task.job or '',
    })
    self.start_time = self.time_module.time()

  def __exit__(self, exc_type, value, trackback):
    if not environment.get_value('LOG_TASK_TIMES'):
      return
    duration = self.time_module.time() - self.start_time
    monitoring_metrics.TASK_TOTAL_RUN_TIME.increment_by(
        int(duration), {
            'task': self.task.command or '',
            'job': self.task.job or '',
        })


@contextlib.contextmanager
def lease_all_tasks(task_list):
  """Creates a context manager that leases every task in tasks_list."""
  with contextlib.ExitStack() as exit_stack:
    for task in task_list:
      monitoring_metrics.TASK_COUNT.increment({
          'task': task.command or '',
          'job': task.job or '',
      })
      exit_stack.enter_context(task.lease())
    yield


def _dispatch_utask_mains(queue_name: str, utask_mains: list[tasks.PubSubTask],
                          gate: remote_task_gate.RemoteTaskGate) -> None:
  """Leases and schedules utask_mains from a single Pub/Sub queue.

  Args:
    queue_name: Name of the Pub/Sub queue the tasks were pulled from.
    utask_mains: Non-empty list of PubSubTask objects to schedule.
    gate: RemoteTaskGate instance used to schedule jobs on the remote backend.
  """
  logs.info(f'Combining {len(utask_mains)} batch tasks from {queue_name}.')

  with lease_all_tasks(utask_mains):
    batch_tasks = [
        remote_task_types.RemoteTask(
            task.command, task.job, task.argument, pubsub_task=task)
        for task in utask_mains
    ]
    uncreated_tasks = gate.create_utask_main_jobs(batch_tasks)
    logs.info(
        f'Not acking {len(uncreated_tasks)} uncreated tasks from {queue_name}.')
    # Tasks that couldn't be scheduled shouldn't be acked.
    for task in uncreated_tasks:
      if task.pubsub_task:
        task.pubsub_task.cancel_lease_ack()


def schedule_utask_mains():
  """Schedules utask_mains from preprocessed utasks on remote backends."""
  logs.info('Attempting to combine batch tasks.')
  queue_names = [pub_sub_task_queue.UTASK_MAIN_QUEUE.name]
  # TODO(b/591905081): Derive Swarming queues dynamically without the static
  # SWARMING_UTASK_MAIN_QUEUES_BY_PLATFORM map and isolate per-queue pull
  # errors.
  if feature_flags.FeatureFlags.SWARMING_REMOTE_EXECUTION.enabled:
    queues_by_platform = (
        pub_sub_task_queue.SWARMING_UTASK_MAIN_QUEUES_BY_PLATFORM)
    queue_names.extend(
        dict.fromkeys(queues_by_platform[p].name
                      for p in swarming.get_supported_platforms()
                      if p in queues_by_platform))

  gate = None
  for queue_name in queue_names:
    utask_mains = tasks.get_utask_mains(queue_name)
    if not utask_mains:
      logs.info(f'No utask mains in {queue_name}.')
      continue

    if gate is None:
      gate = remote_task_gate.RemoteTaskGate()
    _dispatch_utask_mains(queue_name, utask_mains, gate)


def _get_max_task_executions():  # pylint: disable=inconsistent-return-statements
  """Returns the MAX_TASK_EXECUTIONS limit as an int, or None if
  invalid/unset."""
  val = environment.get_value('MAX_TASK_EXECUTIONS')
  if not val:
    return None
  try:
    return int(val)
  except ValueError:
    logs.log_fatal_and_exit(f'Invalid value for MAX_TASK_EXECUTIONS: {val}')


@memoize.wrap(memoize.FifoInMemory(1))
def _get_tworker_queue_override() -> str:
  """Gets the tworker queue override from environment or metadata."""
  queue_override = environment.get_value('OVERRIDE_TWORKER_QUEUE')
  if queue_override:
    return queue_override

  if not compute_metadata.is_gce():
    return ""

  try:
    queue_override = compute_metadata.get(
        'instance/attributes/override_tworker_queue')
    if queue_override:
      return queue_override.strip()
  except exceptions.RequestException as e:
    if not (isinstance(e, exceptions.HTTPError) and
            e.response.status_code == 404):
      logs.warning(f'Error fetching override_tworker_queue metadata: {e}')

  return ""


def task_loop():
  """Executes tasks indefinitely."""
  # Defer heavy task imports to prevent issues with multiprocessing.Process
  from clusterfuzz._internal.bot.tasks import commands

  clean_exit = False
  execution_count = 0
  max_task_executions = _get_max_task_executions()

  while True:
    stacktrace = ''
    exception_occurred = False
    task = None
    # This caches the current environment on first run. Don't move this.
    environment.reset_environment()
    try:
      # We need to keep the update task flow for bots managed outside of
      # terraform.
      if update_task_enabled():
        logs.info("Running update task.")
        # Run regular updates.
        # TODO(metzman): Move this after utask_main execution
        # so that utasks can't be updated on subsequent attempts.
        update_task.run()
      else:
        logs.info(
            "Update task not enabled. Running environment cleanup and platform "
            "init scripts.")
        update_task.prepare_environment_for_new_task()
        update_task.run_platform_init_scripts()

      update_task.track_revision()

      if environment.is_uworker():
        # Batch/Swarming tasks only run one at a time.
        uworker_exit_code = utasks.uworker_bot_main()
        if uworker_exit_code == 0:
          clean_exit = True
          break
        sys.exit(uworker_exit_code)

      if environment.get_value('SCHEDULE_UTASK_MAINS'):
        # If the bot is configured to schedule utask_mains, don't run any other
        # tasks because scheduling these tasks is more important than executing
        # any one other task.

        # TODO(metzman): Convert this to a k8s cron.
        schedule_utask_mains()
        continue

      if environment.is_tworker():
        task = tasks.tworker_get_task(
            override_queue=_get_tworker_queue_override())
      else:
        task = tasks.get_task()

      if not task:
        continue

      with _Monitor(task):
        with task.lease():
          # Execute the command and delete the task.
          commands.process_command(task)
    except SystemExit as e:
      exception_occurred = True
      clean_exit = e.code == 0
      if not clean_exit and not isinstance(e, untrusted.HostError):
        logs.error('SystemExit occurred while working on task.')

      stacktrace = traceback.format_exc()
    except commands.AlreadyRunningError:
      exception_occurred = False
    except task_utils.UworkerMsgParseError:
      logs.error('Task cannot be retried because of utask parse error.')
      task.dont_retry()
      exception_occurred = True
      stacktrace = traceback.format_exc()
    except Exception:
      logs.error('Error occurred while working on task.')
      exception_occurred = True
      stacktrace = traceback.format_exc()

    if exception_occurred:
      # Prevent looping too quickly. See: crbug.com/644830
      failure_wait_interval = environment.get_value('FAIL_WAIT')
      time.sleep(utils.random_number(1, failure_wait_interval))
      break

    execution_count += 1
    if max_task_executions and execution_count >= max_task_executions:
      logs.info(
          f'Reached MAX_TASK_EXECUTIONS limit ({max_task_executions}). Exiting.'
      )
      clean_exit = True
      break

  task_payload = task.payload() if task else None
  return stacktrace, clean_exit, task_payload


def update_task_enabled() -> bool:
  """ It uses the GCE VM metadata server `update_task_enabled` flag.

      This flag will be used to rollout the update_task deprecation
      by disabling it progressively for each instance group through
      the instance template metadata
  """
  metadata_url = ("http://metadata.google.internal/computeMetadata/v1/" +
                  "instance/attributes/")
  metadata_header = {"Metadata-Flavor": "Google"}
  metadata_key = "update_task_enabled"

  running_on_batch = bool(environment.is_uworker())

  if not compute_metadata.is_gce():
    logs.info('Bot was detected to be off GCE, falling back to legacy '
              'update_task flow.')
    return not running_on_batch
  try:
    # Construct the full URL for your specific metadata key
    response = requests.get(
        f"{metadata_url}{metadata_key}", headers=metadata_header, timeout=10)

    # Raise an exception for bad status codes (4xx or 5xx)
    response.raise_for_status()

    # The metadata value is in the response text
    metadata_value = response.text
    logs.info(f"The value for '{metadata_key}' is: {metadata_value}")
    is_update_task_enabled = metadata_value.lower() != 'false'

    # The flag is_uworker is true for Batch environment
    # The update task should run if it's not a Batch environment
    # and the flag is enabled on the VM template metadata
    return not running_on_batch and is_update_task_enabled

  except requests.exceptions.HTTPError as http_error:
    logs.warning(f"Http error fetching metadata: {http_error}")

  except Exception as ex:
    logs.error(f"Unknown exception fetching metadata: {ex}")

  return not running_on_batch


def main():
  """Prepare the configuration options and start requesting tasks."""
  logs.configure('run_bot')

  root_directory = environment.get_value('ROOT_DIR')
  if not root_directory:
    print('Please set ROOT_DIR environment variable to the root of the source '
          'checkout before running. Exiting.')
    print('For an example, check init.bash in the local directory.')
    return

  dates.initialize_timezone_from_environment()
  environment.set_bot_environment()
  environment.ensure_open_file_limit()

  if not profiler.start_if_needed('python_profiler_bot'):
    sys.exit(-1)

  fuzzers_init.run()
  if environment.is_trusted_host(ensure_connected=False):
    from clusterfuzz._internal.bot.untrusted_runner import host
    host.init()

  if environment.is_untrusted_worker():
    # Track revision since we won't go into the task_loop.
    update_task.track_revision()

    from clusterfuzz._internal.bot.untrusted_runner import \
        untrusted as untrusted_worker
    untrusted_worker.start_server()
    assert False, 'Unreachable code'

  while True:
    # task_loop should be an infinite loop,
    # unless we run into an exception.
    error_stacktrace, clean_exit, task_payload = task_loop()

    # Print the error trace to the console.
    if not clean_exit:
      print('Exception occurred while running "%s".' % task_payload)
      print('-' * 80)
      print(error_stacktrace)
      print('-' * 80)

    should_terminate = (
        clean_exit or errors.error_in_list(error_stacktrace,
                                           errors.BOT_ERROR_TERMINATION_LIST))
    if should_terminate:
      logs.info('Not retrying.')
      return

    logs.error(
        'Task exited with exception (payload="%s").' % task_payload,
        error_stacktrace=error_stacktrace)

    should_hang = errors.error_in_list(error_stacktrace,
                                       errors.BOT_ERROR_HANG_LIST)
    if should_hang:
      logs.info('Start hanging forever.')
      while True:
        # Sleep to avoid consuming 100% of CPU.
        time.sleep(60)

    # See if our run timed out, if yes bail out.
    if data_handler.bot_run_timed_out():
      return


if __name__ == '__main__':
  multiprocessing.set_start_method('spawn')

  try:
    with monitor.wrap_with_monitoring(), ndb_init.context():
      main()
    exit_code = 0
  except Exception:
    traceback.print_exc()
    sys.stdout.flush()
    sys.stderr.flush()
    exit_code = 1

  # Flush logging (including Cloud Logging's background worker) before os._exit
  # bypasses atexit hooks.
  logs.shutdown()

  # Prevent python GIL deadlocks on shutdown. See https://crbug.com/744680.
  os._exit(exit_code)  # pylint: disable=protected-access
