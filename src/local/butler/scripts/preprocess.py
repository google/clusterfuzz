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
"""preprocess.py runs the preprocess step of a utask locally, as a tworker
would, and prints the signed URL of the input its uworker_main needs.

Requires the identity running this script to have the
`roles/secretmanager.secretAccessor` role in the target ClusterFuzz instance.

WARNING: With --non-dry-run, this runs real utask_preprocess against the target
instance's Datastore and GCS. Prefer dev instances, and schedule uworker_main
with the returned input URL so utask_postprocess runs to clean up state;
otherwise live Datastore/GCS side effects persist (testcase tasks also append
STARTED comments). See _TASK_SIDE_EFFECT_WARNINGS or run in dry-run mode for
task-specific side effects.

Usage:
  butler.py run preprocess -c <config_dir> --non-dry-run --script_args \
      --task fuzz --fuzzer <fuzzer> --job <job>
  butler.py run preprocess -c <config_dir> --non-dry-run --script_args \
      --task corpus_pruning --fuzz-target <fuzz_target> --job <job>
  butler.py run preprocess -c <config_dir> --non-dry-run --script_args \
      --task <testcase_task> --testcase-id <testcase_id> [--job <job>]
"""

import argparse
import dataclasses
import enum
import uuid

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.bot.fuzzers import init as fuzzers_init
from clusterfuzz._internal.bot.tasks import commands
from clusterfuzz._internal.bot.tasks import utasks
from clusterfuzz._internal.common import testcase_utils
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.system import environment


class PreprocessError(Exception):
  """Raised when a task cannot be preprocessed or returns no result."""


@dataclasses.dataclass
class TaskRequisites:
  """Datastore entities needed to set up a task's environment."""
  job: data_types.Job
  testcase: data_types.Testcase | None = None


class _TaskTarget(enum.Enum):
  """The kind of target argument a preprocess task operates on."""
  FUZZER = 'fuzzer'
  FUZZ_TARGET = 'fuzz_target'
  TESTCASE = 'testcase_id'


_TARGET_FLAGS = {
    _TaskTarget.FUZZER: '--fuzzer',
    _TaskTarget.FUZZ_TARGET: '--fuzz-target',
    _TaskTarget.TESTCASE: '--testcase-id',
}

_TASK_TARGETS = {
    'analyze': _TaskTarget.TESTCASE,
    'corpus_pruning': _TaskTarget.FUZZ_TARGET,
    'fuzz': _TaskTarget.FUZZER,
    'minimize': _TaskTarget.TESTCASE,
    'progression': _TaskTarget.TESTCASE,
    'regression': _TaskTarget.TESTCASE,
    'symbolize': _TaskTarget.TESTCASE,
    'variant': _TaskTarget.TESTCASE,
}

_TASK_SIDE_EFFECT_WARNINGS = {
    'analyze':
        'clears testcase crash_state and overwrites queue and upload metadata '
        'bot_name (even on already-analyzed uploads).',
    'corpus_pruning':
        'acquires a 24h STARTED task lock (blocking real pruning and marking '
        'the next run as failed), and immediately deletes excess corpus blobs '
        'from GCS during preprocess if the last run failed.',
    'progression':
        'sets progression_pending=True on the testcase, blocking triaging '
        'until a real progression task finishes.',
}


def get_preprocess_tasks() -> list[str]:
  """Returns the names of the tasks supported by this script."""
  return sorted(_TASK_TARGETS)


def _get_task_target(task_name: str) -> _TaskTarget:
  """Returns the target kind for a supported preprocess task.

  Args:
    task_name: The task's command (e.g. fuzz).

  Returns:
    The _TaskTarget for the given task.

  Raises:
    PreprocessError: If task_name is not a supported preprocess task.
  """
  target = _TASK_TARGETS.get(task_name)
  if not target:
    raise PreprocessError('Unsupported task: %s.' % task_name)
  return target


def _build_arg_parser() -> argparse.ArgumentParser:
  """Builds the argument parser with task-specific argument groups."""
  preprocess_tasks = get_preprocess_tasks()
  fuzzer_tasks = ', '.join(
      t for t in preprocess_tasks if _TASK_TARGETS[t] == _TaskTarget.FUZZER)
  fuzz_target_tasks = ', '.join(t for t in preprocess_tasks
                                if _TASK_TARGETS[t] == _TaskTarget.FUZZ_TARGET)
  testcase_tasks = ', '.join(
      t for t in preprocess_tasks if _TASK_TARGETS[t] == _TaskTarget.TESTCASE)
  job_required_tasks = ', '.join(
      t for t in preprocess_tasks if _TASK_TARGETS[t] != _TaskTarget.TESTCASE)

  parser = argparse.ArgumentParser(
      prog='butler.py run preprocess -c <config_dir> [--non-dry-run] '
      '--script_args',
      description='Runs the preprocess step of a task locally.')
  parser.add_argument(
      '--task',
      required=True,
      choices=preprocess_tasks,
      help='Name of the task to run the preprocess step of.')
  parser.add_argument(
      '--job',
      help='Job to run the task with. Required for %s; '
      'optional for testcase tasks (defaults to the testcase job; '
      'only variant may override it).' % job_required_tasks)

  fuzz_group = parser.add_argument_group('fuzzer tasks (%s)' % fuzzer_tasks,
                                         'Requires --fuzzer and --job.')
  fuzz_group.add_argument('--fuzzer', help='Name of the fuzzer to run.')

  fuzz_target_group = parser.add_argument_group(
      'fuzz-target tasks (%s)' % fuzz_target_tasks,
      'Requires --fuzz-target and --job.')
  fuzz_target_group.add_argument(
      '--fuzz-target',
      help='Full name of the fuzz target to prune '
      '(e.g. libFuzzer_v8_json_fuzzer).')

  testcase_group = parser.add_argument_group(
      'testcase tasks (%s)' % testcase_tasks,
      'Requires --testcase-id. --job defaults to the testcase job and can only '
      'override it for variant.')
  testcase_group.add_argument(
      '--testcase-id', help='ID of the testcase to preprocess.')

  return parser


def _parse_args(script_args: list[str] | None) -> argparse.Namespace:
  """Parses and validates the script arguments."""
  parser = _build_arg_parser()
  parsed = parser.parse_args(script_args or [])

  task_target = _get_task_target(parsed.task)
  requires_job = task_target != _TaskTarget.TESTCASE

  unexpected = [
      flag for target, flag in _TARGET_FLAGS.items()
      if target != task_target and getattr(parsed, target.value) is not None
  ]
  if unexpected:
    parser.error(
        'Task %s does not accept %s; use %s.' %
        (parsed.task, ', '.join(unexpected), _TARGET_FLAGS[task_target]))

  task_argument = getattr(parsed, task_target.value)
  if not task_argument:
    parser.error(
        'Task %s requires %s.' % (parsed.task, _TARGET_FLAGS[task_target]))

  if requires_job and not parsed.job:
    parser.error('Task %s requires --job.' % parsed.task)

  parsed.argument = task_argument
  return parsed


def get_task_requisites(task_name: str,
                        task_argument: str,
                        job_name: str | None = None) -> TaskRequisites:
  """Retrieves what a task needs to be preprocessed.

  Fuzz requires a job and a fuzzer, corpus_pruning requires a job and a fuzz
  target, and testcase tasks require a testcase (defaulting to its job if none
  is given; only variant may override the testcase's job, and analyze also
  requires user upload metadata).

  Args:
    task_name: The task's command (e.g. fuzz).
    task_argument: The fuzzer name, fuzz target name or testcase id.
    job_name: The job to run the task with. Testcase tasks default to the job
      of the testcase.

  Returns:
    The job and, for testcase tasks, the testcase needed to set up the task
    environment.

  Raises:
    errors.InvalidTestcaseError: If the testcase does not exist.
    PreprocessError: If anything else the task needs is missing.
  """
  target = _get_task_target(task_name)
  testcase = None
  if target == _TaskTarget.TESTCASE:
    testcase = data_handler.get_testcase_by_id(task_argument)
    if (job_name and job_name != testcase.job_type and task_name != 'variant'):
      raise PreprocessError('Task %s cannot override testcase job %s with %s '
                            '(only variant supports --job overrides).' %
                            (task_name, testcase.job_type, job_name))
    job_name = job_name or testcase.job_type
  elif target == _TaskTarget.FUZZER:
    fuzzer = data_types.Fuzzer.query(
        data_types.Fuzzer.name == task_argument).get()
    if not fuzzer:
      raise PreprocessError('Fuzzer %s not found.' % task_argument)
  elif target == _TaskTarget.FUZZ_TARGET:
    fuzz_target = data_handler.get_fuzz_target(task_argument)
    if not fuzz_target:
      raise PreprocessError('Fuzz target %s not found.' % task_argument)

  if not job_name:
    raise PreprocessError('Task %s needs a job.' % task_name)
  job = data_types.Job.query(data_types.Job.name == job_name).get()
  if not job:
    raise PreprocessError('Job %s not found.' % job_name)

  # Analyze preprocess deletes testcases that have no upload metadata.
  if (task_name == 'analyze' and
      not testcase_utils.get_testcase_upload_metadata(task_argument)):
    raise PreprocessError(
        'Testcase %s was not uploaded by a user, analyze would delete it.' %
        task_argument)

  if (task_name == 'corpus_pruning' and
      not utils.string_is_true(job.get_environment().get('CORPUS_PRUNE'))):
    raise PreprocessError(
        'Job %s is not configured to prune the corpus.' % job_name)

  return TaskRequisites(job=job, testcase=testcase)


def _set_up_task_environment(task_name: str, task_argument: str,
                             requisites: TaskRequisites) -> tuple[dict, str]:
  """Sets the environment like a tworker that picked up the task.

  Returns:
    A (uworker_env, job_name) tuple, where job_name is the effective job to
    run the task with (only differs from requisites.job.name for minimize job
    overrides).
  """
  environment.set_bot_environment()
  environment.set_value('TWORKER', True)
  environment.set_value('REMOTE_UTASK_EXECUTION', True)
  environment.set_value('TASK_LEASE_SECONDS',
                        task_utils.get_task_duration(task_name))
  return commands.update_environment_for_task(task_name, task_argument,
                                              requisites.job,
                                              requisites.testcase, uuid.uuid4())


@commands.set_task_payload
def preprocess_task(task_name: str, task_argument: str, job_name: str,
                    requisites: TaskRequisites) -> tuple[str, str] | None:
  """Sets up the tworker environment and runs preprocess for a task.

  Args:
    task_name: The task's command (e.g. fuzz).
    task_argument: The task's raw argument.
    job_name: The job the task was scheduled for.
    requisites: Datastore entities needed to set up the task environment.

  Returns:
    The (input_download_url, output_download_url) tuple from tworker_preprocess,
    or None if preprocessing failed.
  """
  del job_name  # Only used by the decorator, no need to use it now.
  uworker_env, effective_job_name = _set_up_task_environment(
      task_name, task_argument, requisites)

  print('Running %s preprocess for argument: %s, job: %s' %
        (task_name, task_argument, effective_job_name))
  return utasks.tworker_preprocess(commands.COMMAND_MAP[task_name].module,
                                   task_argument, effective_job_name,
                                   uworker_env)


def execute(args):
  """Preprocesses a task and prints the signed URL of its uworker input."""
  script_args = _parse_args(args.script_args)
  task_name = script_args.task
  task_argument = script_args.argument

  environment.set_value('LOG_TO_CONSOLE', True)
  logs.configure('run_bot')

  requisites = get_task_requisites(task_name, task_argument, script_args.job)
  if not args.non_dry_run:
    print('Dry-run mode: would preprocess %s for argument: %s, job: %s.' %
          (task_name, task_argument, requisites.job.name))
    warning = _TASK_SIDE_EFFECT_WARNINGS.get(task_name)
    if warning:
      print('WARNING: --non-dry-run mutates live state; schedule uworker_main '
            'with the returned URL so utask_postprocess runs. Without '
            'postprocess, %s %s' % (task_name, warning))
    print('Re-run with --non-dry-run before --script_args to execute.')
    return

  fuzzers_init.run()
  result = preprocess_task(task_name, task_argument, requisites.job.name,
                           requisites)

  if not result:
    raise PreprocessError('Preprocess failed or returned no result.')

  download_url, _ = result
  print('\nPreprocess successful!')
  print('Input Download URL: %s' % download_url)
