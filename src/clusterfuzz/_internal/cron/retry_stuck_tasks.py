# Copyright 2025 Google LLC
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
"""Cron job to recover or expire testcases stuck in analysis.

Identifies open reproducible Processed testcases stalled in enabled analysis
stages (currently minimize), re-enqueues the missing stage onto the
testcase's platform queue with stage-scoped retry limits and cooldowns, and
expires permanently stuck unfiled non-security Chromium testcases once retries
exhaust past deadline.
"""

import argparse
from collections.abc import Iterable
import datetime
import os
from typing import cast
from typing import NamedTuple

from google.cloud import ndb  # pylint: disable=no-name-in-module

from clusterfuzz._internal.base import dates
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.metrics import logs

RETRY_STAGE_KEY = tasks.STUCK_RETRY_STAGE_KEY
RETRY_ATTEMPT_COUNT_KEY = tasks.STUCK_RETRY_ATTEMPT_COUNT_KEY
RETRY_LAST_ATTEMPT_TIME_KEY = tasks.STUCK_RETRY_LAST_ATTEMPT_TIME_KEY
LAST_ANALYSIS_REDO_TIME_KEY = tasks.LAST_ANALYSIS_REDO_TIME_KEY

EXPIRY_DEADLINE_DAYS = 7

# TODO(b/594913902): Add 'regression' once infinite regression loops are
# bounded and retry_stuck_tasks bridges active loops and exhausted
# regression-only testcases.
ENABLED_STAGES = frozenset({'minimize'})


class ScriptConfig(NamedTuple):
  """Contains the configuration parameters for the cron job."""

  current_time: datetime.datetime
  stuck_deadline_hours: int
  expiry_deadline: datetime.datetime
  cooldown_hours: int
  max_retry_attempts: int
  restarts_per_run_limit: int
  non_dry_run: bool


def parse_script_args(args: list[str]) -> argparse.Namespace:
  """Defines and parses command-line arguments for the script."""
  parser = argparse.ArgumentParser(
      description='Find, retry, and expire stuck testcases.')
  parser.add_argument(
      '--stuck-deadline-hours',
      type=int,
      default=int(os.getenv('STUCK_DEADLINE_HOURS', '24')),
      help=('Base deadline in hours before a missing stage is considered stuck '
            '(regression adds its task completion window on top).'))
  parser.add_argument(
      '--cooldown-hours',
      type=int,
      default=int(os.getenv('RETRY_COOLDOWN_HOURS', '12')),
      help='The minimum cooldown period in hours before retrying a testcase.')
  parser.add_argument(
      '--max-retries',
      type=int,
      default=int(os.getenv('MAX_RETRY_ATTEMPTS', '3')),
      help='The maximum number of retry attempts per stuck stage.')
  parser.add_argument(
      '--restarts-per-run-limit',
      type=int,
      default=int(os.getenv('RESTARTS_PER_RUN_LIMIT', '5')),
      help='A safety throttle for the max number of restarts per cron run.')
  parser.add_argument(
      '--non-dry-run',
      action='store_true',
      default=(os.getenv('NON_DRY_RUN', 'false').lower() == 'true'),
      help=('If set, the script performs write operations (enqueue tasks, '
            'update metadata, close exhausted stuck testcases). Otherwise, it '
            'only logs what it would do.'))
  return parser.parse_args(args)


def get_script_config(parsed_args: argparse.Namespace) -> ScriptConfig:
  """Creates the immutable ScriptConfig object from parsed arguments."""
  current_time = utils.utcnow()
  expiry_deadline = current_time - datetime.timedelta(days=EXPIRY_DEADLINE_DAYS)

  return ScriptConfig(
      current_time=current_time,
      stuck_deadline_hours=parsed_args.stuck_deadline_hours,
      expiry_deadline=expiry_deadline,
      cooldown_hours=parsed_args.cooldown_hours,
      max_retry_attempts=parsed_args.max_retries,
      restarts_per_run_limit=parsed_args.restarts_per_run_limit,
      non_dry_run=parsed_args.non_dry_run)


def _get_stuck_testcase_candidates_query() -> ndb.Query:
  """Builds the Datastore query for open reproducible Processed testcases.

  Uses the existing (open, one_time_crasher_flag, status) composite index so
  the query avoids multiple inequality filters and matches tasks_scheduler.
  """
  return data_types.Testcase.query(
      ndb_utils.is_true(data_types.Testcase.open),
      ndb_utils.is_false(data_types.Testcase.one_time_crasher_flag),
      data_types.Testcase.status == 'Processed')


def _get_testcase_id(testcase: data_types.Testcase) -> str:
  """Returns the string representation of the testcase's ID."""
  key = cast(ndb.Key, testcase.key)
  return str(key.id())


def get_task_to_retry(testcase: data_types.Testcase) -> str | None:
  """Returns the missing enabled analysis stage needing retry, or None."""
  if testcase.analyze_pending:
    return None
  if not testcase.minimized_keys:
    stage = 'minimize'
  elif not testcase.regression:
    stage = 'regression'
  else:
    return None
  return stage if stage in ENABLED_STAGES else None


def _get_stage_attempt_count(testcase: data_types.Testcase,
                             task_name: str) -> int:
  """Returns the non-negative retry count for the testcase's current stage."""
  stored_stage = testcase.get_metadata(RETRY_STAGE_KEY)
  if (stored_stage or 'minimize') != task_name:
    return 0
  value = testcase.get_metadata(RETRY_ATTEMPT_COUNT_KEY)
  if value is None:
    return 0
  if isinstance(value, bool) or not isinstance(value, int) or value < 0:
    logs.warning(f'Invalid {RETRY_ATTEMPT_COUNT_KEY} metadata {value!r} for '
                 f'testcase {_get_testcase_id(testcase)}; treating as 0.')
    return 0
  return value


def _get_task_completion_window(task_name: str) -> datetime.timedelta:
  """Returns the effective task completion window (lease minus buffer)."""
  min_task_seconds = max(
      0,
      task_utils.get_task_duration(task_name) -
      task_utils.TASK_COMPLETION_BUFFER)
  return datetime.timedelta(seconds=min_task_seconds)


def _get_cooldown_delta(task_name: str,
                        cooldown_hours: int) -> datetime.timedelta:
  """Returns stage cooldown, floored to the task's completion deadline."""
  return max(
      datetime.timedelta(hours=cooldown_hours),
      _get_task_completion_window(task_name))


def _is_in_cooldown(testcase: data_types.Testcase, task_name: str,
                    config: ScriptConfig) -> bool:
  """Returns whether a retry attempt occurred within the stage cooldown."""
  last_attempt_time = dates.normalize_utc_naive(
      testcase.get_metadata(RETRY_LAST_ATTEMPT_TIME_KEY))
  cooldown_deadline = config.current_time - _get_cooldown_delta(
      task_name, config.cooldown_hours)
  if last_attempt_time and last_attempt_time > cooldown_deadline:
    logs.info(
        f'Skipping testcase {_get_testcase_id(testcase)} '
        f'because a restart was already attempted at {last_attempt_time}.')
    return True
  return False


def _has_reached_max_attempts(testcase: data_types.Testcase, task_name: str,
                              max_attempts: int) -> bool:
  """Returns whether the testcase exhausted retries for its current stage."""
  return _get_stage_attempt_count(testcase, task_name) >= max_attempts


def _get_stuck_deadline_delta(task_name: str,
                              stuck_deadline_hours: int) -> datetime.timedelta:
  """Returns minimum stage-chain age before a missing stage is considered stuck.

  minimize_task does not bump testcase.timestamp on completion, so a healthy
  regression task can run well past stuck_deadline_hours after hours spent in
  minimization. Add regression's completion window on top of the base deadline
  so healthy regressions are not retried in parallel and daily runs avoid exact
  48h jitter skips.
  """
  base_delta = datetime.timedelta(hours=stuck_deadline_hours)
  if task_name == 'regression':
    return base_delta + _get_task_completion_window(task_name)
  return base_delta


def _is_past_stuck_deadline(testcase: data_types.Testcase, task_name: str,
                            config: ScriptConfig) -> bool:
  """Returns whether the testcase is old enough to be considered stuck."""
  testcase_time = (
      dates.normalize_utc_naive(testcase.timestamp) or
      dates.normalize_utc_naive(testcase.get_created_time()))
  redo_time = dates.normalize_utc_naive(
      testcase.get_metadata(LAST_ANALYSIS_REDO_TIME_KEY))
  prior_minimize_retry_time = None
  if (task_name == 'regression' and
      (testcase.get_metadata(RETRY_STAGE_KEY) or 'minimize') == 'minimize'):
    prior_minimize_retry_time = dates.normalize_utc_naive(
        testcase.get_metadata(RETRY_LAST_ATTEMPT_TIME_KEY))
  reference_times = [
      t for t in (testcase_time, redo_time, prior_minimize_retry_time)
      if t is not None
  ]
  if not reference_times:
    logs.warning(
        f'Testcase {_get_testcase_id(testcase)} has no valid timestamp or '
        'created time; treating as past stuck deadline.')
    return True
  reference_time = max(reference_times)
  stuck_deadline = config.current_time - _get_stuck_deadline_delta(
      task_name, config.stuck_deadline_hours)
  return reference_time < stuck_deadline


def _has_associated_bug(testcase: data_types.Testcase) -> bool:
  """Returns whether the testcase or its group already has a bug."""
  return bool(testcase.bug_information or testcase.group_bug_information or
              testcase.has_bug_flag or testcase.github_issue_num)


def _should_expire_stuck_testcase(testcase: data_types.Testcase, task_name: str,
                                  config: ScriptConfig) -> bool:
  """Returns whether an exhausted stuck testcase should be closed with NA."""
  if not utils.is_chromium():
    return False
  if testcase.security_flag or testcase.uploader_email:
    return False
  if _has_associated_bug(testcase):
    return False
  if config.max_retry_attempts <= 0:
    return False
  if _get_stage_attempt_count(testcase, task_name) < config.max_retry_attempts:
    return False
  created_at = dates.normalize_utc_naive(testcase.get_created_time())
  if created_at is None:
    logs.warning(
        f'Testcase {_get_testcase_id(testcase)} has no valid created time; '
        'treating as past expiry deadline.')
    return True
  return created_at < config.expiry_deadline


def _is_open_reproducible_processed(testcase: data_types.Testcase) -> bool:
  """Returns whether a freshly fetched testcase still needs stuck handling."""
  return bool(testcase.open and testcase.status == 'Processed' and
              not testcase.one_time_crasher_flag and not testcase.fixed)


def _get_actionable_target(
    testcase: data_types.Testcase,
    config: ScriptConfig,
) -> tuple[data_types.Testcase, str] | None:
  """Returns a verified (target, task_name) pair, re-fetching in non-dry-run."""
  expected_task = get_task_to_retry(testcase)
  if not expected_task:
    return None

  if not config.non_dry_run:
    return testcase, expected_task

  try:
    target = data_handler.get_testcase_by_id(testcase.key.id())
  except errors.InvalidTestcaseError:
    return None
  if not _is_open_reproducible_processed(target):
    return None
  task_name = get_task_to_retry(target)
  if not task_name or task_name != expected_task:
    return None
  if (not _is_past_stuck_deadline(target, task_name, config) or
      _is_in_cooldown(target, task_name, config)):
    return None
  return target, task_name


def restart_analysis_for_testcases(
    testcases_to_restart: list[data_types.Testcase],
    config: ScriptConfig) -> int:
  """Enqueues the missing enabled analysis stage for stuck testcases.

  In non-dry-run mode, re-fetches each testcase before mutating so concurrent
  progress or closure is not overwritten, enqueues the task onto the testcase's
  platform queue, and updates stage-scoped retry metadata. Stops once the
  per-run restart limit is reached.
  """
  restarted_count = 0
  for testcase in testcases_to_restart:
    if restarted_count >= config.restarts_per_run_limit:
      logs.info(f'Reached the limit of {config.restarts_per_run_limit} '
                'restarts for this run. Exiting remediation loop.')
      break

    resolved = _get_actionable_target(testcase, config)
    if resolved is None:
      continue
    target, task_name = resolved
    if config.non_dry_run and _has_reached_max_attempts(
        target, task_name, config.max_retry_attempts):
      continue

    testcase_id = _get_testcase_id(target)
    attempt_count = _get_stage_attempt_count(target, task_name)

    log_prefix = ('[DRY RUN] Would retrigger'
                  if not config.non_dry_run else 'Retriggering')

    logs.warning(f"{log_prefix} '{task_name}' for stuck testcase "
                 f'{testcase_id}. (Attempt #{attempt_count + 1}). '
                 f'Details: [Job: {target.job_type}, '
                 f'Crash Type: {target.crash_type}, '
                 f'Fuzzer: {target.fuzzer_name}]')

    if config.non_dry_run:
      try:
        queue = tasks.queue_for_testcase(target)
        tasks.add_task(task_name, target.key.id(), target.job_type, queue=queue)
      except Exception as exc:  # pylint: disable=broad-except
        logs.error(f"Failed to enqueue '{task_name}' for stuck testcase "
                   f'{testcase_id}: {exc}')
        continue

      restarted_count += 1
      target.set_metadata(RETRY_STAGE_KEY, task_name, update_testcase=False)
      target.set_metadata(
          RETRY_ATTEMPT_COUNT_KEY, attempt_count + 1, update_testcase=False)
      target.set_metadata(
          RETRY_LAST_ATTEMPT_TIME_KEY, utils.utcnow(), update_testcase=False)
      try:
        target.put()
      except Exception as exc:  # pylint: disable=broad-except
        logs.error(f'Failed to persist retry metadata for stuck testcase '
                   f'{testcase_id}: {exc}')
        continue
    else:
      restarted_count += 1
  return restarted_count


def expire_stuck_testcases(testcases_to_expire: list[data_types.Testcase],
                           config: ScriptConfig) -> int:
  """Closes exhausted stuck unfiled non-security Chromium testcases with NA.

  In non-dry-run mode, re-fetches each testcase and re-verifies all expiry
  guards before closing so concurrent completions or bug filings are preserved.
  """
  expired_count = 0
  for testcase in testcases_to_expire:
    resolved = _get_actionable_target(testcase, config)
    if resolved is None:
      continue
    target, task_name = resolved
    if config.non_dry_run and not _should_expire_stuck_testcase(
        target, task_name, config):
      continue

    testcase_id = _get_testcase_id(target)
    attempt_count = _get_stage_attempt_count(target, task_name)
    log_prefix = ('[DRY RUN] Would close'
                  if not config.non_dry_run else 'Closing')
    logs.warning(f'{log_prefix} stuck unfiled testcase {testcase_id} with '
                 f"fixed='NA' after {attempt_count} unsuccessful "
                 f"'{task_name}' retries.")

    if config.non_dry_run:
      data_handler.clear_progression_pending(target)
      target.fixed = 'NA'
      target.open = False
      target.stuck_in_triage = False
      target.comments = (target.comments or '') + (
          f'[{utils.current_date_time()}] retry_stuck_tasks: Closing stuck '
          f'unfiled testcase after {attempt_count} unsuccessful '
          f'{task_name} retries.\n')
      if len(target.comments) > data_types.TESTCASE_COMMENTS_LENGTH_LIMIT:
        target.comments = target.comments[
            -data_types.TESTCASE_COMMENTS_LENGTH_LIMIT:]
      try:
        target.put()
      except Exception as exc:  # pylint: disable=broad-except
        logs.error(f'Failed to close stuck testcase {testcase_id}: {exc}')
        continue
      events.emit(
          events.TestcaseRejectionEvent(
              testcase=target,
              rejection_reason=events.RejectionReason.STUCK_NO_ISSUE))

    expired_count += 1
  return expired_count


class CategorizedTestcases(NamedTuple):
  """Holds actionable testcase buckets and skipped counts from filtering."""

  total_candidates: int
  to_restart: list[data_types.Testcase]
  to_expire: list[data_types.Testcase]
  skipped_max_attempts: list[data_types.Testcase]
  skipped_as_complete: int
  skipped_too_recent: int
  skipped_non_retryable: int
  skipped_for_invalid_job: int
  skipped_for_cooldown: int


def filter_and_categorize_candidates(
    candidates: Iterable[data_types.Testcase],
    config: ScriptConfig,
    valid_jobs: set[str],
) -> CategorizedTestcases:
  """Streams and categorizes candidate testcases into actionable buckets."""
  total_candidates = 0
  to_restart: list[data_types.Testcase] = []
  to_expire: list[data_types.Testcase] = []
  skipped_max_attempts: list[data_types.Testcase] = []
  skipped_as_complete = 0
  skipped_too_recent = 0
  skipped_non_retryable = 0
  skipped_for_invalid_job = 0
  skipped_for_cooldown = 0

  for testcase in candidates:
    total_candidates += 1
    if testcase.fixed or (testcase.minimized_keys and testcase.regression and
                          not testcase.analyze_pending):
      skipped_as_complete += 1
      continue
    task_name = get_task_to_retry(testcase)
    if task_name is None:
      skipped_non_retryable += 1
      continue
    if testcase.job_type not in valid_jobs:
      logs.error(
          f'Skipping testcase {_get_testcase_id(testcase)} because its job '
          f"'{testcase.job_type}' no longer exists in Job entities.")
      skipped_for_invalid_job += 1
      continue
    if not _is_past_stuck_deadline(testcase, task_name, config):
      skipped_too_recent += 1
      continue
    if _is_in_cooldown(testcase, task_name, config):
      skipped_for_cooldown += 1
      continue
    if _has_reached_max_attempts(testcase, task_name,
                                 config.max_retry_attempts):
      if _should_expire_stuck_testcase(testcase, task_name, config):
        to_expire.append(testcase)
      else:
        skipped_max_attempts.append(testcase)
      continue
    to_restart.append(testcase)
  return CategorizedTestcases(
      total_candidates=total_candidates,
      to_restart=to_restart,
      to_expire=to_expire,
      skipped_max_attempts=skipped_max_attempts,
      skipped_as_complete=skipped_as_complete,
      skipped_too_recent=skipped_too_recent,
      skipped_non_retryable=skipped_non_retryable,
      skipped_for_invalid_job=skipped_for_invalid_job,
      skipped_for_cooldown=skipped_for_cooldown,
  )


def _log_verbose_summary(results: CategorizedTestcases):
  """Logs a summary of candidate categorization and escalates stuck cases."""
  logs.info(f"""
    Analysis phase complete.
    Total candidates from query: {results.total_candidates}
    -------------------------------------------------------------------
    Skipped (already complete): {results.skipped_as_complete}
    Skipped (not past stuck deadline): {results.skipped_too_recent}
    Skipped (job no longer exists): {results.skipped_for_invalid_job}
    Skipped (non-retryable stage): {results.skipped_non_retryable}
    Skipped (in cooldown period): {results.skipped_for_cooldown}
    Skipped (max attempts reached): {len(results.skipped_max_attempts)}
    -------------------------------------------------------------------
    Testcases to be restarted: {len(results.to_restart)}
    Testcases to be expired: {len(results.to_expire)}
    """)

  for testcase in results.skipped_max_attempts:
    task_name = get_task_to_retry(testcase)
    attempt_count = (
        _get_stage_attempt_count(testcase, task_name) if task_name else 0)
    logs.error(f'Testcase {_get_testcase_id(testcase)} is permanently stuck '
               f"in '{task_name}'. It failed to recover after {attempt_count} "
               'attempts. Please investigate manually.')


@logs.cron_log_context()
def main(args: list[str] | None = None):
  """Finds, retries, and expires stuck testcases."""
  parsed_args = parse_script_args(args or [])
  config = get_script_config(parsed_args)

  logs.info('Stuck testcase recovery cron started '
            f'(stages: {sorted(ENABLED_STAGES)}).')

  valid_jobs = set(data_handler.get_all_job_type_names())
  categorized_results = filter_and_categorize_candidates(
      _get_stuck_testcase_candidates_query(), config, valid_jobs)

  _log_verbose_summary(categorized_results)

  restarted_count = restart_analysis_for_testcases(
      categorized_results.to_restart, config)
  expired_count = expire_stuck_testcases(categorized_results.to_expire, config)

  logs.info('Stuck testcase recovery cron finished. '
            f'{categorized_results.total_candidates} candidates analyzed, '
            f'{restarted_count} stuck testcases restarted, '
            f'{expired_count} stuck testcases expired.')
  return True
