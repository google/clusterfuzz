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
"""Automated bug filing."""

import collections
import datetime
import itertools
import json
from typing import Any

from clusterfuzz._internal.base import dates
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.issue_management import \
    issue_tracker as issue_tracker_lib
from clusterfuzz._internal.issue_management import issue_filer
from clusterfuzz._internal.issue_management import issue_tracker_policy
from clusterfuzz._internal.issue_management import issue_tracker_utils
from clusterfuzz._internal.metrics import crash_stats
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.metrics import monitoring_metrics

from . import grouper

CONFIG_ERRORS = (
    errors.BadConfigError,
    errors.ConfigParseError,
    errors.InvalidConfigKey,
)
_UNSET = object()
DISABLED_ISSUE_TRACKER_NAME = 'disabled'
MAX_BUGS_PER_PROJECT_PER_24HRS_DEFAULT = 100
MAX_CONSECUTIVE_TRIAGE_FAILURES = 20
MAX_TOTAL_TRIAGE_FAILURES = 100
REPRODUCIBLE_FRESHNESS_CONFIG_KEY = 'reproducible_testcase_freshness_deadline'
STALE_REPRODUCIBLE_TRIAGE_MESSAGE = (
    'Skipping filing a bug since reproducible testcase has not crashed '
    'recently.')
UNREPRODUCIBLE_CRASH_IGNORE_CRASH_TYPES = [
    'Out-of-memory', 'Stack-overflow', 'Timeout'
]
# Alerting liveness deadline for open, unfiled, reproducible testcases. Kept
# below the 14-day freshness gate so stalled testcases surface while still
# eligible to file.
STUCK_TESTCASE_DEADLINE_DAYS = 10
TRIAGE_MESSAGE_KEY = 'triage_message'


def _add_triage_message(testcase, message):
  """Adds a triage message to the latest Datastore testcase entity."""
  if testcase.get_metadata(TRIAGE_MESSAGE_KEY) == message:
    return
  try:
    latest_testcase = data_handler.get_testcase_by_id(testcase.key.id())
  except errors.InvalidTestcaseError:
    return
  latest_testcase.set_metadata(TRIAGE_MESSAGE_KEY, message)
  testcase.set_metadata(TRIAGE_MESSAGE_KEY, message, update_testcase=False)


def _clear_triage_message(testcase: data_types.Testcase):
  """Removes a stale triage message from the latest Datastore testcase."""
  if testcase.get_metadata(TRIAGE_MESSAGE_KEY) is None:
    return
  testcase.delete_metadata(TRIAGE_MESSAGE_KEY, update_testcase=False)
  try:
    latest_testcase = data_handler.get_testcase_by_id(testcase.key.id())
  except errors.InvalidTestcaseError:
    return
  latest_testcase.delete_metadata(TRIAGE_MESSAGE_KEY)


def _create_filed_bug_metadata(testcase):
  """Create a dummy bug entry for a test case."""
  metadata = data_types.FiledBug()
  metadata.timestamp = datetime.datetime.utcnow()
  metadata.testcase_id = testcase.key.id()
  metadata.bug_information = int(testcase.bug_information)
  metadata.group_id = testcase.group_id
  metadata.crash_type = testcase.crash_type
  metadata.crash_state = testcase.crash_state
  metadata.security_flag = testcase.security_flag
  metadata.platform_id = testcase.platform_id
  metadata.project_name = testcase.project_name
  metadata.job_type = testcase.job_type
  metadata.put()


def _get_excluded_jobs():
  """Return list of jobs excluded from bug filing."""
  excluded_jobs = []

  jobs = ndb_utils.get_all_from_model(data_types.Job)
  for job in jobs:
    job_environment = job.get_environment()

    # Exclude experimental jobs.
    if utils.string_is_true(job_environment.get('EXPERIMENTAL')):
      excluded_jobs.append(job.name)

  return excluded_jobs


def _is_bug_filed(testcase):
  """Indicate if the bug is already filed."""
  # Check if the testcase is already associated with a bug.
  if testcase.bug_information:
    return True

  # Re-check our stored metadata so that we don't file the same testcase twice.
  is_bug_filed_for_testcase = data_types.FiledBug.query(
      data_types.FiledBug.testcase_id == testcase.key.id()).get()
  if is_bug_filed_for_testcase:
    return True

  return False


def _is_blocking_progress_android(testcase):
  """Checks the crash frequency if it is reported on libfuzzer"""
  if testcase.job_type.startswith('libfuzzer'):
    # Get crash statistics data on this unreproducible crash for last X days.
    last_hour = crash_stats.get_last_successful_hour()
    if not last_hour:
      # No crash stats available, skip.
      return False

    _, rows = crash_stats.get(
        end=last_hour,
        block='day',
        days=data_types.FILE_CONSISTENT_UNREPRODUCIBLE_TESTCASE_DEADLINE,
        group_by='reproducible_flag',
        where_clause=(
            'crash_type = %s AND crash_state = %s AND security_flag = %s' %
            (json.dumps(testcase.crash_type), json.dumps(testcase.crash_state),
             json.dumps(testcase.security_flag))),
        group_having_clause='',
        sort_by='total_count',
        offset=0,
        limit=1)

    # Calculate total crash count and crash days count.
    crash_days_indices = set()
    total_crash_count = 0
    for row in rows:
      if 'groups' not in row:
        continue

      total_crash_count += row['totalCount']
      for group in row['groups']:
        for index in group['indices']:
          crash_days_indices.add(index['hour'])

    crash_days_count = len(crash_days_indices)
    # Considers an unreproducible testcase as important if the crash
    # occurred at least once everyday for the last 14 days and total
    # crash count exceeded 14.
    return (crash_days_count ==
            data_types.FILE_CONSISTENT_UNREPRODUCIBLE_TESTCASE_DEADLINE and
            total_crash_count >=
            data_types.FILE_UNREPRODUCIBLE_TESTCASE_MIN_STARTUP_CRASH_THRESHOLD)

  return False


def is_crash_important_android(testcase):
  """"Indicate if the android crash is important to file."""
  if _is_blocking_progress_android(testcase):
    return True
  return False


def _is_crash_important(testcase):
  """Indicate if the crash is important to file."""
  if not testcase.one_time_crasher_flag:
    # A reproducible crash is an important crash.
    return True

  if testcase.status != 'Processed':
    # A duplicate or unreproducible crash is not an important crash.
    return False

  # Testcase is unreproducible. Only those crashes that are crashing frequently
  # are important.

  if testcase.crash_type in UNREPRODUCIBLE_CRASH_IGNORE_CRASH_TYPES:
    return False

  # Ensure that there is no reproducible testcase in our group.
  if testcase.group_id:
    other_reproducible_testcase = data_types.Testcase.query(
        data_types.Testcase.group_id == testcase.group_id,
        ndb_utils.is_false(data_types.Testcase.one_time_crasher_flag)).get()
    if other_reproducible_testcase:
      # There is another reproducible testcase in our group. So, this crash is
      # not important.
      return False

  # Get crash statistics data on this unreproducible crash for last X days.
  last_hour = crash_stats.get_last_successful_hour()
  if not last_hour:
    # No crash stats available, skip.
    return False

  _, rows = crash_stats.get(
      end=last_hour,
      block='day',
      days=data_types.FILE_CONSISTENT_UNREPRODUCIBLE_TESTCASE_DEADLINE,
      group_by='reproducible_flag',
      where_clause=(
          'crash_type = %s AND crash_state = %s AND security_flag = %s' %
          (json.dumps(testcase.crash_type), json.dumps(testcase.crash_state),
           json.dumps(testcase.security_flag))),
      group_having_clause='',
      sort_by='total_count',
      offset=0,
      limit=1)

  # Calculate total crash count and crash days count.
  crash_days_indices = set()
  total_crash_count = 0
  for row in rows:
    if 'groups' not in row:
      continue

    total_crash_count += row['totalCount']
    for group in row['groups']:
      for index in group['indices']:
        crash_days_indices.add(index['hour'])

  crash_days_count = len(crash_days_indices)

  # Only those unreproducible testcases are important that happened atleast once
  # everyday for the last X days and total crash count exceeded our threshold
  # limit.
  return (crash_days_count ==
          data_types.FILE_CONSISTENT_UNREPRODUCIBLE_TESTCASE_DEADLINE and
          total_crash_count >=
          data_types.FILE_UNREPRODUCIBLE_TESTCASE_MIN_CRASH_THRESHOLD)


def _check_and_update_similar_bug(testcase, issue_tracker):
  """Get list of similar open issues and ones that were recently closed."""
  # Get similar testcases from the same group.
  similar_testcases_from_group = []
  if testcase.group_id:
    group_query = data_types.Testcase.query(
        data_types.Testcase.group_id == testcase.group_id)
    similar_testcases_from_group = ndb_utils.get_all_from_query(
        group_query, batch_size=data_types.TESTCASE_ENTITY_QUERY_LIMIT // 2)

  # Get testcases with the same crash params. These might not be in the a group
  # if they were just fixed.
  same_crash_params_query = data_types.Testcase.query(
      data_types.Testcase.crash_type == testcase.crash_type,
      data_types.Testcase.crash_state == testcase.crash_state,
      data_types.Testcase.security_flag == testcase.security_flag,
      data_types.Testcase.project_name == testcase.project_name,
      data_types.Testcase.status == 'Processed')

  similar_testcases_from_query = ndb_utils.get_all_from_query(
      same_crash_params_query,
      batch_size=data_types.TESTCASE_ENTITY_QUERY_LIMIT // 2)
  for similar_testcase in itertools.chain(similar_testcases_from_group,
                                          similar_testcases_from_query):
    # Exclude ourself from comparison.
    if similar_testcase.key.id() == testcase.key.id():
      continue

    # Exclude similar testcases without bug information.
    if not similar_testcase.bug_information:
      continue

    # Get the issue object given its ID. Distinguish transient retrieval
    # failures (e.g. HTTP 429) from missing/inaccessible issues so we delay
    # filing instead of risking a duplicate bug.
    try:
      issue = issue_tracker.get_issue_or_raise(similar_testcase.bug_information)
    except issue_tracker_lib.IssueTrackerPermissionError:
      continue
    except issue_tracker_lib.IssueTrackerError:
      logs.warning(
          f'Failed to retrieve similar issue {similar_testcase.bug_information}'
          f' for testcase {testcase.key.id()}; delaying filing to avoid '
          'duplicate bugs.')
      _add_triage_message(
          testcase, 'Delaying filing a bug since similar issue '
          f'({similar_testcase.bug_information}) could not be retrieved.')
      raise
    if not issue:
      continue

    # If the reproducible issue is not verified yet, bug is still valid and
    # might be caused by non-availability of latest builds. In that case,
    # don't file a new bug yet.
    if similar_testcase.open and not similar_testcase.one_time_crasher_flag:
      _add_triage_message(
          testcase, 'Delaying filing a bug since similar reproducible testcase '
          f'({similar_testcase.key.id()} in issue {issue.id}) is not verified '
          'yet.')
      return True

    # If the issue is still open, no need to file a duplicate bug.
    if issue.is_open:
      _add_triage_message(
          testcase, f'Skipping filing a bug since similar testcase '
          f'({similar_testcase.key.id()}) has an open issue ({issue.id}).')
      return True

    # If the issue indicates that this crash needs to be ignored, no need to
    # file another one.
    policy = issue_tracker_policy.get(issue_tracker.project)
    ignore_label = policy.label('ignore')
    if ignore_label in issue.labels:
      _add_triage_message(
          testcase,
          ('Skipping filing a bug since similar testcase ({testcase_id}) in '
           'issue ({issue_id}) is blacklisted with {ignore_label} label.'
          ).format(
              testcase_id=similar_testcase.key.id(),
              issue_id=issue.id,
              ignore_label=ignore_label))
      return True

    # If this testcase is not reproducible, and a previous similar
    # non-reproducible bug was previously filed, don't file it again to avoid
    # spam.
    if (testcase.one_time_crasher_flag and
        similar_testcase.one_time_crasher_flag):
      _add_triage_message(
          testcase,
          'Skipping filing unreproducible bug since one was already filed '
          f'({similar_testcase.key.id()} in issue {issue.id}).')
      return True

    # If the issue is recently closed, wait certain time period to make sure
    # our fixed verification has completed.
    if (issue.closed_time and not dates.time_has_expired(
        issue.closed_time, hours=data_types.MIN_ELAPSED_TIME_SINCE_FIXED)):
      _add_triage_message(
          testcase,
          ('Delaying filing a bug since similar testcase '
           '({testcase_id}) in issue ({issue_id}) was just fixed.').format(
               testcase_id=similar_testcase.key.id(), issue_id=issue.id))
      return True

  return False


def _emit_bug_filing_from_testcase_elapsed_time_metric(testcase):
  testcase_age = testcase.get_age_in_seconds()
  if not testcase_age:
    return
  monitoring_metrics.BUG_FILING_FROM_TESTCASE_ELAPSED_TIME.add(
      testcase_age,
      labels={
          'job': testcase.job_type,
          'platform': testcase.platform,
      })


def _file_issue(testcase, issue_tracker, throttler):
  """File an issue for the testcase."""
  logs.info(f'_file_issue for {testcase.key.id()}')
  filed = False
  file_exception = None

  if throttler.should_throttle(testcase):
    _add_triage_message(testcase, 'Skipping filing as it is throttled.')
    monitoring_metrics.ISSUE_FILING.increment({
        'fuzzer_name': testcase.fuzzer_name,
        'status': 'throttled',
    })
    return False

  if crash_analyzer.is_experimental_crash(testcase.crash_type):
    logs.info(f'Skipping bug filing for {testcase.key.id()} as it '
              'has an experimental crash type.')
    _add_triage_message(
        testcase, 'Skipping filing as this is an experimental crash type.')
    return False

  try:
    _, file_exception = issue_filer.file_issue(testcase, issue_tracker)
    filed = True
    monitoring_metrics.ISSUE_FILING.increment({
        'fuzzer_name': testcase.fuzzer_name,
        'status': 'success',
    })
    _emit_bug_filing_from_testcase_elapsed_time_metric(testcase)
  except Exception as e:
    file_exception = e

  if file_exception:
    logs.error(
        f'Failed to file issue for testcase {testcase.key.id()}.',
        file_exception=file_exception)
    monitoring_metrics.ISSUE_FILING.increment({
        'fuzzer_name': testcase.fuzzer_name,
        'status': 'failed',
    })
    _add_triage_message(
        testcase,
        f'Failed to file issue due to exception: {str(file_exception)}')

  return filed


def _set_testcase_stuck_state(testcase: data_types.Testcase, state: bool):
  """Updates stuck_in_triage on the latest Datastore testcase entity."""
  if testcase.stuck_in_triage == state:
    return
  testcase.stuck_in_triage = state
  try:
    latest_testcase = data_handler.get_testcase_by_id(testcase.key.id())
  except errors.InvalidTestcaseError:
    return
  if latest_testcase.stuck_in_triage == state:
    return
  latest_testcase.stuck_in_triage = state
  latest_testcase.put()


untriaged_testcases = {}


def _increment_untriaged_testcase_count(job, status):
  identifier = (job, status)
  if identifier not in untriaged_testcases:
    untriaged_testcases[identifier] = 0
  untriaged_testcases[identifier] += 1


def _emit_untriaged_testcase_count_metric():
  for (job, status) in untriaged_testcases:
    monitoring_metrics.UNTRIAGED_TESTCASE_COUNT.set(
        untriaged_testcases[(job, status)],
        labels={
            'job': job,
            'status': status,
        })


PENDING_ANALYZE = 'pending_analyze'
PENDING_CRITICAL_TASKS = 'pending_critical_tasks'
PENDING_PROGRESSION = 'pending_progression'
PENDING_GROUPING = 'pending_grouping'
PENDING_FILING = 'pending_filing'
STALE_UNVERIFIED = 'stale_unverified'
UNTRIAGED_STEPS = (
    PENDING_ANALYZE,
    PENDING_CRITICAL_TASKS,
    PENDING_PROGRESSION,
    PENDING_GROUPING,
    PENDING_FILING,
    STALE_UNVERIFIED,
)


def _record_untriaged_testcase(testcase: data_types.Testcase, step: str) -> str:
  """Records untriaged metrics for a blocked testcase and returns its step."""
  _emit_untriaged_testcase_age_metric(testcase, step)
  _increment_untriaged_testcase_count(testcase.job_type, step)
  return step


def _get_issue_tracker(testcase: data_types.Testcase):
  """Returns the configured issue tracker for a testcase, or None."""
  try:
    return issue_tracker_utils.get_issue_tracker_for_testcase(testcase)
  except ValueError as e:
    # Only treat unconfigured/invalid tracker config as trackerless; let
    # transient lookup errors fail loudly instead of falling into the
    # Pub/Sub-only no-tracker branch in _triage_testcase.
    logs.warning(
        f'Invalid issue tracker for testcase {logs.get_testcase_id(testcase)}:'
        f' {e}')
    return None


def _is_stuck_untriaged_testcase(testcase: data_types.Testcase) -> bool:
  """Returns whether a blocked testcase is stuck past the liveness deadline."""
  # Triage only scans status='Processed' (via get_open_testcase_id_iterator);
  # normal 'Pending' uploads are unconfirmed and skipped, while external
  # uploads with crash_data start 'Processed' with analyze_pending=True.
  if (not testcase.open or testcase.status != 'Processed' or
      testcase.one_time_crasher_flag or testcase.fixed):
    return False
  if (testcase.bug_information or testcase.group_bug_information or
      testcase.github_issue_num):
    return False
  if crash_analyzer.is_experimental_crash(testcase.crash_type):
    return False

  created_time = dates.normalize_utc_naive(testcase.get_created_time())
  if created_time is None or not dates.time_has_expired(
      created_time, days=STUCK_TESTCASE_DEADLINE_DAYS):
    return False

  if _is_bug_filed(testcase):
    return False

  return _get_issue_tracker(testcase) is not None


def _resolve_fallback_issue_tracker_name(
    testcase: data_types.Testcase) -> str | None:
  """Returns the configured tracker name when not explicitly disabled."""
  tracker_name = data_handler.get_issue_tracker_name(testcase.job_type)
  if tracker_name == DISABLED_ISSUE_TRACKER_NAME:
    return None
  return tracker_name


def _skip_stale_reproducible_testcase(testcase: data_types.Testcase,
                                      issue_tracker_name: str | None,
                                      throttler: 'Throttler') -> bool:
  """Records stale-unverified state and returns True when freshness fails."""
  if _has_recent_crash_confirmation(
      testcase,
      issue_tracker_name,
      issue_tracker_config=throttler.get_issue_tracker_config()):
    return False

  _set_testcase_stuck_state(testcase, False)
  _add_triage_message(testcase, STALE_REPRODUCIBLE_TRIAGE_MESSAGE)
  _record_untriaged_testcase(testcase, STALE_UNVERIFIED)
  logs.info(
      f'Skipping testcase {testcase.key.id()}, no recent crash confirmation.')
  return True


def _has_recent_crash_confirmation(
    testcase: data_types.Testcase,
    issue_tracker_name: str | None,
    issue_tracker_config: Any = _UNSET,
) -> bool:
  """Returns whether a testcase is eligible to file based on crash freshness."""
  if testcase.one_time_crasher_flag:
    return True

  deadline_days = _get_reproducible_freshness_deadline_days(
      issue_tracker_name, issue_tracker_config=issue_tracker_config)
  if deadline_days <= 0:
    return True

  latest_crash_timestamp = _get_latest_confirmed_crash_timestamp(testcase)
  if latest_crash_timestamp is None:
    return False

  return not dates.time_has_expired(latest_crash_timestamp, days=deadline_days)


def _get_reproducible_freshness_deadline_days(
    issue_tracker_name: str | None,
    issue_tracker_config: Any = _UNSET,
) -> int:
  """Returns the crash-freshness deadline in days for reproducible testcases."""
  default_deadline = data_types.FILE_CONSISTENT_UNREPRODUCIBLE_TESTCASE_DEADLINE
  if not issue_tracker_name or issue_tracker_config is None:
    return default_deadline

  try:
    tracker_config = (
        local_config.IssueTrackerConfig()
        if issue_tracker_config is _UNSET else issue_tracker_config)
    config = tracker_config.get(issue_tracker_name, {})
  except CONFIG_ERRORS:
    logs.error(f'Failed to load issue tracker config for {issue_tracker_name}')
    return default_deadline

  if not isinstance(config, dict):
    return default_deadline

  configured_deadline = config.get(REPRODUCIBLE_FRESHNESS_CONFIG_KEY,
                                   default_deadline)
  if isinstance(configured_deadline, bool):
    logs.error(f'Invalid config value of {REPRODUCIBLE_FRESHNESS_CONFIG_KEY!r} '
               f'for issue tracker {issue_tracker_name}')
    return default_deadline

  try:
    return int(configured_deadline)
  except (TypeError, ValueError):
    logs.error(f'Invalid config value of {REPRODUCIBLE_FRESHNESS_CONFIG_KEY!r} '
               f'for issue tracker {issue_tracker_name}')
    return default_deadline


def _get_latest_confirmed_crash_timestamp(
    testcase: data_types.Testcase) -> datetime.datetime | None:
  """Returns the newest of creation timestamps and last_tested_crash_time."""
  timestamps = []
  for candidate in (
      testcase.timestamp,
      testcase.created,
      testcase.get_metadata('last_tested_crash_time'),
  ):
    normalized = dates.normalize_utc_naive(candidate)
    if normalized is not None:
      timestamps.append(normalized)

  if not timestamps:
    return None

  return max(timestamps)


def _emit_untriaged_testcase_age_metric(testcase: data_types.Testcase,
                                        step: str):
  """Emmits a metric to track age of untriaged testcases."""
  if not testcase.get_age_in_seconds():
    return

  logs.info(f'Emiting UNTRIAGED_TESTCASE_AGE for testcase {testcase.key.id()} '
            f'(age = {testcase.get_age_in_seconds()}), step = {step}')
  monitoring_metrics.UNTRIAGED_TESTCASE_AGE.add(
      testcase.get_age_in_seconds() / 3600,
      labels={
          'job': testcase.job_type,
          'platform': testcase.platform,
          'step': step,
      })


def _triage_testcase(testcase, excluded_jobs, all_jobs,
                     throttler) -> str | None:
  """Files a bug for a given testcase and returns any blocking step."""
  testcase_id = testcase.key.id()
  if not testcase.open:
    _set_testcase_stuck_state(testcase, False)
    logs.info(f'Skipping testcase {testcase_id}, since it is closed.')
    return None

  critical_tasks_completed = data_handler.critical_tasks_completed(testcase)

  # Skip if testcase's job is removed.
  if testcase.job_type not in all_jobs:
    _set_testcase_stuck_state(testcase, False)
    logs.info(f'Skipping testcase {testcase_id}, since its job was removed '
              f' ({testcase.job_type})')
    return None

  # Skip if testcase's job is in exclusions list.
  if testcase.job_type in excluded_jobs:
    _set_testcase_stuck_state(testcase, False)
    logs.info(f'Skipping testcase {testcase_id}, since its job is in the'
              f' exclusion list ({testcase.job_type})')
    return None

  # Skip if we are running progression task at this time.
  if testcase.get_metadata('progression_pending'):
    _set_testcase_stuck_state(testcase, True)
    logs.info(f'Skipping testcase {testcase_id}, progression pending')
    return _record_untriaged_testcase(testcase, PENDING_PROGRESSION)

  # If the testcase has a bug filed already, no triage is needed.
  if _is_bug_filed(testcase):
    _set_testcase_stuck_state(testcase, False)
    logs.info(
        f'Skipping testcase {testcase_id}, since a bug was already filed.')
    return None

  # Check if the crash is important, i.e. it is either a reproducible crash
  # or an unreproducible crash happening frequently.
  if not _is_crash_important(testcase):
    # Check if the crash is a startup crash, i.e. it is causing the fuzzer
    # to crash on startup and not allowing the fuzzer to run longer
    if testcase.platform == "android" and is_crash_important_android(testcase):
      logs.info(
          f'Considering testcase {testcase_id}, since it is a startup crash'
          ' on android platform.')
    else:
      _set_testcase_stuck_state(testcase, False)
      logs.info(
          f'Skipping testcase {testcase_id}, as the crash is not important.')
      return None

  # Require that all tasks like minimizaton, regression testing, etc have
  # finished.
  if not critical_tasks_completed:
    status = PENDING_CRITICAL_TASKS
    if testcase.analyze_pending:
      status = PENDING_ANALYZE
    _set_testcase_stuck_state(testcase, True)
    logs.info(f'Skipping testcase {testcase_id}, critical tasks still pending.')
    return _record_untriaged_testcase(testcase, status)

  # For testcases that are not part of a group, wait an additional time to
  # make sure it is grouped.
  # The grouper runs prior to this step in the same cron, but there is a
  # window of time where new testcases can come in after the grouper starts.
  # This delay needs to be longer than the maximum time the grouper can take
  # to account for that.
  # FIXME: In future, grouping might be dependent on regression range, so we
  # would have to add an additional wait time.
  # TODO(ochang): Remove this after verifying that the `ran_grouper`
  # metadata works well.
  if not testcase.group_id and not dates.time_has_expired(
      testcase.timestamp, hours=data_types.MIN_ELAPSED_TIME_SINCE_REPORT):
    _set_testcase_stuck_state(testcase, True)
    logs.info(f'Skipping testcase {testcase_id}, pending grouping.')
    return _record_untriaged_testcase(testcase, PENDING_GROUPING)

  if not testcase.get_metadata('ran_grouper'):
    # Testcase should be considered by the grouper first before filing.
    _set_testcase_stuck_state(testcase, True)
    logs.info(f'Skipping testcase {testcase_id}, pending grouping.')
    return _record_untriaged_testcase(testcase, PENDING_GROUPING)

  # If this project does not have an associated issue tracker, we cannot
  # file this crash anywhere.
  issue_tracker = _get_issue_tracker(testcase)
  if not issue_tracker:
    fallback_tracker_name = _resolve_fallback_issue_tracker_name(testcase)
    if _skip_stale_reproducible_testcase(testcase, fallback_tracker_name,
                                         throttler):
      return None
    _set_testcase_stuck_state(testcase, False)
    _clear_triage_message(testcase)
    logs.info(f'No issue tracker detected for testcase {testcase_id}, '
              'publishing message.')
    issue_filer.notify_issue_update(testcase, 'new')
    return None

  # If there are similar issues to this test case already filed or recently
  # closed, skip filing a duplicate bug.
  try:
    if _check_and_update_similar_bug(testcase, issue_tracker):
      _set_testcase_stuck_state(testcase, False)
      logs.info(f'Skipping testcase {testcase_id}, since a similar bug'
                ' was already filed.')
      return None
  except issue_tracker_lib.IssueTrackerError:
    _record_untriaged_testcase(testcase, PENDING_FILING)
    raise

  if _skip_stale_reproducible_testcase(testcase, issue_tracker.project,
                                       throttler):
    return STALE_UNVERIFIED

  # Clean up old triage messages that would be not applicable now.
  testcase.delete_metadata(TRIAGE_MESSAGE_KEY, update_testcase=False)

  # File the bug first and then create filed bug metadata.
  if not _file_issue(testcase, issue_tracker, throttler):
    _record_untriaged_testcase(testcase, PENDING_FILING)
    logs.info(f'Issue filing failed for testcase id {testcase_id}')
    events.emit(
        events.IssueFilingEvent(
            testcase=testcase,
            issue_tracker_project=issue_tracker.project,
            issue_created=False))
    return PENDING_FILING

  _set_testcase_stuck_state(testcase, False)

  _create_filed_bug_metadata(testcase)
  issue_filer.notify_issue_update(testcase, 'new')

  events.emit(
      events.IssueFilingEvent(
          testcase=testcase,
          issue_tracker_project=issue_tracker.project,
          issue_id=str(testcase.bug_information),
          issue_created=True))
  logs.info('Filed new issue %s for testcase %d.' % (testcase.bug_information,
                                                     testcase_id))
  return None


@logs.cron_log_context()
def main():
  """Files bugs."""
  try:
    logs.info('Grouping testcases.')
    grouper.group_testcases()
    logs.info('Grouping done.')
  except:
    logs.error('Error occurred while grouping test cases.')
    return False

  # Free up memory after group task run.
  utils.python_gc()

  # Get a list of jobs excluded from bug filing.
  excluded_jobs = _get_excluded_jobs()

  # Get a list of all jobs. This is used to filter testcases whose jobs have
  # been removed.
  all_jobs = data_handler.get_all_job_type_names()

  throttler = Throttler()
  stuck_counts = {(security, step): 0 for security in (False, True)
                  for step in UNTRIAGED_STEPS}

  consecutive_failures = 0
  total_failures = 0
  has_unclassified_failure = False
  for testcase_id in data_handler.get_open_testcase_id_iterator():
    try:
      testcase = data_handler.get_testcase_by_id(testcase_id)
    except errors.InvalidTestcaseError:
      # Already deleted.
      logs.info(
          f'Skipping testcase {testcase_id}, since it was already deleted.')
      continue

    with logs.testcase_log_context(testcase, testcase.get_fuzz_target()):
      logs.info(f'Triaging {testcase_id}')
      try:
        blocked_step = _triage_testcase(testcase, excluded_jobs, all_jobs,
                                        throttler)
        consecutive_failures = 0
      except Exception as e:  # pylint: disable=broad-except
        consecutive_failures += 1
        total_failures += 1
        logs.error(f'Failed to triage testcase {testcase_id} '
                   f'(consecutive failures: {consecutive_failures}, '
                   f'total failures: {total_failures}).')
        if (consecutive_failures >= MAX_CONSECUTIVE_TRIAGE_FAILURES or
            total_failures >= MAX_TOTAL_TRIAGE_FAILURES):
          logs.error(
              f'Aborting triage after {consecutive_failures} consecutive '
              f'and {total_failures} total failures.')
          return False
        if isinstance(e, issue_tracker_lib.IssueTrackerError):
          blocked_step = PENDING_FILING
        else:
          blocked_step = None
          has_unclassified_failure = True

      if blocked_step and _is_stuck_untriaged_testcase(testcase):
        security = bool(testcase.security_flag)
        stuck_counts[(security, blocked_step)] += 1
        logs.warning(
            f'Testcase {testcase_id} is stuck unfiled past '
            f'{STUCK_TESTCASE_DEADLINE_DAYS}d.',
            step=blocked_step,
            security=security,
            job=testcase.job_type)

  _emit_untriaged_testcase_count_metric()
  if not has_unclassified_failure:
    for (security, step), count in stuck_counts.items():
      monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT.set(
          count, labels={
              'security': security,
              'step': step,
          })
  if total_failures:
    logs.warning(f'Triage encountered {total_failures} testcase failures.')
  logs.info('Triage testcases succeeded.')
  return True


class Throttler:
  """Bug throttler"""

  def __init__(self):
    self._bug_filed_per_job_per_24hrs = collections.defaultdict(int)
    self._bug_filed_per_project_per_24hrs = collections.defaultdict(int)
    self._bug_throttling_cutoff = datetime.datetime.now() - datetime.timedelta(
        hours=24)
    for bug in ndb_utils.get_all_from_query(
        data_types.FiledBug.query(
            data_types.FiledBug.timestamp >= self._bug_throttling_cutoff)):
      self._bug_filed_per_job_per_24hrs[bug.job_type] += 1
      self._bug_filed_per_project_per_24hrs[bug.project_name] += 1

    self._max_bugs_per_job_per_24hrs = {}
    self._max_bugs_per_project_per_24hrs = {}
    self._issue_tracker_config: Any = _UNSET

  def get_issue_tracker_config(self) -> local_config.IssueTrackerConfig | None:
    """Returns a cached IssueTrackerConfig instance for the triage run."""
    if self._issue_tracker_config is _UNSET:
      try:
        self._issue_tracker_config = local_config.IssueTrackerConfig()
      except CONFIG_ERRORS:
        logs.error('Failed to initialize IssueTrackerConfig.')
        self._issue_tracker_config = None
    return self._issue_tracker_config

  def _get_job_bugs_filing_max(self, job_type):
    """Gets the maximum number of bugs that can be filed for a given job."""
    if job_type in self._max_bugs_per_job_per_24hrs:
      return self._max_bugs_per_job_per_24hrs[job_type]

    max_bugs = None
    job = data_types.Job.query(data_types.Job.name == job_type).get()
    if job and 'MAX_BUGS_PER_24HRS' in job.get_environment():
      try:
        max_bugs = int(job.get_environment()['MAX_BUGS_PER_24HRS'])
      except Exception:
        logs.error('Invalid environment value of \'MAX_BUGS_PER_24HRS\' '
                   f'for job type {job_type}.')

    self._max_bugs_per_job_per_24hrs[job_type] = max_bugs
    return max_bugs

  def _get_project_bugs_filing_max(self, job_type):
    """Gets the maximum number of bugs that can be filed per project."""
    project = data_handler.get_project_name(job_type)
    if project in self._max_bugs_per_project_per_24hrs:
      return self._max_bugs_per_project_per_24hrs[project]

    issue_tracker_config = local_config.IssueTrackerConfig()
    issue_tracker_name = data_handler.get_issue_tracker_name()
    config = issue_tracker_config.get(issue_tracker_name, {})
    max_bugs = MAX_BUGS_PER_PROJECT_PER_24HRS_DEFAULT
    try:
      max_bugs = int(config.get('max_bugs_per_project_per_24hrs', max_bugs))
    except:
      logs.error('Invalid config value of \'max_bugs_per_project_per_24hrs\' '
                 f'for issue tracker {issue_tracker_name}')

    self._max_bugs_per_project_per_24hrs[project] = max_bugs
    return max_bugs

  def should_throttle(self, testcase):
    """Returns whether the current bug needs to be throttled."""
    job_bugs_filing_max = self._get_job_bugs_filing_max(testcase.job_type)

    # Check if the job type has a bug filing limit.
    if job_bugs_filing_max is not None:
      # Get the number of bugs filed for the current job in the past 24 hours.
      # First check the cache, then query the datastore if not exists.
      count_per_job = self._bug_filed_per_job_per_24hrs[testcase.job_type]
      if count_per_job < job_bugs_filing_max:
        self._bug_filed_per_job_per_24hrs[testcase.job_type] += 1
        return False
      logs.error(
          f'Skipping bug filing for {testcase.key.id()} as it is throttled.\n'
          f'{count_per_job} bugs have been filed fom '
          f'{self._bug_throttling_cutoff} '
          f'to {datetime.datetime.now()} for job {testcase.job_type}')
      return True

    # Check if the current bug has exceeded the maximum number of bugs
    # that can be filed per project.
    count_per_project = (
        self._bug_filed_per_project_per_24hrs[testcase.project_name])

    if count_per_project < self._get_project_bugs_filing_max(testcase.job_type):
      self._bug_filed_per_project_per_24hrs[testcase.project_name] += 1
      return False

    logs.error(
        f'Skipping bug filing for {testcase.key.id()} as it is throttled.\n'
        f'{count_per_project} bugs have been filed from '
        f'{self._bug_throttling_cutoff} '
        f'to {datetime.datetime.now()} for project {testcase.project_name}')
    return True
