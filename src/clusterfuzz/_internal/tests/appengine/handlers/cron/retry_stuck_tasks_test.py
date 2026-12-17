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
"""Tests for retry_stuck_tasks cron script."""

import datetime
import os
import unittest
from unittest import mock

from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.cron import retry_stuck_tasks
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class RetryStuckTasksTest(unittest.TestCase):
  """Unit and integration tests for the retry_stuck_tasks cron job."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.tasks.add_task',
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.cron.retry_stuck_tasks.logs',
        'clusterfuzz._internal.metrics.events.emit',
    ])

    self.now = datetime.datetime(2026, 12, 4, 10, 0, 0)
    self.mock.utcnow.return_value = self.now
    self.mock.is_chromium.return_value = True

    data_types.Job(name='mac_asan_job', platform='MAC').put()
    data_types.Job(name='linux_asan_job', platform='LINUX').put()

  def _create_testcase(
      self,
      *,
      job_type='mac_asan_job',
      age_hours=48,
      open_flag=True,
      status='Processed',
      one_time_crasher_flag=False,
      fixed='',
      minimized_keys='',
      regression='',
      is_impact_set_flag=False,
      analyze_pending=False,
      security_flag=False,
      bug_information='',
      group_bug_information=0,
      github_issue_num=None,
      uploader_email='',
      stuck_in_triage=True,
      metadata=None,
  ):
    """Persists a real Testcase entity in the Datastore emulator."""
    created_at = self.now - datetime.timedelta(hours=age_hours)
    testcase = test_utils.create_generic_testcase(created_days_ago=0)
    testcase.job_type = job_type
    testcase.open = open_flag
    testcase.status = status
    testcase.one_time_crasher_flag = one_time_crasher_flag
    testcase.fixed = fixed
    testcase.minimized_keys = minimized_keys
    testcase.regression = regression
    testcase.is_impact_set_flag = is_impact_set_flag
    testcase.analyze_pending = analyze_pending
    testcase.security_flag = security_flag
    testcase.bug_information = bug_information
    testcase.group_bug_information = group_bug_information
    testcase.github_issue_num = github_issue_num
    testcase.uploader_email = uploader_email
    testcase.stuck_in_triage = stuck_in_triage
    testcase.timestamp = created_at
    testcase.created = created_at
    for key, value in (metadata or {}).items():
      testcase.set_metadata(key, value, update_testcase=False)
    testcase.put()
    return testcase

  def test_parse_arguments_with_defaults(self):
    """Applies expected default argument values."""
    parsed_args = retry_stuck_tasks.parse_script_args([])
    self.assertEqual(parsed_args.stuck_deadline_hours, 24)
    self.assertEqual(parsed_args.cooldown_hours, 12)
    self.assertEqual(parsed_args.max_retries, 3)
    self.assertEqual(parsed_args.restarts_per_run_limit, 5)
    self.assertFalse(parsed_args.non_dry_run)

  def test_parse_arguments_hierarchy(self):
    """Respects CLI > env var > hardcoded default precedence."""
    with mock.patch.dict(os.environ, {}, clear=True):
      parsed_args = retry_stuck_tasks.parse_script_args([])
      self.assertEqual(parsed_args.max_retries, 3)
      self.assertFalse(parsed_args.non_dry_run)

    with mock.patch.dict(os.environ, {
        'MAX_RETRY_ATTEMPTS': '7',
        'NON_DRY_RUN': 'true',
    }):
      parsed_args = retry_stuck_tasks.parse_script_args([])
      self.assertEqual(parsed_args.max_retries, 7)
      self.assertTrue(parsed_args.non_dry_run)

    with mock.patch.dict(os.environ, {
        'MAX_RETRY_ATTEMPTS': '7',
        'NON_DRY_RUN': 'false',
    }):
      parsed_args = retry_stuck_tasks.parse_script_args(
          ['--max-retries=99', '--non-dry-run'])
      self.assertEqual(parsed_args.max_retries, 99)
      self.assertTrue(parsed_args.non_dry_run)

  def test_query_and_categorize_candidates_end_to_end(self):
    """Real Datastore query executes cleanly and categorizes all buckets."""
    tc_restart = self._create_testcase(age_hours=48)
    # Skipped as complete (minimize and regression done, even without impact
    # or on a deleted job).
    self._create_testcase(
        age_hours=48,
        minimized_keys='MIN',
        regression='1:2',
        is_impact_set_flag=True)
    self._create_testcase(
        age_hours=48,
        job_type='deleted_job',
        minimized_keys='MIN',
        regression='1:2',
        is_impact_set_flag=False)
    # Skipped as too recent.
    self._create_testcase(age_hours=6)
    # Skipped for deleted job.
    self._create_testcase(age_hours=48, job_type='deleted_job')
    # Skipped as non-retryable (analyze_pending).
    self._create_testcase(age_hours=48, analyze_pending=True)
    # Skipped for cooldown.
    self._create_testcase(
        age_hours=48,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                1,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=1),
        })
    tc_exhausted_recent = self._create_testcase(
        age_hours=96,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_to_expire = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    # Excluded by Datastore query itself.
    self._create_testcase(age_hours=48, open_flag=False)
    self._create_testcase(age_hours=48, one_time_crasher_flag=True)
    self._create_testcase(age_hours=48, status='Duplicate')

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args([]))
    valid_jobs = set(data_handler.get_all_job_type_names())
    results = retry_stuck_tasks.filter_and_categorize_candidates(
        retry_stuck_tasks._get_stuck_testcase_candidates_query(),  # pylint: disable=protected-access
        config,
        valid_jobs)

    self.assertEqual(results.total_candidates, 9)
    self.assertEqual([tc.key.id() for tc in results.to_restart],
                     [tc_restart.key.id()])
    self.assertEqual([tc.key.id() for tc in results.to_expire],
                     [tc_to_expire.key.id()])
    self.assertEqual([tc.key.id() for tc in results.skipped_max_attempts],
                     [tc_exhausted_recent.key.id()])
    self.assertEqual(results.skipped_as_complete, 2)
    self.assertEqual(results.skipped_too_recent, 1)
    self.assertEqual(results.skipped_for_invalid_job, 1)
    self.assertEqual(results.skipped_non_retryable, 1)
    self.assertEqual(results.skipped_for_cooldown, 1)

  def test_main_dry_run_does_not_mutate_datastore_or_enqueue(self):
    """Dry-run mode skips Datastore writes, task enqueues, and events."""
    tc_restart = self._create_testcase(age_hours=48)
    tc_expire = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })

    self.assertTrue(retry_stuck_tasks.main([]))

    self.mock.add_task.assert_not_called()
    self.mock.emit.assert_not_called()
    self.assertIsNone(tc_restart.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertTrue(tc_expire.key.get().open)
    self.assertEqual(tc_expire.key.get().fixed, '')

  def test_main_non_dry_run_retries_minimize_and_regression_on_platform_queue(
      self):
    """Non-dry-run retries missing minimize and regression on platform queues."""
    tc_min = self._create_testcase(job_type='mac_asan_job', age_hours=48)
    tc_reg = self._create_testcase(
        job_type='linux_asan_job', age_hours=48, minimized_keys='MIN_KEY')

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_any_call(
        'minimize', tc_min.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.mock.add_task.assert_any_call(
        'regression', tc_reg.key.id(), 'linux_asan_job', queue='jobs-linux')

    updated_min = tc_min.key.get()
    self.assertEqual(
        updated_min.get_metadata(retry_stuck_tasks.RETRY_STAGE_KEY), 'minimize')
    self.assertEqual(
        updated_min.get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)
    self.assertEqual(
        updated_min.get_metadata(retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY),
        self.now)

    updated_reg = tc_reg.key.get()
    self.assertEqual(
        updated_reg.get_metadata(retry_stuck_tasks.RETRY_STAGE_KEY),
        'regression')
    self.assertEqual(
        updated_reg.get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)

  def test_stage_transition_resets_attempt_count_for_regression(self):
    """Minimized testcase waits past stage-chain deadline, then resets count."""
    tc_healthy = self._create_testcase(
        age_hours=9 * 24,
        minimized_keys='MIN_KEY',
        regression='',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_stuck = self._create_testcase(
        age_hours=9 * 24,
        minimized_keys='MIN_KEY',
        regression='',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=47),
        })

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'regression', tc_stuck.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertEqual(
        tc_healthy.key.get().get_metadata(retry_stuck_tasks.RETRY_STAGE_KEY),
        'minimize')
    updated = tc_stuck.key.get()
    self.assertTrue(updated.open)
    self.assertEqual(
        updated.get_metadata(retry_stuck_tasks.RETRY_STAGE_KEY), 'regression')
    self.assertEqual(
        updated.get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)

  def test_regression_cooldown_respects_completion_window(self):
    """Regression retries wait past the 22.5h completion window, not 12h."""
    tc_recent = self._create_testcase(
        age_hours=72,
        minimized_keys='MIN_KEY',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'regression',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                1,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=20),
        })
    tc_ready = self._create_testcase(
        age_hours=72,
        minimized_keys='MIN_KEY',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'regression',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                1,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=23),
        })

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'regression', tc_ready.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertEqual(
        tc_recent.key.get().get_metadata(
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)
    self.assertEqual(
        tc_ready.key.get().get_metadata(
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 2)

  def test_malformed_attempt_count_logs_warning_and_treated_as_zero(self):
    """Logs a warning for malformed attempt metadata and returns zero."""
    tc_none = self._create_testcase(age_hours=48)
    self.assertEqual(
        retry_stuck_tasks._get_stage_attempt_count(tc_none, 'minimize'), 0)  # pylint: disable=protected-access
    self.mock.logs.warning.assert_not_called()

    for bad_value in (True, '3', -2):
      with self.subTest(bad_value=bad_value):
        self.mock.logs.warning.reset_mock()
        tc = self._create_testcase(
            age_hours=48,
            metadata={
                retry_stuck_tasks.RETRY_STAGE_KEY: 'minimize',
                retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY: bad_value,
            })
        self.assertEqual(
            retry_stuck_tasks._get_stage_attempt_count(tc, 'minimize'), 0)  # pylint: disable=protected-access
        self.mock.logs.warning.assert_called_once()

  def test_restart_skips_metadata_update_on_enqueue_error(self):
    """Enqueue error skips metadata update and proceeds to next testcase."""
    tc1 = self._create_testcase(age_hours=48)
    tc2 = self._create_testcase(age_hours=48)
    self.mock.add_task.side_effect = [RuntimeError('queue failure'), None]

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    restarted = retry_stuck_tasks.restart_analysis_for_testcases([tc1, tc2],
                                                                 config)

    self.assertEqual(restarted, 1)
    self.assertIsNone(tc1.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertEqual(
        tc2.key.get().get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY),
        1)

  def test_restart_respects_run_limit_including_zero(self):
    """Honors per-run restart cap including zero."""
    testcases = [self._create_testcase(age_hours=48) for _ in range(3)]

    zero_config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(
            ['--non-dry-run', '--restarts-per-run-limit=0']))
    self.assertEqual(
        retry_stuck_tasks.restart_analysis_for_testcases(
            testcases, zero_config), 0)
    self.mock.add_task.assert_not_called()

    limit_config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(
            ['--non-dry-run', '--restarts-per-run-limit=2']))
    self.assertEqual(
        retry_stuck_tasks.restart_analysis_for_testcases(
            testcases, limit_config), 2)
    self.assertEqual(self.mock.add_task.call_count, 2)

  def test_restart_refetches_and_skips_concurrently_completed_testcase(self):
    """Skips stale candidate if testcase completed concurrently."""
    stale_tc = self._create_testcase(age_hours=48)
    latest_tc = stale_tc.key.get()
    latest_tc.minimized_keys = 'MIN'
    latest_tc.regression = '1:2'
    latest_tc.is_impact_set_flag = True
    latest_tc.put()

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    restarted = retry_stuck_tasks.restart_analysis_for_testcases([stale_tc],
                                                                 config)

    self.assertEqual(restarted, 0)
    self.mock.add_task.assert_not_called()
    self.assertEqual(stale_tc.key.get().minimized_keys, 'MIN')

  def test_restart_refetches_and_skips_concurrent_stage_advancement(self):
    """Skips stale minimize candidate that advanced to regression concurrently."""
    stale_tc = self._create_testcase(age_hours=48)
    latest_tc = stale_tc.key.get()
    latest_tc.minimized_keys = 'MIN'
    latest_tc.put()

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      restarted = retry_stuck_tasks.restart_analysis_for_testcases([stale_tc],
                                                                   config)

    self.assertEqual(restarted, 0)
    self.mock.add_task.assert_not_called()
    self.assertIsNone(stale_tc.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))

  def test_legacy_metadata_without_stage_resets_count_for_regression(self):
    """Legacy retry metadata protects healthy regression, then resets count."""
    tc_healthy = self._create_testcase(
        age_hours=9 * 24,
        minimized_keys='MIN_KEY',
        regression='',
        metadata={
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_stuck = self._create_testcase(
        age_hours=9 * 24,
        minimized_keys='MIN_KEY',
        regression='',
        metadata={
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=47),
        })

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'regression', tc_stuck.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertIsNone(tc_healthy.key.get().get_metadata(
        retry_stuck_tasks.RETRY_STAGE_KEY))
    updated = tc_stuck.key.get()
    self.assertTrue(updated.open)
    self.assertEqual(
        updated.get_metadata(retry_stuck_tasks.RETRY_STAGE_KEY), 'regression')
    self.assertEqual(
        updated.get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)

  def test_main_expires_exhausted_non_security_chromium_testcase(self):
    """Closes exhausted non-security Chromium testcase past 7 days with NA."""
    tc = self._create_testcase(
        age_hours=8 * 24,
        stuck_in_triage=True,
        metadata={
            'progression_pending':
                True,
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })

    self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    updated = tc.key.get()
    self.assertFalse(updated.open)
    self.assertEqual(updated.fixed, 'NA')
    self.assertFalse(updated.stuck_in_triage)
    self.assertFalse(updated.get_metadata('progression_pending'))
    self.assertIn(
        'Closing stuck unfiled testcase after 3 unsuccessful '
        'minimize retries.', updated.comments)
    self.mock.emit.assert_called_once()
    emitted = self.mock.emit.call_args[0][0]
    self.assertEqual(emitted.testcase_id, tc.key.id())
    self.assertEqual(emitted.rejection_reason,
                     events.RejectionReason.STUCK_NO_ISSUE)

  def test_expiry_guards_preserve_protected_testcases(self):
    """Preserves security, recent, in-cooldown, bug-linked, and uploaded cases."""
    exhausted_meta = {
        retry_stuck_tasks.RETRY_STAGE_KEY:
            'minimize',
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
            3,
        retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
            self.now - datetime.timedelta(hours=24),
    }
    protected = {
        'security':
            self._create_testcase(
                age_hours=30 * 24, security_flag=True, metadata=exhausted_meta),
        'under_7d':
            self._create_testcase(age_hours=6 * 24, metadata=exhausted_meta),
        'in_cooldown':
            self._create_testcase(
                age_hours=8 * 24,
                metadata={
                    retry_stuck_tasks.RETRY_STAGE_KEY:
                        'minimize',
                    retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                        3,
                    retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                        self.now - datetime.timedelta(hours=6),
                }),
        'bug_information':
            self._create_testcase(
                age_hours=8 * 24,
                bug_information='123',
                metadata=exhausted_meta),
        'group_bug_information':
            self._create_testcase(
                age_hours=8 * 24,
                group_bug_information=456,
                metadata=exhausted_meta),
        'github_issue_num':
            self._create_testcase(
                age_hours=8 * 24, github_issue_num=789,
                metadata=exhausted_meta),
        'uploader_email':
            self._create_testcase(
                age_hours=8 * 24,
                uploader_email='dev@example.com',
                metadata=exhausted_meta),
    }

    self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    for label, tc in protected.items():
      with self.subTest(case=label):
        self.assertTrue(tc.key.get().open)
    self.mock.emit.assert_not_called()

  def test_expiry_skipped_outside_chromium_and_when_max_retries_zero(self):
    """Does not expire outside Chromium or when max_retries is zero."""
    tc_three = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    self.mock.is_chromium.return_value = False
    self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))
    self.assertTrue(tc_three.key.get().open)

    self.mock.is_chromium.return_value = True
    tc_one = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                1,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_zero = self._create_testcase(age_hours=8 * 24)
    self.assertTrue(
        retry_stuck_tasks.main(['--non-dry-run', '--max-retries=0']))
    for label, tc in (('zero', tc_zero), ('one', tc_one), ('three', tc_three)):
      with self.subTest(attempts=label):
        self.assertTrue(tc.key.get().open)
    self.mock.emit.assert_not_called()

  def test_expire_refetches_and_skips_concurrently_filed_testcase(self):
    """Skips stale candidate if a bug was filed concurrently."""
    stale_tc = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    latest_tc = stale_tc.key.get()
    latest_tc.bug_information = '999999'
    latest_tc.put()

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    expired = retry_stuck_tasks.expire_stuck_testcases([stale_tc], config)

    self.assertEqual(expired, 0)
    self.assertTrue(stale_tc.key.get().open)
    self.mock.emit.assert_not_called()

  def test_missing_timestamps_treated_as_past_deadlines_with_warning(self):
    """Logs and retries/expires testcases missing timestamp and created."""
    tc_retry = self._create_testcase(age_hours=48)
    tc_retry.timestamp = None
    tc_retry.created = None
    tc_retry.put()

    tc_expire = self._create_testcase(
        age_hours=48,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_expire.timestamp = None
    tc_expire.created = None
    tc_expire.put()

    self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'minimize', tc_retry.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertEqual(
        tc_retry.key.get().get_metadata(
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)
    expired = tc_expire.key.get()
    self.assertFalse(expired.open)
    self.assertEqual(expired.fixed, 'NA')
    warning_messages = [
        call.args[0] for call in self.mock.logs.warning.call_args_list
    ]
    self.assertTrue(
        any('no valid timestamp or created time' in msg
            for msg in warning_messages))
    self.assertTrue(
        any('no valid created time' in msg for msg in warning_messages))

  def test_restart_logs_and_continues_on_put_error(self):
    """Logs Datastore put error on restart, keeps cap, and continues loop."""
    tc1 = self._create_testcase(age_hours=48)
    tc2 = self._create_testcase(age_hours=48)
    tc3 = self._create_testcase(age_hours=48)
    original_put = data_types.Testcase.put

    def flaky_put(entity, *args, **kwargs):
      if entity.key.id() == tc1.key.id():
        raise RuntimeError('datastore contention')
      return original_put(entity, *args, **kwargs)

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(
            ['--non-dry-run', '--restarts-per-run-limit=2']))
    with mock.patch.object(
        data_types.Testcase, 'put', autospec=True, side_effect=flaky_put):
      restarted = retry_stuck_tasks.restart_analysis_for_testcases(
          [tc1, tc2, tc3], config)

    self.assertEqual(restarted, 2)
    self.assertEqual(self.mock.add_task.call_count, 2)
    self.mock.logs.error.assert_called_once()
    self.assertIsNone(tc1.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertEqual(
        tc2.key.get().get_metadata(retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY),
        1)
    self.assertIsNone(tc3.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))

  def test_expire_logs_and_continues_on_put_error(self):
    """Logs Datastore put error on expiry, skips event, and continues loop."""
    exhausted_meta = {
        retry_stuck_tasks.RETRY_STAGE_KEY:
            'minimize',
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
            3,
        retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
            self.now - datetime.timedelta(hours=24),
    }
    tc1 = self._create_testcase(age_hours=8 * 24, metadata=exhausted_meta)
    tc2 = self._create_testcase(age_hours=8 * 24, metadata=exhausted_meta)
    original_put = data_types.Testcase.put

    def flaky_put(entity, *args, **kwargs):
      if entity.key.id() == tc1.key.id():
        raise RuntimeError('datastore contention')
      return original_put(entity, *args, **kwargs)

    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    with mock.patch.object(
        data_types.Testcase, 'put', autospec=True, side_effect=flaky_put):
      expired = retry_stuck_tasks.expire_stuck_testcases([tc1, tc2], config)

    self.assertEqual(expired, 1)
    self.mock.logs.error.assert_called_once()
    self.assertTrue(tc1.key.get().open)
    self.assertFalse(tc2.key.get().open)
    self.mock.emit.assert_called_once()
    self.assertEqual(self.mock.emit.call_args[0][0].testcase_id, tc2.key.id())

  def test_regression_stuck_deadline_accounts_for_stage_duration(self):
    """Regression waits past base deadline plus completion window."""
    tc_healthy_reg = self._create_testcase(
        age_hours=30, minimized_keys='MIN_KEY', regression='')
    tc_stuck_reg = self._create_testcase(
        age_hours=47, minimized_keys='MIN_KEY', regression='')

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'regression', tc_stuck_reg.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertIsNone(tc_healthy_reg.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertEqual(
        tc_stuck_reg.key.get().get_metadata(
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)

  def test_manual_redo_protects_old_testcase_for_full_stage_deadlines(self):
    """Manual redo resets stuck deadlines for both minimize and regression."""
    tc_min_recent = self._create_testcase(
        age_hours=72,
        minimized_keys='MIN_KEY',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=48),
        })
    tc_both_in_reg = self._create_testcase(
        age_hours=72,
        minimized_keys='MIN_KEY',
        regression='1:2',
    )
    tc_min_expired_redo = self._create_testcase(
        age_hours=72,
        minimized_keys='MIN_KEY',
    )

    # 16h ago: past 12h cooldown, still within 24h minimize stuck deadline.
    self.mock.utcnow.return_value = self.now - datetime.timedelta(hours=16)
    tasks.redo_testcase(tc_min_recent, ['minimize'], 'sheriff@example.com')

    # 28h ago: past 22.5h cooldown after minimize finished, within 46.5h
    # regression stuck deadline.
    self.mock.utcnow.return_value = self.now - datetime.timedelta(hours=28)
    tasks.redo_testcase(tc_both_in_reg, ['minimize', 'regression'],
                        'sheriff@example.com')
    tc_both_in_reg = tc_both_in_reg.key.get()
    tc_both_in_reg.minimized_keys = 'MIN_KEY'
    tc_both_in_reg.put()

    # 25h ago: past 24h minimize stuck deadline, should now retry.
    self.mock.utcnow.return_value = self.now - datetime.timedelta(hours=25)
    tasks.redo_testcase(tc_min_expired_redo, ['minimize'],
                        'sheriff@example.com')

    self.mock.utcnow.return_value = self.now
    self.mock.add_task.reset_mock()

    with mock.patch.object(retry_stuck_tasks, 'ENABLED_STAGES',
                           frozenset({'minimize', 'regression'})):
      self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'minimize',
        tc_min_expired_redo.key.id(),
        'mac_asan_job',
        queue='jobs-mac')
    self.assertIsNone(tc_min_recent.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertIsNone(tc_both_in_reg.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertEqual(
        tc_min_expired_redo.key.get().get_metadata(
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY), 1)

  def test_concurrent_manual_redo_blocks_restart_and_expiry_on_refetch(self):
    """Manual redo between scan and action skips restart and expiry."""
    tc_restart = self._create_testcase(age_hours=72)
    tc_expire = self._create_testcase(
        age_hours=24 * 8,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=48),
        })
    config = retry_stuck_tasks.get_script_config(
        retry_stuck_tasks.parse_script_args(['--non-dry-run']))
    # Keep pre-redo snapshots as if already categorized during the scan.
    stale_restart = tc_restart.key.get()
    stale_expire = tc_expire.key.get()

    tasks.redo_testcase(tc_restart, ['minimize'], 'sheriff@example.com')
    tasks.redo_testcase(tc_expire, ['minimize'], 'sheriff@example.com')
    self.mock.add_task.reset_mock()

    restarted = retry_stuck_tasks.restart_analysis_for_testcases(
        [stale_restart], config)
    expired = retry_stuck_tasks.expire_stuck_testcases([stale_expire], config)

    self.assertEqual(restarted, 0)
    self.assertEqual(expired, 0)
    self.mock.add_task.assert_not_called()
    self.assertTrue(tc_expire.key.get().open)
    self.mock.emit.assert_not_called()

  def test_default_stages_retry_minimize_and_skip_regression(self):
    """Default stages retry/expire minimize while leaving regression untouched."""
    tc_min_retry = self._create_testcase(age_hours=48)
    tc_min_expire = self._create_testcase(
        age_hours=8 * 24,
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'minimize',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })
    tc_reg_retry = self._create_testcase(
        age_hours=48, minimized_keys='MIN_KEY', regression='')
    tc_reg_expire = self._create_testcase(
        age_hours=8 * 24,
        minimized_keys='MIN_KEY',
        regression='',
        metadata={
            retry_stuck_tasks.RETRY_STAGE_KEY:
                'regression',
            retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY:
                3,
            retry_stuck_tasks.RETRY_LAST_ATTEMPT_TIME_KEY:
                self.now - datetime.timedelta(hours=24),
        })

    self.assertTrue(retry_stuck_tasks.main(['--non-dry-run']))

    self.mock.add_task.assert_called_once_with(
        'minimize', tc_min_retry.key.id(), 'mac_asan_job', queue='jobs-mac')
    self.assertFalse(tc_min_expire.key.get().open)
    self.assertEqual(tc_min_expire.key.get().fixed, 'NA')
    self.assertIsNone(tc_reg_retry.key.get().get_metadata(
        retry_stuck_tasks.RETRY_ATTEMPT_COUNT_KEY))
    self.assertTrue(tc_reg_expire.key.get().open)
    self.assertEqual(tc_reg_expire.key.get().fixed, '')
    self.mock.emit.assert_called_once()
    self.assertEqual(self.mock.emit.call_args[0][0].testcase_id,
                     tc_min_expire.key.id())
    self.mock.logs.error.assert_not_called()
