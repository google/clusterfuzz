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
# pylint: disable=protected-access
"""Tests for triage task."""

import datetime
import os
import unittest
from unittest import mock

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.cron import triage
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.issue_management import \
    issue_tracker as issue_tracker_lib
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.metrics import monitor
from clusterfuzz._internal.metrics import monitoring_metrics
from clusterfuzz._internal.tests.test_libs import appengine_test_utils
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers.cron import triage as triage_handler
from libs import helpers as appengine_helpers


@test_utils.with_cloud_emulators('datastore')
class AndroidCrashImportantTest(unittest.TestCase):
  """Tests for is_crash_important_android."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.crash_stats.get_last_successful_hour',
        'clusterfuzz._internal.metrics.crash_stats.get',
        'clusterfuzz._internal.base.utils.utcnow',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME

  def test_is_crash_important_android_1(self):
    """If this unreproducible testcase (libfuzzer) is crashing frequently,
    then it is an important crash."""
    self.mock.get_last_successful_hour.return_value = 417325
    indices = [{
        'count': 1,
        'hour': day_index
    } for day_index in range(417325, 416989, -24)]

    self.mock.get.return_value = (1, [{
        'totalCount': 14,
        'groups': [{
            'indices': indices,
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.job_type = 'libfuzzer_test'
    testcase.platform = 'android'
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertTrue(triage.is_crash_important_android(testcase))

  def test_is_crash_important_android_2(self):
    """If this unreproducible testcase (libfuzzer) is less than the
    total crash threshold, then it is not important."""
    self.mock.get_last_successful_hour.return_value = 417325
    indices = [{
        'count': day_index % 5 == 0,
        'hour': day_index
    } for day_index in range(417325, 416989, -24)]

    self.mock.get.return_value = (1, [{
        'totalCount': 3,
        'groups': [{
            'indices': indices,
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.job_type = 'libfuzzer_test'
    testcase.platform = 'android'
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertFalse(triage.is_crash_important_android(testcase))


@test_utils.with_cloud_emulators('datastore')
class CrashImportantTest(unittest.TestCase):
  """Tests for _is_crash_important."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.crash_stats.get_last_successful_hour',
        'clusterfuzz._internal.metrics.crash_stats.get',
        'clusterfuzz._internal.base.utils.utcnow',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME

  def test_is_crash_important_1(self):
    """Ensure that a reproducible testcase is important."""
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = False
    testcase.put()

    self.assertTrue(triage._is_crash_important(testcase))

  def test_is_crash_important_2(self):
    """Ensure that an unreproducible testcase with status Unreproducible is
    not important."""
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.status = 'Unreproducible'
    testcase.put()

    self.assertFalse(triage._is_crash_important(testcase))

  def test_is_crash_important_3(self):
    """Ensure that an unreproducible testcase with status Duplicate is
    not important."""
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.status = 'Duplicate'
    testcase.put()

    self.assertFalse(triage._is_crash_important(testcase))

  def test_is_crash_important_4(self):
    """If the unreproducible testcase has another reproducible testcase in
    group, then crash is not important."""
    testcase_1 = test_utils.create_generic_testcase()
    testcase_1.one_time_crasher_flag = True
    testcase_1.group_id = 1
    testcase_1.put()

    testcase_2 = test_utils.create_generic_testcase()
    testcase_2.one_time_crasher_flag = False
    testcase_2.group_id = 1
    testcase_2.put()

    self.assertFalse(triage._is_crash_important(testcase_1))

  def test_is_crash_important_5(self):
    """If we don't have any crash stats data for this unreproducible testcase,
    then we can't make judgement on crash importance, so we return result as
    False."""
    self.mock.get_last_successful_hour.return_value = None
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertFalse(triage._is_crash_important(testcase))

  def test_is_crash_important_6(self):
    """If this unreproducible testcase is less than the total crash threshold,
    then it is not important."""
    self.mock.get_last_successful_hour.return_value = 417325
    indices = [{
        'count': 1,
        'hour': day_index
    } for day_index in range(417325, 416989, -24)]
    self.mock.get.return_value = (1, [{
        'totalCount': 14,
        'groups': [{
            'indices': indices,
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertFalse(triage._is_crash_important(testcase))

  def test_is_crash_important_7(self):
    """If this unreproducible testcase spiked only for a certain interval, then
    it is not important."""
    self.mock.get_last_successful_hour.return_value = 417325
    self.mock.get.return_value = (1, [{
        'totalCount':
            125,
        'groups': [{
            'indices': [{
                'count': 125,
                'hour': 417301,
            }],
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertFalse(triage._is_crash_important(testcase))

  def test_is_crash_important_8(self):
    """If this unreproducible testcase is crashing frequently, then it is an
    important crash."""
    self.mock.get_last_successful_hour.return_value = 417325
    indices = [{
        'count': 10,
        'hour': day_index
    } for day_index in range(417325, 416989, -24)]
    self.mock.get.return_value = (1, [{
        'totalCount': 140,
        'groups': [{
            'indices': indices,
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.put()

    self.assertTrue(triage._is_crash_important(testcase))

  def test_is_crash_important_9(self):
    """If this unreproducible testcase is crashing frequently, but its crash
    type is one of crash type ignores, then it is not an important crash."""
    self.mock.get_last_successful_hour.return_value = 417325
    indices = [{
        'count': 10,
        'hour': day_index
    } for day_index in range(417325, 416989, -24)]
    self.mock.get.return_value = (1, [{
        'totalCount': 140,
        'groups': [{
            'indices': indices,
            'name': 'false',
        },]
    }])
    testcase = test_utils.create_generic_testcase()
    testcase.one_time_crasher_flag = True
    testcase.put()

    for crash_type in ['Out-of-memory', 'Stack-overflow', 'Timeout']:
      testcase.crash_type = crash_type
      self.assertFalse(triage._is_crash_important(testcase))


@test_utils.with_cloud_emulators('datastore')
class CheckAndUpdateSimilarBug(unittest.TestCase):
  """Tests for _check_and_update_similar_bug."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.utcnow',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME

    self.testcase = test_utils.create_generic_testcase()
    self.issue = appengine_test_utils.create_generic_issue()
    self.issue_tracker = self.issue.issue_tracker

  def test_no_other_testcase(self):
    """Tests result is false when there is no other similar testcase."""
    self.assertEqual(
        False,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_without_bug_information(self):
    """Tests result is false when there is a similar testcase but without an
    associated bug."""
    similar_testcase = test_utils.create_generic_testcase()  # pylint: disable=unused-variable

    self.assertEqual(
        False,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_get_issue_failed(self):
    """Tests result is false when there is a similar testcase with an associated
    bug but we are unable to fetch it via get_issue."""
    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.bug_information = '2'  # Non-existent.
    similar_testcase.put()

    self.assertEqual(
        False,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_get_issue_error_delays_filing(self):
    """Tests transient retrieval error raises and records delay message."""
    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.bug_information = '42'
    similar_testcase.put()

    with mock.patch.object(
        self.issue_tracker,
        'get_issue_or_raise',
        side_effect=issue_tracker_lib.IssueTrackerError('HTTP 429')):
      with self.assertRaises(issue_tracker_lib.IssueTrackerError):
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker)

    refreshed = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertIn('42', refreshed.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_similar_testcase_permission_error_is_skipped(self):
    """Tests permanent 403 permission errors do not permanently block filing."""
    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.bug_information = '43'
    similar_testcase.put()

    with mock.patch.object(
        self.issue_tracker,
        'get_issue_or_raise',
        side_effect=issue_tracker_lib.IssueTrackerPermissionError('HTTP 403')):
      self.assertEqual(
          False,
          triage._check_and_update_similar_bug(self.testcase,
                                               self.issue_tracker))

  def test_similar_testcase_is_reproducible_and_open(self):
    """Tests result is true when there is a similar testcase which is
    reproducible, open and has an accessible associated bug."""
    self.issue.save()

    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.one_time_crasher_flag = False
    similar_testcase.open = True
    similar_testcase.bug_information = str(self.issue.id)
    similar_testcase.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_reproducible_and_closed_but_issue_open_1(self):
    """Tests result is true when there is a similar testcase which is
    reproducible and fixed due to flakiness but issue is kept open. Only update
    testcase bug mapping if similar testcase is fixed longer than the grace
    period."""
    self.issue.save()

    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.one_time_crasher_flag = False
    similar_testcase.open = False
    similar_testcase.bug_information = str(self.issue.id)
    similar_testcase.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual(None, testcase.bug_information)
    self.assertEqual('', self.issue._monorail_issue.comment)

    similar_testcase.set_metadata(
        'closed_time',
        test_utils.CURRENT_TIME -
        datetime.timedelta(hours=data_types.MIN_ELAPSED_TIME_SINCE_FIXED + 1))
    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_reproducible_and_closed_but_issue_open_2(self):
    """Tests result is true when there is a similar testcase which is
    reproducible and fixed due to flakiness but issue is kept open. Don't update
    testcase bug mapping if another reproducible testcase is open and attached
    to this bug."""
    self.issue.save()

    similar_testcase_1 = test_utils.create_generic_testcase()
    similar_testcase_1.one_time_crasher_flag = False
    similar_testcase_1.open = False
    similar_testcase_1.bug_information = str(self.issue.id)
    similar_testcase_1.put()

    similar_testcase_2 = test_utils.create_generic_testcase()
    similar_testcase_2.one_time_crasher_flag = False
    similar_testcase_2.open = True
    similar_testcase_2.bug_information = str(self.issue.id)
    similar_testcase_2.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual(None, testcase.bug_information)
    self.assertEqual('', self.issue._monorail_issue.comment)

  def test_similar_testcase_unreproducible_but_issue_open(self):
    """Tests result is true when there is a similar testcase which is
    unreproducible but issue is kept open. Update testcase bug mapping always
    since this testcase is reproducible."""
    self.issue.save()

    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.one_time_crasher_flag = True
    similar_testcase.open = False
    similar_testcase.bug_information = str(self.issue.id)
    similar_testcase.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

  def test_similar_testcase_with_issue_closed_with_ignore_label(self):
    """Tests result is true when there is a similar testcase with closed issue
    blacklisted with ignore label."""
    self.issue.status = 'WontFix'
    self.issue._monorail_issue.open = False
    self.issue.labels.add('ClusterFuzz-Ignore')
    self.issue.save()

    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.one_time_crasher_flag = False
    similar_testcase.open = False
    similar_testcase.bug_information = str(self.issue.id)
    similar_testcase.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual(
        'Skipping filing a bug since similar testcase (2) in issue (1) '
        'is blacklisted with ClusterFuzz-Ignore label.',
        testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_similar_testcase_with_issue_recently_closed(self):
    """Tests result is true when there is a similar testcase with issue closed
    recently."""
    self.issue.status = 'Fixed'
    self.issue._monorail_issue.open = False
    self.issue._monorail_issue.closed = (
        test_utils.CURRENT_TIME -
        datetime.timedelta(hours=data_types.MIN_ELAPSED_TIME_SINCE_FIXED - 1))
    self.issue.save()

    similar_testcase = test_utils.create_generic_testcase()
    similar_testcase.one_time_crasher_flag = False
    similar_testcase.open = False
    similar_testcase.bug_information = str(self.issue.id)
    similar_testcase.put()

    self.assertEqual(
        True,
        triage._check_and_update_similar_bug(self.testcase, self.issue_tracker))

    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual(
        'Delaying filing a bug since similar testcase (2) in issue (1) '
        'was just fixed.', testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))


@test_utils.with_cloud_emulators('datastore')
class FileIssueTest(unittest.TestCase):
  """Tests for _file_issue."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.issue_management.issue_filer.file_issue',
        'clusterfuzz._internal.cron.triage.Throttler.should_throttle',
    ])
    self.throttler = triage.Throttler()
    self.mock.should_throttle.return_value = False
    self.testcase = test_utils.create_generic_testcase()
    self.issue = appengine_test_utils.create_generic_issue()
    self.issue_tracker = self.issue.issue_tracker

  def test_no_exception(self):
    """Test no exception."""
    self.mock.file_issue.return_value = 'ID', None
    self.assertTrue(
        triage._file_issue(self.testcase, self.issue_tracker, self.throttler))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertIsNone(testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_recovered_exception(self):
    """Test recovered exception."""
    self.mock.file_issue.return_value = 'ID', RuntimeError('recovered')
    self.assertTrue(
        triage._file_issue(self.testcase, self.issue_tracker, self.throttler))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual('Failed to file issue due to exception: recovered',
                     testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_unrecovered_exception(self):
    """Test recovered exception."""
    self.mock.file_issue.side_effect = RuntimeError('unrecovered')
    self.assertFalse(
        triage._file_issue(self.testcase, self.issue_tracker, self.throttler))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual('Failed to file issue due to exception: unrecovered',
                     testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_no_experimental_bugs(self):
    """Tests not filing experimental bugs."""
    self.mock.file_issue.return_value = 'ID', None
    for crash_type in ['Arbitrary file open', 'Command injection']:
      self.testcase.crash_type = crash_type
      self.assertFalse(
          triage._file_issue(self.testcase, self.issue_tracker, self.throttler))
      testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
      self.assertEqual('Skipping filing as this is an experimental crash type.',
                       testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_throttle_bug(self):
    """Tests not filing issue due to throttle."""
    self.mock.should_throttle.return_value = True
    self.mock.file_issue.return_value = ('ID', None)
    self.assertFalse(
        triage._file_issue(self.testcase, self.issue_tracker, self.throttler))
    testcase = data_handler.get_testcase_by_id(self.testcase.key.id())
    self.assertEqual('Skipping filing as it is throttled.',
                     testcase.get_metadata(triage.TRIAGE_MESSAGE_KEY))


@test_utils.with_cloud_emulators('datastore')
class ThrottleBugTest(unittest.TestCase):
  """Tests for throttler."""

  def setUp(self):
    self.testcase = test_utils.create_generic_testcase()
    helpers.patch(self, [
        'clusterfuzz._internal.config.local_config.IssueTrackerConfig.get',
        'clusterfuzz._internal.datastore.data_handler.get_issue_tracker_name'
    ])
    data_types.Job(
        name=self.testcase.job_type,
        environment_string='MAX_BUGS_PER_24HRS = 2').put()
    self.mock.get_issue_tracker_name.return_value = 'project'
    self.mock.get.return_value = {'max_bugs_per_project_per_24hrs': 5}

  def test_throttle_bug_with_job_limit(self):
    """Tests the throttling bug with a job limit."""
    # The current count does not include bugs over 24 hours.
    data_types.FiledBug(
        project_name=self.testcase.project_name,
        job_type=self.testcase.job_type,
        timestamp=datetime.datetime.now() - datetime.timedelta(hours=30)).put()
    data_types.FiledBug(
        project_name=self.testcase.project_name,
        job_type=self.testcase.job_type,
        timestamp=datetime.datetime.now()).put()
    throttler = triage.Throttler()

    self.assertFalse(throttler.should_throttle(self.testcase))
    self.assertTrue(throttler.should_throttle(self.testcase))
    self.assertEqual(2,
                     throttler._get_job_bugs_filing_max(self.testcase.job_type))

  def test_throttle_bug_with_project_limit(self):
    """Tests the throttling bug with a project limit."""
    testcase = test_utils.create_generic_testcase_variant()
    testcase.project_name = 'test_project'
    testcase.job_type = 'test_job_without_limit'
    data_types.FiledBug(
        project_name=testcase.project_name,
        job_type='test_job_without_limit',
        timestamp=datetime.datetime.now()).put()
    throttler = triage.Throttler()
    for _ in range(4):
      self.assertFalse(throttler.should_throttle(testcase))
    self.assertTrue(throttler.should_throttle(testcase))
    self.assertEqual(5,
                     throttler._get_project_bugs_filing_max(testcase.job_type))

  def test_throttle_bug_with_project_limit_other_projects(self):
    """Tests the throttling bug with a project limit when other projects have
    filed bugs not this one."""
    testcase = test_utils.create_generic_testcase_variant()
    testcase.project_name = 'test_project'
    testcase.job_type = 'test_job_without_limit'
    other_project_name = 'other_project'
    for _ in range(10):
      data_types.FiledBug(
          project_name=other_project_name,
          job_type='test_job_without_limit',
          timestamp=datetime.datetime.now()).put()
    throttler = triage.Throttler()
    testcase = test_utils.create_generic_testcase_variant()
    testcase.project_name = other_project_name
    testcase.job_type = 'test_job_without_limit'
    self.assertTrue(throttler.should_throttle(testcase))

  def test_default_limit(self):
    """Tests the throttling bug with default limit."""
    self.mock.get.return_value = {}
    testcase = test_utils.create_generic_testcase_variant()
    testcase.project_name = 'test_project'
    testcase.job_type = 'test_job_without_limit'
    data_types.FiledBug(
        project_name=testcase.project_name,
        job_type='test_job_without_limit',
        timestamp=datetime.datetime.now()).put()

    throttler = triage.Throttler()
    self.assertEqual(100,
                     throttler._get_project_bugs_filing_max(testcase.job_type))
    self.assertEqual(None,
                     throttler._get_job_bugs_filing_max(testcase.job_type))


@test_utils.with_cloud_emulators('datastore')
class IssueFilingEventEmitTest(unittest.TestCase):
  """Tests emission of IssueFilingEvent when filing an issue."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
        'clusterfuzz._internal.cron.triage._file_issue',
        'clusterfuzz._internal.cron.triage._is_bug_filed',
        'clusterfuzz._internal.cron.triage._is_crash_important',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_issue_tracker_for_testcase',
        'clusterfuzz._internal.datastore.data_handler.critical_tasks_completed',
        'clusterfuzz._internal.cron.triage._check_and_update_similar_bug',
        'clusterfuzz._internal.cron.triage._create_filed_bug_metadata',
        'clusterfuzz._internal.cron.triage.issue_filer.notify_issue_update',
        'clusterfuzz._internal.cron.triage._set_testcase_stuck_state',
        'clusterfuzz._internal.cron.triage._emit_untriaged_testcase_age_metric',
        'clusterfuzz._internal.cron.triage._increment_untriaged_testcase_count',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)
    self.mock._is_bug_filed.return_value = False
    self.mock._is_crash_important.return_value = True
    self.mock.critical_tasks_completed.return_value = True
    self.mock._check_and_update_similar_bug.return_value = False
    self.mock._create_filed_bug_metadata.return_value = None
    self.mock.notify_issue_update.return_value = None
    self.mock._set_testcase_stuck_state.return_value = None
    self.mock._emit_untriaged_testcase_age_metric.return_value = None
    self.mock._increment_untriaged_testcase_count.return_value = None

    self.testcase = test_utils.create_generic_testcase(created_days_ago=1)
    self.testcase.set_metadata('ran_grouper', True)

    issue_tracker = mock.MagicMock()
    issue_tracker.project = 'oss-fuzz'
    self.mock.get_issue_tracker_for_testcase.return_value = issue_tracker

  def test_event_emitted(self):
    """Tests that the IssueFilingEvent is emitted on a filled testcase."""

    def file_issue(testcase, issue_tracker_obj, throttler):  # pylint: disable=unused-argument
      testcase.bug_information = '99'
      return True

    self.mock._file_issue.side_effect = file_issue

    triage._triage_testcase(
        self.testcase,
        excluded_jobs=[],
        all_jobs=[self.testcase.job_type],
        throttler=triage.Throttler())

    self.mock.emit.assert_called_once_with(
        events.IssueFilingEvent(
            testcase=self.testcase,
            issue_tracker_project='oss-fuzz',
            issue_id='99',
            issue_created=True))

  def test_event_emitted_on_failure(self):
    """Tests that the IssueFilingEvent is emitted on a failed filing."""
    self.mock._file_issue.return_value = False

    triage._triage_testcase(
        self.testcase,
        excluded_jobs=[],
        all_jobs=[self.testcase.job_type],
        throttler=triage.Throttler())

    self.mock.emit.assert_called_once_with(
        events.IssueFilingEvent(
            testcase=self.testcase,
            issue_tracker_project='oss-fuzz',
            issue_created=False))


@test_utils.with_cloud_emulators('datastore')
class ReproducibleCrashFreshnessGateTest(unittest.TestCase):
  """Tests the crash-freshness filing gate for reproducible testcases."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.config.local_config.IssueTrackerConfig.get',
        'clusterfuzz._internal.cron.triage._check_and_update_similar_bug',
        'clusterfuzz._internal.cron.triage._create_filed_bug_metadata',
        'clusterfuzz._internal.cron.triage._emit_untriaged_testcase_age_metric',
        'clusterfuzz._internal.cron.triage._file_issue',
        'clusterfuzz._internal.cron.triage._increment_untriaged_testcase_count',
        'clusterfuzz._internal.cron.triage._is_bug_filed',
        'clusterfuzz._internal.cron.triage._is_crash_important',
        'clusterfuzz._internal.cron.triage.issue_filer.notify_issue_update',
        'clusterfuzz._internal.datastore.data_handler.critical_tasks_completed',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_issue_tracker_for_testcase',
        'clusterfuzz._internal.metrics.events.emit',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME
    self.mock.get.return_value = {}
    self.mock._is_bug_filed.return_value = False
    self.mock._is_crash_important.return_value = True
    self.mock.critical_tasks_completed.return_value = True
    self.mock._check_and_update_similar_bug.return_value = False

    self.issue_tracker = mock.MagicMock()
    self.issue_tracker.project = 'test-project'
    self.mock.get_issue_tracker_for_testcase.return_value = self.issue_tracker

    def fake_file_issue(testcase, issue_tracker_obj, throttler):  # pylint: disable=unused-argument
      testcase.bug_information = '101'
      return True

    self.mock._file_issue.side_effect = fake_file_issue

  def _make_ready_testcase(self, created_days_ago):
    testcase = test_utils.create_generic_testcase(
        created_days_ago=created_days_ago)
    testcase.set_metadata('ran_grouper', True)
    return testcase

  def test_fresh_reproducible_testcase_without_progression_files_bug(self):
    """Tests new reproducible testcases file before progression runs."""
    testcase = self._make_ready_testcase(created_days_ago=5)

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_called_once()

  def test_old_reproducible_testcase_with_recent_progression_crash_files_bug(
      self):
    """Tests aged reproducible testcases file when progression confirmed a crash."""
    testcase = self._make_ready_testcase(created_days_ago=180)
    testcase.set_metadata(
        'last_tested_crash_time',
        test_utils.CURRENT_TIME - datetime.timedelta(days=2))

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_called_once()

  def test_stale_reproducible_testcase_without_recent_crash_skips_filing(self):
    """Tests stale reproducible testcases without recent crash are held back."""
    testcase = self._make_ready_testcase(created_days_ago=280)
    testcase.stuck_in_triage = True
    testcase.put()

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_not_called()
    updated = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertFalse(updated.stuck_in_triage)
    self.assertEqual(triage.STALE_REPRODUCIBLE_TRIAGE_MESSAGE,
                     updated.get_metadata(triage.TRIAGE_MESSAGE_KEY))
    self.mock._emit_untriaged_testcase_age_metric.assert_called_once_with(
        testcase, triage.STALE_UNVERIFIED)
    self.mock._increment_untriaged_testcase_count.assert_called_once_with(
        testcase.job_type, triage.STALE_UNVERIFIED)

  def test_stale_reproducible_testcase_with_expired_progression_skips_filing(
      self):
    """Tests reproducible testcases whose last confirmed crash expired skip filing."""
    testcase = self._make_ready_testcase(created_days_ago=90)
    testcase.set_metadata(
        'last_tested_crash_time',
        test_utils.CURRENT_TIME - datetime.timedelta(days=20))

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_not_called()

  def test_stale_one_time_crasher_still_files_when_important(self):
    """Tests one-time crashes rely on crash_stats rather than progression metadata."""
    testcase = self._make_ready_testcase(created_days_ago=60)
    testcase.one_time_crasher_flag = True
    testcase.put()

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_called_once()

  def test_custom_freshness_deadline_and_disable_setting(self):
    """Tests issue-tracker config overrides and zero-value disablement."""
    testcase = self._make_ready_testcase(created_days_ago=25)
    self.mock.get.return_value = {
        triage.REPRODUCIBLE_FRESHNESS_CONFIG_KEY: 30,
    }
    self.assertTrue(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    self.mock.get.return_value = {
        triage.REPRODUCIBLE_FRESHNESS_CONFIG_KEY: 20,
    }
    self.assertFalse(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    self.mock.get.return_value = {
        triage.REPRODUCIBLE_FRESHNESS_CONFIG_KEY: 0,
    }
    self.assertTrue(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    self.mock.get.return_value = {
        triage.REPRODUCIBLE_FRESHNESS_CONFIG_KEY: True,
    }
    self.assertFalse(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    self.mock.get.side_effect = errors.InvalidConfigKey('bad.key')
    self.assertFalse(triage._has_recent_crash_confirmation(testcase, 'bad.key'))

  def test_missing_timestamps_fails_closed(self):
    """Tests reproducible testcases with no valid timestamps do not file."""
    testcase = self._make_ready_testcase(created_days_ago=1)
    testcase.timestamp = None
    testcase.created = None
    self.assertFalse(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    testcase.created = test_utils.CURRENT_TIME - datetime.timedelta(days=2)
    self.assertTrue(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

  def test_malformed_or_tz_aware_last_tested_crash_time_handled_safely(self):
    """Tests invalid or tz-aware metadata does not raise TypeError."""
    testcase = self._make_ready_testcase(created_days_ago=40)
    testcase.metadata_cache['last_tested_crash_time'] = 'not-a-datetime'
    self.assertFalse(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

    aware_recent = (test_utils.CURRENT_TIME - datetime.timedelta(days=1)
                   ).replace(tzinfo=datetime.timezone.utc)
    testcase.metadata_cache['last_tested_crash_time'] = aware_recent
    self.assertTrue(
        triage._has_recent_crash_confirmation(testcase, 'test-project'))

  def test_closed_testcase_skips_filing(self):
    """Tests testcases closed concurrently during triage iteration skip filing."""
    testcase = self._make_ready_testcase(created_days_ago=1)
    testcase.open = False
    testcase.fixed = 'NA'
    testcase.put()

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_not_called()

  def test_no_issue_tracker_skips_stale_notification_until_fresh(self):
    """Tests Pub/Sub-only projects enforce freshness and clear stale state on recovery."""
    self.mock.get_issue_tracker_for_testcase.return_value = None
    stale_testcase = self._make_ready_testcase(created_days_ago=180)
    with mock.patch.object(
        data_handler, 'get_issue_tracker_name', return_value='disabled'):
      triage._triage_testcase(
          stale_testcase,
          excluded_jobs=[],
          all_jobs=[stale_testcase.job_type],
          throttler=triage.Throttler())

    self.mock.get.assert_not_called()
    self.mock.notify_issue_update.assert_not_called()

    recovered = data_handler.get_testcase_by_id(stale_testcase.key.id())
    self.assertEqual(
        recovered.get_metadata(triage.TRIAGE_MESSAGE_KEY),
        triage.STALE_REPRODUCIBLE_TRIAGE_MESSAGE)
    recovered.stuck_in_triage = True
    recovered.set_metadata(
        'last_tested_crash_time',
        test_utils.CURRENT_TIME - datetime.timedelta(days=1))

    triage._triage_testcase(
        recovered,
        excluded_jobs=[],
        all_jobs=[recovered.job_type],
        throttler=triage.Throttler())

    self.mock.notify_issue_update.assert_called_once_with(recovered, 'new')
    refreshed = data_handler.get_testcase_by_id(recovered.key.id())
    self.assertFalse(refreshed.stuck_in_triage)
    self.assertIsNone(refreshed.get_metadata(triage.TRIAGE_MESSAGE_KEY))

  def test_stale_skip_preserves_concurrent_testcase_updates(self):
    """Tests clearing stuck_in_triage re-fetches and preserves concurrent closures."""
    testcase = self._make_ready_testcase(created_days_ago=180)
    testcase.stuck_in_triage = True
    testcase.put()

    def close_concurrently(unused_testcase, unused_tracker):
      concurrent = data_handler.get_testcase_by_id(testcase.key.id())
      concurrent.open = False
      concurrent.fixed = '100:200'
      concurrent.put()
      return False

    self.mock._check_and_update_similar_bug.side_effect = close_concurrently

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    updated = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertFalse(updated.open)
    self.assertEqual(updated.fixed, '100:200')
    self.assertFalse(updated.stuck_in_triage)
    self.assertEqual(
        updated.get_metadata(triage.TRIAGE_MESSAGE_KEY),
        triage.STALE_REPRODUCIBLE_TRIAGE_MESSAGE)

  def test_throttler_caches_failed_issue_tracker_config_initialization(self):
    """Tests failed IssueTrackerConfig loads once per Throttler without retries."""
    first = self._make_ready_testcase(created_days_ago=180)
    second = self._make_ready_testcase(created_days_ago=180)
    throttler = triage.Throttler()

    with mock.patch(
        'clusterfuzz._internal.config.local_config.IssueTrackerConfig',
        side_effect=errors.ConfigParseError('broken.yaml')) as mock_config:
      triage._triage_testcase(
          first,
          excluded_jobs=[],
          all_jobs=[first.job_type],
          throttler=throttler)
      triage._triage_testcase(
          second,
          excluded_jobs=[],
          all_jobs=[second.job_type],
          throttler=throttler)

    mock_config.assert_called_once()
    self.mock._file_issue.assert_not_called()

  def test_concurrently_deleted_testcase_does_not_abort_stale_skip(self):
    """Tests concurrent testcase deletion during triage RPCs does not raise."""
    testcase = self._make_ready_testcase(created_days_ago=180)
    testcase.stuck_in_triage = True
    testcase.put()

    def delete_concurrently(unused_testcase, unused_tracker):
      testcase.key.delete()
      return False

    self.mock._check_and_update_similar_bug.side_effect = delete_concurrently

    triage._triage_testcase(
        testcase,
        excluded_jobs=[],
        all_jobs=[testcase.job_type],
        throttler=triage.Throttler())

    self.mock._file_issue.assert_not_called()

  def test_similar_issue_read_error_delays_without_clearing_stuck(self):
    """Tests IssueTrackerError skips filing, preserves stuck, and re-raises."""
    testcase = self._make_ready_testcase(created_days_ago=1)
    testcase.stuck_in_triage = True
    testcase.put()
    self.mock._check_and_update_similar_bug.side_effect = (
        issue_tracker_lib.IssueTrackerError('HTTP 429'))

    with self.assertRaises(issue_tracker_lib.IssueTrackerError):
      triage._triage_testcase(
          testcase,
          excluded_jobs=[],
          all_jobs=[testcase.job_type],
          throttler=triage.Throttler())

    self.mock._file_issue.assert_not_called()
    refreshed = data_handler.get_testcase_by_id(testcase.key.id())
    self.assertTrue(refreshed.stuck_in_triage)
    self.mock._emit_untriaged_testcase_age_metric.assert_called_once_with(
        testcase, triage.PENDING_FILING)
    self.mock._increment_untriaged_testcase_count.assert_called_once_with(
        testcase.job_type, triage.PENDING_FILING)


@test_utils.with_cloud_emulators('datastore')
class TriageMainTest(unittest.TestCase):
  """Tests per-testcase exception isolation in triage.main."""

  def setUp(self):
    self.addCleanup(monitor.metrics_store().reset_for_testing)
    monitor.metrics_store().reset_for_testing()
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.python_gc',
        'clusterfuzz._internal.cron.grouper.group_testcases',
        'clusterfuzz._internal.cron.triage._emit_untriaged_testcase_count_metric',
        'clusterfuzz._internal.cron.triage._get_excluded_jobs',
        'clusterfuzz._internal.cron.triage._triage_testcase',
        'clusterfuzz._internal.datastore.data_handler.get_all_job_type_names',
    ])
    self.mock._get_excluded_jobs.return_value = []
    self.mock.get_all_job_type_names.return_value = ['test_job']

  def test_single_testcase_exception_does_not_abort_run(self):
    """Ensure a single failed testcase read does not abort triage.main."""
    tc1 = test_utils.create_generic_testcase()
    tc2 = test_utils.create_generic_testcase()
    triaged_ids = []

    def triage_side_effect(testcase, *unused_args):
      if testcase.key.id() == tc1.key.id():
        raise BrokenPipeError(32, 'Broken pipe')
      triaged_ids.append(testcase.key.id())

    self.mock._triage_testcase.side_effect = triage_side_effect

    self.assertTrue(triage.main())
    self.assertEqual([tc2.key.id()], triaged_ids)
    self.mock.group_testcases.assert_called_once()

  def test_aborts_after_consecutive_failure_limit(self):
    """Ensure triage.main aborts on sustained consecutive failures."""
    for _ in range(3):
      test_utils.create_generic_testcase()

    self.mock._triage_testcase.side_effect = RuntimeError('outage')

    with mock.patch.object(triage, 'MAX_CONSECUTIVE_TRIAGE_FAILURES', 2):
      self.assertFalse(triage.main())
    self.assertEqual(2, self.mock._triage_testcase.call_count)
    self.mock._emit_untriaged_testcase_count_metric.assert_not_called()

  def test_aborts_after_total_failure_limit(self):
    """Ensure triage.main aborts on sustained non-consecutive failures."""
    testcases = [test_utils.create_generic_testcase() for _ in range(4)]
    failing_ids = {testcases[0].key.id(), testcases[2].key.id()}

    def triage_side_effect(testcase, *unused_args):
      if testcase.key.id() in failing_ids:
        raise RuntimeError('outage')

    self.mock._triage_testcase.side_effect = triage_side_effect

    with mock.patch.object(
        triage, 'MAX_CONSECUTIVE_TRIAGE_FAILURES', 10), mock.patch.object(
            triage, 'MAX_TOTAL_TRIAGE_FAILURES', 2):
      self.assertFalse(triage.main())
    self.assertEqual(3, self.mock._triage_testcase.call_count)
    self.mock._emit_untriaged_testcase_count_metric.assert_not_called()

  def test_success_resets_consecutive_failure_count(self):
    """Ensure intermittent failures separated by a success do not abort."""
    testcases = [test_utils.create_generic_testcase() for _ in range(3)]
    failing_ids = {testcases[0].key.id(), testcases[2].key.id()}

    def triage_side_effect(testcase, *unused_args):
      if testcase.key.id() in failing_ids:
        raise RuntimeError('transient')

    self.mock._triage_testcase.side_effect = triage_side_effect

    with mock.patch.object(triage, 'MAX_CONSECUTIVE_TRIAGE_FAILURES', 2):
      self.assertTrue(triage.main())
    self.assertEqual(3, self.mock._triage_testcase.call_count)

  def test_unclassified_failure_skips_stuck_count_metric(self):
    """Ensure non-IssueTrackerError failures do not zero out stuck counts."""
    tc = test_utils.create_generic_testcase()
    monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT.set(
        3, labels={
            'security': False,
            'step': triage.PENDING_FILING,
        })
    self.mock._triage_testcase.side_effect = BrokenPipeError(32, 'Broken pipe')

    self.assertTrue(triage.main())
    self.assertEqual(
        3,
        monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT.get(labels={
            'security': False,
            'step': triage.PENDING_FILING,
        }))
    self.assertEqual(1, self.mock._triage_testcase.call_count)
    self.assertEqual(tc.key.id(),
                     self.mock._triage_testcase.call_args[0][0].key.id())

  def test_issue_tracker_error_updates_stuck_count_metric(self):
    """Ensure classified IssueTrackerError failures still emit stuck counts."""
    tc = test_utils.create_generic_testcase()
    tc.security_flag = True
    tc.put()
    self.mock._triage_testcase.side_effect = (
        issue_tracker_lib.IssueTrackerError('HTTP 429'))

    with mock.patch.object(
        triage, '_is_stuck_untriaged_testcase', return_value=True):
      self.assertTrue(triage.main())

    self.assertEqual(
        1,
        monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT.get(labels={
            'security': True,
            'step': triage.PENDING_FILING,
        }))
    self.assertEqual(
        0,
        monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT.get(labels={
            'security': False,
            'step': triage.PENDING_FILING,
        }))

  def test_appengine_handler_raises_500_when_main_fails(self):
    """Ensure App Engine triage cron handler returns 500 if main() fails."""
    handler = triage_handler.Handler()
    with mock.patch.object(
        handler, 'is_cron', return_value=True), mock.patch.object(
            triage, 'main', return_value=True):
      self.assertEqual('OK', handler.get())

    with mock.patch.object(
        handler, 'is_cron', return_value=True), mock.patch.object(
            triage, 'main', return_value=False):
      with self.assertRaises(appengine_helpers.EarlyExitError) as cm:
        handler.get()
      self.assertEqual(500, cm.exception.status)


@test_utils.with_cloud_emulators('datastore')
class StuckUntriagedTestcaseMetricTest(unittest.TestCase):
  """Tests for the stuck untriaged testcase liveness gauge."""

  def setUp(self):
    helpers.patch_environ(self)
    os.environ.pop('ISSUE_TRACKER', None)
    self.addCleanup(monitor.metrics_store().reset_for_testing)
    self.addCleanup(triage.untriaged_testcases.clear)
    monitor.metrics_store().reset_for_testing()
    triage.untriaged_testcases.clear()

    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.utcnow',
        'clusterfuzz._internal.config.local_config.IssueTrackerConfig.get',
        'clusterfuzz._internal.cron.grouper.group_testcases',
        'clusterfuzz._internal.cron.triage._check_and_update_similar_bug',
        'clusterfuzz._internal.cron.triage._file_issue',
        'clusterfuzz._internal.cron.triage.issue_filer.notify_issue_update',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_issue_tracker',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.logs.warning',
    ])
    self.mock.utcnow.return_value = test_utils.CURRENT_TIME
    self.mock.get.return_value = {}
    self.mock._check_and_update_similar_bug.return_value = False
    self.mock._file_issue.return_value = False

    self.issue_tracker = mock.MagicMock()
    self.issue_tracker.project = 'test-project'

    def fake_get_issue_tracker(project_name=None):
      if project_name == 'test-project':
        return self.issue_tracker
      raise ValueError(f'Issue tracker for {project_name} does not exist')

    self.mock.get_issue_tracker.side_effect = fake_get_issue_tracker

    data_types.Job(
        name='test_content_shell_drt',
        environment_string='ISSUE_TRACKER = test-project\n').put()

  def _make_testcase(self,
                     created_days_ago=12,
                     security_flag=False,
                     regression='1:2',
                     ran_grouper=True,
                     **kwargs):
    """Creates a reproducible testcase with configurable age and triage state."""
    testcase = test_utils.create_generic_testcase(
        created_days_ago=created_days_ago)
    testcase.security_flag = security_flag
    testcase.regression = regression
    testcase.is_impact_set_flag = True
    for key, value in kwargs.items():
      setattr(testcase, key, value)
    testcase.put()
    if ran_grouper:
      testcase.set_metadata('ran_grouper', True)
    return testcase

  def _get_stuck_counts(self):
    """Reads all 12 stuck-testcase gauge buckets directly from metrics_store."""
    store = monitor.metrics_store()
    return {(security, step): store.get(
        monitoring_metrics.STUCK_UNTRIAGED_TESTCASE_COUNT, {
            'security': security,
            'step': step,
        }).value for security in (False, True)
            for step in triage.UNTRIAGED_STEPS}

  def test_is_stuck_untriaged_testcase_filters(self):
    """Tests deadline boundary and eligibility exclusions for stuck testcases."""
    self.assertTrue(
        triage._is_stuck_untriaged_testcase(
            self._make_testcase(created_days_ago=11)))

    at_deadline = self._make_testcase(created_days_ago=10)
    self.assertFalse(triage._is_stuck_untriaged_testcase(at_deadline))
    at_deadline.timestamp -= datetime.timedelta(seconds=1)
    self.assertTrue(triage._is_stuck_untriaged_testcase(at_deadline))

    missing_ts = self._make_testcase(created_days_ago=12)
    missing_ts.created = None
    missing_ts.timestamp = None
    self.assertFalse(triage._is_stuck_untriaged_testcase(missing_ts))

    created_wins = self._make_testcase(created_days_ago=1)
    created_wins.created = test_utils.CURRENT_TIME - datetime.timedelta(days=11)
    self.assertTrue(triage._is_stuck_untriaged_testcase(created_wins))

    data_types.Job(
        name='disabled_job',
        environment_string='ISSUE_TRACKER = disabled\n').put()
    data_types.Job(
        name='blank_job', environment_string='ISSUE_TRACKER = \n').put()
    data_types.Job(name='unset_job', environment_string='').put()
    data_types.Job(
        name='unconfigured_job',
        environment_string='ISSUE_TRACKER = missing-tracker\n').put()

    filed_bug_tc = self._make_testcase(created_days_ago=12)
    data_types.FiledBug(testcase_id=filed_bug_tc.key.id()).put()

    excluded = [
        ('bug_information', self._make_testcase(bug_information='123')),
        ('filed_bug', filed_bug_tc),
        ('group_bug_information',
         self._make_testcase(group_bug_information=456)),
        ('github_issue_num', self._make_testcase(github_issue_num=789)),
        ('one_time_crasher', self._make_testcase(one_time_crasher_flag=True)),
        ('fixed', self._make_testcase(fixed='10:20')),
        ('duplicate_status', self._make_testcase(status='Duplicate')),
        ('pending_upload',
         self._make_testcase(status='Pending', analyze_pending=True)),
        ('closed', self._make_testcase(open=False)),
        ('experimental_crash',
         self._make_testcase(
             crash_type=crash_analyzer.EXPERIMENTAL_CRASH_TYPES[0])),
        ('disabled_tracker', self._make_testcase(job_type='disabled_job')),
        ('blank_tracker', self._make_testcase(job_type='blank_job')),
        ('unset_tracker', self._make_testcase(job_type='unset_job')),
        ('unconfigured_tracker',
         self._make_testcase(job_type='unconfigured_job')),
    ]
    for reason, testcase in excluded:
      with self.subTest(reason=reason):
        self.assertFalse(triage._is_stuck_untriaged_testcase(testcase))

    self.mock.warning.assert_called_once()
    self.assertIn('missing-tracker', self.mock.warning.call_args.args[0])

  def test_triage_testcase_returns_blocking_step(self):
    """Tests _triage_testcase returns each blocking step and None otherwise."""
    throttler = triage.Throttler()
    all_jobs = ['test_content_shell_drt', 'unconfigured_job']

    progression = self._make_testcase()
    progression.set_metadata('progression_pending', True)
    self.assertEqual(
        triage._triage_testcase(progression, [], all_jobs, throttler),
        triage.PENDING_PROGRESSION)

    analyze = self._make_testcase(regression='', analyze_pending=True)
    self.assertEqual(
        triage._triage_testcase(analyze, [], all_jobs, throttler),
        triage.PENDING_ANALYZE)

    critical = self._make_testcase(regression='', analyze_pending=False)
    self.assertEqual(
        triage._triage_testcase(critical, [], all_jobs, throttler),
        triage.PENDING_CRITICAL_TASKS)

    grouping = self._make_testcase(ran_grouper=False)
    self.assertEqual(
        triage._triage_testcase(grouping, [], all_jobs, throttler),
        triage.PENDING_GROUPING)

    stale = self._make_testcase(created_days_ago=20)
    self.assertEqual(
        triage._triage_testcase(stale, [], all_jobs, throttler),
        triage.STALE_UNVERIFIED)

    filing_failed = self._make_testcase(created_days_ago=12)
    self.assertEqual(
        triage._triage_testcase(filing_failed, [], all_jobs, throttler),
        triage.PENDING_FILING)

    filed = self._make_testcase(bug_information='123')
    self.assertIsNone(triage._triage_testcase(filed, [], all_jobs, throttler))

    self.mock._check_and_update_similar_bug.return_value = True
    self.assertIsNone(
        triage._triage_testcase(self._make_testcase(), [], all_jobs, throttler))
    self.mock._check_and_update_similar_bug.return_value = False

    data_types.Job(
        name='unconfigured_job',
        environment_string='ISSUE_TRACKER = missing-tracker\n').put()
    self.assertIsNone(
        triage._triage_testcase(
            self._make_testcase(
                created_days_ago=20, job_type='unconfigured_job'), [], all_jobs,
            throttler))

  def test_main_emits_stuck_counts_logs_warnings_and_resets_to_zero(self):
    """Tests triage.main emits all 12 buckets, logs warnings, and resets to 0."""
    stuck_non_sec = self._make_testcase(
        created_days_ago=12, security_flag=False, regression='')
    stuck_sec = self._make_testcase(created_days_ago=20, security_flag=True)
    self._make_testcase(created_days_ago=5, security_flag=False, regression='')
    self._make_testcase(
        created_days_ago=15, status='Pending', analyze_pending=True)
    filed_in_prog = self._make_testcase(
        created_days_ago=15, bug_information='999')
    filed_in_prog.set_metadata('progression_pending', True)

    self.assertTrue(triage.main())

    expected = {(security, step): 0 for security in (False, True)
                for step in triage.UNTRIAGED_STEPS}
    expected[(False, triage.PENDING_CRITICAL_TASKS)] = 1
    expected[(True, triage.STALE_UNVERIFIED)] = 1
    self.assertEqual(self._get_stuck_counts(), expected)
    self.assertCountEqual(self.mock.warning.call_args_list, [
        mock.call(
            f'Testcase {stuck_non_sec.key.id()} is stuck unfiled past '
            f'{triage.STUCK_TESTCASE_DEADLINE_DAYS}d.',
            step=triage.PENDING_CRITICAL_TASKS,
            security=False,
            job=stuck_non_sec.job_type),
        mock.call(
            f'Testcase {stuck_sec.key.id()} is stuck unfiled past '
            f'{triage.STUCK_TESTCASE_DEADLINE_DAYS}d.',
            step=triage.STALE_UNVERIFIED,
            security=True,
            job=stuck_sec.job_type),
    ])

    # Resolving stuck testcases must overwrite prior non-zero buckets to 0
    # without resetting metrics_store between runs.
    stuck_non_sec.open = False
    stuck_non_sec.put()
    stuck_sec.bug_information = '555'
    stuck_sec.put()

    self.assertTrue(triage.main())

    expected[(False, triage.PENDING_CRITICAL_TASKS)] = 0
    expected[(True, triage.STALE_UNVERIFIED)] = 0
    self.assertEqual(self._get_stuck_counts(), expected)
