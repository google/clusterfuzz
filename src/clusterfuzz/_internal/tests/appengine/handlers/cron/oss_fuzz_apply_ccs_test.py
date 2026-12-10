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
"""oss_fuzz_apply_ccs tests."""
import datetime
import unittest
from unittest import mock

from clusterfuzz._internal.cron import oss_fuzz_apply_ccs
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.issue_management import monorail
from clusterfuzz._internal.issue_management.google_issue_tracker import \
    issue_tracker as git_issue_tracker
from clusterfuzz._internal.issue_management.monorail.issue import Issue
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils


class IssueTrackerManager:
  """Mock issue tracker manager."""

  def __init__(self, project_name):
    self.project_name = project_name
    self.last_issue = None
    self.modified_issues = {}

  def save(self, issue, *args, **kwargs):  # pylint: disable=unused-argument
    """Save a issue."""
    self.modified_issues[issue.id] = issue


def get_original_issue(self, issue_id):
  """Get original issue."""
  issue_id = int(issue_id)

  issue = Issue()
  issue.open = True
  issue.itm = self._itm  # pylint: disable=protected-access
  issue.id = issue_id

  if issue_id == 1337:
    issue.add_cc('user@example.com')
    issue.add_cc('non-accountable@example.com')
    issue.add_label('Restrict-View-Commit')
  elif issue_id == 1338:
    issue.add_cc('user@example.com')
    issue.add_cc('user2@example.com')
    issue.add_cc('non-accountable@example.com')

  return monorail.Issue(issue)


@test_utils.with_cloud_emulators('datastore')
class OssFuzzApplyCcsTest(unittest.TestCase):
  """Test OssFuzzApplyCcs."""

  def setUp(self):
    test_helpers.patch_environ(self)
    data_types.ExternalUserPermission(
        email='user@example.com',
        entity_name='job',
        entity_kind=data_types.PermissionEntityKind.JOB,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.ALL).put()

    data_types.ExternalUserPermission(
        email='user2@example.com',
        entity_name='job',
        entity_kind=data_types.PermissionEntityKind.JOB,
        is_prefix=False,
        auto_cc=data_types.AutoCCType.ALL).put()

    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.utcnow',
        'handlers.base_handler.Handler.is_cron',
        'clusterfuzz._internal.issue_management.issue_tracker.IssueTracker.get_original_issue',
        'clusterfuzz._internal.issue_management.issue_tracker_policy.get',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
    ])

    self.itm = IssueTrackerManager('oss-fuzz')
    self.mock.get_issue_tracker_for_testcase.return_value = (
        monorail.IssueTracker(self.itm))
    self.mock.utcnow.return_value = datetime.datetime(2016, 1, 1)
    self.mock.get_original_issue.side_effect = get_original_issue

    self.job = data_types.Job(name='job', environment_string='')
    self.job.put()

    data_types.Testcase(
        open=True, status='Processed', bug_information='1337',
        job_type='job').put()

    data_types.Testcase(
        open=True, status='Processed', bug_information='1338',
        job_type='job').put()

    data_types.Testcase(
        open=True, status='Processed', bug_information='1339',
        job_type='job').put()

    data_types.Testcase(
        open=True, status='Processed', bug_information='1340',
        job_type='job').put()

  def test_execute(self):
    """Tests executing of cron job."""
    oss_fuzz_apply_ccs.main()
    self.assertEqual(len(self.itm.modified_issues), 3)

    issue_1337 = self.itm.modified_issues[1337]
    self.assertCountEqual(issue_1337.cc, [
        'user@example.com',
        'user2@example.com',
        'non-accountable@example.com',
    ])

    self.assertNotIn(1338, self.itm.modified_issues)

    issue_1339 = self.itm.modified_issues[1339]
    self.assertCountEqual(issue_1339.cc, [
        'user@example.com',
        'user2@example.com',
    ])

    self.assertEqual(issue_1339.comment, '')

    issue_1340 = self.itm.modified_issues[1340]
    self.assertCountEqual(issue_1340.cc, [
        'user@example.com',
        'user2@example.com',
    ])
    self.assertEqual(issue_1340.comment, '')

  def test_execute_google_issue_tracker_invalid_gaia_preserves_bot_cc(self):
    """Tests cron on Google Issue Tracker skips invalid CC and keeps bot CC."""
    data_types.Job(name='git_job', environment_string='').put()
    for email in ('user@example.com', 'user2@example.com',
                  'bad-user@example.org'):
      data_types.ExternalUserPermission(
          email=email,
          entity_name='git_job',
          entity_kind=data_types.PermissionEntityKind.JOB,
          is_prefix=False,
          auto_cc=data_types.AutoCCType.ALL).put()

    for tc in data_types.Testcase.query():
      tc.key.delete()
    data_types.Testcase(
        open=True,
        status='Processed',
        bug_information='1337',
        job_type='git_job').put()

    mock_client = mock.Mock()
    tracker = git_issue_tracker.IssueTracker('oss-fuzz', mock_client, {
        'default_component_id': '1337',
        'url': 'https://example.com/issues',
    })
    base_issue_data = {
        'issueId': '1337',
        'issueState': {
            'componentId':
                '1337',
            'status':
                'NEW',
            'ccs': [{
                'emailAddress': 'non-accountable@example.com',
                'userGaiaStatus': 'ACTIVE',
            }],
        },
    }
    mock_client.issues().modify().execute.side_effect = [
        git_issue_tracker.IssueTrackerError(
            '400: User bad-user@example.org does not have a GAIA account.'),
        base_issue_data,
    ]
    mock_client.issues().get().execute.return_value = base_issue_data
    mock_client.issues().modify.reset_mock()

    git_issue = git_issue_tracker.Issue(base_issue_data, False, tracker)
    self.mock.get_issue_tracker_for_testcase.return_value = tracker
    self.mock.get_original_issue.side_effect = None
    self.mock.get_original_issue.return_value = git_issue

    self.assertTrue(oss_fuzz_apply_ccs.main())

    self.assertEqual(2, mock_client.issues().modify.call_count)
    retry_body = mock_client.issues().modify.call_args_list[1][1]['body']
    self.assertCountEqual(
        ['user@example.com', 'user2@example.com'],
        [cc['emailAddress'] for cc in retry_body['add']['ccs']],
    )
    self.assertEqual({}, retry_body['remove'])
    self.assertIn('non-accountable@example.com', git_issue.ccs)
