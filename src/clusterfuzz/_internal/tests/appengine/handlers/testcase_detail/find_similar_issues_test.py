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
"""find_similar_issues tests."""
import unittest
from unittest import mock

import flask
import webtest

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.issue_management import monorail
from clusterfuzz._internal.issue_management.monorail import issue
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers.testcase_detail import find_similar_issues
from libs import access
from libs import auth


@test_utils.with_cloud_emulators('datastore')
class HandlerTest(unittest.TestCase):
  """Test FindSimilarIssuesHandler."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access.check_access_and_get_testcase',
        'libs.access.has_access',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_issue_url',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_search_keywords',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_similar_issues',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.get_similar_issues_url',
    ])
    self.mock.has_access.return_value = True
    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule(
        '/', view_func=find_similar_issues.Handler.as_view('/'))
    self.app = webtest.TestApp(flaskapp)

    self.testcase = data_types.Testcase()
    self.testcase.put()
    self.mock.check_access_and_get_testcase.return_value = self.testcase

    self.invalid_testcase_id = self.testcase.key.id() + 1

  def test_itm_not_found(self):
    """Ensure it errors when issue_tracker_manager doesn't exist."""
    self.mock.get_issue_tracker_for_testcase.return_value = None

    response = self.app.get(
        '/?testcaseId=%d&filterType=open' % self.testcase.key.id(),
        expect_errors=True)
    self.assertEqual(response.status_int, 404)
    self.mock.get_issue_tracker_for_testcase.assert_has_calls(
        [mock.call(mock.ANY)])
    self.assertEqual(
        self.testcase.key.id(),
        self.mock.get_issue_tracker_for_testcase.call_args[0][0].key.id())

  def test_find(self):
    """Ensure it returns correct JSON when everything is ok."""
    issue_tracker = mock.Mock()
    monorail_issue = issue.Issue()
    monorail_issue.id = 100
    issue_item = monorail.Issue(monorail_issue)
    self.mock.get_issue_tracker_for_testcase.return_value = issue_tracker
    self.mock.get_search_keywords.return_value = ['query']
    self.mock.get_similar_issues_url.return_value = 'similarurl'
    self.mock.get_similar_issues.return_value = [issue_item]
    issue_tracker.issue_url.return_value = 'issueurl'

    response = self.app.get(
        '/?testcaseId=%d&filterType=open' % self.testcase.key.id())
    self.assertEqual(response.status_int, 200)
    self.assertEqual(response.json['queryString'], 'query')
    self.assertEqual(response.json['queryUrl'], 'similarurl')
    self.assertEqual(len(response.json['items']), 1)

    self.assertEqual(response.json['items'][0]['issue']['id'], issue_item.id)
    issue_tracker.issue_url.assert_called_with(issue_item.id)

    self.mock.get_issue_tracker_for_testcase.assert_has_calls(
        [mock.call(mock.ANY)])
    self.assertEqual(
        self.testcase.key.id(),
        self.mock.get_issue_tracker_for_testcase.call_args[0][0].key.id())
    self.mock.get_similar_issues.assert_has_calls(
        [mock.call(issue_tracker, mock.ANY, only_open=True)])
    self.assertEqual(self.testcase.key.id(),
                     self.mock.get_similar_issues.call_args[0][1].key.id())


@test_utils.with_cloud_emulators('datastore')
class HandlerAccessTest(unittest.TestCase):
  """Test real access control checks on /testcase-detail/find-similar-issues."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.external_users.is_fuzzer_allowed_for_user',
        'clusterfuzz._internal.base.external_users.is_job_allowed_for_user',
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.config.db_config.get_value',
        'clusterfuzz._internal.config.local_config.AuthConfig',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_search_keywords',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_similar_issues',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_similar_issues_url',
        'libs.access._is_domain_allowed',
        'libs.auth.get_current_user',
        'libs.auth.is_current_user_admin',
    ])
    self.mock.is_oss_fuzz.return_value = False
    self.mock.is_current_user_admin.return_value = False
    self.mock.get_current_user.return_value = auth.User(
        'user@chromium.org', email_verified=True)
    self.mock._is_domain_allowed.return_value = True  # pylint: disable=protected-access
    self.mock.is_job_allowed_for_user.return_value = False
    self.mock.is_fuzzer_allowed_for_user.return_value = False
    self.mock.AuthConfig.return_value.get.side_effect = (
        lambda key, default=None: {
            'all_users_privileged': False,
            'whitelisted_domains': ['chromium.org'],}.get(key, default))

    self.config = data_types.Config(
        privileged_users='',
        privileged_groups='',
        blacklisted_users='',
        relax_security_bug_restrictions=False,
        relax_testcase_restrictions=False,
    )
    self.mock.get.return_value = self.config
    self.mock.get_value.side_effect = lambda key: getattr(self.config, key, '')

    self.itm = mock.Mock(project_name='chromium')
    self.bug = issue.Issue()
    self.bug.id = 12345
    self.bug.itm = self.itm
    self.itm.get_issue.return_value = self.bug
    self.issue_tracker = monorail.IssueTracker(self.itm)
    self.mock.get_issue_tracker_for_testcase.return_value = self.issue_tracker
    self.mock.get_search_keywords.return_value = ['frame_a']
    self.mock.get_similar_issues_url.return_value = (
        'https://issues.chromium.org/issues?q=%22frame_a%22')
    monorail_issue = issue.Issue()
    monorail_issue.id = 1
    self.mock.get_similar_issues.return_value = [monorail.Issue(monorail_issue)]

    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule(
        '/', view_func=find_similar_issues.Handler.as_view('/'))
    self.app = webtest.TestApp(flaskapp)

    self.testcase = data_types.Testcase()
    self.testcase.crash_state = 'frame_a\nframe_b'
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.fuzzer_name = 'libFuzzer'
    self.testcase.security_flag = False
    self.testcase.put()

  def _get(self):
    return self.app.get(
        '/?testcaseId=%d&filterType=all' % self.testcase.key.id(),
        expect_errors=True)

  def test_regular_domain_user_denied(self):
    """A regular whitelisted-domain user cannot search via SA."""
    resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.mock.get_similar_issues.assert_not_called()
    self.mock.get_issue_tracker_for_testcase.assert_not_called()

  def test_uploader_denied(self):
    """A non-privileged testcase uploader cannot search via SA."""
    self.testcase.security_flag = True
    self.testcase.uploader_email = 'user@chromium.org'
    self.testcase.put()

    resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.mock.get_similar_issues.assert_not_called()

  def test_issue_collaborator_denied(self):
    """A non-privileged issue collaborator (PR #5622) cannot search via SA."""
    self.testcase.security_flag = True
    self.testcase.group_bug_information = 12345
    self.testcase.put()
    with mock.patch.object(
        monorail.Issue,
        'collaborators',
        new_callable=mock.PropertyMock,
        return_value=['user@chromium.org']):
      self.assertTrue(access.can_user_access_testcase(self.testcase))
      self.itm.get_issue.reset_mock()
      resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.itm.get_issue.assert_not_called()
    self.mock.get_similar_issues.assert_not_called()

  def test_job_and_fuzzer_scoped_external_user_denied(self):
    """A job/fuzzer-scoped external user cannot search via SA."""
    self.mock._is_domain_allowed.return_value = False  # pylint: disable=protected-access
    self.mock.is_job_allowed_for_user.return_value = True
    self.mock.is_fuzzer_allowed_for_user.return_value = True

    resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.mock.get_similar_issues.assert_not_called()

  def test_unauthenticated_user_denied(self):
    """An unauthenticated user is denied."""
    self.mock.get_current_user.return_value = None

    resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.mock.get_similar_issues.assert_not_called()

  def test_privileged_user_allowed_non_oss_fuzz(self):
    """A global privileged user can find similar issues on non-OSS-Fuzz."""
    self.config.privileged_users = 'user@chromium.org'

    resp = self._get()
    self.assertEqual(200, resp.status_int)
    self.assertEqual(1, len(resp.json['items']))

  def test_oss_fuzz_privileged_non_admin_denied(self):
    """On OSS-Fuzz, non-admin privileged users remain denied."""
    self.mock.is_oss_fuzz.return_value = True
    self.config.privileged_users = 'user@chromium.org'

    resp = self._get()
    self.assertEqual(403, resp.status_int)
    self.assertEqual('Admin access is required.', resp.json['message'])
    self.mock.get_similar_issues.assert_not_called()

  def test_oss_fuzz_admin_allowed(self):
    """On OSS-Fuzz, admins can find similar issues."""
    self.mock.is_oss_fuzz.return_value = True
    self.mock.is_current_user_admin.return_value = True

    resp = self._get()
    self.assertEqual(200, resp.status_int)
    self.assertEqual(1, len(resp.json['items']))
