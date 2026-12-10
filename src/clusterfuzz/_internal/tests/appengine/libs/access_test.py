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
"""access tests."""

import unittest
# pylint: disable=protected-access
from unittest import mock

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.issue_management import monorail
from clusterfuzz._internal.issue_management.monorail import \
    issue_tracker_manager
from clusterfuzz._internal.issue_management.monorail import issue
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import mock_config
from clusterfuzz._internal.tests.test_libs import test_utils
from libs import access
from libs import auth
from libs import helpers


class GetUserJobTypeTest(unittest.TestCase):
  """Test get_user_job_type."""

  _FAKE_CONFIG = 'test@test.com\nTest2@test.com;job'

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.config.db_config.get_value',
        'libs.helpers.get_user_email'
    ])

  def test_none(self):
    """Ensure it returns None when config is invalid."""
    self.mock.get_value.return_value = None
    self.mock.get_user_email.return_value = ''
    self.assertIsNone(access.get_user_job_type())
    self.mock.get_value.assert_has_calls([mock.call('privileged_users')])

  def test_get_job(self):
    """Test getting job for a specific user."""
    self.mock.get_value.return_value = self._FAKE_CONFIG
    self.mock.get_user_email.return_value = 'test2@test.com'
    self.assertEqual('job', access.get_user_job_type())

  def test_get_none(self):
    """Test getting None when the user is globally privileged."""
    self.mock.get_value.return_value = self._FAKE_CONFIG
    self.mock.get_user_email.return_value = 'test@test.com'
    self.assertIsNone(access.get_user_job_type())


class IsPrivilegedUserTest(unittest.TestCase):
  """Test _is_privileged_user."""

  _FAKE_CONFIG = {
      'privileged_users': 'Test@test.com\n',
      'privileged_groups': 'test@group.com\n'
  }

  def _get_value_mock(self, key):
    """Helper to return the config based on the key."""
    return self._FAKE_CONFIG.get(key)

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.config.db_config.get_value',
        'clusterfuzz._internal.google_cloud_utils.google_groups.get_group_id',
        'clusterfuzz._internal.google_cloud_utils.google_groups.check_transitive_group_membership',
        'clusterfuzz._internal.google_cloud_utils.google_groups.get_identity_api'
    ])

  def test_none(self):
    """Ensure it returns False when config is invalid."""
    self.mock.get_value.return_value = None
    self.assertFalse(access._is_privileged_user('test'))
    self.mock.get_value.assert_has_calls(
        [mock.call('privileged_users'),
         mock.call('privileged_groups')])

  def test_global(self):
    """Ensure it returns True if an email is permitted globally."""
    self.mock.get_value.side_effect = self._get_value_mock
    self.assertTrue(access._is_privileged_user('test@test.com'))
    self.mock.get_value.assert_has_calls([mock.call('privileged_users')])

  def test_all_users_privileged(self):
    """Test when all_users_privileged is set."""
    test_helpers.patch(self,
                       ['clusterfuzz._internal.config.local_config.AuthConfig'])
    self.mock.AuthConfig.return_value = mock_config.MockConfig({
        'all_users_privileged': True,
    })
    self.assertTrue(access._is_privileged_user('a@user.com'))

  def test_privileged_group(self):
    """Test success access for member of privileged group."""
    self.mock.get_value.side_effect = self._get_value_mock
    self.mock.get_identity_api.return_value = None
    self.mock.get_group_id.return_value = 1
    self.mock.check_transitive_group_membership.return_value = True

    self.assertTrue(access._is_privileged_user('usertest@google.com'))
    self.mock.get_group_id.assert_called_with('test@group.com')
    self.mock.check_transitive_group_membership.assert_called_with(
        1, 'usertest@google.com')

  def test_privileged_group_id_not_available(self):
    """Test failed access if privileged group not found."""
    self.mock.get_value.side_effect = self._get_value_mock
    self.mock.get_identity_api.return_value = None
    self.mock.get_group_id.return_value = None

    self.assertFalse(access._is_privileged_user('usertest@google.com'))
    self.mock.get_group_id.assert_called_with('test@group.com')
    self.mock.check_transitive_group_membership.assert_not_called()

  def test_not_member_privileged_group(self):
    """Test failed access if user not member of privileged group."""
    self.mock.get_value.side_effect = self._get_value_mock
    self.mock.get_identity_api.return_value = None
    self.mock.get_group_id.return_value = 1
    self.mock.check_transitive_group_membership.return_value = False

    self.assertFalse(access._is_privileged_user('usertest@google.com'))
    self.mock.get_group_id.assert_called_with('test@group.com')
    self.mock.check_transitive_group_membership.assert_called_with(
        1, 'usertest@google.com')

  def test_not_member_google_group_exception(self):
    """Test failed access if user not member of privileged group."""
    self.mock.get_value.side_effect = self._get_value_mock
    self.mock.get_identity_api.return_value = None
    self.mock.get_group_id.return_value = 1
    self.mock.check_transitive_group_membership.return_value = True
    self.mock.check_transitive_group_membership.side_effect = Exception()

    self.assertFalse(access._is_privileged_user('usertest@google.com'))
    self.mock.get_group_id.assert_called_with('test@group.com')
    self.mock.check_transitive_group_membership.assert_called_with(
        1, 'usertest@google.com')


class IsDomainAllowedTest(unittest.TestCase):
  """Test _is_domain_allowed."""

  _FAKE_CONFIG = ['test.com', 'test2.com']

  def setUp(self):
    test_helpers.patch(
        self, ['clusterfuzz._internal.config.local_config.AuthConfig.get'])

  def test_none(self):
    """Ensure it returns False when config is invalid."""
    self.mock.get.return_value = []
    self.assertFalse(access._is_domain_allowed('test@test.com'))

  def test_allow(self):
    """Ensure it returns True when the domain is on the list."""
    self.mock.get.return_value = self._FAKE_CONFIG
    self.assertTrue(access._is_domain_allowed('test@test.com'))
    self.assertTrue(access._is_domain_allowed('test@test2.com'))

  def test_forbid(self):
    """Ensure it returns False when the domain is not on the list."""
    self.mock.get.return_value = self._FAKE_CONFIG
    self.assertFalse(access._is_domain_allowed('test.com'))
    self.assertFalse(access._is_domain_allowed('test@test24234.com'))


class IsTrustedDomainUserTest(unittest.TestCase):
  """Test _is_trusted_domain_user."""

  def setUp(self):
    test_helpers.patch(self, ['libs.access._is_domain_allowed'])

  def test_verified_allowed_domain(self):
    """A verified email on an allowed domain is trusted."""
    self.mock._is_domain_allowed.return_value = True
    user = auth.User('test@test.com', email_verified=True)
    self.assertTrue(access._is_trusted_domain_user(user))

  def test_unverified_allowed_domain(self):
    """An unverified email on an allowed domain is NOT trusted, even though the
    domain matches (the GitHub/EMU TOCTOU bypass)."""
    self.mock._is_domain_allowed.return_value = True
    user = auth.User('test@test.com', email_verified=False)
    self.assertFalse(access._is_trusted_domain_user(user))

  def test_verified_disallowed_domain(self):
    """A verified email on a non-allowed domain is not trusted."""
    self.mock._is_domain_allowed.return_value = False
    user = auth.User('test@test.com', email_verified=True)
    self.assertFalse(access._is_trusted_domain_user(user))

  def test_none_user(self):
    """A missing user is not trusted."""
    self.assertFalse(access._is_trusted_domain_user(None))


class GetAccessTest(unittest.TestCase):
  """Test get_access."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.auth.get_current_user',
        'libs.auth.is_current_user_admin',
        'libs.access._is_blacklisted_user',
        'libs.access._is_privileged_user',
        'libs.access._is_domain_allowed',
        'clusterfuzz._internal.base.external_users.is_fuzzer_allowed_for_user',
        'clusterfuzz._internal.base.external_users.is_job_allowed_for_user',
    ])
    self.mock._is_blacklisted_user.return_value = False
    self.user = auth.User('test@test.com', email_verified=True)

  def test_get_access_access_redirect(self):
    """Ensure it redirects when user is None."""
    self.mock.get_current_user.return_value = None
    self.mock.is_current_user_admin.return_value = False
    self.assertEqual(access.get_access(), access.UserAccess.Redirected)

  def test_get_access_admin(self):
    """Ensure it allows when user is admin."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = True
    self.assertEqual(access.get_access(), access.UserAccess.Allowed)

  def test_get_access_privileged(self):
    """Ensure it allows when user is privileged."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = True
    self.assertEqual(access.get_access(), access.UserAccess.Allowed)

  def test_get_access_allowed_domain(self):
    """For an allowed domain, ensure it allows when privileged is not needed,
       and ensure it denies when privileged is needed."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = False
    self.mock._is_domain_allowed.return_value = True
    self.assertEqual(
        access.get_access(need_privileged_access=False),
        access.UserAccess.Allowed)
    self.assertEqual(
        access.get_access(need_privileged_access=True),
        access.UserAccess.Denied)

  def test_get_access_unverified_domain(self):
    """For an allowed domain but an unverified email, ensure it denies: an
    unverified federated email must not be trusted as a whitelisted domain."""
    self.mock.get_current_user.return_value = auth.User(
        'test@test.com', email_verified=False)
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = False
    self.mock._is_domain_allowed.return_value = True
    self.mock.is_fuzzer_allowed_for_user.return_value = False
    self.mock.is_job_allowed_for_user.return_value = False
    self.assertEqual(
        access.get_access(need_privileged_access=False),
        access.UserAccess.Denied)

  def test_get_access_unverified_privileged_and_external(self):
    """Ensure an unverified email is denied even if matching privileged_users,
    fuzzer permissions, or job permissions."""
    self.mock.get_current_user.return_value = auth.User(
        'test@test.com', email_verified=False)
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = True
    self.mock.is_fuzzer_allowed_for_user.return_value = True
    self.mock.is_job_allowed_for_user.return_value = True
    self.assertEqual(
        access.get_access(job_type='test', fuzzer_name='test'),
        access.UserAccess.Denied)

  def test_get_access_external_fuzzer(self):
    """For a fuzzer, ensure it allows when a user is allowed."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = False
    self.mock._is_domain_allowed.return_value = False
    self.mock.is_fuzzer_allowed_for_user.return_value = True
    self.mock.is_job_allowed_for_user.return_value = False
    self.assertEqual(
        access.get_access(fuzzer_name='test'), access.UserAccess.Allowed)
    self.assertEqual(access.get_access(), access.UserAccess.Denied)

  def test_get_access_external_job(self):
    """For a job, ensure it allows when a user is allowed."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = False
    self.mock._is_domain_allowed.return_value = False
    self.mock.is_fuzzer_allowed_for_user.return_value = False
    self.mock.is_job_allowed_for_user.return_value = True
    self.assertEqual(
        access.get_access(job_type='test'), access.UserAccess.Allowed)
    self.assertEqual(access.get_access(), access.UserAccess.Denied)

  def test_get_access_denied(self):
    """Ensure it denies when every condition is false."""
    self.mock.get_current_user.return_value = self.user
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_privileged_user.return_value = False
    self.mock._is_domain_allowed.return_value = False
    self.mock.is_fuzzer_allowed_for_user.return_value = False
    self.mock.is_job_allowed_for_user.return_value = False
    self.assertEqual(
        access.get_access(fuzzer_name='test'), access.UserAccess.Denied)
    self.assertEqual(access.get_access(), access.UserAccess.Denied)

  def test_blacklisted_user(self):
    """Test blacklisted users."""
    self.mock.is_current_user_admin.return_value = False
    self.mock._is_domain_allowed.return_value = True
    self.mock._is_blacklisted_user.return_value = True
    self.assertEqual(access.get_access(), access.UserAccess.Denied)


class HasAccessTest(unittest.TestCase):
  """Test has_access."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access.get_access',
    ])

  def test_allowed(self):
    """Test allowed."""
    self.mock.get_access.return_value = access.UserAccess.Allowed
    self.assertTrue(access.has_access(True, 'a', 'b'))
    self.mock.get_access.assert_has_calls([mock.call(True, 'a', 'b')])

  def test_denied(self):
    """Test denied."""
    self.mock.get_access.return_value = access.UserAccess.Denied
    self.assertFalse(access.has_access(True, 'a', 'b'))
    self.mock.get_access.assert_has_calls([mock.call(True, 'a', 'b')])

  def test_redirected(self):
    """Test redirected."""
    self.mock.get_access.return_value = access.UserAccess.Redirected
    self.assertFalse(access.has_access(True, 'a', 'b'))
    self.mock.get_access.assert_has_calls([mock.call(True, 'a', 'b')])


@test_utils.with_cloud_emulators('datastore')
class CanUserAccessTestcaseTest(unittest.TestCase):
  """Test can_user_access_testcase."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access._is_domain_allowed',
        'libs.auth.get_current_user',
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.issue_management.issue_tracker.IssueTracker.get_original_issue',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
        'clusterfuzz._internal.issue_management.monorail.issue_tracker_manager.'
        'IssueTrackerManager',
    ])
    self.itm = issue_tracker_manager.IssueTrackerManager('test')
    self.itm.project_name = 'test-project'
    self.mock.get_issue_tracker_for_testcase.return_value = (
        monorail.IssueTracker(self.itm))
    self.get_issue = self.itm.get_issue

    self.email = 'test@test.com'
    self.mock.get_current_user.return_value = auth.User(
        self.email, email_verified=True)

    self.bug = issue.Issue()
    self.bug.id = 1234
    self.bug.itm = self.itm
    self.original_bug = issue.Issue()
    self.original_bug.id = 5678
    self.original_bug.itm = self.itm

    self.testcase = data_types.Testcase()

    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=True))
    self.mock._is_domain_allowed.return_value = False

  def test_allowed(self):
    """Ensure it is true when check_user_access allows for a specific
       job_type."""
    data_types.ExternalUserPermission(
        email=self.email,
        entity_name='job',
        entity_kind=data_types.PermissionEntityKind.JOB,
        auto_cc=data_types.AutoCCType.ALL).put()

    self.testcase.job_type = 'job'
    self.testcase.fuzzer_name = 'fuzzer'
    self.testcase.security_flag = True
    self.assertTrue(access.can_user_access_testcase(self.testcase))

  def _test_bug_access(self):
    self.get_issue.return_value = self.bug

    self.testcase.bug_information = '1234'
    self.assertTrue(access.can_user_access_testcase(self.testcase))

    self.get_issue.assert_has_calls([mock.call(1234)])

  def test_no_bug(self):
    """Ensure it is false when there's no bug."""
    self.testcase.bug_information = ''
    self.assertFalse(access.can_user_access_testcase(self.testcase))

    self.get_issue.assert_has_calls([])

  def test_invalid_bug(self):
    """Ensure it is false when testcase's bug is invalid."""
    self.get_issue.return_value = None

    self.testcase.bug_information = '1234'
    self.assertFalse(access.can_user_access_testcase(self.testcase))

    self.get_issue.assert_has_calls([mock.call(1234)])

  def test_allowed_because_of_cc(self):
    """Ensure it is allowed because the user is CC."""
    self.bug.add_cc(self.email.capitalize())
    self._test_bug_access()

  def test_allowed_because_of_collaborator(self):
    """Ensure it is allowed because the user is a collaborator."""
    with mock.patch.object(
        monorail.Issue,
        'collaborators',
        new_callable=mock.PropertyMock,
        return_value=[self.email.capitalize()]):
      self._test_bug_access()

  def test_allowed_because_of_collaborator_domain_allowed(self):
    """Ensure a verified domain collaborator can access a security testcase."""
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    with mock.patch.object(
        monorail.Issue,
        'collaborators',
        new_callable=mock.PropertyMock,
        return_value=[self.email]):
      self._test_bug_access()

  def test_not_relaxed_for_collaborator_unverified_domain(self):
    """Ensure an unverified domain collaborator does not get relaxed access."""
    self.mock.get_current_user.return_value = auth.User(
        self.email, email_verified=False)
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self.get_issue.return_value = self.bug
    self.testcase.bug_information = '1234'
    with mock.patch.object(
        monorail.Issue,
        'collaborators',
        new_callable=mock.PropertyMock,
        return_value=[self.email]):
      self.assertFalse(access.can_user_access_testcase(self.testcase))

  def test_denied_collaborator_no_access(self):
    """Ensure a collaborator is denied when restrictions are not relaxed."""
    self.mock._is_domain_allowed.return_value = False
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self.get_issue.return_value = self.bug
    self.testcase.bug_information = '1234'
    with mock.patch.object(
        monorail.Issue,
        'collaborators',
        new_callable=mock.PropertyMock,
        return_value=[self.email]):
      self.assertFalse(access.can_user_access_testcase(self.testcase))

  def test_allowed_because_of_owner(self):
    """Ensure it is allowed because the user is the owner."""
    self.bug.owner = self.email.capitalize()
    self._test_bug_access()

    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self._test_bug_access()

  def test_allowed_because_of_owner_group(self):
    """Ensure it is allowed because the user is the owner of the group bug."""
    self.bug.owner = self.email.capitalize()
    self.get_issue.return_value = self.bug

    self.testcase.bug_information = None
    self.testcase.group_bug_information = 1234

    self.assertTrue(access.can_user_access_testcase(self.testcase))
    self.get_issue.assert_has_calls([mock.call(1234)])

  def test_allowed_because_of_reporter(self):
    """Ensure it is allowed because the user is the reporter."""
    self.bug.reporter = self.email.capitalize()
    self._test_bug_access()

  def test_allowed_because_of_domain_allowed(self):
    """Ensure it is true when user has bug access and user's email is on the
      domain list but the relaxation is not enabled."""
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self.bug.add_cc(self.email)
    self._test_bug_access()

  def test_not_relaxed_for_unverified_domain(self):
    """Ensure an unverified email on the domain list does NOT get relaxed
    (CC-based) bug access: only a verified domain email relaxes restrictions."""
    self.mock.get_current_user.return_value = auth.User(
        self.email, email_verified=False)
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self.get_issue.return_value = self.bug
    self.bug.add_cc(self.email)
    self.testcase.bug_information = '1234'
    self.assertFalse(access.can_user_access_testcase(self.testcase))

  def test_allowed_because_of_uploader(self):
    """Ensure it is allowed because the user is the uploader."""
    self.testcase.uploader_email = 'test@test.com'
    self.testcase.security_flag = True

    self.assertTrue(access.can_user_access_testcase(self.testcase))

  def test_allowed_because_of_owner_in_original_issue(self):
    """Ensure it is allowed because the user is the owner of original issue."""
    self.bug.merged_into = 5678
    self.bug.merged_into_project = 'test-project'
    self.original_bug.owner = self.email
    self.mock.get_original_issue.return_value = monorail.Issue(
        self.original_bug)
    self._test_bug_access()

    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self._test_bug_access()

  def test_allowed_security_bug_access_for_domain_user(self):
    """Ensure that a domain user can access a security bug if restrictions
    are relaxed in configuration."""
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_security_bug_restrictions=True))

    self.assertTrue(access.can_user_access_testcase(self.testcase))

  def test_denied_security_bug_access_for_domain_user(self):
    """Ensure that a domain user can't access a security bug in default
    configuration."""
    self.mock._is_domain_allowed.return_value = True
    self.testcase.security_flag = True
    self.mock.get.return_value = (
        data_types.Config(relax_security_bug_restrictions=False))

    self.assertFalse(access.can_user_access_testcase(self.testcase))

  def test_denied_no_access(self):
    """Ensure it is false when user has bug access but the relaxation is not
      enabled and user's email is not on the allowed domain list."""
    self.mock._is_domain_allowed.return_value = False
    self.mock.get.return_value = (
        data_types.Config(relax_testcase_restrictions=False))
    self.testcase.bug_information = '1234'
    self.get_issue.return_value = self.bug

    self.bug.add_cc(self.email)
    self.bug.reporter = self.email
    self.bug.owner = ''

    self.assertFalse(access.can_user_access_testcase(self.testcase))

  def test_deny_no_access_and_no_bug_access(self):
    """Ensure it is false when user has no access and no bug access."""
    self.mock._is_domain_allowed.return_value = False
    test_issue = issue.Issue()
    test_issue.itm = self.itm
    self.get_issue.return_value = test_issue

    self.testcase.bug_information = '1234'
    self.assertFalse(access.can_user_access_testcase(self.testcase))

    self.get_issue.assert_has_calls([mock.call(1234)])

  def test_anonymous_user_skips_issue_tracker_read(self):
    """Ensure anonymous requests return False without calling issue tracker."""
    self.mock.get_current_user.return_value = None
    self.testcase.bug_information = '1234'

    self.assertFalse(access.can_user_access_testcase(self.testcase))
    self.mock.get_issue_tracker_for_testcase.assert_not_called()
    self.get_issue.assert_not_called()

  def test_no_issue_tracker_returns_false(self):
    """Ensure missing issue tracker returns False safely."""
    self.mock.get_issue_tracker_for_testcase.return_value = None
    self.testcase.bug_information = '1234'

    self.assertFalse(access.can_user_access_testcase(self.testcase))
    self.get_issue.assert_not_called()

  def test_merged_issue_fetches_merged_into_id(self):
    """Ensure merged issues traverse from merged_into without re-fetching."""
    self.bug.merged_into = 5678
    self.bug.merged_into_project = 'test-project'
    self.original_bug.owner = self.email
    self.mock.get_original_issue.return_value = monorail.Issue(
        self.original_bug)
    self.get_issue.return_value = self.bug
    self.testcase.bug_information = '1234'

    self.assertTrue(access.can_user_access_testcase(self.testcase))
    self.get_issue.assert_called_once_with(1234)
    self.mock.get_original_issue.assert_called_once_with(
        mock.ANY, 5678, seen_issue_ids=['1234'])

  def test_merged_issue_skips_original_when_associated_grants_access(self):
    """Ensure canonical issue is not fetched if duplicate bug grants access."""
    self.bug.merged_into = 5678
    self.bug.merged_into_project = 'test-project'
    self.bug.owner = self.email
    self.get_issue.return_value = self.bug
    self.testcase.bug_information = '1234'

    self.assertTrue(access.can_user_access_testcase(self.testcase))
    self.get_issue.assert_called_once_with(1234)
    self.mock.get_original_issue.assert_not_called()

  def test_populates_issue_cache(self):
    """Ensure issue_cache is populated with the fetched issue (or None)."""
    self.get_issue.return_value = self.bug
    self.testcase.bug_information = '1234'
    issue_cache = {}

    self.assertFalse(
        access.can_user_access_testcase(self.testcase, issue_cache=issue_cache))
    self.assertIn('1234', issue_cache)
    self.assertEqual(issue_cache['1234'].id, 1234)

    self.get_issue.return_value = None
    missing_cache = {}
    self.assertFalse(
        access.can_user_access_testcase(
            self.testcase, issue_cache=missing_cache))
    self.assertIn('1234', missing_cache)
    self.assertIsNone(missing_cache['1234'])


@test_utils.with_cloud_emulators('datastore')
class CheckAccessAndGetTestcase(unittest.TestCase):
  """Test check_access_and_get_testcase."""

  def setUp(self):
    test_helpers.patch(self, [
        'libs.access.has_access',
        'libs.helpers.get_user_email',
    ])
    self.mock.get_user_email.return_value = 'user@example.com'

    token = data_types.CSRFToken()
    token.user_email = self.mock.get_user_email.return_value
    token.put()

    self.testcase = data_types.Testcase()
    self.testcase.put()

  def test_not_logged_in(self):
    """Test not logged in."""
    self.mock.get_user_email.return_value = ''
    with self.assertRaises(helpers.UnauthorizedError):
      access.check_access_and_get_testcase(self.testcase.key.id())

  def test_privileged(self):
    """Test being privileged (never get locked)."""
    self.mock.has_access.return_value = True
    access.check_access_and_get_testcase(self.testcase.key.id())

    with self.assertRaises(helpers.EarlyExitError) as cm:
      access.check_access_and_get_testcase(self.testcase.key.id() + 1)
    self.assertEqual(404, cm.exception.status)
