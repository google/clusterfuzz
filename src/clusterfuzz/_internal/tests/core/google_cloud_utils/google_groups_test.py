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
"""Tests for google groups helpers."""

import json
import threading
import unittest
from unittest import mock

from google.auth import exceptions as auth_exceptions
from googleapiclient import errors
import httplib2

from clusterfuzz._internal.google_cloud_utils import google_groups
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers

_GROUP_EMAIL = 'project-ccs@oss-fuzz.com'
_MEMBER = 'member@example.com'
_DIRECTORY_SCOPE = (
    'https://www.googleapis.com/auth/admin.directory.group.member')


def _http_error(status, message):
  """Returns an API error with the given HTTP status."""
  response = httplib2.Response({'status': status})
  content = json.dumps({'error': {'code': status, 'message': message}})
  return errors.HttpError(response, content.encode())


class DirectoryApiTestBase(unittest.TestCase):
  """Base class that patches the credentials and the API client builder."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.credentials.get_scoped_service_account_credentials',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.metrics.logs.info',
        'googleapiclient.discovery.build',
    ])
    # The API clients are cached per thread. Start every test without them.
    patcher = mock.patch.object(google_groups, '_local', threading.local())
    patcher.start()
    self.addCleanup(patcher.stop)

    self.creds = mock.Mock()
    self.mock.get_scoped_service_account_credentials.return_value = self.creds
    self.directory_service = mock.Mock()
    self.mock.build.return_value = self.directory_service
    self.insert = self.directory_service.members.return_value.insert


class GetDirectoryApiTest(DirectoryApiTestBase):
  """Tests for get_directory_api."""

  def test_builds_client_with_member_scope(self):
    """Test the client uses credentials with the group member scope."""
    self.assertEqual(google_groups.get_directory_api(), self.directory_service)

    self.mock.get_scoped_service_account_credentials.assert_called_once_with(
        [_DIRECTORY_SCOPE])
    self.mock.build.assert_called_once_with(
        'admin', 'directory_v1', credentials=self.creds, cache_discovery=False)

  def test_caches_client(self):
    """Test the client is built only once per thread."""
    google_groups.get_directory_api()
    google_groups.get_directory_api()

    self.mock.build.assert_called_once()

  def test_no_credentials(self):
    """Test missing credentials return no client and are not cached."""
    self.mock.get_scoped_service_account_credentials.return_value = None
    self.assertIsNone(google_groups.get_directory_api())
    self.mock.build.assert_not_called()

    # A later call can still succeed.
    self.mock.get_scoped_service_account_credentials.return_value = self.creds
    self.assertEqual(google_groups.get_directory_api(), self.directory_service)


class AddMemberToGroupTest(DirectoryApiTestBase):
  """Tests for add_member_to_group."""

  def test_success(self):
    """Test adding a member with the Directory API."""
    self.assertTrue(google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER))

    self.insert.assert_called_once_with(
        groupKey=_GROUP_EMAIL, body={
            'email': _MEMBER,
            'role': 'MEMBER'
        })
    self.insert.return_value.execute.assert_called_once_with(num_retries=3)
    self.mock.error.assert_not_called()

  def test_already_member(self):
    """Test an existing membership counts as success."""
    self.insert.return_value.execute.side_effect = _http_error(
        409, 'Member already exists.')

    self.assertTrue(google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER))
    self.mock.error.assert_not_called()

  def test_api_error(self):
    """Test an API error fails and logs the reason."""
    self.insert.return_value.execute.side_effect = _http_error(
        403, 'Not Authorized to access this resource/api')

    self.assertFalse(google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER))
    self.mock.error.assert_called_once()
    message = self.mock.error.call_args[0][0]
    self.assertIn(_MEMBER, message)
    self.assertIn(_GROUP_EMAIL, message)
    self.assertIn('Not Authorized to access this resource/api', message)

  def test_no_credentials(self):
    """Test missing credentials raise without calling the API."""
    self.mock.get_scoped_service_account_credentials.return_value = None

    with self.assertRaises(google_groups.GoogleGroupsError):
      google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER)
    self.insert.assert_not_called()

  def test_credentials_error(self):
    """Test a credentials error is raised without calling the API."""
    self.mock.get_scoped_service_account_credentials.side_effect = (
        auth_exceptions.RefreshError('denied'))

    with self.assertRaises(auth_exceptions.RefreshError):
      google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER)
    self.insert.assert_not_called()

  def test_credentials_error_on_request(self):
    """Test a credentials error during the request is raised."""
    self.insert.return_value.execute.side_effect = (
        auth_exceptions.RefreshError('expired'))

    with self.assertRaises(auth_exceptions.RefreshError):
      google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER)

  def test_does_not_use_cloud_identity_api(self):
    """Test the Cloud Identity API client is not built to add a member."""
    google_groups.add_member_to_group(_GROUP_EMAIL, _MEMBER)

    self.mock.build.assert_called_once()
    self.assertEqual(self.mock.build.call_args[0], ('admin', 'directory_v1'))
