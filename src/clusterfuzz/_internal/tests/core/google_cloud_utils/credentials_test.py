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
"""Tests for credentials helpers."""

import unittest
from unittest import mock

from google.auth import credentials as auth_credentials
from google.auth import exceptions as auth_exceptions

from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


class GetServiceAccountEmailTest(unittest.TestCase):
  """Tests for get_service_account_email."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.get',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
    ])

  def test_resolves_default_metadata_and_strips_whitespace(self):
    """Test resolving 'default' via metadata strips trailing newlines."""
    creds = mock.Mock(service_account_email='default')
    self.mock.get_default.return_value = (creds, 'project-id')
    self.mock.get.return_value = '123-compute@developer.gserviceaccount.com\n'

    self.assertEqual(credentials.get_service_account_email(),
                     '123-compute@developer.gserviceaccount.com')
    self.mock.get.assert_called_once_with(
        'instance/service-accounts/default/email')

  def test_whitespace_only_metadata_returns_none(self):
    """Test whitespace-only metadata response returns None."""
    creds = mock.Mock(service_account_email='default')
    self.mock.get_default.return_value = (creds, 'project-id')
    self.mock.get.return_value = '  \n '

    self.assertIsNone(credentials.get_service_account_email())

  def test_uses_provided_creds_without_calling_get_default(self):
    """Test passing creds avoids calling get_default again."""
    creds = mock.Mock(
        service_account_email='  sa@project.iam.gserviceaccount.com  ')

    self.assertEqual(
        credentials.get_service_account_email(creds=creds),
        'sa@project.iam.gserviceaccount.com')
    self.mock.get_default.assert_not_called()
    self.mock.get.assert_not_called()

  def test_missing_service_account_email_returns_none(self):
    """Test credentials without a service_account_email return None."""
    creds = object()
    self.assertIsNone(credentials.get_service_account_email(creds=creds))


class IsValidServiceAccountEmailTest(unittest.TestCase):
  """Tests for is_valid_service_account_email."""

  def test_accepts_valid_gcp_service_account_emails(self):
    """Accepts standard, domain-scoped, compute, and appengine SA emails."""
    domain_suffix = '@example.iam.gserviceaccount.com'
    max_length_email = ('a' * (254 - len(domain_suffix))) + domain_suffix
    valid_emails = [
        'android-build-api@example-project.iam.gserviceaccount.com',
        'ANDROID-BUILD-API@EXAMPLE-PROJECT.IAM.GSERVICEACCOUNT.COM',
        'Android-Build-Api@My-Project.Example.Com.Iam.GserviceAccount.Com',
        'android-build-api@my-project.example.com.iam.gserviceaccount.com',
        '123456789012-compute@developer.gserviceaccount.com',
        'my-project.example.com@appspot.gserviceaccount.com',
        '123456789012@project.gserviceaccount.com',
        'service-123456789012@gcp-sa-cloudbuild.iam.gserviceaccount.com',
        'a@b.gserviceaccount.com',
        max_length_email,
    ]
    for email in valid_emails:
      with self.subTest(email=email):
        self.assertTrue(credentials.is_valid_service_account_email(email))

  def test_rejects_invalid_and_unsafe_values(self):
    """Rejects malformed emails, non-GCP domains, and URL injection payloads."""
    domain_suffix = '@example.iam.gserviceaccount.com'
    oversized_email = ('a' * (255 - len(domain_suffix))) + domain_suffix
    invalid_values = [
        None,
        123,
        b'sa@example.iam.gserviceaccount.com',
        '',
        '   ',
        ' sa@example.iam.gserviceaccount.com',
        'sa@example.iam.gserviceaccount.com ',
        'sa@example.iam.gserviceaccount.com\n',
        'sa@example.iam.gserviceaccount.com\r',
        'sa\x00@example.iam.gserviceaccount.com',
        'user@example.com',
        'sa@gserviceaccount.com',
        'sa@evilgserviceaccount.com',
        's\u0430@example.iam.gserviceaccount.com',
        '\u0661@example.iam.gserviceaccount.com',
        'sa@\u212aexample.iam.gserviceaccount.com',
        'sa@\u017fexample.iam.gserviceaccount.com',
        'sa@example.iam.g\u017ferviceaccount.com',
        '../sa@example.iam.gserviceaccount.com',
        'sa@example.iam.gserviceaccount.com/../../other',
        'sa@example.iam.gserviceaccount.com%2fother',
        'sa@example.iam.gserviceaccount.com:generateAccessToken',
        'sa@example.iam.gserviceaccount.com?foo=bar',
        'sa@example.iam.gserviceaccount.com#frag',
        'sa..x@example.iam.gserviceaccount.com',
        'sa@example..iam.gserviceaccount.com',
        '.sa@example.iam.gserviceaccount.com',
        'sa.@example.iam.gserviceaccount.com',
        '_sa@example.iam.gserviceaccount.com',
        'sa_@example.iam.gserviceaccount.com',
        '-sa@example.iam.gserviceaccount.com',
        'sa@-example.iam.gserviceaccount.com',
        'sa@example-.iam.gserviceaccount.com',
        oversized_email,
    ]
    for value in invalid_values:
      with self.subTest(value=value):
        self.assertFalse(credentials.is_valid_service_account_email(value))


class GetImpersonatedCredentialsTest(unittest.TestCase):
  """Tests for get_impersonated_credentials."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
        'google.auth.impersonated_credentials.Credentials',
        'google.auth.transport.requests.Request',
    ])
    self.source_creds = mock.MagicMock(spec=auth_credentials.Credentials)
    self.mock.get_default.return_value = (self.source_creds, 'example-project')
    self.mock_impersonated_creds = mock.MagicMock()
    self.mock.Credentials.return_value = self.mock_impersonated_creds
    self.mock_request = mock.MagicMock()
    self.mock.Request.return_value = self.mock_request

  def test_impersonates_valid_target_principal_and_refreshes(self):
    """Trims, lowercases email, creates impersonated creds, and refreshes."""
    scopes = ['https://www.googleapis.com/auth/androidbuild.internal']
    result = credentials.get_impersonated_credentials(
        '  ANDROID-BUILD-API@EXAMPLE-PROJECT.IAM.GSERVICEACCOUNT.COM  ', scopes)

    self.assertIs(result, self.mock_impersonated_creds)
    self.mock.Credentials.assert_called_once_with(
        source_credentials=self.source_creds,
        target_principal=(
            'android-build-api@example-project.iam.gserviceaccount.com'),
        target_scopes=scopes,
    )
    self.mock_impersonated_creds.refresh.assert_called_once_with(
        self.mock_request)

  def test_accepts_tuple_scopes(self):
    """Converts non-list sequence scopes into a trimmed list."""
    scopes = ('  https://www.googleapis.com/auth/androidbuild.internal  ',)
    result = credentials.get_impersonated_credentials(
        'android-build-api@example-project.iam.gserviceaccount.com', scopes)

    self.assertIs(result, self.mock_impersonated_creds)
    self.mock.Credentials.assert_called_once_with(
        source_credentials=self.source_creds,
        target_principal=(
            'android-build-api@example-project.iam.gserviceaccount.com'),
        target_scopes=['https://www.googleapis.com/auth/androidbuild.internal'],
    )

  def test_rejects_invalid_target_principal_without_leaking_value(self):
    """Returns None on invalid principal without echoing raw value in logs."""
    secret_payload = '{"private_key": "SUPER_SECRET_KEY_MATERIAL"}'
    with mock.patch(
        'clusterfuzz._internal.metrics.logs.warning') as mock_warning:
      for invalid_principal in [
          '', '   ', None, 123, b'', b'sa@example.iam.gserviceaccount.com',
          'user@example.com', 'sa@\u212aexample.iam.gserviceaccount.com',
          'sa@example.iam.gserviceaccount.com/../../other', secret_payload
      ]:
        with self.subTest(principal=invalid_principal):
          result = credentials.get_impersonated_credentials(
              invalid_principal,
              ['https://www.googleapis.com/auth/androidbuild.internal'])
          self.assertIsNone(result)

      logged_messages = ' '.join(
          str(call.args[0]) for call in mock_warning.call_args_list)
      self.assertNotIn('SUPER_SECRET_KEY_MATERIAL', logged_messages)

    self.mock.get_default.assert_not_called()
    self.mock.Credentials.assert_not_called()

  def test_rejects_invalid_scopes(self):
    """Returns None when scopes are missing, non-sequence, or contain blanks."""
    for invalid_scopes in [
        [],
        None,
        123,
        'https://www.googleapis.com/auth/androidbuild.internal',
        b'https://www.googleapis.com/auth/androidbuild.internal',
        bytearray(b'https://www.googleapis.com/auth/androidbuild.internal'),
        [''],
        ['   '],
        [None],
        ['https://www.googleapis.com/auth/androidbuild.internal', ''],
    ]:
      with self.subTest(scopes=invalid_scopes):
        result = credentials.get_impersonated_credentials(
            'android-build-api@example-project.iam.gserviceaccount.com',
            invalid_scopes)
        self.assertIsNone(result)

    self.mock.get_default.assert_not_called()
    self.mock.Credentials.assert_not_called()

  def test_returns_none_for_anonymous_source_credentials(self):
    """Returns None instead of calling IAM API with anonymous credentials."""
    self.mock.get_default.return_value = (
        auth_credentials.AnonymousCredentials(), '')

    result = credentials.get_impersonated_credentials(
        'android-build-api@example-project.iam.gserviceaccount.com',
        ['https://www.googleapis.com/auth/androidbuild.internal'])

    self.assertIsNone(result)
    self.mock.Credentials.assert_not_called()

  def test_propagates_refresh_error(self):
    """Propagates RefreshError when IAM Credentials token minting fails."""
    self.mock_impersonated_creds.refresh.side_effect = (
        auth_exceptions.RefreshError('Permission denied'))

    with self.assertRaises(auth_exceptions.RefreshError):
      credentials.get_impersonated_credentials(
          'android-build-api@example-project.iam.gserviceaccount.com',
          ['https://www.googleapis.com/auth/androidbuild.internal'])


class GetScopedServiceAccountCredentialsTest(unittest.TestCase):
  """Regression tests for get_scoped_service_account_credentials."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.credentials.get_default',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_service_account_email',
        'google.auth.impersonated_credentials.Credentials',
        'google.auth.transport.requests.Request',
    ])
    self.source_creds = mock.MagicMock(spec=auth_credentials.Credentials)
    self.mock.get_default.return_value = (self.source_creds, 'example-project')
    self.mock_impersonated_creds = mock.MagicMock()
    self.mock.Credentials.return_value = self.mock_impersonated_creds
    self.mock_request = mock.MagicMock()
    self.mock.Request.return_value = self.mock_request

  def test_self_impersonates_default_service_account(self):
    """Self-impersonates default service account with requested scopes."""
    self.mock.get_service_account_email.return_value = (
        'runner@example-project.iam.gserviceaccount.com')
    scopes = ['https://www.googleapis.com/auth/userinfo.email']

    result = credentials.get_scoped_service_account_credentials(scopes)

    self.assertIs(result, self.mock_impersonated_creds)
    self.mock.Credentials.assert_called_once_with(
        source_credentials=self.source_creds,
        target_principal='runner@example-project.iam.gserviceaccount.com',
        target_scopes=scopes,
    )
    self.mock_impersonated_creds.refresh.assert_called_once_with(
        self.mock_request)

  def test_returns_none_when_service_account_email_unavailable(self):
    """Returns None when no default service account email is available."""
    self.mock.get_service_account_email.return_value = None

    result = credentials.get_scoped_service_account_credentials(
        ['https://www.googleapis.com/auth/userinfo.email'])

    self.assertIsNone(result)
    self.mock.Credentials.assert_not_called()
