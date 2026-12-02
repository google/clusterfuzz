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
"""Tests for fetch_artifact.py."""

# pylint: disable=protected-access

import json
import logging
import unittest
from unittest import mock

from google.auth import exceptions as auth_exceptions

from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.android import fetch_artifact
from clusterfuzz._internal.tests.test_libs import helpers


class FetchArtifactTest(unittest.TestCase):
  """Tests for fetch_artifact."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.fetch_artifact._get_client',
        'clusterfuzz._internal.platforms.android.fetch_artifact._call_android_api_enabled',
    ])
    self.mock_client = mock.MagicMock()
    self.mock._get_client.return_value = self.mock_client
    self.mock._call_android_api_enabled.return_value = True

  def test_get_latest_artifact_success(self):
    """Tests get_latest_artifact_info. Expects extraction of {bid, branch, target} when list_builds returns data."""
    self.mock_client.list_builds.return_value = {
        'builds': [{
            'buildId': '123',
            'target': {
                'name': 'test_target'
            }
        }]
    }

    result = fetch_artifact.get_latest_artifact_info('branch1', 'target1')
    self.assertEqual(result, {
        'bid': '123',
        'branch': 'branch1',
        'target': 'test_target'
    })
    self.mock_client.list_builds.assert_called_once_with(
        'branch1', 'target1', False)

  def test_get_latest_artifact_failure_no_builds(self):
    """Tests get_latest_artifact_info returns None gracefully when no builds are found."""
    self.mock_client.list_builds.return_value = {}

    result = fetch_artifact.get_latest_artifact_info('branch1', 'target1')
    self.assertIsNone(result)

  def test_get_latest_artifact_client_auth_failure(self):
    """Tests get_latest_artifact_info exits early and returns None when client auth fails."""
    self.mock._get_client.return_value = None

    result = fetch_artifact.get_latest_artifact_info('branch1', 'target1')
    self.assertIsNone(result)

  def test_get_latest_artifact_disabled_by_feature_flag(self):
    """Tests get_latest_artifact_info exits early and returns None when disabled by feature flag."""
    self.mock._call_android_api_enabled.return_value = False

    result = fetch_artifact.get_latest_artifact_info('branch1', 'target1')
    self.assertIsNone(result)

  def test_get_disabled_by_feature_flag_or_uworker(self):
    """Tests get returns None without creating a client when API is disabled."""
    self.mock._call_android_api_enabled.return_value = False

    result = fetch_artifact.get('123', 'target1', '.*', '/tmp')
    self.assertIsNone(result)
    self.mock._get_client.assert_not_called()

  def test_get_artifacts_for_build_empty_regexp(self):
    """Tests _get_artifacts_for_build returns [] returning early when regexp is empty, bypassing API calls."""
    result = fetch_artifact._get_artifacts_for_build(
        self.mock_client, 'bid', 'target', regexp='')
    self.assertEqual(result, [])
    self.mock_client.list_artifacts.assert_not_called()


class CallAndroidApiEnabledTest(unittest.TestCase):
  """Tests for _call_android_api_enabled."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_uworker',
    ])
    self.mock.is_uworker.return_value = False

  def test_is_uworker_returns_false(self):
    self.mock.is_uworker.return_value = True
    self.assertFalse(fetch_artifact._call_android_api_enabled())

  def test_flag_none_returns_true(self):
    with mock.patch.object(
        feature_flags.FeatureFlags, 'flag',
        new_callable=mock.PropertyMock) as mock_flag:
      mock_flag.return_value = None
      self.assertTrue(fetch_artifact._call_android_api_enabled())

  def test_flag_enabled_returns_true(self):
    mock_flag_obj = mock.MagicMock()
    mock_flag_obj.enabled = True
    with mock.patch.object(
        feature_flags.FeatureFlags, 'flag',
        new_callable=mock.PropertyMock) as mock_flag:
      mock_flag.return_value = mock_flag_obj
      self.assertTrue(fetch_artifact._call_android_api_enabled())

  def test_flag_disabled_returns_false(self):
    mock_flag_obj = mock.MagicMock()
    mock_flag_obj.enabled = False
    with mock.patch.object(
        feature_flags.FeatureFlags, 'flag',
        new_callable=mock.PropertyMock) as mock_flag:
      mock_flag.return_value = mock_flag_obj
      self.assertFalse(fetch_artifact._call_android_api_enabled())


class GetClientTest(unittest.TestCase):
  """Tests for _get_client authentication modes."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.config.db_config.get_value',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_impersonated_credentials',
        'clusterfuzz._internal.platforms.android.fetch_artifact.AndroidBuildV4Api.create_authenticated',
        'google.oauth2.service_account.Credentials.from_service_account_info',
    ])
    self.config_values = {}
    self.mock.get_value.side_effect = self.config_values.get
    self.mock_client = mock.MagicMock()
    self.mock.create_authenticated.return_value = self.mock_client

  def test_uses_impersonation_when_service_account_email_is_configured(self):
    """Prefers SA impersonation over private key when both are configured."""
    self.config_values['build_apiary_service_account_email'] = (
        '  android-build-api@example-project.iam.gserviceaccount.com  ')
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps({
            'type': 'service_account'
        }))
    mock_impersonated_creds = mock.MagicMock()
    self.mock.get_impersonated_credentials.return_value = (
        mock_impersonated_creds)

    client = fetch_artifact._get_client()

    self.assertIs(client, self.mock_client)
    self.mock.get_impersonated_credentials.assert_called_once_with(
        'android-build-api@example-project.iam.gserviceaccount.com',
        fetch_artifact.ANDROID_BUILD_API_SCOPES)
    self.mock.create_authenticated.assert_called_once_with(
        mock_impersonated_creds)
    self.mock.from_service_account_info.assert_not_called()

  def test_does_not_fall_back_to_private_key_when_impersonation_returns_none(
      self):
    """Returns None without private-key fallback when impersonation fails."""
    self.config_values['build_apiary_service_account_email'] = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps({
            'type': 'service_account'
        }))
    self.mock.get_impersonated_credentials.return_value = None

    client = fetch_artifact._get_client()

    self.assertIsNone(client)
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_does_not_fall_back_to_private_key_when_impersonation_raises(self):
    """Returns None without private-key fallback on RefreshError."""
    self.config_values['build_apiary_service_account_email'] = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps({
            'type': 'service_account'
        }))
    self.mock.get_impersonated_credentials.side_effect = (
        auth_exceptions.RefreshError('Token creator role missing'))

    client = fetch_artifact._get_client()

    self.assertIsNone(client)
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_does_not_fall_back_to_private_key_when_email_is_non_string(self):
    """Returns None without private-key fallback when email config is bytes."""
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps({
            'type': 'service_account'
        }))
    for raw_email in [
        b'android-build-api@example-project.iam.gserviceaccount.com',
        b'',
        b'   ',
    ]:
      with self.subTest(raw_email=raw_email):
        self.config_values['build_apiary_service_account_email'] = raw_email
        client = fetch_artifact._get_client()
        self.assertIsNone(client)

    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_not_called()

  def test_falls_back_to_bytes_private_key_when_email_is_unset(self):
    """Supports base64-decoded bytes private key when email is unset."""
    key_dict = {'type': 'service_account', 'client_email': 'legacy@example.com'}
    self.config_values['build_apiary_service_account_email'] = ''
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps(key_dict).encode('utf-8'))
    mock_sa_creds = mock.MagicMock()
    self.mock.from_service_account_info.return_value = mock_sa_creds

    client = fetch_artifact._get_client()

    self.assertIs(client, self.mock_client)
    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_called_once_with(
        key_dict, scopes=fetch_artifact.ANDROID_BUILD_API_SCOPES)

  def test_error_logs_do_not_leak_tokens_or_private_key_payloads(self):
    """Formats real logs.error records and verifies no secrets or tracebacks leak."""
    formatted_records = []
    formatter = logs.JsonFormatter()

    class CapturingHandler(logging.Handler):

      def emit(self, record):
        formatted_records.append(formatter.format(record))

    test_logger = logging.getLogger('fetch_artifact_leak_test')
    test_logger.handlers = [CapturingHandler()]
    test_logger.propagate = False
    test_logger.setLevel(logging.DEBUG)

    original_disable = logging.root.manager.disable
    logging.disable(logging.NOTSET)
    self.addCleanup(logging.disable, original_disable)

    original_logger = logs.get_logger()
    logs.set_logger(test_logger)
    self.addCleanup(logs.set_logger, original_logger)

    with mock.patch.object(logs, '_increment_error_count'):
      self.config_values['build_apiary_service_account_email'] = (
          'android-build-api@example-project.iam.gserviceaccount.com')
      self.mock.get_impersonated_credentials.side_effect = (
          auth_exceptions.RefreshError(
              'Invalid expiration',
              '{"accessToken": "fake-bearer-token-value"}'))
      self.assertIsNone(fetch_artifact._get_client())

      self.config_values['build_apiary_service_account_email'] = ''
      self.config_values['build_apiary_service_account_private_key'] = (
          json.dumps({
              'type': 'service_account'
          }))
      self.mock.from_service_account_info.side_effect = ValueError(
          'Invalid key: fake-private-key-bytes')
      self.assertIsNone(fetch_artifact._get_client())

    combined_logs = '\n'.join(formatted_records)
    self.assertNotIn('fake-bearer-token-value', combined_logs)
    self.assertNotIn('fake-private-key-bytes', combined_logs)
    self.assertIn('RefreshError', combined_logs)
    self.assertIn('ValueError', combined_logs)

  def test_falls_back_to_private_key_when_email_is_unset_or_whitespace(self):
    """Uses deprecated private key when service account email is empty."""
    key_dict = {'type': 'service_account', 'client_email': 'legacy@example.com'}
    self.config_values['build_apiary_service_account_email'] = '   '
    self.config_values['build_apiary_service_account_private_key'] = (
        json.dumps(key_dict))
    mock_sa_creds = mock.MagicMock()
    self.mock.from_service_account_info.return_value = mock_sa_creds

    client = fetch_artifact._get_client()

    self.assertIs(client, self.mock_client)
    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_called_once_with(
        key_dict, scopes=fetch_artifact.ANDROID_BUILD_API_SCOPES)
    self.mock.create_authenticated.assert_called_once_with(mock_sa_creds)

  def test_returns_none_when_private_key_json_is_malformed_or_non_dict(self):
    """Handles invalid JSON private key gracefully by returning None."""
    for bad_key in ['not-json', '["not-a-dict"]']:
      with self.subTest(bad_key=bad_key):
        self.config_values['build_apiary_service_account_email'] = ''
        self.config_values['build_apiary_service_account_private_key'] = bad_key
        self.assertIsNone(fetch_artifact._get_client())

    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_returns_none_when_no_credentials_are_configured(self):
    """Returns None when neither email nor private key is set."""
    self.assertIsNone(fetch_artifact._get_client())
    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_returns_none_when_create_authenticated_raises(self):
    """Returns None when client authentication fails."""
    self.config_values['build_apiary_service_account_email'] = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.mock.get_impersonated_credentials.return_value = mock.MagicMock()
    self.mock.create_authenticated.side_effect = (
        auth_exceptions.GoogleAuthError('Auth failed'))

    self.assertIsNone(fetch_artifact._get_client())
