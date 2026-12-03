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

import base64
import json
import logging
import types
import unittest
from unittest import mock

from cryptography import exceptions as cryptography_exceptions
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import x25519
from google.auth import exceptions as auth_exceptions

from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.config import db_config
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
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.google_cloud_utils.credentials.get_impersonated_credentials',
        'clusterfuzz._internal.platforms.android.fetch_artifact.AndroidBuildV4Api.create_authenticated',
        'google.oauth2.service_account.Credentials.from_service_account_info',
    ])
    self.config = types.SimpleNamespace(
        build_apiary_service_account_email='',
        build_apiary_service_account_private_key='')
    self.mock.get.return_value = self.config
    self.mock_client = mock.MagicMock()
    self.mock.create_authenticated.return_value = self.mock_client

  def _capture_json_logs(self):
    """Installs a temporary JsonFormatter log handler and returns its list."""
    formatted_records = []
    formatter = logs.JsonFormatter()

    class CapturingHandler(logging.Handler):

      def emit(self, record):
        formatted_records.append(formatter.format(record))

    test_logger = logging.getLogger('fetch_artifact_json_log_test')
    test_logger.handlers = [CapturingHandler()]
    test_logger.propagate = False
    test_logger.setLevel(logging.DEBUG)

    original_disable = logging.root.manager.disable
    logging.disable(logging.NOTSET)
    self.addCleanup(logging.disable, original_disable)

    original_logger = logs.get_logger()
    logs.set_logger(test_logger)
    self.addCleanup(logs.set_logger, original_logger)
    return formatted_records

  def test_uses_impersonation_when_service_account_email_is_configured(self):
    """Prefers SA impersonation over private key with a single config read."""
    raw_email = '  ANDROID-BUILD-API@EXAMPLE-PROJECT.IAM.GSERVICEACCOUNT.COM  '
    self.config.build_apiary_service_account_email = raw_email
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    mock_impersonated_creds = mock.MagicMock()
    self.mock.get_impersonated_credentials.return_value = (
        mock_impersonated_creds)

    client = fetch_artifact._get_client()

    self.assertIs(client, self.mock_client)
    self.mock.get.assert_called_once_with()
    self.mock.get_impersonated_credentials.assert_called_once_with(
        raw_email, fetch_artifact.ANDROID_BUILD_API_SCOPES)
    self.mock.create_authenticated.assert_called_once_with(
        mock_impersonated_creds)
    self.mock.from_service_account_info.assert_not_called()

  def test_does_not_fall_back_to_private_key_when_impersonation_returns_none(
      self):
    """Returns None without private-key fallback and logs auth_mode on failure."""
    formatted_records = self._capture_json_logs()
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    self.mock.get_impersonated_credentials.return_value = None

    with mock.patch.object(logs, '_increment_error_count'):
      client = fetch_artifact._get_client()

    self.assertIsNone(client)
    self.mock.get.assert_called_once_with()
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()
    error_records = [
        json.loads(line)
        for line in formatted_records
        if json.loads(line).get('severity') == 'ERROR'
    ]
    self.assertEqual(len(error_records), 1)
    self.assertEqual(error_records[0]['extras']['api_version'], 'V4')
    self.assertEqual(error_records[0]['extras']['auth_mode'], 'impersonation')

  def test_does_not_fall_back_to_private_key_when_impersonation_raises(self):
    """Returns None without private-key fallback on RefreshError."""
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    self.mock.get_impersonated_credentials.side_effect = (
        auth_exceptions.RefreshError('Token creator role missing'))

    client = fetch_artifact._get_client()

    self.assertIsNone(client)
    self.mock.get.assert_called_once_with()
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_does_not_fall_back_to_private_key_when_email_is_non_string(self):
    """Returns None without private-key fallback when email config is bytes."""
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    self.mock.get_impersonated_credentials.return_value = None
    for raw_email in [
        b'android-build-api@example-project.iam.gserviceaccount.com',
        b'',
        b'   ',
    ]:
      with self.subTest(raw_email=raw_email):
        self.config.build_apiary_service_account_email = raw_email
        client = fetch_artifact._get_client()
        self.assertIsNone(client)

    self.assertEqual(self.mock.get_impersonated_credentials.call_count, 3)
    self.mock.from_service_account_info.assert_not_called()

  def test_falls_back_to_base64_and_bytes_private_key_when_email_is_unset(self):
    """Supports raw bytes, plain base64;, and MIME-wrapped base64; private keys."""
    key_dict = {'type': 'service_account', 'client_email': 'legacy@example.com'}
    encoded_b64 = base64.b64encode(
        json.dumps(key_dict).encode('utf-8')).decode('ascii')
    encoded_key = db_config.BASE64_MARKER + encoded_b64
    wrapped_key = (
        db_config.BASE64_MARKER + encoded_b64[:12] + '\r\n ' + encoded_b64[12:])
    mock_sa_creds = mock.MagicMock()
    self.mock.from_service_account_info.return_value = mock_sa_creds

    for raw_key in [
        json.dumps(key_dict).encode('utf-8'), encoded_key, wrapped_key
    ]:
      with self.subTest(raw_key=raw_key[:20]):
        self.mock.get.reset_mock()
        self.mock.from_service_account_info.reset_mock()
        self.config.build_apiary_service_account_email = ''
        self.config.build_apiary_service_account_private_key = raw_key

        client = fetch_artifact._get_client()

        self.assertIs(client, self.mock_client)
        self.mock.get.assert_called_once_with()
        self.mock.get_impersonated_credentials.assert_not_called()
        self.mock.from_service_account_info.assert_called_once_with(
            key_dict, scopes=fetch_artifact.ANDROID_BUILD_API_SCOPES)

  def test_logs_safe_iam_refresh_error_fields_with_auth_mode(self):
    """Logs auth_mode, api_version, and safe IAM code/status/message fields."""
    formatted_records = self._capture_json_logs()
    iam_error_payload = json.dumps({
        'error': {
            'code':
                403,
            'status':
                'PERMISSION_DENIED',
            'message': (
                "Permission 'iam.serviceAccounts.getAccessToken' denied "
                'on resource.'),
        }
    })

    with mock.patch.object(logs, '_increment_error_count'):
      self.config.build_apiary_service_account_email = (
          'android-build-api@example-project.iam.gserviceaccount.com')
      self.mock.get_impersonated_credentials.side_effect = (
          auth_exceptions.RefreshError(
              'Unable to acquire impersonated credentials', iam_error_payload))
      self.assertIsNone(fetch_artifact._get_client())

      self.config.build_apiary_service_account_email = ''
      self.config.build_apiary_service_account_private_key = json.dumps({
          'type': 'service_account'
      })
      self.mock.from_service_account_info.return_value = mock.MagicMock()
      self.mock.create_authenticated.side_effect = auth_exceptions.RefreshError(
          'invalid_grant: Invalid JWT Signature.', {
              'error': 'invalid_grant',
              'error_description': 'Invalid JWT Signature.',
          })
      self.assertIsNone(fetch_artifact._get_client())

    error_records = [
        json.loads(line)
        for line in formatted_records
        if json.loads(line).get('severity') == 'ERROR'
    ]
    self.assertEqual(len(error_records), 2)

    iam_extras = error_records[0]['extras']
    self.assertEqual(iam_extras['api_version'], 'V4')
    self.assertEqual(iam_extras['auth_mode'], 'impersonation')
    self.assertEqual(iam_extras['error_type'], 'RefreshError')
    self.assertEqual(iam_extras['error_code'], 403)
    self.assertEqual(iam_extras['error_status'], 'PERMISSION_DENIED')
    self.assertIn('iam.serviceAccounts.getAccessToken',
                  iam_extras['error_message'])

    oauth_extras = error_records[1]['extras']
    self.assertEqual(oauth_extras['api_version'], 'V4')
    self.assertEqual(oauth_extras['auth_mode'], 'private_key')
    self.assertEqual(oauth_extras['error_type'], 'RefreshError')
    self.assertEqual(oauth_extras['error_status'], 'invalid_grant')
    self.assertEqual(oauth_extras['error_message'], 'Invalid JWT Signature.')

  def test_error_logs_do_not_leak_tokens_or_private_key_payloads(self):
    """Verifies secret redaction, type/length guards, and payload edge cases."""
    formatted_records = self._capture_json_logs()
    oauth_token = 'ya29' + '.fake-sensitive-token-value'
    refresh_token = '1//' + '0fakeRefreshTokenValue123'
    jwt_token = 'eyJhbGciOiJSUzI1NiJ9.' + 'eyJzdWIiOiJ0ZXN0In0.sig'
    pem_marker = '-----BEGIN ' + 'PRIVATE KEY-----'

    refresh_error_cases = [
        auth_exceptions.RefreshError(
            'Invalid expiration', '{"accessToken": "fake-bearer-token-value"}'),
        auth_exceptions.RefreshError(
            'Bool code and bearer',
            json.dumps({
                'error': {
                    'code': True,
                    'status': 'Bearer leaked-token',
                    'message': f'Token {oauth_token}',
                }
            })),
        auth_exceptions.RefreshError(
            'JWT and PEM leak',
            json.dumps({
                'error': {
                    'code': 403,
                    'status': jwt_token,
                    'message': f'Leaked {pem_marker}',
                }
            })),
        auth_exceptions.RefreshError(
            'Refresh token and query secret', {
                'error': f'refresh_token={refresh_token}',
                'error_description': "{'private_key': 'secret-body'}",
            }),
        auth_exceptions.RefreshError(
            'Authorization header leak', {
                'error': 'Authorization: Basic dXNlcjpwYXNz',
                'error_description': 'access_token=raw-secret-param',
            }),
        auth_exceptions.RefreshError(
            'Oversized string payload',
            json.dumps({
                'error': {
                    'code': 500,
                    'status': 'INTERNAL',
                    'message': 'x' * 9000,
                }
            })),
        auth_exceptions.RefreshError('Oversized dict fields', {
            'error': {
                'code': 502,
                'status': 'S' * 9000,
                'message': 'M' * 9000,
            }
        }),
        auth_exceptions.RefreshError('Single-arg refresh error'),
        auth_exceptions.RefreshError('Non-dict JSON', '["unexpected"]'),
        auth_exceptions.RefreshError('HTML error',
                                     '<html>502 Bad Gateway</html>'),
        auth_exceptions.RefreshError('Non-UTF8 bytes', b'\xff\xfe'),
        auth_exceptions.RefreshError('Non-str payload', 12345),
        auth_exceptions.RefreshError(
            'Valid bytes payload with long status and message',
            json.dumps({
                'error': {
                    'code': 404,
                    'status': 'S' * 100,
                    'message': 'line1\n  ' + ('m' * 300),
                }
            }).encode('utf-8')),
    ]

    with mock.patch.object(logs, '_increment_error_count'):
      self.config.build_apiary_service_account_email = (
          'android-build-api@example-project.iam.gserviceaccount.com')
      for exc in refresh_error_cases:
        self.mock.get_impersonated_credentials.side_effect = exc
        self.assertIsNone(fetch_artifact._get_client())

      self.config.build_apiary_service_account_email = ''
      self.config.build_apiary_service_account_private_key = json.dumps({
          'type': 'service_account'
      })
      self.mock.from_service_account_info.side_effect = ValueError(
          'Invalid key: fake-private-key-bytes')
      self.assertIsNone(fetch_artifact._get_client())

    combined_logs = '\n'.join(formatted_records)
    for secret in [
        'fake-bearer-token-value',
        'leaked-token',
        oauth_token,
        refresh_token,
        jwt_token,
        pem_marker,
        'secret-body',
        'dXNlcjpwYXNz',
        'raw-secret-param',
        'fake-private-key-bytes',
    ]:
      self.assertNotIn(secret, combined_logs)

    error_records = [
        json.loads(line)
        for line in formatted_records
        if json.loads(line).get('severity') == 'ERROR'
    ]
    self.assertEqual(len(error_records), len(refresh_error_cases) + 1)

    bool_and_bearer_extras = error_records[1]['extras']
    self.assertNotIn('error_code', bool_and_bearer_extras)
    self.assertNotIn('error_status', bool_and_bearer_extras)
    self.assertNotIn('error_message', bool_and_bearer_extras)

    oversized_str_extras = error_records[5]['extras']
    self.assertNotIn('error_code', oversized_str_extras)
    self.assertNotIn('error_status', oversized_str_extras)
    self.assertNotIn('error_message', oversized_str_extras)

    oversized_dict_extras = error_records[6]['extras']
    self.assertEqual(oversized_dict_extras['error_code'], 502)
    self.assertNotIn('error_status', oversized_dict_extras)
    self.assertNotIn('error_message', oversized_dict_extras)

    truncated_bytes_extras = error_records[12]['extras']
    self.assertEqual(truncated_bytes_extras['error_code'], 404)
    self.assertEqual(len(truncated_bytes_extras['error_status']), 64)
    self.assertEqual(len(truncated_bytes_extras['error_message']), 256)
    self.assertTrue(
        truncated_bytes_extras['error_message'].startswith('line1 m'))

    private_key_extras = error_records[-1]['extras']
    self.assertEqual(private_key_extras['auth_mode'], 'private_key')
    self.assertEqual(private_key_extras['error_type'], 'ValueError')
    self.assertNotIn('error_message', private_key_extras)

  def test_falls_back_to_private_key_when_email_is_unset_or_whitespace(self):
    """Uses deprecated private key when service account email is empty."""
    key_dict = {'type': 'service_account', 'client_email': 'legacy@example.com'}
    self.config.build_apiary_service_account_email = '   '
    self.config.build_apiary_service_account_private_key = json.dumps(key_dict)
    mock_sa_creds = mock.MagicMock()
    self.mock.from_service_account_info.return_value = mock_sa_creds

    client = fetch_artifact._get_client()

    self.assertIs(client, self.mock_client)
    self.mock.get.assert_called_once_with()
    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_called_once_with(
        key_dict, scopes=fetch_artifact.ANDROID_BUILD_API_SCOPES)
    self.mock.create_authenticated.assert_called_once_with(mock_sa_creds)

  def test_returns_none_when_private_key_json_is_malformed_or_non_dict(self):
    """Logs private_key error and returns None for malformed JSON or base64."""
    formatted_records = self._capture_json_logs()
    bad_keys = [
        'not-json',
        '["not-a-dict"]',
        'base64;!!!',
        'base64;abc',
        'base64;\u00e1\u00e9\u00ed',
        'base64;',
        'base64;   ',
        db_config.BASE64_MARKER + base64.b64encode(b'\xff\xfe').decode('ascii'),
        123,
    ]
    with mock.patch.object(logs, '_increment_error_count'):
      for bad_key in bad_keys:
        with self.subTest(bad_key=bad_key):
          self.config.build_apiary_service_account_email = ''
          self.config.build_apiary_service_account_private_key = bad_key
          self.assertIsNone(fetch_artifact._get_client())

    error_records = [
        json.loads(line)
        for line in formatted_records
        if json.loads(line).get('severity') == 'ERROR'
    ]
    self.assertEqual(len(error_records), len(bad_keys))
    for record in error_records:
      self.assertEqual(record['extras']['auth_mode'], 'private_key')
      self.assertEqual(record['extras']['api_version'], 'V4')
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_handles_unsupported_legacy_private_key_algorithm(self):
    """Returns None cleanly on cryptography UnsupportedAlgorithm."""
    formatted_records = self._capture_json_logs()
    self.config.build_apiary_service_account_email = ''
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    self.mock.from_service_account_info.side_effect = (
        cryptography_exceptions.UnsupportedAlgorithm('Unsupported key'))

    with mock.patch.object(logs, '_increment_error_count'):
      self.assertIsNone(fetch_artifact._get_client())

    error_records = [
        json.loads(line)
        for line in formatted_records
        if json.loads(line).get('severity') == 'ERROR'
    ]
    self.assertEqual(len(error_records), 1)
    self.assertEqual(error_records[0]['extras']['auth_mode'], 'private_key')
    self.assertEqual(error_records[0]['extras']['error_type'], 'ValueError')

  def test_returns_none_when_no_credentials_or_config_are_set(self):
    """Returns None when Config is missing or has neither email nor key."""
    self.assertIsNone(fetch_artifact._get_client())

    self.mock.get.return_value = None
    self.assertIsNone(fetch_artifact._get_client())

    self.mock.get_impersonated_credentials.assert_not_called()
    self.mock.from_service_account_info.assert_not_called()
    self.mock.create_authenticated.assert_not_called()

  def test_returns_none_when_create_authenticated_raises(self):
    """Returns None when client authentication fails."""
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.mock.get_impersonated_credentials.return_value = mock.MagicMock()
    self.mock.create_authenticated.side_effect = (
        auth_exceptions.GoogleAuthError('Auth failed'))

    self.assertIsNone(fetch_artifact._get_client())

  def test_propagates_unexpected_programming_errors(self):
    """Does not swallow unexpected non-auth exceptions or TypeError."""
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.mock.get_impersonated_credentials.side_effect = RuntimeError(
        'unexpected bug')

    with self.assertRaises(RuntimeError):
      fetch_artifact._get_client()

    self.mock.get_impersonated_credentials.side_effect = TypeError(
        'unexpected signature mismatch')
    with self.assertRaises(TypeError):
      fetch_artifact._get_client()

    self.config.build_apiary_service_account_email = ''
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account'
    })
    self.mock.from_service_account_info.return_value = mock.MagicMock()
    self.mock.create_authenticated.side_effect = TypeError(
        'unexpected private_key client bug')
    with self.assertRaises(TypeError):
      fetch_artifact._get_client()


class GetClientRealKeyValidationTest(unittest.TestCase):
  """Unmocked google-auth + cryptography tests for legacy PEM key validation."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.platforms.android.fetch_artifact.AndroidBuildV4Api.create_authenticated',
    ])
    self.config = types.SimpleNamespace(
        build_apiary_service_account_email='',
        build_apiary_service_account_private_key='')
    self.mock.get.return_value = self.config

  def test_rejects_encrypted_and_non_rsa_pem_keys_with_value_error(self):
    """Rejects encrypted RSA, EC, Ed25519, and X25519 keys via real parsing."""
    encrypted_rsa_pem = rsa.generate_private_key(
        public_exponent=65537, key_size=2048).private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(
                b'test-passphrase')).decode('ascii')
    invalid_pems = {
        'encrypted_rsa':
            encrypted_rsa_pem,
        'ec_p256':
            ec.generate_private_key(ec.SECP256R1()).private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
            .decode('ascii'),
        'ed25519':
            ed25519.Ed25519PrivateKey.generate().private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
            .decode('ascii'),
        'x25519':
            x25519.X25519PrivateKey.generate().private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption())
            .decode('ascii'),
    }

    for key_kind, pem_key in invalid_pems.items():
      with self.subTest(key_kind=key_kind):
        self.config.build_apiary_service_account_private_key = json.dumps({
            'type': 'service_account',
            'client_email': 'legacy@example.iam.gserviceaccount.com',
            'token_uri': 'https://oauth2.googleapis.com/token',
            'private_key': pem_key,
        })
        self.assertIsNone(fetch_artifact._get_client())

    self.mock.create_authenticated.assert_not_called()

  def test_accepts_valid_rsa_pem_key_via_real_parsing(self):
    """Loads a real unencrypted RSA private key and builds an authenticated client."""
    valid_rsa_pem = rsa.generate_private_key(
        public_exponent=65537, key_size=2048).private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()).decode('ascii')
    mock_client = mock.MagicMock()
    self.mock.create_authenticated.return_value = mock_client
    self.config.build_apiary_service_account_private_key = json.dumps({
        'type': 'service_account',
        'client_email': 'legacy@example.iam.gserviceaccount.com',
        'token_uri': 'https://oauth2.googleapis.com/token',
        'private_key': valid_rsa_pem,
    })

    client = fetch_artifact._get_client()

    self.assertIs(client, mock_client)
    self.mock.create_authenticated.assert_called_once()
