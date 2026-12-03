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
"""Tests for the configuration handler."""

import datetime
import unittest
from unittest import mock

import flask

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from handlers import configuration


class ConfigurationHandlerPostTest(unittest.TestCase):
  """Tests for configuration.Handler.post."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.entity_hash',
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.datastore.data_types.CSRFToken.query',
        'handlers.configuration.Handler.render',
        'libs.auth.get_current_user',
        'libs.auth.is_current_user_admin',
        'libs.helpers.log',
    ])
    self.mock.is_current_user_admin.return_value = True
    self.mock.get_current_user.return_value = mock.MagicMock(
        email='admin@example.com')
    self.mock.entity_hash.return_value = 'updated-hash'
    self.mock.render.side_effect = self._fake_render

    valid_token = mock.MagicMock(expiration_time=datetime.datetime.utcnow() +
                                 datetime.timedelta(hours=1))
    self.mock.query.return_value.get.return_value = valid_token

    self.config = mock.MagicMock(spec=data_types.Config)
    self.config.previous_hash = 'initial-hash'
    self.config.build_apiary_service_account_email = ''
    self.mock.get.return_value = self.config

    self.app = flask.Flask('testflask')
    self.app.add_url_rule(
        '/configuration',
        view_func=configuration.Handler.as_view('configuration'))

  @staticmethod
  def _fake_render(unused_handler, unused_path, values=None, status=200):
    """Returns a Flask response preserving status code and message."""
    message = (values or {}).get('message', '')
    return flask.Response(str(message), status=status)

  def _post_config(self, **overrides):
    """Posts a configuration update form."""
    form_data = {
        'csrf_token': 'valid-csrf-token',
        'previous_hash': 'initial-hash',
    }
    form_data.update(overrides)
    with self.app.test_client() as client:
      return client.post('/configuration', data=form_data)

  def test_saves_trimmed_and_lowercased_valid_service_account_email(self):
    """Saves trimmed canonical lowercase Android Build service account email."""
    resp = self._post_config(
        build_apiary_service_account_email=(
            '  ANDROID-BUILD-API@EXAMPLE-PROJECT.IAM.GSERVICEACCOUNT.COM  '))

    self.assertEqual(resp.status_code, 200)
    self.assertEqual(
        self.config.build_apiary_service_account_email,
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.assertEqual(self.config.put.call_count, 2)

  def test_allows_clearing_service_account_email(self):
    """Allows empty or whitespace-only email to clear impersonation config."""
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')

    resp = self._post_config(build_apiary_service_account_email='   ')

    self.assertEqual(resp.status_code, 200)
    self.assertEqual(self.config.build_apiary_service_account_email, '')
    self.assertEqual(self.config.put.call_count, 2)

  def test_allows_omitted_service_account_email_field(self):
    """Treats omitted service account email form field as empty."""
    self.config.build_apiary_service_account_email = (
        'android-build-api@example-project.iam.gserviceaccount.com')

    resp = self._post_config()

    self.assertEqual(resp.status_code, 200)
    self.assertEqual(self.config.build_apiary_service_account_email, '')
    self.assertEqual(self.config.put.call_count, 2)

  def test_creates_new_config_when_datastore_config_is_missing(self):
    """Creates and saves a new Config entity on a fresh deployment."""
    self.mock.get.return_value = None
    new_config = mock.MagicMock(spec=data_types.Config)
    new_config.previous_hash = ''

    with mock.patch.object(data_types, 'Config', return_value=new_config):
      resp = self._post_config(
          previous_hash='',
          build_apiary_service_account_email=(
              'android-build-api@example-project.iam.gserviceaccount.com'))

    self.assertEqual(resp.status_code, 200)
    self.assertEqual(
        new_config.build_apiary_service_account_email,
        'android-build-api@example-project.iam.gserviceaccount.com')
    self.assertEqual(new_config.put.call_count, 2)

  def test_rejects_previous_hash_mismatch_with_500(self):
    """Rejects concurrent configuration update when previous_hash differs."""
    self.config.build_apiary_service_account_email = (
        'existing@example-project.iam.gserviceaccount.com')

    resp = self._post_config(
        previous_hash='stale-hash',
        build_apiary_service_account_email=(
            'new@example-project.iam.gserviceaccount.com'))

    self.assertEqual(resp.status_code, 500)
    self.assertEqual(self.config.build_apiary_service_account_email,
                     'existing@example-project.iam.gserviceaccount.com')
    self.config.put.assert_not_called()

  def test_rejects_invalid_service_account_email_with_400(self):
    """Returns 400 and does not save config for invalid service account email."""
    original_email = 'existing@example-project.iam.gserviceaccount.com'
    self.config.build_apiary_service_account_email = original_email
    for invalid_email in [
        'not-an-email',
        'null',
        'undefined',
        'user@example.com',
        'sa@\u212aexample.iam.gserviceaccount.com',
        'sa@example.iam.gserviceaccount.com/../../other',
    ]:
      with self.subTest(email=invalid_email):
        self.config.put.reset_mock()
        resp = self._post_config(
            build_apiary_service_account_email=invalid_email)

        self.assertEqual(resp.status_code, 400)
        self.assertIn(b'Invalid Android Build service account email.',
                      resp.data)
        self.assertEqual(self.config.build_apiary_service_account_email,
                         original_email)
        self.config.put.assert_not_called()
