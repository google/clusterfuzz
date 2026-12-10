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
"""Tests for login handlers."""

import unittest

import flask

from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from handlers import login


class SessionLoginHandlerTest(unittest.TestCase):
  """Tests for SessionLoginHandler."""

  def setUp(self):
    test_helpers.patch(self, ['libs.auth.create_session_cookie'])
    self.mock.create_session_cookie.return_value = 'test-session-cookie'

    self.app = flask.Flask('testflask')
    self.app.add_url_rule(
        '/session-login', view_func=login.SessionLoginHandler.as_view('login'))

  def test_sets_session_cookie_with_samesite_lax(self):
    """Session cookie must include HttpOnly, Secure, and SameSite=Lax."""
    with self.app.test_client() as client:
      resp = client.post('/session-login', json={'idToken': 'fake-id-token'})

    self.assertEqual(200, resp.status_code)
    self.assertEqual({'status': 'success'}, resp.json)

    set_cookie = resp.headers.get('Set-Cookie', '')
    self.assertIn('session=test-session-cookie', set_cookie)
    self.assertIn('HttpOnly', set_cookie)
    self.assertIn('Secure', set_cookie)
    self.assertIn('SameSite=Lax', set_cookie)
