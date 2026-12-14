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
"""Tests for download."""

import datetime
import unittest
from unittest import mock
import urllib.parse

import flask
import webtest

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.issue_management import issue_tracker
from clusterfuzz._internal.issue_management import monorail
from clusterfuzz._internal.issue_management.monorail import \
    issue as monorail_issue_lib
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers import download
from libs import auth


@test_utils.with_cloud_emulators('datastore')
class DownloadTest(unittest.TestCase):
  """Test download handler."""

  def setUp(self):
    self.minimized_key = 'minimized'
    self.fuzzed_key = 'fuzzed'
    self.unused_key = 'unused'

    self.testcase = data_types.Testcase(
        minimized_keys=self.minimized_key,
        fuzzed_keys=self.fuzzed_key,
        bug_information='1337')
    self.testcase.put()

    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_blob_info',
        'libs.access.can_user_access_testcase',
        'libs.access.has_access',
        'libs.gcs.get_signed_url',
        'libs.helpers.get_user_email',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
    ])
    self.mock.is_chromium.return_value = False
    self.mock.is_oss_fuzz.return_value = False
    self.mock.can_user_access_testcase.return_value = False
    self.mock.has_access.return_value = False
    self.mock.get_user_email.return_value = 'a@user.com'
    self.mock.get_signed_url.side_effect = (
        lambda b, p: 'https://SIGNED_URL?path=' + p)

    self.mock.get_blob_info.side_effect = (
        lambda key: storage.GcsBlobInfo('blobs-bucket', key, 'file.ext', 1337))

    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule('/download', view_func=download.Handler.as_view(''))
    flaskapp.add_url_rule(
        '/download/<resource>',
        view_func=download.Handler.as_view('/download/<resource>'))
    self.app = webtest.TestApp(flaskapp)

  def _test_download(self,
                     blob_key=None,
                     testcase_id=None,
                     expect_status=302,
                     expect_blob=True,
                     expect_filename=None):
    """Test a download."""
    request = '/download'
    if blob_key:
      request += '/%s' % blob_key
    if testcase_id:
      request += '?testcase_id=%s' % str(testcase_id)

    resp = self.app.get(request, expect_errors=True)
    self.assertEqual(expect_status, resp.status_int)

    expected_blob_key = blob_key if blob_key else self.minimized_key
    expected_url = 'https://SIGNED_URL?path=' + expected_blob_key

    if expect_filename:
      expected_url += (
          '&response-content-disposition='
          'attachment%3B+filename%3D' + urllib.parse.quote(expect_filename))

    if expect_blob:
      self.assertEqual(expected_url, resp.location)
    elif expect_status == 302:
      self.assertNotIn('SIGNED_URL', resp.location)

  def test_download_nothing(self):
    """Test download fails when nothing is requested."""
    self._test_download('', expect_status=400, expect_blob=False)

  def test_download_not_logged_in(self):
    """Test download (not logged in)."""
    self.mock.get_user_email.return_value = ''
    self._test_download(
        self.minimized_key, expect_status=302, expect_blob=False)
    self._test_download(self.fuzzed_key, expect_status=302, expect_blob=False)
    self._test_download(self.unused_key, expect_status=302, expect_blob=False)

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_download_user(self):
    """Test download with a user that only has general access.

    Testcase blobs require testcase-level access; general access alone only
    grants non-testcase blobs.
    """
    self.mock.has_access.return_value = True

    # Non-testcase blobs are allowed with general access.
    self._test_download(self.minimized_key, expect_filename='file.ext')
    self._test_download(self.fuzzed_key, expect_filename='file.ext')
    self._test_download(self.unused_key, expect_filename='file.ext')

    # Testcase blobs are denied without testcase-level access.
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)

  def test_download_testcase_user(self):
    """Test download with an user that has access to a testcase."""
    self.mock.can_user_access_testcase.return_value = True
    self._test_download(
        self.minimized_key, expect_status=403, expect_blob=False)
    self._test_download(self.fuzzed_key, expect_status=403, expect_blob=False)
    self._test_download(self.unused_key, expect_status=403, expect_blob=False)

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-1.ext')

  def test_download_testcase_no_user_access(self):
    """Test download testcase with a user that doesn't have access to the
    testcase."""
    self.mock.can_user_access_testcase.return_value = False
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=403,
        expect_blob=False)

  def test_public_download_chromium(self):
    """Test public downloading chromium testcases (should fail)."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = False
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])

    self._test_download(
        self.minimized_key, expect_status=302, expect_blob=False)
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_derestricted_chromium(self):
    """Test public downloading of derestricted Chromium testcases."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_chromium.return_value = True
    self.mock.is_oss_fuzz.return_value = False
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True

    # Minimized testcase should be downloadable.
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    # Only minimized testcase, not fuzzed.
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_restricted_chromium(self):
    """Test public downloading of still-restricted Chromium testcases fails."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_chromium.return_value = True
    self.mock.is_oss_fuzz.return_value = False
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = False

    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_derestricted_chromium_no_reproducer_delay(self):
    """Test that the OSS-Fuzz reproducer delay does not apply to Chromium."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_chromium.return_value = True
    self.mock.is_oss_fuzz.return_value = False
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = (
        datetime.datetime.utcnow() - datetime.timedelta(days=1))

    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')

  def test_public_download_chromium_monorail_issue_fails(self):
    """Test that Monorail issues never allow public download.

    is_chromium() also covers clusterfuzz-staging and clusterfuzz-development,
    which use the (deprecated) Monorail tracker. Monorail issues must fall back
    to the fail-closed base Issue.is_unrestricted, even without any
    restrict-view labels.
    """
    self.mock.get_user_email.return_value = ''
    self.mock.is_chromium.return_value = True
    self.mock.is_oss_fuzz.return_value = False
    monorail_issue = monorail.Issue(monorail_issue_lib.Issue())
    self.mock.get_issue_tracker_for_testcase(
        None).get_issue.return_value = monorail_issue

    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_non_chromium_unrestricted_bug(self):
    """Test that unrestricted bugs on deployments other than Chromium and
    OSS-Fuzz don't expose testcases. This guards against internal deployments
    where LIMIT_NONE means 'accessible to Googlers' rather than 'truly public'.
    """
    self.mock.get_user_email.return_value = ''
    self.mock.is_chromium.return_value = False
    self.mock.is_oss_fuzz.return_value = False
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True

    # Even though the bug is unrestricted, other deployments should not serve
    # the testcase publicly.
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz(self):
    """Test public downloading OSS-Fuzz testcases."""
    self.mock.get_user_email.return_value = ''

    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = (
        datetime.datetime.utcnow() - datetime.timedelta(days=30))

    self._test_download(
        self.minimized_key, expect_status=302, expect_blob=False)
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    # Only have access to minimized testcase.
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

    mock_issue.labels = issue_tracker.LabelStore(['restrict-view-commit'])
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

    # Privileged users should still be able to access everything.
    self.mock.get_user_email.return_value = 'a@user.com'
    self.mock.has_access.return_value = True
    self.mock.can_user_access_testcase.return_value = True

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-1.ext')

  def test_public_download_oss_fuzz_reproducer_delay(self):
    """Test reproducer delay on OSS-Fuzz."""
    self.mock.get_user_email.return_value = ''

    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = (
        datetime.datetime.utcnow() - datetime.timedelta(days=29))

    # All attempts should fail.
    self._test_download(
        self.minimized_key, expect_status=302, expect_blob=False)
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

    # But if the deadline had exceeded anyway, no extra delay should apply.
    mock_issue.labels.add('deadline-exceeded')
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')

  def test_public_download_oss_fuzz_open_restricted_bug_fails(self):
    """Test that open view-restricted OSS-Fuzz bugs reject public downloads."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    # Emulates Google Issue Tracker where restrict-view-commit string label is
    # stripped and view restriction is represented by is_unrestricted = False.
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = False
    mock_issue.closed_time = None

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_open_unrestricted_bug_succeeds(self):
    """Test that open unrestricted OSS-Fuzz bugs allow public download."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = None

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')

  def test_public_download_oss_fuzz_closed_restricted_bug_fails(self):
    """Test that closed view-restricted OSS-Fuzz bugs reject downloads."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = False
    mock_issue.closed_time = (
        datetime.datetime.utcnow() - datetime.timedelta(days=60))

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_open_unrestricted_bug_raw_fuzzed_fails(
      self):
    """Test that requesting raw fuzzed reproducer for open bug fails."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = None

    # Requesting raw/unminimized fuzzed key must fail with AccessDenied (302).
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_testcase_no_bug_information_fails(self):
    """Test that testcases without bug information reject public downloads."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True

    # Testcase with bug_information = None
    no_bug_testcase = data_types.Testcase(
        minimized_keys=self.minimized_key,
        fuzzed_keys=self.fuzzed_key,
        bug_information=None)
    no_bug_testcase.put()

    self._test_download(
        testcase_id=no_bug_testcase.key.id(),
        expect_status=302,
        expect_blob=False)

    # Testcase with bug_information = ''
    empty_bug_testcase = data_types.Testcase(
        minimized_keys=self.minimized_key,
        fuzzed_keys=self.fuzzed_key,
        bug_information='')
    empty_bug_testcase.put()

    self._test_download(
        testcase_id=empty_bug_testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_issue_not_found_fails(self):
    """Test that public download fails when issue tracker returns None."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True

    # Issue tracker get_issue returns None (bug deleted or ID invalid)
    mock_tracker = self.mock.get_issue_tracker_for_testcase(None)
    mock_tracker.get_issue.return_value = None

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

    # get_issue_tracker_for_testcase returns None (unconfigured tracker)
    self.mock.get_issue_tracker_for_testcase.return_value = None
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_deadline_exceeded_restricted_bug_fails(
      self):
    """Test that deadline-exceeded does not bypass view restrictions."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore(['deadline-exceeded'])
    mock_issue.is_unrestricted = False
    mock_issue.closed_time = None

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_unminimized_testcase_fails(self):
    """Test that unminimized testcases reject public downloads."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = None

    # Minimized keys set to 'NA'
    unminimized_testcase = data_types.Testcase(
        minimized_keys='NA',
        fuzzed_keys=self.fuzzed_key,
        bug_information='1337')
    unminimized_testcase.put()

    self._test_download(
        testcase_id=unminimized_testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_public_download_oss_fuzz_future_closed_time_fails(self):
    """Test that bugs with future closed_time reject public download."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = True
    mock_issue = self.mock.get_issue_tracker_for_testcase(None).get_issue()
    mock_issue.labels = issue_tracker.LabelStore([])
    mock_issue.is_unrestricted = True
    mock_issue.closed_time = (
        datetime.datetime.utcnow() + datetime.timedelta(days=5))

    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)

  def test_download_invalid_id(self):
    """Test download with an invalid testcase ID."""
    self.mock.has_access.return_value = True
    self._test_download(testcase_id=1337, expect_blob=False, expect_status=400)
    self._test_download(
        self.minimized_key,
        testcase_id=1337,
        expect_blob=False,
        expect_status=400)

  def test_download_mismatch_testcase_blob_key(self):
    """Test download with a blob key that doesn't match the testcase.."""
    self.mock.has_access.return_value = True
    self._test_download(
        self.unused_key,
        testcase_id=self.testcase.key.id(),
        expect_status=400,
        expect_blob=False)

  def test_download_filename(self):
    """Test filename of downloaded files."""
    self.mock.has_access.return_value = True
    self.mock.can_user_access_testcase.return_value = True

    expect_filename = 'file.ext'
    self._test_download(self.minimized_key, expect_filename=expect_filename)

    expect_filename = (
        'clusterfuzz-testcase-minimized-%s.ext' % self.testcase.key.id())
    self._test_download(
        testcase_id=self.testcase.key.id(), expect_filename=expect_filename)
    self._test_download(
        self.minimized_key,
        testcase_id=self.testcase.key.id(),
        expect_filename=expect_filename)

    expect_filename = 'clusterfuzz-testcase-%s.ext' % self.testcase.key.id()
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_filename=expect_filename)

  def test_unauthorized_user_download_reuses_cached_issue(self):
    """Ensure download reuses issue fetched by can_user_access_testcase."""
    self.mock.is_oss_fuzz.return_value = True
    cached_issue = mock.MagicMock()
    cached_issue.is_unrestricted = True
    cached_issue.labels = issue_tracker.LabelStore([])
    cached_issue.closed_time = None

    def populate_cache(unused_testcase, issue_cache=None):
      if issue_cache is not None:
        issue_cache['1337'] = cached_issue
      return False

    self.mock.can_user_access_testcase.side_effect = populate_cache
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_filename='clusterfuzz-testcase-minimized-1.ext')
    self.mock.get_issue_tracker_for_testcase.assert_not_called()

  def test_non_public_and_non_minimized_skip_issue_tracker_read(self):
    """Ensure non-minimized blobs and internal deployments skip issue reads."""
    self.mock.get_user_email.return_value = ''
    self.mock.is_oss_fuzz.return_value = False
    self.mock.is_chromium.return_value = False
    self._test_download(
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self.mock.get_issue_tracker_for_testcase.assert_not_called()

    self.mock.is_oss_fuzz.return_value = True
    self._test_download(
        self.fuzzed_key,
        testcase_id=self.testcase.key.id(),
        expect_status=302,
        expect_blob=False)
    self.mock.get_issue_tracker_for_testcase.assert_not_called()


@test_utils.with_cloud_emulators('datastore')
class DownloadIssueTrackerReadCountTest(unittest.TestCase):
  """End-to-end tests verifying /download makes at most one issue read."""

  def setUp(self):
    self.minimized_key = 'minimized'
    self.fuzzed_key = 'fuzzed'
    self.testcase = data_types.Testcase(
        minimized_keys=self.minimized_key,
        fuzzed_keys=self.fuzzed_key,
        bug_information='1337')
    self.testcase.put()

    test_helpers.patch(self, [
        'clusterfuzz._internal.base.utils.is_chromium',
        'clusterfuzz._internal.base.utils.is_oss_fuzz',
        'clusterfuzz._internal.config.db_config.get',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_blob_info',
        'libs.access.has_access',
        'libs.auth.get_current_user',
        'libs.gcs.get_signed_url',
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
    ])
    self.mock.is_chromium.return_value = False
    self.mock.is_oss_fuzz.return_value = True
    self.mock.get.return_value = data_types.Config(
        relax_testcase_restrictions=True)
    self.mock.has_access.return_value = False
    self.mock.get_current_user.return_value = None
    self.mock.get_signed_url.side_effect = (
        lambda b, p: 'https://SIGNED_URL?path=' + p)
    self.mock.get_blob_info.side_effect = (
        lambda key: storage.GcsBlobInfo('blobs-bucket', key, 'file.ext', 1337))

    self.mock_issue = mock.MagicMock()
    self.mock_issue.is_unrestricted = True
    self.mock_issue.labels = issue_tracker.LabelStore([])
    self.mock_issue.closed_time = None
    self.mock_issue.merged_into = None
    self.mock_issue.ccs = []
    self.mock_issue.collaborators = []
    self.mock_issue.assignee = ''
    self.mock_issue.reporter = ''

    self.mock_tracker = mock.MagicMock()
    self.mock_tracker.get_issue.return_value = self.mock_issue
    self.mock.get_issue_tracker_for_testcase.return_value = self.mock_tracker

    flaskapp = flask.Flask('testflask')
    flaskapp.add_url_rule('/download', view_func=download.Handler.as_view(''))
    self.app = webtest.TestApp(flaskapp)

  def test_anonymous_download_fetches_issue_once(self):
    """Anonymous /download makes no issue read before the public check."""
    resp = self.app.get(
        '/download?testcase_id=%s' % self.testcase.key.id(), expect_errors=True)
    self.assertEqual(302, resp.status_int)
    self.assertIn('SIGNED_URL', resp.location)
    self.mock_tracker.get_issue.assert_called_once_with('1337')

  def test_signed_in_unauthorized_download_fetches_issue_once(self):
    """Signed-in unauthorized /download reuses the access-check issue read."""
    self.mock.get_current_user.return_value = auth.User(
        'other@example.com', email_verified=True)
    resp = self.app.get(
        '/download?testcase_id=%s' % self.testcase.key.id(), expect_errors=True)
    self.assertEqual(302, resp.status_int)
    self.assertIn('SIGNED_URL', resp.location)
    self.mock_tracker.get_issue.assert_called_once_with('1337')

  def test_signed_in_unauthorized_download_does_not_refetch_none_issue(self):
    """Signed-in unauthorized /download does not re-fetch on None (404/429)."""
    self.mock.get_current_user.return_value = auth.User(
        'other@example.com', email_verified=True)
    self.mock_tracker.get_issue.return_value = None
    resp = self.app.get(
        '/download?testcase_id=%s' % self.testcase.key.id(), expect_errors=True)
    self.assertEqual(403, resp.status_int)
    self.mock_tracker.get_issue.assert_called_once_with('1337')
