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
"""Download files from GCS."""

import os
import urllib.parse

from flask import request

from clusterfuzz._internal.base import dates
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.issue_management import issue_tracker_utils
from handlers import base_handler
from libs import access
from libs import gcs
from libs import helpers

_OSS_FUZZ_REPRODUCER_DELAY = 30


def _is_eligible_for_public_download(blob_info, testcase):
  """Check local preconditions for serving a testcase publicly."""
  return ((utils.is_oss_fuzz() or utils.is_chromium()) and
          blob_info.key() == testcase.minimized_keys)


class Handler(base_handler.Handler, gcs.SignedGcsHandler):
  """Download a file from GCS."""

  def _send_blob(self,
                 blob_info,
                 testcase_id,
                 is_minimized=False,
                 fuzzer_binary_name=None):
    """Send the blob."""
    minimized_string = 'minimized-' if is_minimized else ''
    fuzzer_binary_string = (
        fuzzer_binary_name + '-' if fuzzer_binary_name else '')
    if testcase_id:
      _, extension = os.path.splitext(blob_info.filename)
      filename = (
          'clusterfuzz-testcase-'
          '{minimized_string}{fuzzer_binary_string}{testcase_id}{extension}'
      ).format(
          minimized_string=minimized_string,
          fuzzer_binary_string=fuzzer_binary_string,
          testcase_id=testcase_id,
          extension=extension)
    else:
      filename = blob_info.filename

    content_disposition = str('attachment; filename=%s' % filename)
    response = self.serve_gcs_object(blob_info.bucket, blob_info.object_path,
                                     content_disposition)
    response.headers['Content-disposition'] = content_disposition
    return response

  def check_public_testcase(self, issue, blob_info, testcase):
    """Check if a testcase can be downloaded publicly (without access).

    Only the minimized testcase is ever served publicly, and only if the
    associated bug has no view restrictions (i.e. it has been made public).

    Gated on OSS-Fuzz and Chromium, whose bugs live on public Google Issue
    Tracker instances (issues.oss-fuzz.com and issues.chromium.org) where an
    unrestricted (LIMIT_NONE) bug is truly public. Other deployments (e.g.
    internal ones) may use trackers where LIMIT_NONE doesn't mean truly public,
    so public downloads are never allowed there.

    |issue| is the already-fetched issue (or None).
    """
    if not _is_eligible_for_public_download(blob_info, testcase):
      return False

    if not issue:
      return False

    # The bug must have been made public. This is the authoritative check: a
    # view-restricted (e.g. embargoed security) bug must never expose its
    # reproducer, regardless of whether it is open or closed.
    if not issue.is_unrestricted:
      return False

    # If the issue is explicitly marked as view restricted to committers only
    # (legacy Monorail label), then don't allow public download.
    if 'restrict-view-commit' in issue.labels:
      return False

    # For OSS-Fuzz, delay the disclosure of the reproducer by 30 days.
    # If the deadline had previously exceeded, the reproducer was made public
    # already so exclude that case.
    if (utils.is_oss_fuzz() and 'deadline-exceeded' not in issue.labels and
        issue.closed_time and not dates.time_has_expired(
            issue.closed_time, days=_OSS_FUZZ_REPRODUCER_DELAY)):
      return False

    return True

  def get(self, resource=None):
    """Handle a get request with resource."""
    testcase = None
    testcase_id = request.args.get('testcase_id')
    if not testcase_id and not resource:
      raise helpers.EarlyExitError('No file requested.', 400)

    if testcase_id:
      try:
        testcase = data_handler.get_testcase_by_id(testcase_id)
      except errors.InvalidTestcaseError:
        raise helpers.EarlyExitError('Invalid testcase.', 400)

      if not resource:
        if testcase.minimized_keys and testcase.minimized_keys != 'NA':
          resource = testcase.minimized_keys
        else:
          resource = testcase.fuzzed_keys

    fuzzer_binary_name = None
    if testcase:
      fuzzer_binary_name = testcase.get_metadata('fuzzer_binary_name')

    resource = str(urllib.parse.unquote(resource))
    blob_info = blobs.get_blob_info(resource)
    if not blob_info:
      raise helpers.EarlyExitError('File does not exist.', 400)

    if (testcase and testcase.fuzzed_keys != blob_info.key() and
        testcase.minimized_keys != blob_info.key()):
      raise helpers.EarlyExitError('Invalid testcase.', 400)

    is_minimized = testcase and blob_info.key() == testcase.minimized_keys

    if not testcase:
      # Non-testcase blob. General access is sufficient.
      if access.has_access():
        return self._send_blob(blob_info, testcase_id, is_minimized,
                               fuzzer_binary_name)
      raise helpers.AccessDeniedError()

    # Testcase blob. Check testcase-level access first (this enforces the
    # security_flag privileged-access requirement). Authorized users are served
    # without an issue-tracker call.
    issue_cache = {}
    if access.can_user_access_testcase(testcase, issue_cache=issue_cache):
      return self._send_blob(blob_info, testcase_id, is_minimized,
                             fuzzer_binary_name)

    # Unauthorized: allow a public download only if the testcase's bug has been
    # made public on a public issue tracker (OSS-Fuzz or Chromium). Check local
    # preconditions before reading from the issue tracker, and reuse the issue
    # if can_user_access_testcase already fetched it in this request.
    if (_is_eligible_for_public_download(blob_info, testcase) and
        testcase.bug_information):
      bug_id = str(testcase.bug_information)
      if bug_id in issue_cache:
        issue = issue_cache[bug_id]
      else:
        issue = None
        issue_tracker = issue_tracker_utils.get_issue_tracker_for_testcase(
            testcase)
        if issue_tracker:
          issue = issue_tracker.get_issue(testcase.bug_information)

      if self.check_public_testcase(issue, blob_info, testcase):
        return self._send_blob(blob_info, testcase.key.id(), is_minimized,
                               fuzzer_binary_name)

    raise helpers.AccessDeniedError()
