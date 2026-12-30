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
"""access.py contains static methods around access permissions."""

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import external_users
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.config import db_config
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.google_cloud_utils import google_groups
from clusterfuzz._internal.issue_management import issue_tracker_utils
from clusterfuzz._internal.metrics import logs
from libs import auth
from libs import helpers
from libs import request_cache

PRIVILEGED_USER_CACHE_CAPACITY = 10


@request_cache.wrap(PRIVILEGED_USER_CACHE_CAPACITY)
def _is_privileged_user(email):
  """Check if an email is in the privileged users list."""
  if local_config.AuthConfig().get('all_users_privileged'):
    return True

  # Check privileged access from direct user emails.
  privileged_user_emails = (db_config.get_value('privileged_users') or
                            '').splitlines()
  if any(
      utils.emails_equal(email, privileged_user_email)
      for privileged_user_email in privileged_user_emails):
    return True

  # Check privileged access from google groups.
  privileged_groups = (db_config.get_value('privileged_groups') or
                       '').splitlines()
  for privileged_group in privileged_groups:
    # Filter for non-group patterns.
    if ('@' not in privileged_group or
        utils.is_service_account(privileged_group)):
      continue

    try:
      group_id = google_groups.get_group_id(privileged_group)
      if not group_id:
        continue

      if google_groups.check_transitive_group_membership(group_id, email):
        return True
    except:
      logs.error(f'Failed to check privileged group membership for {email}')
      return False

  return False


def _is_blacklisted_user(email):
  """Check if an email is in the privileged users list."""
  blacklisted_user_emails = (db_config.get_value('blacklisted_users') or
                             '').splitlines()
  return any(
      utils.emails_equal(email, blacklisted_user_email)
      for blacklisted_user_email in blacklisted_user_emails)


def get_user_job_type():
  """Return the job_type that is assigned to the current user. None means one
    can access any job type. You might want to invoke get_access(..) with
    the job type afterward."""
  email = helpers.get_user_email()
  privileged_user_emails = (db_config.get_value('privileged_users') or
                            '').splitlines()
  for privileged_user_email in privileged_user_emails:
    if ';' in privileged_user_email:
      tokens = privileged_user_email.split(';')
      privileged_user_real_email = tokens[0]
      privileged_user_job_type = tokens[1]
      if utils.emails_equal(email, privileged_user_real_email):
        return privileged_user_job_type
  return None


def _is_domain_allowed(email):
  """Check if the email's domain is allowed."""
  domains = local_config.AuthConfig().get('whitelisted_domains', default=[])
  for domain in domains:
    if utils.normalize_email(email).endswith('@%s' % domain.lower()):
      return True

  return False


def _is_trusted_domain_user(user):
  """Check if a user should be trusted based on their email domain.

  Domain-allowlist trust requires a verified email: a self-assertable
  federated email (e.g. an unverified GitHub/Enterprise Managed User address)
  must not be trusted as a whitelisted domain."""
  return bool(user) and user.email_verified and _is_domain_allowed(user.email)


class UserAccess:
  Allowed, Denied, Redirected = list(range(3))  # pylint: disable=invalid-name


def has_access(need_privileged_access=False, job_type=None, fuzzer_name=None):
  """Check if the user has access."""
  result = get_access(
      need_privileged_access=need_privileged_access,
      job_type=job_type,
      fuzzer_name=fuzzer_name)

  return result == UserAccess.Allowed


def get_access(need_privileged_access=False, job_type=None, fuzzer_name=None):
  """Return 'allowed', 'redirected', or 'failed'."""
  if auth.is_current_user_admin():
    return UserAccess.Allowed

  user = auth.get_current_user()
  if not user:
    return UserAccess.Redirected

  if not user.email_verified:
    return UserAccess.Denied

  email = user.email
  if _is_blacklisted_user(email):
    return UserAccess.Denied

  if _is_privileged_user(email):
    return UserAccess.Allowed

  if job_type and external_users.is_job_allowed_for_user(email, job_type):
    return UserAccess.Allowed

  if (fuzzer_name and
      external_users.is_fuzzer_allowed_for_user(email, fuzzer_name)):
    return UserAccess.Allowed

  if not need_privileged_access and _is_trusted_domain_user(user):
    return UserAccess.Allowed

  return UserAccess.Denied


def _user_has_issue_access(issue, user_email, relaxed_restrictions):
  """Returns whether |user_email| has access to |issue|."""
  if relaxed_restrictions:
    return (any(utils.emails_equal(user_email, cc) for cc in issue.ccs) or any(
        utils.emails_equal(user_email, collab)
        for collab in issue.collaborators) or
            utils.emails_equal(user_email, issue.assignee) or
            utils.emails_equal(user_email, issue.reporter))

  return utils.emails_equal(user_email, issue.assignee)


def can_user_access_testcase(testcase, issue_cache=None):
  """Checks if the current user can access the testcase.

  Args:
    testcase: The Testcase entity to check access for.
    issue_cache: Optional dict mapping issue ID (str) to the fetched Issue (or
      None), populated when this function fetches an issue so callers can reuse
      it within the same request without duplicate Issue Tracker reads.
  """
  config = db_config.get()
  need_privileged_access = (
      testcase.security_flag and not config.relax_security_bug_restrictions)

  if has_access(
      fuzzer_name=testcase.actual_fuzzer_name(),
      job_type=testcase.job_type,
      need_privileged_access=need_privileged_access):
    return True

  user_email = helpers.get_user_email()
  if not user_email:
    return False

  if testcase.uploader_email and testcase.uploader_email == user_email:
    return True

  # Allow owners of bugs to see associated test cases and test case groups.
  issue_id = testcase.bug_information or testcase.group_bug_information
  if not issue_id:
    return False

  issue_tracker = issue_tracker_utils.get_issue_tracker_for_testcase(testcase)
  if not issue_tracker:
    return False

  associated_issue = issue_tracker.get_issue(issue_id)
  if issue_cache is not None:
    issue_cache[str(issue_id)] = associated_issue
  if not associated_issue:
    return False

  # Check the associated issue first so we only fetch the original issue if the
  # duplicate doesn't already grant access.
  relaxed_restrictions = (
      config.relax_testcase_restrictions or
      _is_trusted_domain_user(auth.get_current_user()))
  if _user_has_issue_access(associated_issue, user_email, relaxed_restrictions):
    return True

  if associated_issue.merged_into:
    original_issue = issue_tracker.get_original_issue(
        associated_issue.merged_into, seen_issue_ids=[str(issue_id)])
    if original_issue and _user_has_issue_access(original_issue, user_email,
                                                 relaxed_restrictions):
      return True

  return False


def check_access_and_get_testcase(testcase_id):
  """Check the failed attempt count and get the testcase."""
  if not helpers.get_user_email():
    raise helpers.UnauthorizedError()

  if not testcase_id:
    raise helpers.EarlyExitError('No test case specified!', 404)

  try:
    testcase = data_handler.get_testcase_by_id(testcase_id)
  except errors.InvalidTestcaseError:
    raise helpers.EarlyExitError('Invalid test case!', 404)

  if not can_user_access_testcase(testcase):
    raise helpers.AccessDeniedError()

  return testcase
