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
"""Cron to sync OSS-Fuzz projects groups used as CC in the issue tracker."""

from clusterfuzz._internal.base import external_users
from clusterfuzz._internal.base import retry
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.google_cloud_utils import google_groups
from clusterfuzz._internal.metrics import logs

_API_DELAY = 3  # 3s delay to avoid cloud identity api rate limits.
_GMAIL_DOMAINS = frozenset({'gmail.com', 'googlemail.com'})


def get_project_cc_group_description(project_name: str) -> str:
  """Return issue CC group description for a oss-fuzz project."""
  oss_fuzz_cc_desc = 'External CCs in OSS-Fuzz issue tracker for project'
  return f'{oss_fuzz_cc_desc}: {project_name}'


def _parse_email(email: str | None) -> tuple[str, str] | None:
  """Parse an email into lowercase (local, domain), or None if malformed."""
  if not isinstance(email, str):
    return None

  cleaned = email.strip().lower()
  if any(ch.isspace() for ch in cleaned):
    return None

  local, sep, domain = cleaned.partition('@')
  if not sep or '@' in domain or not local or not domain:
    return None

  if '.' not in domain or not all(domain.split('.')):
    return None

  return local, domain


def normalize_email_for_group(email: str | None) -> str | None:
  """Normalize an email address for Google Groups."""
  parsed = _parse_email(email)
  if parsed:
    local, domain = parsed
    # Strip '+' alias tags, which are unsupported by Cloud Identity API.
    local = local.split('+', 1)[0]
    if domain in _GMAIL_DOMAINS:
      domain = 'gmail.com'
      local = local.replace('.', '')
    if local:
      return f'{local}@{domain}'

  logs.error(f'Email with unexpected format: {email}')
  return None


@retry.wrap(
    retries=3,
    delay=_API_DELAY,
    function='cron.oss_fuzz_cc_groups._add_member_with_retry',
    retry_on_false=True)
def _add_member_with_retry(group_id, member):
  """Add a member to a group with retry."""
  return google_groups.add_member_to_group(group_id, member)


@retry.wrap(
    retries=3,
    delay=_API_DELAY,
    function='cron.oss_fuzz_cc_groups._delete_member_with_retry',
    retry_on_false=True)
def _delete_member_with_retry(group_id, member, membership_name):
  """Delete a member from a group with retry."""
  return google_groups.delete_google_group_membership(group_id, member,
                                                      membership_name)


def sync_project_cc_group(project_name: str,
                          ccs: list[str],
                          creator_sa_email: str | None = None):
  """Sync the oss-fuzz project's group used for CCing in the issue tracker."""
  group_name = external_users.get_project_cc_group(project_name)
  if not group_name:
    logs.warning(f'No issue tracker CC group is configured for {project_name}.')
    return

  group_id = google_groups.get_group_id(group_name)
  # Create the group and bail out since the CIG API might delay to create a
  # new group. Add members will be done in the next cron run.
  if not group_id:
    group_description = get_project_cc_group_description(project_name)
    customer_id = local_config.ProjectConfig().get(
        'issue_cc_groups.customer_id')
    created = google_groups.create_google_group(
        group_name,
        group_description=group_description,
        customer_id=customer_id)
    if not created:
      logs.warning('Failed to create or retrieve the issue tracker CC group '
                   f'for {project_name}')
      return
    logs.info(f'Created issue tracker CC group for {project_name}. '
              'Skipping adding members as group may still not exist.')
    return

  group_memberships = google_groups.get_google_group_memberships(group_id)
  if group_memberships is None:
    logs.warning(
        f'Failed to get list of group members for {project_name}. Skipping.')
    return

  if len(group_memberships) <= 1:
    # If only the SA is a member, we know that the group has just been created
    # and we need to update settings to allow external members.
    if not google_groups.set_oss_fuzz_access_settings(group_name):
      logs.warning(f'Failed to allow external members for {group_name}')
      return

  ccs_norm = {normalize_email_for_group(cc) for cc in ccs}
  group_memberships_norm = {
      normalize_email_for_group(k): v for k, v in group_memberships.items()
  }
  to_add = ccs_norm - group_memberships_norm.keys()
  to_delete = group_memberships_norm.keys() - ccs_norm

  for member in to_add:
    if not member:
      continue
    _add_member_with_retry(group_id, member)

  for member in to_delete:
    # Ignore the SA that created the group from members to delete.
    if not member:
      continue
    if creator_sa_email:
      if utils.emails_equal(member, creator_sa_email):
        continue
    elif utils.is_service_account(member):
      continue
    membership_name = group_memberships_norm[member]
    _delete_member_with_retry(group_id, member, membership_name)


def main():
  """Sync OSS-Fuzz projects groups used to CC owners in the issue tracker."""
  logs.info('OSS-Fuzz CC groups sync started.')
  if not local_config.ProjectConfig().get('issue_cc_groups.domain'):
    logs.error('OSS-Fuzz CC groups sync failed: issue_cc_groups.domain is not '
               'set in the project config.')
    return False

  creator_sa_email = credentials.get_service_account_email()
  if not creator_sa_email:
    logs.warning('Could not determine service account email; falling back to '
                 'pattern-based service account check.')

  for project in ndb_utils.get_all_from_model(data_types.OssFuzzProject):
    project_name = project.name
    ccs = project.ccs
    sync_project_cc_group(project_name, ccs, creator_sa_email=creator_sa_email)

  logs.info('OSS-Fuzz CC groups sync succeeded.')
  return True
