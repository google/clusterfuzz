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
"""Helper for google groups management."""

import threading
from urllib import parse

from google.auth import exceptions as auth_exceptions
from googleapiclient import discovery
from googleapiclient import errors

from clusterfuzz._internal.base import memoize
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.metrics import logs

# pylint: disable=no-member

_FAIL_RETRIES = 3
GROUP_ID_CACHE_TTL = 12 * 60 * 60  # 12 hours.
GROUP_MEMBERSHIP_CACHE_TTL = 60 * 60  # 1 hour.
_DIRECTORY_MEMBER_SCOPE = (
    'https://www.googleapis.com/auth/admin.directory.group.member')

_local = threading.local()


def get_identity_api() -> discovery.Resource | None:
  """Return cloud identity api client."""
  if not hasattr(_local, 'identity_service'):
    creds, _ = credentials.get_default()
    _local.identity_service = discovery.build(
        'cloudidentity', 'v1', credentials=creds, cache_discovery=False)

  return _local.identity_service


def get_group_settings_api() -> discovery.Resource | None:
  """Return the groups settings api client."""
  if not hasattr(_local, 'groups_settings_service'):
    scopes = ['https://www.googleapis.com/auth/apps.groups.settings']
    creds = credentials.get_scoped_service_account_credentials(scopes)
    _local.groups_settings_service = discovery.build(
        'groupssettings', 'v1', credentials=creds, cache_discovery=False)

  return _local.groups_settings_service


def get_directory_api() -> discovery.Resource | None:
  """Return the Admin SDK Directory API client."""
  if not hasattr(_local, 'directory_service'):
    creds = credentials.get_scoped_service_account_credentials(
        [_DIRECTORY_MEMBER_SCOPE])
    if not creds:
      return None
    _local.directory_service = discovery.build(
        'admin', 'directory_v1', credentials=creds, cache_discovery=False)

  return _local.directory_service


@memoize.wrap(memoize.Memcache(GROUP_ID_CACHE_TTL))
def get_group_id(group_name: str, exists_check: bool = False) -> str | None:
  """Retrive a google group ID."""
  identity_service = get_identity_api()
  try:
    request = identity_service.groups().lookup(groupKey_id=group_name)
    response = request.execute()
    return response.get('name')
  except errors.HttpError:
    if not exists_check:
      logs.warning(f'Unable to look up group {group_name}.')
    return None


@memoize.wrap(memoize.Memcache(GROUP_MEMBERSHIP_CACHE_TTL))
def check_transitive_group_membership(group_id: str, member: str) -> bool:
  """Check if an user is a member of a google group."""
  identity_service = get_identity_api()
  try:
    query_params = parse.urlencode({
        'query': "member_key_id == '{}'".format(member)
    })
    request = identity_service.groups().memberships().checkTransitiveMembership(
        parent=group_id)
    request.uri += '&' + query_params
    response = request.execute(num_retries=_FAIL_RETRIES)
    return response.get('hasMembership', False)
  except errors.HttpError:
    logs.warning(
        f'Unable to check group membership from {member} to {group_id}.')
    return False


def set_oss_fuzz_access_settings(group_name: str) -> bool:
  """Sets expected access settings for oss-fuzz projects cc groups.
  
  The main setting is allowing external members, but as a safeguard, it sets
  who can view/post/contact/moderate the group to only owners/managers.
  """
  groups_service = get_group_settings_api()

  try:
    group_resources = {
        'allowExternalMembers': 'true',
        'whoCanViewMembership': 'ALL_MANAGERS_CAN_VIEW',
        'whoCanViewGroup': 'ALL_MANAGERS_CAN_VIEW',
        'whoCanPostMessage': 'ALL_OWNERS_CAN_POST',
        'whoCanContactOwner': 'ALL_MANAGERS_CAN_CONTACT',
        'whoCanModerateMembers': 'OWNERS_ONLY'
    }
    response = groups_service.groups().patch(
        groupUniqueId=group_name,
        body=group_resources).execute(num_retries=_FAIL_RETRIES)
    logs.info(
        f'Updated group access settings for {group_name}',
        request_response=response)
    return True
  except errors.HttpError:
    logs.error(f'Failed to set access settings for {group_name}')
    return False


def create_google_group(group_name: str,
                        group_display_name: str | None = None,
                        group_description: str | None = None,
                        customer_id: str | None = None) -> str | None:
  """Create a google group."""
  identity_service = get_identity_api()

  customer_id = customer_id or local_config.ProjectConfig().get(
      'groups_customer_id')
  if not customer_id:
    logs.error('No customer ID set. Unable to create a new google group.')
    return None

  group_key = {'id': group_name}
  group = {
      'parent': 'customers/' + customer_id,
      'description': group_description,
      'displayName': group_display_name,
      'groupKey': group_key,
      # Set the label to specify creation of a Google Group.
      'labels': {
          'cloudidentity.googleapis.com/groups.discussion_forum': ''
      }
  }
  try:
    request = identity_service.groups().create(body=group)
    request.uri += '&initialGroupConfig=WITH_INITIAL_OWNER'
    response = request.execute(num_retries=_FAIL_RETRIES)
    group_id = response.get('response').get('name')
    logs.info(f'Created google group {group_name}', request_response=response)
    return group_id
  except errors.HttpError:
    logs.error(f'Failed to create google group {group_name}')
    return None


def get_google_group_memberships(group_id: str) -> dict[str, str] | None:
  """Get dict of membership name to members id from a google group."""
  identity_service = get_identity_api()

  try:
    response = identity_service.groups().memberships().list(
        parent=group_id).execute()
    memberships = {
        member.get('preferredMemberKey').get('id'): member.get('name')
        for member in response.get('memberships', [])
    }
    return memberships
  except errors.HttpError:
    logs.error(f'Failed to get list of members from group {group_id}')
    return None


def add_member_to_group(group_email: str, member: str) -> bool:
  """Add a new member to a google group.

  This uses the Directory API instead of the Cloud Identity API. The Cloud
  Identity API cannot add an email that has no Google account, and it reports
  that as `Error(2028): Permission denied`. The Directory API can add it.
  """
  try:
    directory_service = get_directory_api()
    if not directory_service:
      logs.error(f'Failed to add {member} to google group {group_email}: '
                 'no credentials for the Directory API.')
      return False

    membership = {'email': member, 'role': 'MEMBER'}
    response = directory_service.members().insert(
        groupKey=group_email,
        body=membership).execute(num_retries=_FAIL_RETRIES)
    logs.info(
        f'Added {member} to google group {group_email}',
        request_response=response)
    return True
  except errors.HttpError as e:
    if e.resp.status == 409:
      logs.info(f'{member} is already a member of google group {group_email}')
      return True
    logs.error(f'Failed to add {member} to google group {group_email}: {e}')
    return False
  except auth_exceptions.GoogleAuthError as e:
    logs.error(f'Failed to add {member} to google group {group_email}: {e}')
    return False


def delete_google_group_membership(group_id: str,
                                   member: str,
                                   membership_name: str | None = None) -> bool:
  """Delete a google group membership."""
  identity_service = get_identity_api()

  try:
    if not membership_name:
      membership_lookup_request = identity_service.groups().memberships(
      ).lookup(parent=group_id)
      membership_lookup_request.uri += '&memberKey.id=' + member
      membership_lookup_response = membership_lookup_request.execute()
      membership_name = membership_lookup_response.get('name')

    response = identity_service.groups().memberships().delete(
        name=membership_name).execute(num_retries=_FAIL_RETRIES)
    logs.info(
        f'Removed {member} ({membership_name}) from google group {group_id}',
        request_response=response)
    return True
  except errors.HttpError:
    logs.error(f'Failed to remove {member} from google group {group_id}')
    return False
