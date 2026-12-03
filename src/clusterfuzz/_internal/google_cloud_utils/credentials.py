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
"""Cloud credential helpers."""
from collections.abc import Sequence
import json
import re

from google.auth import compute_engine
from google.auth import credentials
from google.auth import impersonated_credentials
from google.auth.transport import requests
from google.oauth2 import service_account

from clusterfuzz._internal.base import memoize
from clusterfuzz._internal.base import retry
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.google_cloud_utils import compute_metadata
from clusterfuzz._internal.google_cloud_utils import secret_manager
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.system import environment

try:
  import google.auth
except ImportError:
  # Can't be imported on App Engine.
  pass

# Retry params.
FAIL_RETRIES = 5
FAIL_WAIT = 10

_SCOPES = [
    'https://www.googleapis.com/auth/cloud-platform',
    'https://www.googleapis.com/auth/prodxmon'
]

_SIGNING_KEY_SECRET_ID = 'gcs-signer-key'
_MAX_SERVICE_ACCOUNT_EMAIL_LENGTH = 254
_SERVICE_ACCOUNT_EMAIL_REGEX = re.compile(
    r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
    r'@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+gserviceaccount\.com',
    re.ASCII | re.IGNORECASE)


def _use_anonymous_credentials():
  """Returns whether or not to use anonymous credentials."""
  if (environment.get_value('INTEGRATION') or
      environment.get_value('UNTRUSTED_RUNNER_TESTS') or
      environment.get_value('UTASK_TESTS')):
    # Integration tests need real credentials.
    return False

  return (environment.get_value('LOCAL_DEVELOPMENT') or
          environment.get_value('PY_UNITTESTS'))


@retry.wrap(
    retries=FAIL_RETRIES,
    delay=FAIL_WAIT,
    function='google_cloud_utils.credentials.get_default')
@memoize.wrap(memoize.FifoInMemory(1))
def get_default(scopes=None):
  """Get default Google Cloud credentials."""
  if _use_anonymous_credentials():
    return credentials.AnonymousCredentials(), ''
  return google.auth.default(scopes=scopes)


def get_storage_signing_service_account():
  """Gets a dedicated signing account for signing storage objects."""
  if _use_anonymous_credentials():
    return None
  project_id = utils.get_application_id()
  return json.loads(secret_manager.get(_SIGNING_KEY_SECRET_ID, project_id))


def get_signing_credentials(service_account_info):
  """Returns signing credentials for signing URLs."""
  if _use_anonymous_credentials():
    return None

  if service_account_info is not None:
    signing_creds = service_account.Credentials.from_service_account_info(
        service_account_info, scopes=_SCOPES)
    request = requests.Request()
    signing_creds.refresh(request)
    token = None
  else:
    # Fallback for when a dedicated singing account is not configured.
    logs.error('Please configure dedicated signing credentials.')
    creds, _ = get_default()

    request = requests.Request()
    creds.refresh(request)

    signing_creds = compute_engine.IDTokenCredentials(
        request, '', service_account_email=creds.service_account_email)
    token = creds.token
  return signing_creds, token


def get_service_account_email(creds=None) -> str | None:
  """Gets the default service account email, if available."""
  if creds is None:
    creds, _ = get_default()
  service_account_email = getattr(creds, 'service_account_email', None)
  if service_account_email == 'default':
    # Resolve the default service account email using GCE metadata server.
    service_account_email = compute_metadata.get(
        'instance/service-accounts/default/email')
  if isinstance(service_account_email, str):
    service_account_email = service_account_email.strip()
  return service_account_email or None


def is_valid_service_account_email(email: str) -> bool:
  """Returns whether email is a valid GCP service account email."""
  if not isinstance(email, str):
    return False

  if len(email) > _MAX_SERVICE_ACCOUNT_EMAIL_LENGTH or '..' in email:
    return False

  return bool(_SERVICE_ACCOUNT_EMAIL_REGEX.fullmatch(email))


def get_impersonated_credentials(
    target_principal: str,
    scopes: Sequence[str],
) -> impersonated_credentials.Credentials | None:
  """Gets short-lived credentials by impersonating a target service account."""
  if not isinstance(target_principal, str):
    logs.warning('Invalid target service account email type for impersonation.')
    return None

  principal = target_principal.strip()
  if not is_valid_service_account_email(principal):
    logs.warning('Invalid target service account email for impersonation.')
    return None
  principal = principal.lower()

  if not _has_valid_scopes(scopes):
    logs.warning(
        'No valid target scopes provided for service account impersonation.')
    return None

  creds, _ = get_default()
  if isinstance(creds, credentials.AnonymousCredentials):
    logs.warning(
        'Cannot impersonate service account using anonymous credentials.')
    return None

  logs.info(f'Impersonating service account: {principal}')
  normalized_scopes = [scope.strip() for scope in scopes]
  return _create_impersonated_credentials(creds, principal, normalized_scopes)


def get_scoped_service_account_credentials(
    scopes: list[str]) -> impersonated_credentials.Credentials | None:
  """Gets scoped credentials by self-impersonating the service account."""
  creds, _ = get_default()
  service_account_email = get_service_account_email(creds=creds)

  if not service_account_email:
    logs.warning('Could not retrieve service account email when getting scoped'
                 'credentials.')
    return None

  logs.info(
      f'Using scoped credentials from service account: {service_account_email}')
  return _create_impersonated_credentials(creds, service_account_email, scopes)


def _has_valid_scopes(scopes) -> bool:
  """Returns whether scopes is a non-empty sequence of non-empty strings."""
  if (not isinstance(scopes, Sequence) or isinstance(scopes,
                                                     (str, bytes, bytearray))):
    return False

  return bool(scopes) and all(
      isinstance(scope, str) and bool(scope.strip()) for scope in scopes)


def _create_impersonated_credentials(
    source_creds,
    target_principal: str,
    scopes: Sequence[str],
) -> impersonated_credentials.Credentials:
  """Creates and refreshes impersonated credentials for a target principal."""
  impersonated_creds = impersonated_credentials.Credentials(
      source_credentials=source_creds,
      target_principal=target_principal,
      target_scopes=list(scopes),
  )
  impersonated_creds.refresh(requests.Request())
  return impersonated_creds
