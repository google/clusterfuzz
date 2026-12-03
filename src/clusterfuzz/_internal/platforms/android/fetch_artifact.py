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
"""Fetch a build artifact (ported from google3 with
minor modifications, especially without any google3 specific library
dependencies)."""

import base64
import json
import os
import re
from typing import List
from typing import Optional

from cryptography import exceptions as cryptography_exceptions
from cryptography.hazmat.primitives.asymmetric import rsa
from google.auth import credentials as auth_credentials
from google.auth import exceptions as auth_exceptions
from google.oauth2 import service_account

from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.config import db_config
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.android.android_build_v4_api import \
    AndroidBuildV4Api
from clusterfuzz._internal.system import environment

# Maximum number of retries for artifact access.
MAX_RETRIES = 5

ANDROID_BUILD_API_SCOPES = [
    'https://www.googleapis.com/auth/androidbuild.internal',
    'https://www.googleapis.com/auth/cloud-platform'
]

STABLE_CUTTLEFISH_BUILD = {
    'bid': '11655237',
    'branch': 'git_main',
    'target': 'cf_x86_64_phone-next-userdebug'
}

DEFAULT_STABLE_CUTTLEFISH_BUILD_INFO = (
    "gs://android-haiku/target-cuttlefish/stable_build_info.json")

API_VERSION = 'V4'

_AUTH_MODE_IMPERSONATION = 'impersonation'
_AUTH_MODE_PRIVATE_KEY = 'private_key'
_ASCII_WHITESPACE_TABLE = str.maketrans('', '', ' \t\r\n')
_MAX_ERROR_PAYLOAD_LENGTH = 8192
_MAX_ERROR_STATUS_LENGTH = 64
_MAX_ERROR_MESSAGE_LENGTH = 256
_SENSITIVE_ERROR_PATTERN = re.compile(
    r'(?:ya29\.|1//[A-Za-z0-9_-]{10,}|'
    r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{3,}\.[A-Za-z0-9_-]{3,}|'
    r'-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----|'
    r'bearer\s+\S+|authorization\s*:\s*\S+|'
    r'["\']?\b(?:accessToken|access_token|privateKey|private_key|'
    r'refreshToken|refresh_token|idToken|id_token|'
    r'clientSecret|client_secret)\b["\']?\s*[:=])', re.IGNORECASE)


def _call_android_api_enabled():
  """Return True if we should call the Android Build API, enabled by default,
  Disabled always if invoked in a uworker
  """
  if environment.is_uworker():
    logs.debug('AndroidBuildAPI access disabled for uworker.')
    return False

  flag = feature_flags.FeatureFlags.CALL_ANDROID_API.flag
  return flag.enabled if flag else True


def _download_artifact(client, bid, target, attempt_id, name, output_directory,
                       output_filename):
  """Download one artifact."""
  logs.debug('Artifact to download: %s' % name)

  artifact = client.get_artifact_metadata(bid, target, attempt_id, name)

  if artifact is None:
    logs.error(
        'AndroidBuildAPI download_artifact failed: artifact metadata '
        'unreachable.',
        api_version=API_VERSION,
        operation='download_artifact',
        build_id=bid,
        target=target,
        attempt_id=attempt_id,
        artifact_name=name,
        status='failed')
    return None

  size = int(artifact['size'])
  logs.info(
      'AndroidBuildAPI download_artifact metadata retrieved successfully.',
      api_version=API_VERSION,
      operation='download_artifact',
      build_id=bid,
      target=target,
      attempt_id=attempt_id,
      artifact_name=name,
      size=size)

  if output_filename:
    file_name = output_filename
  else:
    file_name = name.replace('signed/', '')

  output_path = os.path.join(output_directory, file_name)
  # If the artifact already exists, then bail out.
  if os.path.exists(output_path) and os.path.getsize(output_path) == size:
    logs.info(
        'AndroidBuildAPI download_artifact skipped (file already exists).',
        api_version=API_VERSION,
        operation='download_artifact',
        build_id=bid,
        target=target,
        attempt_id=attempt_id,
        artifact_name=name,
        output_path=output_path,
        status='skipped_exists')
    return output_path

  output_dir = os.path.dirname(output_path)
  if not os.path.exists(output_dir):
    logs.info(f'Creating directory {output_dir}')
    os.makedirs(output_dir, exist_ok=True)

  success = client.download_artifact_file(bid, target, attempt_id, name,
                                          output_path)
  if not success:
    logs.warning(
        'AndroidBuildAPI download_artifact failed.',
        api_version=API_VERSION,
        operation='download_artifact',
        build_id=bid,
        target=target,
        attempt_id=attempt_id,
        artifact_name=name,
        output_path=output_path,
        status='failed')
    return None

  logs.info(
      'AndroidBuildAPI download_artifact completed successfully.',
      api_version=API_VERSION,
      operation='download_artifact',
      build_id=bid,
      target=target,
      attempt_id=attempt_id,
      artifact_name=name,
      output_path=output_path,
      status='success')
  return output_path


def _get_artifacts_for_build(client,
                             bid: str,
                             target: str,
                             attempt_id: str = 'latest',
                             regexp: Optional[str] = None) -> List[str]:
  """Return list of artifacts for a given build."""
  if not regexp:
    logs.warning(
        'Regexp is empty, returning early to avoid querying all artifacts.',
        bid=bid,
        target=target)
    return []

  artifacts = client.list_artifacts(bid, target, attempt_id, regexp=regexp)

  logs.info(
      'AndroidBuildAPI get_artifacts_for_build completed.',
      api_version=API_VERSION,
      operation='get_artifacts_for_build',
      build_id=bid,
      target=target,
      attempt_id=attempt_id,
      regexp=regexp,
      artifacts_count=len(artifacts),
      status='success' if artifacts else 'empty')

  if not artifacts:
    logs.error(f'No artifact found for target {target}, build id {bid}.')

  return artifacts


def _get_client() -> Optional[AndroidBuildV4Api]:
  """Return client with connection to build apiary."""
  logs.debug(
      'AndroidBuildAPI client initialization started.', api_version=API_VERSION)

  config = db_config.get()
  raw_email = getattr(config, 'build_apiary_service_account_email', None)
  raw_private_key = getattr(config, 'build_apiary_service_account_private_key',
                            None)
  has_email = (
      bool(raw_email.strip())
      if isinstance(raw_email, str) else raw_email is not None)
  has_private_key = (
      bool(raw_private_key.strip()) if isinstance(raw_private_key, (str, bytes))
      else raw_private_key is not None)
  if not has_email and not has_private_key:
    logs.warning(
        'Android build apiary credentials are not set, skip artifact fetch.')
    return None

  auth_mode = (
      _AUTH_MODE_IMPERSONATION if has_email else _AUTH_MODE_PRIVATE_KEY)

  error_details = {}
  try:
    api_credentials = _get_credentials(auth_mode, raw_email, raw_private_key)
    if not api_credentials:
      return None
    return AndroidBuildV4Api.create_authenticated(api_credentials)
  except (auth_exceptions.GoogleAuthError, ValueError) as exc:
    error_details = _extract_safe_error_details(exc)

  logs.error(
      'Failed to initialize AndroidBuildV4Api.',
      api_version=API_VERSION,
      auth_mode=auth_mode,
      **error_details)
  return None


def _get_credentials(
    auth_mode: str,
    raw_email,
    raw_private_key,
) -> Optional[auth_credentials.Credentials]:
  """Returns credentials for authenticating with the Android Build API."""
  if auth_mode == _AUTH_MODE_IMPERSONATION:
    logs.debug(
        'AndroidBuildAPI using service account impersonation.',
        api_version=API_VERSION,
        auth_mode=auth_mode)
    impersonated_creds = credentials.get_impersonated_credentials(
        raw_email, ANDROID_BUILD_API_SCOPES)
    if impersonated_creds is None:
      logs.error(
          'Failed to create impersonated credentials for Android Build API.',
          api_version=API_VERSION,
          auth_mode=auth_mode)
    return impersonated_creds

  if not isinstance(raw_private_key, (str, bytes)):
    raise ValueError(
        'Android build service account private key must be a JSON string.')

  private_key = raw_private_key
  if isinstance(private_key, str) and private_key.startswith(
      db_config.BASE64_MARKER):
    encoded_key = private_key[len(db_config.BASE64_MARKER):].translate(
        _ASCII_WHITESPACE_TABLE)
    private_key = base64.b64decode(encoded_key, validate=True)

  logs.debug(
      'AndroidBuildAPI using service account private key.',
      api_version=API_VERSION,
      auth_mode=auth_mode)
  key_dict = json.loads(private_key)
  if not isinstance(key_dict, dict):
    raise ValueError(
        'Android build service account private key must be a JSON object.')

  try:
    sa_creds = service_account.Credentials.from_service_account_info(
        key_dict, scopes=ANDROID_BUILD_API_SCOPES)
  except (TypeError, cryptography_exceptions.UnsupportedAlgorithm) as exc:
    raise ValueError(
        'Unsupported or encrypted Android build service account private key.'
    ) from exc

  if isinstance(sa_creds, service_account.Credentials):
    signer_key = getattr(sa_creds.signer, '_key', None)
    if signer_key is not None and not isinstance(signer_key, rsa.RSAPrivateKey):
      raise ValueError(
          'Android build service account private key must be an RSA key.')

  return sa_creds


def _extract_safe_error_details(exc: Exception) -> dict[str, str | int]:
  """Extracts non-secret structured error fields for failure logs."""
  details: dict[str, str | int] = {'error_type': type(exc).__name__}
  if not isinstance(exc, auth_exceptions.RefreshError) or len(exc.args) < 2:
    return details

  raw_payload = exc.args[1]
  if isinstance(raw_payload, dict):
    payload = raw_payload
  elif (isinstance(raw_payload, (str, bytes)) and
        len(raw_payload) <= _MAX_ERROR_PAYLOAD_LENGTH):
    try:
      payload = json.loads(raw_payload)
    except ValueError:
      return details
  else:
    return details

  if not isinstance(payload, dict):
    return details

  error = payload.get('error')
  if isinstance(error, dict):
    code = error.get('code')
    if isinstance(code, int) and not isinstance(code, bool):
      details['error_code'] = code
    status = _sanitize_error_field(
        error.get('status'), _MAX_ERROR_STATUS_LENGTH)
    if status:
      details['error_status'] = status
    message = _sanitize_error_field(
        error.get('message'), _MAX_ERROR_MESSAGE_LENGTH)
    if message:
      details['error_message'] = message
  elif isinstance(error, str):
    status = _sanitize_error_field(error, _MAX_ERROR_STATUS_LENGTH)
    if status:
      details['error_status'] = status
    message = _sanitize_error_field(
        payload.get('error_description'), _MAX_ERROR_MESSAGE_LENGTH)
    if message:
      details['error_message'] = message

  return details


def _sanitize_error_field(raw_value, max_length: int) -> Optional[str]:
  """Returns a bounded single-line string if it contains no secret markers."""
  if not isinstance(raw_value,
                    str) or len(raw_value) > _MAX_ERROR_PAYLOAD_LENGTH:
    return None
  cleaned = ' '.join(raw_value.split())
  if not cleaned or _SENSITIVE_ERROR_PATTERN.search(cleaned):
    return None
  return cleaned[:max_length]


def _get_stable_build_info():
  """Return stable artifact for cuttlefish branch and target."""
  logs.debug('Reached get_stable_build_info')
  stable_build_info = STABLE_CUTTLEFISH_BUILD

  try:
    build_info_data = storage.read_data(DEFAULT_STABLE_CUTTLEFISH_BUILD_INFO)
    if build_info_data:
      logs.info('Loading stable cuttlefish image from %s' %
                DEFAULT_STABLE_CUTTLEFISH_BUILD_INFO)
      stable_build_info = json.loads(build_info_data)
  except Exception as e:
    logs.error('Error loading remote data: %s!\nUsing default build info!' % e)

  logs.info('Using stable cuttlefish image - %s' % stable_build_info)
  return stable_build_info


def get_latest_artifact_info(branch, target, signed=False, stable_build=False):
  """Return latest artifact for a branch and target."""
  if not _call_android_api_enabled():
    logs.debug(
        'Android build API is disabled by feature flag call_android_api.')
    return None

  client = _get_client()
  if not client:
    return None

  # TODO(https://github.com/google/clusterfuzz/issues/3950)
  # After stabilizing the Cuttlefish image, revert this
  if environment.is_android_cuttlefish() and stable_build:
    build_info = _get_stable_build_info()
    # Use tip-of-tree build if 'bid' is missing or 0.
    # Setting 'bid' to 0 in stable_build_info.json
    # allows for easy switching between stable build
    # and tip-of-tree builds.
    if 'bid' in build_info and build_info['bid'] != '0':
      return build_info

  builds = client.list_builds(branch, target, signed)

  if not builds:
    logs.error(
        'AndroidBuildAPI get_latest_artifact_info failed: no builds found.',
        api_version=API_VERSION,
        operation='get_latest_artifact_info',
        branch=branch,
        target=target,
        signed=signed,
        status='failed')
    return None

  build = builds['builds'][0]
  bid = build['buildId']
  target = build['target']['name']

  logs.info(
      'AndroidBuildAPI get_latest_artifact_info completed.',
      api_version=API_VERSION,
      operation='get_latest_artifact_info',
      branch=branch,
      target=target,
      signed=signed,
      build_id=bid,
      status='success')
  return {'bid': bid, 'branch': branch, 'target': target}


def get(bid, target, regex, output_directory, output_filename=None):
  """Return artifact for a given build id, target and file regex."""
  if not _call_android_api_enabled():
    return None

  client = _get_client()
  if not client:
    return None

  # Run the script to fetch the artifact.
  return _run_script(
      client=client,
      bid=bid,
      target=target,
      regex=regex,
      output_directory=output_directory,
      output_filename=output_filename)


def _run_script(client, bid, target, regex, output_directory, output_filename):
  """Download artifacts as specified."""
  artifacts = _get_artifacts_for_build(
      client=client, bid=bid, target=target, attempt_id='latest', regexp=regex)
  if not artifacts:
    logs.error(f'Artifact could not be fetched for target {target}, '
               f'build id {bid}.')
    return None

  regex = re.compile(regex)
  result = []

  for artifact in artifacts:
    artifact_name = artifact['name']

    # Exclude signature files.
    if artifact_name.endswith('.SIGN_INFO'):
      continue

    if regex.match(artifact_name):
      loop_result = _download_artifact(
          client=client,
          bid=bid,
          target=target,
          attempt_id='latest',
          name=artifact_name,
          output_directory=output_directory,
          output_filename=output_filename)

      if loop_result is not None:
        result.append(loop_result)

  return result
