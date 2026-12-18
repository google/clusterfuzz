# Copyright 2020 Google LLC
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
"""Used to download Android symbols."""

import os
import re
import zipfile

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.android import adb
from clusterfuzz._internal.platforms.android import apk_symbol_resolver
from clusterfuzz._internal.platforms.android import app
from clusterfuzz._internal.platforms.android import fetch_artifact
from clusterfuzz._internal.platforms.android import kernel_utils
from clusterfuzz._internal.platforms.android import settings
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import shell

from . import constants


def get_repo_prop_archive_filename(build_id, target):
  return f'{target}-{build_id}-repo.prop'


def can_fetch_build_symbols() -> bool:
  """Return whether the current bot can fetch unbundled build symbols via
  fetch_artifact (unavailable in local development or on uworkers)."""
  return (not environment.get_value('LOCAL_DEVELOPMENT') and
          not environment.is_uworker())


def should_download_symbols():
  """Return True if we should continue to download symbols."""
  # We have archived symbols for google builds only.
  return can_fetch_build_symbols() and settings.is_google_device()


def download_artifact_if_needed(
    build_id, artifact_directory, artifact_archive_path,
    targets_with_type_and_san, artifact_file_name, output_filename_override):
  """Downloads artifact to actifacts_archive_path if needed"""
  # Delete existing symbols directory first.
  shell.remove_directory(artifact_directory, recreate=True)

  for target_with_type_and_san in targets_with_type_and_san:
    # Fetch the artifact now.
    fetch_artifact.get(build_id, target_with_type_and_san, artifact_file_name,
                       artifact_directory, output_filename_override)
    if os.path.exists(artifact_archive_path):
      break


def check_symbols_cached(build_params_check_path, build_params):
  # Check if we already have the symbols locally.
  cached_build_params = utils.read_data_from_file(
      build_params_check_path, eval_data=True)
  return cached_build_params and cached_build_params == build_params


def download_repo_prop_if_needed(symbols_directory, build_id, cache_target,
                                 targets_with_type_and_san, cache_type):
  """Downloads the repo.prop for a branch on a best-effort basis.

  The download is skipped when this bot can't fetch build artifacts (local
  development or uworkers) and failures are only logged, so callers must check
  whether the repo.prop exists in |symbols_directory| before using it.
  """
  if not can_fetch_build_symbols():
    return

  artifact_file_name = 'repo.prop'
  symbols_archive_filename = get_repo_prop_archive_filename(
      build_id, cache_target)
  output_filename_override = symbols_archive_filename
  # We create our own build_params for cache
  build_params = {
      'build_id': build_id,
      'target': cache_target,
      'type': cache_type
  }
  build_params_check_path = os.path.join(symbols_directory,
                                         '.cached_build_params')
  if check_symbols_cached(build_params_check_path, build_params):
    return

  symbols_archive_path = os.path.join(symbols_directory,
                                      symbols_archive_filename)
  download_artifact_if_needed(build_id, symbols_directory, symbols_archive_path,
                              targets_with_type_and_san, artifact_file_name,
                              output_filename_override)
  if not os.path.exists(symbols_archive_path):
    logs.error('Unable to locate repo.prop %s.' % symbols_archive_path)
    return

  # Store the artifact for later use or for use by other bots.
  utils.write_data_to_file(build_params, build_params_check_path)


def download_kernel_repo_prop_if_needed(symbols_directory):
  """Downloads the repo.prop for the kernel of a device"""
  if not should_download_symbols():
    return

  # For Android kernel we want to get the repro.prop
  # Note: kasan and non-kasan kernel should have the same repo.prop for a given
  # build_id.
  _, build_id = kernel_utils.get_kernel_hash_and_build_id()
  target = kernel_utils.get_kernel_name()
  if not build_id or not target:
    logs.error('Could not get kernel parameters, exiting.')
    return

  tool_suffix = environment.get_value('SANITIZER_TOOL_NAME')
  # Some kernels are just 'kernel', some are kernel_target
  if tool_suffix:
    targets_with_type_and_san = [
        f'kernel_{tool_suffix}', f'kernel_{tool_suffix}_{target}'
    ]
  else:
    targets_with_type_and_san = ['kernel', f'kernel_{target}']

  download_repo_prop_if_needed(symbols_directory, build_id, target,
                               targets_with_type_and_san, 'kernel')


def ensure_system_symbols(symbols_directory) -> bool:
  """Ensures system symbols for the current build are available locally.

  Downloads and extracts the system symbols archive if it is not already found
  in the local cache.

  Args:
    symbols_directory: Local directory where system symbols are extracted and
      cached.

  Returns:
    True if system symbols are cached or downloaded successfully; False if
    downloading is skipped, build parameters are missing, or fetching fails.
  """
  if not should_download_symbols():
    return False

  # Get the build fingerprint parameters.
  build_params = settings.get_build_parameters()
  if not build_params:
    logs.error('Unable to determine build parameters.')
    return False

  build_params_check_path = os.path.join(symbols_directory,
                                         '.cached_build_params')
  if check_symbols_cached(build_params_check_path, build_params):
    return True

  build_id = build_params.get('build_id')
  target = build_params.get('target')
  build_type = build_params.get('type')

  if environment.is_android() and \
  target not in constants.NO_RELEASE_CONFIGURATION_TARGET_LIST and \
  target not in constants.AUTOMOTIVE_TARGET_LIST:
    build_type = constants.RELEASE_CONFIGURATION + '-' + build_type

  if environment.is_android_auto() and \
  target in constants.AUTOMOTIVE_TARGET_LIST:
    build_type = constants.AUTOMOTIVE_RELEASE_CONFIGURATION + '-' + build_type

  if not build_id or not target or not build_type:
    logs.error('Null build parameters found, exiting.')
    return False

  symbols_archive_filename = f'{target}-symbols-{build_id}.zip'
  artifact_file_name = symbols_archive_filename
  output_filename_override = None

  # Include type and sanitizer information in the target.
  tool_suffix = environment.get_value('SANITIZER_TOOL_NAME')
  target_with_type_and_san = f'{target}-{build_type}'
  if tool_suffix and not tool_suffix in target_with_type_and_san:
    target_with_type_and_san += f'_{tool_suffix}'

  targets_with_type_and_san = [target_with_type_and_san]

  symbols_archive_path = os.path.join(symbols_directory,
                                      symbols_archive_filename)
  download_artifact_if_needed(build_id, symbols_directory, symbols_archive_path,
                              targets_with_type_and_san, artifact_file_name,
                              output_filename_override)
  if not os.path.exists(symbols_archive_path):
    logs.error('Unable to locate symbols archive %s.' % symbols_archive_path)
    return False

  with archive.open(symbols_archive_path) as reader:
    reader.extract_all(symbols_directory, trusted=True)
  shell.remove_file(symbols_archive_path)

  utils.write_data_to_file(build_params, build_params_check_path)
  return True


def download_trusty_symbols_if_needed(symbols_directory, app_name, bid):
  """Downloads and extracts Trusted App ELF files on a best-effort basis.

  The download is skipped when this bot can't fetch build artifacts (local
  development or uworkers) and failures are only logged, so callers must check
  whether lk.elf and the app ELF exist in |symbols_directory| before using them.
  """
  if not can_fetch_build_symbols():
    return

  ab_target = ''
  device = settings.get_build_parameters().get('target')
  if 'cheetah' in device or 'panther' in device:
    ab_target = 'cloudripper-fuzz-test-debug'
  elif 'oriole' in device or 'raven' in device or 'bluejay' in device:
    ab_target = 'slider-fuzz-test-debug'
  else:
    logs.error(f'Unsupported device {device}.')

  branch = 'polygon-trusty-whitechapel-master'
  if not bid:
    build_info = fetch_artifact.get_latest_artifact_info(branch, ab_target)
    if not build_info:
      logs.info(f'Unable to fetch build info for branch {branch} '
                f'and target {ab_target}.')
      return
    bid = build_info['bid']

  artifact_filename = f'{ab_target}-{bid}.syms.zip'
  symbols_archive_path = os.path.join(symbols_directory, artifact_filename)

  download_artifact_if_needed(bid, symbols_directory, symbols_archive_path,
                              [ab_target], artifact_filename, None)

  if not os.path.exists(symbols_archive_path):
    logs.error(f'Unable to locate symbols archive {symbols_archive_path}.')
    return

  with zipfile.ZipFile(symbols_archive_path, 'r') as symbols_zipfile:
    for filepath in symbols_zipfile.namelist():
      if f'{app_name}.syms.elf' in filepath:
        symbols_zipfile.extract(filepath, symbols_directory)
        os.rename(f'{symbols_directory}/{filepath}',
                  f'{symbols_directory}/{app_name}.syms.elf')
      if 'lk.elf' == filepath:
        symbols_zipfile.extract(filepath, symbols_directory)


_VALID_DEVICE_BINARY_PATH_REGEX = re.compile(r'^/[A-Za-z0-9._+@~=/-]+\Z')
_DOWNLOADED_SYMBOLS_SUBDIR = 'downloaded'
_DEVICE_FILES_SUBDIR = 'device'
_UNSTRIPPED_BUILD_SUBDIRS = ('lib.unstripped', 'exe.unstripped')


def _is_valid_device_binary_path(binary_path):
  """Returns True if |binary_path| is a safe absolute device file path."""
  if not binary_path or '(deleted)' in binary_path:
    return False
  if binary_path.endswith(
      '/') or not _VALID_DEVICE_BINARY_PATH_REGEX.match(binary_path):
    return False
  parts = binary_path.split('/')
  if any(part in ('', '.', '..') for part in parts[1:]):
    return False
  basename = parts[-1]
  return bool(basename) and not basename.startswith(('-', '.'))


def _parse_archive_member_path(binary_path: str) -> str | None:
  """Parses and validates an Android ``<container_path>!<member_path>`` path.

  Args:
    binary_path: Device binary path containing ``!``.

  Returns:
    Validated ``member_subpath`` with any single leading ``/`` stripped if both
    sides of ``!`` are safe paths; otherwise ``None``.
  """
  container_path, member_path = binary_path.split('!', 1)
  if not _is_valid_device_binary_path(container_path):
    return None
  if not member_path or '!' in member_path:
    return None
  member_subpath = member_path.removeprefix('/')
  if not _is_valid_device_binary_path('/%s' % member_subpath):
    return None
  return member_subpath


def _get_android_lookup_subpath(binary_path: str) -> str | None:
  """Validates an Android binary path and returns its relative lookup path.

  Supports both plain absolute device paths (e.g. ``/system/lib64/libc.so``)
  and archive member paths (e.g. ``/data/app/.../base.apk!/lib/x86_64/foo.so``).

  Args:
    binary_path: Raw binary path extracted from an Android stack trace.

  Returns:
    Validated relative subpath or ``None`` if ``binary_path`` is malformed.
  """
  if '!' in binary_path:
    return _parse_archive_member_path(binary_path)
  if not _is_valid_device_binary_path(binary_path):
    return None
  return binary_path.lstrip('/')


def _find_unstripped_binary_in_build_dir(build_directory: str,
                                         binary_filename: str) -> str | None:
  """Locates an unstripped binary at depth 0 or 1 inside ``build_directory``.

  Checks ``lib.unstripped/`` and ``exe.unstripped/`` directly under
  ``build_directory`` first, then under each immediate subdirectory in sorted
  order.

  Args:
    build_directory: Root build directory to search.
    binary_filename: Basename of the binary to locate.

  Returns:
    Path to the matching unstripped binary file if found, otherwise ``None``.
  """
  candidate_roots = [build_directory]
  try:
    with os.scandir(build_directory) as entries:
      candidate_roots.extend(
          sorted(entry.path for entry in entries if entry.is_dir()))
  except OSError as error:
    logs.warning(
        f'Unable to scan build directory {build_directory} for unstripped '
        f'binaries: {error}')
    return None

  for root in candidate_roots:
    for subdir in _UNSTRIPPED_BUILD_SUBDIRS:
      candidate = os.path.join(root, subdir, binary_filename)
      if os.path.isfile(candidate):
        return candidate
  return None


def _find_binary_in_build_dir(build_directory: str, lookup_subpath: str,
                              prefer_unstripped: bool) -> str | None:
  """Locates a binary file inside ``build_directory``.

  Args:
    build_directory: Root build directory to search.
    lookup_subpath: Relative path or filename of the binary to locate.
    prefer_unstripped: If True, check ``lib.unstripped/`` and
      ``exe.unstripped/`` before falling back to ``utils.find_binary_path``.

  Returns:
    Path to the matching binary file if found, otherwise ``None``.
  """
  if prefer_unstripped:
    unstripped_path = _find_unstripped_binary_in_build_dir(
        build_directory, os.path.basename(lookup_subpath))
    if unstripped_path:
      return unstripped_path

  local_binary_path = utils.find_binary_path(build_directory, lookup_subpath)
  if local_binary_path and os.path.isfile(local_binary_path):
    return local_binary_path
  return None


def _get_binary_from_downloaded_symbols(symbols_directory: str,
                                        lookup_subpath: str) -> str | None:
  """Looks up a binary in the local downloaded system symbols cache.

  Args:
    symbols_directory: Local ``SYMBOLS_DIR`` root directory.
    lookup_subpath: Relative path or filename of the binary to locate.

  Returns:
    Path to the matching symbol file if found, otherwise ``None``.
  """
  downloaded_symbols_directory = os.path.join(symbols_directory,
                                              _DOWNLOADED_SYMBOLS_SUBDIR)
  if (ensure_system_symbols(downloaded_symbols_directory) and
      (local_binary_path := utils.find_binary_path(downloaded_symbols_directory,
                                                   lookup_subpath)) and
      os.path.isfile(local_binary_path)):
    return local_binary_path
  return None


def _pull_binary_from_device(symbols_directory: str,
                             binary_path: str) -> str | None:
  """Pulls a device binary via adb into the mirrored device cache subdir.

  Args:
    symbols_directory: Local ``SYMBOLS_DIR`` root directory.
    binary_path: Device binary path to pull (must start with ``/`` and pass
      validation).

  Returns:
    Local path to the cached or pulled binary file if present, otherwise
    ``None``.
  """
  if not _is_valid_device_binary_path(binary_path):
    logs.warning('Skipping invalid Android binary path: %s.' % binary_path)
    return None

  # Mirror the device path under a separate subdir so pulled files don't
  # collide with each other or with downloaded symbols lookups.
  local_binary_path = os.path.join(symbols_directory, _DEVICE_FILES_SUBDIR,
                                   binary_path.lstrip('/'))
  if not os.path.exists(local_binary_path):
    shell.create_directory(
        os.path.dirname(local_binary_path), create_intermediates=True)
    adb.run_command(['pull', binary_path, local_binary_path])
  if os.path.isfile(local_binary_path):
    return local_binary_path
  return None


def filter_binary_path(binary_path: str, apk_offset: int | None = None) -> str:
  """Resolves a stack-frame binary path to a local file for symbolization.

  On Android, validates binary_path first, resolves .apk frames offline via
  apk_offset (never adb-pulling an APK), and otherwise searches BUILD_DIR,
  downloaded system symbols in SYMBOLS_DIR, and an adb pull cache in order.

  Args:
    binary_path: Binary path extracted from a stack frame.
    apk_offset: Optional byte offset into an Android APK from the frame's
      "(offset 0x...)" tag.

  Returns:
    Path to a local binary suitable for symbolization, or '' if unresolved.
  """
  is_android = environment.is_android()
  if is_android:
    # Skip symbolization when running it on bad entries like [stack:XYZ].
    lookup_subpath = _get_android_lookup_subpath(binary_path)
    if not lookup_subpath:
      return ''
    if binary_path.endswith('.apk'):
      if apk_offset is None:
        return ''
      return resolve_apk_frame(binary_path, apk_offset)
  else:
    lookup_subpath = binary_path

  # Try to find the library in the build directory first.
  build_directory = environment.get_value('BUILD_DIR')
  if build_directory:
    local_binary_path = _find_binary_in_build_dir(
        build_directory, lookup_subpath, prefer_unstripped=is_android)
    if local_binary_path:
      return local_binary_path

  # We should only download from the build server if we are Android.
  if is_android and (symbols_directory := environment.get_value('SYMBOLS_DIR')):
    local_binary_path = _get_binary_from_downloaded_symbols(
        symbols_directory, lookup_subpath)
    if not local_binary_path and '!' not in binary_path:
      # Archive member paths (e.g. base.apk!/lib/...) cannot be pulled via adb.
      local_binary_path = _pull_binary_from_device(symbols_directory,
                                                   binary_path)
    if local_binary_path:
      return local_binary_path

  logs.error(f'Unable to find library {binary_path} for symbolization.')
  return ''


def _matches_target_package(binary_path: str) -> bool:
  """Returns whether binary_path belongs to the target Android package.

  Args:
    binary_path: Device APK path from a stack frame.

  Returns:
    True if the target package name is known and binary_path's parent directory
    starts with "<package_name>-", otherwise False.
  """
  # The app under test is installed under .../<package_name>-<suffix>/.
  package_name = app.get_package_name()
  package_dir = os.path.basename(os.path.dirname(binary_path))
  return bool(package_name and package_dir.startswith('%s-' % package_name))


def resolve_apk_frame(binary_path: str, apk_offset: int) -> str:
  """Resolves an Android APK frame to a local binary in BUILD_DIR.

  Resolves frames in the target package's installed APK whose apk_offset points
  to an uncompressed ELF entry found in BUILD_DIR, preferring unstripped build
  libraries over stripped copies.

  Args:
    binary_path: Device APK path from the stack frame.
    apk_offset: Byte offset into the APK from the frame's "(offset 0x...)" tag.

  Returns:
    Path to the matching local binary in BUILD_DIR, or '' if unresolved.
  """
  if not _matches_target_package(binary_path):
    return ''

  app_path = environment.get_value('APP_PATH')
  if not app_path or not app_path.endswith('.apk'):
    return ''

  build_directory = environment.get_value('BUILD_DIR')
  if not build_directory:
    return ''

  library_path = apk_symbol_resolver.find_library_at_offset(
      app_path, apk_offset)
  if library_path is None:
    return ''

  if not _is_valid_device_binary_path('/%s' % library_path.removeprefix('/')):
    return ''

  local_binary_path = _find_binary_in_build_dir(
      build_directory, library_path, prefer_unstripped=True)
  if local_binary_path:
    return local_binary_path

  logs.error(f'Unable to find library {binary_path}!/{library_path} for '
             'symbolization.')
  return ''
