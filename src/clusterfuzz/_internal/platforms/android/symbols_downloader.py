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


_VALID_DEVICE_BINARY_PATH_REGEX = re.compile(r'^/[A-Za-z0-9._+@~=/!-]+\Z')
_DOWNLOADED_SYMBOLS_SUBDIR = 'downloaded'
_DEVICE_FILES_SUBDIR = 'device'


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


def _get_binary_from_build_or_device(binary_path):
  """Look for binary on build server or on device."""
  if not _is_valid_device_binary_path(binary_path):
    logs.warning('Skipping invalid Android binary path: %s.' % binary_path)
    return None

  symbols_directory = environment.get_value('SYMBOLS_DIR')
  if not symbols_directory:
    return None
  relative_binary_path = binary_path.lstrip('/')

  # We didn't find the library locally in the build directory.
  # Try finding the library in the local system library cache.
  downloaded_symbols_directory = os.path.join(symbols_directory,
                                              _DOWNLOADED_SYMBOLS_SUBDIR)
  if (ensure_system_symbols(downloaded_symbols_directory) and
      (local_binary_path := utils.find_binary_path(downloaded_symbols_directory,
                                                   relative_binary_path)) and
      os.path.isfile(local_binary_path)):
    return local_binary_path

  # Mirror the device path under a separate subdir so pulled files don't
  # collide with each other or with downloaded symbols lookups.
  local_binary_path = os.path.join(symbols_directory, _DEVICE_FILES_SUBDIR,
                                   relative_binary_path)
  if not os.path.exists(local_binary_path):
    shell.create_directory(
        os.path.dirname(local_binary_path), create_intermediates=True)
    adb.run_command(['pull', binary_path, local_binary_path])
  if os.path.isfile(local_binary_path):
    return local_binary_path

  return None


def filter_binary_path(binary_path):
  """Filter binary path to provide local copy."""
  # LKL fuzzer name is not full path.
  is_android = environment.is_android()
  if is_android:
    # Skip symbolization when running it on bad entries like [stack:XYZ].
    if not _is_valid_device_binary_path(binary_path):
      return ''

  # Initialize some helper variables.
  build_directory = environment.get_value('BUILD_DIR')

  # Try to find the library in the build directory first.
  lookup_subpath = binary_path.lstrip('/') if is_android else binary_path
  if build_directory:
    local_binary_path = utils.find_binary_path(build_directory, lookup_subpath)
    if local_binary_path and os.path.isfile(local_binary_path):
      return local_binary_path

  # We should only download from the build server if we are Android.
  if is_android:
    local_binary_path = _get_binary_from_build_or_device(binary_path)
    if local_binary_path:
      return local_binary_path

  logs.error(f'Unable to find library {binary_path} for symbolization.')
  return ''


def resolve_apk_frame(
    binary_path: str,
    offset: str,
    apk_offset: str | None,
) -> tuple[str, str]:
  """Resolves an Android ``base.apk`` frame to a local ``.so`` and ELF vaddr.

  Reads the local ``APP_PATH`` APK without pulling from the device. Returns
  ``(binary_path, offset)`` unchanged when ``apk_offset`` is absent (e.g.
  ``libsigchain`` frames carrying an ELF ``rel_pc``), when the APK belongs to
  another package, or when no matching local ``.so`` exists in ``BUILD_DIR``.

  Args:
    binary_path: Device APK path parsed from a stack trace frame.
    offset: Hexadecimal frame offset parsed from ``(<binary>+<offset>)``.
    apk_offset: Optional hexadecimal APK mmap offset from ``(offset 0x...)``.

  Returns:
    ``(local_so_path, hex_vaddr)`` tuple, or ``(binary_path, offset)`` on
    failure so callers preserve ``base.apk`` in symbolized output.
  """
  if (apk_offset is None or not binary_path.startswith('/data/app/') or
      os.path.basename(binary_path) != 'base.apk'):
    return binary_path, offset

  pkg_name = environment.get_value('PKG_NAME')
  if (pkg_name and not os.path.basename(os.path.dirname(binary_path))
      .startswith('%s-' % pkg_name)):
    return binary_path, offset

  app_path = environment.get_value('APP_PATH')
  if not app_path:
    return binary_path, offset

  resolved = apk_symbol_resolver.resolve_apk_offset(app_path, int(offset, 16),
                                                    int(apk_offset, 16))
  if resolved is None:
    logs.warning(
        f'Unable to map APK offset {offset} (apk_offset={apk_offset}) in '
        f'{app_path}.')
    return binary_path, offset

  build_directory = environment.get_value('BUILD_DIR')
  member_basename = os.path.basename(resolved.member_path)
  local_so_path = (
      utils.find_binary_path(build_directory,
                             os.path.join('lib.unstripped', member_basename))
      if build_directory else None)
  if not local_so_path or not os.path.isfile(local_so_path):
    logs.error(
        f'Unable to find library {binary_path}!/{resolved.member_path} for '
        'symbolization.')
    return binary_path, offset

  return local_so_path, hex(resolved.vaddr)
