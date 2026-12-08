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

import functools
import os
import re
import struct
import zipfile

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.android import adb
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
_ZIP_LOCAL_HEADER_SIGNATURE = b'PK\x03\x04'
_ZIP_LOCAL_HEADER_SIZE = 30
_ELF_MAGIC = b'\x7fELF'
_ELF_CLASS_32 = 1
_ELF_CLASS_64 = 2
_ELF_DATA_LSB = 1
_ELF_DATA_MSB = 2
_ELF_PT_LOAD = 1
_ELF_PF_X = 1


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


def _parse_apk_member_path(binary_path: str) -> tuple[str, str] | None:
  """Parses and validates an Android ``<apk_path>!<member_path>`` path.

  Args:
    binary_path: Device binary path containing ``!``.

  Returns:
    ``(apk_path, member_subpath)`` with any single leading ``/`` stripped from
    ``member_subpath`` if both sides are safe paths and ``apk_path`` ends with
    ``.apk``; otherwise ``None``.
  """
  if '!' not in binary_path:
    return None
  apk_path, member_path = binary_path.split('!', 1)
  if not apk_path.endswith('.apk'):
    return None
  if not _is_valid_device_binary_path(apk_path):
    return None
  if not member_path or '!' in member_path:
    return None
  member_subpath = member_path.removeprefix('/')
  if not _is_valid_device_binary_path('/%s' % member_subpath):
    return None
  return apk_path, member_subpath


def _find_unstripped_in_build_dir(build_directory: str,
                                  binary_filename: str) -> str | None:
  """Searches ``build_directory`` for an unstripped binary copy.

  Checks ``<build_directory>/<subdir>/<binary_filename>`` first. Only when no
  top-level unstripped directory exists in ``build_directory``, also checks one
  wrapper directory level down (``<build_directory>/<entry>/<subdir>/...``)
  for each subdir in ``_UNSTRIPPED_BUILD_SUBDIRS``.

  Args:
    build_directory: Root build directory to search.
    binary_filename: Basename of the binary to locate.

  Returns:
    Path to the matching unstripped file if found, otherwise ``None``.
  """
  if not binary_filename:
    return None

  has_top_level_unstripped_dir = False
  for subdir in _UNSTRIPPED_BUILD_SUBDIRS:
    subdir_path = os.path.join(build_directory, subdir)
    if os.path.isdir(subdir_path):
      has_top_level_unstripped_dir = True
      candidate = os.path.join(subdir_path, binary_filename)
      if os.path.isfile(candidate):
        return candidate

  if has_top_level_unstripped_dir:
    return None

  try:
    with os.scandir(build_directory) as entries:
      child_dirs = sorted(entry.path for entry in entries if entry.is_dir())
  except OSError:
    return None

  for subdir in _UNSTRIPPED_BUILD_SUBDIRS:
    for child_dir in child_dirs:
      candidate = os.path.join(child_dir, subdir, binary_filename)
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
    unstripped_path = _find_unstripped_in_build_dir(
        build_directory, os.path.basename(lookup_subpath))
    if unstripped_path:
      return unstripped_path

  local_binary_path = utils.find_binary_path(build_directory, lookup_subpath)
  if local_binary_path and os.path.isfile(local_binary_path):
    return local_binary_path
  return None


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


def filter_binary_path(binary_path: str) -> str:
  """Filter binary path to provide local copy."""
  # LKL fuzzer name is not full path.
  is_android = environment.is_android()
  build_directory = environment.get_value('BUILD_DIR')

  if is_android and '!' in binary_path:
    parsed = _parse_apk_member_path(binary_path)
    if not parsed:
      return ''
    _, member_subpath = parsed
    if build_directory:
      local_binary_path = _find_binary_in_build_dir(
          build_directory, member_subpath, prefer_unstripped=True)
      if local_binary_path:
        return local_binary_path
    logs.error(f'Unable to find library {binary_path} for symbolization.')
    return ''

  if is_android:
    # Skip symbolization when running it on bad entries like [stack:XYZ].
    if not _is_valid_device_binary_path(binary_path):
      return ''

  # Try to find the library in the build directory first.
  lookup_subpath = binary_path.lstrip('/') if is_android else binary_path
  if build_directory:
    local_binary_path = _find_binary_in_build_dir(
        build_directory, lookup_subpath, prefer_unstripped=is_android)
    if local_binary_path:
      return local_binary_path

  # We should only download from the build server if we are Android.
  if is_android:
    local_binary_path = _get_binary_from_build_or_device(binary_path)
    if local_binary_path:
      return local_binary_path

  logs.error(f'Unable to find library {binary_path} for symbolization.')
  return ''


@functools.lru_cache(maxsize=8)
def _read_apk_so_entries_cached(
    apk_path: str,
    st_ino: int,
    st_mtime_ns: int,
    st_size: int,
) -> tuple[tuple[int, int, str], ...]:
  """Reads uncompressed STORED ``.so`` data ranges from an APK archive.

  Reads each entry's 30-byte ZIP Local File Header at ``info.header_offset``
  so zipalign extra-field padding is reflected in the computed data offset.

  Args:
    apk_path: Path to the local APK archive.
    st_ino: File inode number for cache invalidation.
    st_mtime_ns: File modification time in nanoseconds for cache invalidation.
    st_size: File size in bytes for cache invalidation.

  Returns:
    Tuple of ``(data_offset, end_offset, member_filename)`` for every STORED
    non-empty ``.so`` entry in the archive.
  """
  del st_ino, st_mtime_ns, st_size
  entries = []
  try:
    with open(apk_path, 'rb') as apk_file:
      with zipfile.ZipFile(apk_file, 'r') as apk_zip:
        candidates = [(info.header_offset, info.file_size, info.filename)
                      for info in apk_zip.infolist()
                      if (info.compress_type == zipfile.ZIP_STORED and
                          info.file_size > 0 and info.filename.endswith('.so'))]
      for header_offset, file_size, filename in candidates:
        apk_file.seek(header_offset)
        local_header = apk_file.read(_ZIP_LOCAL_HEADER_SIZE)
        if (len(local_header) < _ZIP_LOCAL_HEADER_SIZE or
            local_header[:4] != _ZIP_LOCAL_HEADER_SIGNATURE):
          continue
        name_len, extra_len = struct.unpack_from('<HH', local_header, 26)
        data_offset = (
            header_offset + _ZIP_LOCAL_HEADER_SIZE + name_len + extra_len)
        entries.append((data_offset, data_offset + file_size, filename))
  except (OSError, zipfile.BadZipFile, struct.error) as exc:
    logs.warning(f'Failed to index APK {apk_path}: {exc}')
    return ()
  return tuple(entries)


def _get_apk_so_entries(apk_path: str) -> tuple[tuple[int, int, str], ...]:
  """Returns cached STORED ``.so`` ``(data_offset, end_offset, name)`` tuples.

  Args:
    apk_path: Path to the local APK archive.

  Returns:
    Tuple of ``(data_offset, end_offset, member_filename)`` entries, or empty
    tuple if ``apk_path`` cannot be read.
  """
  try:
    st = os.stat(apk_path)
  except OSError:
    return ()
  return _read_apk_so_entries_cached(apk_path, st.st_ino, st.st_mtime_ns,
                                     st.st_size)


@functools.lru_cache(maxsize=32)
def _read_elf_load_segments_cached(
    elf_path: str,
    st_ino: int,
    st_mtime_ns: int,
    st_size: int,
) -> tuple[tuple[int, int, int, int], ...]:
  """Parses ``PT_LOAD`` program headers from an ELF32 or ELF64 binary.

  Args:
    elf_path: Path to the local ELF binary.
    st_ino: File inode number for cache invalidation.
    st_mtime_ns: File modification time in nanoseconds for cache invalidation.
    st_size: File size in bytes for cache invalidation and bounds checks.

  Returns:
    Tuple of ``(p_offset, p_vaddr, p_filesz, p_flags)`` for each ``PT_LOAD``
    segment, or empty tuple if the file is not a valid ELF binary.
  """
  del st_ino, st_mtime_ns
  try:
    with open(elf_path, 'rb') as elf_file:
      ehdr = elf_file.read(64)
      if len(ehdr) < 52 or ehdr[:4] != _ELF_MAGIC:
        return ()

      ei_class = ehdr[4]
      ei_data = ehdr[5]
      if ei_data == _ELF_DATA_LSB:
        endian = '<'
      elif ei_data == _ELF_DATA_MSB:
        endian = '>'
      else:
        return ()

      if ei_class == _ELF_CLASS_32:
        (e_phoff,) = struct.unpack_from('%sI' % endian, ehdr, 28)
        e_phentsize, e_phnum = struct.unpack_from('%sHH' % endian, ehdr, 42)
        min_phentsize = 32
      elif ei_class == _ELF_CLASS_64:
        if len(ehdr) < 64:
          return ()
        (e_phoff,) = struct.unpack_from('%sQ' % endian, ehdr, 32)
        e_phentsize, e_phnum = struct.unpack_from('%sHH' % endian, ehdr, 54)
        min_phentsize = 56
      else:
        return ()

      if (e_phentsize < min_phentsize or e_phnum == 0 or
          e_phoff + e_phentsize * e_phnum > st_size):
        return ()

      elf_file.seek(e_phoff)
      phdr_table = elf_file.read(e_phentsize * e_phnum)
  except (OSError, struct.error) as exc:
    logs.warning(f'Failed to read ELF headers from {elf_path}: {exc}')
    return ()

  segments = []
  phdr_fmt = '%sIIIIIII' % endian if ei_class == _ELF_CLASS_32 else (
      '%sIIQQQQ' % endian)
  for index in range(e_phnum):
    entry_offset = index * e_phentsize
    if entry_offset + min_phentsize > len(phdr_table):
      break
    if ei_class == _ELF_CLASS_32:
      (p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags) = struct.unpack_from(
          phdr_fmt, phdr_table, entry_offset)
    else:
      p_type, p_flags, p_offset, p_vaddr, _, p_filesz = struct.unpack_from(
          phdr_fmt, phdr_table, entry_offset)
    if p_type == _ELF_PT_LOAD:
      segments.append((p_offset, p_vaddr, p_filesz, p_flags))
  return tuple(segments)


def _get_elf_load_segments(elf_path: str,
                          ) -> tuple[tuple[int, int, int, int], ...]:
  """Returns cached ``PT_LOAD`` segments for ``elf_path``.

  Args:
    elf_path: Path to the local ELF binary.

  Returns:
    Tuple of ``(p_offset, p_vaddr, p_filesz, p_flags)`` entries, or empty tuple
    if the file cannot be read or is not a valid ELF binary.
  """
  try:
    st = os.stat(elf_path)
  except OSError:
    return ()
  return _read_elf_load_segments_cached(elf_path, st.st_ino, st.st_mtime_ns,
                                        st.st_size)


def _elf_file_offset_to_vaddr(elf_path: str, file_offset: int) -> int | None:
  """Translates an ELF file offset to a virtual address via ``PT_LOAD``.

  Prefers executable (``PF_X``) segments when multiple ``PT_LOAD`` segments
  cover ``file_offset``.

  Args:
    elf_path: Path to the local ELF binary.
    file_offset: Byte offset within the ELF file.

  Returns:
    Virtual address corresponding to ``file_offset``, or ``None`` if no
    ``PT_LOAD`` segment covers ``file_offset`` or the ELF cannot be parsed.
  """
  fallback_vaddr = None
  for p_offset, p_vaddr, p_filesz, p_flags in _get_elf_load_segments(elf_path):
    if p_offset <= file_offset < p_offset + p_filesz:
      vaddr = p_vaddr + (file_offset - p_offset)
      if p_flags & _ELF_PF_X:
        return vaddr
      if fallback_vaddr is None:
        fallback_vaddr = vaddr
  return fallback_vaddr


def _is_valid_elf_vaddr(elf_path: str, vaddr: int) -> bool:
  """Returns whether ``vaddr`` falls within a ``PT_LOAD`` segment.

  Args:
    elf_path: Path to the local ELF binary.
    vaddr: Virtual address to validate.

  Returns:
    True if any ``PT_LOAD`` segment covers ``vaddr``, otherwise False.
  """
  return any(p_vaddr <= vaddr < p_vaddr + p_filesz
             for _, p_vaddr, p_filesz, _ in _get_elf_load_segments(elf_path))


def _resolve_local_apk_path(device_apk_path: str) -> str | None:
  """Resolves a device ``/data/app/.../*.apk`` path to a local APK file.

  Never resolves system/APEX/vendor/product APKs and never falls back to
  ``APP_PATH`` for non-``base.apk`` files (such as ``split_*.apk``).

  Args:
    device_apk_path: Validated absolute device path ending in ``.apk``.

  Returns:
    Local APK path if resolved, otherwise ``None``.
  """
  if (not device_apk_path.startswith('/data/app/') or
      not device_apk_path.endswith('.apk')):
    return None

  pkg_name = environment.get_value('PKG_NAME')
  if pkg_name:
    path_segments = device_apk_path.split('/')[3:-1]
    pkg_prefix = '%s-' % pkg_name
    if not any(part == pkg_name or part.startswith(pkg_prefix)
               for part in path_segments):
      return None

  apk_basename = os.path.basename(device_apk_path)
  if apk_basename == 'base.apk':
    app_path = environment.get_value('APP_PATH')
    if app_path and app_path.endswith('.apk') and os.path.isfile(app_path):
      return app_path
    return None

  build_directory = environment.get_value('BUILD_DIR')
  if not build_directory:
    return None
  local_apk_path = utils.find_binary_path(build_directory, apk_basename)
  if local_apk_path and os.path.isfile(local_apk_path):
    return local_apk_path
  return None


def _find_apk_so_for_offset(
    apk_path: str,
    offset: int,
    apk_offset: int | None,
) -> tuple[str, int, bool] | None:
  """Maps an APK frame offset to ``(member_filename, elf_offset, is_vaddr)``.

  Args:
    apk_path: Path to the local APK archive.
    offset: Frame offset parsed from ``(<binary>+<offset>)``.
    apk_offset: Optional APK mmap offset from trailing ``(offset 0x...)``.

  Returns:
    ``(member_filename, elf_offset, is_vaddr)`` if a STORED ``.so`` entry
    covers the lookup offset, otherwise ``None``. When ``is_vaddr`` is True
    (``apk_offset == data_offset``), ``elf_offset`` is already an ELF virtual
    address; otherwise it is an ELF file offset bounded by the entry's size.
  """
  lookup_offset = apk_offset if apk_offset is not None else offset
  for data_offset, end_offset, member_filename in _get_apk_so_entries(apk_path):
    if data_offset <= lookup_offset < end_offset:
      if apk_offset is not None and apk_offset == data_offset:
        if offset >= 0:
          return member_filename, offset, True
        return None
      file_size = end_offset - data_offset
      if apk_offset is not None:
        elf_file_offset = (apk_offset - data_offset) + offset
      else:
        elf_file_offset = offset - data_offset
      if 0 <= elf_file_offset < file_size:
        return member_filename, elf_file_offset, False
      return None
  return None


def resolve_binary_and_offset(
    binary_path: str,
    offset: str,
    apk_offset: str | None = None,
) -> tuple[str, str]:
  """Resolves a binary path and frame offset for offline symbolization.

  On Android, translates ``.apk`` frames to the corresponding local ``.so`` in
  ``BUILD_DIR`` and its ELF virtual address without pulling APKs from the
  device. Supports three APK offset conventions:
    - ``apk_offset == data_offset``: ``offset`` is already an ELF virtual
      address (e.g., ``debuggerd``/``libunwindstack`` ``map_elf_start_offset``
      or VMA 0 at ``p_offset == 0``), validated against ``PT_LOAD`` ranges.
    - ``apk_offset > data_offset``: ``offset`` is VMA-relative to an intra-ELF
      mmap (Chrome ``base::debug::StackTrace``), mapped via
      ``(apk_offset - data_offset) + offset`` and ``PT_LOAD``.
    - ``apk_offset is None``: ``offset`` is APK-file-relative (ASan), mapped
      via ``offset - data_offset`` and ``PT_LOAD``.

  All other paths delegate to ``filter_binary_path``.

  Args:
    binary_path: Binary path parsed from a stack trace frame.
    offset: Hexadecimal frame offset from ``(<binary>+<offset>)``.
    apk_offset: Optional hexadecimal APK mmap offset from ``(offset 0x...)``.

  Returns:
    ``(local_binary_path, symbolizer_offset)`` tuple; ``local_binary_path`` is
    ``''`` when the binary or APK offset cannot be resolved.
  """
  if (environment.is_android() and '!' not in binary_path and
      binary_path.endswith('.apk')):
    if not _is_valid_device_binary_path(binary_path):
      return '', offset

    local_apk_path = _resolve_local_apk_path(binary_path)
    if not local_apk_path:
      logs.warning(f'Unable to resolve local APK for {binary_path}.')
      return '', offset

    try:
      parsed_offset = int(offset, 16)
      parsed_apk_offset = int(apk_offset,
                              16) if apk_offset is not None else None
    except ValueError:
      return '', offset

    if parsed_offset < 0 or (parsed_apk_offset is not None and
                             parsed_apk_offset < 0):
      return '', offset

    matched = _find_apk_so_for_offset(local_apk_path, parsed_offset,
                                      parsed_apk_offset)
    if not matched:
      logs.warning(
          f'Unable to map APK offset {offset} (apk_offset={apk_offset}) in '
          f'{local_apk_path}.')
      return '', offset

    member_filename, elf_offset, is_vaddr = matched
    member_subpath = member_filename.removeprefix('/')
    if not _is_valid_device_binary_path('/%s' % member_subpath):
      return '', offset

    build_directory = environment.get_value('BUILD_DIR')
    local_so_path = (
        _find_binary_in_build_dir(
            build_directory, member_subpath, prefer_unstripped=True)
        if build_directory else None)
    if not local_so_path:
      logs.error(f'Unable to find library {binary_path}!/{member_subpath} for '
                 'symbolization.')
      return '', offset

    if is_vaddr:
      if not _is_valid_elf_vaddr(local_so_path, elf_offset):
        logs.warning(f'Unable to validate ELF vaddr {hex(elf_offset)} in '
                     f'{local_so_path}.')
        return '', offset
      return local_so_path, hex(elf_offset)

    elf_vaddr = _elf_file_offset_to_vaddr(local_so_path, elf_offset)
    if elf_vaddr is None:
      logs.warning(f'Unable to map file offset {hex(elf_offset)} in '
                   f'{local_so_path}.')
      return '', offset

    return local_so_path, hex(elf_vaddr)

  return filter_binary_path(binary_path), offset
