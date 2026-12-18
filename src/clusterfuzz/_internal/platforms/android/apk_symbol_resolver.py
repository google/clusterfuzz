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
"""Resolves Android APK frame offsets to embedded ELF binary paths."""

from collections.abc import Mapping
import dataclasses
import functools
import os
import struct
import types
from typing import BinaryIO
import zipfile

from clusterfuzz._internal.metrics import logs

# ELF header identification bytes
# (https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html).
_ELF_HEADER = b'\x7fELF'

# ZIP Local File Header signature and layout (section 4.3.7 of the PKWARE ZIP
# specification, https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT):
_ZIP_LOCAL_HEADER = struct.Struct('<4s22xHH')
_ZIP_LOCAL_HEADER_SIGNATURE = b'PK\x03\x04'

# Maximum number of APK offset indices kept in memory per process. Correctness
# relies only on the stat-based cache key. In practice one entry is live at a
# time: build_manager.set_environment_vars chmods APP_PATH on every build setup
# (bumping ctime_ns), so the index is rebuilt once per task and older entries
# age out of the LRU.
_APK_INDEX_CACHE_SIZE = 16


@dataclasses.dataclass(frozen=True)
class _ApkCacheKey:
  """Identifies a specific on-disk version of an APK archive."""

  path: str
  size: int
  mtime_ns: int
  device: int
  inode: int
  ctime_ns: int


def _get_entry_payload_offset(apk_file: BinaryIO, entry: zipfile.ZipInfo,
                              apk_size: int) -> int | None:
  """Returns the file offset where an APK entry's payload begins.

  Android APK page-alignment padding is written after the local file header,
  so this reads the local file header directly.

  Args:
    apk_file: Open binary file object for the APK archive.
    entry: ZipFile Central-directory entry.
    apk_size: Size of the APK archive in bytes.

  Returns:
    Byte offset of the entry's payload in apk_file, or None if the local file
    header is missing, truncated, or has an invalid signature.
  """
  if not 0 <= entry.header_offset < apk_size:
    return None
  apk_file.seek(entry.header_offset)
  header = apk_file.read(_ZIP_LOCAL_HEADER.size)
  if len(header) < _ZIP_LOCAL_HEADER.size:
    return None
  signature, name_length, extra_length = _ZIP_LOCAL_HEADER.unpack(header)
  if signature != _ZIP_LOCAL_HEADER_SIGNATURE:
    return None
  return (
      entry.header_offset + _ZIP_LOCAL_HEADER.size + name_length + extra_length)


def _get_apk_cache_key(apk_path: str) -> _ApkCacheKey | None:
  """Returns a cache key for apk_path, or None for a 0-byte stub APK."""
  apk_stat = os.stat(apk_path)
  if apk_stat.st_size == 0:
    return None
  return _ApkCacheKey(
      path=apk_path,
      size=apk_stat.st_size,
      mtime_ns=apk_stat.st_mtime_ns,
      device=apk_stat.st_dev,
      inode=apk_stat.st_ino,
      ctime_ns=apk_stat.st_ctime_ns)


def _is_candidate_elf_entry(entry: zipfile.ZipInfo) -> bool:
  """Returns True if entry is stored and large enough for an ELF header."""
  return (entry.compress_type == zipfile.ZIP_STORED and
          entry.file_size >= len(_ELF_HEADER))


def _has_elf_header_at_offset(apk_file: BinaryIO, payload_offset: int) -> bool:
  """Returns True if the bytes at payload_offset start with an ELF header."""
  apk_file.seek(payload_offset)
  return apk_file.read(len(_ELF_HEADER)) == _ELF_HEADER


@functools.lru_cache(maxsize=_APK_INDEX_CACHE_SIZE)
def _index_apk_elf_libraries(cache_key: _ApkCacheKey) -> Mapping[int, str]:
  """Builds an immutable mapping of payload start offset to ELF entry path."""
  elf_libraries_by_offset: dict[int, str] = {}
  with open(cache_key.path,
            'rb') as apk_file, zipfile.ZipFile(apk_file) as apk_zip:
    for entry in apk_zip.infolist():
      if not _is_candidate_elf_entry(entry):
        continue
      payload_offset = _get_entry_payload_offset(apk_file, entry,
                                                 cache_key.size)
      if payload_offset is None:
        continue
      if (payload_offset not in elf_libraries_by_offset and
          _has_elf_header_at_offset(apk_file, payload_offset)):
        elf_libraries_by_offset[payload_offset] = entry.filename
  return types.MappingProxyType(elf_libraries_by_offset)


def clear_cache() -> None:
  """Clears the cached APK ELF offset indices."""
  _index_apk_elf_libraries.cache_clear()


def find_library_at_offset(apk_path: str, apk_offset: int) -> str | None:
  """Finds the ELF entry whose payload starts at apk_offset in an APK archive.

  Android maps uncompressed native binaries directly from the APK and records
  their payload start offset in stack frames. Given an APK byte offset, this
  locates the stored entry whose payload starts at that offset and begins with
  an ELF header.

  Args:
    apk_path: Path to the local APK archive.
    apk_offset: Byte offset into the APK archive.

  Returns:
    The archive entry path if an ELF binary starts at apk_offset, otherwise
    None.
  """
  try:
    cache_key = _get_apk_cache_key(apk_path)
    if cache_key is None:
      return None
    elf_libraries_by_offset = _index_apk_elf_libraries(cache_key)
  except (OSError, ValueError, zipfile.BadZipFile, struct.error) as e:
    logs.warning(
        '[Symbolization] Failed to inspect APK.',
        apk_path=apk_path,
        error=str(e))
    return None
  return elf_libraries_by_offset.get(apk_offset)
