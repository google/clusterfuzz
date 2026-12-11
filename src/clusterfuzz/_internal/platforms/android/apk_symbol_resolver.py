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
"""Resolves Android APK mmap offsets to embedded .so entries and ELF vaddrs."""

import dataclasses
import functools
import os
import struct
import zipfile

from clusterfuzz._internal.metrics import logs

_ZIP_LOCAL_HEADER_SIZE = 30


@dataclasses.dataclass(frozen=True)
class ApkLibraryEntry:
  """An uncompressed (ZIP_STORED) shared library inside an APK archive.

  Attributes:
    data_offset: Byte offset in the APK where the library payload begins.
    size: Size of the library payload in bytes.
    member_path: Archive member path (e.g. ``lib/arm64-v8a/libchrome.so``).
  """

  data_offset: int
  size: int
  member_path: str

  def contains_offset(self, byte_offset: int) -> bool:
    """Returns whether ``byte_offset`` falls in this library's APK range."""
    return self.data_offset <= byte_offset < self.data_offset + self.size


@dataclasses.dataclass(frozen=True)
class ResolvedApkFrame:
  """Result of mapping an APK frame offset to an embedded shared library.

  Attributes:
    member_path: Archive member path of the matched ``.so`` library.
    vaddr: Resolved ELF virtual address within the shared library.
  """

  member_path: str
  vaddr: int


@functools.lru_cache(maxsize=8)
def _read_stored_so_entries_cached(
    apk_path: str,
    st_ino: int,
    st_mtime_ns: int,
    st_size: int,
) -> tuple[ApkLibraryEntry, ...]:
  """Reads uncompressed ZIP_STORED ``.so`` ranges from an APK archive.

  Reads each entry's 30-byte ZIP Local File Header at ``info.header_offset`` so
  zipalign extra-field padding is reflected in ``data_offset``.
  """
  del st_ino, st_mtime_ns, st_size
  entries = []
  try:
    with open(apk_path, 'rb') as apk_file:
      with zipfile.ZipFile(apk_file, 'r') as apk_zip:
        stored_so_infos = [
            info for info in apk_zip.infolist()
            if (info.compress_type == zipfile.ZIP_STORED and
                info.filename.endswith('.so'))
        ]
      for info in stored_so_infos:
        apk_file.seek(info.header_offset)
        local_header = apk_file.read(_ZIP_LOCAL_HEADER_SIZE)
        name_length, extra_length = struct.unpack_from('<HH', local_header, 26)
        data_offset = (
            info.header_offset + _ZIP_LOCAL_HEADER_SIZE + name_length +
            extra_length)
        entries.append(
            ApkLibraryEntry(
                data_offset=data_offset,
                size=info.file_size,
                member_path=info.filename))
  except (OSError, zipfile.BadZipFile, struct.error) as e:
    logs.warning(f'Failed to index APK {apk_path}: {e}')
    return ()
  return tuple(entries)


def get_stored_so_entries(apk_path: str) -> tuple[ApkLibraryEntry, ...]:
  """Returns cached uncompressed ``.so`` entries for ``apk_path``.

  Cache entries are keyed by file metadata so replacing the APK on disk
  invalidates stale archive offsets.

  Args:
    apk_path: Path to the local APK archive.

  Returns:
    Tuple of ``ApkLibraryEntry`` records, or an empty tuple if ``apk_path``
    cannot be read or is not a valid ZIP archive.
  """
  try:
    stat_result = os.stat(apk_path)
  except OSError:
    return ()
  return _read_stored_so_entries_cached(apk_path, stat_result.st_ino,
                                        stat_result.st_mtime_ns,
                                        stat_result.st_size)


def resolve_apk_offset(
    apk_path: str,
    offset: int,
    apk_offset: int,
) -> ResolvedApkFrame | None:
  """Maps an APK frame offset to an embedded ``.so`` member and ELF vaddr.

  Chromium Android builds link with ``-Wl,--no-rosegment`` (crbug.com/919499),
  so the executable ``PT_LOAD`` segment has ``p_offset == p_vaddr == 0``. That
  unifies both ``debuggerd`` (``apk_offset == data_offset``) and Chrome
  ``base::debug::StackTrace`` (``apk_offset > data_offset``) into one formula:
  ``vaddr = (apk_offset - entry.data_offset) + offset``.

  Args:
    apk_path: Path to the local APK archive.
    offset: Frame offset parsed from ``(<binary>+<offset>)``.
    apk_offset: APK mmap offset parsed from trailing ``(offset 0x...)``.

  Returns:
    ``ResolvedApkFrame`` if a stored ``.so`` entry covers ``apk_offset``,
    otherwise ``None``.
  """
  for entry in get_stored_so_entries(apk_path):
    if entry.contains_offset(apk_offset):
      return ResolvedApkFrame(
          member_path=entry.member_path,
          vaddr=(apk_offset - entry.data_offset) + offset)
  return None
