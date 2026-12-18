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

import struct
import zipfile

# ELF header magic bytes
# (https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html).
_ELF_MAGIC = b'\x7fELF'

# ZIP Local File Header layout (section 4.3.7 of the PKWARE ZIP specification,
# https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT): skip the first
# 26 fixed bytes, then read the 2-byte filename length and 2-byte extra field
# length (30-byte fixed header total).
_ZIP_LOCAL_HEADER = struct.Struct('<26xHH')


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
  with open(apk_path, 'rb') as apk_file, zipfile.ZipFile(apk_file) as apk_zip:
    for entry in apk_zip.infolist():
      if entry.compress_type != zipfile.ZIP_STORED:
        continue
      # Android APK page-alignment padding is written to the local file header's
      # extra field, not the central directory (ZipInfo.extra), so read the
      # local header directly to find where the entry data starts.
      apk_file.seek(entry.header_offset)
      name_length, extra_length = _ZIP_LOCAL_HEADER.unpack(
          apk_file.read(_ZIP_LOCAL_HEADER.size))
      library_start = (
          entry.header_offset + _ZIP_LOCAL_HEADER.size + name_length +
          extra_length)
      if library_start == apk_offset:
        apk_file.seek(library_start)
        if apk_file.read(len(_ELF_MAGIC)) == _ELF_MAGIC:
          return entry.filename
        return None
  return None
