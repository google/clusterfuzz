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
"""Tests for Android APK offset resolution."""

import os
import tempfile
import unittest
import zipfile

from clusterfuzz._internal.platforms.android import apk_symbol_resolver


def _add_apk_entry(
    apk_zip: zipfile.ZipFile,
    entry_path: str,
    payload: bytes,
    *,
    extra_padding: int = 0,
    compress_type: int = zipfile.ZIP_STORED,
) -> int:
  """Adds an entry to apk_zip and returns its payload start offset.

  Writes extra_padding bytes to the local file header only by clearing
  zip_entry.extra before the central directory is written, matching how APK
  alignment tools pad entries.
  """
  zip_entry = zipfile.ZipInfo(entry_path)
  zip_entry.compress_type = compress_type
  zip_entry.extra = b'\x00' * extra_padding
  apk_zip.writestr(zip_entry, payload)
  zip_entry.extra = b''
  return apk_zip.fp.tell() - zip_entry.compress_size


class ApkSymbolResolverTest(unittest.TestCase):
  """Tests APK offset resolution against ZIP local file headers."""

  def setUp(self):
    super().setUp()
    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = temp_dir.name

  def test_resolves_elf_with_local_header_alignment_padding(self):
    """Finds a stored ELF when padding exists only in the local file header."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(
          apk_zip,
          'lib/arm64-v8a/libapp.so',
          b'\x7fELF' + b'\x00' * 0x4000,
          extra_padding=24)

    self.assertEqual(
        'lib/arm64-v8a/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))

  def test_selects_matching_elf_among_multiple_entries(self):
    """Returns the entry path whose payload starts at the requested offset."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                     b'\x7fELF' + b'\x00' * 0x5000)
      helper_start = _add_apk_entry(apk_zip, 'lib/x86_64/libhelper.so',
                                    b'\x7fELF' + b'\x00' * 0x2000)

    self.assertEqual(
        'lib/x86_64/libhelper.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, helper_start))

  def test_resolves_elf_without_so_extension(self):
    """Matches stored ELF binaries regardless of filename extension."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      elf_start = _add_apk_entry(apk_zip, 'lib/arm64-v8a/libapp.so.1',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    self.assertEqual(
        'lib/arm64-v8a/libapp.so.1',
        apk_symbol_resolver.find_library_at_offset(apk_path, elf_start))

  def test_ignores_non_elf_entries(self):
    """Returns None for entries without an ELF header, even with a .so name."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      dex_start = _add_apk_entry(apk_zip, 'classes.dex',
                                 b'dex\n' + b'\x00' * 0x200)
      fake_so_start = _add_apk_entry(apk_zip, 'lib/x86_64/not_elf.so',
                                     b'TEXT' + b'\x00' * 0x200)

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, dex_start))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, fake_so_start))

  def test_ignores_compressed_elf_entries(self):
    """Returns None when the ELF entry is compressed rather than ZIP_STORED."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      compressed_start = _add_apk_entry(
          apk_zip,
          'lib/x86_64/libcompressed.so',
          b'\x7fELF' + b'\x00' * 0x1000,
          compress_type=zipfile.ZIP_DEFLATED)

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, compressed_start))

  def test_returns_none_unless_offset_is_library_start(self):
    """Returns None for offsets before, inside, or after an ELF payload."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start - 1))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start + 0x100))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path,
                                                   app_start + 0x1004))
