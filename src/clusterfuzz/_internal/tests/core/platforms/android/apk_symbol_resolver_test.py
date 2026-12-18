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
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


def _add_apk_entry(
    apk_zip: zipfile.ZipFile,
    entry_path: str,
    payload: bytes,
    *,
    extra_padding: int = 0,
) -> int:
  """Adds a stored entry to apk_zip and returns its payload start offset.

  Writes extra_padding bytes to the local file header only by clearing
  zip_entry.extra before the central directory is written, matching how APK
  alignment tools pad entries.
  """
  zip_entry = zipfile.ZipInfo(entry_path)
  zip_entry.compress_type = zipfile.ZIP_STORED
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
    """Returns None when an entry is marked ZIP_DEFLATED rather than ZIP_STORED.

    Writes raw ELF bytes on disk while marking the central directory entry
    ZIP_DEFLATED so that rejection exercises the ZIP_STORED guard directly
    (genuine deflate output never starts with \\x7fELF and would be rejected by
    the ELF-magic check alone).
    """
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      compressed_start = _add_apk_entry(apk_zip, 'lib/x86_64/libcompressed.so',
                                        b'\x7fELF' + b'\x00' * 0x1000)
      apk_zip.infolist()[-1].compress_type = zipfile.ZIP_DEFLATED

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

  def test_returns_none_for_missing_apk(self):
    """Given a nonexistent APK path, returns None instead of raising."""
    missing_apk = os.path.join(self.temp_dir, 'missing.apk')

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(missing_apk, 0x1000))

  def test_returns_none_for_empty_stub_apk(self):
    """Given a 0-byte stub APK file, returns None cleanly."""
    stub_apk = os.path.join(self.temp_dir, 'stub.apk')
    with open(stub_apk, 'wb'):
      pass

    self.assertIsNone(apk_symbol_resolver.find_library_at_offset(stub_apk, 0))

  def test_returns_none_for_corrupt_non_zip_apk(self):
    """Given a non-ZIP file, returns None instead of raising BadZipFile."""
    corrupt_apk = os.path.join(self.temp_dir, 'corrupt.apk')
    with open(corrupt_apk, 'wb') as apk_file:
      apk_file.write(b'not a valid zip archive')

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(corrupt_apk, 0))

  def test_skips_corrupt_local_header_signature_and_finds_valid_elf(self):
    """Given an APK whose first entry has a corrupted local header signature,
    skips that entry and still resolves a subsequent valid ELF entry."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      bad_start = _add_apk_entry(apk_zip, 'lib/x86_64/libbad.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)
      good_start = _add_apk_entry(apk_zip, 'lib/x86_64/libgood.so',
                                  b'\x7fELF' + b'\x00' * 0x1000)

    # Corrupt the first entry's local file header signature (PK\x03\x04 -> XXXX).
    with open(apk_path, 'r+b') as apk_file:
      apk_file.seek(0)
      apk_file.write(b'XXXX')

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, bad_start))
    self.assertEqual(
        'lib/x86_64/libgood.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, good_start))

  def test_skips_negative_and_truncated_local_headers(self):
    """Given entries with negative or truncated local header offsets before a
    valid entry, skips the invalid entries and still resolves the valid ELF."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      good_start = _add_apk_entry(apk_zip, 'lib/x86_64/libgood.so',
                                  b'\x7fELF' + b'\x00' * 0x1000)

    negative_entry = zipfile.ZipInfo('lib/x86_64/libnegative.so')
    negative_entry.compress_type = zipfile.ZIP_STORED
    negative_entry.file_size = 0x1000
    negative_entry.header_offset = -1

    truncated_entry = zipfile.ZipInfo('lib/x86_64/libtruncated.so')
    truncated_entry.compress_type = zipfile.ZIP_STORED
    truncated_entry.file_size = 0x1000
    truncated_entry.header_offset = os.path.getsize(apk_path) - 4

    orig_infolist = zipfile.ZipFile.infolist

    def infolist_with_bad_entries(zip_file):
      return [negative_entry, truncated_entry] + orig_infolist(zip_file)

    test_helpers.patch(self, ['zipfile.ZipFile.infolist'])
    self.mock.infolist.side_effect = infolist_with_bad_entries
    self.assertEqual(
        'lib/x86_64/libgood.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, good_start))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, 0xdeadbeef))

  def test_ignores_empty_directory_and_short_stored_entries(self):
    """Given a 0-byte directory entry and a 3-byte stored entry before an ELF,
    skips both short entries and resolves only the valid ELF entry."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      dir_start = _add_apk_entry(apk_zip, 'lib/', b'')
      tiny_start = _add_apk_entry(apk_zip, 'lib/x86_64/tiny.so', b'\x7fEL')
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, dir_start))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, tiny_start))
    self.assertEqual(
        'lib/x86_64/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
