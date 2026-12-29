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
import struct
import tempfile
import types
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
    apk_symbol_resolver.clear_cache()
    self.addCleanup(apk_symbol_resolver.clear_cache)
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

  def test_skips_out_of_range_header_offsets(self):
    """Skips entries whose header_offset is outside the APK file bounds."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      good_start = _add_apk_entry(apk_zip, 'lib/x86_64/libgood.so',
                                  b'\x7fELF' + b'\x00' * 0x1000)

    overflow_entry = zipfile.ZipInfo('lib/x86_64/liboverflow.so')
    overflow_entry.compress_type = zipfile.ZIP_STORED
    overflow_entry.file_size = 0x1000
    overflow_entry.header_offset = 1 << 63

    max_int64_entry = zipfile.ZipInfo('lib/x86_64/libmaxint64.so')
    max_int64_entry.compress_type = zipfile.ZIP_STORED
    max_int64_entry.file_size = 0x1000
    max_int64_entry.header_offset = (1 << 63) - 1

    orig_infolist = zipfile.ZipFile.infolist

    def infolist_with_bad_entries(zip_file):
      return [overflow_entry, max_int64_entry] + orig_infolist(zip_file)

    test_helpers.patch(self, ['zipfile.ZipFile.infolist'])
    self.mock.infolist.side_effect = infolist_with_bad_entries
    self.assertEqual(
        'lib/x86_64/libgood.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, good_start))

  def test_keeps_first_entry_for_duplicate_offsets(self):
    """When two entries share a payload offset, returns the first entry."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      first_start = _add_apk_entry(apk_zip, 'lib/x86_64/libfirst.so',
                                   b'\x7fELF' + b'\x00' * 0x1000)

    orig_infolist = zipfile.ZipFile.infolist

    def infolist_with_duplicate(zip_file):
      entries = orig_infolist(zip_file)
      duplicate_entry = zipfile.ZipInfo('lib/x86_64/libsecond.so')
      duplicate_entry.compress_type = zipfile.ZIP_STORED
      duplicate_entry.file_size = entries[0].file_size
      duplicate_entry.header_offset = entries[0].header_offset
      return entries + [duplicate_entry]

    test_helpers.patch(self, ['zipfile.ZipFile.infolist'])
    self.mock.infolist.side_effect = infolist_with_duplicate
    self.assertEqual(
        'lib/x86_64/libfirst.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))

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

  def test_caches_apk_index_across_multiple_offset_lookups(self):
    """Opens and indexes an APK once across repeated hit and miss lookups."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)
      helper_start = _add_apk_entry(apk_zip, 'lib/x86_64/libhelper.so',
                                    b'\x7fELF' + b'\x00' * 0x1000)

    orig_zipfile = zipfile.ZipFile
    test_helpers.patch(self, ['zipfile.ZipFile'])
    self.mock.ZipFile.side_effect = orig_zipfile

    self.assertEqual(
        'lib/x86_64/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
    self.assertEqual(
        'lib/x86_64/libhelper.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, helper_start))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start + 0x100))
    self.assertEqual(1, self.mock.ZipFile.call_count)

  def test_invalidates_cache_when_apk_size_changes(self):
    """Re-indexes the APK when its file size changes at the same mtime."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      first_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                   b'\x7fELF' + b'\x00' * 0x1000)

    self.assertEqual(
        'lib/x86_64/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))
    first_stat = os.stat(apk_path)

    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      second_start = _add_apk_entry(apk_zip, 'lib/x86_64/libnew.so',
                                    b'\x7fELF' + b'\x00' * 0x2000)
    os.utime(apk_path, ns=(first_stat.st_atime_ns, first_stat.st_mtime_ns))

    updated_stat = os.stat(apk_path)
    self.assertEqual(first_stat.st_mtime_ns, updated_stat.st_mtime_ns)
    self.assertNotEqual(first_stat.st_size, updated_stat.st_size)
    self.assertEqual(
        'lib/x86_64/libnew.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, second_start))

  def test_invalidates_cache_when_apk_mtime_changes(self):
    """Re-indexes the APK when its mtime changes at the same file size."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      first_start = _add_apk_entry(apk_zip, 'lib/x86_64/liba.so',
                                   b'\x7fELF' + b'\x00' * 0x1000)

    self.assertEqual(
        'lib/x86_64/liba.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))
    first_stat = os.stat(apk_path)

    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      second_start = _add_apk_entry(apk_zip, 'lib/x86_64/libb.so',
                                    b'\x7fELF' + b'\x00' * 0x1000)
    os.utime(
        apk_path,
        ns=(first_stat.st_atime_ns, first_stat.st_mtime_ns + 1_000_000_000))

    updated_stat = os.stat(apk_path)
    self.assertEqual(first_stat.st_size, updated_stat.st_size)
    self.assertNotEqual(first_stat.st_mtime_ns, updated_stat.st_mtime_ns)
    self.assertEqual(
        'lib/x86_64/libb.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, second_start))

  def test_invalidates_cache_when_apk_is_replaced_with_same_size_and_mtime(
      self):
    """Re-indexes the APK when replaced with same size and restored mtime."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    replacement_path = os.path.join(self.temp_dir, 'replacement.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      first_start = _add_apk_entry(apk_zip, 'lib/x86_64/liba.so',
                                   b'\x7fELF' + b'\x00' * 0x1000)
    with zipfile.ZipFile(replacement_path, 'w') as apk_zip:
      second_start = _add_apk_entry(apk_zip, 'lib/x86_64/libb.so',
                                    b'\x7fELF' + b'\x00' * 0x1000)
    self.assertEqual(first_start, second_start)

    first_stat = os.stat(apk_path)
    self.assertEqual(
        'lib/x86_64/liba.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))

    os.replace(replacement_path, apk_path)
    os.utime(apk_path, ns=(first_stat.st_atime_ns, first_stat.st_mtime_ns))

    updated_stat = os.stat(apk_path)
    self.assertEqual(first_stat.st_size, updated_stat.st_size)
    self.assertEqual(first_stat.st_mtime_ns, updated_stat.st_mtime_ns)
    self.assertNotEqual(first_stat.st_ino, updated_stat.st_ino)
    self.assertEqual(
        'lib/x86_64/libb.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, second_start))

  def test_invalidates_cache_when_any_stat_field_changes(self):
    """Re-indexes the APK when any tracked stat field changes."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    base_fields = {
        'st_size': os.path.getsize(apk_path),
        'st_mtime_ns': 1,
        'st_dev': 2,
        'st_ino': 3,
        'st_ctime_ns': 4,
    }
    orig_zipfile = zipfile.ZipFile
    test_helpers.patch(self, ['os.stat', 'zipfile.ZipFile'])
    self.mock.ZipFile.side_effect = orig_zipfile
    self.mock.stat.return_value = types.SimpleNamespace(**base_fields)
    self.assertEqual(
        'lib/x86_64/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
    self.assertEqual(1, self.mock.ZipFile.call_count)

    for expected_calls, field in enumerate(base_fields, start=2):
      with self.subTest(field=field):
        updated_fields = dict(base_fields)
        updated_fields[field] += 1
        self.mock.stat.return_value = types.SimpleNamespace(**updated_fields)
        self.assertEqual(
            'lib/x86_64/libapp.so',
            apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
        self.assertEqual(expected_calls, self.mock.ZipFile.call_count)

  def test_evicts_least_recently_used_apk_when_cache_is_full(self):
    """Evicts the least recently used APK once cache capacity is exceeded."""
    capacity = apk_symbol_resolver._APK_INDEX_CACHE_SIZE  # pylint: disable=protected-access
    apks = []
    for index in range(capacity + 1):
      apk_path = os.path.join(self.temp_dir, f'app_{index}.apk')
      lib_name = f'lib/x86_64/lib{index}.so'
      with zipfile.ZipFile(apk_path, 'w') as apk_zip:
        lib_start = _add_apk_entry(apk_zip, lib_name,
                                   b'\x7fELF' + b'\x00' * 0x1000)
      apks.append((apk_path, lib_start, lib_name))

    orig_zipfile = zipfile.ZipFile
    test_helpers.patch(self, ['zipfile.ZipFile'])
    self.mock.ZipFile.side_effect = orig_zipfile

    for apk_path, lib_start, lib_name in apks[:capacity]:
      self.assertEqual(
          lib_name,
          apk_symbol_resolver.find_library_at_offset(apk_path, lib_start))
    self.assertEqual(capacity, self.mock.ZipFile.call_count)

    # Refresh index 0 so index 1 becomes the least recently used entry.
    first_path, first_start, first_name = apks[0]
    self.assertEqual(
        first_name,
        apk_symbol_resolver.find_library_at_offset(first_path, first_start))
    self.assertEqual(capacity, self.mock.ZipFile.call_count)

    # Insert index == capacity, which should evict index 1 instead of index 0.
    newest_path, newest_start, newest_name = apks[capacity]
    self.assertEqual(
        newest_name,
        apk_symbol_resolver.find_library_at_offset(newest_path, newest_start))
    self.assertEqual(capacity + 1, self.mock.ZipFile.call_count)

    self.assertEqual(
        first_name,
        apk_symbol_resolver.find_library_at_offset(first_path, first_start))
    self.assertEqual(capacity + 1, self.mock.ZipFile.call_count)

    evicted_path, evicted_start, evicted_name = apks[1]
    self.assertEqual(
        evicted_name,
        apk_symbol_resolver.find_library_at_offset(evicted_path, evicted_start))
    self.assertEqual(capacity + 2, self.mock.ZipFile.call_count)

  def test_does_not_cache_bad_zip_file_for_corrupt_apk(self):
    """Does not cache BadZipFile so subsequent lookups retry parsing."""
    corrupt_apk = os.path.join(self.temp_dir, 'corrupt.apk')
    with open(corrupt_apk, 'wb') as apk_file:
      apk_file.write(b'not a valid zip archive')

    orig_zipfile = zipfile.ZipFile
    test_helpers.patch(self, ['zipfile.ZipFile'])
    self.mock.ZipFile.side_effect = orig_zipfile

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(corrupt_apk, 0))
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(corrupt_apk, 0))
    self.assertEqual(2, self.mock.ZipFile.call_count)

  def test_does_not_cache_apk_parsing_errors(self):
    """Does not cache ValueError or struct.error so lookups retry parsing."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    test_helpers.patch(self, ['zipfile.ZipFile'])
    for error_type in (ValueError, struct.error):
      with self.subTest(error_type=error_type):
        apk_symbol_resolver.clear_cache()
        self.mock.ZipFile.reset_mock()
        self.mock.ZipFile.side_effect = error_type('invalid archive')
        self.assertIsNone(
            apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
        self.assertIsNone(
            apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
        self.assertEqual(2, self.mock.ZipFile.call_count)

  def test_retries_after_zipfile_oserror(self):
    """Retries indexing after a transient OSError on the first lookup."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      app_start = _add_apk_entry(apk_zip, 'lib/x86_64/libapp.so',
                                 b'\x7fELF' + b'\x00' * 0x1000)

    orig_zipfile = zipfile.ZipFile
    test_helpers.patch(self, ['zipfile.ZipFile'])
    self.mock.ZipFile.side_effect = OSError('temporary read error')

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
    self.mock.ZipFile.side_effect = orig_zipfile
    self.assertEqual(
        'lib/x86_64/libapp.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, app_start))
    self.assertEqual(2, self.mock.ZipFile.call_count)

  def test_does_not_cache_oserror_during_entry_read(self):
    """Retries without caching partial results after a mid-loop read OSError."""
    apk_path = os.path.join(self.temp_dir, 'app.apk')
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      first_start = _add_apk_entry(apk_zip, 'lib/x86_64/liba.so',
                                   b'\x7fELF' + b'\x00' * 0x1000)
      second_start = _add_apk_entry(apk_zip, 'lib/x86_64/libb.so',
                                    b'\x7fELF' + b'\x00' * 0x1000)

    original_check = apk_symbol_resolver._has_elf_header_at_offset  # pylint: disable=protected-access
    test_helpers.patch(
        self, [('has_elf_header',
                'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
                '_has_elf_header_at_offset')])
    self.mock.has_elf_header.side_effect = [
        True,
        OSError('temporary entry read error'),
    ]

    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))
    self.assertEqual(2, self.mock.has_elf_header.call_count)
    self.mock.has_elf_header.side_effect = original_check
    self.assertEqual(
        'lib/x86_64/liba.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, first_start))
    self.assertEqual(
        'lib/x86_64/libb.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, second_start))

  def test_returns_none_for_invalid_apk_path_with_null_byte(self):
    """Returns None cleanly for paths that cause os.stat to raise ValueError."""
    self.assertIsNone(
        apk_symbol_resolver.find_library_at_offset('a\x00.apk', 0))

  def test_resolves_apk_created_after_initial_missing_lookup(self):
    """Resolves an APK that is created after an earlier missing-path lookup."""
    apk_path = os.path.join(self.temp_dir, 'delayed.apk')

    self.assertIsNone(apk_symbol_resolver.find_library_at_offset(apk_path, 0))

    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      delayed_start = _add_apk_entry(apk_zip, 'lib/x86_64/libdelayed.so',
                                     b'\x7fELF' + b'\x00' * 0x1000)

    self.assertEqual(
        'lib/x86_64/libdelayed.so',
        apk_symbol_resolver.find_library_at_offset(apk_path, delayed_start))
