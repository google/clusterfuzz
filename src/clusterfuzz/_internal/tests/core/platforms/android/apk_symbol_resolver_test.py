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

from collections.abc import Sequence
import dataclasses
import os
import tempfile
import unittest
import zipfile

from clusterfuzz._internal.platforms.android import apk_symbol_resolver


@dataclasses.dataclass(frozen=True)
class _ApkMember:
  """Specification for a synthetic ZIP entry in test APKs."""

  member_path: str
  size: int
  compress_type: int = zipfile.ZIP_STORED
  extra_pad_len: int = 0
  prefix: bytes = b''


def _write_synthetic_apk(
    apk_path: str,
    members: Sequence[_ApkMember],
) -> dict[str, int]:
  """Writes a synthetic APK archive and returns ``{member_path: data_offset}``."""
  data_offsets = {}
  with zipfile.ZipFile(apk_path, 'w') as apk_zip:
    for member in members:
      info = zipfile.ZipInfo(member.member_path)
      info.compress_type = member.compress_type
      if member.extra_pad_len:
        info.extra = b'\x00' * member.extra_pad_len
      payload = member.prefix + b'\x00' * (member.size - len(member.prefix))
      apk_zip.writestr(info, payload)
      data_offsets[member.member_path] = (
          info.header_offset + 30 + len(member.member_path.encode('utf-8')) +
          member.extra_pad_len)
  return data_offsets


class ApkSymbolResolverTest(unittest.TestCase):
  """Tests APK ZIP indexing and offset-to-vaddr resolution."""

  def setUp(self):
    super().setUp()
    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = temp_dir.name

  def test_get_stored_so_entries_accounts_for_zipalign_padding(self):
    """Indexes only ZIP_STORED .so entries with zipalign extra padding."""
    apk_path = os.path.join(self.temp_dir, 'ChromePublic.apk')
    marker = b'\x7fELFTEST'
    _write_synthetic_apk(apk_path, [
        _ApkMember(member_path='classes.dex', size=0x200),
        _ApkMember(
            member_path='lib/arm64-v8a/libcompressed.so',
            size=0x1000,
            compress_type=zipfile.ZIP_DEFLATED),
        _ApkMember(
            member_path='lib/arm64-v8a/libchrome.so',
            size=0x4000,
            extra_pad_len=24,
            prefix=marker),
    ])
    with open(apk_path, 'rb') as f:
      expected_data_offset = f.read().index(marker)

    entries = apk_symbol_resolver.get_stored_so_entries(apk_path)

    self.assertEqual((apk_symbol_resolver.ApkLibraryEntry(
        data_offset=expected_data_offset,
        size=0x4000,
        member_path='lib/arm64-v8a/libchrome.so'),), entries)

  def test_resolve_apk_offset_handles_debuggerd_and_chrome_check_frames(self):
    """Maps apk_offset == data_offset and apk_offset > data_offset per library."""
    apk_path = os.path.join(self.temp_dir, 'ChromePublic.apk')
    offsets = _write_synthetic_apk(apk_path, [
        _ApkMember(
            member_path='lib/x86_64/libchrome.so',
            size=0x5000,
            extra_pad_len=16),
        _ApkMember(
            member_path='lib/x86_64/libclang_rt.asan-x86_64-android.so',
            size=0x2000,
            extra_pad_len=12),
    ])
    chrome_start = offsets['lib/x86_64/libchrome.so']
    asan_start = offsets['lib/x86_64/libclang_rt.asan-x86_64-android.so']

    debuggerd_frame = apk_symbol_resolver.resolve_apk_offset(
        apk_path, offset=0x1234, apk_offset=chrome_start)
    check_frame = apk_symbol_resolver.resolve_apk_offset(
        apk_path, offset=0x234, apk_offset=chrome_start + 0x1000)
    asan_frame = apk_symbol_resolver.resolve_apk_offset(
        apk_path, offset=0x200, apk_offset=asan_start + 0x100)

    self.assertEqual(
        apk_symbol_resolver.ResolvedApkFrame(
            member_path='lib/x86_64/libchrome.so', vaddr=0x1234),
        debuggerd_frame)
    self.assertEqual(
        apk_symbol_resolver.ResolvedApkFrame(
            member_path='lib/x86_64/libchrome.so', vaddr=0x1234), check_frame)
    self.assertEqual(
        apk_symbol_resolver.ResolvedApkFrame(
            member_path='lib/x86_64/libclang_rt.asan-x86_64-android.so',
            vaddr=0x300), asan_frame)

  def test_resolve_apk_offset_returns_none_for_unmapped_or_unreadable_apk(self):
    """Unmapped offsets, missing APKs, and corrupt ZIPs return None."""
    apk_path = os.path.join(self.temp_dir, 'ChromePublic.apk')
    offsets = _write_synthetic_apk(apk_path, [
        _ApkMember(
            member_path='lib/x86_64/libcompressed.so',
            size=0x1000,
            compress_type=zipfile.ZIP_DEFLATED),
        _ApkMember(member_path='lib/x86_64/libchrome.so', size=0x1000),
    ])
    chrome_start = offsets['lib/x86_64/libchrome.so']
    corrupt_apk = os.path.join(self.temp_dir, 'corrupt.apk')
    with open(corrupt_apk, 'wb') as f:
      f.write(b'not a zip archive')

    self.assertIsNone(
        apk_symbol_resolver.resolve_apk_offset(
            apk_path, offset=0x10, apk_offset=0))
    self.assertIsNone(
        apk_symbol_resolver.resolve_apk_offset(
            apk_path, offset=0x10, apk_offset=chrome_start + 0x1000))
    self.assertIsNone(
        apk_symbol_resolver.resolve_apk_offset(
            apk_path,
            offset=0x10,
            apk_offset=offsets['lib/x86_64/libcompressed.so']))
    self.assertIsNone(
        apk_symbol_resolver.resolve_apk_offset(
            os.path.join(self.temp_dir, 'missing.apk'),
            offset=0x10,
            apk_offset=0x100))
    self.assertIsNone(
        apk_symbol_resolver.resolve_apk_offset(
            corrupt_apk, offset=0x10, apk_offset=0x100))

  def test_cache_invalidates_when_apk_file_is_replaced(self):
    """Replacing an APK at the same path invalidates the stat-keyed cache."""
    apk_path = os.path.join(self.temp_dir, 'base.apk')
    offsets_v1 = _write_synthetic_apk(apk_path, [
        _ApkMember(member_path='lib/x86_64/libold.so', size=0x1000),
    ])
    resolved_v1 = apk_symbol_resolver.resolve_apk_offset(
        apk_path, offset=0x10, apk_offset=offsets_v1['lib/x86_64/libold.so'])
    self.assertEqual('lib/x86_64/libold.so', resolved_v1.member_path)

    offsets_v2 = _write_synthetic_apk(apk_path, [
        _ApkMember(
            member_path='lib/x86_64/libnew.so', size=0x2000, extra_pad_len=8),
    ])
    resolved_v2 = apk_symbol_resolver.resolve_apk_offset(
        apk_path, offset=0x10, apk_offset=offsets_v2['lib/x86_64/libnew.so'])
    self.assertEqual('lib/x86_64/libnew.so', resolved_v2.member_path)
