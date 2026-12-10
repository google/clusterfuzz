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
"""Tests for Android symbols_downloader."""

import os
import struct
import tempfile
import unittest
from unittest import mock
import zipfile

from clusterfuzz._internal.crash_analysis.stack_parsing import stack_symbolizer
from clusterfuzz._internal.platforms.android import adb
from clusterfuzz._internal.platforms.android import logger
from clusterfuzz._internal.platforms.android import symbols_downloader
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


class FilterBinaryPathSafetyTest(unittest.TestCase):
  """Tests binary path validation and adb pull safety in symbols_downloader."""

  def setUp(self):
    super().setUp()
    test_helpers.patch_environ(self)
    self.temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(self.temp_dir.cleanup)

    self.build_dir = os.path.join(self.temp_dir.name, 'build')
    self.symbols_dir = os.path.join(self.temp_dir.name, 'symbols dir')
    os.makedirs(self.build_dir)
    os.makedirs(self.symbols_dir)

    os.environ['ADB'] = '/usr/bin/adb'
    os.environ['ANDROID_SERIAL'] = 'emulator-5554'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir

    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.adb.execute_command',
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'ensure_system_symbols',
        'clusterfuzz._internal.system.environment.is_android',
    ])
    self.mock.ensure_system_symbols.return_value = False
    self.mock.is_android.return_value = True
    self.mock.execute_command.return_value = ''

  def test_rejects_malicious_and_malformed_binary_paths(self):
    """Tests that metacharacters, traversals, and option-like names fail."""
    invalid_paths = [
        '',
        'relative/libfoo.so',
        '[stack:1234]',
        '/data/local/tmp/libfoo.so (deleted)',
        '/system/lib64/libc.so\n',
        '/a; id;',
        '/a $(id)',
        '/a `id`',
        '/system/lib64/lib foo.so',
        '/system/lib64/-z',
        '/data/local/tmp/.cached_build_params',
        '/system/lib64/.hidden.so',
        '//system/lib64/libc.so',
        '/system//lib64/libc.so',
        '/',
        '/system/lib64/',
        '/system/../data/misc/adb/adb_keys',
        '/system/./lib64/libc.so',
        '/system/lib64/..',
        '/system/lib64/"quoted".so',
        "/system/lib64/'quoted'.so",
    ]
    for path in invalid_paths:
      with self.subTest(path=path):
        self.assertEqual('', symbols_downloader.filter_binary_path(path))
        self.assertIsNone(
            symbols_downloader._get_binary_from_build_or_device(path))  # pylint: disable=protected-access

    self.mock.execute_command.assert_not_called()

  def test_does_not_escape_to_host_filesystem_paths(self):
    """Tests that /tmp or host binaries do not match outside symbol dirs."""
    for host_path in ('/tmp', '/bin/sh', '/etc/passwd'):
      with self.subTest(host_path=host_path):
        self.mock.execute_command.reset_mock()
        result = symbols_downloader.filter_binary_path(host_path)
        self.assertEqual('', result)
        self.mock.execute_command.assert_called_once()

  def test_pulls_valid_android_binary_with_quoted_list_args(self):
    """Tests valid Android device paths pass an explicit pull argv list."""
    device_paths = [
        '/init',
        '/system/lib64/libc++.so',
        '/apex/com.android.runtime/lib64/bionic/libc.so',
        '/data/app/~~abc_123==-XYZ==/org.chromium.chrome-1/lib/arm64/libcr.so',
        '/vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl.so',
    ]
    for device_path in device_paths:
      with self.subTest(device_path=device_path):
        self.mock.execute_command.reset_mock()
        expected_local = os.path.join(self.symbols_dir, 'device',
                                      device_path.lstrip('/'))

        def create_pulled_file(cmd, timeout=None, local_path=expected_local):
          del cmd, timeout
          with open(local_path, 'wb') as handle:
            handle.write(b'\x7fELF')
          return ''

        self.mock.execute_command.side_effect = create_pulled_file
        result = symbols_downloader.filter_binary_path(device_path)
        self.assertEqual(expected_local, result)

        host_cmd = self.mock.execute_command.call_args[0][0]
        argv = adb._build_host_command_args(  # pylint: disable=protected-access
            host_cmd,
            on_cuttlefish_host=False)
        self.assertEqual([
            '/usr/bin/adb', '-s', 'emulator-5554', 'pull', device_path,
            expected_local
        ], argv)

  def test_ignores_directory_targets(self):
    """Tests that existing directory entries skip adb pull and return empty."""
    os.makedirs(
        os.path.join(self.symbols_dir, 'device', 'data', 'local', 'tmp',
                     'dir_target'))
    os.makedirs(
        os.path.join(self.build_dir, 'data', 'local', 'tmp', 'dir_target'))

    result = symbols_downloader.filter_binary_path('/data/local/tmp/dir_target')
    self.assertEqual('', result)
    self.mock.execute_command.assert_not_called()

  def test_stack_symbolizer_line_with_injected_command_does_not_run_adb(self):
    """Tests the b/565097191 stack trace payload end-to-end through filter."""
    loop = stack_symbolizer.SymbolizationLoop(
        binary_path_filter=stack_symbolizer.filter_binary_path)
    _, _, binary, _, _ = loop._line_parser(  # pylint: disable=protected-access
        '    #0 0x1234 (/a; id;+0x1234)')
    self.assertEqual('/a; id;', binary)
    self.assertEqual('', stack_symbolizer.filter_binary_path(binary))
    self.mock.execute_command.assert_not_called()


class GetBinaryFromBuildOrDeviceTest(unittest.TestCase):
  """Tests resolving device library paths to local copies for symbolization."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.adb.run_command',
        ('fetch_artifact_get',
         'clusterfuzz._internal.platforms.android.fetch_artifact.get'),
        'clusterfuzz._internal.platforms.android.settings.get_build_parameters',
        'clusterfuzz._internal.platforms.android.settings.is_google_device',
    ])
    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = os.path.realpath(temp_dir.name)
    self.build_dir = os.path.join(self.temp_dir, 'build')
    self.symbols_dir = os.path.join(self.temp_dir, 'symbols')

  def test_build_dir_library_on_uworker(self):
    """On uworkers, libraries found in BUILD_DIR are returned without adb pull
    or remote symbol downloads."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)

    library_path = os.path.join(self.build_dir, 'lib64', 'libfoo.so')
    os.makedirs(os.path.dirname(library_path), exist_ok=True)
    with open(library_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/system/lib64/libfoo.so')

    self.assertEqual(library_path, actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_cached_device_library_on_uworker(self):
    """On uworkers, a library already at its mirrored SYMBOLS_DIR path is
    reused instead of being pulled from the device again."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)

    cached_path = os.path.join(self.symbols_dir, 'device',
                               'system/lib64/libfoo.so')
    os.makedirs(os.path.dirname(cached_path), exist_ok=True)
    with open(cached_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/system/lib64/libfoo.so')

    self.assertEqual(cached_path, actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_adb_pulled_libraries_on_uworker(self):
    """On uworkers, same-named libraries from different device dirs are pulled
    to separate mirrored paths instead of overwriting each other."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)

    def create_pulled_file(cmd):
      with open(cmd[-1], 'wb'):
        pass

    self.mock.run_command.side_effect = create_pulled_file
    expected_lib32 = os.path.join(self.symbols_dir, 'device',
                                  'system/lib/libc.so')
    expected_lib64 = os.path.join(self.symbols_dir, 'device',
                                  'system/lib64/libc.so')

    self.assertEqual(
        expected_lib32,
        symbols_downloader.filter_binary_path('/system/lib/libc.so'))
    self.assertEqual(
        expected_lib64,
        symbols_downloader.filter_binary_path('/system/lib64/libc.so'))
    self.assertEqual([
        mock.call(['pull', '/system/lib/libc.so', expected_lib32]),
        mock.call(['pull', '/system/lib64/libc.so', expected_lib64]),
    ], self.mock.run_command.call_args_list)

  def test_unsafe_paths_are_not_pulled(self):
    """Paths with '..' segments or null bytes return '' without an adb pull or
    any file written outside SYMBOLS_DIR."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['LOCAL_DEVELOPMENT'] = 'True'

    unsafe_paths = [
        '/../../escape.so',
        '/system/../../../escape.so',
        '/system/lib64/..',
        '/system/lib64/bad\x00.so',
    ]
    for path in unsafe_paths:
      with self.subTest(path=path):
        self.assertEqual('', symbols_downloader.filter_binary_path(path))

    self.mock.run_command.assert_not_called()
    self.assertFalse(os.path.exists(self.symbols_dir))
    self.assertFalse(os.path.exists(os.path.join(self.temp_dir, 'escape.so')))

  def test_dots_inside_file_name_are_pulled(self):
    """A '..' inside a file name (libfoo..so) is not a path traversal, so the
    library is still pulled."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['LOCAL_DEVELOPMENT'] = 'True'

    def create_pulled_file(cmd):
      with open(cmd[-1], 'wb'):
        pass

    self.mock.run_command.side_effect = create_pulled_file
    expected_path = os.path.join(self.symbols_dir, 'device',
                                 'system/lib64/libfoo..so')

    self.assertEqual(
        expected_path,
        symbols_downloader.filter_binary_path('/system/lib64/libfoo..so'))
    self.mock.run_command.assert_called_once()

  def test_apex_system_symbol_uses_filename_fallback(self):
    """When an APEX module is under com.google.android.<mod> in the cached
    system symbols subdir, a /apex/com.android.<mod> lookup resolves to the
    unstripped symbol via filename fallback instead of running adb pull."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    build_params = {
        'build_id': '1234567',
        'target': 'cheetah',
        'type': 'userdebug',
    }
    self.mock.is_google_device.return_value = True
    self.mock.get_build_parameters.return_value = build_params

    downloaded_symbols_dir = os.path.join(self.symbols_dir, 'downloaded')
    apex_symbol_path = os.path.join(
        downloaded_symbols_dir,
        'symbols/apex/com.google.android.art/lib64/libart.so')
    os.makedirs(os.path.dirname(apex_symbol_path), exist_ok=True)
    with open(apex_symbol_path, 'wb'):
      pass
    with open(
        os.path.join(downloaded_symbols_dir, '.cached_build_params'), 'w') as f:
      f.write(repr(build_params))

    actual_path = symbols_downloader.filter_binary_path(
        '/apex/com.android.art/lib64/libart.so')

    self.assertEqual(apex_symbol_path, actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_system_symbols_lookup_ignores_pulled_device_binaries(self):
    """When system symbols are cached without a requested library, an already
    pulled device binary with the same basename in a different directory is not
    returned; the requested path is pulled to its own device subdir path."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    build_params = {
        'build_id': '1234567',
        'target': 'cheetah',
        'type': 'userdebug',
    }
    self.mock.is_google_device.return_value = True
    self.mock.get_build_parameters.return_value = build_params

    downloaded_symbols_dir = os.path.join(self.symbols_dir, 'downloaded')
    os.makedirs(downloaded_symbols_dir, exist_ok=True)
    with open(
        os.path.join(downloaded_symbols_dir, '.cached_build_params'), 'w') as f:
      f.write(repr(build_params))

    pulled_lib32 = os.path.join(self.symbols_dir, 'device',
                                'system/lib/libc.so')
    os.makedirs(os.path.dirname(pulled_lib32), exist_ok=True)
    with open(pulled_lib32, 'wb'):
      pass

    def create_pulled_file(cmd):
      with open(cmd[-1], 'wb'):
        pass

    self.mock.run_command.side_effect = create_pulled_file
    expected_lib64 = os.path.join(self.symbols_dir, 'device',
                                  'system/lib64/libc.so')

    actual_path = symbols_downloader.filter_binary_path('/system/lib64/libc.so')

    self.assertEqual(expected_lib64, actual_path)
    self.mock.run_command.assert_called_once_with(
        ['pull', '/system/lib64/libc.so', expected_lib64])
    self.mock.fetch_artifact_get.assert_not_called()

  def test_missing_symbols_dir_returns_empty(self):
    """When SYMBOLS_DIR is unset, filter_binary_path returns '' without raising
    TypeError or invoking adb pull or remote symbol downloads."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ.pop('SYMBOLS_DIR', None)
    os.environ['LOCAL_DEVELOPMENT'] = 'True'

    actual_path = symbols_downloader.filter_binary_path(
        '/system/lib64/libfoo.so')

    self.assertEqual('', actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_missing_library_on_uworker(self):
    """On uworkers, a library missing locally returns '' after only an adb
    pull attempt, with no remote symbol download."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)

    actual_path = symbols_downloader.filter_binary_path(
        '/system/lib64/libfoo.so')

    self.assertEqual('', actual_path)
    self.mock.run_command.assert_called_once()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_missing_library_on_regular_bot(self):
    """On regular bots, a library missing locally returns '' after both a
    remote symbol download and an adb pull attempt."""
    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ.pop('UWORKER', None)
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    self.mock.is_google_device.return_value = True
    self.mock.get_build_parameters.return_value = {
        'build_id': '1234567',
        'target': 'cheetah',
        'type': 'userdebug',
    }

    actual_path = symbols_downloader.filter_binary_path(
        '/system/lib64/libfoo.so')

    self.assertEqual('', actual_path)
    self.mock.fetch_artifact_get.assert_called_once()
    self.mock.run_command.assert_called_once()


class UnstrippedAndApkMemberResolutionTest(unittest.TestCase):
  """Tests unstripped build binary preference and APK member resolution."""

  def setUp(self):
    super().setUp()
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.adb.run_command',
        ('fetch_artifact_get',
         'clusterfuzz._internal.platforms.android.fetch_artifact.get'),
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'ensure_system_symbols',
    ])
    self.mock.ensure_system_symbols.return_value = False

    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = os.path.realpath(temp_dir.name)
    self.build_dir = os.path.join(self.temp_dir, 'build')
    self.symbols_dir = os.path.join(self.temp_dir, 'symbols')
    os.makedirs(self.build_dir)
    os.makedirs(self.symbols_dir)

    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'

  def test_prefers_lib_unstripped_over_stripped_root_binary(self):
    """When both root libchrome.so and lib.unstripped/libchrome.so exist in
    BUILD_DIR on Android, returns lib.unstripped/libchrome.so without adb."""
    stripped_path = os.path.join(self.build_dir, 'libchrome.so')
    unstripped_path = os.path.join(self.build_dir, 'lib.unstripped',
                                   'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_path), exist_ok=True)
    with open(stripped_path, 'wb'):
      pass
    with open(unstripped_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/lib/x86_64/libchrome.so')

    self.assertEqual(unstripped_path, actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_prefers_exe_unstripped_when_absent_from_lib_unstripped(self):
    """When root binary and exe.unstripped copy exist (and lib.unstripped does
    not), returns exe.unstripped/<name> without being masked by root binary."""
    stripped_path = os.path.join(self.build_dir,
                                 'libcrashpad_handler_trampoline.so')
    unstripped_path = os.path.join(self.build_dir, 'exe.unstripped',
                                   'libcrashpad_handler_trampoline.so')
    os.makedirs(os.path.join(self.build_dir, 'lib.unstripped'), exist_ok=True)
    os.makedirs(os.path.dirname(unstripped_path), exist_ok=True)
    with open(stripped_path, 'wb'):
      pass
    with open(unstripped_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/lib/x86_64/'
        'libcrashpad_handler_trampoline.so')

    self.assertEqual(unstripped_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_prefers_nested_wrapper_lib_unstripped(self):
    """When BUILD_DIR wraps the archive in a top-level revision subdir, returns
    <BUILD_DIR>/<rev_dir>/lib.unstripped/libchrome.so over the stripped copy."""
    rev_dir = os.path.join(self.build_dir, 'asan-android-release-1757332')
    stripped_path = os.path.join(rev_dir, 'libchrome.so')
    unstripped_path = os.path.join(rev_dir, 'lib.unstripped', 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_path), exist_ok=True)
    with open(stripped_path, 'wb'):
      pass
    with open(unstripped_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/lib/x86_64/libchrome.so')

    self.assertEqual(unstripped_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_falls_back_to_build_dir_when_absent_from_unstripped_dirs(self):
    """When a binary is absent from lib.unstripped and exe.unstripped, falls
    back to devil_util_dist/<name> inside BUILD_DIR without invoking adb."""
    os.makedirs(os.path.join(self.build_dir, 'lib.unstripped'), exist_ok=True)
    os.makedirs(os.path.join(self.build_dir, 'exe.unstripped'), exist_ok=True)
    asan_rt_path = os.path.join(self.build_dir, 'devil_util_dist',
                                'libclang_rt.asan-x86_64-android.so')
    os.makedirs(os.path.dirname(asan_rt_path), exist_ok=True)
    with open(asan_rt_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/base.apk!/lib/x86_64/'
        'libclang_rt.asan-x86_64-android.so')

    self.assertEqual(asan_rt_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_resolves_apk_member_with_and_without_leading_slash(self):
    """Resolves both base.apk!/lib/x86_64/libchrome.so and base.apk!libchrome.so
    to lib.unstripped/libchrome.so in BUILD_DIR without invoking adb."""
    stripped_path = os.path.join(self.build_dir, 'libchrome.so')
    unstripped_path = os.path.join(self.build_dir, 'lib.unstripped',
                                   'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_path), exist_ok=True)
    with open(stripped_path, 'wb'):
      pass
    with open(unstripped_path, 'wb'):
      pass

    with_slash = (
        '/data/app/~~abc==/org.chromium.chrome-1/base.apk!/lib/x86_64/'
        'libchrome.so')
    without_slash = (
        '/data/app/~~abc==/org.chromium.chrome-1/base.apk!libchrome.so')

    self.assertEqual(unstripped_path,
                     symbols_downloader.filter_binary_path(with_slash))
    self.assertEqual(unstripped_path,
                     symbols_downloader.filter_binary_path(without_slash))
    self.mock.run_command.assert_not_called()

  def test_missing_apk_member_returns_empty_without_adb_pull(self):
    """When an APK member binary is absent from BUILD_DIR, returns '' without
    invoking adb pull on the virtual apk!member path."""
    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/~~abc==/org.chromium.chrome-1/base.apk!/lib/x86_64/'
        'libmissing.so')

    self.assertEqual('', actual_path)
    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_rejects_malformed_and_unsafe_apk_member_paths(self):
    """Rejects traversal, option-like, hidden, multi-bang, empty-member, and
    non-apk bang paths in both filter_binary_path and device pull helpers."""
    unsafe_paths = [
        '/data/app/x/base.apk!..',
        '/data/app/x/base.apk!-flag',
        '/data/app/x/base.apk!.hidden',
        '/data/app/x/base.apk!a!b',
        '/data/app/x/base.apk!',
        '/data/app/x/base.apk!/',
        '/data/app/x/base.apk!//lib/x86_64/libchrome.so',
        '/data/app/x/notapk!libfoo.so',
        '/data/app/../base.apk!libchrome.so',
    ]
    for path in unsafe_paths:
      with self.subTest(path=path):
        self.assertEqual('', symbols_downloader.filter_binary_path(path))
        self.assertIsNone(
            symbols_downloader._get_binary_from_build_or_device(path))  # pylint: disable=protected-access

    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_non_android_does_not_prefer_unstripped_subdir(self):
    """On non-Android (LKL) platforms, filter_binary_path preserves standard
    BUILD_DIR lookup without preferring lib.unstripped/."""
    os.environ['OS_OVERRIDE'] = 'LINUX'
    root_path = os.path.join(self.build_dir, 'vmlinux')
    unstripped_path = os.path.join(self.build_dir, 'lib.unstripped', 'vmlinux')
    os.makedirs(os.path.dirname(unstripped_path), exist_ok=True)
    with open(root_path, 'wb'):
      pass
    with open(unstripped_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path('vmlinux')

    self.assertEqual(root_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_flat_build_dir_does_not_scan_sibling_toolchain_unstripped_dirs(self):
    """When top-level lib.unstripped/ exists in BUILD_DIR, a binary present only
    under a sibling toolchain subdir (e.g. clang_x64/exe.unstripped/) is not
    returned by _find_unstripped_in_build_dir and does not override a direct
    BUILD_DIR match."""
    os.makedirs(os.path.join(self.build_dir, 'lib.unstripped'), exist_ok=True)
    host_tool_path = os.path.join(self.build_dir, 'clang_x64', 'exe.unstripped',
                                  'libtarget.so')
    direct_path = os.path.join(self.build_dir, 'libtarget.so')
    os.makedirs(os.path.dirname(host_tool_path), exist_ok=True)
    with open(host_tool_path, 'wb'):
      pass
    with open(direct_path, 'wb'):
      pass

    self.assertIsNone(
        symbols_downloader._find_unstripped_in_build_dir(  # pylint: disable=protected-access
            self.build_dir, 'libtarget.so'))
    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/base.apk!/lib/x86_64/libtarget.so')
    self.assertEqual(direct_path, actual_path)
    self.mock.run_command.assert_not_called()


def _build_synthetic_elf(
    segments: list[tuple[int, int, int, int, int]],
    is_64bit: bool = True,
    little_endian: bool = True,
) -> bytes:
  """Builds a minimal valid ELF32 or ELF64 byte image with given phdrs.

  Args:
    segments: List of ``(p_type, p_offset, p_vaddr, p_filesz, p_flags)``.
    is_64bit: True for ELF64, False for ELF32.
    little_endian: True for ELFDATA2LSB, False for ELFDATA2MSB.

  Returns:
    Raw ELF bytes containing header and program header table.
  """
  ei_class = 2 if is_64bit else 1
  ei_data = 1 if little_endian else 2
  endian = '<' if little_endian else '>'
  e_ident = b'\x7fELF' + bytes([ei_class, ei_data, 1, 0]) + b'\x00' * 8

  if is_64bit:
    ehdr_size = 64
    phentsize = 56
    ehdr = e_ident + struct.pack('%sHHIQQQIHHHHHH' % endian, 3, 62, 1, 0,
                                 ehdr_size, 0, 0, ehdr_size, phentsize,
                                 len(segments), 0, 0, 0)
    phdrs = b''.join(
        struct.pack('%sIIQQQQQQ' % endian, p_type, p_flags, p_offset, p_vaddr,
                    p_vaddr, p_filesz, p_filesz, 0x1000)
        for p_type, p_offset, p_vaddr, p_filesz, p_flags in segments)
  else:
    ehdr_size = 52
    phentsize = 32
    ehdr = e_ident + struct.pack('%sHHIIIIIHHHHHH' % endian, 3, 40, 1, 0,
                                 ehdr_size, 0, 0, ehdr_size, phentsize,
                                 len(segments), 0, 0, 0)
    phdrs = b''.join(
        struct.pack('%sIIIIIIII' % endian, p_type, p_offset, p_vaddr, p_vaddr,
                    p_filesz, p_filesz, p_flags, 0x1000)
        for p_type, p_offset, p_vaddr, p_filesz, p_flags in segments)
  return ehdr + phdrs


def _write_synthetic_apk(
    apk_path: str,
    entries: list[tuple[str, bytes, int, int]],
) -> dict[str, int]:
  """Writes a ZIP/APK with configurable local-header extra-field padding.

  Clears ``ZipInfo.extra`` after ``writestr`` so the Central Directory matches
  Android ``zipalign`` (where alignment padding lives only in the Local File
  Header).

  Args:
    apk_path: Output APK file path.
    entries: List of ``(filename, payload, compress_type, local_extra_len)``.

  Returns:
    Mapping from entry filename to its exact byte data offset in ``apk_path``.
  """
  data_offsets = {}
  with zipfile.ZipFile(apk_path, 'w') as apk_zip:
    for filename, payload, compress_type, local_extra_len in entries:
      zinfo = zipfile.ZipInfo(filename)
      zinfo.compress_type = compress_type
      zinfo.extra = b'\x00' * local_extra_len
      apk_zip.writestr(zinfo, payload)
      data_offsets[filename] = (
          zinfo.header_offset + 30 + len(filename.encode('utf-8')) +
          local_extra_len)
      # Emulate zipalign: central directory has empty extra while local header
      # keeps the alignment padding bytes.
      zinfo.extra = b''
  return data_offsets


class ApkOffsetResolutionTest(unittest.TestCase):
  """Tests offline Android APK offset resolution and ELF PT_LOAD translation."""

  def setUp(self):
    super().setUp()
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.adb.run_command',
        ('fetch_artifact_get',
         'clusterfuzz._internal.platforms.android.fetch_artifact.get'),
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'ensure_system_symbols',
    ])
    self.mock.ensure_system_symbols.return_value = False

    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = os.path.realpath(temp_dir.name)
    self.build_dir = os.path.join(self.temp_dir, 'build')
    self.symbols_dir = os.path.join(self.temp_dir, 'symbols')
    os.makedirs(self.build_dir)
    os.makedirs(self.symbols_dir)

    os.environ['OS_OVERRIDE'] = 'ANDROID'
    os.environ['BUILD_DIR'] = self.build_dir
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('APP_PATH', None)
    os.environ.pop('PKG_NAME', None)

  def test_tombstone_convention_with_zipalign_padding_and_zero_delta_elf64(
      self):
    """Tombstone frame with (offset 0x...) resolves via Local File Header
    extra-field padding to lib.unstripped/libchrome.so without subtracting
    apk_offset from rel_pc."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    stripped_so = os.path.join(self.build_dir, 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)

    # PT_LOAD with p_offset == p_vaddr == 0 covering [0, 0x10000).
    elf_bytes = _build_synthetic_elf(
        [(1, 0x0, 0x0, 0x10000, 0x5)], is_64bit=True, little_endian=True)
    with open(unstripped_so, 'wb') as f:
      f.write(elf_bytes)
    with open(stripped_so, 'wb') as f:
      f.write(b'stripped')

    payload = b'\x7fELF' + b'\x00' * (0x8000 - 4)
    offsets = _write_synthetic_apk(apk_path, [
        ('AndroidManifest.xml', b'manifest', zipfile.ZIP_STORED, 0),
        ('lib/x86_64/libchrome.so', payload, zipfile.ZIP_STORED, 37),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    with zipfile.ZipFile(apk_path, 'r') as zf:
      self.assertEqual(b'', zf.getinfo('lib/x86_64/libchrome.so').extra)
    with open(apk_path, 'rb') as f:
      f.seek(so_data_offset)
      self.assertEqual(b'\x7fELF', f.read(4))

    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'org.chromium.chrome'

    local_so, vaddr = symbols_downloader.resolve_binary_and_offset(
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk',
        '0x1234',
        apk_offset=hex(so_data_offset))

    self.assertEqual(unstripped_so, local_so)
    self.assertEqual('0x1234', vaddr)
    self.mock.run_command.assert_not_called()

  def test_nonzero_intra_elf_mmap_offset_and_nonzero_vaddr_delta_elf64(self):
    """Non-zero intra-ELF mmap offset adds (apk_offset - data_offset) + rel_pc
    and translates through the executable PT_LOAD segment with non-zero
    p_vaddr - p_offset delta."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)

    # Two overlapping PT_LOADs at file offset 0x4100: non-exec RO segment and
    # exec text segment with p_vaddr - p_offset == 0x2000.
    elf_bytes = _build_synthetic_elf(
        [
            (1, 0x0, 0x0, 0x5000, 0x4),  # PF_R
            (1, 0x4000, 0x6000, 0x4000, 0x5),  # PF_R | PF_X
        ],
        is_64bit=True,
        little_endian=True)
    with open(unstripped_so, 'wb') as f:
      f.write(elf_bytes)

    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x8000, zipfile.ZIP_STORED, 16),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    os.environ['APP_PATH'] = apk_path

    # mmap starts at data_offset + 0x4000; rel_pc = 0x100 => file_offset 0x4100
    # => PF_X PT_LOAD maps to 0x6000 + (0x4100 - 0x4000) = 0x6100.
    local_so, vaddr = symbols_downloader.resolve_binary_and_offset(
        '/data/app/org.chromium.chrome/base.apk',
        '0x100',
        apk_offset=hex(so_data_offset + 0x4000))

    self.assertEqual(unstripped_so, local_so)
    self.assertEqual('0x6100', vaddr)
    self.mock.run_command.assert_not_called()

  def test_asan_convention_and_elf32_little_and_big_endian(self):
    """ASan APK-relative offset (apk_offset=None) subtracts data_offset and
    translates ELF32 PT_LOAD segments for both little-endian and big-endian."""
    for endian_name, little_endian in (('le', True), ('be', False)):
      with self.subTest(endian=endian_name):
        apk_path = os.path.join(self.build_dir, 'app_%s.apk' % endian_name)
        so_name = 'libtest_%s.so' % endian_name
        unstripped_so = os.path.join(self.build_dir, 'lib.unstripped', so_name)
        os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)

        # ELF32 with PT_LOAD: p_offset=0x1000, p_vaddr=0x2000, p_filesz=0x3000.
        elf_bytes = _build_synthetic_elf(
            [
                (1, 0x0, 0x0, 0x1000, 0x4),
                (1, 0x1000, 0x2000, 0x3000, 0x5),
            ],
            is_64bit=False,
            little_endian=little_endian)
        with open(unstripped_so, 'wb') as f:
          f.write(elf_bytes)

        offsets = _write_synthetic_apk(apk_path, [
            ('lib/armeabi-v7a/%s' % so_name, b'\x00' * 0x4000,
             zipfile.ZIP_STORED, 12),
        ])
        so_data_offset = offsets['lib/armeabi-v7a/%s' % so_name]
        os.environ['APP_PATH'] = apk_path

        # ASan offset = data_offset + 0x1250 => elf_file_offset = 0x1250
        # => vaddr = 0x2000 + (0x1250 - 0x1000) = 0x2250.
        local_so, vaddr = symbols_downloader.resolve_binary_and_offset(
            '/data/app/org.chromium.chrome-1/base.apk',
            hex(so_data_offset + 0x1250),
            apk_offset=None)

        self.assertEqual(unstripped_so, local_so)
        self.assertEqual('0x2250', vaddr)
    self.mock.run_command.assert_not_called()

  def test_system_and_apex_apks_never_map_to_app_path_or_adb_pull(self):
    """Non-/data/app APKs (/system, /apex, /product, /vendor) never map to
    APP_PATH and return ('', offset) without invoking adb pull."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(_build_synthetic_elf([(1, 0x0, 0x0, 0x4000, 0x5)]))
    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x4000, zipfile.ZIP_STORED, 0),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    os.environ['APP_PATH'] = apk_path

    system_apks = [
        '/system/framework/framework.apk',
        '/system/app/WebView/base.apk',
        '/apex/com.android.art/foo.apk',
        '/product/priv-app/SomeApp/base.apk',
        '/vendor/app/VendorApp/base.apk',
    ]
    for device_apk in system_apks:
      with self.subTest(device_apk=device_apk):
        local_so, returned_offset = (
            symbols_downloader.resolve_binary_and_offset(
                device_apk, '0x100', apk_offset=hex(so_data_offset)))
        self.assertEqual('', local_so)
        self.assertEqual('0x100', returned_offset)

    self.mock.run_command.assert_not_called()

  def test_wrong_package_base_apk_rejected_when_pkg_name_set(self):
    """When PKG_NAME is set, another app's base.apk (including prefix-similar
    package names) does not map to APP_PATH and never triggers adb pull."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(_build_synthetic_elf([(1, 0x0, 0x0, 0x4000, 0x5)]))
    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x4000, zipfile.ZIP_STORED, 0),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'org.chromium.chrome'

    wrong_pkg_paths = [
        '/data/app/~~abc==/com.other.app-1/base.apk',
        '/data/app/org.chromium.chrome.canary-1/base.apk',
        '/data/app/base.apk',
    ]
    for device_apk in wrong_pkg_paths:
      with self.subTest(device_apk=device_apk):
        local_so, returned_offset = (
            symbols_downloader.resolve_binary_and_offset(
                device_apk, '0x100', apk_offset=hex(so_data_offset)))
        self.assertEqual('', local_so)
        self.assertEqual('0x100', returned_offset)

    self.mock.run_command.assert_not_called()

  def test_split_apk_uses_build_dir_and_never_falls_back_to_app_path(self):
    """split_*.apk resolves from BUILD_DIR by basename and never mis-maps to
    APP_PATH when absent."""
    base_apk = os.path.join(self.build_dir, 'ChromePublic.apk')
    split_apk = os.path.join(self.build_dir, 'apks', 'split_chrome.apk')
    os.makedirs(os.path.dirname(split_apk), exist_ok=True)
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libsplit.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(
          _build_synthetic_elf([
              (1, 0x0, 0x0, 0x1000, 0x4),
              (1, 0x1000, 0x2000, 0x3000, 0x5),
          ]))

    base_offsets = _write_synthetic_apk(base_apk, [
        ('lib/x86_64/libsplit.so', b'\x00' * 0x4000, zipfile.ZIP_STORED, 0),
    ])
    split_offsets = _write_synthetic_apk(split_apk, [
        ('pad.txt', b'x' * 256, zipfile.ZIP_STORED, 0),
        ('lib/x86_64/libsplit.so', b'\x00' * 0x4000, zipfile.ZIP_STORED, 20),
    ])
    os.environ['APP_PATH'] = base_apk
    os.environ['PKG_NAME'] = 'org.chromium.chrome'

    # Present split_chrome.apk resolves from BUILD_DIR using its own offset.
    local_so, vaddr = symbols_downloader.resolve_binary_and_offset(
        '/data/app/~~abc==/org.chromium.chrome-1/split_chrome.apk',
        '0x2200',
        apk_offset=hex(split_offsets['lib/x86_64/libsplit.so']))
    self.assertEqual(unstripped_so, local_so)
    self.assertEqual('0x2200', vaddr)

    # Absent split_missing.apk must NOT fall back to APP_PATH.
    missing_so, missing_off = symbols_downloader.resolve_binary_and_offset(
        '/data/app/~~abc==/org.chromium.chrome-1/split_missing.apk',
        '0x2200',
        apk_offset=hex(base_offsets['lib/x86_64/libsplit.so']))
    self.assertEqual('', missing_so)
    self.assertEqual('0x2200', missing_off)
    self.mock.run_command.assert_not_called()

  def test_unmatched_offset_compressed_so_and_out_of_bounds_return_empty(self):
    """Compressed .so entries, unmatched offsets, and out-of-bounds rel_pc
    return ('', offset) without invoking adb pull."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libstored.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(_build_synthetic_elf([(1, 0x0, 0x0, 0x1000, 0x5)]))

    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libcompressed.so', b'A' * 0x2000, zipfile.ZIP_DEFLATED, 0),
        ('lib/x86_64/libstored.so', b'\x00' * 0x1000, zipfile.ZIP_STORED, 8),
    ])
    os.environ['APP_PATH'] = apk_path
    device_apk = '/data/app/org.chromium.chrome/base.apk'

    # Offset pointing inside compressed .so.
    self.assertEqual(
        ('', '0x10'),
        symbols_downloader.resolve_binary_and_offset(
            device_apk,
            '0x10',
            apk_offset=hex(offsets['lib/x86_64/libcompressed.so'])))
    # Offset past end of APK.
    self.assertEqual(('', '0x999999'),
                     symbols_downloader.resolve_binary_and_offset(
                         device_apk, '0x999999', apk_offset=None))
    # Case A where (mmap_off - data_offset) + rel_pc exceeds file_size.
    self.assertEqual(
        ('', '0x1000'),
        symbols_downloader.resolve_binary_and_offset(
            device_apk,
            '0x1000',
            apk_offset=hex(offsets['lib/x86_64/libstored.so'] + 0x100)))
    # Unsafe traversal APK path.
    self.assertEqual(('', '0x10'),
                     symbols_downloader.resolve_binary_and_offset(
                         '/data/app/../base.apk',
                         '0x10',
                         apk_offset=hex(offsets['lib/x86_64/libstored.so'])))

    self.mock.run_command.assert_not_called()

  def test_apk_index_cache_invalidates_when_apk_file_replaced(self):
    """Replacing the APK at the same path with new contents invalidates the
    cached ZIP index and resolves using the updated .so offsets."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(_build_synthetic_elf([(1, 0x0, 0x0, 0x4000, 0x5)]))
    os.environ['APP_PATH'] = apk_path
    device_apk = '/data/app/org.chromium.chrome/base.apk'

    # Revision 1 APK.
    offsets_v1 = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x2000, zipfile.ZIP_STORED, 4),
    ])
    local_so_v1, vaddr_v1 = symbols_downloader.resolve_binary_and_offset(
        device_apk,
        '0x50',
        apk_offset=hex(offsets_v1['lib/x86_64/libchrome.so']))
    self.assertEqual(unstripped_so, local_so_v1)
    self.assertEqual('0x50', vaddr_v1)

    # Replace APK at the exact same path with extra leading data shifting
    # libchrome.so to a new offset and changing file size.
    os.remove(apk_path)
    offsets_v2 = _write_synthetic_apk(apk_path, [
        ('padding.bin', b'P' * 0x3000, zipfile.ZIP_STORED, 0),
        ('lib/x86_64/libchrome.so', b'\x00' * 0x2000, zipfile.ZIP_STORED, 12),
    ])
    self.assertNotEqual(offsets_v1['lib/x86_64/libchrome.so'],
                        offsets_v2['lib/x86_64/libchrome.so'])

    # Old offset no longer matches; new offset resolves cleanly.
    self.assertEqual(('', '0x50'),
                     symbols_downloader.resolve_binary_and_offset(
                         device_apk,
                         '0x50',
                         apk_offset=hex(offsets_v1['lib/x86_64/libchrome.so'])))
    local_so_v2, vaddr_v2 = symbols_downloader.resolve_binary_and_offset(
        device_apk,
        '0x70',
        apk_offset=hex(offsets_v2['lib/x86_64/libchrome.so']))
    self.assertEqual(unstripped_so, local_so_v2)
    self.assertEqual('0x70', vaddr_v2)
    self.mock.run_command.assert_not_called()

  def test_non_apk_and_apk_member_paths_delegate_to_filter_binary_path(self):
    """Non-.apk paths and apk!member paths delegate to filter_binary_path and
    preserve the input offset unchanged."""
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb'):
      pass

    local_so, offset = symbols_downloader.resolve_binary_and_offset(
        '/data/app/org.chromium.chrome/base.apk!/lib/x86_64/libchrome.so',
        '0xDEAD',
        apk_offset='0x1000')
    self.assertEqual(unstripped_so, local_so)
    self.assertEqual('0xDEAD', offset)
    self.mock.run_command.assert_not_called()

  def test_rejects_malicious_zip_member_filename_without_adb_pull(self):
    """A STORED .so entry with a traversal member name (e.g. ../escape.so) is
    rejected and returns ('', offset) without invoking adb pull."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped', 'escape.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(_build_synthetic_elf([(1, 0x0, 0x0, 0x2000, 0x5)]))

    offsets = _write_synthetic_apk(apk_path, [
        ('../escape.so', b'\x00' * 0x2000, zipfile.ZIP_STORED, 0),
    ])
    os.environ['APP_PATH'] = apk_path

    local_so, offset = symbols_downloader.resolve_binary_and_offset(
        '/data/app/org.chromium.chrome/base.apk',
        '0x100',
        apk_offset=hex(offsets['../escape.so']))

    self.assertEqual('', local_so)
    self.assertEqual('0x100', offset)
    self.mock.run_command.assert_not_called()

  def test_rosegment_elf_with_apk_offset_at_elf_start_preserves_vaddr(self):
    """On a --rosegment ELF with apk_offset == data_offset, rel_pc is already an
    ELF vaddr: preserves vaddr without double-adding p_vaddr - p_offset, accepts
    valid vaddrs >= ZIP file_size inside PT_LOAD, and rejects out-of-range
    vaddrs."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    # --rosegment layout: file_size = 0x5000, PT_LOAD[1] covers file offsets
    # [0x1000, 0x5000) mapped to vaddrs [0x3000, 0x7000) (delta +0x2000).
    with open(unstripped_so, 'wb') as f:
      f.write(
          _build_synthetic_elf([
              (1, 0x0, 0x0, 0x1000, 0x4),
              (1, 0x1000, 0x3000, 0x4000, 0x5),
          ]))

    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x5000, zipfile.ZIP_STORED, 16),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    os.environ['APP_PATH'] = apk_path
    device_apk = '/data/app/org.chromium.chrome/base.apk'

    # Valid vaddr inside PT_LOAD[1] is preserved directly (not shifted to 0x5234).
    self.assertEqual((unstripped_so, '0x3234'),
                     symbols_downloader.resolve_binary_and_offset(
                         device_apk, '0x3234', apk_offset=hex(so_data_offset)))
    # Valid vaddr >= file_size (0x6500 in [0x5000, 0x7000)) is accepted.
    self.assertEqual((unstripped_so, '0x6500'),
                     symbols_downloader.resolve_binary_and_offset(
                         device_apk, '0x6500', apk_offset=hex(so_data_offset)))
    # Out-of-range vaddr outside all PT_LOAD segments is rejected.
    self.assertEqual(('', '0x7000'),
                     symbols_downloader.resolve_binary_and_offset(
                         device_apk, '0x7000', apk_offset=hex(so_data_offset)))
    self.mock.run_command.assert_not_called()

  def test_end_to_end_logger_and_symbolization_loop_with_synthetic_apk(self):
    """Full offline pipeline: logger.filter_log_output preserves (offset 0x...)
    and SymbolizationLoop with filter_binary_and_offset resolves both debuggerd
    (apk_offset == data_offset) and Chrome StackTrace intra-ELF VMA
    (apk_offset > data_offset) base.apk frames on a --rosegment ELF."""
    apk_path = os.path.join(self.build_dir, 'ChromePublic.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped',
                                 'libchrome.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    with open(unstripped_so, 'wb') as f:
      f.write(
          _build_synthetic_elf([
              (1, 0x0, 0x0, 0x1000, 0x4),
              (1, 0x1000, 0x3000, 0x4000, 0x5),
          ]))

    offsets = _write_synthetic_apk(apk_path, [
        ('lib/x86_64/libchrome.so', b'\x00' * 0x5000, zipfile.ZIP_STORED, 24),
    ])
    so_data_offset = offsets['lib/x86_64/libchrome.so']
    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'org.chromium.chrome'

    raw_log = (
        'F/DEBUG   ( 1234):       #00 pc 0x0000000000003234  '
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk '
        '(offset %s) (BuildId: 3d729b7b2fd2ea9b)\n'
        'F/chromium( 1234):       #01 pc 0x0000000000000234  '
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk '
        '(offset %s)\n' % (hex(so_data_offset), hex(so_data_offset + 0x1000)))
    filtered_log = logger.filter_log_output(raw_log)

    loop = stack_symbolizer.SymbolizationLoop(
        binary_path_filter=stack_symbolizer.filter_binary_path,
        binary_offset_filter=stack_symbolizer.filter_binary_and_offset)
    with mock.patch.object(
        loop,
        'symbolize_address',
        side_effect=[
            ['0x0000000000003234 in DebuggerdCrash chrome.cc:99'],
            ['0x0000000000000234 in StackTraceCrash chrome.cc:99'],
        ]) as mock_symbolize:
      symbolized = loop.process_stacktrace(filtered_log)

    self.assertEqual(
        '--------- DEBUG (1234):\n'
        '    #0 0x0000000000003234 in DebuggerdCrash chrome.cc:99\n'
        '--------- chromium (1234):\n'
        '    #1 0x0000000000000234 in StackTraceCrash chrome.cc:99\n',
        symbolized)
    # Both frames resolve to the same ELF vaddr 0x3234 in libchrome.so.
    self.assertEqual([
        mock.call('0x0000000000003234', unstripped_so, '0x3234', mock.ANY),
        mock.call('0x0000000000000234', unstripped_so, '0x3234', mock.ANY),
    ], mock_symbolize.call_args_list)
    self.mock.run_command.assert_not_called()
