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
import tempfile
import unittest
from unittest import mock
import zipfile

from clusterfuzz._internal.crash_analysis.stack_parsing import stack_symbolizer
from clusterfuzz._internal.platforms.android import adb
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
            symbols_downloader._pull_binary_from_device(self.symbols_dir, path))  # pylint: disable=protected-access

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


class UnstrippedBuildBinaryResolutionTest(unittest.TestCase):
  """Tests unstripped build binary preference on Android."""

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

  def test_prefers_depth0_exe_unstripped_over_depth1_toolchain_lib_unstripped(
      self):
    """When depth-0 exe.unstripped/<name> and depth-1
    android_clang_arm/lib.unstripped/<name> both exist, returns depth-0
    exe.unstripped/<name> instead of the nested secondary toolchain binary."""
    depth0_exe_path = os.path.join(self.build_dir, 'exe.unstripped',
                                   'crashpad_handler')
    depth1_toolchain_path = os.path.join(self.build_dir, 'android_clang_arm',
                                         'lib.unstripped', 'crashpad_handler')
    os.makedirs(os.path.dirname(depth0_exe_path), exist_ok=True)
    os.makedirs(os.path.dirname(depth1_toolchain_path), exist_ok=True)
    with open(depth0_exe_path, 'wb'):
      pass
    with open(depth1_toolchain_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/local/tmp/crashpad_handler')

    self.assertEqual(depth0_exe_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_prefers_depth1_wrapper_lib_unstripped_over_depth2_toolchain(self):
    """When a wrapped archive has both <wrapper>/lib.unstripped/<name> and
    <wrapper>/android_clang_arm/lib.unstripped/<name>, returns the depth-1
    <wrapper>/lib.unstripped/<name>."""
    wrapper_dir = os.path.join(self.build_dir, 'asan-android-release-1757332')
    depth1_path = os.path.join(wrapper_dir, 'lib.unstripped', 'libchrome.so')
    depth2_toolchain_path = os.path.join(wrapper_dir, 'android_clang_arm',
                                         'lib.unstripped', 'libchrome.so')
    os.makedirs(os.path.dirname(depth1_path), exist_ok=True)
    os.makedirs(os.path.dirname(depth2_toolchain_path), exist_ok=True)
    with open(depth1_path, 'wb'):
      pass
    with open(depth2_toolchain_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/lib/x86_64/libchrome.so')

    self.assertEqual(depth1_path, actual_path)
    self.mock.run_command.assert_not_called()

  def test_ignores_depth2_unstripped_when_stripped_copy_exists_at_root(self):
    """When an unstripped copy only exists at depth >= 2 (e.g.
    <wrapper>/android_clang_arm/lib.unstripped/<name>), unstripped preference
    does not pick it and falls back to the stripped copy in BUILD_DIR."""
    stripped_path = os.path.join(self.build_dir, 'libchrome.so')
    depth2_unstripped_path = os.path.join(
        self.build_dir, 'asan-android-release-1757332', 'android_clang_arm',
        'lib.unstripped', 'libchrome.so')
    os.makedirs(os.path.dirname(depth2_unstripped_path), exist_ok=True)
    with open(stripped_path, 'wb'):
      pass
    with open(depth2_unstripped_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/data/app/org.chromium.chrome/lib/x86_64/libchrome.so')

    self.assertEqual(stripped_path, actual_path)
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
        '/data/app/org.chromium.chrome/lib/x86_64/'
        'libclang_rt.asan-x86_64-android.so')

    self.assertEqual(asan_rt_path, actual_path)
    self.mock.run_command.assert_not_called()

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


class ArchiveMemberPathResolutionTest(unittest.TestCase):
  """Tests Android <container_path>!<member_path> validation and resolution."""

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

  def test_resolves_archive_member_with_and_without_leading_slash(self):
    """Resolves APK and non-APK <container>!<member> paths (with and without a
    leading slash) to lib.unstripped/libchrome.so in BUILD_DIR without adb."""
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
    zip_container = '/data/local/tmp/bundle.zip!/lib/x86_64/libchrome.so'

    self.assertEqual(unstripped_path,
                     symbols_downloader.filter_binary_path(with_slash))
    self.assertEqual(unstripped_path,
                     symbols_downloader.filter_binary_path(without_slash))
    self.assertEqual(unstripped_path,
                     symbols_downloader.filter_binary_path(zip_container))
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

  def test_archive_member_resolves_from_downloaded_symbols_on_regular_bot(self):
    """On a regular bot, an archive member path that misses BUILD_DIR resolves
    from SYMBOLS_DIR/downloaded/ without invoking adb pull."""
    os.environ.pop('UWORKER', None)
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    self.mock.ensure_system_symbols.return_value = True

    downloaded_symbols_dir = os.path.join(self.symbols_dir, 'downloaded')
    symbol_path = os.path.join(
        downloaded_symbols_dir,
        'symbols/system/priv-app/PrebuiltGmsCore/lib/arm64/libconscrypt_jni.so')
    os.makedirs(os.path.dirname(symbol_path), exist_ok=True)
    with open(symbol_path, 'wb'):
      pass

    actual_path = symbols_downloader.filter_binary_path(
        '/system/priv-app/PrebuiltGmsCore/PrebuiltGmsCore.apk!/lib/arm64/'
        'libconscrypt_jni.so')

    self.assertEqual(symbol_path, actual_path)
    self.mock.ensure_system_symbols.assert_called_once_with(
        downloaded_symbols_dir)
    self.mock.run_command.assert_not_called()

  def test_missing_archive_member_returns_empty_on_regular_bot(self):
    """On a regular bot, an archive member path that misses both BUILD_DIR and
    SYMBOLS_DIR/downloaded/ returns '' without invoking adb pull."""
    os.environ.pop('UWORKER', None)
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    self.mock.ensure_system_symbols.return_value = True

    downloaded_symbols_dir = os.path.join(self.symbols_dir, 'downloaded')
    os.makedirs(downloaded_symbols_dir, exist_ok=True)

    actual_path = symbols_downloader.filter_binary_path(
        '/system/priv-app/PrebuiltGmsCore/PrebuiltGmsCore.apk!/lib/arm64/'
        'libmissing.so')

    self.assertEqual('', actual_path)
    self.mock.ensure_system_symbols.assert_called_once_with(
        downloaded_symbols_dir)
    self.mock.run_command.assert_not_called()

  def test_rejects_malformed_and_unsafe_archive_member_paths(self):
    """Rejects traversal, option-like, hidden, multi-bang, empty-container, and
    empty-member bang paths in filter_binary_path."""
    unsafe_paths = [
        '!libchrome.so',
        '/data/app/x/base.apk!..',
        '/data/app/x/base.apk!-flag',
        '/data/app/x/base.apk!.hidden',
        '/data/app/x/base.apk!a!b',
        '/data/app/x/base.apk!',
        '/data/app/x/base.apk!/',
        '/data/app/x/base.apk!//lib/x86_64/libchrome.so',
        '/data/app/../base.apk!libchrome.so',
    ]
    for path in unsafe_paths:
      with self.subTest(path=path):
        self.assertEqual('', symbols_downloader.filter_binary_path(path))

    self.mock.run_command.assert_not_called()
    self.mock.fetch_artifact_get.assert_not_called()

  def test_pull_binary_from_device_rejects_archive_member_path(self):
    """Rejects archive member paths containing '!' without calling adb."""
    actual_path = symbols_downloader._pull_binary_from_device(  # pylint: disable=protected-access
        self.symbols_dir,
        '/data/app/~~abc==/org.chromium.chrome-1/base.apk!/lib/x86_64/'
        'libchrome.so')

    self.assertIsNone(actual_path)
    self.mock.run_command.assert_not_called()


class ResolveApkFrameTest(unittest.TestCase):
  """Tests offline APK frame resolution in symbols_downloader."""

  def setUp(self):
    super().setUp()
    test_helpers.patch_environ(self)
    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.temp_dir = os.path.realpath(temp_dir.name)
    self.build_dir = os.path.join(self.temp_dir, 'build')
    os.makedirs(self.build_dir)
    os.environ['BUILD_DIR'] = self.build_dir

  def test_resolves_base_apk_to_local_so_in_build_dir(self):
    """Resolves a matching base.apk offset to its local binary in BUILD_DIR."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    local_so = os.path.join(self.build_dir, 'lib', 'x86_64', 'libapp.so')
    os.makedirs(os.path.dirname(local_so), exist_ok=True)
    with open(local_so, 'wb'):
      pass

    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'com.example.app'
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x5000)

    self.assertEqual(local_so, result)
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)

  def test_skips_when_package_name_is_unknown(self):
    """When app.get_package_name() returns None, returns '' without inspecting
    the APK."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
        'clusterfuzz._internal.platforms.android.app.get_package_name',
    ])
    self.mock.get_package_name.return_value = None
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    os.environ.pop('PKG_NAME', None)
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x5000)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_not_called()

  def test_uses_app_get_package_name_when_pkg_name_env_is_unset(self):
    """When PKG_NAME is unset, derives the target package via
    app.get_package_name() and resolves the matching APK frame."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
        'clusterfuzz._internal.platforms.android.app.get_package_name',
    ])
    self.mock.get_package_name.return_value = 'com.example.app'
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    local_so = os.path.join(self.build_dir, 'lib', 'x86_64', 'libapp.so')
    os.makedirs(os.path.dirname(local_so), exist_ok=True)
    with open(local_so, 'wb'):
      pass

    os.environ['APP_PATH'] = apk_path
    os.environ.pop('PKG_NAME', None)
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x5000)

    self.assertEqual(local_so, result)
    self.mock.get_package_name.assert_called_once_with()
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)

  def test_skips_foreign_package_apk(self):
    """A base.apk for a different package returns '' without inspecting APK."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    os.environ['PKG_NAME'] = 'com.example.app'
    other_apk = '/data/app/~~abc==/com.other.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(other_apk, 0x1000)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_not_called()

  def test_skips_sibling_package_with_shared_prefix(self):
    """Package matching requires a '-' boundary after package name; returns ''
    for a sibling package with a shared prefix."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    os.environ['PKG_NAME'] = 'com.example.app'
    sibling_apk = '/data/app/~~abc==/com.example.app.beta-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(sibling_apk, 0x1000)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_not_called()

  def test_returns_empty_when_app_path_is_unset(self):
    """Returns '' when APP_PATH is not set."""
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ.pop('APP_PATH', None)

    self.assertEqual('', symbols_downloader.resolve_apk_frame(
        device_apk, 0x1000))

  def test_returns_empty_when_app_path_is_not_apk(self):
    """Returns '' when APP_PATH is not an APK."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'native_fuzzer')

    self.assertEqual('', symbols_downloader.resolve_apk_frame(
        device_apk, 0x1000))
    self.mock.find_library_at_offset.assert_not_called()

  def test_returns_empty_when_offset_is_unmapped(self):
    """Returns '' when find_library_at_offset returns None."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = None
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x1000)

    self.assertEqual('', result)

  def test_returns_empty_when_local_so_is_missing(self):
    """Returns '' when the resolved library is absent from BUILD_DIR."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libmissing.so'
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x1000)

    self.assertEqual('', result)

  def test_prefers_lib_unstripped_over_stripped_copies_in_build_dir(self):
    """When lib.unstripped/libapp.so, root libapp.so, and lib/x86_64/libapp.so
    all exist in BUILD_DIR, resolves the APK frame to
    lib.unstripped/libapp.so."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped', 'libapp.so')
    root_stripped_so = os.path.join(self.build_dir, 'libapp.so')
    abi_stripped_so = os.path.join(self.build_dir, 'lib', 'x86_64', 'libapp.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    os.makedirs(os.path.dirname(abi_stripped_so), exist_ok=True)
    with open(unstripped_so, 'wb'):
      pass
    with open(root_stripped_so, 'wb'):
      pass
    with open(abi_stripped_so, 'wb'):
      pass

    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'com.example.app'
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x5000)

    self.assertEqual(unstripped_so, result)
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)

  def test_falls_back_to_abi_subdir_when_unstripped_copy_is_absent(self):
    """When lib.unstripped/ and exe.unstripped/ exist in BUILD_DIR without
    libapp.so, falls back to the matching ABI path lib/x86_64/libapp.so rather
    than another ABI's copy."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    os.makedirs(os.path.join(self.build_dir, 'lib.unstripped'), exist_ok=True)
    os.makedirs(os.path.join(self.build_dir, 'exe.unstripped'), exist_ok=True)
    decoy_abi_so = os.path.join(self.build_dir, 'lib', 'arm64-v8a', 'libapp.so')
    abi_so = os.path.join(self.build_dir, 'lib', 'x86_64', 'libapp.so')
    os.makedirs(os.path.dirname(decoy_abi_so), exist_ok=True)
    os.makedirs(os.path.dirname(abi_so), exist_ok=True)
    with open(decoy_abi_so, 'wb'):
      pass
    with open(abi_so, 'wb'):
      pass

    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'com.example.app'
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x5000)

    self.assertEqual(abi_so, result)
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)

  def test_skips_apk_inspection_when_build_dir_is_unset(self):
    """When BUILD_DIR is unset, returns '' before calling
    find_library_at_offset."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    os.environ.pop('BUILD_DIR', None)

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x1000)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_not_called()

  def test_rejects_path_traversal_library_path_from_apk(self):
    """When find_library_at_offset returns a traversal entry path such as
    '../../etc/passwd', rejects it and returns '' even if a matching basename
    exists in BUILD_DIR."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = '../../etc/passwd'
    device_apk = '/data/app/com.example.app-1/base.apk'
    os.environ['PKG_NAME'] = 'com.example.app'
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    decoy_path = os.path.join(self.build_dir, 'lib.unstripped', 'passwd')
    os.makedirs(os.path.dirname(decoy_path), exist_ok=True)
    with open(decoy_path, 'wb'):
      pass

    result = symbols_downloader.resolve_apk_frame(device_apk, 0x1000)

    self.assertEqual('', result)

  def test_resolves_page_aligned_apk_end_to_end(self):
    """Given a real APK with local-header-only alignment padding around a
    stored ELF entry, resolves the offset end-to-end without mocks to the
    unstripped .so in BUILD_DIR."""
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    os.makedirs(os.path.dirname(apk_path), exist_ok=True)
    with zipfile.ZipFile(apk_path, 'w') as apk_zip:
      zip_entry = zipfile.ZipInfo('lib/arm64-v8a/libapp.so')
      zip_entry.compress_type = zipfile.ZIP_STORED
      zip_entry.extra = b'\x00' * 24
      apk_zip.writestr(zip_entry, b'\x7fELF' + b'\x00' * 0x4000)
      zip_entry.extra = b''
      apk_offset = apk_zip.fp.tell() - zip_entry.compress_size

    unstripped_so = os.path.join(self.build_dir, 'lib.unstripped', 'libapp.so')
    stripped_so = os.path.join(self.build_dir, 'lib', 'arm64-v8a', 'libapp.so')
    os.makedirs(os.path.dirname(unstripped_so), exist_ok=True)
    os.makedirs(os.path.dirname(stripped_so), exist_ok=True)
    with open(unstripped_so, 'wb'):
      pass
    with open(stripped_so, 'wb'):
      pass

    os.environ['APP_PATH'] = apk_path
    os.environ['PKG_NAME'] = 'com.example.app'
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.resolve_apk_frame(device_apk, apk_offset)

    self.assertEqual(unstripped_so, result)


class FilterBinaryPathApkTest(unittest.TestCase):
  """Tests Android .apk routing and path validation in filter_binary_path."""

  def setUp(self):
    super().setUp()
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.adb.run_command',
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
    os.environ['PKG_NAME'] = 'com.example.app'

  def test_resolves_apk_with_offset_offline_without_adb_pull(self):
    """Given an Android .apk path and valid offset, filter_binary_path resolves
    it offline via resolve_apk_frame without invoking adb."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = 'lib/x86_64/libapp.so'
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    local_so = os.path.join(self.build_dir, 'lib.unstripped', 'libapp.so')
    os.makedirs(os.path.dirname(local_so), exist_ok=True)
    with open(local_so, 'wb'):
      pass
    os.environ['APP_PATH'] = apk_path
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.filter_binary_path(device_apk, 0x5000)

    self.assertEqual(local_so, result)
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)
    self.mock.run_command.assert_not_called()

  def test_unresolved_apk_with_offset_returns_empty_without_adb_pull(self):
    """Given an Android .apk path whose offset does not resolve to an embedded
    library, returns '' without invoking adb pull."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    self.mock.find_library_at_offset.return_value = None
    apk_path = os.path.join(self.build_dir, 'apks', 'app.apk')
    os.environ['APP_PATH'] = apk_path
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.filter_binary_path(device_apk, 0x5000)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_called_once_with(apk_path, 0x5000)
    self.mock.run_command.assert_not_called()

  def test_apk_without_offset_returns_empty_without_adb_pull(self):
    """Given an Android .apk path with apk_offset=None, returns '' without
    inspecting the APK or invoking adb pull."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.apk_symbol_resolver.'
        'find_library_at_offset',
    ])
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    device_apk = '/data/app/~~abc==/com.example.app-XYZ==/base.apk'

    result = symbols_downloader.filter_binary_path(device_apk)

    self.assertEqual('', result)
    self.mock.find_library_at_offset.assert_not_called()
    self.mock.run_command.assert_not_called()

  def test_rejects_crafted_apk_paths_with_quotes_or_spaces(self):
    """Given malformed .apk paths containing quotes or spaces, returns ''
    before calling resolve_apk_frame or adb."""
    test_helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'resolve_apk_frame',
    ])
    os.environ['APP_PATH'] = os.path.join(self.build_dir, 'app.apk')
    crafted_paths = [
        '/data/app/com.example.app-1/"bad".apk',
        '/data/app/com.example.app-1/has space.apk',
    ]

    for crafted_path in crafted_paths:
      with self.subTest(path=crafted_path):
        self.assertEqual(
            '', symbols_downloader.filter_binary_path(crafted_path, 0x1000))

    self.mock.resolve_apk_frame.assert_not_called()
    self.mock.run_command.assert_not_called()
