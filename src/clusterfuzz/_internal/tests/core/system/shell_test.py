# Copyright 2019 Google LLC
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
"""shell tests."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from pyfakefs import fake_filesystem_unittest

from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import shell
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils


class RemoveEmptyFilesTest(fake_filesystem_unittest.TestCase):
  """Tests for remove_empty_files."""

  def setUp(self):
    # FIXME: Add support for Windows.
    if not environment.is_posix():
      self.skipTest('Process tests are only applicable for posix platforms.')

    test_utils.set_up_pyfakefs(self)

  def test_remove(self):
    """Test remove."""
    self.fs.create_file('/test/aa/bb.txt', contents='s')
    self.fs.create_file('/test/aa/cc.txt', contents='')
    self.fs.create_file('/test/aa/aa/dd.txt', contents='s')
    self.fs.create_file('/test/aa/aa/aa.txt', contents='')

    shell.remove_empty_files('/test')

    self.assertTrue(os.path.exists('/test/aa/bb.txt'))
    self.assertTrue(os.path.exists('/test/aa/aa/dd.txt'))
    self.assertFalse(os.path.exists('/test/aa/cc.txt'))
    self.assertFalse(os.path.exists('/test/aa/aa/aa.txt'))

  def test_ignore_file(self):
    self.fs.create_file('/test/aa/cc.txt', contents='')
    shell.remove_empty_files('/test/aa/cc.txt')
    self.assertTrue(os.path.exists('/test/aa/cc.txt'))

  @mock.patch('os.remove', autospec=True)
  def test_exception(self, mock_remove):
    # bypass pyfakefs's os.remove.
    os.remove = mock_remove
    mock_remove.side_effect = OSError()

    self.fs.create_file('/test/aa/cc.txt', contents='')
    shell.remove_empty_files('/test')
    self.assertTrue(os.path.exists('/test/aa/cc.txt'))


class RemoveDirectoryTest(unittest.TestCase):
  """Tests for remove_directory."""

  def setUp(self):
    test_helpers.patch(self, [
        'os.chmod',
        'os.makedirs',
        'os.path.exists',
        'subprocess.run',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.metrics.logs.warning',
        'shutil.rmtree',
    ])

  def _test_remove_os_specific(self, platform, recreate, raise_makedirs_error):
    """Helper for testing removing dir with os-specific command."""
    self.mock.platform.return_value = platform
    self.mock.exists.side_effect = [True, False, False]
    if raise_makedirs_error:
      self.mock.makedirs.side_effect = OSError()

    result = shell.remove_directory('dir', recreate=recreate)

    if recreate:
      self.assertEqual(not raise_makedirs_error, result)
    else:
      self.assertTrue(result)

    self.mock.rmtree.assert_has_calls([])
    if recreate:
      self.mock.makedirs.assert_has_calls([mock.call('dir')])
    else:
      self.mock.makedirs.assert_has_calls([])

  def test_remove_os_specific_windows(self):
    """Test remove with os-specific command on windows."""
    self._test_remove_os_specific('WINDOWS', True, False)
    self.mock.run.assert_not_called()
    self.mock.rmtree.assert_called_once_with('dir', ignore_errors=True)

  def test_remove_os_specific_non_windows(self):
    """Test remove with os-specific command on non-windows."""
    self._test_remove_os_specific('LINUX', True, False)
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', 'dir'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])

  def test_remove_without_recreate(self):
    """Test remove without recreate."""
    self._test_remove_os_specific('LINUX', False, True)

  def test_remove_with_makedirs_error(self):
    """Test remove when makedirs errors."""
    self._test_remove_os_specific('LINUX', True, True)

  def test_remove_shutil_success(self):
    """Test remove with shutil."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.exists.side_effect = [True, True, False]
    self.assertTrue(shell.remove_directory('dir'))
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', 'dir'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])
    self.mock.rmtree.assert_has_calls([mock.call('dir', onerror=mock.ANY)])

  def test_remove_shutil_failure(self):
    """Test remove with shutil but fails."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.exists.side_effect = [True, True, True]
    self.assertFalse(shell.remove_directory('dir'))
    self.mock.error.assert_has_calls(
        [mock.call('Failed to clear directory dir.')])
    self.assertEqual(0, self.mock.warning.call_count)
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', 'dir'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])
    self.mock.rmtree.assert_has_calls([mock.call('dir', onerror=mock.ANY)])

  def test_remove_shutil_failure_ignore_errors(self):
    self.mock.platform.return_value = 'LINUX'
    self.mock.exists.side_effect = [True, True, True]
    self.assertFalse(shell.remove_directory('dir', ignore_errors=True))
    self.mock.warning.assert_has_calls(
        [mock.call('Failed to clear directory dir.')])
    self.assertEqual(0, self.mock.error.call_count)
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', 'dir'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])
    self.mock.rmtree.assert_has_calls([mock.call('dir', onerror=mock.ANY)])

  def test_remove_shutil_onerror(self):
    """Test shutil invoking onerror."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.exists.side_effect = [True, True, False]
    self.assertTrue(shell.remove_directory('dir'))
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', 'dir'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])
    self.mock.rmtree.assert_has_calls([mock.call('dir', onerror=mock.ANY)])

    onerror = self.mock.rmtree.call_args[1]['onerror']
    fake_fn = mock.MagicMock()
    fake_fn.side_effect = OSError()

    onerror(fake_fn, 'dir/child', ImportError())

    self.mock.chmod.assert_has_calls([mock.call('dir/child', 0o750)])
    fake_fn.assert_has_calls([mock.call('dir/child')])

  def test_remove_directory_no_shell_injection(self):
    """Regression test for the FUZZ_INPUTS command-injection issue: a
    directory path containing shell metacharacters must never be
    interpreted by a shell, regardless of its contents."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.exists.side_effect = [True, False, False]
    malicious_dir = '/tmp/x_$(touch /tmp/should_not_be_created)'

    shell.remove_directory(malicious_dir, recreate=False)

    # The path must reach subprocess.run as a single argv element, not
    # inside a shell string - this is what makes command substitution
    # impossible no matter what the path contains.
    self.mock.run.assert_has_calls([
        mock.call(
            ['rm', '-rf', '--', malicious_dir],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False)
    ])
    for call in self.mock.run.call_args_list:
      self.assertNotIn('shell', call.kwargs)

  def test_remove_directory_no_shell_on_windows(self):
    """cmd.exe metacharacters must never reach a command line on Windows."""
    self.mock.platform.return_value = 'WINDOWS'
    self.mock.exists.side_effect = [True, False, False]
    malicious_dir = 'C:\\inputs&calc'

    shell.remove_directory(malicious_dir)

    self.mock.run.assert_not_called()
    self.mock.rmtree.assert_called_once_with(malicious_dir, ignore_errors=True)


class GetDirectoryFileCount(fake_filesystem_unittest.TestCase):
  """Tests for get_directory_file_count."""

  def setUp(self):
    test_utils.set_up_pyfakefs(self)

  def test(self):
    """Test get_directory_file_count."""
    self.fs.create_file('/test/aa/bb.txt', contents='abc')
    self.fs.create_file('/test/aa/cc.txt', contents='def')
    self.fs.create_file('/test/aa/aa/aa.txt', contents='ghi')
    self.fs.create_file('/test/aa/aa/dd.txt', contents='t')

    self.assertEqual(shell.get_directory_file_count('/test/aa'), 4)


class GetDirectorySizeTest(fake_filesystem_unittest.TestCase):
  """Tests for get_directory_size."""

  def setUp(self):
    test_utils.set_up_pyfakefs(self)

  def test(self):
    """Test get_directory_size."""
    self.fs.create_file('/test/aa/bb.txt', contents='abc')
    self.fs.create_file('/test/aa/cc.txt', contents='def')
    self.fs.create_file('/test/aa/aa/aa.txt', contents='ghi')
    self.fs.create_file('/test/aa/aa/dd.txt', contents='t')

    self.assertEqual(shell.get_directory_size('/test/aa'), 10)


class WhichTest(fake_filesystem_unittest.TestCase):
  """Tests for which (shutil.which)."""

  def setUp(self):
    # FIXME: Add support for Windows.
    if not environment.is_posix():
      self.skipTest('Which test is only supported on posix platforms.')

  def test(self):
    self.assertTrue(shutil.which('ls') in ['/bin/ls', '/usr/bin/ls'])


class ClearSystemTempDirectoryTest(fake_filesystem_unittest.TestCase):
  """Tests for clear_system_temp_directory."""

  def setUp(self):
    test_helpers.patch(self, [
        'tempfile.gettempdir',
    ])
    self.mock.gettempdir.return_value = '/tmp'

    test_utils.set_up_pyfakefs(self)

  def test(self):
    """Test clear_system_temp_directory works as expected."""
    self.fs.create_file('/tmp/aa/bb.txt', contents='abc')
    self.fs.create_file('/tmp/cc/dd/ee.txt', contents='def')
    self.fs.create_dir('/tmp/ff/gg')
    self.fs.create_dir('/tmp/hh')
    self.fs.create_dir('/unrelated')
    self.fs.create_file('/unrelated/zz.txt', contents='zzz')
    os.symlink('/unrelated/zz.txt', '/tmp/hh/gg.txt')
    os.symlink('/unrelated', '/tmp/ii')

    shell.clear_system_temp_directory()

    self.assertTrue(os.path.exists('/tmp'))
    self.assertTrue(os.path.exists('/unrelated'))
    self.assertEqual(shell.get_directory_file_count('/tmp'), 0)
    self.assertEqual(shell.get_directory_file_count('/unrelated'), 1)
    self.assertFalse(os.path.exists('/tmp/aa/bb.txt'))
    self.assertFalse(os.path.exists('/tmp/cc/dd/ee.txt'))
    self.assertFalse(os.path.exists('/tmp/ff/gg'))
    self.assertFalse(os.path.exists('/tmp/hh'))


class GetExecuteCommand(unittest.TestCase):
  """Test that the correct commands to run files are returned."""

  def call_and_assert_helper(self, expected_command, file_to_execute):
    """Call get_execute_command on |file_to_execute| and assert result equal to
    |expected_command|."""
    self.assertEqual(expected_command,
                     shell.get_execute_command(file_to_execute))

  def test_standard_script(self):
    """Test correct command returned for python script."""
    script_name = 'script.py'
    expected_command = sys.executable + ' ' + script_name
    self.call_and_assert_helper(expected_command, script_name)

  def test_java(self):
    """Test correct launch command returned for Java class."""
    script_name = 'javaclassfile.class'
    expected_command = 'java javaclassfile'
    self.call_and_assert_helper(expected_command, script_name)

  def test_binary(self):
    """Test correct launch command returned for a binary (executable) file."""
    executable_name = 'executable'
    self.call_and_assert_helper(executable_name, executable_name)

    executable_name += '.exe'
    self.call_and_assert_helper(executable_name, executable_name)


class GetInterpreter:
  """Test that the correct interpreters to execute a file are returned."""

  def get_interpreted_file_test(self):
    """Test correct interpreter is returned for a file that needs one."""
    self.assertEqual('python', shell.get_interpreter('run.py'))

  def get_non_interpreter_file_test(self):
    """Test that None is returned for a file that doesn't need one. We don't
    want empty string since this is easier to than None. """
    self.assertIsNone(shell.get_interpreter('executable'))


class IsPathInsideDirectoryTest(unittest.TestCase):
  """Tests for is_path_inside_directory."""

  def setUp(self):
    self.base_dir = tempfile.mkdtemp()
    self.target_dir = os.path.join(self.base_dir, 'reproducers')
    os.makedirs(self.target_dir)
    self.outside_file = os.path.join(self.base_dir, 'secret.txt')
    with open(self.outside_file, 'wb') as f:
      f.write(b'secret')

  def tearDown(self):
    shutil.rmtree(self.base_dir, ignore_errors=True)

  def test_valid_files(self):
    """Allows regular files directly or nested inside directory."""
    crash_file = os.path.join(self.target_dir, 'crash-1')
    with open(crash_file, 'wb') as f:
      f.write(b'data')
    nested_dir = os.path.join(self.target_dir, 'sub')
    os.makedirs(nested_dir)
    nested_file = os.path.join(nested_dir, 'crash-2')
    with open(nested_file, 'wb') as f:
      f.write(b'data')

    self.assertTrue(shell.is_path_inside_directory(crash_file, self.target_dir))
    self.assertTrue(
        shell.is_path_inside_directory(nested_file, self.target_dir))

  def test_symlinked_base_directory(self):
    """Allows regular files when the base directory itself is a symlink."""
    link_dir = os.path.join(self.base_dir, 'repro_link')
    os.symlink(self.target_dir, link_dir)
    crash_file = os.path.join(link_dir, 'crash-1')
    with open(os.path.join(self.target_dir, 'crash-1'), 'wb') as f:
      f.write(b'data')

    self.assertTrue(shell.is_path_inside_directory(crash_file, link_dir))

  def test_traversal_and_boundary_cases_rejected(self):
    """Rejects traversal, sibling prefixes, directories, and malformed paths."""
    sibling_dir = self.target_dir + '-evil'
    os.makedirs(sibling_dir)
    sibling_file = os.path.join(sibling_dir, 'crash-1')
    with open(sibling_file, 'wb') as f:
      f.write(b'data')

    subdir = os.path.join(self.target_dir, 'subdir')
    os.makedirs(subdir)

    invalid_paths = [
        '',
        None,
        self.target_dir,
        self.target_dir + os.sep,
        os.path.join(self.target_dir, '.'),
        os.path.join(self.target_dir, '..'),
        os.path.join(self.target_dir, '..', 'secret.txt'),
        sibling_file,
        subdir,
        os.path.join(self.target_dir, 'crash-\x00evil'),
        os.path.join(self.target_dir, 'a' * 10000),
    ]
    for path in invalid_paths:
      self.assertFalse(
          shell.is_path_inside_directory(
              path, self.target_dir, allow_missing=True),
          msg=f'Expected rejection for {path!r}')

  def test_symlinks_and_special_files_rejected(self):
    """Rejects escaping, dangling, circular symlinks and FIFOs."""
    escaping_link = os.path.join(self.target_dir, 'crash-escape')
    os.symlink(self.outside_file, escaping_link)

    dangling_link = os.path.join(self.target_dir, 'crash-dangling')
    os.symlink(os.path.join(self.base_dir, 'missing'), dangling_link)

    dangling_inside = os.path.join(self.target_dir, 'crash-dangling-in')
    os.symlink(os.path.join(self.target_dir, 'missing'), dangling_inside)

    loop_a = os.path.join(self.target_dir, 'crash-loop-a')
    loop_b = os.path.join(self.target_dir, 'crash-loop-b')
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)

    fifo_path = os.path.join(self.target_dir, 'crash-fifo')
    os.mkfifo(fifo_path)

    for path in (escaping_link, dangling_link, dangling_inside, loop_a,
                 os.path.join(loop_a, 'crash-1'), fifo_path):
      self.assertFalse(
          shell.is_path_inside_directory(
              path, self.target_dir, allow_missing=True),
          msg=f'Expected rejection for {path!r}')
    self.assertFalse(
        shell.is_path_inside_directory(
            os.path.join(self.outside_file, 'crash-1'),
            self.outside_file,
            allow_missing=True))

  def test_allow_missing(self):
    """Checks allow_missing behavior for missing paths inside and outside."""
    missing_inside = os.path.join(self.target_dir, 'crash-missing')
    missing_outside = os.path.join(self.target_dir, '..', 'crash-missing')
    link_subdir = os.path.join(self.target_dir, 'link_out')
    os.symlink(self.base_dir, link_subdir)
    missing_via_link = os.path.join(link_subdir, 'crash-missing')

    self.assertFalse(
        shell.is_path_inside_directory(
            missing_inside, self.target_dir, allow_missing=False))
    self.assertTrue(
        shell.is_path_inside_directory(
            missing_inside, self.target_dir, allow_missing=True))
    self.assertFalse(
        shell.is_path_inside_directory(
            missing_outside, self.target_dir, allow_missing=True))
    self.assertFalse(
        shell.is_path_inside_directory(
            missing_via_link, self.target_dir, allow_missing=True))
