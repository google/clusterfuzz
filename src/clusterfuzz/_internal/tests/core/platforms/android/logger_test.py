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
"""logger tests."""
import os
import unittest

from clusterfuzz._internal.platforms.android import logger
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers

DATA_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), 'logger_data')


class IsLineValidTest(unittest.TestCase):
  """Tests is_line_valid."""

  def test_beginning_of(self):
    """Tests beginning of line."""
    self.assertFalse(logger.is_line_valid('--------- beginning of system'))

  def test_debug(self):
    """Tests debug line."""
    self.assertFalse(
        logger.is_line_valid('D/ConnectivityService(  812): notifyType'))

  def test_verbose(self):
    """Tests verbose line."""
    self.assertFalse(
        logger.is_line_valid('V/chromium( 8572): [VERBOSE1:] Not implemented.'))

  def test_chromium_resource_load(self):
    """Tests verbose line."""
    self.assertTrue(
        logger.is_line_valid(
            'V/chromium( 8530): [VERBOSE1:network_delegate.cc(31)] '
            'NetworkDelegate::NotifyBeforeURLRequest: '
            'https://en.m.wikipedia.org'))

  def test_info(self):
    """Tests info line."""
    self.assertTrue(
        logger.is_line_valid(
            'I/chromium( 8530): [INFO:CONSOLE(166)] Hello world!'))


class FilterLogOutputTest(unittest.TestCase):
  """Tests filter_log_output."""

  def setUp(self):
    test_helpers.patch(self, ['clusterfuzz._internal.metrics.logs.error'])

  def _get_log_content(self, filename):
    return open(os.path.join(DATA_PATH, filename)).read()

  def test_sanitizer_and_check_stack(self):
    """Tests sanitizer check failure log output."""
    unfiltered_log_output = self._get_log_content(
        'check_failure_and_asan_log.txt')
    expected_filtered_log_output = self._get_log_content(
        'check_failure_and_asan_log_expected.txt')
    actual_filtered_log_output = logger.filter_log_output(unfiltered_log_output)

    self.assertEqual(actual_filtered_log_output, expected_filtered_log_output)
    self.assertEqual(0, self.mock.error.call_count)

  def test_process_with_type(self):
    """Tests log output where process has a type specifier."""
    self.assertEqual(
        '--------- EXT4-fs (loop25) (781):\n'
        'mounted filesystem without journal. Opts: (null)\n',
        logger.filter_log_output(
            'I/EXT4-fs (loop25)(  781): '
            'mounted filesystem without journal. Opts: (null)'))

  def test_preserves_mmap_offset_on_normalized_android_frames(self):
    """Passes bare APK, 0x-PC APK, DT_SONAME tombstone, and non-APK odex frames
    with (offset 0x...) to filter_log_output and asserts each normalized frame
    preserves its offset suffix while stripping function and BuildId metadata.
    """
    raw_log = (
        'F/DEBUG   ( 1234):       #00 pc 0000000000003234  '
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk '
        '(offset 0x1100) (BuildId: 3d729b7b2fd2ea9b)\n'
        'F/chromium( 1234):       #01 pc 0x0000000000000234  '
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk '
        '(offset 0x2A00)\n'
        'F/DEBUG   ( 1234):       #02 pc 0000000000005678  '
        '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk!libchrome.so '
        '(offset 0x593c000) (FooBar+16) (BuildId: 3d729b7b2fd2ea9b)\n'
        'F/DEBUG   ( 1234):       #03 pc 0000000000009abc  '
        '/system/framework/oat/x86_64/services.odex (offset 0x2000)\n')

    actual = logger.filter_log_output(raw_log)

    self.assertEqual(
        '--------- DEBUG (1234):\n'
        '    #0 0x0000000000003234 '
        '(/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk'
        '+0x0000000000003234) (offset 0x1100)\n'
        '--------- chromium (1234):\n'
        '    #1 0x0000000000000234 '
        '(/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk'
        '+0x0000000000000234) (offset 0x2A00)\n'
        '--------- DEBUG (1234):\n'
        '    #2 0x0000000000005678 '
        '(/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk!libchrome.so'
        '+0x0000000000005678) (offset 0x593c000)\n'
        '    #3 0x0000000000009abc '
        '(/system/framework/oat/x86_64/services.odex'
        '+0x0000000000009abc) (offset 0x2000)\n', actual)

  def test_leaves_frames_without_mmap_offset_unchanged(self):
    """Passes standard .so and .apk pc frames without an offset suffix to
    filter_log_output and asserts no (offset ...) suffix is appended."""
    raw_log = ('F/DEBUG   ( 1234):       #00 pc 0000000000001234  '
               '/system/lib64/libc.so (abort+164) (BuildId: abcdef)\n'
               'F/DEBUG   ( 1234):       #01 pc 0000000000005678  '
               '/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk '
               '(BuildId: 3d729b7b2fd2ea9b)\n')

    actual = logger.filter_log_output(raw_log)

    self.assertEqual(
        '--------- DEBUG (1234):\n'
        '    #0 0x0000000000001234 (/system/lib64/libc.so+0x0000000000001234)\n'
        '    #1 0x0000000000005678 '
        '(/data/app/~~abc==/org.chromium.chrome-XYZ==/base.apk'
        '+0x0000000000005678)\n', actual)
