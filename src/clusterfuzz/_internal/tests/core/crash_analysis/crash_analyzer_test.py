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
"""crash_analyzer tests."""

import os
import unittest

from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


class IgnoreStacktraceTest(unittest.TestCase):
  """Tests CrashComparer."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_search_excludes(self):
    """Test SEARCH_EXCLUDES env var works."""
    crash_stacktrace = 'aaa\nbbbbbbb\nccc\nddd\n\n'
    self.assertFalse(crash_analyzer.ignore_stacktrace(crash_stacktrace))

    os.environ['SEARCH_EXCLUDES'] = r'eeee'
    self.assertFalse(crash_analyzer.ignore_stacktrace(crash_stacktrace))

    os.environ['SEARCH_EXCLUDES'] = r'ccc'
    self.assertTrue(crash_analyzer.ignore_stacktrace(crash_stacktrace))

  def test_stack_blacklist_regexes(self):
    """Test stacktrace.stack_blacklist_regexes in project.yaml works."""

    def _mock_config_get(_, param):
      """Handle test configuration options."""
      if param == 'stacktrace.stack_blacklist_regexes':
        return [r'.*[c]{3}']
      return None

    test_helpers.patch(
        self, ['clusterfuzz._internal.config.local_config.ProjectConfig.get'])
    self.mock.get.side_effect = _mock_config_get

    crash_stacktrace = 'aaa\nbbbbbbb\nzzzccc\nddd\n\n'
    self.assertTrue(crash_analyzer.ignore_stacktrace(crash_stacktrace))

    crash_stacktrace = 'aaa\nbbbbbbb\nddd\n\n'
    self.assertFalse(crash_analyzer.ignore_stacktrace(crash_stacktrace))


class IsSecurityIssueTest(unittest.TestCase):
  """Tests is_security_issue."""

  def test_v8_sandbox_violation_ignores_non_security_signals(self):
    """V8 sandbox violations stay security bugs regardless of trailing signal."""
    stacktraces = [
        '==1==ERROR: AddressSanitizer: ILL on unknown address 0x1234',
        '==1==ERROR: AddressSanitizer: ABRT on unknown address 0x0',
        '==1==ERROR: AddressSanitizer: BUS on unknown address 0x1234',
        '==1==ERROR: AddressSanitizer: FPE on unknown address 0x1234',
        '==1==ERROR: AddressSanitizer: breakpoint on unknown address 0x1234',
        '    #0 0x1234 in gsignal raise.c:56',
    ]
    for stacktrace in stacktraces:
      with self.subTest(stacktrace=stacktrace):
        self.assertFalse(
            crash_analyzer.is_security_issue(stacktrace, 'UNKNOWN', '0x1234'))
        for crash_type in (
            'V8 sandbox violation',
            'V8 sandbox violation\nREAD 8',
            'V8 sandbox violation\nWRITE 4',
        ):
          self.assertTrue(
              crash_analyzer.is_security_issue(stacktrace, crash_type, ''))


class IsMemoryToolCrashTest(unittest.TestCase):
  """Tests is_memory_tool_crash Android signal check."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(
        self, ['clusterfuzz._internal.system.environment.is_android'])
    self.mock.is_android.return_value = True

  def test_android_signal_fault_addr(self):
    """A genuine Android signal crash is still detected."""
    stacktrace = 'signal 11 (SIGSEGV), code 1, fault addr 0x0\n'
    self.assertTrue(crash_analyzer.is_memory_tool_crash(stacktrace))

  def test_android_signal_markers_out_of_order(self):
    """Markers in the wrong order do not match."""
    stacktrace = 'fault addr 0x0 (SIGSEGV) signal 11\n'
    self.assertFalse(crash_analyzer.is_memory_tool_crash(stacktrace))

  def test_android_signal_long_near_miss(self):
    """Long near-miss output completes instead of backtracking."""
    stacktrace = 'signal (SIG x ' * 10000
    self.assertFalse(crash_analyzer.is_memory_tool_crash(stacktrace))
