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
"""Tests for the stack symbolizer module."""

import os
import tempfile
import unittest
from unittest import mock

from clusterfuzz._internal.crash_analysis.stack_parsing import stack_symbolizer
from clusterfuzz._internal.tests.test_libs import helpers

DATA_DIRECTORY = os.path.join(
    os.path.dirname(__file__), 'stack_symbolizer_data')

TEST_STACK_TRACE = ("    #0 0x0001 (/lib/foo.so+0x1000)\n"
                    "    #1 0x0002 (/lib/foo.so+0x2000)\n"
                    "    #2 0x0003 (/lib/foo.so+0x3000)\n")

TEST_STACK_TRACE_INLINE = ("    #0 0x0001 (/lib/foo.so+0x1000)\n"
                           "    #1 0x0002 (/lib/foo.so+0x2000)\n")

# Expected inputs and outputs for LLVM symbolizer (3 frames).
UNSYMBOLIZED_LLVM_FRAMES = [
    b'"/lib/foo.so" 0x1000\n',
    b'"/lib/foo.so" 0x2000\n',
    b'"/lib/foo.so" 0x3000\n',
]

SYMBOLIZED_LLVM_FRAMES = [
    # Frame 0
    b'llvm_func0\n',
    b'llvm_file0:10\n',
    b'\n',
    # Frame 1
    b'llvm_func1\n',
    b'llvm_file1:20\n',
    b'\n',
    # Frame 2
    b'llvm_func2\n',
    b'llvm_file2:30\n',
    b'\n'
]

# Expected inputs and outputs for addr2line symbolizer (3 frames).
UNSYMBOLIZED_ADDR2LINE_FRAMES = [
    b'0x1000\n',
    b'0x2000\n',
    b'0x3000\n',
]

SYMBOLIZED_ADDR2LINE_FRAMES = [
    # Frame 0
    b'addr2line_func0\n',
    b'addr2line_file0:1\n',
    # Frame 1
    b'addr2line_func1\n',
    b'addr2line_file1:1\n',
    # Frame 2
    b'addr2line_func2\n',
    b'addr2line_file2:1\n',
]

# In practice, both symbolizers format their output the same way, but we use
# distinct mocked function names (e.g. 'llvm_func0' vs 'addr2line_func0')
# in our tests to verify which symbolizer was actually used.
EXPECTED_LLVM_OUTPUT = ("    #0 0x0001 in llvm_func0 llvm_file0:10\n"
                        "    #1 0x0002 in llvm_func1 llvm_file1:20\n"
                        "    #2 0x0003 in llvm_func2 llvm_file2:30\n")

EXPECTED_ADDR2LINE_OUTPUT = (
    "    #0 0x0001 in addr2line_func0 addr2line_file0:1\n"
    "    #1 0x0002 in addr2line_func1 addr2line_file1:1\n"
    "    #2 0x0003 in addr2line_func2 addr2line_file2:1\n")

# Expected inputs and outputs for LLVM inline frames test.
UNSYMBOLIZED_LLVM_INLINE_FRAMES = [
    b'"/lib/foo.so" 0x1000\n',
    b'"/lib/foo.so" 0x2000\n',
]

SYMBOLIZED_LLVM_INLINE_FRAMES = [
    # Frame 0 (Inline)
    b'llvm_inline_func\n',
    b'llvm_inline_file:5\n',
    # Frame 0 (Caller)
    b'llvm_caller_func\n',
    b'llvm_caller_file:10\n',
    b'\n',
    # Frame 1
    b'llvm_func1\n',
    b'llvm_file1:20\n',
    b'\n'
]

EXPECTED_LLVM_INLINE_OUTPUT = (
    "    #0 0x0001 in llvm_inline_func llvm_inline_file:5\n"
    "    #1 0x0001 in llvm_caller_func llvm_caller_file:10\n"
    "    #2 0x0002 in llvm_func1 llvm_file1:20\n")


class ChromeDsymHintsTests(unittest.TestCase):
  """Tests chrome_dsym_hints."""

  def test_standalone_executable(self):
    """Tests that standalone executable work as expected."""
    self.assertEqual([], stack_symbolizer.chrome_dsym_hints('/build/binary'))

  def test_standalone_framework_or_app(self):
    """Tests that standalone frame or app bundle work as expected."""
    self.assertEqual(
        ['/build/Content Shell.dSYM'],
        stack_symbolizer.chrome_dsym_hints('/build/Content Shell.app'))
    self.assertEqual(
        ['/build/Content Shell.dSYM'],
        stack_symbolizer.chrome_dsym_hints('/build/Content Shell.framework'))

  def test_nested_bundles(self):
    """Tests that two or three nested bundles work as expected."""
    self.assertEqual(
        ['/build/Content Shell Helper.dSYM'],
        stack_symbolizer.chrome_dsym_hints(
            '/build/Content Shell.app/Contents'
            '/Frameworks/Content Shell Framework.framework/Versions/C/Helpers'
            '/Content Shell Helper.app/Contents/MacOS/Content Shell Helper'))
    self.assertEqual(
        ['/build/Content Shell Helper.dSYM'],
        stack_symbolizer.chrome_dsym_hints(
            '/build/Content Shell.app/Contents'
            '/Versions/C/Helpers'
            '/Content Shell Helper.app/Contents/MacOS/Content Shell Helper'))


class LLVMSymbolizerTest(unittest.TestCase):
  """Tests for llvm-symbolizer."""

  def setUp(self):
    super().setUp()
    get_llvm_symbolizer_path_patcher = mock.patch(
        'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path',
        return_value='llvm-symbolizer')
    get_llvm_symbolizer_path_patcher.start()
    self.addCleanup(get_llvm_symbolizer_path_patcher.stop)

    original_exists = os.path.exists
    exists_patcher = mock.patch(
        'os.path.exists',
        side_effect=
        lambda path: path == 'llvm-symbolizer' or original_exists(path))
    exists_patcher.start()
    self.addCleanup(exists_patcher.stop)

  def _get_called_binaries(self, mock_popen):
    """Returns the list of binary paths called by mock_popen, in order."""
    # Each call in call_args_list is (args, kwargs).
    # args[0] is the 'cmd' list, and cmd[0] is the binary path.
    return [args[0][0] for args, _ in mock_popen.call_args_list]

  def _mock_successful_llvm_process(self):
    """Mocks a successful llvm-symbolizer process.

    This mock expects to be called with UNSYMBOLIZED_LLVM_FRAMES and returns
    SYMBOLIZED_LLVM_FRAMES.
    """
    mock_llvm_stdin = mock.Mock()
    num_writes = 0

    def write_side_effect(data):
      nonlocal num_writes
      self.assertEqual(UNSYMBOLIZED_LLVM_FRAMES[num_writes], data)
      num_writes += 1

    mock_llvm_stdin.write.side_effect = write_side_effect

    mock_llvm_process = mock.Mock()
    mock_llvm_process.stdin = mock_llvm_stdin
    mock_llvm_process.stdout = mock.Mock()
    mock_llvm_process.stdout.readline.side_effect = list(SYMBOLIZED_LLVM_FRAMES)
    mock_llvm_process.stderr = mock.Mock()
    mock_llvm_process.stderr.readline.return_value = b''
    # return None to indicate the process is still running.
    mock_llvm_process.poll.return_value = None

    return mock_llvm_process

  def _mock_llvm_inline_process(self):
    """Mocks an llvm-symbolizer process returning inline frames.

    This mock expects to be called with UNSYMBOLIZED_LLVM_INLINE_FRAMES and
    returns SYMBOLIZED_LLVM_INLINE_FRAMES.
    """
    mock_llvm_stdin = mock.Mock()
    num_writes = 0

    def write_side_effect(data):
      nonlocal num_writes
      self.assertEqual(UNSYMBOLIZED_LLVM_INLINE_FRAMES[num_writes], data)
      num_writes += 1

    mock_llvm_stdin.write.side_effect = write_side_effect

    mock_llvm_process = mock.Mock()
    mock_llvm_process.stdin = mock_llvm_stdin
    mock_llvm_process.stdout = mock.Mock()
    mock_llvm_process.stdout.readline.side_effect = list(
        SYMBOLIZED_LLVM_INLINE_FRAMES)
    mock_llvm_process.stderr = mock.Mock()
    mock_llvm_process.stderr.readline.return_value = b''
    # return None to indicate the process is still running.
    mock_llvm_process.poll.return_value = None

    return mock_llvm_process

  def _mock_addr2line_process(self, starting_frame=0):
    """Mocks a working addr2line process.

    This mock expects to be called with UNSYMBOLIZED_ADDR2LINE_FRAMES and
    returns SYMBOLIZED_ADDR2LINE_FRAMES.
    """
    mock_addr2line_stdin = mock.Mock()
    num_writes = starting_frame

    def write_side_effect(data):
      nonlocal num_writes
      self.assertEqual(UNSYMBOLIZED_ADDR2LINE_FRAMES[num_writes], data)
      num_writes += 1

    mock_addr2line_stdin.write.side_effect = write_side_effect

    mock_addr2line_process = mock.Mock()
    mock_addr2line_process.stdin = mock_addr2line_stdin
    mock_addr2line_process.stdout = mock.Mock()
    start_readline_index = starting_frame * 2
    mock_addr2line_process.stdout.readline.side_effect = list(
        SYMBOLIZED_ADDR2LINE_FRAMES[start_readline_index:])
    mock_addr2line_process.poll.return_value = 0
    return mock_addr2line_process

  def _mock_crashing_llvm_symbolizer(self, return_code=-11, stderr_content=''):
    """Mocks a llvm-symbolizer that acts as if it crashed when `UNSYMBOLIZED_LLVM_FRAMES[1]` is written to it."""
    mock_llvm_stdin = mock.Mock()
    mock_llvm_stdin.close.side_effect = BrokenPipeError(32, 'Broken pipe')

    crashed = False

    def write_side_effect(data):
      nonlocal crashed
      if data == UNSYMBOLIZED_LLVM_FRAMES[1]:
        crashed = True

    mock_llvm_stdin.write.side_effect = write_side_effect

    def flush_side_effect():
      if crashed:
        raise BrokenPipeError(32, 'Broken pipe')

    mock_llvm_stdin.flush.side_effect = flush_side_effect

    mock_llvm_process = mock.Mock()
    # poll() returns exit code after we crash
    mock_llvm_process.poll.side_effect = lambda: return_code if crashed else None
    mock_llvm_process.stdin = mock_llvm_stdin
    mock_llvm_process.stdout = mock.Mock()

    # Symbolize the first frame successfully by returning a function name,
    # file name, and a new line. Then return EOF the same way a
    # crashing symbolizer would.
    mock_llvm_process.stdout.readline.side_effect = list(
        SYMBOLIZED_LLVM_FRAMES[:3]) + [b'']
    mock_llvm_process.stderr = mock.Mock()

    if stderr_content:
      bytes_lines = [
          line.encode('utf-8') + b'\n' for line in stderr_content.splitlines()
      ]
      bytes_lines.append(b'')
      mock_llvm_process.stderr.readline.side_effect = bytes_lines
    else:
      mock_llvm_process.stderr.readline.return_value = b''

    return mock_llvm_process

  def _check_logging(self, return_code, stderr_content, expected_log_msgs,
                     mock_popen, mock_log_error):
    """Helper to check logging behavior under different crash scenarios."""

    # Set up mock for llvm-symbolizer process that exits after the first write.
    mock_llvm_process = self._mock_crashing_llvm_symbolizer(
        return_code=return_code, stderr_content=stderr_content)

    # Setup fallback addr2line symbolizer.
    mock_addr2line_process = self._mock_addr2line_process(starting_frame=1)

    mock_popen.side_effect = [mock_llvm_process, mock_addr2line_process]

    stack_symbolizer.symbolize_stacktrace(TEST_STACK_TRACE)

    expected_calls = [mock.call(msg) for msg in expected_log_msgs]
    mock_log_error.assert_has_calls(expected_calls)

    # Verify Popen calls
    self.assertEqual(['llvm-symbolizer', 'addr2line'],
                     self._get_called_binaries(mock_popen))

  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_successful_llvm_symbolization(self, mock_popen):
    """Test successful symbolization using llvm-symbolizer."""
    mock_successful_llvm_process = self._mock_successful_llvm_process()
    mock_popen.return_value = mock_successful_llvm_process

    actual_output = stack_symbolizer.symbolize_stacktrace(TEST_STACK_TRACE)
    self.assertEqual(EXPECTED_LLVM_OUTPUT, actual_output)

    # Verify Popen calls
    self.assertEqual(['llvm-symbolizer'], self._get_called_binaries(mock_popen))

  @mock.patch(
      'clusterfuzz._internal.system.environment.platform',
      return_value='WINDOWS')
  @mock.patch('subprocess.Popen')
  def test_windows_stacktrace_symbolization(self, mock_popen, _):
    """Test that Windows stack traces with backslashes and .exe are symbolized."""
    windows_stacktrace = (
        '    #0 0x7ff60660c969  (c:\\bot\\builds\\tint_wgsl_fuzzer.exe+0x14006c969)\n'
    )
    mock_llvm_stdin = mock.Mock()
    mock_llvm_process = mock.Mock()
    mock_llvm_process.stdin = mock_llvm_stdin
    mock_llvm_process.stdout = mock.Mock()
    mock_llvm_process.stdout.readline.side_effect = [
        b'tint::wgsl::reader::Parse\n',
        b'third_party/dawn/src/tint/reader.cc:123\n',
        b'\n',
    ]
    mock_llvm_process.stderr = mock.Mock()
    mock_llvm_process.stderr.readline.return_value = b''
    mock_llvm_process.poll.return_value = None
    mock_popen.return_value = mock_llvm_process

    actual_output = stack_symbolizer.symbolize_stacktrace(windows_stacktrace)
    expected_output = ('    #0 0x7ff60660c969 in tint::wgsl::reader::Parse '
                       'third_party/dawn/src/tint/reader.cc:123\n')
    self.assertEqual(expected_output, actual_output)

  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_llvm_inline_frames(self, mock_popen):
    """Test that llvm-symbolizer inline frames are correctly parsed and numbered."""
    mock_llvm_process = self._mock_llvm_inline_process()
    mock_popen.return_value = mock_llvm_process

    actual_output = stack_symbolizer.symbolize_stacktrace(
        TEST_STACK_TRACE_INLINE)
    self.assertEqual(EXPECTED_LLVM_INLINE_OUTPUT, actual_output)

    # Verify Popen calls
    self.assertEqual(['llvm-symbolizer'], self._get_called_binaries(mock_popen))

  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_symbolizer_crash(self, mock_popen):
    """Test that a crash in llvm-symbolizer is handled and falls back to system symbolizer."""

    # Set up mock for llvm-symbolizer process (crashes with SIGSEGV)
    mock_llvm_process = self._mock_crashing_llvm_symbolizer(return_code=-11)

    # Set up mock for addr2line process (fallback)
    mock_addr2line_process = self._mock_addr2line_process(starting_frame=1)

    mock_popen.side_effect = [mock_llvm_process, mock_addr2line_process]

    actual_output = stack_symbolizer.symbolize_stacktrace(TEST_STACK_TRACE)

    # Frame 0 is symbolized by LLVM, Frame 1 & 2 fallback to addr2line
    expected_output = ("    #0 0x0001 in llvm_func0 llvm_file0:10\n"
                       "    #1 0x0002 in addr2line_func1 addr2line_file1:1\n"
                       "    #2 0x0003 in addr2line_func2 addr2line_file2:1\n")
    self.assertEqual(expected_output, actual_output)

    # Verify Popen calls
    self.assertEqual(['llvm-symbolizer', 'addr2line'],
                     self._get_called_binaries(mock_popen))

  @mock.patch('clusterfuzz._internal.metrics.logs.error')
  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_return_code_neg11_no_stderr(self, mock_popen, mock_log_error):
    self._check_logging(
        return_code=-11,
        stderr_content='',
        expected_log_msgs=[
            'Symbolization using llvm-symbolizer failed (exit code -11) for: ""/lib/foo.so" 0x2000".\n'
            ' Previously symbolized: 0x0001 in llvm_func0 llvm_file0:10.\n',
        ],
        mock_popen=mock_popen,
        mock_log_error=mock_log_error)

  @mock.patch('clusterfuzz._internal.metrics.logs.error')
  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_return_code_neg11_with_stderr(self, mock_popen, mock_log_error):
    self._check_logging(
        return_code=-11,
        stderr_content='some error info',
        expected_log_msgs=[
            'Symbolization using llvm-symbolizer failed (exit code -11) for: ""/lib/foo.so" 0x2000".\n'
            ' Previously symbolized: 0x0001 in llvm_func0 llvm_file0:10.\n Stderr: some error info',
        ],
        mock_popen=mock_popen,
        mock_log_error=mock_log_error)

  @mock.patch('clusterfuzz._internal.metrics.logs.error')
  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_return_code_none_no_stderr(self, mock_popen, mock_log_error):
    self._check_logging(
        return_code=None,
        stderr_content='',
        expected_log_msgs=[
            'Symbolization using llvm-symbolizer failed for: ""/lib/foo.so" 0x2000".\n'
            ' Previously symbolized: 0x0001 in llvm_func0 llvm_file0:10.\n',
        ],
        mock_popen=mock_popen,
        mock_log_error=mock_log_error)

  @mock.patch('os.path.isfile')
  @mock.patch('os.path.exists', return_value=True)
  @mock.patch(
      'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path',
      return_value='/revisions/llvm-symbolizer')
  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_bundled_glibc_not_injected_into_symbolizer_ld_library_path(
      self, mock_popen, unused_sym_path, unused_exists, mock_isfile):
    """Test LLVMSymbolizer omits revisions/ from LD_LIBRARY_PATH when libc.so.6 exists."""
    del unused_sym_path, unused_exists
    mock_isfile.side_effect = lambda p: p == '/revisions/libc.so.6'
    mock_popen.return_value = self._mock_successful_llvm_process()

    actual_output = stack_symbolizer.symbolize_stacktrace(TEST_STACK_TRACE)
    self.assertEqual(EXPECTED_LLVM_OUTPUT, actual_output)
    _, popen_kwargs = mock_popen.call_args
    self.assertNotEqual('/revisions',
                        popen_kwargs['env'].get('LD_LIBRARY_PATH'))

  @mock.patch('os.path.isfile', return_value=False)
  @mock.patch('os.path.exists', return_value=True)
  @mock.patch(
      'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path',
      return_value='/resources/platform/linux/llvm-symbolizer')
  @mock.patch('subprocess.Popen')
  @mock.patch('sys.platform', 'linux')
  def test_toolchain_dir_set_in_symbolizer_ld_library_path(
      self, mock_popen, unused_sym_path, unused_exists, unused_isfile):
    """Test LLVMSymbolizer sets LD_LIBRARY_PATH when directory has no libc.so.6."""
    del unused_sym_path, unused_exists, unused_isfile
    mock_popen.return_value = self._mock_successful_llvm_process()

    actual_output = stack_symbolizer.symbolize_stacktrace(TEST_STACK_TRACE)
    self.assertEqual(EXPECTED_LLVM_OUTPUT, actual_output)
    _, popen_kwargs = mock_popen.call_args
    self.assertEqual('/resources/platform/linux',
                     popen_kwargs['env'].get('LD_LIBRARY_PATH'))


def _data_path(name):
  """Returns the path of a file in the test data directory. See the README.md
  there for what each file is."""
  return os.path.join(DATA_DIRECTORY, name)


class PeImageBaseAndSizeTest(unittest.TestCase):
  """Tests for get_pe_image_base_and_size."""

  def test_64_bit(self):
    """Tests that ImageBase and SizeOfImage are read from PE32+ files."""
    self.assertEqual((0x180000000, 0x3000),
                     stack_symbolizer.get_pe_image_base_and_size(
                         _data_path('x64.dll')))
    self.assertEqual((0x140000000, 0x3000),
                     stack_symbolizer.get_pe_image_base_and_size(
                         _data_path('x64.exe')))

  def test_32_bit(self):
    """Tests that ImageBase and SizeOfImage are read from PE32 files."""
    self.assertEqual((0x10000000, 0x3000),
                     stack_symbolizer.get_pe_image_base_and_size(
                         _data_path('x86.dll')))
    self.assertEqual((0x400000, 0x804000),
                     stack_symbolizer.get_pe_image_base_and_size(
                         _data_path('x86_large.exe')))

  def test_unreadable_file(self):
    """Tests that None is returned for files that are missing, truncated or
    not PE files."""
    for name in ('missing.dll', 'truncated.dll', 'not_pe.dll'):
      self.assertIsNone(
          stack_symbolizer.get_pe_image_base_and_size(_data_path(name)), name)


class AddPeImageBaseIfMissingTest(unittest.TestCase):
  """Tests for add_pe_image_base_if_missing."""

  def _add_image_base_if_missing(self, name, offset):
    """Calls add_pe_image_base_if_missing for the test data file |name|."""
    return stack_symbolizer.add_pe_image_base_if_missing(
        _data_path(name), offset)

  def test_missing_image_base(self):
    """Tests that ImageBase is added to plain RVAs, which is what sandboxed
    processes report."""
    self.assertEqual('0x180001000',
                     self._add_image_base_if_missing('x64.dll', '0x1000'))
    self.assertEqual('0x140001000',
                     self._add_image_base_if_missing('x64.exe', '0x1000'))
    self.assertEqual('0x10001000',
                     self._add_image_base_if_missing('x86.dll', '0x1000'))

  def test_has_image_base(self):
    """Tests that offsets that already include ImageBase are unchanged."""
    self.assertEqual('0x180001000',
                     self._add_image_base_if_missing('x64.dll', '0x180001000'))
    self.assertEqual('0x140001000',
                     self._add_image_base_if_missing('x64.exe', '0x140001000'))
    self.assertEqual('0x10001000',
                     self._add_image_base_if_missing('x86.dll', '0x10001000'))

  def test_image_bounds(self):
    """Tests the first and last offsets of the RVA and ImageBase + RVA ranges
    of x64.dll, which has ImageBase 0x180000000 and SizeOfImage 0x3000."""
    # [0, SizeOfImage) is missing ImageBase.
    self.assertEqual('0x180000000',
                     self._add_image_base_if_missing('x64.dll', '0x0'))
    self.assertEqual('0x180002fff',
                     self._add_image_base_if_missing('x64.dll', '0x2fff'))
    # Neither a valid RVA nor a valid ImageBase + RVA.
    self.assertEqual('0x3000',
                     self._add_image_base_if_missing('x64.dll', '0x3000'))
    self.assertEqual('0x17fffffff',
                     self._add_image_base_if_missing('x64.dll', '0x17fffffff'))
    # [ImageBase, ImageBase + SizeOfImage) already includes ImageBase.
    self.assertEqual('0x180000000',
                     self._add_image_base_if_missing('x64.dll', '0x180000000'))
    self.assertEqual('0x180002fff',
                     self._add_image_base_if_missing('x64.dll', '0x180002fff'))
    self.assertEqual('0x180003000',
                     self._add_image_base_if_missing('x64.dll', '0x180003000'))

  def test_overlapping_ranges(self):
    """Tests that offsets are unchanged if ImageBase < SizeOfImage, since then
    an offset can be both a valid RVA and a valid ImageBase + RVA."""
    # ImageBase 0x400000, SizeOfImage 0x804000.
    self.assertEqual('0x1000',
                     self._add_image_base_if_missing('x86_large.exe', '0x1000'))
    self.assertEqual(
        '0x401000', self._add_image_base_if_missing('x86_large.exe',
                                                    '0x401000'))

  def test_unreadable_binary(self):
    """Tests that offsets are unchanged for binaries that are missing,
    truncated or not PE files."""
    for name in ('missing.dll', 'truncated.dll', 'not_pe.dll'):
      self.assertEqual('0x1000', self._add_image_base_if_missing(
          name, '0x1000'), name)


class SymbolizeAddressPeImageBaseTest(unittest.TestCase):
  """Tests that SymbolizationLoop.symbolize_address adds a missing PE ImageBase
  to the offset it passes to the symbolizer."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.LLVMSymbolizerFactory',
    ])
    self.symbolizer = self.mock.LLVMSymbolizerFactory.return_value
    # symbolize_address caches symbolizers by binary in this global.
    stack_symbolizer.symbolizers = {}
    # ImageBase 0x180000000.
    self.binary = _data_path('x64.dll')

  @mock.patch('sys.platform', 'win32')
  def test_windows_missing_image_base(self):
    """Tests that ImageBase is added to plain RVAs on Windows."""
    stack_symbolizer.SymbolizationLoop().symbolize_address(
        '0x7ff600001000', self.binary, '0x1000', 'x86_64')
    self.symbolizer.symbolize.assert_called_once_with(
        '0x7ff600001000', self.binary, '0x180001000')

  @mock.patch('sys.platform', 'win32')
  def test_windows_has_image_base(self):
    """Tests that offsets that already include ImageBase are unchanged on
    Windows."""
    stack_symbolizer.SymbolizationLoop().symbolize_address(
        '0x7ff600001000', self.binary, '0x180001000', 'x86_64')
    self.symbolizer.symbolize.assert_called_once_with(
        '0x7ff600001000', self.binary, '0x180001000')

  @mock.patch('sys.platform', 'linux')
  def test_other_platforms(self):
    """Tests that offsets are unchanged on platforms other than Windows."""
    stack_symbolizer.SymbolizationLoop().symbolize_address(
        '0x7ff600001000', self.binary, '0x1000', 'x86_64')
    self.symbolizer.symbolize.assert_called_once_with('0x7ff600001000',
                                                      self.binary, '0x1000')


class ProcessTrustyStacktraceTest(unittest.TestCase):
  """Tests that process_trusty_stacktrace returns early without downloading symbols
  when required Trusty metadata is missing."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.platforms.android.symbols_downloader.download_trusty_symbols_if_needed',
        'clusterfuzz._internal.system.environment.get_value',
    ])
    self.loop = stack_symbolizer.SymbolizationLoop()

  def test_early_return_when_missing_app_and_bid(self):
    """Tests that we avoid processing the Trusty stacktrace and downloading
    symbols when both trusty_app and trusty_bid are missing."""
    stacktrace = 'Some standard crash without trusty metadata\n#0 0x1234'
    self.assertEqual(stacktrace,
                     self.loop.process_trusty_stacktrace(stacktrace))
    self.mock.download_trusty_symbols_if_needed.assert_not_called()

  def test_early_return_when_missing_app(self):
    """Tests that we avoid processing the Trusty stacktrace and downloading symbols
    when trusty_app is missing (even if trusty_bid is present)."""
    stacktrace = ', Build: 1234567, Built:\n#0 0x1234'
    self.assertEqual(stacktrace,
                     self.loop.process_trusty_stacktrace(stacktrace))
    self.mock.download_trusty_symbols_if_needed.assert_not_called()

  def test_early_return_when_missing_bid(self):
    """Tests that we avoid processing the Trusty stacktrace and downloading symbols
    when trusty_bid is missing (even if trusty_app is present)."""
    stacktrace = '(app: keymaster)\n#0 0x1234'
    self.assertEqual(stacktrace,
                     self.loop.process_trusty_stacktrace(stacktrace))
    self.mock.download_trusty_symbols_if_needed.assert_not_called()


class ProcessTrustyStacktraceSymbolsTest(unittest.TestCase):
  """Tests Trusted App stacktrace symbolization when symbols are local,
  downloaded, or unavailable."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.Addr2LineSymbolizer',
        ('fetch_artifact_get',
         'clusterfuzz._internal.platforms.android.fetch_artifact.get'),
        'clusterfuzz._internal.platforms.android.settings.get_build_parameters',
    ])
    temp_dir = tempfile.TemporaryDirectory()
    self.addCleanup(temp_dir.cleanup)
    self.symbols_dir = temp_dir.name

  def test_uworker_without_bundled_symbols(self):
    """On uworkers without Trusty ELFs in SYMBOLS_DIR, the stacktrace is
    returned unchanged and nothing is fetched or deleted."""
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    placeholder = os.path.join(self.symbols_dir, 'README.md')
    with open(placeholder, 'wb'):
      pass

    stacktrace = (
        'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
        'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
        '(app: keymaster)\n'
        'kSP+0x0df0: 0xffff000000022f5c\n'
        'uSP+0x06f0: 0x000000000001da10\n')
    loop = stack_symbolizer.SymbolizationLoop()

    actual = loop.process_trusty_stacktrace(stacktrace)

    self.assertEqual(stacktrace, actual)
    self.assertTrue(os.path.exists(placeholder))
    self.mock.fetch_artifact_get.assert_not_called()
    self.mock.Addr2LineSymbolizer.assert_not_called()

  def test_uworker_with_bundled_symbols(self):
    """On uworkers with lk.elf and the app ELF in SYMBOLS_DIR, kernel and app
    frames are symbolized without a remote download."""
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ['UWORKER'] = 'True'
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    kernel_binary = os.path.join(self.symbols_dir, 'lk.elf')
    trusty_binary = os.path.join(self.symbols_dir, 'keymaster.syms.elf')
    with open(kernel_binary, 'wb'):
      pass
    with open(trusty_binary, 'wb'):
      pass

    self.mock.Addr2LineSymbolizer.return_value.symbolize.side_effect = (
        lambda _addr, binary, _offset: [
            'kernel_frame' if binary == kernel_binary else 'trusty_app_frame'
        ])

    stacktrace = (
        'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
        'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
        '(app: keymaster)\n'
        'kSP+0x0df0: 0xffff000000022f5c\n'
        'uSP+0x06f0: 0x000000000001da10\n')
    expected = (
        'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
        'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
        '(app: keymaster)\n'
        'kSP+0x0df0: kernel_frame\n'
        'uSP+0x06f0: trusty_app_frame\n')
    loop = stack_symbolizer.SymbolizationLoop()

    actual = loop.process_trusty_stacktrace(stacktrace)

    self.assertEqual(expected, actual)
    self.mock.fetch_artifact_get.assert_not_called()

  def test_regular_bot_downloads_symbols(self):
    """On regular bots, Trusty symbols are downloaded for the app and build ID,
    then used to symbolize kernel and app frames."""
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ.pop('UWORKER', None)
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    kernel_binary = os.path.join(self.symbols_dir, 'lk.elf')
    trusty_binary = os.path.join(self.symbols_dir, 'keymaster.syms.elf')

    def create_downloaded_symbols(*_args, **_kwargs):
      with open(kernel_binary, 'wb'):
        pass
      with open(trusty_binary, 'wb'):
        pass

    with mock.patch.object(
        stack_symbolizer.symbols_downloader,
        'download_trusty_symbols_if_needed',
        side_effect=create_downloaded_symbols) as mock_download:
      self.mock.Addr2LineSymbolizer.return_value.symbolize.side_effect = (
          lambda _addr, binary, _offset: [
              'kernel_frame' if binary == kernel_binary else 'trusty_app_frame'
          ])

      stacktrace = (
          'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
          'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
          '(app: keymaster)\n'
          'kSP+0x0df0: 0xffff000000022f5c\n'
          'uSP+0x06f0: 0x000000000001da10\n')
      expected = (
          'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
          'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
          '(app: keymaster)\n'
          'kSP+0x0df0: kernel_frame\n'
          'uSP+0x06f0: trusty_app_frame\n')
      loop = stack_symbolizer.SymbolizationLoop()

      actual = loop.process_trusty_stacktrace(stacktrace)

      self.assertEqual(expected, actual)
      mock_download.assert_called_once_with(self.symbols_dir, 'keymaster',
                                            '1234567')

  def test_regular_bot_without_downloaded_symbols(self):
    """On regular bots, if the Trusty symbols download yields no ELFs, the
    stacktrace is returned unchanged."""
    os.environ['SYMBOLS_DIR'] = self.symbols_dir
    os.environ.pop('UWORKER', None)
    os.environ.pop('LOCAL_DEVELOPMENT', None)
    self.mock.get_build_parameters.return_value = {'target': 'cheetah'}

    stacktrace = (
        'panic notifier - trusty version Project: cloudripper-fuzz-test-debug, '
        'Build: 1234567, Built: 10:17:59 Dec 30 2022\n'
        '(app: keymaster)\n'
        'kSP+0x0df0: 0xffff000000022f5c\n'
        'uSP+0x06f0: 0x000000000001da10\n')
    loop = stack_symbolizer.SymbolizationLoop()

    actual = loop.process_trusty_stacktrace(stacktrace)

    self.assertEqual(stacktrace, actual)
    self.mock.fetch_artifact_get.assert_called_once()
    self.mock.Addr2LineSymbolizer.assert_not_called()


class SymbolizeStacktraceChainTest(unittest.TestCase):
  """Tests that symbolize_stacktrace correctly chains Trusty and standard stacktrace symbolization workflows based on the environment."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.SymbolizationLoop',
        'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path',
        'clusterfuzz._internal.system.environment.is_android_emulator',
        'clusterfuzz._internal.system.environment.is_trusted_host',
        'clusterfuzz._internal.system.environment.platform',
    ])
    self.mock.is_trusted_host.return_value = False
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_llvm_symbolizer_path.return_value = '/path/to/llvm-symbolizer'
    self.mock_loop = self.mock.SymbolizationLoop.return_value
    self.mock_loop.process_stacktrace.return_value = 'final_symbolized_output'

  def test_symbolize_stacktrace_chaining_on_android_emulator(self):
    """Tests that on an Android emulator, both process_trusty_stacktrace and process_stacktrace
    execute sequentially and preserve intermediate results."""
    self.mock.is_android_emulator.return_value = True
    self.mock_loop.process_trusty_stacktrace.return_value = (
        'trusty_symbolized_output')

    result = stack_symbolizer.symbolize_stacktrace('unsymbolized_input')

    self.mock_loop.process_trusty_stacktrace.assert_called_once_with(
        'unsymbolized_input')
    self.mock_loop.process_stacktrace.assert_called_once_with(
        'trusty_symbolized_output')
    self.assertEqual('final_symbolized_output', result)

  def test_symbolize_stacktrace_no_trusty_on_non_emulator(self):
    """Tests that on non-emulator environments, process_trusty_stacktrace is bypassed and process_stacktrace
    receives the raw unsymbolized stacktrace directly."""
    self.mock.is_android_emulator.return_value = False

    result = stack_symbolizer.symbolize_stacktrace('unsymbolized_input')

    self.mock_loop.process_trusty_stacktrace.assert_not_called()
    self.mock_loop.process_stacktrace.assert_called_once_with(
        'unsymbolized_input')
    self.assertEqual('final_symbolized_output', result)

  def test_symbolize_stacktrace_on_windows(self):
    """Tests that on Windows, symbolize_stacktrace executes process_stacktrace and is not bypassed."""
    self.mock.platform.return_value = 'WINDOWS'
    self.mock.is_android_emulator.return_value = False

    result = stack_symbolizer.symbolize_stacktrace('unsymbolized_input')

    self.mock_loop.process_stacktrace.assert_called_once_with(
        'unsymbolized_input')
    self.assertEqual('final_symbolized_output', result)


class ArchParsingTest(unittest.TestCase):
  """Tests for architecture validation and parsing in stack_symbolizer."""

  def test_arm64e_and_guess_arch(self):
    """Tests that arm64e is recognized as a valid arch and guess_arch supports arm64."""
    self.assertTrue(stack_symbolizer.is_valid_arch('arm64e'))
    loop = stack_symbolizer.SymbolizationLoop()
    line = ('    #0 0x1a5216a24  '
            '(/usr/lib/system/libsystem_blocks.dylib:arm64e+0x1234)')
    _, addr, binary, offset, arch = loop._line_parser(line)  # pylint: disable=protected-access
    self.assertEqual('0x1a5216a24', addr)
    self.assertEqual('/usr/lib/system/libsystem_blocks.dylib', binary)
    self.assertEqual('0x1234', offset)
    self.assertEqual('arm64e', arch)

    with mock.patch(
        'clusterfuzz._internal.system.environment.get_host_cpu_arch',
        return_value='arm64'):
      self.assertEqual('arm64',
                       stack_symbolizer.guess_arch('0x0000000102e770b8'))
      self.assertEqual('i386', stack_symbolizer.guess_arch('0x12345678'))

      untagged_64 = '    #1 0x0000000102e770b8  (/build/my_fuzzer+0x5678)'
      _, addr, binary, offset, arch = loop._line_parser(untagged_64)  # pylint: disable=protected-access
      self.assertEqual('0x0000000102e770b8', addr)
      self.assertEqual('/build/my_fuzzer', binary)
      self.assertEqual('0x5678', offset)
      self.assertEqual('arm64', arch)

      untagged_32 = '    #2 0x12345678  (/build/my_fuzzer_32+0x90)'
      _, addr, binary, offset, arch = loop._line_parser(untagged_32)  # pylint: disable=protected-access
      self.assertEqual('0x12345678', addr)
      self.assertEqual('/build/my_fuzzer_32', binary)
      self.assertEqual('0x90', offset)
      self.assertEqual('i386', arch)
    with mock.patch(
        'clusterfuzz._internal.system.environment.get_host_cpu_arch',
        return_value='x86_64'):
      self.assertEqual('x86_64',
                       stack_symbolizer.guess_arch('0x0000000102e770b8'))


class DarwinMixedArchSymbolizerReuseTest(unittest.TestCase):
  """Tests that SymbolizationLoop isolates llvm-symbolizer instances by arch."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.LLVMSymbolizerFactory',
    ])
    stack_symbolizer.symbolizers = {}
    self.addCleanup(stack_symbolizer.symbolizers.clear)

  def _make_symbolizer(self, label):
    symbolizer = mock.Mock()
    symbolizer.symbolize.side_effect = (
        lambda addr, binary, offset: [f'{addr} in {label} {binary}:{offset}'])
    return symbolizer

  @mock.patch('sys.platform', 'darwin')
  def test_reuses_symbolizer_per_arch_without_new_hints(self):
    """Alternating arm64e/arm64 binaries do not share a symbolizer across arches."""
    sym_arm64e = self._make_symbolizer('arm64e')
    sym_arm64 = self._make_symbolizer('arm64')
    self.mock.LLVMSymbolizerFactory.side_effect = [sym_arm64e, sym_arm64]

    loop = stack_symbolizer.SymbolizationLoop(
        dsym_hint_producer=stack_symbolizer.chrome_dsym_hints)
    loop.symbolize_address('0x1a5216a24',
                           '/usr/lib/system/libsystem_blocks.dylib', '0x1234',
                           'arm64e')
    loop.symbolize_address('0x102e770b8', '/build/my_fuzzer', '0x5678', 'arm64')
    loop.symbolize_address('0x1a5217000', '/usr/lib/system/libsystem_c.dylib',
                           '0x2000', 'arm64e')
    loop.symbolize_address('0x102e78000', '/build/libhelper.dylib', '0x3000',
                           'arm64')

    self.assertEqual([
        mock.call('darwin', 'arm64e', set()),
        mock.call('darwin', 'arm64', set()),
    ], self.mock.LLVMSymbolizerFactory.call_args_list)
    self.assertEqual([
        mock.call('0x1a5216a24', '/usr/lib/system/libsystem_blocks.dylib',
                  '0x1234'),
        mock.call('0x1a5217000', '/usr/lib/system/libsystem_c.dylib', '0x2000'),
    ], sym_arm64e.symbolize.call_args_list)
    self.assertEqual([
        mock.call('0x102e770b8', '/build/my_fuzzer', '0x5678'),
        mock.call('0x102e78000', '/build/libhelper.dylib', '0x3000'),
    ], sym_arm64.symbolize.call_args_list)

  @mock.patch('sys.platform', 'darwin')
  def test_tracks_dsym_hints_per_arch(self):
    """A .dSYM hint seen for one arch still spawns a new symbolizer for another."""
    sym_arm64 = self._make_symbolizer('arm64_app')
    sym_arm64e_no_hints = self._make_symbolizer('arm64e_sys')
    sym_arm64e_with_hint = self._make_symbolizer('arm64e_app')
    self.mock.LLVMSymbolizerFactory.side_effect = [
        sym_arm64, sym_arm64e_no_hints, sym_arm64e_with_hint
    ]

    loop = stack_symbolizer.SymbolizationLoop(
        dsym_hint_producer=stack_symbolizer.chrome_dsym_hints)
    loop.symbolize_address('0x100001000', '/build/App.app/Contents/MacOS/App',
                           '0x1000', 'arm64')
    loop.symbolize_address('0x1a5216a24',
                           '/usr/lib/system/libsystem_blocks.dylib', '0x1234',
                           'arm64e')
    loop.symbolize_address('0x100002000',
                           '/build/App.app/Contents/MacOS/Helper', '0x2000',
                           'arm64')
    loop.symbolize_address('0x100003000',
                           '/build/App.app/Contents/MacOS/HelperArm64e',
                           '0x3000', 'arm64e')

    self.assertEqual([
        mock.call('darwin', 'arm64', {'/build/App.dSYM'}),
        mock.call('darwin', 'arm64e', set()),
        mock.call('darwin', 'arm64e', {'/build/App.dSYM'}),
    ], self.mock.LLVMSymbolizerFactory.call_args_list)
    self.assertEqual(2, sym_arm64.symbolize.call_count)
    self.assertEqual(1, sym_arm64e_no_hints.symbolize.call_count)
    self.assertEqual(1, sym_arm64e_with_hint.symbolize.call_count)

  @mock.patch('sys.platform', 'darwin')
  def test_same_binary_different_arch_uses_separate_symbolizers(self):
    """The same binary path with different arches does not share a cache entry."""
    sym_arm64 = self._make_symbolizer('arm64')
    sym_arm64e = self._make_symbolizer('arm64e')
    self.mock.LLVMSymbolizerFactory.side_effect = [sym_arm64, sym_arm64e]

    loop = stack_symbolizer.SymbolizationLoop(
        dsym_hint_producer=stack_symbolizer.chrome_dsym_hints)
    loop.symbolize_address('0x100001000', '/build/universal.dylib', '0x1000',
                           'arm64')
    loop.symbolize_address('0x100002000', '/build/universal.dylib', '0x2000',
                           'arm64e')

    self.assertEqual([
        mock.call('darwin', 'arm64', set()),
        mock.call('darwin', 'arm64e', set()),
    ], self.mock.LLVMSymbolizerFactory.call_args_list)
    sym_arm64.symbolize.assert_called_once_with(
        '0x100001000', '/build/universal.dylib', '0x1000')
    sym_arm64e.symbolize.assert_called_once_with(
        '0x100002000', '/build/universal.dylib', '0x2000')


class ApkFrameResolverLoopTest(unittest.TestCase):
  """Tests Android APK frame routing and offset parsing in SymbolizationLoop."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_android',
    ])
    self.mock.is_android.return_value = True

  def test_apk_frame_with_offset_routes_through_binary_path_filter(self):
    """Parses hex (offset 0x...) on Android and passes (binary, apk_offset) to
    binary_path_filter."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = [
        '0x00000050 in Foo::Bar() foo.cc:42'
    ]
    path_filter = mock.Mock(return_value='/build/libapp.so')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in Foo::Bar() foo.cc:42\n', output)
    path_filter.assert_called_once_with('/data/app/com.example.app-1/base.apk',
                                        0x1100)
    self.mock.symbolize_address.assert_called_once_with(
        loop, '0x00000050', '/build/libapp.so', '0x00000050', mock.ANY)

  def test_default_filter_forwards_apk_offset_to_symbols_downloader(self):
    """Wiring stack_symbolizer.filter_binary_path into SymbolizationLoop
    forwards (binary_path, apk_offset) to symbols_downloader."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'filter_binary_path',
    ])
    self.mock.symbolize_address.return_value = [
        '0x00000050 in Foo::Bar() foo.cc:42'
    ]
    self.mock.filter_binary_path.return_value = '/build/libapp.so'
    device_apk = '/data/app/com.example.app-1/base.apk'
    loop = stack_symbolizer.SymbolizationLoop(
        binary_path_filter=stack_symbolizer.filter_binary_path)
    stacktrace = f'    #0 0x00000050 ({device_apk}+0x00000050) (offset 0x1100)\n'

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in Foo::Bar() foo.cc:42\n', output)
    self.mock.filter_binary_path.assert_called_once_with(device_apk, 0x1100)

  def test_apk_frame_with_unresolved_offset_passes_empty_binary_on_android(
      self):
    """When binary_path_filter returns '' for an unresolved Android APK offset,
    symbolize_address receives '' instead of the raw device APK path."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = ['0x00000050 in']
    device_apk = '/data/app/com.example.app-1/base.apk'
    path_filter = mock.Mock(return_value='')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in\n', output)
    path_filter.assert_called_once_with(device_apk, 0x1100)
    self.mock.symbolize_address.assert_called_once_with(loop, '0x00000050', '',
                                                        '0x00000050', mock.ANY)

  def test_apk_frame_with_metadata_before_offset_extracts_offset(self):
    """Given parenthesized metadata such as (BuildId: abc) before (offset ...),
    extracts the offset and passes it to binary_path_filter."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = [
        '0x00000050 in Foo::Bar() foo.cc:42'
    ]
    path_filter = mock.Mock(return_value='/build/libapp.so')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (BuildId: abc) (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in Foo::Bar() foo.cc:42\n', output)
    path_filter.assert_called_once_with('/data/app/com.example.app-1/base.apk',
                                        0x1100)

  def test_apk_frame_with_multiple_offset_groups_picks_first(self):
    """Given two trailing (offset ...) groups, selects the first offset
    left-to-right."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = [
        '0x00000050 in Foo::Bar() foo.cc:42'
    ]
    path_filter = mock.Mock(return_value='/build/libapp.so')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (offset 0x1100) (offset 0x2200)\n')

    loop.process_stacktrace(stacktrace)

    path_filter.assert_called_once_with('/data/app/com.example.app-1/base.apk',
                                        0x1100)

  def test_apk_frame_with_offset_embedded_in_path_does_not_pass_offset(self):
    """Given a crafted binary path containing ') (offset 0x9999)' inside the
    path itself, does not treat it as a trailing offset tag."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = ['0x00000050 in']
    crafted_apk = '/data/app/foo) (offset 0x9999)/base.apk'
    path_filter = mock.Mock(return_value='')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = f'    #0 0x00000050 ({crafted_apk}+0x00000050)\n'

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in\n', output)
    path_filter.assert_called_once_with(crafted_apk)
    self.mock.symbolize_address.assert_called_once_with(loop, '0x00000050', '',
                                                        '0x00000050', mock.ANY)

  def test_apk_frame_without_offset_calls_binary_path_filter_without_offset(
      self):
    """APK frames without (offset ...) call binary_path_filter with only the
    binary path."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = ['0x2246a64a in']
    device_apk = '/data/app/com.example.app-1/base.apk'
    path_filter = mock.Mock(return_value='')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x2246a64a (/data/app/com.example.app-1/base.apk+0x2246a64a)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x2246a64a in\n', output)
    path_filter.assert_called_once_with(device_apk)
    self.mock.symbolize_address.assert_called_once_with(loop, '0x2246a64a', '',
                                                        '0x2246a64a', mock.ANY)

  def test_apk_frame_with_no_binary_path_filter_skips_symbols_downloader(self):
    """When binary_path_filter is None, Android APK frames do not invoke
    symbols_downloader."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'filter_binary_path',
        'clusterfuzz._internal.platforms.android.symbols_downloader.'
        'resolve_apk_frame',
    ])
    self.mock.symbolize_address.return_value = ['0x00000050 in base.apk']
    device_apk = '/data/app/com.example.app-1/base.apk'
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=None)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in base.apk\n', output)
    self.mock.filter_binary_path.assert_not_called()
    self.mock.resolve_apk_frame.assert_not_called()
    self.mock.symbolize_address.assert_called_once_with(
        loop, '0x00000050', device_apk, '0x00000050', mock.ANY)

  def test_crafted_quoted_apk_path_returns_empty_frame_without_symbolizer_io(
      self):
    """Routing a crafted quoted .apk path through
    stack_symbolizer.filter_binary_path produces '#0 0x... in' without sending
    the crafted path to llvm-symbolizer."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'LLVMSymbolizer.open_llvm_symbolizer',
    ])
    stack_symbolizer.symbolizers = {}
    self.addCleanup(stack_symbolizer.symbolizers.clear)
    mock_pipe = mock.Mock()
    self.mock.open_llvm_symbolizer.return_value = mock_pipe
    loop = stack_symbolizer.SymbolizationLoop(
        binary_path_filter=stack_symbolizer.filter_binary_path)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/"bad".apk+0x00000050)'
        ' (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in\n', output)
    mock_pipe.stdin.write.assert_not_called()

  def test_non_apk_frame_uses_binary_path_filter_on_android(self):
    """Non-APK frames on Android call binary_path_filter with only the path."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = ['0x00000050 in abort libc.c:10']
    path_filter = mock.Mock(return_value='/symbols/libc.so')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = '    #0 0x00000050 (/system/lib64/libc.so+0x00000050)\n'

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in abort libc.c:10\n', output)
    path_filter.assert_called_once_with('/system/lib64/libc.so')
    self.mock.symbolize_address.assert_called_once_with(
        loop, '0x00000050', '/symbols/libc.so', '0x00000050', mock.ANY)

  def test_apk_member_frame_with_offset_uses_binary_path_filter_without_offset(
      self):
    """APK member frames (base.apk!libchrome.so) with (offset ...) call
    binary_path_filter with only the member path."""
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = [
        '0x00000050 in Foo::Bar() foo.cc:42'
    ]
    member_path = '/data/app/com.example.app-1/base.apk!libchrome.so'
    path_filter = mock.Mock(return_value='/build/libchrome.so')
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        f'    #0 0x00000050 ({member_path}+0x00000050) (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in Foo::Bar() foo.cc:42\n', output)
    path_filter.assert_called_once_with(member_path)
    self.mock.symbolize_address.assert_called_once_with(
        loop, '0x00000050', '/build/libchrome.so', '0x00000050', mock.ANY)

  def test_apk_frame_uses_binary_path_filter_without_offset_on_non_android(
      self):
    """Non-Android platforms do not extract APK offsets and call
    binary_path_filter with only the path."""
    self.mock.is_android.return_value = False
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'SymbolizationLoop.symbolize_address',
    ])
    self.mock.symbolize_address.return_value = ['0x00000050 in base.apk']
    device_apk = '/data/app/com.example.app-1/base.apk'
    path_filter = mock.Mock(return_value=device_apk)
    loop = stack_symbolizer.SymbolizationLoop(binary_path_filter=path_filter)
    stacktrace = (
        '    #0 0x00000050 (/data/app/com.example.app-1/base.apk+0x00000050)'
        ' (offset 0x1100)\n')

    output = loop.process_stacktrace(stacktrace)

    self.assertEqual('    #0 0x00000050 in base.apk\n', output)
    path_filter.assert_called_once_with(device_apk)
    self.mock.symbolize_address.assert_called_once_with(
        loop, '0x00000050', device_apk, '0x00000050', mock.ANY)
