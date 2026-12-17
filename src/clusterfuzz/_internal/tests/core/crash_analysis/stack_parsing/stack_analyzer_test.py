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
"""Tests for the stack analyzer module."""

import contextlib
import os
import signal
import threading
import time
import unittest

from clusterfuzz._internal.bot.fuzzers.centipede.engine import \
    Engine as centipede
from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.crash_analysis.stack_parsing import stack_analyzer
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz.stacktraces import StackParser

DATA_DIRECTORY = os.path.join(os.path.dirname(__file__), 'stack_analyzer_data')
TEST_JOB_NAME = 'test'


class _CpuTimeLimitExceeded(BaseException):
  """Raised from SIGVTALRM handler so `except Exception:` cannot swallow it."""


@contextlib.contextmanager
def _cpu_time_limit(seconds):
  """Fails the test if user CPU time exceeds `seconds` on POSIX main thread."""
  if (not hasattr(signal, 'SIGVTALRM') or
      not hasattr(signal, 'ITIMER_VIRTUAL') or
      threading.current_thread() is not threading.main_thread()):
    yield
    return

  def _handle_timeout(signum, frame):
    del signum, frame
    raise _CpuTimeLimitExceeded()

  previous_handler = signal.signal(signal.SIGVTALRM, _handle_timeout)
  try:
    try:
      signal.setitimer(signal.ITIMER_VIRTUAL, seconds)
      yield
    finally:
      try:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
      finally:
        signal.signal(signal.SIGVTALRM, previous_handler)
  except _CpuTimeLimitExceeded as exc:
    raise AssertionError(
        f'Stack parsing exceeded {seconds}s of user CPU time') from exc


class StackAnalyzerTestcase(unittest.TestCase):
  """Stack analyzer tests."""

  # pylint: disable=unused-argument
  @staticmethod
  def _mock_symbolize_stacktrace(stacktrace, enable_inline_frames=True):
    """No-op mocked version of symbolize_stacktrace."""
    return stacktrace

  # pylint: enable=unused-argument

  def setUp(self):
    """Set environment variables used by stack analyzer tests."""
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.crash_analysis.stack_parsing.stack_symbolizer.'
        'symbolize_stacktrace', 'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.platforms.android.kernel_utils.'
        'get_kernel_prefix_and_full_hash'
    ])

    os.environ['JOB_NAME'] = TEST_JOB_NAME

    self.mock.symbolize_stacktrace.side_effect = self._mock_symbolize_stacktrace
    self.mock.get_kernel_prefix_and_full_hash.return_value = None, None

  def _read_test_data(self, name):
    """Helper function to read test data."""
    with open(os.path.join(DATA_DIRECTORY, name), encoding='utf-8') as handle:
      return handle.read()

  def _validate_get_crash_data(self,
                               data,
                               expected_type,
                               expected_address,
                               expected_state,
                               expected_stacktrace,
                               expected_security_flag,
                               expected_categories=None):
    """Test all outputs from a call to get_crash_data."""
    actual_state = stack_analyzer.get_crash_data(data)
    actual_security_flag = crash_analyzer.is_security_issue(
        data, actual_state.crash_type, actual_state.crash_address)

    self.assertEqual(actual_state.crash_type, expected_type)
    self.assertEqual(actual_state.crash_address, expected_address)
    self.assertEqual(actual_state.crash_state, expected_state)

    self.assertEqual(actual_state.crash_stacktrace, expected_stacktrace)
    self.assertEqual(actual_security_flag, expected_security_flag)
    if expected_categories:
      self.assertEqual(actual_state.crash_categories, expected_categories)

  def test_symbolized_asan_null_dereference(self):
    """Test for a Null-dereference derived from a simple symbolized ASan
    report."""
    data = self._read_test_data('symbolized_asan_null_dereference.txt')
    expected_type = 'Null-dereference'
    expected_address = '0x000000000018'
    expected_state = ('blink::FontMetrics::ascent\n'
                      'blink::RenderListMarker::updateMargins\n'
                      'blink::RenderListItem::updateMarkerLocation\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_symbolized_asan_unknown(self):
    """Test for a simple symbolized ASan report."""
    data = self._read_test_data('symbolized_asan_unknown.txt')
    expected_type = 'UNKNOWN'
    expected_address = '0x000000010018'
    expected_state = ('blink::FontMetrics::ascent\n'
                      'blink::RenderListMarker::updateMargins\n'
                      'blink::RenderListItem::updateMarkerLocation\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_address_in_state(self):
    """Test for an unsymbolized ASan report."""
    data = self._read_test_data('address_in_state.txt')
    expected_state = 'GetHandleVerifier\n' * 3

    actual_state = stack_analyzer.get_crash_data(data)
    self.assertEqual(actual_state.crash_state, expected_state)

  def test_variable_length_write(self):
    """Test that large writes are replaced with {*}."""
    data = self._read_test_data('variable_length_write.txt')
    expected_type = 'Stack-use-after-return\nWRITE {*}'

    actual_state = stack_analyzer.get_crash_data(data)
    self.assertEqual(actual_state.crash_type, expected_type)

  def test_android_asan_null_dereference_read(self):
    """Test for a Null-dereference READ derived from ASan UNKNOWN READ."""
    data = self._read_test_data('android_asan_null_dereference_read.txt')
    expected_type = 'Null-dereference READ'
    expected_address = '0x00000011'
    expected_state = ('_JavaVM::AttachCurrentThread\n'
                      'javaAttachThread\n'
                      'android::AndroidRuntime::javaThreadShell\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_asan_null_dereference_write(self):
    """Test for a Null-dereference WRITE derived from ASan UNKNOWN WRITE."""
    data = self._read_test_data('android_asan_null_dereference_write.txt')
    expected_type = 'Null-dereference WRITE'
    expected_address = '0x00000011'
    expected_state = ('_JavaVM::AttachCurrentThread\n'
                      'javaAttachThread\n'
                      'android::AndroidRuntime::javaThreadShell\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_asan_uaf(self):
    """Basic test for Android ASAN format."""
    data = self._read_test_data('android_asan_uaf.txt')
    expected_type = 'Heap-use-after-free\nREAD 2'
    expected_address = '0xac80d400'
    expected_state = ('android::AString::setTo\n'
                      'android::AString::AString\n'
                      'android::MediaHTTP::connect\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_asan_unknown_read(self):
    """Test for an ASan UNKNOWN READ report."""
    data = self._read_test_data('android_asan_unknown_read.txt')
    expected_type = 'UNKNOWN READ'
    expected_address = '0x74000011'
    expected_state = ('_JavaVM::AttachCurrentThread\n'
                      'javaAttachThread\n'
                      'android::AndroidRuntime::javaThreadShell\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_asan_unknown_write(self):
    """Test for an ASan UNKNOWN WRITE report."""
    data = self._read_test_data('android_asan_unknown_write.txt')
    expected_type = 'UNKNOWN WRITE'
    expected_address = '0x74000011'
    expected_state = ('_JavaVM::AttachCurrentThread\n'
                      'javaAttachThread\n'
                      'android::AndroidRuntime::javaThreadShell\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_gpu_failure(self):
    """Basic test for GPU failure."""
    data = self._read_test_data('gpu_failure.txt')
    expected_type = 'GPU failure'
    expected_address = ''
    expected_stacktrace = data
    expected_state = 'NULL'
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_gpu_failure_with_asan(self):
    """Basic test for GPU failure with an ASAN stacktrace available."""
    data = self._read_test_data('gpu_crash_with_asan.txt')
    expected_type = 'Heap-buffer-overflow\nREAD 8'
    expected_address = '0x61500012fe48'
    expected_stacktrace = data
    expected_state = ('rx::RenderTargetVk::getImageActualFormat\n'
                      'rx::FramebufferVk::updateColorAttachment\n'
                      'rx::FramebufferVk::syncState\n')
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_kernel(self):
    """Basic test for Android kernel format."""
    data = self._read_test_data('android_kernel.txt')
    expected_type = 'Kernel failure\nREAD Translation Fault, Section (5)'
    expected_address = '0x12345678'
    expected_state = 'top_frame\nnext_frame\nlast_frame\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_kernel_no_parens(self):
    """Basic test for Android kernel format with a slightly different stacktrace
    format (no parentheses)."""
    data = self._read_test_data('android_kernel_no_parens.txt')
    expected_type = 'Kernel failure\nREAD Translation Fault, Section (5)'
    expected_address = '0x12345678'
    expected_state = 'top_frame\nnext_frame\nlast_frame\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_null_stack(self):
    """Test for a null state."""
    data = self._read_test_data('android_null_stack.txt')
    expected_type = 'UNKNOWN'
    expected_address = '0xb6e43000'
    expected_state = 'Surfaceflinger\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_unknown_module(self):
    """Test state the format for crashes where we only have an address."""
    data = self._read_test_data('unknown_module.txt')
    expected_state = 'NULL'

    actual_state = stack_analyzer.get_crash_data(data)
    self.assertEqual(actual_state.crash_state, expected_state)

  def test_ubsan_assumption_violated(self):
    """Test the ubsan assumption violation format."""
    data = self._read_test_data('ubsan_assumption_violation.txt')
    expected_type = 'Assumption-violation'
    expected_address = ''
    expected_state = ('project::v3::impl::func_ex::func::f_key\n'
                      'project::v3::impl::func_ex::func::f_header\n'
                      'project::v3::impl::func_ex::func::f_document\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_bad_cast_downcast(self):
    """Test the ubsan bad cast downcast format."""
    data = self._read_test_data('ubsan_bad_cast_downcast.txt')
    expected_type = 'Bad-cast'
    expected_address = '0x2aa9a6abc480'
    expected_state = ('Bad-cast to blink::AXMenuList from blink::AXList\n'
                      'blink::RenderMenuList::didUpdateActiveOption\n'
                      'blink::RenderMenuList::setTextFromOption\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_bad_cast_member_call(self):
    """Test the ubsan bad cast member call format."""
    data = self._read_test_data('ubsan_bad_cast_member_call.txt')
    expected_type = 'Bad-cast'
    expected_address = '0x15577a7fc900'
    expected_state = ('Bad-cast to net::QuicSpdySession from net::QuicSession\n'
                      'net::QuicSpdyStream::~QuicSpdyStream\n'
                      'net::QuicChromiumClientStream::~QuicChromiumClientStream'
                      '\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_divide_by_zero(self):
    """Test the ubsan division by zero format."""
    data = self._read_test_data('ubsan_divide_by_zero.txt')
    expected_type = 'Divide-by-zero'
    expected_state = ('mpeg_decode_postinit\n'
                      'decode_chunks\n'
                      'mpeg_decode_frame\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_implicit_conversion(self):
    """Test the ubsan integer implicit conversion format."""
    data = self._read_test_data('ubsan_implicit_conversion.txt')
    expected_type = 'Implicit-conversion'
    expected_state = ('htmlCurrentChar\nhtmlParseHTMLAttribute\n'
                      'htmlParseAttValue\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_incorrect_function_pointer_type(self):
    """Test the ubsan incorrect function pointer type format."""
    data = self._read_test_data('ubsan_incorrect_function_pointer_type.txt')
    expected_type = 'Incorrect-function-pointer-type'
    expected_address = ''
    expected_state = ('gl::GetGLProcAddress\n'
                      'gl::DriverGL::InitializeStaticBindings\n'
                      'gl::InitializeStaticGLBindingsGL\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_index_oob(self):
    """Test the ubsan index out-of-bounds format."""
    data = self._read_test_data('ubsan_index_oob.txt')
    expected_type = 'Index-out-of-bounds'
    expected_address = ''
    expected_state = ('CPDF_StreamParser::ParseNextElement\n'
                      'CPDF_StreamContentParser::Parse\n'
                      'CPDF_ContentParser::Continue\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_integer_overflow_addition(self):
    """Test the ubsan integer overflow due to addition format."""
    data = self._read_test_data('ubsan_integer_overflow_addition.txt')
    expected_type = 'Integer-overflow'
    expected_address = ''
    expected_state = ('gfx::Point::operator+=\n'
                      'gfx::Rect::Inset\n'
                      'cc::PictureLayerTiling::ComputeTilePriorityRects\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_integer_overflow_negation(self):
    """Test the ubsan integer overflow due to negation format."""
    data = self._read_test_data('ubsan_integer_overflow_negation.txt')
    expected_type = 'Integer-overflow'
    expected_address = ''
    expected_state = ('blink::CSSSelectorParser::consumeANPlusB\n'
                      'blink::CSSSelectorParser::consumePseudo\n'
                      'blink::CSSSelectorParser::consumeSimpleSelector\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_invalid_bool_value(self):
    """Test the ubsan bool format."""
    data = self._read_test_data('ubsan_invalid_bool_value.txt')
    expected_type = 'Invalid-bool-value'
    expected_state = 'tsm_screen_tab_left\nparse_data\ntsm_vte_input\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_misaligned_address(self):
    """Test the ubsan alignment format."""
    data = self._read_test_data('ubsan_misaligned_address.txt')
    expected_type = 'Misaligned-address'
    expected_state = ('pnm_decode_frame\n'
                      'decode_simple_internal\n'
                      'decode_simple_receive_frame\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_non_positive_vla_bound_value(self):
    """Test the ubsan non-positive variable length array bound format."""
    data = self._read_test_data('ubsan_non_positive_vla_bound_value.txt')
    expected_type = 'Non-positive-vla-bound-value'
    expected_address = ''
    expected_state = 'boom_internal\nanother_boom\nboom\n'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_ubsan_null_pointer_member_access(self):
    """Test the ubsan null format for member access within null pointer."""
    data = self._read_test_data('ubsan_null_pointer_member_access.txt')
    expected_type = 'Null-dereference'
    expected_state = ('xmlFAParseCharClassEsc\n'
                      'xmlFAParseAtom\n'
                      'xmlFAParsePiece\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_null_pointer_member_call(self):
    """Test the ubsan null format for member call on null pointer."""
    data = self._read_test_data('ubsan_null_pointer_member_call.txt')
    expected_type = 'Null-dereference'
    expected_state = (
        'base::trace_event::internal::HeapDumpWriter::AddEntryForBucket\n'
        'base::trace_event::internal::HeapDumpWriter::Summarize\n'
        'base::trace_event::ExportHeapDump\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_null_pointer_read(self):
    """Test the ubsan null format for load of null pointer."""
    data = self._read_test_data('ubsan_null_pointer_read.txt')
    expected_type = 'Null-dereference READ'
    expected_state = ('SHPReadOGRObject\n'
                      'SHPReadOGRFeature\n'
                      'OGRShapeLayer::GetNextFeature\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_null_pointer_reference_binding(self):
    """Test the ubsan null format for reference binding to null pointer."""
    data = self._read_test_data('ubsan_null_pointer_reference_binding.txt')
    expected_type = 'Null-dereference'
    expected_state = ('woff2::ConvertWOFF2ToTTF\n'
                      'convert_woff2ttf_fuzzer.cc\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_null_pointer_write(self):
    """Test the ubsan null format for store to null pointer."""
    data = self._read_test_data('ubsan_null_pointer_write.txt')
    expected_type = 'Null-dereference WRITE'
    expected_state = ('SHPReadOGRObject\n'
                      'SHPReadOGRFeature\n'
                      'OGRShapeLayer::GetNextFeature\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_object_size(self):
    """Test the ubsan object-size format."""
    data = self._read_test_data('ubsan_object_size.txt')
    expected_type = 'Object-size'
    expected_address = ''
    expected_state = 'boom_internal\nanother_boom\nboom\n'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_ubsan_pointer_overflow(self):
    """Test the ubsan pointer overflow format."""
    data = self._read_test_data('ubsan_pointer_overflow.txt')
    expected_type = 'Pointer-overflow'
    expected_address = ''
    expected_state = ('SkRasterPipelineBlitter::blitMask\n'
                      'blitClippedMask\n'
                      'draw_nine_clipped\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_pointer_overflow_null_zero_offset(self):
    """Test the null pointer with zero offset case for pointer overflow."""
    data = self._read_test_data('ubsan_pointer_overflow_null_zero_offset.txt')
    expected_type = 'Pointer-overflow'
    expected_address = ''
    expected_state = 'cff_subfont_load\ncff_font_load\ncff_face_init\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_pointer_overflow_null_nonzero_offset(self):
    """Test the null pointer with nonzero offset case for pointer overflow."""
    data = self._read_test_data(
        'ubsan_pointer_overflow_null_nonzero_offset.txt')
    expected_type = 'Pointer-overflow'
    expected_address = ''
    expected_state = ('courgette::DisassemblerWin32::ParseRelocs\n'
                      'courgette::DisassemblerWin32::ExtractAbs32Locations\n'
                      'courgette::Disassembler::CreateProgram\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_upcast_null_pointer(self):
    """Test the ubsan upcast of null pointer format."""
    data = self._read_test_data('ubsan_upcast_of_null_pointer.txt')
    expected_type = 'Upcast-of-null-pointer'
    expected_address = ''
    expected_state = ('Test::Ex::operator\n'
                      'Test::Ex::operator\n'
                      'Test::Ex::operator\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_java_exception(self):
    """Tests for Java exceptions found by Jazzer."""
    data = self._read_test_data('java_IllegalStateException.txt')
    expected_type = 'Uncaught exception'
    expected_address = ''
    expected_state = ('ExampleValueProfileFuzzer.mustNeverBeCalled\n'
                      'ExampleValueProfileFuzzer.fuzzerTestOneInput\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_java_manual_security_exception(self):
    """Tests for Java exceptions manually marked as security issues."""
    data = self._read_test_data('java_severity_medium_exception.txt')
    expected_type = 'Security exception'
    expected_address = ''
    expected_state = ('com.example.JsonSanitizerFuzzer.fuzzerTestOneInput\n'
                      'com.google.gson.Gson.fromJson\n'
                      'com.google.gson.Gson.fromJson\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_java_fatal_exception(self):
    """Test for the java fatal exception format."""
    data = self._read_test_data('java_fatal_exception.txt')
    expected_type = 'Fatal Exception'
    expected_address = ''
    expected_state = ('java.util.ArrayList$ArrayListIterator.next\n'
                      'com.android.systemui.statusbar.policy.'
                      'SecurityControllerImpl.fireCallbacks\n'
                      'com.android.systemui.statusbar.policy.'
                      'SecurityControllerImpl.-wrap0\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_msan_uninitialized_value(self):
    """Test the MSan uninitialized value format."""
    data = self._read_test_data('msan_uninitialized_value.txt')
    expected_type = 'Use-of-uninitialized-value'
    expected_address = ''
    expected_state = (
        'content::BrowserMessageFilter::Send\n'
        'ChromeNetBenchmarkingMessageFilter::OnMessageReceived\n'
        'content::BrowserMessageFilter::Internal::OnMessageReceived\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_tsan_data_race(self):
    """Test the TSan data race format."""
    data = self._read_test_data('tsan_data_race.txt')
    expected_type = 'Data race\nWRITE 4'
    expected_address = '0x7f15d580f30c'
    expected_state = ('sqlite3StatusSet\n'
                      'pcache1Alloc\n'
                      'pcache1AllocPage\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_assert(self):
    """Test the Blink assertion failure format."""
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    data = self._read_test_data('assert.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = ('start.compareTo(end) <= 0\n'
                      'void blink::normalizePositionsAlgorithm'
                      '<blink::PositionAlgorithm<blink::EditingS\n'
                      'blink::VisibleSelection::normalizePositions\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_assert_glibc_suffixed(self):
    """Test the glibc-like assertion failure format but with suffix."""
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    # Common case 1.
    data = self._read_test_data('erroneous_stacktrace.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'optional operator* called on a disengaged value\n'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

    # Common case 2.
    data = self._read_test_data('suffixed_glibc_assert.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'sample_function() called on an empty vector\n'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_stack_filtering(self):
    """Test ignore lists and stack frame filtering."""
    data = self._read_test_data('stack_filtering.txt')
    expected_state = ('base::OnTotallyStillHaveMemory\n'
                      'content::ChildDiscardableSharedMemoryManager::'
                      'AllocateLockedDiscardableSharedMemory\n'
                      'content::ChildDiscardableSharedMemoryManager::'
                      'AllocateLockedDiscardableMemory\n')

    actual_state = stack_analyzer.get_crash_data(data, symbolize_flag=False)
    self.assertEqual(actual_state.crash_state, expected_state)

  def test_ignore_abort_frames(self):
    """Test that abort frames are ignored."""
    data = self._read_test_data('ignore_abort_frames.txt')
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = ('nlohmann::basic_json<std::__1::map, std::__1::vector, '
                      'std::__1::basic_string<cha\n'
                      'nlohmann::basic_json<std::__1::map, std::__1::vector, '
                      'std::__1::basic_string<cha\n'
                      'nlohmann::basic_json<std::__1::map, std::__1::vector, '
                      'std::__1::basic_string<cha\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_abort_frames_with_source_info(self):
    """Test that abort/exit/fortify frames with source info or args are ignored."""
    data = (
        '==1==ERROR: AddressSanitizer: ABRT on unknown address 0x000000000001 '
        '(pc 0x7fb31a28e418 bp 0x7ffc4aa89af0 sp 0x7ffc4aa898b8 T0)\n'
        'SCARINESS: 10 (signal)\n'
        '    #0 0x7fb31a28e417 in pthread_kill ./nptl/pthread_kill.c:44:76\n'
        '    #1 0x7fb31a28e390 in raise ./signal/../sysdeps/posix/raise.c:26:13\n'
        '    #2 0x7fb31a290019 in abort ./stdlib/abort.c:79:7\n'
        '    #3 0x7fb31a290100 in tgkill(int, int, int)\n'
        '    #4 0x7fb31a290200 in __chk_fail ./debug/chk_fail.c:28:3\n'
        '    #5 0x7fb31a290300 in __fortify_fail ./debug/fortify_fail.c:30:3\n'
        '    #6 0x7fb31a290400 in exit ./stdlib/exit.c:148:3\n'
        '    #7 0x55a1b2c30001 in raise_error /src/foo.cc:10:3\n'
        '    #8 0x55a1b2c30002 in exit_helper /src/foo.cc:20:3\n'
        '    #9 0x7fb31a290500 in pthread_create ./nptl/pthread_create.c:447:8\n'
        'SUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x35417)\n'
    )
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = 'raise_error\nexit_helper\npthread_create\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_abort_frames_does_not_overmatch(self):
    """Test that scoped, prefixed, and exact-only frames are not ignored."""
    data = (
        '==1==ERROR: AddressSanitizer: ABRT on unknown address 0x000000000001 '
        '(pc 0x7fb31a28e418 bp 0x7ffc4aa89af0 sp 0x7ffc4aa898b8 T0)\n'
        'SCARINESS: 10 (signal)\n'
        '    #0 0x55a1b2c30001 in exit::Cleanup()\n'
        '    #1 0x55a1b2c30002 in pthread_kill_wrapper /src/foo.cc:30:3\n'
        '    #2 0x55a1b2c30003 in panic ./kernel/panic.c:10:1\n'
        'SUMMARY: AddressSanitizer: ABRT (/lib/x86_64-linux-gnu/libc.so.6+0x35417)\n'
    )
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = 'exit::Cleanup\npthread_kill_wrapper\npanic\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_honggfuzz(self):
    """Test that frames from honggfuzz wrappers are ignored."""
    data = self._read_test_data('ignore_honggfuzz.txt')
    expected_type = 'Segv on unknown address'
    expected_address = ''
    expected_state = 'function1\nfunction2\nfunction3\n'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_ignore_libc_if_symbolized(self):
    """Test that we ignore certain shared libraries if symbolized."""
    data = self._read_test_data('ignore_libc_if_symbolized.txt')
    expected_state = (
        'blink::LayoutRubyBase::adjustInlineDirectionLineBounds\n'
        'blink::LayoutBlockFlow::updateLogicalWidthForAlignment\n'
        'blink::LayoutBlockFlow::computeInlineDirectionPositionsForSegment\n')

    actual_state = stack_analyzer.get_crash_data(data)

    self.assertEqual(actual_state.crash_state, expected_state)

  def test_ignore_libcplusplus_abi(self):
    """Test that we ignore libc++ frames."""
    data = self._read_test_data('ignore_libcplusplus.txt')
    expected_type = 'Abrt'
    expected_address = '0x7fff94dd7f06'
    expected_state = (
        'sfntly::BitmapSizeTable::Builder::Initialize\n'
        'sfntly::BitmapSizeTable::Builder::GetIndexSubTableBuilders\n'
        'InitializeBitmapBuilder\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_llvm(self):
    """Test that llvm frames are ignored."""
    data = self._read_test_data('ignore_llvm.txt')
    expected_type = 'Heap-use-after-free\nREAD 8'
    expected_address = '0x6120000746b0'
    expected_state = ('cc::SurfaceManager::UnregisterBeginFrameSource\n'
                      'cc::Display::~Display\n'
                      '~Display\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_sanitizer(self):
    """Test that sanitizer frames are ignored."""
    data = self._read_test_data('ignore_sanitizer.txt')
    expected_type = 'Null-dereference READ'
    expected_address = '0x000000000010'
    expected_state = ('GetHandleVerifier\n'
                      'GetHandleVerifier\n'
                      'GetHandleVerifier\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_vdso(self):
    """Test that vdso frames are ignored."""
    data = self._read_test_data('ignore_vdso.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('static_cast<unsigned>(text_offset + text_length) '
                      '<= text.length() in SimplifiedB\n'
                      'blink::SimplifiedBackwardsTextIteratorAlgorithm'
                      '<blink::EditingAlgorithm<blink::N\n'
                      'blink::SimplifiedBackwardsTextIteratorAlgorithm'
                      '<blink::EditingAlgorithm<blink::N\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_win_frames(self):
    """Test that sanitizer frames are ignored."""
    data = self._read_test_data('ignore_win_frames.txt')
    expected_type = 'Stack-buffer-overflow\nREAD 1'
    expected_address = '0x00201b12d49f'
    expected_state = ('v8::internal::GenerateSourceString\n'
                      'regexp-builtins.cc\n')
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_keep_libc_if_unsymbolized(self):
    """Test that certain libraries are kept for unsymbolized stacks."""
    data = self._read_test_data('keep_libc_if_unsymbolized.txt')
    expected_state = ('/system/lib/libc.so+0x0003a1b0\n'
                      '/system/lib/libc.so+0x000173c1\n'
                      '/system/lib/libc.so+0x00017fd3\n')

    actual_state = stack_analyzer.get_crash_data(data, symbolize_flag=False)

    self.assertEqual(actual_state.crash_state, expected_state)

  def test_v8_check(self):
    """Test the v8 fatal error format."""
    # This logic is fairly similar to that of RUNTIME_ASSERT detection. Ensure
    # that we do not falsely detect CHECKs as RUNTIME_ASSERTs.
    os.environ['DETECT_V8_RUNTIME_ERRORS'] = 'True'

    data = self._read_test_data('v8_check.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = '!IsImpossible(mark_bit) in mark-compact.h\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_check_eq(self):
    """Test the v8 fatal error format on a failed CHECK_EQ."""
    data = self._read_test_data('v8_check_eq.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = 'a == b in verifier.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_check_windows(self):
    """Test the v8 fatal error format on Windows."""
    data = self._read_test_data('v8_check_windows.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = '!field_type->NowStable() in objects-debug.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_check_security(self):
    """Test the v8 CHECK failure with security implications."""
    os.environ['CHECKS_HAVE_SECURITY_IMPLICATION'] = 'True'

    data = self._read_test_data('v8_check_symbolized.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'old_target->kind() == new_target->kind() in objects-debug.cc\n'
        'v8::internal::Code::VerifyRecompiledCode\n'
        'ReplaceCode\n')

    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_check_trap(self):
    """Test v8 CHECK failures that trigger SIGTRAP."""
    data = self._read_test_data('v8_check_trap.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'interpreter_result.result() == result_compiled in foo.cc\n'
        'v8::internal::wasm::fuzzer::InterpretAndExecuteModule\n'
        'v8::internal::wasm::fuzzer::WasmExecutionFuzzer::FuzzWasmModule\n')

    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_v8_check_no_sourcefile(self):
    """Test v8 CHECK failures without source file information (e.g. from
    official builds)."""
    data = self._read_test_data('v8_check_no_sourcefile.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'interpreter_result.result() == result_compiled\n'
        'v8::internal::wasm::fuzzer::InterpretAndExecuteModule\n'
        'v8::internal::wasm::fuzzer::WasmExecutionFuzzer::FuzzWasmModule\n')

    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_v8_dcheck(self):
    """Test the v8 DCHECK failure."""
    data = self._read_test_data('v8_dcheck_symbolized.txt')
    expected_type = 'DCHECK failure'
    expected_address = ''
    expected_state = (
        'old_target->kind() == new_target->kind() in objects-debug.cc\n'
        'v8::internal::Code::VerifyRecompiledCode\n'
        'ReplaceCode\n')

    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_fatal_error_no_check(self):
    """Test the v8 fatal error format for non-CHECK failures."""
    data = self._read_test_data('v8_fatal_error_no_check.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = 'Cannot create a handle without a HandleScope\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_fatal_error_partial(self):
    """Test a v8 fatal error with only part of the output printed."""
    data = self._read_test_data('v8_fatal_error_partial.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = 'objects-inl.h\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_abort_with_source(self):
    """Test the v8 abort error format with source file and line information."""
    data = self._read_test_data('v8_abort_with_source.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'CSA_ASSERT failed: IsFastElementsKind(LoadElementsKind(array))\n'
        'code-stub-assembler.cc\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_abort_without_source(self):
    """Test the v8 abort error format without source file and line
    information."""
    data = self._read_test_data('v8_abort_without_source.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'CSA_ASSERT failed: IsFastElementsKind(LoadElementsKind(array))\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_oom(self):
    """Test a v8 JavaScript out of memory condition."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('v8_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'Allocation failed - JavaScript heap out of memory\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_oom_notdetected(self):
    """Test a v8 JavaScript out of memory condition but without setting
    REPORT_OOMS_AND_HANGS."""
    data = self._read_test_data('v8_oom.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_process_oom(self):
    """Test a v8 process out of memory condition."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('v8_process_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = (
        'Fatal process out of memory: base::SmallVector::Grow in small-vector.h\n'
        'v8::base::SmallVector<v8::internal::CompiledReplacement::ReplacementPart, 8u>::G\n'
        'v8::base::SmallVector<v8::internal::CompiledReplacement::ReplacementPart, 8u>::G\n'
    )
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_process_oom_notdetected(self):
    """Test a v8 process out of memory condition without setting
    REPORT_OOMS_AND_HANGS."""
    data = self._read_test_data('v8_process_oom.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_process_oom_with_asan_abrt(self):
    """Test a v8 process out of memory condition."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    os.environ['FUZZ_TARGET'] = 'mock-fuzz-target'

    data = self._read_test_data('v8_process_oom_with_asan_abrt.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'mock-fuzz-target\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_to_local_empty(self):
    """Test a failure in ToLocalEmpty, which is actually a bug in the caller
    of that method."""
    data = self._read_test_data('v8_to_local_empty.txt')
    expected_type = 'V8 API error'
    expected_address = ''
    expected_state = ('Empty MaybeLocal. (v8::ToLocalChecked)\n'
                      'blink::V8ContextSnapshotImpl::CreateContext\n'
                      'blink::V8ContextSnapshot::CreateContextFromSnapshot\n'
                      'blink::LocalWindowProxy::CreateContext\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_representation_changer_error(self):
    """Tests a v8 RepresentationChangerError."""
    data = self._read_test_data('v8_representation_changer_error.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('Int64Constant of kRepWord64 (Internal) cannot be '
                      'changed to kRepTagged in repres\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_unreachable_code(self):
    """Test the v8 unreachable code format."""
    data = self._read_test_data('v8_unreachable_code.txt')
    expected_type = 'Unreachable code'
    expected_address = ''
    expected_state = 'flags.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_unimplemented_code(self):
    """Test the v8 unreachable code format."""
    data = self._read_test_data('v8_unimplemented_code.txt')
    expected_type = 'Unreachable code'
    expected_address = ''
    expected_state = 'simulator-arm.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_unknown_fatal_error(self):
    """Test a generic fatal error."""
    data = self._read_test_data('v8_unknown_fatal_error.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = ('something that isn\'t supported yet in '
                      'simulator-arm.cc\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_runtime_error(self):
    """Test a v8 runtime error."""
    os.environ['DETECT_V8_RUNTIME_ERRORS'] = 'True'

    data = self._read_test_data('v8_runtime_error.txt')
    expected_type = 'RUNTIME_ASSERT'
    expected_address = ''
    expected_state = 'args[0]->IsJSFunction() in runtime-test.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_runtime_error_not_detected(self):
    """Ensure that v8 runtime errors are not detected if the flag is not set."""
    data = self._read_test_data('v8_runtime_error.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_runtime_error_analyze_task(self):
    """Ensure that v8 runtime errors are detected under analyze_task"""
    os.environ['TASK_NAME'] = 'analyze'

    data = self._read_test_data('v8_runtime_error.txt')
    expected_type = 'RUNTIME_ASSERT'
    expected_address = ''
    expected_state = 'args[0]->IsJSFunction() in runtime-test.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_correctness_error(self):
    """Test a v8 correctness fuzzer error."""
    data = self._read_test_data('v8_correctness_failure.txt')
    expected_type = 'V8 correctness failure'
    expected_address = ''
    expected_state = ('configs: x64,fullcode:x64,ignition_staging\n'
                      'sources: deadbeef,beefdead,abcd1234\n'
                      'suppression: crbug.com/123456\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_sandbox_violation_segv(self):
    """Test a v8 sandbox violation observed as SIGSEGV."""
    data = self._read_test_data('v8_sandbox_violation_segv.txt')
    expected_type = 'V8 sandbox violation'
    expected_address = '0x414141414141'
    expected_state = ('Builtins_JSToWasmWrapperAsm\n'
                      'Builtins_JSToWasmWrapper\n'
                      'Builtins_InterpreterEntryTrampoline\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_sandbox_violation_asan(self):
    """Test a v8 sandbox violation observed as ASan error."""
    data = self._read_test_data('v8_sandbox_violation_asan.txt')
    expected_type = 'V8 sandbox violation'
    expected_address = '0x5765f349d5e8'
    expected_state = ('v8::internal::ElementsAccessor::ForKind\n'
                      'v8::internal::LookupIterator::WriteDataValue\n'
                      'v8::internal::Object::SetDataProperty\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_csa_dcheck(self):
    """Test a v8 CSA_DCHECK failure."""
    data = self._read_test_data('v8_csa_dcheck.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'CSA_DCHECK failed: Torque assert \'data.wrapper_budget > 0\' failed\n'
        'wasm-to-js.tq\n')

    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_generic_segfault(self):
    """Test a generic segfault from V8 (see https://crbug.com/388616198).
    Set a mock fuzz target name to be used as the state instead of 'NULL'."""
    os.environ['FUZZ_TARGET'] = 'mock-fuzz-target'
    data = self._read_test_data('v8_generic_segfault.txt')
    expected_type = 'Null-dereference'
    expected_address = '0x000000000000'
    expected_state = 'mock-fuzz-target\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_maglev_type_error(self):
    """Test a type error in maglev, including a node number and input ID
    which should be converted to `NUMBER` to avoid flooding us with identical
    issues."""
    data = self._read_test_data('v8_maglev_type_error.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = (
        'Type representation error: node #NUMBER : Float64Add (input @NUMBER = Int32Multi\n'
        'v8::internal::maglev::CheckValueInputIs\n'
        'v8::internal::maglev::ProcessResult v8::internal::maglev::MaglevGraphVerifier::P\n'
    )
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_isolate_pushstacktraceanddie(self):
    """Test a crash in v8::internal::Isolate::PushStackTraceAndDie.
    That frame itself should be excluded from the crash state."""
    data = self._read_test_data('v8_isolate_pushstacktraceanddie.txt')
    expected_type = 'Abrt'
    expected_address = '0x0539000001f2'
    expected_state = ('v8::internal::LookupIterator::GetRootForNonJSReceiver\n'
                      'void v8::internal::LookupIterator::Start<false>\n'
                      'v8::internal::LoadIC::Load\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_error_with_small_number(self):
    """Test a v8 error with a small number (see https://crbug.com/437859892)."""
    data = self._read_test_data('v8_error_with_small_number.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = ('Funky failure at token NUMBER in bar.cc\n'
                      'v8::internal::foo::Bar::Baz1<v8::internal::Isolate>\n'
                      'v8::internal::foo::Bar::Baz2<v8::internal::Isolate>\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_fatal_error_no_file(self):
    """Test a V8 fatal error where the file name is missing."""
    data = self._read_test_data('v8_fatal_error_no_file.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        '!is_null()\n'
        'v8::internal::WasmModuleObject::ExtractUtf8StringFromModuleBytes\n'
        'v8::internal::wasm::InstanceBuilder::SanitizeImports\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_generic_segv(self):
    """Test a SEGV caught by a generic signal handler."""
    data = self._read_test_data('generic_segv.txt')
    expected_type = 'UNKNOWN'
    expected_address = '0x7f6b0c580000'
    expected_state = 'NULL'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_asan_warning(self):
    """Ensure that ASan warning lines are ignored."""
    data = self._read_test_data('ignore_asan_warning.txt')

    actual_state = stack_analyzer.get_crash_data(data)

    self.assertNotIn('Failed to allocate', actual_state.crash_type)
    self.assertTrue(actual_state.crash_state and
                    'NULL' not in actual_state.crash_state)

  def test_lsan_direct_leak(self):
    """Test the LSan direct leak format."""
    data = self._read_test_data('lsan_direct_leak.txt')
    expected_type = 'Direct-leak'
    expected_address = ''
    expected_state = 'xmlStrndup\nxmlStrdup\nxmlGetPropNodeValueInternal\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_lsan_indirect_leak_cycle(self):
    """Test the LSan format when we only have indirect leaks."""
    data = self._read_test_data('lsan_indirect_leak_cycle.txt')
    expected_type = 'Indirect-leak'
    expected_address = ''
    expected_state = ('xmlNewDocElementContent\n'
                      'xmlParseElementMixedContentDecl\n'
                      'xmlParseElementContentDecl\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_lsan_multiple_leaks(self):
    """Test the LSan direct leak format."""
    data = self._read_test_data('lsan_multiple_leaks.txt')
    expected_type = 'Direct-leak'
    expected_address = ''
    expected_state = 'pepper::AutoBuffer::AllocateBuffer\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_lsan_single_frame_stacks(self):
    """Test the LSan direct leak format."""
    data = self._read_test_data('lsan_single_frame_stacks.txt')
    expected_type = 'Direct-leak'
    expected_address = ''
    expected_state = 'f\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cfi_bad_cast_virtual_call(self):
    """Test the CFI output format."""
    data = self._read_test_data('cfi_bad_cast.txt')
    expected_type = 'Bad-cast'
    expected_address = '0x000000000000'
    expected_state = ('Bad-cast to blink::LayoutObject from invalid vptr\n'
                      'blink::LayoutObject::containingBlock\n'
                      'blink::LayoutBox::topLeftLocation\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cfi_bad_cast_indirect_function_call(self):
    """Test the CFI output format."""
    data = self._read_test_data('cfi_bad_cast_indirect_fc.txt')
    expected_type = 'Bad-cast'
    expected_address = ''
    expected_state = (
        'Bad-cast to void (*(struct VkInstance_T *, const char *))(void)\n'
        'vkGetInstanceProcAddrStub$8d185785d173e702d91e2893e143a6d9.cfi\n'
        'volkGenLoadLoader\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cfi_bad_cast_invalid_vtable(self):
    """Test the CFI output format for an invalid vptr."""
    data = self._read_test_data('cfi_invalid_vtable.txt')
    expected_type = 'Bad-cast'
    expected_address = '0x000000422710'
    expected_state = 'Bad-cast to B from invalid vptr\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cfi_unrelated_vtable(self):
    """Test the CFI output format from an unrelated vtable."""
    data = self._read_test_data('cfi_unrelated_vtable.txt')
    expected_type = 'Bad-cast'
    expected_address = '0x000000422710'
    expected_state = 'Bad-cast to B from A\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cfi_nodebug(self):
    """Test the CFI output format with no debug information."""
    data = self._read_test_data('cfi_nodebug.txt')
    expected_type = 'Bad-cast'
    expected_address = ''
    expected_state = 'abc::def\nfoo\nbar\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_in_drt_string(self):
    """Test that "AddressSanitizer" in text don't cause crash detection."""
    data = self._read_test_data('asan_in_drt_string.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_assert_in_drt_string(self):
    """Test that "AddressSanitizer" in text don't cause crash detection."""
    data = self._read_test_data('assert_in_drt_string.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_breakpoint(self):
    """Test the ASan breakpoint format."""
    data = self._read_test_data('asan_breakpoint.txt')
    expected_type = 'Breakpoint'
    expected_state = ('blink::PluginInfo::GetMimeClassInfo\n'
                      'blink::DOMPlugin::item\n'
                      'blink::V8Plugin::itemMethodCallback\n')
    expected_address = '0xba0f4780'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_breakpoint_with_check_failure(self):
    """Test the ASan breakpoint format with CHECK failure."""
    data = self._read_test_data('asan_breakpoint_with_check.txt')
    expected_type = 'CHECK failure'
    expected_state = ('i < size() in Vector.h\n'
                      'blink::PluginInfo::GetMimeClassInfo\n'
                      'blink::DOMPlugin::item\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_bus(self):
    """Test the ASan SIGBUS format."""
    data = self._read_test_data('asan_bus.txt')
    expected_type = 'Bus'
    expected_state = ('storeColor\n'
                      'glgProcessColor\n'
                      '__glgProcessPixelsWithProcessor_block_invoke\n')
    expected_address = '0x603000250000'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_fpe(self):
    """Test the ASan FPE format."""
    data = self._read_test_data('asan_fpe.txt')
    expected_type = 'Floating-point-exception'
    expected_state = ('ash::WindowGrid::PositionWindows\n'
                      'ash::WindowSelector::Init\n'
                      'ash::WindowSelectorController::ToggleOverview\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_fpe(self):
    """Test the UBSan FPE format."""
    data = self._read_test_data('ubsan_fpe.txt')
    expected_type = 'Floating-point-exception'
    expected_state = ('ash::WindowGrid::PositionWindows\n'
                      'ash::WindowSelector::Init\n'
                      'ash::WindowSelectorController::ToggleOverview\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_ill(self):
    """Test the ASan ILL format."""
    data = self._read_test_data('asan_ill.txt')
    expected_type = 'Ill'
    expected_state = 'boom_internal\nboom_intermediate\nboom\n'
    expected_address = '0x631000001001'
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_ubsan_ill(self):
    """Test the UBSan ILL format."""
    data = self._read_test_data('ubsan_ill.txt')
    expected_type = 'Ill'
    expected_state = 'boom_internal\nboom_intermediate\nboom\n'
    expected_address = '0x631000001001'
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_asan_ill_null_address(self):
    """Test the ASan ILL format with a null address."""
    data = self._read_test_data('asan_ill_null_address.txt')
    expected_type = 'Ill'
    expected_state = 'boom_internal\nboom_intermediate\nboom\n'
    expected_address = '0x000000000000'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_asan_gsignal(self):
    """Test the ASan gsignal format."""
    data = self._read_test_data('asan_gsignal.txt')
    expected_type = 'UNKNOWN'
    expected_state = (
        'url::UIDNAWrapper::UIDNAWrapper\n'
        'base::DefaultLazyInstanceTraits<url::UIDNAWrapper>::New\n'
        'base::internal::LeakyLazyInstanceTraits<url::UIDNAWrapper>::New\n')
    expected_address = '0x03e9000039cd'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_stack_overflow(self):
    """Test the ASan stack overflow format."""
    data = self._read_test_data('asan_stack_overflow.txt')
    expected_type = 'Stack-overflow'
    expected_state = ('CPDF_ColorSpace::Load\n'
                      'CPDF_DocPageData::GetColorSpace\n'
                      'CPDF_IndexedCS::v_Load\n')
    expected_address = '0x7ffc533cef30'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

    # In the past, we have ignored stack overflows explicitly. Ensure that
    # the current behavior is to detect them.
    self.assertTrue(crash_analyzer.is_memory_tool_crash(data))

  def test_asan_stack_overflow_2(self):
    """Test the ASan stack overflow format."""
    data = self._read_test_data('asan_stack_overflow2.txt')
    expected_type = 'Stack-overflow'
    expected_state = ('begin_parse_string\n'
                      'finish_lithdr_notidx_v\n'
                      'begin_parse_string\n')
    expected_address = '0x7ffca4df4b38'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_stack_overflow_3(self):
    """Test the ASan stack overflow format."""
    data = self._read_test_data('asan_stack_overflow3.txt')
    expected_type = 'Stack-overflow'
    expected_state = ('begin_parse_string\n'
                      'finish_lithdr_notidx_v\n'
                      'begin_parse_string\n')
    expected_address = '0x7ffca4df4b38'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_invalid_free(self):
    """Test the ASan bad free format."""
    data = self._read_test_data('asan_invalid_free.txt')
    expected_type = 'Invalid-free'
    expected_state = ('_gnutls_buffer_append_printf\n'
                      'print_cert\n'
                      'gnutls_x509_crt_print\n')
    expected_address = '0x00000a5742f0'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_double_free(self):
    """Test the ASan bad free format."""
    data = self._read_test_data('asan_double_free.txt')
    expected_type = 'Heap-double-free'
    expected_state = ('clear\n'
                      'CPDF_DocPageData::Clear\n'
                      'CPDF_DocPageData::~CPDF_DocPageData\n')
    expected_address = '0x610000022b80'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_libfuzzer_deadly_signal(self):
    """Test for libfuzzer deadly signal."""
    data = self._read_test_data('libfuzzer_deadly_signal.txt')
    expected_type = 'Fatal-signal'
    expected_state = 'NULL'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_libfuzzer_fuzz_target_exited(self):
    """Test for unexpected fuzz target exit."""
    data = self._read_test_data('libfuzzer_fuzz_target_exited.txt')
    expected_type = 'Unexpected-exit'
    expected_state = 'clearsilver_fuzzer_file.cc\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_fuchsia_asan(self):
    """Test for Fuchsia ASan crashes."""
    # TODO(flowerhack): Once the duplicated frames issue is fixed for Fuchsia,
    # update this test to recognize proper frames.
    data = self._read_test_data('fuchsia_asan.txt')
    expected_type = 'Heap-buffer-overflow\nWRITE 1'
    expected_state = 'foo_function\nfoo_function\nbar_function\n'
    expected_address = '0x663fa3bcf198'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_fuchsia_reproducible_crash(self):
    """Test for Fuchsia ASan crashes found via reproduction."""
    # TODO(flowerhack): right now, we get the logs from reproducer runs, and
    # then post-process them to be in a format ClusterFuzz understands. Once we
    # patch Fuchsia to emit logs properly the first time, update this test
    # accordingly.
    data = self._read_test_data('fuchsia_reproducible_crash.txt')
    expected_type = 'Fatal-signal'
    expected_state = 'foo_function\nbar_function\nbasic.cc\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_fuchsia_ignore(self):
    """Test for ignoring Fuchsia frames."""
    data = self._read_test_data('fuchsia_ignore.txt')
    expected_type = 'Fatal-signal'
    expected_state = ('frame::Fake::Fake\n'
                      'frame::Fake::Fake2\n'
                      'async::TestLoop::Run\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_windows_asan_divide_by_zero(self):
    """Test for Windows ASan divide by zero crashes."""
    data = self._read_test_data('windows_asan_divide_by_zero.txt')
    expected_type = 'Divide-by-zero'
    expected_state = (
        'blink::LayoutMultiColumnSet::PageRemainingLogicalHeightForOffset\n'
        'blink::LayoutFlowThread::PageRemainingLogicalHeightForOffset\n'
        'blink::LayoutBox::PageRemainingLogicalHeightForOffset\n')
    expected_address = '0x00000000'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_divide_by_zero(self):
    """Test the CDB format for divide by zero crashes."""
    data = self._read_test_data('cdb_divide_by_zero.txt')
    expected_type = 'Divide-by-zero'
    expected_state = ('ForStatementNode::DetermineLoopIterations<int>\n'
                      'ForStatementNode::VerifySelf\n'
                      'ParseTreeNode::VerifyNode\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_integer_overflow(self):
    """Test the CDB format for safe integer overflow crashes."""
    data = self._read_test_data('cdb_integer_overflow.txt')
    expected_type = 'Integer-overflow'
    expected_state = ('Js::TaggedInt::Divide\n'
                      'Js::InterpreterStackFrame::ProfiledDivide\n'
                      'Js::InterpreterStackFrame::Process\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_read(self):
    """Test the Windows CDB format for an invalid read."""
    data = self._read_test_data('cdb_read.txt')
    expected_type = 'READ'
    expected_state = 'crash\nggg\nfff\n'
    expected_address = '0x000000000000'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_read_x64(self):
    """Test the 64-bit Windows CDB format for an invalid read."""
    data = self._read_test_data('cdb_read_x64.txt')
    expected_type = 'READ'
    expected_state = 'Ordinal101\nCreateCoreWebView\nOrdinal107\n'
    expected_address = '0x000000000010'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_other(self):
    """Test the CDB format for crashes that are not read/write AVs."""
    data = self._read_test_data('cdb_other.txt')
    expected_type = 'Heap-corruption'
    expected_state = ('CScriptTimers::ExecuteTimer\n'
                      'CWindow::FireTimeOut\n'
                      'CPaintBeat::ProcessTimers\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cdb_stack_overflow(self):
    """Test the CDB stack overflow format."""
    data = self._read_test_data('cdb_stack_overflow.txt')
    expected_type = 'Stack-overflow'
    expected_state = 'RunHTMLApplication\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_gsignal_at_first_stack_frame(self):
    """Test that gsignal is at the first stack frame."""
    data = self._read_test_data('gsignal_at_first_stack_frame.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('1 == map_[ASCIIToUTF16("jan") in ftp_util.cc\n'
                      'net::FtpUtil::AbbreviatedMonthToNumber\n'
                      'net::FtpUtil::LsDateListingToTime\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_sanitizer_signal_abrt(self):
    """Test abort signal from sanitizer for functional bug."""
    data = self._read_test_data('sanitizer_signal_abrt.txt')
    expected_type = 'Abrt'
    expected_address = ''
    expected_state = '/tmp/coredump\n/tmp/coredump\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_sanitizer_signal_abrt_unknown(self):
    """Test abort signal on unknown address from sanitizer for functional
    bug."""
    data = self._read_test_data('sanitizer_signal_abrt_unknown.txt')
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = 'NULL'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_sanitizer_signal_abrt_fuzz_target(self):
    """Same as above, but this time we specify a fuzz target which should
    then be used as fallback crash state."""
    os.environ['FUZZ_TARGET'] = 'mock-fuzz-target'
    data = self._read_test_data('sanitizer_signal_abrt_unknown.txt')
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = 'mock-fuzz-target\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_kasan_gpf(self):
    """Test a KASan GPF."""
    data = self._read_test_data('kasan_gpf.txt')
    expected_type = 'Kernel failure\nGeneral-protection-fault'
    expected_state = ('keyring_destroy\n'
                      'key_garbage_collector\n'
                      'process_one_work\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_kasan_null(self):
    """Test a KASan NULL deref."""
    data = self._read_test_data('kasan_null.txt')
    expected_type = 'Kernel failure\nUser-memory-access\nWRITE 4'
    expected_state = ('snd_seq_fifo_clear\n'
                      'snd_seq_ioctl_remove_events\n'
                      'snd_seq_do_ioctl\n')
    expected_address = '0x000000000040'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_kasan_oob_read(self):
    """Test a KASan out-of-bounds read."""
    data = self._read_test_data('kasan_oob_read.txt')
    expected_type = 'Kernel failure\nOut-of-bounds-access\nREAD 1'
    expected_state = ('platform_match\n'
                      '__device_attach_driver\n'
                      'bus_for_each_drv\n')
    expected_address = '0xffffffc002583240'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_null_dereference_read(self):
    """Test a Null-dereference READ derived from ASan UNKNOWN READ access."""
    data = self._read_test_data('asan_null_dereference_read.txt')
    expected_type = 'Null-dereference READ'
    expected_state = ('content::NavigationEntryImpl::site_instance\n'
                      'content::NavigationControllerImpl::ClassifyNavigation\n'
                      'content::NavigationControllerImpl::'
                      'RendererDidNavigate\n')
    expected_address = '0x000000000008'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_null_dereference_write(self):
    """Test a Null-dereference WRITE derived from ASan UNKNOWN WRITE access."""
    data = self._read_test_data('asan_null_dereference_write.txt')
    expected_type = 'Null-dereference WRITE'
    expected_state = ('SetTaskInfo\n'
                      'base::Timer::Start\n'
                      'Start<views::MenuController>\n')
    expected_address = '0x000000000178'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_null_dereference_unknown(self):
    """Test a Null-dereference derived from ASan UNKNOWN access of unknown type
    (READ/WRITE)."""
    data = self._read_test_data('asan_null_dereference_unknown.txt')
    expected_type = 'Null-dereference'
    expected_state = (
        'blink::Member<blink::StyleEngine>::get\n'
        'blink::Document::styleEngine\n'
        'blink::Document::updateLayoutTreeIgnorePendingStylesheets\n')
    expected_address = '0x000000000530'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_null_dereference_win_read(self):
    """Test a Null-dereference READ derived from ASan UNKNOWN READ
    access-violation on windows."""
    data = self._read_test_data('asan_null_dereference_win_read.txt')
    expected_type = 'Null-dereference READ'
    expected_state = ('blink::SVGEnumerationBase::calculateAnimatedValue\n'
                      'blink::SVGAnimateElement::calculateAnimatedValue\n'
                      'blink::SVGAnimationElement::updateAnimation\n')
    expected_address = '0x00000008'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_null_dereference_win_write(self):
    """Test a Null-dereference WRITE derived from ASan UNKNOWN WRITE
    access-violation on windows."""
    data = self._read_test_data('asan_null_dereference_win_write.txt')
    expected_type = 'Null-dereference WRITE'
    expected_state = ('blink::SVGEnumerationBase::calculateAnimatedValue\n'
                      'blink::SVGAnimateElement::calculateAnimatedValue\n'
                      'blink::SVGAnimationElement::updateAnimation\n')
    expected_address = '0x00000008'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_crash_read_null(self):
    """Test an ASan Unknown-crash READ access from nullptr."""
    data = self._read_test_data('asan_unknown_crash_read.txt')
    expected_type = 'Null-dereference'
    expected_state = ('void rawspeed::FujiDecompressor::copy_line'
                      '<rawspeed::FujiDecompressor::copy_line\n'
                      'rawspeed::FujiDecompressor::copy_line_to_xtrans\n'
                      'rawspeed::FujiDecompressor::fuji_decode_strip\n')
    expected_address = '0x000000000006'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_crash_write(self):
    """Test an ASan Unknown-crash WRITE access."""
    data = self._read_test_data('asan_unknown_crash_write.txt')
    expected_type = 'UNKNOWN'
    expected_state = ('void rawspeed::FujiDecompressor::copy_line'
                      '<rawspeed::FujiDecompressor::copy_line\n'
                      'rawspeed::FujiDecompressor::copy_line_to_xtrans\n'
                      'rawspeed::FujiDecompressor::fuji_decode_strip\n')
    expected_address = '0x000000123456'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_read(self):
    """Test an ASan UNKNOWN READ access."""
    data = self._read_test_data('asan_unknown_read.txt')
    expected_type = 'UNKNOWN READ'
    expected_state = ('content::NavigationEntryImpl::site_instance\n'
                      'content::NavigationControllerImpl::ClassifyNavigation\n'
                      'content::NavigationControllerImpl::'
                      'RendererDidNavigate\n')
    expected_address = '0x000000010008'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_write(self):
    """Test an ASan UNKNOWN WRITE accces."""
    data = self._read_test_data('asan_unknown_write.txt')
    expected_type = 'UNKNOWN WRITE'
    expected_state = ('SetTaskInfo\n'
                      'base::Timer::Start\n'
                      'Start<views::MenuController>\n')
    expected_address = '0x000000010178'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_unknown(self):
    """Test an ASan UNKNOWN access of unknown type (READ/WRITE)."""
    data = self._read_test_data('asan_unknown_unknown.txt')
    expected_type = 'UNKNOWN'
    expected_state = (
        'blink::Member<blink::StyleEngine>::get\n'
        'blink::Document::styleEngine\n'
        'blink::Document::updateLayoutTreeIgnorePendingStylesheets\n')
    expected_address = '0x000000010530'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_win_read(self):
    """Test an ASan UNKNOWN READ access-violation on windows."""
    data = self._read_test_data('asan_unknown_win_read.txt')
    expected_type = 'UNKNOWN READ'
    expected_state = ('blink::SVGEnumerationBase::calculateAnimatedValue\n'
                      'blink::SVGAnimateElement::calculateAnimatedValue\n'
                      'blink::SVGAnimationElement::updateAnimation\n')
    expected_address = '0x00010008'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_unknown_win_write(self):
    """Test an ASan UNKNOWN WRITE access-violation on windows."""
    data = self._read_test_data('asan_unknown_win_write.txt')
    expected_type = 'UNKNOWN WRITE'
    expected_state = ('blink::SVGEnumerationBase::calculateAnimatedValue\n'
                      'blink::SVGAnimateElement::calculateAnimatedValue\n'
                      'blink::SVGAnimationElement::updateAnimation\n')
    expected_address = '0x00010008'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_kernel_invalid_opcode(self):
    """Test kernel bug: invalid opcode."""
    data = self._read_test_data('kernel_bug_invalid_opcode.txt')
    expected_type = 'Kernel failure\nKernel/time/timer.c:{*}!'
    expected_address = ''
    expected_state = 'test_rtc_alarm_irq_enable\nrtc_alarm_irq_enable\nrtc_dev_ioctl\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(
        data,
        expected_type,
        expected_address,
        expected_state,
        expected_stacktrace,
        expected_security_flag,
    )

  def test_security_check_failure(self):
    """Test a security CHECK failure (i.e. Blink RELEASE_ASSERT)."""
    data = self._read_test_data('security_check_failure.txt')
    expected_type = 'Security CHECK failure'
    expected_address = ''
    expected_state = ('startPosition.compareTo(endPosition) <= 0 in '
                      'Serialization.cpp\n'
                      'blink::CreateMarkupAlgorithm<>::createMarkup\n'
                      'blink::createMarkup\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_security_dcheck_failure(self):
    """Test a security DCHECK failure."""
    data = self._read_test_data('security_dcheck_failure.txt')
    expected_type = 'Security DCHECK failure'
    expected_address = ''
    expected_state = ('!terminated_ in latency_info.cc\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestampImpl\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestamp\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_security_dcheck_failure_with_abrt(self):
    """Test a security DCHECK failure with SIGABRT stack."""
    data = self._read_test_data('security_dcheck_failure_with_abrt.txt')
    expected_type = 'Security DCHECK failure'
    expected_address = ''
    expected_state = ('!root_parent->IsSVGElement() || '
                      '!ToSVGElement(root_parent) ->elements_with_relat\n'
                      'blink::SVGElement::RemovedFrom\n'
                      'blink::ContainerNode::NotifyNodeRemoved\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_string_vs_string(self):
    """Test a check failure with string vs string."""
    data = self._read_test_data('check_failure_with_string_vs_string.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('start <= end in text_iterator.cc\n'
                      'blink::TextIteratorAlgorithm<blink::EditingAlgorithm'
                      '<blink::FlatTreeTraversal> >\n'
                      'blink::TextIteratorAlgorithm<blink::EditingAlgorithm'
                      '<blink::FlatTreeTraversal> >\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_vs_no_closing(self):
    """Test a check failure with string vs string (no closing bracket)."""
    data = self._read_test_data('check_failure_vs_no_closing.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('record1 == record2 in file.cc\n'
                      'blink::TextIteratorAlgorithm<blink::EditingAlgorithm'
                      '<blink::FlatTreeTraversal> >\n'
                      'blink::TextIteratorAlgorithm<blink::EditingAlgorithm'
                      '<blink::FlatTreeTraversal> >\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_msan_abrt(self):
    """Test a check failure with MSan SIGABRT stack."""
    data = self._read_test_data('check_failure_with_msan_abrt.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('i < length_ in string_piece.h\n'
                      'base::BasicStringPiece<std::__1::basic_string<char, '
                      'std::__1::char_traits<char>,\n'
                      'base::internal::JSONParser::ConsumeStringRaw\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_security_dcheck_failure(self):
    """Test an android security DCHECK failure."""
    data = self._read_test_data('android_security_dcheck_failure.txt')
    expected_type = 'Security DCHECK failure'
    expected_address = ''
    expected_state = ('offset + length <= impl.length() in StringView.h\n'
                      'set\n'
                      'StringView\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_android_media(self):
    """Test a CHECK failure in Android Media."""
    data = self._read_test_data('check_failure_android_media.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'CHECK_EQ( (unsigned)ptr[0],1u) failed in MPEG4Extractor.cpp\n'
        'android::MPEG4Source::MPEG4Source\n'
        'android::MPEG4Extractor::getTrack\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_android_media2(self):
    """Test a CHECK failure on Android."""
    data = self._read_test_data('check_failure_android_media2.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'CHECK(mFormat->findInt32(kKeyCryptoDefaultIVSize, &ivlength)) failed '
        'in MPEG4Ext\n'
        'android::MPEG4Source::parseSampleAuxiliaryInformationOffsets\n'
        'android::MPEG4Source::parseChunk\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome(self):
    """Test a CHECK failure with a Chrome symbolized stacktrace."""
    data = self._read_test_data('check_failure_chrome.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('!terminated_ in latency_info.cc\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestampImpl\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestamp\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_dcheck_failure_chrome(self):
    """Test a DCHECK failure with a Chrome symbolized stacktrace."""
    data = self._read_test_data('dcheck_failure_chrome.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('!terminated_ in latency_info.cc\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestampImpl\n'
                      'ui::LatencyInfo::AddLatencyNumberWithTimestamp\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_semicolon(self):
    """Test a CHECK failure in Chrome with the new semicolon format."""
    data = '[123:456:file.cc(130)] Check failed: false; foo'
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = 'false in file.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_semicolon_file(self):
    """Test a CHECK failure in Chrome using chrome_check_semicolon.txt."""
    data = self._read_test_data('chrome_check_semicolon.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        '!HasAssociatedFieldTrialByFeatureName(feature_name) in feature_list.cc\n'
        'base::FeatureList::RegisterFieldTrialOverride\n'
        'variations::RegisterFeatureOverrides\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_android(self):
    """Test a CHECK failure with a Chrome on Android symbolized stacktrace."""
    data = self._read_test_data('check_failure_chrome_android.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('Timed out waiting for GPU channel in '
                      'compositor_impl_android.cc\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_android2(self):
    """Test a CHECK failure with a Chrome on Android symbolized stacktrace."""
    data = self._read_test_data('check_failure_chrome_android2.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('lifecycle().state() < '
                      'DocumentLifecycle::LayoutClean in FrameView.cpp\n'
                      'blink::FrameView::checkLayoutInvalidationIsAllowed\n'
                      'blink::FrameView::setNeedsLayout\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_mac(self):
    """Test a CHECK failure with a Chrome on Mac symbolized stacktrace."""
    if not environment.is_posix():
      self.skipTest('This test needs c++filt for demangling and is only '
                    'applicable for posix platforms.')

    data = self._read_test_data('check_failure_chrome_mac.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('max_start_velocity > 0 in fling_curve.cc\n'
                      'ui::FlingCurve::FlingCurve\n'
                      'ui::WebGestureCurveImpl::CreateFromDefaultPlatformCurve'
                      '\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_chrome_win(self):
    """Test a CHECK failure with a Chrome on Windows symbolized stacktrace."""
    data = self._read_test_data('check_failure_chrome_win.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('it != device_change_subscribers_.end() in '
                      'media_stream_dispatcher_host.cc\n'
                      'content::MediaStreamDispatcherHost::'
                      'OnCancelDeviceChangeNotifications\n'
                      'IPC::MessageT<MediaStreamHostMsg_'
                      'CancelDeviceChangeNotifications_Meta,std::tuple\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_assert_message(self):
    """Test the CHECK failure with assert message format."""

    data = self._read_test_data('check_failure_with_assert_message.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'host->listeners_.IsEmpty() in render_process_host_impl.cc\n'
        'content::RenderProcessHostImpl::CheckAllTerminated\n'
        'content::BrowserMainLoop::ShutdownThreadsAndCleanUp\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_comparison(self):
    """Test for special CHECK failure formats (CHECK_EQ, CHECK_LE, etc.)."""
    data = self._read_test_data('check_failure_with_comparison.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = 'len > 0 in zygote_linux.cc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_comparison2(self):
    """Test for special CHECK failure formats (CHECK_EQ, CHECK_LE, etc.)."""
    data = self._read_test_data('check_failure_with_comparison2.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('layout_snapped_paint_offset == snapped_paint_offset '
                      'in compositing_layer_propert\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_handle_sigill_disabled(self):
    """Test the CHECK failure crash with ASAN_OPTIONS=handle_sigill=0."""
    data = self._read_test_data('check_failure_with_handle_sigill=0.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'length == 0 || (length > 0 && data != __null) in vector.h\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_handle_sigill_enabled(self):
    """Test the CHECK failure crash with ASAN_OPTIONS=handle_sigill=1."""
    data = self._read_test_data('check_failure_with_handle_sigill=1.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'length == 0 || (length > 0 && data != __null) in vector.h\n'
        'v8::internal::Vector<unsigned char const>::Vector\n'
        'v8::internal::wasm::ModuleWireBytes::ModuleWireBytes\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_with_fuzzer_data(self):
    """Test the CHECK failure crash with fuzzer data."""
    for data in [('F0813 00:29:27.775753  384244 file.cc:130] '
                  'Check failed: query failed: "fuzzed456$data"'),
                 ('F0813 00:29:27.775753  384244 file.cc:130] '
                  'Check failed: query failed: \'fuzzed456$data\''),
                 ('F0813 00:29:27.775753  384244 file.cc:130] '
                  'Check failed: query failed = \'fuzzed456$data\''),
                 ('F0813 00:29:27.775753  384244 file.cc:130] '
                  'Check failed: query failed = "fuzzed456$data"')]:
      expected_type = 'CHECK failure'
      expected_address = ''
      expected_state = 'query failed in file.cc\n'
      expected_stacktrace = data
      expected_security_flag = False

      self._validate_get_crash_data(data, expected_type, expected_address,
                                    expected_state, expected_stacktrace,
                                    expected_security_flag)

  def test_check_file_line(self):
    """Tests a recent Chromium CHECK failure and file/line info parsing."""
    data = self._read_test_data('check_file_line.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'atk_child in ax_tree_formatter_auralinux.cc\n'
        'base::sequence_manager::internal::ThreadControllerWithMessagePumpImpl::DoWork\n'
    )
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_oom(self):
    """Test an out of memory stacktrace."""
    data = self._read_test_data('oom.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_oom2(self):
    """Test an out of memory stacktrace."""
    data = self._read_test_data('oom2.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_oom3(self):
    """Test an out of memory stacktrace."""
    data = self._read_test_data('oom3.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_oom4(self):
    """Test an out of memory stacktrace."""
    os.environ['FUZZ_TARGET'] = 'pdf_jpx_fuzzer'
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('oom4.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'pdf_jpx_fuzzer\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_fuzztest(self):
    """Test centipede stacktrace."""
    data = self._read_test_data('centipede_fuzztest.txt')
    expected_type = 'Abrt'
    expected_state = 'v8::internal::ManyConditions\n'
    expected_address = '0x0539000001ac'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_uaf(self):
    """Test centipede's ASAN error."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('centipede_uaf.txt')
    data = centipede.trim_logs(data)
    #  data = centipede.trim_logs(data).splitlines()
    expected_type = 'Heap-use-after-free\nWRITE 4'
    expected_address = '0x602000000070'
    expected_state = (
        '/google/obj/workspace/50545acefe3d62c7e29776389559ac79fe0104ed94961baa'
        '4731541509\n/google/obj/workspace/50545acefe3d62c7e29776389559ac79fe01'
        '04ed94961baa4731541509\n/google/obj/workspace/50545acefe3d62c7e2977638'
        '9559ac79fe0104ed94961baa4731541509\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_oom(self):
    """Test centipede's out of memory stacktrace."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('centipede_oom.txt')
    data = centipede.trim_logs(data)
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'NULL'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_stack_limit_exceeded(self):
    """Test a centipede stack overflow."""

    data = self._read_test_data('centipede_stack_limit_exceeded.txt')
    data = centipede.trim_logs(data)
    expected_type = 'Stack-overflow'
    expected_state = ('v8::internal::wasm::grow_stack\n'
                      'Builtins_WasmHandleStackOverflow\n'
                      '/mnt/scratch0/clusterfuzz/bot/builds/'
                      'v8-asan_linux-release_5d13784cfc85e430de954\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_timeout(self):
    """Test a centipede timeout stacktrace (with reporting enabled)."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('centipede_slo.txt')
    data = centipede.trim_logs(data)
    expected_type = 'Timeout'
    expected_address = ''
    expected_state = 'NULL'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_timeout_old(self):
    """Test the old centipede timeout stacktrace (with reporting enabled)."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('centipede_timeout.txt')
    data = centipede.trim_logs(data)
    expected_type = 'Timeout'
    expected_address = ''
    expected_state = 'NULL'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_centipede_timeout_with_abrt(self):
    """Test Centipede timeout leading to runner process ABRT ASAN crash.

    See https://crbug.com/396148611.
    """
    os.environ['REPORT_OOMS_AND_HANGS'] = 'FORCE'
    os.environ['FUZZ_TARGET'] = 'foo'
    os.environ['REDZONE'] = '256'

    data = self._read_test_data('centipede_timeout_abrt.txt')
    expected_type = 'Timeout'
    expected_address = ''
    expected_state = 'foo\n'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_libfuzzer_timeout_enabled(self):
    """Test a libFuzzer timeout stacktrace (with reporting enabled)."""
    os.environ['FUZZ_TARGET'] = 'pdfium_fuzzer'
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('libfuzzer_timeout.txt')
    expected_type = 'Timeout'
    expected_address = ''
    expected_state = 'pdfium_fuzzer\n'
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_libfuzzer_timeout_disabled(self):
    """Test a libFuzzer timeout stacktrace (with reporting disabled)."""
    data = self._read_test_data('libfuzzer_timeout.txt')
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_libfuzzer_oom_without_redzone(self):
    """Test a libFuzzer OOM stacktrace with no redzone."""
    os.environ['FUZZ_TARGET'] = 'freetype2_fuzzer'
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('libfuzzer_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'freetype2_fuzzer\n'
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

    data = self._read_test_data('libfuzzer_oom_malloc.txt')
    expected_stacktrace = data
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_libfuzzer_oom_with_small_redzone(self):
    """Test a libFuzzer OOM stacktrace with redzone equal or smaller than 64."""
    os.environ['FUZZ_TARGET'] = 'freetype2_fuzzer'
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    os.environ['REDZONE'] = '64'

    data = self._read_test_data('libfuzzer_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = 'freetype2_fuzzer\n'
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

    data = self._read_test_data('libfuzzer_oom_malloc.txt')
    expected_stacktrace = data
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_libfuzzer_oom_with_higher_redzone(self):
    """Test a libFuzzer OOM stacktrace with redzone greater than 64."""
    data = self._read_test_data('libfuzzer_oom.txt')
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    os.environ['REDZONE'] = '256'
    expected_type = ''
    expected_address = ''
    expected_state = ''
    expected_stacktrace = ''
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

    data = self._read_test_data('libfuzzer_oom_malloc.txt')
    expected_stacktrace = ''
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_glibc_assertion(self):
    """Test assertion (glibc)."""
    data = self._read_test_data('assert_glibc.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = ('record\n'
                      'DuplicateRecordAndInsertInterval\n'
                      'DoDpPhrasing\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_glibc_assertion_with_glib(self):
    """Test assertion (glibc) with glib frames."""
    data = self._read_test_data('assert_glibc_with_glib.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = ('g_utf8_validate (tag, -1, NULL)\n'
                      'gst_tag_list_from_vorbiscomment\n'
                      'tag_list_from_vorbiscomment_packet\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_chromium_log_assert(self):
    """Tests assertion (chromium's LOG_ASSERT)."""
    data = self._read_test_data('assert_chromium_log.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'parsed_output == double_parsed_output. Parser/Writer mismatch.\n'
        'correctness_fuzzer.cc\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_log_message(self):
    """Tests a more recent Chromium DCHECK failure."""
    data = self._read_test_data('check_log_message.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        '!tls_base_sync_primitives_disallowed. Waiting on a //base sync primitive is not \n'
        'base::internal::AssertBaseSyncPrimitivesAllowed\n'
        'base::internal::ScopedBlockingCallWithBaseSyncPrimitives::ScopedBlockingCallWith\n'
    )
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_eq_multiline(self):
    """Tests a Chromium CHECK_EQ failure with multi-line values."""
    data = self._read_test_data('check_eq_multiline.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'std::string_view(content::indexed_db::EncodeSortableIDBKey(key)) == input (0wwwy\n'
        'InvokeCallback\n'
        '~Cleanup\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_eq_multiline2(self):
    """Tests a Chromium CHECK failure with multi-line additional details."""
    data = self._read_test_data('check_eq_multiline2.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'std::string_view(content::indexed_db::EncodeSortableIDBKey(key)) == input in ind\n'
        'InvokeCallback\n'
        '~Cleanup\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_notreached_log_message(self):
    """Tests Chromium NOTREACHED()s as CHECK failures."""
    data = self._read_test_data('notreached_log_message.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = (
        'failed to open UTS46 data with error: U_FILE_ACCESS_ERROR. If you see this error\n'
        'url::CreateIDNA\n'
        'url::IDNToASCII\n')
    expected_stacktrace = data
    expected_security_flag = False

    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_asan_container_overflow(self):
    """Test an ASan container overflow."""
    data = self._read_test_data('asan_container_overflow_read.txt')
    expected_type = 'Container-overflow\nREAD 4'
    expected_address = '0x61000006be40'
    expected_state = ('SkSL::Compiler::addDefinitions\n'
                      'SkSL::Compiler::scanCFG\n'
                      'SkSL::Compiler::internalConvertProgram\n')
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_cobalt_check(self):
    """Test a cobalt check failure crash.."""
    data = self._read_test_data('cobalt_check.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('space_width_ > 0 in font_list.cc\n'
                      'cobalt::dom::FontList::GenerateSpaceWidth\n'
                      'cobalt::dom::FontList::GetSpaceWidth\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ubsan_unsigned_integer_overflow(self):
    """Test that we analyze Unsigned-integer-overflow correctly."""
    data = self._read_test_data('ubsan_unsigned_integer_overflow.txt')
    expected_type = 'Unsigned-integer-overflow'
    expected_address = ''
    expected_state = ('xmlHashComputeKey\n'
                      'xmlHashAddEntry3\n'
                      'xmlAddEntity\n')
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_libfuzzer_llvm_test_one_input(self):
    """Test that we use the filename as the crash state instead of
    LLVMFuzzerTestOneInput."""
    data = self._read_test_data(
        'libfuzzer_llvm_fuzzer_test_one_input_crash.txt')
    expected_type = 'Abrt'
    expected_address = '0x03e900003b7b'
    expected_state = 'deflate_set_dictionary_fuzzer.cc\n'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_webkit_wtfcrash(self):
    """Test that WTFCrash is ignored."""
    data = self._read_test_data('wtfcrash.txt')
    expected_type = 'Ill'
    expected_address = '0x000002ade51c'
    expected_state = (
        'JSC::BuiltinExecutables::createExecutable\n'
        'JSC::BuiltinExecutables::typedArrayPrototypeEveryCodeExecutable\n'
        'JSC::typedArrayPrototypeEveryCodeGenerator\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_v8_javascript_assertion_should_pass(self):
    """Don't detect the string Assertion in javascript output as a failure."""
    data = self._read_test_data('v8_javascript_assertion_should_pass.txt')

    self._validate_get_crash_data(data, '', '', '', data, False)

  def test_asan_assert_failure(self):
    """Test asan assertions formatted as 'assert failure: ...'."""
    data = self._read_test_data('asan_assert_failure.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'ss_len == 0 || ss_len >= offsetof(struct sockaddr_un, sun_path) + 1\n'
        'Envoy::Network::Address::addressFromSockAddr\n'
        'Envoy::Network::Address::addressFromFd\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_glib_assert_failure(self):
    """Test glib assertions formatted as 'assert failure: ...'."""
    data = self._read_test_data('glib_assert_failure.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = ('(j < i)\n'
                      'ast_array_get_pattern\n'
                      'array_get_pattern\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_assert_with_panic_keyword(self):
    """Test assertions formatted as 'panic: ...'."""
    data = self._read_test_data('assert_with_panic_keyword.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'not reached\n'
        'Envoy::Upstream::ClusterManagerImpl::ClusterManagerImpl\n'
        'Envoy::Upstream::ValidationClusterManager::ValidationClusterManager\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_regex(self):
    """Test ignore regex work as expected."""

    def _mock_config_get(_, param, default):
      """Handle test configuration options."""
      if param == 'stacktrace.stack_frame_ignore_regexes':
        return [r'Envoy\:\:Upstream\:\:ClusterManagerImpl']
      return default

    helpers.patch(
        self, ['clusterfuzz._internal.config.local_config.ProjectConfig.get'])
    self.mock.get.side_effect = _mock_config_get

    data = self._read_test_data('assert_with_panic_keyword.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'not reached\n'
        'Envoy::Upstream::ValidationClusterManager::ValidationClusterManager\n'
        'Envoy::Upstream::ValidationClusterManagerFactory::'
        'clusterManagerFromProto\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_check_failure_google(self):
    """Test check failure format for internal google."""
    data = self._read_test_data('check_failure_google.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('std::is_sorted(foo.begin(), foo.end()) in file.cc\n'
                      'Frame\n'
                      'path.cc\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_assert_google(self):
    """Test check failure format for internal google."""
    data = self._read_test_data('assert_failure_google.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'Blah.empty() && "Failure!"\nFrame\npath.cc\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_log_fatal_google(self):
    """Test log fatal format for internal google."""
    data = self._read_test_data('log_fatal_google.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = 'Log fatal in file.h\nFrame\npath.cc\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_asan_panic(self):
    """Test golang stacktrace with panic and ASan."""
    data = self._read_test_data('golang_asan_panic.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'asn1: string not valid UTF-8\nasn1.Fuzz\n'

    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_golang_sigsegv_panic(self):
    """Test golang stacktrace with panic and SIGSEGV."""
    data = self._read_test_data('golang_sigsegv_panic.txt')
    expected_type = 'Invalid memory address'
    expected_address = ''
    expected_state = 'math.glob..func1\nmath.init.ializers\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_libfuzzer_panic(self):
    """Test golang stacktrace with panic and libFuzzer's deadly signal."""
    data = self._read_test_data('golang_libfuzzer_panic.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'parse //%B9%B9%B9%B9%B9%01%00%00%00%00%00%00%00%B9%B9%B9%B9%B9%B9%B9%B'
        '9%B9%B9%B9\nurl.Fuzz\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_with_type_assertions_in_frames(self):
    """Test golang stacktrace with panic with type assertions in stack frames.
    """
    data = self._read_test_data(
        'golang_panic_with_type_assertions_in_frames.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = ('index > windowEnd\n'
                      'flate.(*compressor).deflate\n'
                      'flate.(*compressor).syncFlush\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_fatal_error_stack_overflow(self):
    """Test golang stacktrace with fatal error caused by stack overflow."""
    data = self._read_test_data('golang_fatal_error_stack_overflow.txt')
    expected_type = 'Stack overflow'
    expected_address = ''
    expected_state = ('ast.(*scanner).next\n'
                      'ast.(*scanner).scanIdent\n'
                      'ast.(*scanner).Scan\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_custom_short_message(self):
    """Test golang stacktrace with panic and custom short message."""
    data = self._read_test_data('golang_panic_custom_short_message.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'bad hex char\nprog.fromHexChar\nprog.hexToByte\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_invalid_memory_address(self):
    """Test golang stacktrace with panic caused by invalid memory address."""
    data = self._read_test_data(
        'golang_panic_runtime_error_invalid_memory_address.txt')
    expected_type = 'Invalid memory address'
    expected_address = ''
    expected_state = ('repro.(*context).reproMinimizeProg\n'
                      'repro.(*context).repro\n'
                      'repro.Run\n')

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_index_out_of_range(self):
    """Test golang stacktrace with panic caused by index out of range."""
    data = self._read_test_data(
        'golang_panic_runtime_error_index_out_of_range.txt')
    expected_type = 'Index out of range'
    expected_address = ''
    expected_state = ('http.(*conn).serve.func1\n'
                      'http.HandlerFunc.ServeHTTP\n'
                      'http.(*ServeMux).ServeHTTP\n')
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_not_ubsan(self):
    """Test golang stacktrace with panic not considered ubsan unknown type."""
    data = self._read_test_data('golang_not_ubsan.txt')
    expected_type = 'Index out of range'
    expected_address = ''
    expected_state = 'vm.(*VM).execute.f2\nvm.(*thread).Pop\nruntime.Fuzz\n'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)
    self.mock.error.assert_not_called()

  def test_golang_panic_runtime_error_index_out_of_range_with_msan(self):
    """Test golang stacktrace with panic caused by index out of range
    with memory sanitizer."""
    data = self._read_test_data(
        'golang_panic_runtime_error_index_out_of_range_with_msan.txt')
    expected_type = 'Index out of range'
    expected_address = ''
    expected_state = ('http.(*conn).serve.func1\n'
                      'http.HandlerFunc.ServeHTTP\n'
                      'http.(*ServeMux).ServeHTTP\n')
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_slice_bounds_out_of_range(self):
    """Test golang stacktrace with panic caused by slice bounds out of range."""
    data = self._read_test_data(
        'golang_panic_runtime_error_slice_bounds_out_of_range.txt')
    expected_type = 'Slice bounds out of range'
    expected_address = ''
    expected_state = ('json.(*decodeState).unquoteBytes\n'
                      'json.(*decodeState).literalStore\n'
                      'json.(*decodeState).object\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_slice_bounds_oor_with_log_header(self):
    """Test go stacktrace with panic by slice bounds oor with log header."""
    data = self._read_test_data(
        'golang_panic_runtime_error_slice_bounds_with_log_header.txt')
    expected_type = 'Slice bounds out of range'
    expected_address = ''
    expected_state = 'strings.ToLower\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_integer_divide_by_zero(self):
    """Test golang stacktrace with panic caused by integer divide by zero."""
    data = self._read_test_data(
        'golang_panic_runtime_error_integer_divide_by_zero.txt')
    expected_type = 'Integer divide by zero'
    expected_address = ''
    expected_state = ('go-bsbmp.(*SensorBMP180).ReadPressureMult10Pa\n'
                      'go-bsbmp.(*BMP).ReadAltitude\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_panic_runtime_error_makeslice_len_out_of_range(self):
    """Test golang stacktrace with panic caused by makeslice len out of range.
    """
    data = self._read_test_data(
        'golang_panic_runtime_error_makeslice_len_out_of_range.txt')
    expected_type = 'Makeslice: len out of range'
    expected_address = ''
    expected_state = 'gc.newliveness\ngc.liveness\ngc.compile\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_generic_fatal_error_and_asan_abrt(self):
    """Test golang stacktrace with a generic fatal error and ASan's ABRT
    signature that should be ignored for known golang crashes."""
    data = self._read_test_data('golang_generic_fatal_error_and_asan_abrt.txt')
    expected_type = 'Fatal error'
    expected_address = ''
    expected_state = 'error message here\njson.(*decodeState).unquoteBytes\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_generic_panic_and_asan_abrt(self):
    """Test golang stacktrace with a generic panic and ASan's ABRT signature
    that should be ignored for known golang crashes."""
    data = self._read_test_data('golang_generic_panic_and_asan_abrt.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = 'error message here\njson.(*decodeState).unquoteBytes\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_golang_new_crash_type_and_asan_abrt(self):
    """Test golang stacktrace with an unknown message and ASan's ABRT signature
    that should be captured for unknown golang crashes."""
    data = self._read_test_data('golang_new_crash_type_and_asan_abrt.txt')
    expected_type = 'Abrt'
    expected_address = '0x000000000001'
    expected_state = 'NULL'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_hwasan_allocation_tail_overwritten(self):
    """Test HWASan allocation tail overwritten crash."""
    data = self._read_test_data('hwasan_allocation_tail_overwritten.txt')
    expected_type = 'Allocation-tail-overwritten'
    expected_address = '0x00444b02b180'
    expected_state = 'frame1\nframe2\nframe3\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_hwasan_tag_mismatch(self):
    """Test HWASan tag mismatch crash."""
    data = self._read_test_data('hwasan_tag_mismatch.txt')
    expected_type = 'Tag-mismatch\nREAD 8'
    expected_address = '0x0040e1287be0'
    expected_state = 'frame1\nframe2\nframe3\n'

    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_missing_library_android(self):
    """Test for missing library crash (Android)."""
    data = self._read_test_data('missing_library_android.txt')
    expected_type = 'Missing-library'
    expected_address = ''
    expected_state = 'libvts_codecoverage.so\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_missing_library_linux(self):
    """Test for missing library crash (Linux)."""
    data = self._read_test_data('missing_library_linux.txt')
    expected_type = 'Missing-library'
    expected_address = ''
    expected_state = 'libtest.so.1\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_undetected_ubsan_error_logs_error(self):
    """Ensure that we log an error if we see an unknown UBSan error type."""
    data = self._read_test_data('ubsan_unknown_logs_error.txt')
    expected_type = 'UNKNOWN'
    expected_address = ''
    expected_state = 'a\nb\nc\n'
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

    self.mock.error.assert_called_once_with(
        'Unknown UBSan crash type: '
        'unsupported ubsan error that needs a new signature',
        crash_line='../../third_party/freetype/src/src/cff/cffload.c:2060:51:'
        ' runtime error: unsupported ubsan error that needs a new signature',
        is_golang=False)

  def test_libfuzzer_overwrites_const_input(self):
    """Test for libFuzzer when target tries to overwrite const input."""
    os.environ['FUZZ_TARGET'] = 'ap-mgmt'
    data = self._read_test_data('libfuzzer_overwrites_const_input.txt')
    expected_type = 'Overwrites-const-input'
    expected_address = ''
    expected_state = 'ap-mgmt\n'

    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_python_unhandled_exception(self):
    """Test python stacktrace with an unhandled exception."""
    data = self._read_test_data('python_unhandled_exception.txt')
    expected_type = 'Uncaught exception'
    expected_address = ''
    expected_state = '_read_exact\n_read_gzip_header\nread\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_python_unhandled_exception_with_fuzz_target_exited(self):
    """Test python stacktrace with a libFuzzer fuzz target exited error."""
    data = self._read_test_data('python_exception_with_fuzz_target_exited.txt')
    expected_type = 'Uncaught exception'
    expected_address = ''
    expected_state = 'parse_mime_type\nparse_media_range\n<listcomp>\n'

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_gdb_sigtrap(self):
    """Test for GDB stack."""
    data = self._read_test_data('gdb_sigtrap.txt')
    expected_type = 'SIGTRAP'
    expected_address = '0x000000000ac8'
    expected_state = (
        'xymodem_trnasfer\nLoadImageFromUsb30\nLoadBL1FromUsb30\n')
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_gdb_sigtrap_and_libfuzzer(self):
    """Test for GDB stack with libfuzzer."""
    data = self._read_test_data('gdb_sigtrap_and_libfuzzer.txt')
    expected_type = 'SIGTRAP'
    expected_address = '0x000000000ac8'
    expected_state = (
        'xymodem_trnasfer\nLoadImageFromUsb30\nLoadBL1FromUsb30\n')
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_rust_assert(self):
    """Test for assertion in Rust."""
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    data = self._read_test_data('rust_assert.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'Error: could not find an available port\n'
        'libra_config::utils::get_available_port::h7d7baacfb554bae8\n'
        'libra_json_rpc::fuzzing::fuzzer::hde487212e06dd4fd\n')
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_rust_panic_fuchsia(self):
    """Test for a panic in Rust on Fuchsia, i.e. compiled with `panic=abort`
    instead of relying on the special panic hook installed by libfuzzer-sys.

    This test covers the unwinding as done by `std::sys_common::backtrace`
    before the abort.
    """
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    data = self._read_test_data('rust_panic_fuchsia.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'it works!\n'
        '_toy_example_arbitrary_lib_rustc_static::toy_example::h849ed7a815da104e\n'
        # Note: the line below is truncated by the LINE_LENGTH_CAP.
        '_toy_example_arbitrary_lib_rustc_static::_::toy_example_arbitrary::hc517d560c714\n'
    )
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_rust_panic_fuchsia_asan(self):
    """Test for a panic in Rust on Fuchsia, i.e. compiled with `panic=abort`
    instead of relying on the special panic hook installed by libfuzzer-sys.

    This test covers the unwinding as done by ASAN after libFuzzer catches the
    abort.
    """
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    data = self._read_test_data('rust_panic_fuchsia_asan.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'it works!\n'
        '_toy_example_arbitrary_lib_rustc_static::toy_example::h849ed7a815da104e\n'
        # Note: the line below is truncated by the LINE_LENGTH_CAP.
        '_toy_example_arbitrary_lib_rustc_static::_::toy_example_arbitrary::hc517d560c714\n'
    )
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_rust_oom(self):
    """Test for out of memory in Rust."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'

    data = self._read_test_data('rust_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = (
        'mp4parse::fallible::TryVec$LT$T$GT$::reserve::h1159314b25b06f7c\n'
        'mp4parse::fallible::try_read_up_to::h64a356817b37893a\n'
        'mp4parse::fallible::TryRead::read_into_try_vec::h1a15ad50dda088e3\n')
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_rust_ignores(self):
    """Test that uninteresting frames are ignored for Rust."""
    environment.set_value('ASSERTS_HAVE_SECURITY_IMPLICATION', False)

    data = self._read_test_data('rust_ignores.txt')
    expected_type = 'ASSERT'
    expected_address = ''
    expected_state = (
        'called `Result::unwrap()` on an `Err` value: failed directive on '
        'wasmtime/crates\n'
        'wasmtime_fuzzing::oracles::spectest::ha380505b8ea313d4\n')
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_linux_kernel_library_libfuzzer(self):
    """Test Linux Kernel Library fuzzed with libfuzzer."""
    data = self._read_test_data('lkl_libfuzzer.txt')
    expected_type = 'Kernel failure\nSlab-out-of-bounds\nWRITE 4'
    expected_state = (
        'hid_generic_probe\nreally_probe\n__device_attach_driver\n')
    expected_address = '0x7f2a8ad06d18'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_linux_kernel_library_libfuzzer_symbolized(self):
    """Test Linux Kernel Library fuzzed with libfuzzer symbolized."""
    data = self._read_test_data('lkl_libfuzzer_symbolized.txt')
    expected_type = 'Kernel failure\nSlab-out-of-bounds\nWRITE 4'
    expected_state = ('__hidinput_change_resolution_multipliers\n'
                      'hidinput_connect\n'
                      'hid_connect\n')
    expected_address = '0x7f5256480ddc'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_linux_kernel_library_libfuzzer_unsymbolized(self):
    """Test Linux Kernel Library fuzzed with libfuzzer unsymbolized."""
    data = self._read_test_data('lkl_libfuzzer_unsymbolized.txt')
    expected_type = 'Kernel failure\nSlab-out-of-bounds\nWRITE 4'
    expected_state = ('hid_generic_probe\n'
                      'really_probe\n'
                      '__device_attach_driver\n')
    expected_address = '0x7f58af2ac9ec'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_swift(self):
    """Test swift stacktrace."""
    data = self._read_test_data('swift_invalid_free.txt')
    expected_type = 'Invalid-free'
    expected_state = ('SwiftProtobuf.BinaryDecoder.\n'
                      'SwiftProtobuf.BinaryDecoder.decodeSingularGroupField'
                      '<A where A: SwiftProtobuf.Me\n'
                      'protocol witness for SwiftProtobuf.Decoder.'
                      'decodeSingularGroupField<A where A1: \n')
    expected_address = '0x555f65177ff0'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_googlefuzztest(self):
    """Test googlefuzzztest stacktrace."""
    data = self._read_test_data('googlefuzztest.txt')
    expected_type = 'Heap-buffer-overflow\nREAD 1'
    expected_state = 'foo::Bar\nblah::Foo\n'
    expected_address = '0x602000004efe'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_googletest(self):
    """Test googletest stacktrace."""
    data = self._read_test_data('googletest.txt')
    expected_type = 'Abrt'
    expected_state = 'v8::internal::SingleString\n'
    expected_address = '0x0539000a18ab'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_android_panic_modules(self):
    """Test android kernel panic with modules stacktrace."""
    data = self._read_test_data('android_kernel_panic_modules.txt')
    expected_type = 'Kernel failure\npt_handle_check-physical-memory-group-manager-5-unknown'
    expected_state = 'pt_client_enable\npt_client_enable\nmgm_alloc_page\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_linux_gate(self):
    """Test ignore linux-gate.so.1"""
    data = self._read_test_data('linux_gate.txt')
    expected_type = 'CHECK failure'
    expected_state = 'iteration++ < NUMBER in flags.cc\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_capture_command_injection(self):
    """Test capturing command injection bugs detected by extra sanitizers"""
    data = self._read_test_data('command_injection_bug.txt')
    expected_type = 'Command injection'
    expected_address = ''
    expected_state = 'Foo\nBar\n'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_capture_arbitrary_file_open(self):
    """Test capturing arbitrary file open detected by extra sanitizers"""
    data = self._read_test_data('arbitrary_file_open_bug.txt')
    expected_type = 'Arbitrary file open'
    expected_address = ''
    expected_state = 'wait4\ndo_system\ntarget.cpp\n'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_dns_resolution(self):
    """Test capturing command injection bugs detected by extra sanitizers"""
    data = self._read_test_data('dns.txt')
    expected_type = 'Arbitrary DNS resolution'
    expected_address = ''
    expected_state = '__sendmmsg\nsend_dg\n__res_context_send\n'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_pysecsan_command_os_system(self):
    """Test PySecSan command injection bug in os.system"""
    data = self._read_test_data('pysecsan_command_os_system.txt')
    expected_type = 'PySecSan'
    expected_address = ''
    # abort is ignored by the stack parsing, so do not include this in the
    # expected_state.
    expected_state = 'hook_pre_exec_os_system\nrun\nlist_files_perhaps\n'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_sanitizer_out_of_memory(self):
    """Test sanitizer out of memory."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    data = self._read_test_data('sanitizer_oom.txt')
    expected_type = 'Out-of-memory'
    expected_address = ''
    expected_state = (
        'v8::internal::wasm::AsyncStreamingDecoder::SectionBuffer::'
        'SectionBuffer\n'
        'v8::internal::wasm::AsyncStreamingDecoder::CreateNewBuffer\n'
        'v8::internal::wasm::AsyncStreamingDecoder::DecodeSectionLength::'
        'NextWithValue\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_go_braces(self):
    """Test Go stacktrace parsing (with braces in the frame string)."""
    data = self._read_test_data('go_braces.txt')
    expected_type = 'Slice bounds out of range'
    expected_address = ''
    expected_state = ('regexp.(*Regexp).Split\n'
                      'gonids.(*Rule).option\n'
                      'gonids.parseRuleAux\n')

    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_wycheproof(self):
    data = self._read_test_data('wycheproof.txt')
    expected_type = 'Wycheproof error'
    expected_state = 'testLargeArrayAlias(com.google.security.wycheproof.AesGcmTest)\n'
    expected_stacktrace = data
    expected_address = ''
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_libgcc_s(self):
    """Test ignore libgcc_s.so.1"""
    data = self._read_test_data('libgcc_s.txt')
    expected_type = 'UNKNOWN READ'
    expected_state = 'NULL'
    expected_address = '0x7df7ff9da4bf'
    expected_stacktrace = data
    expected_security_flag = True
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_absl_log_internal(self):
    """Test ignore absl::log_internal::*"""
    data = self._read_test_data('absl_log_internal.txt')
    expected_type = 'Fatal error'
    expected_state = ('INTERNAL: Found a difference in '
                      'profile_expansion_util_fuzzer.cc\n'
                      'Die\nprofile_expansion_util_fuzzer.cc\n')
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_skia_abort(self):
    """Test ignore  SkAbort_FileLine and SkMutex::~SkMutex"""
    data = self._read_test_data("skia_abort.txt")
    expected_type = 'Unexpected-exit'
    expected_state = 'ImmediateCrash\nImmediateCrash\nSkMakeRuntimeEffect\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_ignore_clusterfuzz_file_paths(self):
    """Test ignore ClusterFuzz specific file paths"""
    data = self._read_test_data('windows_crash_log.txt')
    expected_type = 'Heap-use-after-free\nREAD 8'
    expected_state = ('tint::resolver::Resolver::TypeDecl\n'
                      'tint::resolver::Resolver::ResolveInternal\n'
                      'tint::resolver::Resolver::Resolve\n')
    expected_address = '0x1233a3fa0e08'
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_sanitizer_ill_on_windows(self):
    """Test categorizing illegal-instruction as ill for consistency with Linux/Posix"""
    data = self._read_test_data('sanitizer_illegal_instruction_windows.txt')
    expected_type = 'Ill'
    expected_state = (
        'blink::NGBlockLayoutAlgorithm::HandleTextControlPlaceholder\n'
        'blink::NGBlockLayoutAlgorithm::Layout\n'
        'blink::NGBlockLayoutAlgorithm::Layout\n')
    expected_address = '0x7ffa8b2a0145'
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_split_stacktrace(self):
    """Test if unintentionally concatenated lines in stracktraces can be split correctly."""
    erroneous_stacktrace = self._read_test_data('erroneous_stacktrace.txt')
    corrected_stacktrace = self._read_test_data('corrected_stacktrace.txt')

    actual_split_stacktrace = StackParser.split_stacktrace(erroneous_stacktrace)
    expected_split_stacktrace = corrected_stacktrace.splitlines()

    self.assertEqual(actual_split_stacktrace, expected_split_stacktrace)

  def test_split_stacktrace_no_dos(self):
    """Tests that split_stacktrace wont search forever unless there's a very
    well crafted input."""
    stacktrace = "S text\n" + " 42 " * 100000 + "j text\n"
    StackParser.split_stacktrace(stacktrace)

  def test_parse_long_line_no_dos(self):
    """Tests that parsing a single long line scales sub-quadratically."""
    parser = StackParser(detect_v8_runtime_errors=True)

    def _measure_min_cpu_time(stacktrace):
      best = float('inf')
      for _ in range(3):
        start = time.process_time()
        with _cpu_time_limit(5):
          actual_state = parser.parse(stacktrace)
        best = min(best, time.process_time() - start)
        self.assertEqual(actual_state.crash_type, '')
      return best

    payloads = (
        ('letters', lambda n: 'a' * n),
        ('digits_and_spaces', lambda n: ('0' * (n // 2)) + (' ' * (n // 2))),
    )
    for label, build_body in payloads:
      with self.subTest(payload=label):
        small_input = f'ReferenceError: {build_body(1000)} is not defined\n'
        large_input = f'ReferenceError: {build_body(100000)} is not defined\n'
        small_time = _measure_min_cpu_time(small_input)
        large_time = _measure_min_cpu_time(large_input)
        # 100x larger input should grow far less than 10,000x (O(N^2)).
        self.assertLess(large_time, max(small_time, 1e-4) * 1000)

  def test_jazzer_js_javascript(self):
    """Test Jazzer.js JS stacktrace."""
    data = self._read_test_data('jazzer_js_javascript.txt')
    expected_type = 'Uncaught exception'
    expected_state = 'check\nmodule.exports.fuzz\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_jazzer_js_typescript(self):
    """Test Jazzer.js TS stacktrace."""
    data = self._read_test_data('jazzer_js_typescript.txt')
    expected_type = 'Uncaught exception'
    expected_state = 'exploreMe\nfuzz\n'
    expected_address = ''
    expected_stacktrace = data
    expected_security_flag = False
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_symbolized_trusty_stacktrace(self):
    data = self._read_test_data('trusty_symbolized_kernel_stacktrace.txt')
    expected_type = 'Trusted app crash'
    expected_address = ''
    expected_state = 'fe_invert\nDiceSign\nDiceCoseSignAndEncodeSign1\n'
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag)

  def test_crash_signal_and_timeout_stacktrace(self):
    """Test prioritization of Timeout crash_type"""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    data = self._read_test_data('unknown_crash_and_timeout.txt')
    expected_type = 'Timeout'
    expected_address = ''
    expected_state = (
        'android::automotive::computepipe::graph::'
        'StreamSetObserver::~StreamSetObserver\n'
        'android::automotive::computepipe::graph::'
        'StreamSetObserver::~StreamSetObserver\n'
        'std::__1::default_delete<android::automotive::computepipe::graph::'
        'StreamSetObser\n')
    expected_stacktrace = data
    expected_security_flag = False
    expected_categories = {'Fuzzer-exit'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_fuzzer_exit_crash_category(self):
    """Test Fuzzer-exit crash category"""
    data = self._read_test_data('fuzzer_exit_tag_mismatch.txt')
    expected_type = 'Tag-mismatch\nREAD 1'
    expected_address = '0x005a5f652fff'
    expected_state = ('long FuzzedDataProvider::ConsumeIntegralInRange<long>\n'
                      'long FuzzedDataProvider::ConsumeIntegral<long>\n'
                      'android::FuzzEventHub::getEvents\n')
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Fuzzer-exit', 'Fuzzer-crash-state'}

    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_missing_libfuzzer_stacktrace(self):
    """Test missing libfuzzer stacktrace crash category"""
    data = self._read_test_data('missing_libfuzzer_stacktrace.txt')
    expected_type = 'UNKNOWN'
    expected_address = '0x72ffbea193'
    expected_state = (
        'std::__1::vector<std::__1::basic_string<char, std::__1::char_traits<char>, std::\n'
        'void std::__1::vector<std::__1::basic_string<char, std::__1::char_traits<char>, \n'
        'android::C2PlatformComponentStore::C2PlatformComponentStore\n')
    expected_stacktrace = data
    expected_security_flag = True
    expected_categories = {'Missing-libfuzzer-stacktrace'}
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, expected_stacktrace,
                                  expected_security_flag, expected_categories)

  def test_miracle_ptr_protected(self):
    """Test for a MiraclePtr protected crash."""
    data = self._read_test_data("miracle_ptr_protected.txt")
    expected_type = "Heap-use-after-free\nREAD 8"
    expected_address = "0x60f00003b280"
    expected_state = "function_a\nfunction_b\nfunction_c\n"
    expected_stacktrace = data
    expected_security_flag = False

    self._validate_get_crash_data(
        data,
        expected_type,
        expected_address,
        expected_state,
        expected_stacktrace,
        expected_security_flag,
    )

  def test_miracle_ptr_not_protected(self):
    """Test for a MiraclePtr not protected crash."""
    data = self._read_test_data("miracle_ptr_not_protected.txt")
    expected_type = "Heap-use-after-free\nREAD 8"
    expected_address = "0x60f00003b280"
    expected_state = "function_a\nfunction_b\nfunction_c\n"
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(
        data,
        expected_type,
        expected_address,
        expected_state,
        expected_stacktrace,
        expected_security_flag,
    )

  def test_miracle_ptr_manual_analysis_required(self):
    """Test for a MiraclePtr crash that requires manual analysis."""
    data = self._read_test_data("miracle_ptr_manual_analysis_required.txt")
    expected_type = "Heap-use-after-free\nREAD 8"
    expected_address = "0x60f00003b280"
    expected_state = "function_a\nfunction_b\nfunction_c\n"
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(
        data,
        expected_type,
        expected_address,
        expected_state,
        expected_stacktrace,
        expected_security_flag,
    )

  def test_miracle_ptr_status_missing(self):
    """Test for a crash where MiraclePtr status is missing."""
    data = self._read_test_data("miracle_ptr_status_missing.txt")
    expected_type = "Heap-use-after-free\nREAD 8"
    expected_address = "0x60f00003b280"
    expected_state = "function_a\nfunction_b\nfunction_c\n"
    expected_stacktrace = data
    expected_security_flag = True

    self._validate_get_crash_data(
        data,
        expected_type,
        expected_address,
        expected_state,
        expected_stacktrace,
        expected_security_flag,
    )

  def test_check_failure_chrome_win_module_prefix_and_hex_offset(self):
    """Tests Windows CHECK stacktraces with module! prefixes and hex offsets."""
    data = self._read_test_data('check_failure_chrome_win_module_prefix.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('spec == recanonicalized.spec() in gurl_fuzzer.cc\n'
                      'CheckIdempotency\n'
                      'gurl_fuzzer.cc\n')
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, data, False)

    parsed = StackParser().parse(data)
    expected_frames = [
        (
            'gurl_fuzzer',
            'base::debug::CollectStackTrace',
            0x7ff7c1e03790,
            0x40,
            r'C:\b\s\w\ir\cache\builder\src\base\debug\stack_trace_win.cc',
            '395',
        ),
        (
            'gurl_fuzzer',
            'base::debug::StackTrace::StackTrace',
            0x7ff7c1cc3a3e,
            0x14e,
            r'C:\b\s\w\ir\cache\builder\src\base\debug\stack_trace.cc',
            '276',
        ),
        (
            'gurl_fuzzer',
            'logging::LogMessage::Flush',
            0x7ff7c1c53a68,
            0x868,
            r'C:\b\s\w\ir\cache\builder\src\base\logging.cc',
            '714',
        ),
        (
            'gurl_fuzzer',
            'logging::LogMessage::~LogMessage',
            0x7ff7c1c5306f,
            0x3f,
            r'C:\b\s\w\ir\cache\builder\src\base\logging.cc',
            '704',
        ),
        (
            'gurl_fuzzer',
            "logging::`anonymous namespace'::CheckLogMessage::~CheckLogMessage",
            0x7ff7c1c66954,
            0xd4,
            r'C:\b\s\w\ir\cache\builder\src\base\check.cc',
            '205',
        ),
        (
            'gurl_fuzzer',
            'logging::NotReachedNoreturnError::~NotReachedNoreturnError',
            0x7ff7c1c6621b,
            0xb,
            r'C:\b\s\w\ir\cache\builder\src\base\check.cc',
            '378',
        ),
        (
            'gurl_fuzzer',
            'CheckIdempotency',
            0x7ff7c1a81530,
            0x530,
            r'C:\b\s\w\ir\cache\builder\src\url\gurl_fuzzer.cc',
            '32',
        ),
        (
            'gurl_fuzzer',
            'LLVMFuzzerTestOneInput',
            0x7ff7c1a8223e,
            0x42e,
            r'C:\b\s\w\ir\cache\builder\src\url\gurl_fuzzer.cc',
            '48',
        ),
        (
            'gurl_fuzzer',
            'fuzzer::Fuzzer::ExecuteCallback',
            0x7ff7c1ad0a86,
            0x386,
            r'C:\b\s\w\ir\cache\builder\src\third_party\libFuzzer\src\FuzzerLoop.cpp',
            '622',
        ),
        (
            'gurl_fuzzer',
            'fuzzer::Fuzzer::CrashResistantMergeInternalStep',
            0x7ff7c1ae4a0b,
            0xa0b,
            r'C:\b\s\w\ir\cache\builder\src\third_party\libFuzzer\src\FuzzerMerge.cpp',
            '239',
        ),
        (
            'gurl_fuzzer',
            'fuzzer::FuzzerDriver',
            0x7ff7c1aa7793,
            0x35b3,
            r'C:\b\s\w\ir\cache\builder\src\third_party\libFuzzer\src\FuzzerDriver.cpp',
            '898',
        ),
        (
            'gurl_fuzzer',
            'main',
            0x7ff7c1a8525e,
            0xde,
            r'C:\b\s\w\ir\cache\builder\src\third_party\libFuzzer\src\FuzzerMain.cpp',
            '20',
        ),
        (
            'gurl_fuzzer',
            '__scrt_common_main_seh',
            0x7ff7c1e73a3f,
            0x10f,
            r'D:\a\_work\1\s\src\vctools\crt\vcstartup\src\startup\exe_common.inl',
            '288',
        ),
        (
            'KERNEL32',
            'BaseThreadInitThunk',
            0x7ffa9ee3dd37,
            0x17,
            None,
            None,
        ),
        (
            'ntdll',
            'RtlUserThreadStart',
            0x7ffa9f69f2bc,
            0x2c,
            None,
            None,
        ),
    ]
    actual_frames = [(
        frame.module_name,
        frame.function_name,
        frame.function_base,
        frame.function_offset,
        frame.filename,
        frame.fileline,
    ) for frame in parsed.frames[0]]
    self.assertEqual(actual_frames, expected_frames)

  def test_check_failure_chrome_win_no_symbol_and_asan_thread_fallback(self):
    """Tests Win2016 (No symbol) skipping and prefixed _asan_ filtering.

    On older Windows hosts (e.g. Win2016), dbghelp.dll prints (No symbol) for
    the fuzzer binary but still symbolizes DLL frames such as
    clang_rt.asan_dynamic-x86_64!_asan_wrap_CreateThread. Without stripping the
    module! prefix before ignore checks, _asan_wrap_CreateThread bypasses
    ^_asan_ and leaks into crash_state ahead of the ASan frames below.
    """
    data = self._read_test_data(
        'check_failure_chrome_win_no_symbol_fallback.txt')
    expected_type = 'CHECK failure'
    expected_address = ''
    expected_state = ('!std::isnan(value) in indexed_db_leveldb_coding.cc\n'
                      'absl::cleanup_internal::Storage<`lambda\n'
                      'absl::Cleanup<absl::cleanup_internal::Tag,`lambda\n')
    self._validate_get_crash_data(data, expected_type, expected_address,
                                  expected_state, data, False)

  def test_chrome_win_operator_not_equal(self):
    """Tests that C++ operator!= is not split as a module! prefix."""
    data = self._read_test_data(
        'check_failure_chrome_win_operator_not_equal.txt')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_state, 'a != b in foo.cc\nFoo::operator!=\n')
    self.assertEqual(
        [(f.module_name, f.function_name) for f in parsed.frames[0]],
        [('my_fuzzer', 'Foo::operator!='), (None, 'operator!=')])

  def test_use_after_poison_not_overwritten_by_null_deref(self):
    """Earlier memory-safety crash beats a later teardown null dereference."""
    data = ('==100==ERROR: AddressSanitizer: use-after-poison on address '
            '0x621000012345 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x621000012345 thread T0\n'
            '    #0 0x1 in renderer_foo() src/renderer.cc:10:1\n'
            '    #1 0x2 in renderer_bar() src/renderer.cc:20:1\n'
            'SUMMARY: AddressSanitizer: use-after-poison\n'
            '==200==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x000000000998 (pc 0x4 bp 0x5 sp 0x6 T0)\n'
            '==200==The signal is caused by a READ memory access.\n'
            '    #0 0x4 in browser_teardown() src/browser.cc:30:1\n'
            '    #1 0x5 in browser_cleanup() src/browser.cc:40:1\n')
    self._validate_get_crash_data(data, 'Use-after-poison\nREAD 8',
                                  '0x621000012345',
                                  'renderer_foo\nrenderer_bar\n', data, True)
    parsed = StackParser().parse(data)
    self.assertEqual([f.function_name for f in parsed.frames[0]],
                     ['renderer_foo()', 'renderer_bar()'])

  def test_null_deref_overwritten_by_later_use_after_poison(self):
    """Later memory-safety crash beats an earlier null dereference."""
    data = ('==100==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x000000000998 (pc 0x4 bp 0x5 sp 0x6 T0)\n'
            '==100==The signal is caused by a READ memory access.\n'
            '    #0 0x4 in null_fn() src/a.cc:1:1\n'
            '==200==ERROR: AddressSanitizer: use-after-poison on address '
            '0x621000012345 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x621000012345 thread T0\n'
            '    #0 0x1 in poison_fn() src/b.cc:2:1\n')
    self._validate_get_crash_data(data, 'Use-after-poison\nREAD 8',
                                  '0x621000012345', 'poison_fn\n', data, True)

  def test_partial_frames_not_contaminated_and_first_wins_ties(self):
    """First crash keeps its partial stack without bleeding from later ones."""
    data = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in first_uaf() src/uaf.cc:1:1\n'
            '==2==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x000000000000 (pc 0x4 bp 0x5 sp 0x6 T0)\n'
            '    #0 0x4 in segv_one() src/s.cc:1:1\n'
            '    #1 0x5 in segv_two() src/s.cc:2:1\n'
            '==3==ERROR: AddressSanitizer: heap-buffer-overflow on address '
            '0x603000000020 at pc 0x7 bp 0x8 sp 0x9\n'
            'WRITE of size 4 at 0x603000000020 thread T0\n'
            '    #0 0x7 in second_hbo() src/hbo.cc:1:1\n'
            '    #1 0x8 in second_caller() src/hbo.cc:2:1\n')
    self._validate_get_crash_data(data, 'Heap-use-after-free\nREAD 8',
                                  '0x602000000010', 'first_uaf\n', data, True)

  def test_empty_security_crash_beats_null_deref_but_loses_tie_to_frames(self):
    """Higher tier wins even with no frames; same-tier tie prefers frames."""
    vs_null = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
               '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
               '==2==ERROR: AddressSanitizer: SEGV on unknown address '
               '0x000000000000 (pc 0x4 bp 0x5 sp 0x6 T0)\n'
               '    #0 0x4 in segv_one() src/s.cc:1:1\n')
    self._validate_get_crash_data(vs_null, 'Heap-use-after-free',
                                  '0x602000000010', 'NULL', vs_null, True)

    vs_hbo = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
              '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
              '==2==ERROR: AddressSanitizer: heap-buffer-overflow on address '
              '0x603000000020 at pc 0x7 bp 0x8 sp 0x9\n'
              'WRITE of size 4 at 0x603000000020 thread T0\n'
              '    #0 0x7 in hbo_fn() src/hbo.cc:1:1\n')
    self._validate_get_crash_data(vs_hbo, 'Heap-buffer-overflow\nWRITE 4',
                                  '0x603000000020', 'hbo_fn\n', vs_hbo, True)

  def test_security_crash_beats_later_timeout(self):
    """A later timeout cannot overwrite an earlier memory-safety crash."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    data = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n'
            '==1== ERROR: libFuzzer: timeout after 60 seconds\n'
            '    #0 0x2 in hang_fn() src/h.cc:1:1\n')
    self._validate_get_crash_data(data, 'Heap-use-after-free\nREAD 8',
                                  '0x602000000010', 'uaf_fn\n', data, True)

  def test_security_crash_beats_later_abrt_and_sanitizer_check(self):
    """Later ABRT and Sanitizer CHECK failure do not hide or contaminate UAF."""
    # Calls StackParser directly because crash_analyzer.is_security_issue still
    # scans the full log for "Sanitizer: ABRT" (tracked separately).
    data = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n'
            '==2==ERROR: AddressSanitizer: ABRT on unknown address '
            '0x000000000001 (pc 0x4 bp 0x5 sp 0x6 T0)\n'
            '    #0 0x4 in abrt_fn() src/a.cc:1:1\n'
            '==3==AddressSanitizer CHECK failed: asan.cpp:10 "ok"\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Heap-use-after-free\nREAD 8')
    self.assertEqual(parsed.crash_address, '0x602000000010')
    self.assertEqual(parsed.crash_state, 'uaf_fn\n')

  def test_sanitizer_check_not_dropped_by_later_oom_when_oom_disabled(self):
    """process_died still ignores trailing OOM when OOM detection is off."""
    data = ('==1==AddressSanitizer CHECK failed: asan.cpp:10 "ok"\n'
            '==2== ERROR: libFuzzer: out-of-memory (malloc(999999999))\n')
    parsed = StackParser(detect_ooms_and_hangs=False).parse(data)
    self.assertEqual(parsed.crash_type, 'Sanitizer CHECK failure')
    self.assertEqual(parsed.crash_state, '"ok"\n')

  def test_v8_sandbox_violation_not_overwritten_by_later_segv(self):
    """V8 sandbox violation keeps its address and frames after a later SEGV."""
    trailing_segv = ('==2==ERROR: AddressSanitizer: SEGV on unknown address '
                     '0x000000000998 (pc 0x9 bp 0xa sp 0xb T0)\n'
                     '    #0 0x9 in teardown() src/t.cc:1:1\n')

    banner_after = (
        '==1==ERROR: AddressSanitizer: global-buffer-overflow on address '
        '0x5765f349d5e8 at pc 0x1 bp 0x2 sp 0x3\n'
        'READ of size 8 at 0x5765f349d5e8 thread T0\n'
        '    #0 0x1 in v8_gbo() src/v8.cc:1:1\n'
        '## V8 sandbox violation detected!\n' + trailing_segv)
    parsed_after = StackParser().parse(banner_after)
    self.assertEqual(parsed_after.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_after.crash_address, '0x5765f349d5e8')
    self.assertEqual(parsed_after.crash_state, 'v8_gbo\n')

    banner_before = ('## V8 sandbox violation detected!\n'
                     '==1==ERROR: AddressSanitizer: SEGV on unknown address '
                     '0x414141414141 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
                     '    #0 0x1 in v8_segv() src/v8.cc:2:1\n' + trailing_segv)
    parsed_before = StackParser().parse(banner_before)
    self.assertEqual(parsed_before.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_before.crash_address, '0x414141414141')
    self.assertEqual(parsed_before.crash_state, 'v8_segv\n')

    banner_before_asan = (
        '## V8 sandbox violation detected!\n'
        '==1==ERROR: AddressSanitizer: use-after-poison on address '
        '0x621000012345 at pc 0x1 bp 0x2 sp 0x3\n'
        'READ of size 8 at 0x621000012345 thread T0\n'
        '    #0 0x1 in v8_uap() src/v8.cc:3:1\n' + trailing_segv)
    parsed_before_asan = StackParser().parse(banner_before_asan)
    self.assertEqual(parsed_before_asan.crash_type,
                     'V8 sandbox violation\nREAD 8')
    self.assertEqual(parsed_before_asan.crash_address, '0x621000012345')
    self.assertEqual(parsed_before_asan.crash_state, 'v8_uap\n')

    banner_before_unknown = (
        '## V8 sandbox violation detected!\n'
        '==1==ERROR: AddressSanitizer: unknown-crash on address '
        '0x621000012345 at pc 0x1 bp 0x2 sp 0x3\n'
        'READ of size 1 at 0x621000012345 thread T0\n'
        '    #0 0x1 in v8_unknown() src/v8.cc:4:1\n')
    parsed_before_unknown = StackParser().parse(banner_before_unknown)
    self.assertEqual(parsed_before_unknown.crash_type,
                     'V8 sandbox violation\nREAD 1')
    self.assertEqual(parsed_before_unknown.crash_address, '0x621000012345')
    self.assertEqual(parsed_before_unknown.crash_state, 'v8_unknown\n')

    banner_only = StackParser().parse('## V8 sandbox violation detected!\n')
    self.assertEqual(banner_only.crash_type, 'V8 sandbox violation')

  def test_v8_sandbox_banner_relabels_higher_ranked_segv(self):
    """A banner in the log relabels the winning V8 SEGV, not an earlier crash."""
    for earlier in (
        '[1:1:0101/000000:FATAL:foo.cc(10)] Check failed: ok.\n'
        '    #0 0x1 in check_fn() src/foo.cc:10:1\n',
        '==1==ERROR: AddressSanitizer: SEGV on unknown address '
        '0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
        '    #0 0x1 in null_fn() src/n.cc:1:1\n',
    ):
      data = (
          earlier + '## V8 sandbox violation detected!\n'
          '==2==ERROR: AddressSanitizer: SEGV on unknown address '
          '0x414141414141 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
          '    #0 0x2 in v8_fn() src/v8.cc:1:1\n')
      parsed = StackParser().parse(data)
      self.assertEqual(parsed.crash_type, 'V8 sandbox violation')
      self.assertEqual(parsed.crash_address, '0x414141414141')
      self.assertEqual(parsed.crash_state, 'v8_fn\n')

  def test_oom_refines_active_candidate_in_place(self):
    """OOM markers refine TRAP and access-violation candidates in place."""
    os.environ['REPORT_OOMS_AND_HANGS'] = 'True'
    for sanitizer in ('UndefinedBehaviorSanitizer', 'AddressSanitizer'):
      trap_oom = (
          f'==1==ERROR: {sanitizer}: TRAP on unknown address '
          '0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
          '    #0 0x1 in partition_alloc::internal::OnNoMemoryInternal(unsigned'
          ' long) base/oom.cc:86:3\n'
          '    #1 0x2 in caller() src/c.cc:10:1\n')
      self._validate_get_crash_data(
          trap_oom, 'Out-of-memory', '',
          'partition_alloc::internal::OnNoMemoryInternal\ncaller\n', trap_oom,
          False)

    os.environ['FUZZ_TARGET'] = 'my_fuzzer'
    win_asan_oom = (
        '==1==ERROR: AddressSanitizer: access-violation on unknown address '
        '0x042640806000 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
        '==1==The signal is caused by a WRITE memory access.\n'
        '==1==FATAL: AddressSanitizer: internal allocator is out of memory '
        'trying to allocate 0x70 bytes\n')
    self._validate_get_crash_data(win_asan_oom, 'Out-of-memory', '',
                                  'my_fuzzer\n', win_asan_oom, False)

    timeout_then_oom = (
        '==1== ERROR: libFuzzer: timeout after 33 seconds\n'
        '==1==FATAL: AddressSanitizer: internal allocator is out of memory '
        'trying to allocate 0x70 bytes\n')
    self._validate_get_crash_data(timeout_then_oom, 'Timeout', '',
                                  'my_fuzzer\n', timeout_then_oom, False)

  def test_dcheck_beaten_by_later_heap_use_after_free(self):
    """Concrete memory corruption outranks an earlier DCHECK failure."""
    data = ('# Fatal error in ../../src/foo.cc, line 10\n'
            '# Debug check failed: x > 0.\n'
            '==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Heap-use-after-free\nREAD 8')
    self.assertEqual(parsed.crash_state, 'uaf_fn\n')

  def test_check_failure_vs_null_and_wild_segv(self):
    """Framed CHECK keeps first-wins over null deref; wild SEGV beats CHECK."""
    check_block = ('[1:1:0101/000000:FATAL:foo.cc(10)] Check failed: ok.\n'
                   '    #0 0x1 in check_fn() src/foo.cc:10:1\n')
    null_block = ('==2==ERROR: AddressSanitizer: SEGV on unknown address '
                  '0x000000000010 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
                  '    #0 0x2 in null_fn() src/n.cc:1:1\n')
    wild_block = ('==2==ERROR: AddressSanitizer: SEGV on unknown address '
                  '0x414141414141 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
                  '==2==The signal is caused by a READ memory access.\n'
                  '    #0 0x2 in wild_fn() src/w.cc:1:1\n')

    parsed_null = StackParser().parse(check_block + null_block)
    self.assertEqual(parsed_null.crash_type, 'CHECK failure')
    self.assertEqual(parsed_null.crash_state, 'ok in foo.cc\ncheck_fn\n')

    parsed_wild = StackParser().parse(check_block + wild_block)
    self.assertEqual(parsed_wild.crash_type, 'UNKNOWN READ')
    self.assertEqual(parsed_wild.crash_address, '0x414141414141')
    self.assertEqual(parsed_wild.crash_state, 'wild_fn\n')

  def test_assert_beats_null_deref_without_stealing_frames(self):
    """Unrelated null-deref SEGV after ASSERT does not attach to ASSERT."""
    data = ('ASSERTION FAILED: x > 0\n'
            '==2==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x000000000998 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
            '    #0 0x2 in unrelated_fn() src/u.cc:1:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'ASSERT')
    self.assertEqual(parsed.crash_state, 'x > 0\n')

  def test_android_null_fatal_signal_does_not_hide_mte_or_wild_segv(self):
    """An earlier Android null Fatal signal hides neither MTE nor wild SEGV."""
    null_line = (
        'Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 '
        'in tid 1 (proc_a), pid 1 (proc_a)\n')
    mte = (
        null_line + 'Fatal signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
        'fault addr 0x7df3228300 in tid 2 (proc_b), pid 2 (proc_b)\n'
        'signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
        'fault addr 0x0000007df3228300 (read)\n')
    parsed_mte = StackParser().parse(mte)
    self.assertEqual(parsed_mte.crash_type, 'Tag-mismatch (read)')
    self.assertEqual(parsed_mte.crash_address, '0x007df3228300')

    wild = (
        null_line + 'Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), '
        'fault addr 0x41414141 in tid 2 (proc_b), pid 2 (proc_b)\n')
    parsed_wild = StackParser().parse(wild)
    self.assertEqual(parsed_wild.crash_type, 'UNKNOWN')
    self.assertEqual(parsed_wild.crash_address, '0x41414141')
    self.assertEqual(parsed_wild.crash_state, 'Proc_b\n')

  def test_same_line_sanitizer_and_android_abort_precedence(self):
    """MSan/TSan signals and Android abort assertions preserve precedence."""
    msan_segv = ('==1==ERROR: MemorySanitizer: SEGV on unknown address '
                 '0x000000000998 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
                 '==1==The signal is caused by a READ memory access.\n'
                 '    #0 0x1 in msan_fn() src/m.cc:1:1\n')
    self._validate_get_crash_data(msan_segv, 'Null-dereference READ',
                                  '0x000000000998', 'msan_fn\n', msan_segv,
                                  False)

    tsan_segv = msan_segv.replace('MemorySanitizer', 'ThreadSanitizer')
    self._validate_get_crash_data(tsan_segv, 'Null-dereference READ',
                                  '0x000000000998', 'msan_fn\n', tsan_segv,
                                  False)

    msan_so = ('==1==ERROR: MemorySanitizer: stack-overflow on address '
               '0x7fff12345678 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
               '    #0 0x1 in recurse() src/r.cc:1:1\n')
    self._validate_get_crash_data(msan_so, 'Stack-overflow', '0x7fff12345678',
                                  'recurse\n', msan_so, False)

    abort_assert = (
        'Abort message: frameworks/av/foo.cpp:42: assertion x > 0 failed\n')
    self._validate_get_crash_data(abort_assert, 'CHECK failure', '',
                                  'assertion x > 0 failed in foo.cpp\n',
                                  abort_assert, False)

  def test_oom_frame_line_still_parses_stack_frame(self):
    """Frame lines matching OUT_OF_MEMORY_REGEX remain in the crash state."""
    data = (
        '==1==ERROR: AddressSanitizer: SEGV on unknown address '
        '0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
        '    #0 0x1 in base::(anonymous namespace)::OnNoMemory() src/m.cc:1:1\n'
        '    #1 0x2 in caller() src/c.cc:2:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Out-of-memory')
    self.assertEqual(parsed.crash_state, 'base::OnNoMemory\ncaller\n')

    check_with_frame = (
        '[1:1:0101/000000:FATAL:foo.cc(10)] Check failed: ok.\n'
        '    #0 0x1 in helper() src/h.cc:1:1\n'
        '    #1 0x2 in base::(anonymous namespace)::OnNoMemory() src/m.cc:1:1\n'
        '    #2 0x3 in caller() src/c.cc:2:1\n')
    parsed_check = StackParser().parse(check_with_frame)
    self.assertEqual(parsed_check.crash_type, 'Out-of-memory')
    self.assertEqual(parsed_check.crash_state, 'base::OnNoMemory\ncaller\n')

  def test_get_rank_respects_candidate_trace_markers(self):
    """get_rank delegates null-PC, gsignal, and MiraclePtr checks to slice."""
    parser = StackParser()
    non_sec = parser.get_rank('CHECK failure')
    generic_sec = parser.get_rank('UNKNOWN READ', '0x414141414141')
    self.assertEqual(parser.get_rank('Abort'), non_sec)
    self.assertEqual(parser.get_rank('V8 API error'), non_sec)
    self.assertGreater(parser.get_rank('SIGTRAP'), parser.get_rank('Timeout'))
    self.assertEqual(parser.get_rank('SIGSEGV', ''), generic_sec)
    self.assertEqual(parser.get_rank('SIGSEGV', '0x0'), generic_sec)
    self.assertEqual(
        parser.get_rank('UNKNOWN', '0x414141414141',
                        '    #0 0x1 in gsignal raise.c:56'), non_sec)
    self.assertEqual(
        parser.get_rank('Segv on unknown address', '',
                        'MiraclePtr Status: PROTECTED'), non_sec)
    self.assertEqual(
        parser.get_rank('Segv on unknown address', '',
                        '    #0 0x1 in gsignal raise.c:56'), non_sec)
    self.assertEqual(
        parser.get_rank('UNKNOWN', '0x000000000000', 'pc 0x000000000000 '),
        generic_sec)
    self.assertGreater(
        parser.get_rank('Abort', '', 'FuzzerSecurityIssueHigh'), non_sec)

  def test_v8_api_error_gpu_and_wild_segv_beaten_by_later_uaf(self):
    """Earlier V8 API error, GPU failure, or wild SEGV yields to a later UAF."""
    uaf = ('==2==ERROR: AddressSanitizer: heap-use-after-free on address '
           '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
           'READ of size 8 at 0x602000000010 thread T0\n'
           '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n')
    v8_err = ('[1:1:0101/000000:FATAL:v8.cc(10)] '
              'V8 error: Empty MaybeLocal. (v8::ToLocalChecked).\n'
              '    #0 0x2 in api_fn() src/api.cc:2:1\n')
    bp = ('==1==ERROR: AddressSanitizer: breakpoint on unknown address '
          '0x7fff00000001 (pc 0x3 bp 0x4 sp 0x5 T0)\n')
    gpu = ('[1:1:0101/000000:ERROR:gpu_process_host.cc(1)] '
           'GPU process exited unexpectedly: exit_code=-1\n'
           '    #0 0x2 in gpu_fn() src/gpu.cc:1:1\n')
    wild = ('==1==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x414141414141 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
            '    #0 0x2 in wild_fn() src/w.cc:1:1\n')
    for earlier in (v8_err, v8_err + bp, gpu, wild):
      parsed = StackParser().parse(earlier + uaf)
      self.assertEqual(parsed.crash_type, 'Heap-use-after-free\nREAD 8')
      self.assertEqual(parsed.crash_state, 'uaf_fn\n')

  def test_null_pc_ill_beats_later_timeout(self):
    """A null-PC ILL retains security rank over a later timeout."""
    data = ('==1==ERROR: AddressSanitizer: ILL on unknown address '
            '0x000000000000 (pc 0x000000000000 bp 0x2 sp 0x3 T0)\n'
            '    #0 0x1 in call_null() src/a.cc:1:1\n'
            '==1== ERROR: libFuzzer: timeout after 60 seconds\n'
            '    #0 0x2 in hang_fn() src/h.cc:1:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Ill')
    self.assertEqual(parsed.crash_state, 'call_null\n')

  def test_v8_sandbox_banner_resolution(self):
    """A V8 sandbox banner relabels the winning candidate before finalization."""
    banner_before_fatal = ('## V8 sandbox violation detected!\n'
                           '# Fatal error in ../../src/foo.cc, line 10\n'
                           '# Check failed: x > 0.\n'
                           '    #0 0x1 in v8_fn() src/foo.cc:10:1\n')
    self._validate_get_crash_data(banner_before_fatal, 'V8 sandbox violation',
                                  '', 'x > 0 in foo.cc\nv8_fn\n',
                                  banner_before_fatal, True)

    banner_before_assert = (
        '## V8 sandbox violation detected!\n'
        'ASSERTION FAILED: x > 0\n'
        '==1==ERROR: AddressSanitizer: SEGV on unknown address '
        '0x0000bbadbeef (pc 0x1 bp 0x2 sp 0x3 T0)\n'
        '    #0 0x1 in check_caller() src/foo.cc:10:1\n')
    parsed_assert = StackParser().parse(banner_before_assert)
    self.assertEqual(parsed_assert.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_assert.crash_state, 'x > 0\ncheck_caller\n')

    for intervening in (
        '==1== ERROR: libFuzzer: deadly signal\n',
        '[1:1:0101/000000:ERROR:gpu_process_host.cc(1)] '
        'GPU process exited unexpectedly: exit_code=-1\n',
    ):
      data = ('## V8 sandbox violation detected!\n' + intervening +
              '==1==ERROR: AddressSanitizer: SEGV on unknown address '
              '0x414141414141 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
              '    #0 0x2 in v8_fn() src/v8.cc:1:1\n')
      parsed = StackParser().parse(data)
      self.assertEqual(parsed.crash_type, 'V8 sandbox violation')
      self.assertEqual(parsed.crash_address, '0x414141414141')
      self.assertEqual(parsed.crash_state, 'v8_fn\n')

    preamble_marker = ('FuzzerSecurityIssueHigh\n'
                       '## V8 sandbox violation detected!\n'
                       '# Fatal error in foo.cc, line 10\n'
                       '==1==ERROR: AddressSanitizer: SEGV on unknown address '
                       '0x414141414141 (pc 0x1 bp 0x2 sp 0x3 T0)\n'
                       '    #0 0x2 in v8_fn() src/v8.cc:1:1\n')
    parsed_preamble = StackParser().parse(preamble_marker)
    self.assertEqual(parsed_preamble.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_preamble.crash_state, 'v8_fn\n')

    trailing_after_timeout = (
        '==1== ERROR: libFuzzer: timeout after 60 seconds\n'
        '    #0 0x1 in hang_fn() src/h.cc:1:1\n'
        '## V8 sandbox violation detected!\n')
    parsed_timeout = StackParser(
        fuzz_target='my_fuzzer').parse(trailing_after_timeout)
    self.assertEqual(parsed_timeout.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_timeout.crash_state, 'hang_fn\n')

    trailing_after_dcheck = ('# Fatal error in ../../src/foo.cc, line 10\n'
                             '# Debug check failed: x > 0.\n'
                             '    #0 0x1 in v8_fn() src/foo.cc:10:1\n'
                             '## V8 sandbox violation detected!\n')
    parsed_dcheck = StackParser().parse(trailing_after_dcheck)
    self.assertEqual(parsed_dcheck.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_dcheck.crash_state, 'x > 0 in foo.cc\nv8_fn\n')

    uaf_then_null_then_banner = (
        '==1==ERROR: AddressSanitizer: heap-use-after-free on address '
        '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
        'READ of size 8 at 0x602000000010 thread T0\n'
        '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n'
        '==2==ERROR: AddressSanitizer: SEGV on unknown address '
        '0x000000000000 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
        '    #0 0x2 in null_fn() src/n.cc:1:1\n'
        '## V8 sandbox violation detected!\n')
    parsed_uaf_banner = StackParser().parse(uaf_then_null_then_banner)
    self.assertEqual(parsed_uaf_banner.crash_type, 'V8 sandbox violation')
    self.assertEqual(parsed_uaf_banner.crash_address, '0x602000000010')
    self.assertEqual(parsed_uaf_banner.crash_state, 'uaf_fn\n')

  def test_android_distinct_non_segv_signals_do_not_merge(self):
    """Android SIGFPE Fatal signal is not merged with a later SIGBUS line."""
    data = ('Fatal signal 8 (SIGFPE), code -6, fault addr 0x6157 '
            'in tid 1 (proc_fpe), pid 1 (proc_fpe)\n'
            'signal 7 (SIGBUS), code 2, fault addr 0x6157\n'
            '    #0 0x1 in bus_fn() src/bus.cc:1:1\n')
    parsed = StackParser().parse(data)
    self.assertIsNone(parsed.process_name)
    self.assertEqual(parsed.crash_state, 'bus_fn\n')

  def test_preamble_gsignal_does_not_demote_first_uaf(self):
    """Stray gsignal lines before the first header stay outside its slice."""
    data = ('    #0 0x1 in gsignal raise.c:56\n'
            '==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in uaf_fn() src/uaf.cc:1:1\n'
            '==2==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x414141414141 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
            '    #0 0x2 in segv_fn() src/s.cc:1:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Heap-use-after-free\nREAD 8')
    self.assertEqual(parsed.crash_state, 'uaf_fn\n')

  def test_android_interleaved_fatal_signals_pick_tombstone(self):
    """A debuggerd MTE tombstone still wins after interleaved Fatal signals."""
    data = ('Fatal signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
            'fault addr 0x7df3228300 in tid 1 (proc_a), pid 1 (proc_a)\n'
            'Fatal signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
            'fault addr 0x7df3228400 in tid 2 (proc_b), pid 2 (proc_b)\n'
            'signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
            'fault addr 0x0000007df3228300 (read)\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Tag-mismatch (read)')
    self.assertEqual(parsed.crash_address, '0x007df3228300')

    no_suffix = ('Fatal signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
                 'fault addr 0x7df3228300 in tid 1 (proc_a), pid 1 (proc_a)\n'
                 'signal 11 (SIGSEGV), code 9 (SEGV_MTESERR), '
                 'fault addr 0x0000007df3228300\n')
    self.assertEqual(StackParser().parse(no_suffix).crash_type, 'Tag-mismatch')

  def test_fuzzer_exit_not_leaked_from_losing_candidate(self):
    """Fuzzer-exit on a lower-ranked crash does not tag the winning crash."""
    data = ('==1==ERROR: AddressSanitizer: heap-use-after-free on address '
            '0x602000000010 at pc 0x1 bp 0x2 sp 0x3\n'
            'READ of size 8 at 0x602000000010 thread T0\n'
            '    #0 0x1 in app_fn() src/app.cc:1:1\n'
            '==2==ERROR: AddressSanitizer: SEGV on unknown address '
            '0x000000000000 (pc 0x2 bp 0x3 sp 0x4 T0)\n'
            '    #0 0x2 in fuzzer::Fuzzer::CrashCallback() src/fuzzer/f.cc:1\n')
    parsed = StackParser().parse(data)
    self.assertEqual(parsed.crash_type, 'Heap-use-after-free\nREAD 8')
    self.assertNotIn('Fuzzer-exit', parsed.crash_categories)
