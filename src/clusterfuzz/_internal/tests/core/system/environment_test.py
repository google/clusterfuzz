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
"""environment tests."""
import os
import unittest

import parameterized

from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers


class EnvironmentTest(unittest.TestCase):
  """Tests for environment module."""

  def setUp(self):
    test_helpers.patch_environ(self)
    environment.reset_environment()

  def test_reset_environment(self):
    """Tests that reset_environment() works as intended."""
    variable = 'NEW_VARIABLE'
    # Check that the test's assumptions are correct.
    self.assertNotIn(variable, os.environ)
    # Test that reset_environment() works properly.
    environment.set_value(variable, 1)
    environment.reset_environment()
    self.assertNotIn(variable, os.environ)

  def test_set_bot_environment_default_variables(self):
    """Tests that set_bot_environment() sets default variables as
    intended."""
    self.assertNotIn('TEST_TIMEOUT', os.environ)
    self.assertNotIn('VERSION_PATTERN', os.environ)
    self.assertNotIn('WATCH_FOR_PROCESS_EXIT', os.environ)

    # Now test that setting default variables works properly.
    environment.set_bot_environment()
    self.assertEqual(environment.get_value('TEST_TIMEOUT'), 10)
    self.assertEqual(environment.get_value('VERSION_PATTERN'), '')
    self.assertEqual(environment.get_value('WATCH_FOR_PROCESS_EXIT'), False)

  def test_get_runtime_instance_group(self):
    """Tests that get_runtime() returns INSTANCE_GROUP when not a uworker."""
    environment.set_value('UWORKER', False)
    self.assertEqual(environment.get_runtime(),
                     environment.UtaskMainRuntime.INSTANCE_GROUP)

  def test_get_runtime_kata_container(self):
    """Tests that get_runtime() returns KATA_CONTAINER when running on k8s."""
    environment.set_value('UWORKER', True)
    environment.set_value('IS_K8S_ENV', True)
    self.assertEqual(environment.get_runtime(),
                     environment.UtaskMainRuntime.KATA_CONTAINER)

  def test_get_runtime_swarming(self):
    """Tests that get_runtime() returns SWARMING when running on swarming."""
    environment.set_value('UWORKER', True)
    environment.set_value('IS_K8S_ENV', False)
    environment.set_value('SWARMING_BOT', True)
    self.assertEqual(environment.get_runtime(),
                     environment.UtaskMainRuntime.SWARMING)

  def test_get_runtime_batch(self):
    """Tests that get_runtime() returns BATCH as fallback."""
    environment.set_value('UWORKER', True)
    environment.set_value('IS_K8S_ENV', False)
    environment.set_value('SWARMING_BOT', False)
    self.assertEqual(environment.get_runtime(),
                     environment.UtaskMainRuntime.BATCH)

  def test_get_int(self):
    """Tests that get_int() returns ints/defaults and rejects non-ints."""
    self.assertIsNone(environment.get_int('UNSET_INT'))
    self.assertEqual(environment.get_int('UNSET_INT', 5), 5)

    os.environ['INT_VAR'] = 'None'
    self.assertEqual(environment.get_int('INT_VAR', 5), 5)

    for raw, expected in (('0', 0), ('25', 25), ('-5', -5)):
      os.environ['INT_VAR'] = raw
      self.assertEqual(environment.get_int('INT_VAR', 5), expected)

    for bad_value in ('', '25s', '25.5', 'True', 'False'):
      with self.subTest(bad_value=bad_value):
        os.environ['INT_VAR'] = bad_value
        with self.assertRaises(ValueError):
          environment.get_int('INT_VAR', 5)


class GetExecutableFileNameTest(unittest.TestCase):
  """Tests for get_executable_filename."""

  EXECUTABLE = 'fuzzer_executable'

  def setUp(self):
    test_helpers.patch(self,
                       ['clusterfuzz._internal.system.environment.platform'])

  @parameterized.parameterized.expand(['MAC', 'LINUX'])
  def test_non_windows(self, platform):
    """Tests that it behaves as intended on platforms that aren't Windows."""
    self.mock.platform.return_value = platform
    self.assertEqual(self.EXECUTABLE,
                     environment.get_executable_filename(self.EXECUTABLE))

  def test_windows(self):
    """Tests that it behaves as intended on Windows."""
    self.mock.platform.return_value = 'WINDOWS'
    executable_with_extension = self.EXECUTABLE + '.exe'
    # Test that it adds an extension if needed.
    self.assertEqual(executable_with_extension,
                     environment.get_executable_filename(self.EXECUTABLE))

    # Now test that it doesn't add an extension when not needed.
    self.assertEqual(
        executable_with_extension,
        environment.get_executable_filename(executable_with_extension))


class ParseMemoryToolOptionsTest(unittest.TestCase):
  """Tests for _parse_memory_tool_options."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.warning',
        'clusterfuzz._internal.metrics.logs.error'
    ])

    self.windows_expected = {
        'redzone':
            64,
        'strict_string_check':
            1,
        'print_suppressions':
            0,
        'strict_memcmp':
            1,
        'allow_user_segv_handler':
            0,
        'handle_sigfpe':
            1,
        'handle_sigbus':
            1,
        'detect_stack_use_after_return':
            0,
        'alloc_dealloc_mismatch':
            0,
        'print_scariness':
            1,
        'allocator_may_return_null':
            1,
        'quarantine_size_mb':
            256,
        'detect_odr_violation':
            0,
        'external_symbolizer_path':
            r'"c:\clusterfuzz\resources\platform\windows\llvm-symbolizer.exe"',
        'handle_sigill':
            1,
        'allocator_release_to_os_interval_ms':
            500,
        'use_sigaltstack':
            1,
        'fast_unwind_on_fatal':
            1,
        'detect_leaks':
            0,
        'handle_segv':
            1,
        'handle_abort':
            1,
        'check_malloc_usable_size':
            0,
        'detect_container_overflow':
            0,
        'symbolize':
            1,
        'print_summary':
            1
    }

    self.windows_options_str = (
        'redzone=64:print_summary=1:external_symbolizer_path='
        r'"c:\clusterfuzz\resources\platform\windows\llvm-symbolizer.exe"'
        ':handle_sigill=1:strict_string_check=1:allocator_release_to_os_interva'
        'l_ms=500:print_suppressions=0:strict_memcmp=1:allow_user_segv_handler='
        '0:use_sigaltstack=1:handle_sigfpe=1:handle_sigbus=1:detect_stack_use_a'
        'fter_return=0:alloc_dealloc_mismatch=0:detect_leaks=0:print_scariness='
        '1:allocator_may_return_null=1:handle_abort=1:check_malloc_usable_size='
        '0:detect_container_overflow=0:quarantine_size_mb=256:detect_odr_violat'
        'ion=0:symbolize=1:handle_segv=1:fast_unwind_on_fatal=1')

  def _helper(self, options_str, expected):
    """Helper function to parse |options_str| and assert parsing was successful
    had |expected| result."""
    parsed_options = environment._parse_memory_tool_options(options_str)  # pylint: disable=protected-access
    self.assertEqual(expected, parsed_options)
    self.assertEqual(0, self.mock.error.call_count)
    self.assertEqual(0, self.mock.warning.call_count)

  def test_non_windows(self):
    """Test that a non-Windows options string is parsed correctly."""
    options_str = (
        'redzone=64:strict_string_check=1:print_suppressions=0:strict_memcmp=1:'
        'allow_user_segv_handler=0:allocator_may_return_null=1:handle_sigfpe=1:'
        'handle_sigbus=1:detect_stack_use_after_return=1:alloc_dealloc_mismatch'
        '=0:print_scariness=1:max_uar_stack_size_log=16:quarantine_size_mb=256:'
        'detect_odr_violation=0:handle_sigill=1:allocator_release_to_os_interva'
        'l_ms=500:use_sigaltstack=1:fast_unwind_on_fatal=1:detect_leaks=1:print'
        '_summary=1:handle_abort=1:check_malloc_usable_size=0:detect_container'
        '_overflow=1:symbolize=0:handle_segv=1')

    expected = {
        'redzone': 64,
        'strict_string_check': 1,
        'print_suppressions': 0,
        'strict_memcmp': 1,
        'allow_user_segv_handler': 0,
        'max_uar_stack_size_log': 16,
        'handle_sigfpe': 1,
        'handle_sigbus': 1,
        'detect_stack_use_after_return': 1,
        'alloc_dealloc_mismatch': 0,
        'print_scariness': 1,
        'allocator_may_return_null': 1,
        'quarantine_size_mb': 256,
        'detect_odr_violation': 0,
        'handle_sigill': 1,
        'allocator_release_to_os_interval_ms': 500,
        'use_sigaltstack': 1,
        'fast_unwind_on_fatal': 1,
        'detect_leaks': 1,
        'handle_segv': 1,
        'handle_abort': 1,
        'check_malloc_usable_size': 0,
        'detect_container_overflow': 1,
        'symbolize': 0,
        'print_summary': 1
    }
    self._helper(options_str, expected)

  def test_windows_double_quotes(self):
    """Test that a Windows options string with double quotes is parsed
    correctly."""
    self._helper(self.windows_options_str, self.windows_expected)

  def test_windows_single_quotes(self):
    """Test that a Windows options string with single quotes is parsed
    correctly."""
    self.windows_options_str = self.windows_options_str.replace('"', '\'')
    self.windows_expected['external_symbolizer_path'] = (
        self.windows_expected['external_symbolizer_path'].replace('"', '\''))
    self._helper(self.windows_options_str, self.windows_expected)


class PublicParseMemoryToolOptionsTest(unittest.TestCase):
  """Tests for parse_memory_tool_options."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_parse(self):
    """Test that an options string is parsed."""
    self.assertEqual({
        'redzone': 64,
        'marker': 'value'
    }, environment.parse_memory_tool_options('redzone=64:marker=value'))

  def test_empty(self):
    """Test that an empty options string is parsed to an empty dict."""
    self.assertEqual({}, environment.parse_memory_tool_options(''))

  def test_malformed(self):
    """Test that a malformed options string raises ValueError."""
    with self.assertRaises(ValueError):
      environment.parse_memory_tool_options('marker')

  def test_does_not_use_environment(self):
    """Test that parsing neither reads nor changes the environment."""
    os.environ['ASAN_OPTIONS'] = 'redzone=128'
    environ_before = dict(os.environ)
    self.assertEqual({
        'redzone': 64
    }, environment.parse_memory_tool_options('redzone=64'))
    self.assertEqual(environ_before, dict(os.environ))

  @parameterized.parameterized.expand([
      ('null_byte', 'a=b\x00c'),
      ('line_feed', 'a=1\nb=2'),
      ('carriage_return', 'a=1\r'),
  ])
  def test_invalid_character(self, _, options_str):
    """Test that a null byte, a carriage return or a line feed raises
    ValueError."""
    with self.assertRaises(ValueError):
      environment.parse_memory_tool_options(options_str)

  @parameterized.parameterized.expand([
      ('only_option', '=1'),
      ('second_option', 'a=1:=2'),
      ('blank_name', ' =1'),
      ('json_type_marker', '__type__=date:year=2020:month=1:day=1'),
      ('leading_underscore', '_a=1'),
      ('leading_digit', '1a=1'),
      ('space', 'a b=1'),
      ('quoted', "'a=1'"),
      ('dot', 'a.b=1'),
      ('hyphen', 'a-b=1'),
      ('padded_json_type_marker', ' __type__=date:year=2020:month=1:day=1'),
      ('padded_empty', ' \t=1'),
  ])
  def test_invalid_option_name(self, _, options_str):
    """Test that an option name that is not a plain identifier raises
    ValueError."""
    with self.assertRaises(ValueError):
      environment.parse_memory_tool_options(options_str)

  @parameterized.parameterized.expand([
      ('empty', '', {}),
      ('space', 'a=1 b=2', {
          'a': '1 b=2'
      }),
      ('comma', 'a=1,b=2', {
          'a': '1,b=2'
      }),
      ('identifiers', 'detect_leaks=0:max_uar_stack_size_log=16:A1_b=x', {
          'detect_leaks': 0,
          'max_uar_stack_size_log': 16,
          'A1_b': 'x'
      }),
      ('padded_name', 'detect_stack_use_after_return=0: fast_unwind_on_fatal=0',
       {
           'detect_stack_use_after_return': 0,
           ' fast_unwind_on_fatal': 0
       }),
      ('tab_padded_name', '\ta\t=1', {
          '\ta\t': 1
      }),
  ])
  def test_still_accepted(self, _, options_str, expected):
    """Test that strings without invalid characters, whose option names are
    plain identifiers, are still parsed."""
    self.assertEqual(expected,
                     environment.parse_memory_tool_options(options_str))


class IsMemoryToolOptionsVariableTest(unittest.TestCase):
  """Tests for is_memory_tool_options_variable."""

  @parameterized.parameterized.expand([
      ('ASAN_OPTIONS', True),
      ('HWASAN_OPTIONS', True),
      ('MSAN_OPTIONS', True),
      ('UBSAN_OPTIONS', True),
      ('NOSANITIZER_OPTIONS', True),
      ('MTE_OPTIONS', True),
      ('LSAN_OPTIONS', False),
      ('asan_options', False),
      ('ASAN_OPTIONS_', False),
      ('ASAN', False),
      ('CF_TRIAGE_MARKER', False),
      ('', False),
  ])
  def test_is_memory_tool_options_variable(self, name, expected_result):
    """Test that only memory tool options variables are accepted."""
    self.assertEqual(expected_result,
                     environment.is_memory_tool_options_variable(name))


class EvalValueTest(unittest.TestCase):
  """Tests for _eval_value."""

  @parameterized.parameterized.expand([
      # Test normal evaling.
      ('1', 1),
      ('-1.0', -1.0),
      ('"string"', 'string'),
      ("'string'", 'string'),

      # Test handling of strings that can't be evaled.
      ('1..', '1..')
  ])
  def test_eval_value(self, value_string, expected_result):
    """Test that evaluating a value string produces the expected result."""
    actual_result = environment._eval_value(value_string)  # pylint: disable=protected-access
    self.assertEqual(expected_result, actual_result)


class ResetCurrentMemoryToolOptionsTest(unittest.TestCase):
  """Tests for reset_current_memory_tool_options."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_windows_symbolizer(self):
    """Test that reset_current_memory_tool_options defaults to offline
    symbolization on Windows, and updates symbolizer path only when
    symbolize=1."""
    os.environ['JOB_NAME'] = 'windows_libfuzzer_chrome_asan'
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path'
    ])
    self.mock.platform.return_value = 'WINDOWS'
    windows_symbolizer_path = (
        r'c:\clusterfuzz\resources\platform\windows\llvm-symbolizer.exe')
    self.mock.get_llvm_symbolizer_path.return_value = windows_symbolizer_path

    # By default, Windows ASan uses offline symbolization (symbolize=0).
    environment.reset_current_memory_tool_options()
    self.assertIn('symbolize=0', os.environ['ASAN_OPTIONS'])
    self.assertNotIn('external_symbolizer_path', os.environ['ASAN_OPTIONS'])

    # When symbolize=1 is explicitly requested, external_symbolizer_path is added.
    os.environ['ADDITIONAL_ASAN_OPTIONS'] = 'symbolize=1'
    environment.reset_current_memory_tool_options()
    self.assertIn('external_symbolizer_path="%s"' % windows_symbolizer_path,
                  os.environ['ASAN_OPTIONS'])

  def test_ubsan_enabled(self):
    """Test reset_current_memory_tool_options when ubsan is enabled."""
    os.environ['JOB_NAME'] = 'libfuzzer_chrome_asan'
    os.environ['UBSAN'] = 'True'
    environment.reset_current_memory_tool_options(disable_ubsan=False)
    self.assertDictEqual({
        'halt_on_error': 1,
        'handle_abort': 1,
        'handle_segv': 1,
        'handle_sigbus': 1,
        'handle_sigfpe': 1,
        'handle_sigill': 1,
        'print_stacktrace': 1,
        'print_summary': 1,
        'print_suppressions': 0,
        'silence_unsigned_overflow': 1,
        'use_sigaltstack': 1
    }, environment.get_memory_tool_options('UBSAN_OPTIONS'))

  def test_ubsan_disabled(self):
    """Test reset_current_memory_tool_options when ubsan is disabled."""
    os.environ['JOB_NAME'] = 'libfuzzer_chrome_asan'
    os.environ['UBSAN'] = 'True'
    environment.reset_current_memory_tool_options(disable_ubsan=True)
    self.assertDictEqual({
        'halt_on_error': 0,
        'print_stacktrace': 0,
        'print_suppressions': 0
    }, environment.get_memory_tool_options('UBSAN_OPTIONS'))


class MaybeConvertToIntTest(unittest.TestCase):
  """Tests for _maybe_convert_to_int."""

  @parameterized.parameterized.expand([
      # Test int deserializing.
      ('1', 1),
      ('-9', -9),

      # Test that other types are not deserialized
      ('C:\\path.exe', 'C:\\path.exe'),
      ('1.0', '1.0'),
      ('True', 'True'),
      ('true', 'true'),
  ])
  def test_maybe_convert_to_int(self, literal_value, expected_result):
    """Test calling _maybe_convert_to_int on a string produces the expected
    result."""
    actual_result = environment._maybe_convert_to_int(literal_value)  # pylint: disable=protected-access
    self.assertEqual(expected_result, actual_result)


class GetMemoryToolOptionsTest(unittest.TestCase):
  """Tests for get_memory_tool_options."""

  def test_doesnt_mutate_options(self):
    """Test that calling get_memory_tool_options followed by
    set_memory_tool_options does not mutate sanitizer options unless we
    do so explicitly."""
    # Make environment module use the Windows symbolizer, since its path is
    # hard to get right.
    test_helpers.patch_environ(self)
    os.environ['JOB_NAME'] = 'windows_libfuzzer_chrome_asan'
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.system.environment.get_llvm_symbolizer_path'
    ])
    self.mock.platform.return_value = 'WINDOWS'
    windows_symbolizer_path = (
        r'c:\clusterfuzz\resources\platform\windows\llvm-symbolizer.exe')

    self.mock.get_llvm_symbolizer_path.return_value = windows_symbolizer_path
    environment.reset_current_memory_tool_options()
    memory_tool_var = 'ASAN_OPTIONS'
    first_asan_options_dict = environment.get_memory_tool_options(
        memory_tool_var)
    environment.set_memory_tool_options(memory_tool_var,
                                        first_asan_options_dict)
    second_asan_options_dict = environment.get_memory_tool_options(
        memory_tool_var)
    self.assertDictEqual(first_asan_options_dict, second_asan_options_dict)


class AppEngineNoopTest(unittest.TestCase):
  """Tests for appengine_noop."""

  def setUp(self):
    test_helpers.patch(
        self,
        ['clusterfuzz._internal.system.environment.is_running_on_app_engine'])

  def test_appengine(self):
    """Test calling function in App Engine environment."""
    self.mock.is_running_on_app_engine.return_value = True

    @environment.appengine_noop
    def test_function():
      return 10

    self.assertEqual(None, test_function())

  def test_bot(self):
    """Test calling function in bot environment."""
    self.mock.is_running_on_app_engine.return_value = False

    @environment.appengine_noop
    def test_function():
      return 10

    self.assertEqual(10, test_function())


class BotNoopTest(unittest.TestCase):
  """Tests for bot_noop."""

  def setUp(self):
    test_helpers.patch(
        self,
        ['clusterfuzz._internal.system.environment.is_running_on_app_engine'])

  def test_appengine(self):
    """Test calling function in App Engine environment."""
    self.mock.is_running_on_app_engine.return_value = True

    @environment.bot_noop
    def test_function():
      return 10

    self.assertEqual(10, test_function())

  def test_bot(self):
    """Test calling function in bot environment."""
    self.mock.is_running_on_app_engine.return_value = False

    @environment.bot_noop
    def test_function():
      return 10

    self.assertEqual(None, test_function())


class LocalNoopTest(unittest.TestCase):
  """Tests for local_noop."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_running_on_app_engine_development'
    ])

  def test_prod(self):
    """Test calling function in production environment."""
    self.mock.is_running_on_app_engine_development.return_value = False

    @environment.local_noop
    def test_function():
      return 10

    self.assertEqual(10, test_function())

  def test_local_appengine(self):
    """Test calling function in local environment."""
    self.mock.is_running_on_app_engine_development.return_value = True

    @environment.local_noop
    def test_function():
      return 10

    self.assertEqual(None, test_function())

  def test_local_bot(self):
    """Test calling function in local environment."""
    environment.set_value('LOCAL_DEVELOPMENT', True)
    environment.set_value('PY_UNITTESTS', False)
    self.mock.is_running_on_app_engine_development.return_value = False

    @environment.local_noop
    def test_function():
      return 10

    self.assertEqual(None, test_function())


class GetCpuArchTest(unittest.TestCase):
  """Tests for get_target_cpu_arch."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_android',
        'platform.machine',
        'clusterfuzz._internal.platforms.android.settings.get_target_cpu_arch',
    ])
    self.mock.is_android.return_value = False

  def test_android(self):
    """Test Android architecture delegation."""
    self.mock.is_android.return_value = True
    self.mock.get_target_cpu_arch.return_value = 'arm64_v8a'
    self.assertEqual('arm64_v8a', environment.get_target_cpu_arch())

  def test_arm64(self):
    """Test ARM64 architecture detection."""
    self.mock.machine.return_value = 'arm64'
    self.assertEqual('arm64', environment.get_target_cpu_arch())

  def test_aarch64(self):
    """Test aarch64 normalized to arm64."""
    self.mock.machine.return_value = 'aarch64'
    self.assertEqual('arm64', environment.get_target_cpu_arch())

  def test_x86_64(self):
    """Test x86_64 architecture detection."""
    self.mock.machine.return_value = 'x86_64'
    self.assertEqual('x86_64', environment.get_target_cpu_arch())

  def test_amd64(self):
    """Test amd64 normalized to x86_64."""
    self.mock.machine.return_value = 'AMD64'
    self.assertEqual('x86_64', environment.get_target_cpu_arch())


class GetDefaultToolPathTest(unittest.TestCase):
  """Tests for get_default_tool_path."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.is_android',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.system.environment.get_platform_resources_directory',
    ])
    self.mock.is_android.return_value = False
    self.mock.platform.return_value = 'MAC'
    self.mock.get_platform_resources_directory.return_value = (
        '/resources/platform/mac')

  def test_desktop(self):
    """Test getting default tool path on desktop."""
    self.assertEqual('/resources/platform/mac/llvm-symbolizer',
                     environment.get_default_tool_path('llvm-symbolizer'))

  def test_mac_arm64(self):
    """Test getting default tool path on macOS ARM64."""
    self.mock.get_platform_resources_directory.return_value = (
        '/resources/platform/mac_arm64')
    self.assertEqual('/resources/platform/mac_arm64/llvm-symbolizer',
                     environment.get_default_tool_path('llvm-symbolizer'))

  def test_android(self):
    """Test getting default tool path for Android uses host linux directory."""
    self.mock.is_android.return_value = True
    self.mock.get_platform_resources_directory.return_value = (
        '/resources/platform/linux')
    self.assertEqual('/resources/platform/linux/llvm-symbolizer',
                     environment.get_default_tool_path('llvm-symbolizer'))
    self.mock.get_platform_resources_directory.assert_called_once_with('linux')


class GetPlatformResourcesDirectoryTest(unittest.TestCase):
  """Tests for get_platform_resources_directory."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.get_resources_directory',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.system.environment.get_host_cpu_arch',
    ])
    self.mock.get_resources_directory.return_value = '/resources'

  def test_mac_x86_64(self):
    """Test macOS x86_64 platform resources directory."""
    self.mock.platform.return_value = 'MAC'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/mac',
                     environment.get_platform_resources_directory())

  def test_mac_arm64(self):
    """Test macOS ARM64 platform resources directory."""
    self.mock.platform.return_value = 'MAC'
    self.mock.get_host_cpu_arch.return_value = 'arm64'
    self.assertEqual('/resources/platform/mac_arm64',
                     environment.get_platform_resources_directory())

  def test_linux(self):
    """Test Linux x86_64 platform resources directory."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/linux',
                     environment.get_platform_resources_directory())

  def test_android(self):
    """Test Android platform resources directory ignores arm64 subdir."""
    self.mock.platform.return_value = 'ANDROID'
    self.mock.get_host_cpu_arch.return_value = 'arm64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory())

  def test_android_x86_64(self):
    """Test Android platform resources directory ignores x86_64 subdir."""
    self.mock.platform.return_value = 'ANDROID'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory())

  def test_android_emulator(self):
    """Test Android platform resources directory ignores x86_64 subdir.
    Tests `ANDROID_EMULATOR` platform check on the function how Platform is
    mocked `test_get_spec_from_config_for_android_emulator`.
    """
    self.mock.platform.return_value = 'ANDROID_EMULATOR'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory())

  def test_android_auto(self):
    """Test Android platform resources directory ignores x86_64 subdir."""
    self.mock.platform.return_value = 'ANDROID_AUTO'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory())

  def test_platform_override_mac(self):
    """Test platform_override with mac on x86_64."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/mac',
                     environment.get_platform_resources_directory('mac'))

  def test_platform_override_mac_arm64(self):
    """Test platform_override with mac on arm64."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_host_cpu_arch.return_value = 'arm64'
    self.assertEqual('/resources/platform/mac_arm64',
                     environment.get_platform_resources_directory('mac'))

  def test_platform_override_android(self):
    """Test platform_override with android."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_host_cpu_arch.return_value = 'arm64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory('android'))

  def test_platform_override_android_x86_64(self):
    """Test platform_override with android x86_64."""
    self.mock.platform.return_value = 'LINUX'
    self.mock.get_host_cpu_arch.return_value = 'x86_64'
    self.assertEqual('/resources/platform/android',
                     environment.get_platform_resources_directory('android'))


class GetLlvmSymbolizerPathTest(unittest.TestCase):
  """Tests for get_llvm_symbolizer_path."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.warning',
        'clusterfuzz._internal.system.environment.get_default_tool_path',
        'os.chmod',
        'os.path.exists',
        'subprocess.call',
    ])
    os.environ['LLVM_SYMBOLIZER_PATH'] = '/build/llvm-symbolizer'
    self.mock.get_default_tool_path.return_value = '/default/llvm-symbolizer'
    self.mock.exists.return_value = True

  def test_build_symbolizer_works(self):
    """Test that a working packaged llvm-symbolizer is used."""
    self.mock.call.return_value = 0
    self.assertEqual('/build/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())

  def test_packaged_symbolizer_fails(self):
    """Test fallback to the default llvm-symbolizer on non-zero exit."""
    self.mock.call.return_value = 1
    self.assertEqual('/default/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())
    self.mock.warning.assert_called_once()

  def test_build_symbolizer_wrong_arch(self):
    """Test fallback to the default llvm-symbolizer on OSError.

    E.g. the packaged llvm-symbolizer was built for the wrong architecture.
    """
    # macOS EBADARCH (not in the errno module on Linux): binary built for
    # another arch.
    self.mock.call.side_effect = OSError(86, 'Bad CPU type in executable')
    self.assertEqual('/default/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())
    self.mock.warning.assert_called_once()

  def test_probes_both_standalone_and_symbolizer_env(self):
    """Test probing checks both standalone and LLVMSymbolizer environments."""
    os.environ['PLATFORM_OVERRIDE'] = 'LINUX'
    self.mock.call.return_value = 0
    standalone_env = environment._get_standalone_llvm_symbolizer_env(  # pylint: disable=protected-access
        '/build/llvm-symbolizer')
    symbolizer_env = environment.get_llvm_symbolizer_env(
        '/build/llvm-symbolizer')
    self.assertEqual('/build/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())
    probed_envs = [call.kwargs['env'] for call in self.mock.call.call_args_list]
    self.assertEqual([standalone_env, symbolizer_env], probed_envs)

  def test_falls_back_when_standalone_probe_fails(self):
    """Test fallback when build symbolizer requires LD_LIBRARY_PATH to start."""
    os.environ['PLATFORM_OVERRIDE'] = 'LINUX'
    self.mock.call.side_effect = [127]
    self.assertEqual('/default/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())
    self.assertEqual(1, self.mock.call.call_count)
    self.mock.warning.assert_called_once()
    self.assertIn('without build dir in LD_LIBRARY_PATH',
                  self.mock.warning.call_args.args[0])

  def test_falls_back_when_symbolizer_env_probe_fails(self):
    """Test fallback when build dir shared libs break llvm-symbolizer."""
    os.environ['PLATFORM_OVERRIDE'] = 'LINUX'
    self.mock.call.side_effect = [0, 1]
    self.assertEqual('/default/llvm-symbolizer',
                     environment.get_llvm_symbolizer_path())
    self.assertEqual(2, self.mock.call.call_count)
    self.mock.warning.assert_called_once()
    self.assertIn('with build dir in LD_LIBRARY_PATH',
                  self.mock.warning.call_args.args[0])


class GetLlvmSymbolizerEnvTest(unittest.TestCase):
  """Tests for get_llvm_symbolizer_env."""

  def setUp(self):
    test_helpers.patch_environ(self)
    test_helpers.patch(self, [
        'clusterfuzz._internal.system.environment.platform',
        'os.path.isfile',
    ])
    self.mock.platform.return_value = 'LINUX'

  def test_sets_ld_library_path_without_bundled_glibc(self):
    """Test LD_LIBRARY_PATH points to symbolizer dir when libc.so.6 is absent."""
    self.mock.isfile.return_value = False
    result_env = environment.get_llvm_symbolizer_env(
        '/resources/platform/linux/llvm-symbolizer', base_env={'FOO': 1})
    self.assertEqual('/resources/platform/linux',
                     result_env.get('LD_LIBRARY_PATH'))
    self.assertEqual('1', result_env.get('FOO'))

  def test_omits_and_strips_ld_library_path_with_bundled_glibc(self):
    """Test bundled libc.so.6 dir is excluded from LD_LIBRARY_PATH."""
    self.mock.isfile.side_effect = lambda p: p == '/revisions/libc.so.6'
    result_env = environment.get_llvm_symbolizer_env(
        '/revisions/llvm-symbolizer',
        base_env={'LD_LIBRARY_PATH': '/revisions:/usr/local/lib'})
    self.assertEqual('/usr/local/lib', result_env.get('LD_LIBRARY_PATH'))

    only_revisions_env = environment.get_llvm_symbolizer_env(
        '/revisions/llvm-symbolizer',
        base_env={'LD_LIBRARY_PATH': '/revisions'})
    self.assertNotIn('LD_LIBRARY_PATH', only_revisions_env)

  def test_omits_ld_library_path_with_bundled_libm_or_libpthread(self):
    """Test bundled libm.so.6 or libpthread.so.0 also excludes symbolizer dir."""
    for dso_name in ('libm.so.6', 'libpthread.so.0', 'libdl.so.2'):
      self.mock.isfile.side_effect = (
          lambda p, expected=f'/revisions/{dso_name}': p == expected)
      result_env = environment.get_llvm_symbolizer_env(
          '/revisions/llvm-symbolizer', base_env={})
      self.assertNotIn('LD_LIBRARY_PATH', result_env)

  def test_windows_skips_ld_library_path(self):
    """Test Windows does not set LD_LIBRARY_PATH."""
    self.mock.platform.return_value = 'WINDOWS'
    self.mock.isfile.return_value = False
    result_env = environment.get_llvm_symbolizer_env(
        r'c:\bot\llvm-symbolizer.exe', base_env={})
    self.assertNotIn('LD_LIBRARY_PATH', result_env)


class EnsureOpenFileLimitTest(unittest.TestCase):
  """Tests for ensure_open_file_limit."""

  def setUp(self):
    test_helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.warning',
    ])

  def test_raises_low_soft_limit_to_target(self):
    """Test raising a lowered soft RLIMIT_NOFILE up to target."""
    mock_resource = unittest.mock.Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
    mock_resource.getrlimit.return_value = (1024, 65535)
    with unittest.mock.patch.object(environment, 'resource', mock_resource):
      environment.ensure_open_file_limit()
    mock_resource.setrlimit.assert_called_once_with(7, (65535, 65535))

  def test_caps_at_lower_hard_limit(self):
    """Test capping soft RLIMIT_NOFILE at hard_limit when hard_limit < target."""
    mock_resource = unittest.mock.Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
    mock_resource.getrlimit.return_value = (1024, 4096)
    with unittest.mock.patch.object(environment, 'resource', mock_resource):
      environment.ensure_open_file_limit()
    mock_resource.setrlimit.assert_called_once_with(7, (4096, 4096))

  def test_handles_infinite_hard_limit(self):
    """Test raising soft RLIMIT_NOFILE to target when hard_limit is infinite."""
    mock_resource = unittest.mock.Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
    mock_resource.getrlimit.return_value = (256, -1)
    with unittest.mock.patch.object(environment, 'resource', mock_resource):
      environment.ensure_open_file_limit()
    mock_resource.setrlimit.assert_called_once_with(7, (65535, -1))

  def test_preserves_higher_soft_limit(self):
    """Test no-op when soft RLIMIT_NOFILE already meets or exceeds target."""
    mock_resource = unittest.mock.Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
    mock_resource.getrlimit.return_value = (131072, 131072)
    with unittest.mock.patch.object(environment, 'resource', mock_resource):
      environment.ensure_open_file_limit()
    mock_resource.setrlimit.assert_not_called()

  def test_noop_without_resource_module(self):
    """Test graceful no-op on platforms without resource module."""
    with unittest.mock.patch.object(environment, 'resource', None):
      environment.ensure_open_file_limit()

  def test_logs_warning_on_setrlimit_error(self):
    """Test logging a warning instead of raising when setrlimit fails."""
    mock_resource = unittest.mock.Mock(RLIMIT_NOFILE=7, RLIM_INFINITY=-1)
    mock_resource.getrlimit.return_value = (1024, 65535)
    mock_resource.setrlimit.side_effect = OSError('operation not permitted')
    with unittest.mock.patch.object(environment, 'resource', mock_resource):
      environment.ensure_open_file_limit()
    self.mock.warning.assert_called_once()


class IsAndroidTest(unittest.TestCase):
  """Tests for is_android."""

  def setUp(self):
    test_helpers.patch_environ(self)

  def test_case_insensitive_explicit_platform(self):
    """Test explicit platform strings are matched case-insensitively."""
    environment.set_value('OS_OVERRIDE', 'LINUX')
    self.assertTrue(environment.is_android('android_emulator'))
    self.assertTrue(environment.is_android('ANDROID'))
    self.assertFalse(environment.is_android('linux'))

  def test_defaults_to_host_platform(self):
    """Test omitting platform checks the host OS_OVERRIDE."""
    environment.set_value('OS_OVERRIDE', 'ANDROID')
    self.assertTrue(environment.is_android())
    environment.set_value('OS_OVERRIDE', 'LINUX')
    self.assertFalse(environment.is_android())


class AndroidDeviceDetectionTest(unittest.TestCase):
  """Tests for Android virtual/physical device detection across real fleets."""

  VIRTUAL_ANDROID_FLEETS = (
      ('ANDROID_X86', 'ANDROID_X86', None),
      ('ANDROID_X86', 'ANDROID_KERNEL_X86', '10.0.0.2:6520'),
      ('ANDROID_X86', None, 'HT75A0200123'),
      ('ANDROID_EMULATOR', 'ANDROID_EMULATOR', None),
      ('ANDROID_EMULATOR', None, ''),
      ('ANDROID_EMULATOR', None, 'emulator-5554'),
      ('ANDROID_EMULATOR', None, '127.0.0.1:5555'),
      ('ANDROID', 'ANDROID_EMULATOR', None),
      ('ANDROID', None, 'emulator-5554'),
      ('ANDROID', None, '127.0.0.1:6520'),
  )
  PHYSICAL_ANDROID_FLEETS = (
      ('ANDROID', None, 'HT75A0200123'),
      ('ANDROID', None, 'usb:2-4.2'),
      ('ANDROID', None, None),
      ('ANDROID:PIXEL6', None, '1C111FDF600G7K'),
      ('ANDROID_MTE:PIXEL8', None, '38241FDJH0037B'),
      ('ANDROID_DEP:PIXEL5', None, '0A121FDD400123'),
      ('ANDROID_AUTO', None, 'SEAHAWK001'),
      ('ANDROID_KERNEL', None, '123456789'),
      ('ANDROID_EMULATOR', None, 'HT75A0200123'),
      ('ANDROID_EMULATOR', None, 'usb:2-4.2'),
  )

  def setUp(self):
    test_helpers.patch_environ(self)
    self._set_env()

  def _set_env(self, os_override=None, queue_override=None, serial=None):
    """Set Android fleet env vars after clearing prior values."""
    for key in ('OS_OVERRIDE', 'QUEUE_OVERRIDE', 'ANDROID_SERIAL'):
      os.environ.pop(key, None)
    if os_override is not None:
      os.environ['OS_OVERRIDE'] = os_override
    if queue_override is not None:
      os.environ['QUEUE_OVERRIDE'] = queue_override
    if serial is not None:
      os.environ['ANDROID_SERIAL'] = serial

  def test_uses_virtual_android_connection_true(self):
    """Cuttlefish, emulators, and TCP serials connect without host USB."""
    cases = self.VIRTUAL_ANDROID_FLEETS + (
        (None, None, 'emulator-5554'),
        (None, None, '127.0.0.1:6520'),
        (None, 'ANDROID_EMULATOR', None),
    )
    for os_override, queue_override, serial in cases:
      with self.subTest(
          os_override=os_override, queue_override=queue_override,
          serial=serial):
        self._set_env(os_override, queue_override, serial)
        self.assertTrue(environment.uses_virtual_android_connection())

  def test_uses_virtual_android_connection_false(self):
    """Physical USB devices (including Trusty on ANDROID_EMULATOR) use USB."""
    cases = self.PHYSICAL_ANDROID_FLEETS + (
        (None, None, 'HT75A0200123'),
        (None, None, None),
    )
    for os_override, queue_override, serial in cases:
      with self.subTest(
          os_override=os_override, queue_override=queue_override,
          serial=serial):
        self._set_env(os_override, queue_override, serial)
        self.assertFalse(environment.uses_virtual_android_connection())

  def test_is_android_real_device_non_android(self):
    """Non-Android platforms return False even if ANDROID_SERIAL is set."""
    for os_override in (None, 'LINUX', 'WINDOWS', 'MAC', 'FUCHSIA', 'CHROMEOS'):
      for serial in (None, 'HT75A0200123', 'emulator-5554'):
        with self.subTest(os_override=os_override, serial=serial):
          self._set_env(os_override, serial=serial)
          self.assertFalse(environment.is_android_real_device())

  def test_is_android_real_device_virtual_fleets(self):
    """Cuttlefish, emulators, and TCP-attached Android targets return False."""
    for os_override, queue_override, serial in self.VIRTUAL_ANDROID_FLEETS:
      with self.subTest(
          os_override=os_override, queue_override=queue_override,
          serial=serial):
        self._set_env(os_override, queue_override, serial)
        self.assertFalse(environment.is_android_real_device())

  def test_is_android_real_device_physical_fleets(self):
    """All physical USB Android fleets return True."""
    for os_override, queue_override, serial in self.PHYSICAL_ANDROID_FLEETS:
      with self.subTest(
          os_override=os_override, queue_override=queue_override,
          serial=serial):
        self._set_env(os_override, queue_override, serial)
        self.assertTrue(environment.is_android_real_device())
