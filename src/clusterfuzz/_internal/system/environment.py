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
"""Environment functions."""

import ast
import enum
import functools
import os
import platform as platform_util
import re
import socket
import subprocess
import sys
import uuid

import yaml

from clusterfuzz._internal import fuzzing

try:
  import resource
except ImportError:
  resource = None

# Tools supporting customization of options via ADDITIONAL_{TOOL_NAME}_OPTIONS.
# FIXME: Support ADDITIONAL_UBSAN_OPTIONS and ADDITIONAL_LSAN_OPTIONS in an
# ASAN instrumented build.
SUPPORTED_MEMORY_TOOLS_FOR_OPTIONS = [
    'HWASAN', 'ASAN', 'KASAN', 'CFI', 'MSAN', 'TSAN', 'UBSAN', 'NOSANITIZER',
    'MTE'
]

# Environment variables holding the options of the tools above, e.g.
# ASAN_OPTIONS.
_MEMORY_TOOL_OPTIONS_VARIABLES = frozenset(
    f'{tool}_OPTIONS' for tool in SUPPORTED_MEMORY_TOOLS_FOR_OPTIONS)

SANITIZER_NAME_MAP = {
    'ASAN': 'address',
    'CFI': 'cfi',
    'MSAN': 'memory',
    'TSAN': 'thread',
    'UBSAN': 'undefined',
    'NOSANITIZER': 'nosanitizer',
}

COMMON_SANITIZER_OPTIONS = {
    'handle_abort': 1,
    'handle_segv': 1,
    'handle_sigbus': 1,
    'handle_sigfpe': 1,
    'handle_sigill': 1,
    'print_summary': 1,
    'use_sigaltstack': 1,
}

# ASan options that must stay set on Windows so CHECK failures always emit an
# unsymbolized ASan report for offline llvm-symbolizer symbolization instead of
# omitting the report or falling back to in-process DbgHelp symbolization.
REQUIRED_WINDOWS_ASAN_OPTIONS = {
    'handle_sigill': 1,
    'symbolize': 0,
}

# CPU architectures whose binaries live in the default unsuffixed platform
# resource directory (e.g., `resources/platform/mac`) rather than an
# architecture-suffixed directory (e.g., `resources/platform/mac_arm64`).
_UNSUFFIXED_ARCHS = {
    'x86_64',
    'x86',
}

TARGET_OPEN_FILE_LIMIT = 65535
BUNDLED_GLIBC_SONAMES = (
    'libc.so.6',
    'libm.so.6',
    'libpthread.so.0',
    'librt.so.1',
    'libdl.so.2',
    'libresolv.so.2',
)


class UtaskMainRuntime(enum.Enum):

  BATCH = 'batch'
  KATA_CONTAINER = 'kata_container'
  INSTANCE_GROUP = 'instance_group'
  SWARMING = 'swarming'


def _eval_value(value_string):
  """Returns evaluated value."""
  try:
    return ast.literal_eval(value_string)
  except:
    # String fallback.
    return value_string


def join_memory_tool_options(options):
  """Joins a dict holding memory tool options into a string that can be set in
  the environment."""
  return ':'.join(f'{key}={str(val)}' for key, val in sorted(options.items()))


def _maybe_convert_to_int(value):
  """Returns the int representation contained by string |value| if it contains
  one. Otherwise returns |value|."""
  try:
    return int(value)
  except ValueError:
    return value


# Matches anything that isn't an unquoted (ie: not between two single or two
# double quotes) colon.
UNQUOTED_COLON_REGEX = re.compile('((?:[^\'":]|\'[^\']*\'|"[^"]*")+)')

# Option names accepted in a memory tool options string from an untrusted
# source. Sanitizer flags are plain identifiers. Spaces and tabs around a name
# are accepted, because job definitions have them (e.g. after a colon) and
# sanitizers skip them. This also keeps out names that mean something else once
# the parsed options are stored as JSON, such as '__type__' (see
# json_utils.JSONDecoder).
_UNTRUSTED_MEMORY_TOOL_OPTION_NAME_REGEX = re.compile(
    r'[ \t]*[A-Za-z][A-Za-z0-9_]*[ \t]*')


def _parse_memory_tool_options(options_str):
  """Parses memory tool options into a dict."""
  parsed = {}

  for item in UNQUOTED_COLON_REGEX.split(options_str):
    # Regex split can give us empty strings at the beginning and the end. Skip
    # these.
    if not item:
      continue
    # Regex split gives us each ':'. Skip these.
    if item == ':':
      continue
    values = item.split('=', 1)
    if len(values) != 2:
      # TODO(mbarbella): Factor this out of environment, and switch to logging
      # an error and continuing. This error should be recoverable.
      raise ValueError('Invalid memory tool option "%s"' % item)

    option_name = values[0]
    option_value = _maybe_convert_to_int(values[1])
    parsed[option_name] = option_value

  return parsed


def parse_memory_tool_options(options_str):
  """Parses a memory tool options string (e.g. the value of ASAN_OPTIONS) into
  a dict, without reading or changing the environment. Raises ValueError if
  the string is malformed, has an option name that is not a plain identifier,
  apart from spaces or tabs around it, or has a null byte, a carriage return or
  a line feed."""
  if any(char in options_str for char in ('\0', '\r', '\n')):
    raise ValueError('Invalid character in memory tool options.')

  parsed = _parse_memory_tool_options(options_str)
  for option_name in parsed:
    if not _UNTRUSTED_MEMORY_TOOL_OPTION_NAME_REGEX.fullmatch(option_name):
      raise ValueError('Invalid memory tool option name.')

  return parsed


def is_memory_tool_options_variable(name):
  """Returns whether |name| is the environment variable of a memory tool's
  options, e.g. ASAN_OPTIONS."""
  return name in _MEMORY_TOOL_OPTIONS_VARIABLES


def _quote_value_if_needed(value):
  """Quote environment value as needed for certain platforms like Windows."""
  result = value
  if ' ' in result or ':' in result:
    result = '"%s"' % result

  return result


def copy():
  """Return a safe copy of the environment."""
  environment_copy = os.environ.copy()
  return environment_copy


def disable_lsan():
  """Disable leak detection (if enabled)."""
  if get_current_memory_tool_var() != 'ASAN_OPTIONS':
    return

  sanitizer_options = get_memory_tool_options('ASAN_OPTIONS', {})
  sanitizer_options['detect_leaks'] = 0
  set_memory_tool_options('ASAN_OPTIONS', sanitizer_options)


def get_asan_options(redzone_size, malloc_context_size, quarantine_size_mb,
                     bot_platform, leaks, disable_ubsan):
  """Generates default ASAN options."""
  asan_options = {}

  # Default options needed for all cases.
  asan_options['alloc_dealloc_mismatch'] = 0
  asan_options['print_scariness'] = 1
  asan_options['strict_memcmp'] = 0

  # Set provided redzone size.
  if redzone_size:
    asan_options['redzone'] = redzone_size

    # This value is used in determining whether to report OOM crashes or not.
    set_value('REDZONE', redzone_size)

  # Set maximum number of stack frames to report.
  if malloc_context_size:
    asan_options['malloc_context_size'] = malloc_context_size

  # Set quarantine size.
  if quarantine_size_mb:
    asan_options['quarantine_size_mb'] = quarantine_size_mb

  # Test for leaks if this is an LSan-enabled job type.
  if get_value('LSAN') and leaks and not get_value('USE_EXTRA_SANITIZERS'):
    lsan_options = join_memory_tool_options(get_lsan_options())
    set_value('LSAN_OPTIONS', lsan_options)
    asan_options['detect_leaks'] = 1
  else:
    remove_key('LSAN_OPTIONS')
    asan_options['detect_leaks'] = 0

  # FIXME: Support container overflow on Android.
  if is_android(bot_platform):
    asan_options['detect_container_overflow'] = 0

  # Enable stack use-after-return.
  asan_options['detect_stack_use_after_return'] = 1

  # Other less important default options for all cases.
  asan_options.update({
      'allocator_may_return_null': 1,
      'allow_user_segv_handler': 0,
      'check_malloc_usable_size': 0,
      'detect_odr_violation': 0,
      'fast_unwind_on_fatal': 1,
      'print_suppressions': 0,
  })

  # Add common sanitizer options.
  asan_options.update(COMMON_SANITIZER_OPTIONS)

  # Disable online symbolization across all platforms; offline symbolizer is
  # used instead.
  asan_options['symbolize'] = 0

  # For Android, allow user defined segv handler to work.
  if is_android(bot_platform):
    asan_options['allow_user_segv_handler'] = 1

  # Check if UBSAN is enabled as well for this ASAN build.
  # If yes, set UBSAN_OPTIONS and enable suppressions.
  if get_value('UBSAN'):
    if disable_ubsan:
      ubsan_options = get_ubsan_disabled_options()
    else:
      ubsan_options = get_ubsan_options()

    # Remove |symbolize| explicitly to avoid overridding ASan defaults.
    ubsan_options.pop('symbolize', None)

    set_value('UBSAN_OPTIONS', join_memory_tool_options(ubsan_options))

  return asan_options


def get_target_cpu_arch():
  """Return target cpu architecture,
  i.e. the cpu architecture where the fuzzer will run.
  """
  if is_android():
    # FIXME: Handle this import in a cleaner way.
    from clusterfuzz._internal.platforms import android
    return android.settings.get_target_cpu_arch()

  return get_host_cpu_arch()


def get_host_cpu_arch():
  """Returns cpu architecture of the current host."""
  machine = platform_util.machine().lower()
  if machine in ('arm64', 'aarch64'):
    return 'arm64'
  if machine in ('x86_64', 'amd64'):
    return 'x86_64'
  if machine in ('i386', 'i686', 'x86'):
    return 'x86'
  return machine or None


def get_current_memory_tool_var():
  """Get the environment variable name for the current job type's sanitizer."""
  memory_tool_name = get_memory_tool_name(get_value('JOB_NAME'))
  if not memory_tool_name:
    return None

  return memory_tool_name + '_OPTIONS'


def get_memory_tool_options(env_var, default_value=None):
  """Get the current memory tool options as a dict. Returns |default_value| if
  |env_var| isn't set. Otherwise returns a dictionary containing the memory tool
  options and their values."""
  env_value = get_value(env_var)
  if env_value is not None:
    return _parse_memory_tool_options(env_value)

  return default_value


def get_instrumented_libraries_paths():
  """Get the instrumented libraries path for the current sanitizer."""
  memory_tool_name = get_memory_tool_name(get_value('JOB_NAME'))
  if not memory_tool_name:
    return None

  if memory_tool_name == 'MSAN':
    if 'no-origins' in get_value('BUILD_URL', ''):
      memory_tool_name += '_NO_ORIGINS'
    else:
      memory_tool_name += '_CHAINED'

  paths = get_value('INSTRUMENTED_LIBRARIES_PATHS_' + memory_tool_name)
  if not paths:
    return None

  return paths.split(':')


def get_default_tool_path(tool_name):
  """Get the default tool for this platform (from resources/ directory)."""
  if is_android():
    # For android devices, we do symbolization on the host machine, which is
    # linux. So, we use the linux version of llvm-symbolizer.
    platform_override = 'linux'
  else:
    # No override needed, use default.
    platform_override = None

  tool_filename = get_executable_filename(tool_name)
  tool_path = os.path.join(
      get_platform_resources_directory(platform_override), tool_filename)
  return tool_path


def get_environment_settings_as_string():
  """Return environment settings as a string. Includes settings for memory
  debugging tools (e.g. ASAN_OPTIONS for ASAN), application binary revision,
  application command line, etc."""
  environment_string = ''

  # Add Android specific variables.
  if is_android():
    # FIXME: Handle this import in a cleaner way.
    from clusterfuzz._internal.platforms import android

    build_fingerprint = get_value(
        'BUILD_FINGERPRINT') or android.settings.get_build_fingerprint()
    environment_string += '[Environment] Build fingerprint: %s\n' % (
        build_fingerprint)

    security_patch_level = get_value(
        'SECURITY_PATCH_LEVEL') or android.settings.get_security_patch_level()
    environment_string += (
        '[Environment] Patch level: %s\n' % security_patch_level)

    environment_string += (
        '[Environment] Local properties file "%s" with contents:\n%s\n' %
        (android.device.LOCAL_PROP_PATH,
         android.adb.read_data_from_file(android.device.LOCAL_PROP_PATH)))

    command_line = get_value('COMMAND_LINE_PATH')
    if command_line:
      environment_string += (
          '[Environment] Command line file "%s" with contents:\n%s\n' %
          (command_line, android.adb.read_data_from_file(command_line)))

    asan_options = get_value('ASAN_OPTIONS')
    if asan_options:
      # FIXME: Need better documentation for Chrome builds. Chrome builds use
      # asan_device_setup.sh and we send this options file path as an include
      # to extra-options parameter.
      sanitizer_options_file_path = (
          android.sanitizer.get_options_file_path('ASAN'))
      environment_string += (
          '[Environment] ASAN options file "%s" with contents:\n%s\n' %
          (sanitizer_options_file_path, asan_options))

  else:
    # For desktop platforms, add |*_OPTIONS| variables from environment.
    for sanitizer_option in get_sanitizer_options_for_display():
      environment_string += '[Environment] %s\n' % sanitizer_option

  return environment_string


def get_sanitizer_options_for_display():
  """Return a list of sanitizer options with quoted values."""
  result = []
  for tool in SUPPORTED_MEMORY_TOOLS_FOR_OPTIONS:
    options_variable = tool + '_OPTIONS'
    options_value = os.getenv(options_variable)
    if not options_value:
      continue
    result.append('{options_variable}={options_value}'.format(
        options_variable=options_variable, options_value=options_value))

  return result


def ensure_open_file_limit(target_limit=TARGET_OPEN_FILE_LIMIT):
  """Raises soft RLIMIT_NOFILE up to target_limit when allowed."""
  from clusterfuzz._internal.metrics import logs

  if resource is None:
    return

  try:
    soft_limit, hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
  except (OSError, ValueError) as error:
    logs.warning(f'Failed to query RLIMIT_NOFILE: {error}')
    return

  desired_soft = _compute_target_soft_nofile_limit(
      soft_limit, hard_limit, target_limit, resource.RLIM_INFINITY)
  if desired_soft <= soft_limit:
    return

  try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (desired_soft, hard_limit))
  except (OSError, ValueError) as error:
    logs.warning(
        f'Failed to raise RLIMIT_NOFILE from {soft_limit} to {desired_soft}: '
        f'{error}')


def _compute_target_soft_nofile_limit(soft_limit, hard_limit, target_limit,
                                      infinity_limit):
  """Computes the target soft RLIMIT_NOFILE bounded by hard_limit."""
  if soft_limit >= target_limit:
    return soft_limit
  if hard_limit == infinity_limit or hard_limit <= 0:
    return target_limit
  return min(target_limit, hard_limit)


def _stringify_env(base_env=None):
  """Returns a stringified environment dict for direct subprocess calls."""
  raw_env = copy() if base_env is None else dict(base_env)
  # FIXME: Since we are not using process_handler.run_process here, we can run
  # into issues with unicode environment variable and values. Add this
  # explicit hack to convert these into strings.
  return {str(key): str(value) for key, value in raw_env.items()}


def _get_standalone_llvm_symbolizer_env(symbolizer_path, base_env=None):
  """Returns env for llvm-symbolizer without its dir in LD_LIBRARY_PATH."""
  standalone_env = _stringify_env(base_env)
  if platform() == 'WINDOWS':
    return standalone_env

  symbolizer_dir = os.path.dirname(symbolizer_path)
  if symbolizer_dir:
    _strip_directory_from_ld_library_path(standalone_env, symbolizer_dir)
  return standalone_env


def get_llvm_symbolizer_env(symbolizer_path, base_env=None):
  """Returns a stringified environment safe for launching llvm-symbolizer."""
  symbolizer_env = _stringify_env(base_env)
  if platform() == 'WINDOWS':
    return symbolizer_env

  symbolizer_dir = os.path.dirname(symbolizer_path)
  if not symbolizer_dir:
    return symbolizer_env

  if _directory_contains_bundled_glibc(symbolizer_dir):
    _strip_directory_from_ld_library_path(symbolizer_env, symbolizer_dir)
    return symbolizer_env

  # Set LD_LIBRARY_PATH to use the right libstdc++.
  symbolizer_env['LD_LIBRARY_PATH'] = symbolizer_dir
  return symbolizer_env


def _directory_contains_bundled_glibc(directory):
  """Returns True when directory bundles core glibc shared libraries."""
  return any(
      os.path.isfile(os.path.join(directory, soname))
      for soname in BUNDLED_GLIBC_SONAMES)


def _strip_directory_from_ld_library_path(env_map, directory_to_remove):
  """Removes directory_to_remove from LD_LIBRARY_PATH if present."""
  current_path = env_map.get('LD_LIBRARY_PATH')
  if not current_path:
    return
  target_norm = os.path.normpath(directory_to_remove)
  kept_entries = [
      entry for entry in current_path.split(os.pathsep)
      if entry and os.path.normpath(entry) != target_norm
  ]
  if kept_entries:
    env_map['LD_LIBRARY_PATH'] = os.pathsep.join(kept_entries)
    return
  env_map.pop('LD_LIBRARY_PATH', None)


def _probe_llvm_symbolizer(llvm_symbolizer_path):
  """Probes llvm-symbolizer in standalone and LLVMSymbolizer environments."""
  standalone_env = _get_standalone_llvm_symbolizer_env(llvm_symbolizer_path)
  symbolizer_env = get_llvm_symbolizer_env(llvm_symbolizer_path)
  probes = [('without build dir in LD_LIBRARY_PATH', standalone_env)]
  if symbolizer_env != standalone_env:
    probes.append(('with build dir in LD_LIBRARY_PATH', symbolizer_env))

  for probe_label, env in probes:
    return_code = subprocess.call(
        [llvm_symbolizer_path, '--help'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env)
    if return_code != 0:
      return return_code, probe_label
  return 0, ''


def get_llvm_symbolizer_path():
  """Get the path of the llvm-symbolizer binary."""
  # Imported here to avoid a circular import (logs imports environment).
  # TODO(crbug.com/570547357): Find a cleaner solution to handle logs in this
  # function/module.
  from clusterfuzz._internal.metrics import logs

  llvm_symbolizer_path = get_value('LLVM_SYMBOLIZER_PATH')

  if llvm_symbolizer_path and os.path.exists(llvm_symbolizer_path):
    # Make sure that llvm symbolizer binary is executable.
    os.chmod(llvm_symbolizer_path, 0o750)

    try:
      return_code, failed_probe = _probe_llvm_symbolizer(llvm_symbolizer_path)
    except OSError as e:
      # E.g. the binary was built for the wrong architecture.
      logs.warning(f'Failed to execute build llvm-symbolizer at '
                   f'{llvm_symbolizer_path}, falling back to the default '
                   f'one. Exception: {e}')
      return_code = None
      failed_probe = ''

    if return_code == 0:
      # llvm-symbolize works, return it.
      return llvm_symbolizer_path

    if return_code is not None:
      logs.warning(f'Failed to execute build llvm-symbolizer at '
                   f'{llvm_symbolizer_path} ({failed_probe}), falling back '
                   f'to the default one. Return code: {return_code}')

  # Either
  # 1. llvm-symbolizer was not found in build archive. OR
  # 2. llvm-symbolizer fails due to dependency issue, clang regression, wrong
  #    architecture, etc.
  # So, use our own version of llvm-symbolizer.
  llvm_symbolizer_path = get_default_tool_path('llvm-symbolizer')

  # Make sure that we have a default llvm-symbolizer for this platform.
  if not os.path.exists(llvm_symbolizer_path):
    return None

  # Make sure that llvm symbolizer binary is executable.
  os.chmod(llvm_symbolizer_path, 0o750)
  return llvm_symbolizer_path


def get_root_directory():
  """Return root directory."""
  return get_value('ROOT_DIR')


def get_startup_scripts_directory():
  """Return path to startup scripts."""
  return os.path.join(get_value('ROOT_DIR'), 'src', 'python', 'bot', 'startup')


def get_config_directory():
  """Return the path to the configs directory."""
  config_dir = get_value('CONFIG_DIR_OVERRIDE')
  if config_dir:
    return config_dir

  if is_running_on_app_engine():
    # Root is already src/appengine.
    return 'config'

  # Running on bot, give path to config folder inside appengine dir.
  return os.path.join(get_root_directory(), 'src', 'appengine', 'config')


def get_gae_config_directory():
  """Return the path to the google appengine configs directory."""
  return os.path.join(get_config_directory(), 'gae')


def get_gce_config_directory():
  """Return the path to the google compute engine configs directory."""
  return os.path.join(get_config_directory(), 'gce')


def get_resources_directory():
  """Return the path to the resources directory."""
  return os.path.join(get_root_directory(), 'resources')


def get_platform_resources_directory(platform_override=None):
  """Return the path to platform-specific resources directory."""
  plt = platform_override or platform()
  platform_directory = os.path.join(get_resources_directory(), 'platform')

  # All Android variants share the same android directory. It holds host-side
  # tools (adb, aapt) and device-side payloads (.apk), neither of which is
  # keyed by host arch, so it is never arch-split.
  if is_android(plt.upper()):
    return os.path.join(platform_directory, 'android')

  arch = get_host_cpu_arch()
  if (not arch or arch in _UNSUFFIXED_ARCHS):
    return os.path.join(platform_directory, plt.lower())

  return os.path.join(platform_directory, f'{plt.lower()}_{arch}')


def get_suppressions_directory():
  """Return the path to the suppressions directory."""
  return os.path.join(get_config_directory(), 'suppressions')


def get_suppressions_file(sanitizer, suffix='suppressions'):
  """Return the path to sanitizer suppressions file, if exists."""
  sanitizer_suppressions_filename = '{sanitizer}_{suffix}.txt'.format(
      sanitizer=sanitizer, suffix=suffix)
  sanitizer_suppressions_file_path = os.path.join(
      get_suppressions_directory(), sanitizer_suppressions_filename)

  if not os.path.exists(sanitizer_suppressions_file_path):
    return None

  if not os.path.getsize(sanitizer_suppressions_file_path):
    return None

  return sanitizer_suppressions_file_path


def get_lsan_options():
  """Generates default LSAN options."""
  lsan_suppressions_path = get_suppressions_file('lsan')
  lsan_options = {
      'print_suppressions': 0,
  }

  # Add common sanitizer options.
  lsan_options.update(COMMON_SANITIZER_OPTIONS)

  if lsan_suppressions_path:
    lsan_options['suppressions'] = lsan_suppressions_path

  return lsan_options


def get_kasan_options():
  """Generates default KASAN options."""
  kasan_options = {'symbolize': 0}

  # Add common sanitizer options.
  kasan_options.update(COMMON_SANITIZER_OPTIONS)

  return kasan_options


def get_msan_options():
  """Generates default MSAN options."""
  msan_options = {'symbolize': 0}

  # Add common sanitizer options.
  msan_options.update(COMMON_SANITIZER_OPTIONS)

  return msan_options


def get_platform_id():
  """Return a platform id as a lowercase string."""
  bot_platform = platform()
  if is_android_cuttlefish():
    return bot_platform.lower()
  if is_android(bot_platform):
    # FIXME: Handle this import in a cleaner way.
    from clusterfuzz._internal.platforms import android

    platform_id = get_value('PLATFORM_ID', android.settings.get_platform_id())
    return platform_id.lower()

  return bot_platform.lower()


def get_platform_group():
  """Return the platform group (specified via QUEUE_OVERRIDE) if it
  exists, otherwise platform()."""
  platform_group = get_value('QUEUE_OVERRIDE')
  if platform_group:
    return platform_group

  return platform()


def get_memory_tool_name(job_name):
  """Figures out name of memory debugging tool."""
  for tool in SUPPORTED_MEMORY_TOOLS_FOR_OPTIONS:
    if tool_matches(tool, job_name):
      return tool

  # If no tool specified, assume it is ASAN. Also takes care of LSAN job type.
  return 'ASAN'


def get_memory_tool_display_string(job_name):
  """Return memory tool string for a testcase."""
  memory_tool_name = get_memory_tool_name(job_name)
  sanitizer_name = SANITIZER_NAME_MAP.get(memory_tool_name)
  if not sanitizer_name:
    return 'Memory Tool: %s' % memory_tool_name

  return 'Sanitizer: %s (%s)' % (sanitizer_name, memory_tool_name)


def get_executable_filename(executable_name):
  """Return the filename for the given executable."""
  if platform() != 'WINDOWS':
    return executable_name

  extension = '.exe'
  if executable_name.endswith(extension):
    return executable_name

  return executable_name + extension


def get_tsan_options():
  """Generates default TSAN options."""
  tsan_suppressions_path = get_suppressions_file('tsan')

  tsan_options = {
      'atexit_sleep_ms': 200,
      'flush_memory_ms': 2000,
      'history_size': 3,
      'print_suppressions': 0,
      'report_thread_leaks': 0,
      'report_signal_unsafe': 0,
      'stack_trace_format': 'DEFAULT',
      'symbolize': 1,
  }

  # Add common sanitizer options.
  tsan_options.update(COMMON_SANITIZER_OPTIONS)

  if tsan_suppressions_path:
    tsan_options['suppressions'] = tsan_suppressions_path

  return tsan_options


def get_ubsan_options():
  """Generates default UBSAN options."""
  # Note that UBSAN can work together with ASAN as well.
  ubsan_suppressions_path = get_suppressions_file('ubsan')

  ubsan_options = {
      'halt_on_error': 1,
      'print_stacktrace': 1,
      'print_suppressions': 0,

      # We use -fsanitize=unsigned-integer-overflow as an additional coverage
      # signal and do not want those errors to be reported by UBSan as bugs.
      # See https://github.com/google/oss-fuzz/issues/910 for additional info.
      'silence_unsigned_overflow': 1,
      'symbolize': 1,
  }

  # Add common sanitizer options.
  ubsan_options.update(COMMON_SANITIZER_OPTIONS)

  # TODO(crbug.com/877070): Make this code configurable on a per job basis.
  if ubsan_suppressions_path and not is_chromeos_system_job():
    ubsan_options['suppressions'] = ubsan_suppressions_path

  return ubsan_options


def get_ubsan_disabled_options():
  """Generates ubsan options """
  return {
      'halt_on_error': 0,
      'print_stacktrace': 0,
      'print_suppressions': 0,
  }


def get_value_string(environment_variable, default_value=None):
  """Get environment variable (as a string)."""
  return os.getenv(environment_variable, default_value)


def get_value(environment_variable, default_value=None, env=None):
  """Return an environment variable value."""
  if env is None:
    env = os.environ
  value_string = env.get(environment_variable)

  # value_string will be None if the variable is not defined.
  if value_string is None:
    return default_value

  # Exception for ANDROID_SERIAL. Sometimes serial can be just numbers,
  # so we don't want to it eval it.
  if environment_variable == 'ANDROID_SERIAL':
    return value_string

  # Evaluate the value of the environment variable with string fallback.
  return _eval_value(value_string)


def get_int(environment_variable, default_value=None, env=None):
  """Return an integer environment variable value."""
  value = get_value(environment_variable, env=env)
  if value is None:
    return default_value
  # bool is a subclass of int in Python, so reject booleans explicitly.
  if not isinstance(value, int) or isinstance(value, bool):
    raise ValueError(
        f'Environment variable {environment_variable} must be an int, '
        f'got {value!r}.')
  return value


def _job_substring_match(search_string, job_name):
  """Return a bool on whether a string exists in a provided job name or
  use from environment if available (case insensitive)."""
  job_name = job_name or get_value('JOB_NAME')
  if not job_name:
    return False

  return search_string in job_name.lower()


def is_afl_job(job_name=None):
  """Return True if the current job uses AFL."""
  return get_engine_for_job(job_name) == 'afl'


def is_ios_job(job_name=None):
  """Return True if the current job is for iOS."""
  return _job_substring_match('ios_', job_name)


def is_chromeos_job(job_name=None):
  """Return True if the current job is for ChromeOS."""
  return _job_substring_match('chromeos', job_name)


def is_lkl_job(job_name=None):
  """Return True if the current job is for ChromeOS."""
  return _job_substring_match('lkl', job_name)


def is_chromeos_system_job(job_name=None):
  """Return True if the current job is for ChromeOS system (i.e. not libFuzzer
  or entire Chrome browser for Chrome on ChromeOS)."""
  return is_chromeos_job(job_name) and get_value('CHROMEOS_SYSTEM')


def is_libfuzzer_job(job_name=None):
  """Return True if the current job uses libFuzzer."""
  return get_engine_for_job(job_name) == 'libFuzzer'


def is_honggfuzz_job(job_name=None):
  """Return True if the current job uses honggfuzz."""
  return get_engine_for_job(job_name) == 'honggfuzz'


def is_centipede_fuzzer_job(job_name=None):
  """Return True if the current job uses Centipede."""
  return get_engine_for_job(job_name) == 'centipede'


def is_engine_fuzzer_job(job_name=None):
  """Return True if this is an engine fuzzer."""
  return bool(get_engine_for_job(job_name))


def get_engine_for_job(job_name=None):
  """Get the engine for the given job."""
  if not job_name:
    job_name = get_value('JOB_NAME')

  for engine in fuzzing.ENGINES:
    if engine.lower() in job_name:
      return engine

  return None


def is_minimization_supported():
  """Return True if the current job supports minimization.

  Currently blackbox-fuzzer jobs or libfuzzer support minimization, unless
  skipped using the SKIP_MINIMIZATION environment variable.
  """
  skipped = get_value('SKIP_MINIMIZATION', False)
  return not skipped and (not is_engine_fuzzer_job() or is_libfuzzer_job())


def is_posix():
  """Return True if we are on a posix platform (linux/unix and mac os)."""
  return os.name == 'posix'


def is_trusted_host(ensure_connected=True):
  """Return whether or not the current bot is a trusted host."""
  return get_value('TRUSTED_HOST') and (not ensure_connected or
                                        get_value('WORKER_BOT_NAME'))


def is_untrusted_worker():
  """Return whether or not the current bot is an untrusted worker."""
  return get_value('UNTRUSTED_WORKER')


def is_uworker() -> bool:
  """Return whether or not the current bot is a uworker. This is not the same as
  OSS-Fuzz's untrusted worker."""
  return get_value('UWORKER')


def get_runtime() -> UtaskMainRuntime:
  """
  Get the current runtime for running the tasks.
  It can be KATA_CONTAINER, BATCH, SWARMING or INSTANCE_GROUP.

  :return: Enum UtaskMainRuntime with one of KATA_CONTAINER,
  BATCH, SWARMING or INSTANCE_GROUP
  :rtype: UtaskMainRuntime
  """
  if not is_uworker():
    return UtaskMainRuntime.INSTANCE_GROUP

  if is_running_on_swarming():
    return UtaskMainRuntime.SWARMING

  if is_running_on_k8s():
    return UtaskMainRuntime.KATA_CONTAINER

  return UtaskMainRuntime.BATCH


def is_running_on_swarming() -> bool:
  """Return whether or not the current bot is a swarming bot."""
  return get_value('SWARMING_BOT') is True


def is_running_on_app_engine():
  """Return True if we are running on appengine (local or production)."""
  return (os.getenv('GAE_ENV') or is_running_on_app_engine_development() or
          os.getenv('SERVER_SOFTWARE', '').startswith('Google App Engine/'))


def is_running_on_app_engine_development():
  """Return True if running on the local development appengine server."""
  return (os.getenv('GAE_ENV') == 'dev' or
          os.getenv('SERVER_SOFTWARE', '').startswith('Development/'))


def parse_environment_definition(environment_string):
  """Parses a job's environment definition."""
  if not environment_string:
    return {}

  definitions = [environment_string.splitlines()]
  values = {}
  for definition in definitions:
    for line in definition:
      if line.startswith('#') or not line.strip():
        continue

      m = re.match('([^ =]+)[ ]*=[ ]*(.*)', line)
      if m:
        key = m.group(1).strip()
        value = m.group(2).strip()
        values[key] = value

  return values


def is_running_on_k8s() -> bool:
  """Returns whether or not we're running on K8s."""
  env_value = get_value('IS_K8S_ENV', False)
  if isinstance(env_value, str):
    return env_value.lower() == 'true'
  return bool(env_value)


def base_platform(override):
  """Return the base platform when an override is provided."""
  return override.split(':')[0]


def platform():
  """Return the operating system type, unless an override is provided."""
  environment_override = get_value('OS_OVERRIDE')
  if environment_override:
    return environment_override.upper()

  if sys.platform.startswith('win'):
    return 'WINDOWS'
  if sys.platform.startswith('linux'):
    return 'LINUX'
  if sys.platform == 'darwin':
    return 'MAC'

  raise ValueError('Unsupported platform "%s".' % sys.platform)


def remove_key(key_name):
  """Remove environment |key| and its associated value."""
  if not key_name:
    return

  if key_name not in os.environ:
    return

  del os.environ[key_name]


# Used by reset_environment to store the initial environment.
_initial_environment = None


def reset_environment():
  """Resets environment variables to their initial state. Saves the initial
    state on first call."""
  global _initial_environment
  if _initial_environment is None:
    _initial_environment = copy()
    # There is nothing to reset if we are initializing for the first time.
  else:
    # Clean current environment.
    os.environ.clear()

    # Add shared variables with values from _initial_environment.
    os.environ.update(_initial_environment)

  if is_trusted_host():
    from clusterfuzz._internal.bot.untrusted_runner import \
        environment as untrusted_env
    untrusted_env.reset_environment()


def set_common_environment_variables():
  """Sets environment variables common for different memory debugging tools."""
  # G_SLICE = always-malloc: make glib use system malloc.
  # NSS_DISABLE_UNLOAD = 1: make nss skip dlclosing dynamically loaded modules,
  # which would result in "obj:*" in backtraces.
  # NSS_DISABLE_ARENA_FREE_LIST = 1: make nss use system malloc.
  set_value('G_SLICE', 'always-malloc')
  set_value('NSS_DISABLE_UNLOAD', 1)
  set_value('NSS_DISABLE_ARENA_FREE_LIST', 1)
  set_value('NACL_DANGEROUS_SKIP_QUALIFICATION_TEST', 1)


def set_memory_tool_options(env_var, options_dict):
  """Set current memory tool options."""
  set_value(env_var, join_memory_tool_options(options_dict))


def update_symbolizer_options(tool_options, symbolize_inline_frames=False):
  """Checks and updates the necessary symbolizer options such as
  `external_symbolizer_path` and `symbolize_inline_frames`."""
  if 'external_symbolizer_path' not in tool_options:
    llvm_symbolizer_path = get_llvm_symbolizer_path()
    if llvm_symbolizer_path:
      tool_options.update({
          'external_symbolizer_path':
              _quote_value_if_needed(llvm_symbolizer_path)
      })
  if 'symbolize_inline_frames' not in tool_options:
    tool_options.update({
        'symbolize_inline_frames': str(symbolize_inline_frames).lower()
    })


def reset_current_memory_tool_options(redzone_size=0,
                                      malloc_context_size=0,
                                      leaks=True,
                                      symbolize_inline_frames=False,
                                      quarantine_size_mb=None,
                                      disable_ubsan=False):
  """Resets environment variables for memory debugging tool to default
  values."""
  # FIXME: Handle these imports in a cleaner way.
  from clusterfuzz._internal.platforms import android

  # Set common environment variable useful for memory debugging tools.
  set_common_environment_variables()

  # Set memory tool name in our environment for easy access.
  job_name = get_value('JOB_NAME')
  tool_name = get_memory_tool_name(job_name)
  set_value('MEMORY_TOOL', tool_name)

  bot_platform = platform()
  tool_options = {}

  # Default options for memory debuggin tool used.
  if tool_name in ['ASAN', 'HWASAN']:
    tool_options = get_asan_options(redzone_size, malloc_context_size,
                                    quarantine_size_mb, bot_platform, leaks,
                                    disable_ubsan)
  elif tool_name == 'KASAN':
    tool_options = get_kasan_options()
  elif tool_name == 'MSAN':
    tool_options = get_msan_options()
  elif tool_name == 'TSAN':
    tool_options = get_tsan_options()
  elif tool_name in ['UBSAN', 'CFI']:
    tool_options = get_ubsan_options()

  # Additional options. These override the defaults.
  additional_tool_options = get_value('ADDITIONAL_%s_OPTIONS' % tool_name)
  if additional_tool_options:
    tool_options.update(_parse_memory_tool_options(additional_tool_options))

  if tool_options.get('symbolize') == 1:
    update_symbolizer_options(
        tool_options, symbolize_inline_frames=symbolize_inline_frames)

  # Join the options.
  joined_tool_options = join_memory_tool_options(tool_options)
  tool_options_variable_name = '%s_OPTIONS' % tool_name
  set_value(tool_options_variable_name, joined_tool_options)

  # CFI handles various signals through the UBSan runtime, so need to set
  # UBSAN_OPTIONS explicitly. See crbug.com/716235#c25
  if tool_name == 'CFI':
    set_value('UBSAN_OPTIONS', joined_tool_options)

  # For Android, we need to set shell property |asan.options|.
  # For engine-based fuzzers, it is not needed as options variable is directly
  # passed to shell.
  if is_android(bot_platform) and not is_engine_fuzzer_job():
    android.sanitizer.set_options(tool_name, joined_tool_options)


def set_default_vars():
  """Set default environment vars and values."""
  env_file_path = os.path.join(get_value('ROOT_DIR'), 'bot', 'env.yaml')
  with open(env_file_path) as file_handle:
    env_file_contents = file_handle.read()

  env_vars_and_values = yaml.safe_load(env_file_contents)
  for variable, value in env_vars_and_values.items():
    # We cannot call set_value here.
    os.environ[variable] = str(value)


def set_bot_environment():
  """Set environment for the bots."""
  root_dir = get_value('ROOT_DIR')

  if not root_dir:
    # Error, bail out.
    return False

  # Reset our current working directory. Our's last job might
  # have left us in a non-existent temp directory.
  # Or ROOT_DIR might be deleted and recreated.
  os.chdir(root_dir)

  # Set some default directories. These can be overriden by config files below.
  bot_dir = os.path.join(root_dir, 'bot')
  if is_trusted_host(ensure_connected=False):
    worker_root_dir = os.environ['WORKER_ROOT_DIR']
    os.environ['BUILDS_DIR'] = os.path.join(worker_root_dir, 'bot', 'builds')
  else:
    os.environ['BUILDS_DIR'] = os.path.join(bot_dir, 'builds')

  os.environ['BOT_DIR'] = bot_dir
  os.environ['BUILD_URLS_DIR'] = os.path.join(bot_dir, 'build-urls')
  os.environ['LOG_DIR'] = os.path.join(bot_dir, 'logs')
  os.environ['CACHE_DIR'] = os.path.join(bot_dir, 'cache')

  inputs_dir = os.path.join(bot_dir, 'inputs')
  os.environ['INPUT_DIR'] = inputs_dir
  os.environ['CRASH_STACKTRACES_DIR'] = os.path.join(inputs_dir, 'crash-stacks')
  os.environ['FUZZERS_DIR'] = os.path.join(inputs_dir, 'fuzzers')
  os.environ['DATA_BUNDLES_DIR'] = os.path.join(inputs_dir, 'data-bundles')
  os.environ['FUZZ_INPUTS'] = os.path.join(inputs_dir, 'fuzzer-testcases')
  os.environ['FUZZ_INPUTS_MEMORY'] = os.environ['FUZZ_INPUTS']
  os.environ['FUZZ_INPUTS_DISK'] = os.path.join(inputs_dir, 'disk')
  os.environ['FUZZ_DATA'] = os.path.join(inputs_dir,
                                         'fuzzer-common-data-bundles')
  os.environ['IMAGES_DIR'] = os.path.join(inputs_dir, 'images')
  os.environ['SYMBOLS_DIR'] = os.path.join(inputs_dir, 'symbols')
  os.environ['USER_PROFILE_ROOT_DIR'] = os.path.join(inputs_dir,
                                                     'user-profile-dirs')

  # Set bot name.
  if not get_value('BOT_NAME'):
    # If not defined, default to host name.
    os.environ['BOT_NAME'] = socket.gethostname().lower()

  # Local temp directory (non-tmpfs).
  local_tmp_dir = os.path.join(bot_dir, 'tmp')

  # Set BOT_TMPDIR if not already set.
  if not get_value('BOT_TMPDIR'):
    os.environ['BOT_TMPDIR'] = local_tmp_dir

  # Add common environment variables needed by Bazel test runner.
  # See https://docs.bazel.build/versions/master/test-encyclopedia.html.
  # NOTE: Do not use a tmpfs folder as some fuzz targets don't work.
  os.environ['TEST_TMPDIR'] = local_tmp_dir
  os.environ['TZ'] = 'UTC'

  # Sets the default configuration. Can be overridden by job environment.
  set_default_vars()

  # Set environment variable from local project configuration.
  from clusterfuzz._internal.config import local_config
  local_config.ProjectConfig().set_environment()

  # Tmp: set gcloud_storage flag for android/MAC bots
  # to validate the gsutil migration on these platforms.
  if is_android() or platform() == 'MAC':
    os.environ['USE_GCLOUD_STORAGE_CP'] = 'True'
    os.environ['USE_GCLOUD_STORAGE_RSYNC'] = '1'

  # Success.
  return True


def set_local_log_only():
  """Force logs to be local-only."""

  # We set this to an empty string because currently the logs
  # module does not correctly evaluate env vars
  # (i.e., 'false' is evaluated to true).
  set_value('LOG_TO_GCP', '')
  set_value('LOG_TO_CONSOLE', 'True')


def set_tsan_max_history_size():
  """Sets maximum history size for TSAN tool."""
  tsan_options = get_value('TSAN_OPTIONS')
  if not tsan_options:
    return

  tsan_max_history_size = 7
  for i in range(tsan_max_history_size):
    tsan_options = (
        tsan_options.replace('history_size=%d' % i,
                             'history_size=%d' % tsan_max_history_size))

  set_value('TSAN_OPTIONS', tsan_options)


def set_task_id_vars(task_name, task_id=None):
  """Sets environment vars for task name and ID."""
  if not task_id:
    task_id = uuid.uuid4()
  set_value('CF_TASK_ID', task_id)
  set_value('CF_TASK_NAME', task_name)


def set_value(environment_variable, value, env=None):
  """Set an environment variable."""
  if env is None:
    env = os.environ
  value_str = str(value)
  environment_variable_str = str(environment_variable)
  value_str = value_str.replace('%ROOT_DIR%', os.getenv('ROOT_DIR', ''))
  env[environment_variable_str] = value_str

  if is_trusted_host():
    from clusterfuzz._internal.bot.untrusted_runner import \
        environment as untrusted_env
    untrusted_env.forward_environment_variable(environment_variable_str,
                                               value_str)


def get_initial_task_name():
  """Returns the name of the task that this task (postprocess or utask_main) is
  part of."""
  initial_task_payload = get_value('INITIAL_TASK_PAYLOAD')
  if initial_task_payload is None:
    return None
  return initial_task_payload.split(' ')[0]


def tool_matches(tool_name, job_name):
  """Return if the memory debugging tool is used in this job."""
  match_prefix = '(.*[^a-zA-Z]|^)%s'
  matches_tool = re.match(match_prefix % tool_name.lower(), job_name.lower())
  return bool(matches_tool)


def appengine_noop(func):
  """Wrap a function into no-op and return None if running on App Engine."""

  @functools.wraps(func)
  def wrapper(*args, **kwargs):
    if is_running_on_app_engine():
      return None

    return func(*args, **kwargs)

  return wrapper


def bot_noop(func):
  """Wrap a function into no-op and return None if running on bot."""

  @functools.wraps(func)
  def wrapper(*args, **kwargs):
    is_bot = not is_running_on_app_engine()
    if is_bot:
      return None

    return func(*args, **kwargs)

  return wrapper


def is_local_development():
  """Return True if running in local development environment (e.g. running
  a bot locally, excludes tests)."""
  return bool(get_value('LOCAL_DEVELOPMENT') and not get_value('PY_UNITTESTS'))


def is_production():
  """Returns True if there are no environmental indicators
  of local development ocurring."""
  return not (is_local_development() or get_value('UNTRUSTED_RUNNER_TESTS') or
              get_value('LOCAL_DEVELOPMENT') or get_value('UTASK_TESTS'))


def local_noop(func):
  """Wrap a function into no-op and return None if running in local
  development environment."""

  @functools.wraps(func)
  def wrapper(*args, **kwargs):
    if (is_local_development() or is_running_on_app_engine_development()):
      return None

    return func(*args, **kwargs)

  return wrapper


def is_ephemeral():
  """Return whether or not we are an ephemeral bot."""
  return get_value('EPHEMERAL')


def is_android(plt: str | None = None) -> bool:
  """Return True if we are on android platform."""
  return 'ANDROID' in (plt or platform()).upper()


def is_android_auto(plt=None):
  """Return True if we are on automotive platform."""
  return 'ANDROID_AUTO' in (plt or platform())


def is_android_cuttlefish(plt=None):
  """Return True if we are on android cuttlefish platform."""
  return 'ANDROID_X86' in (plt or platform())


def is_android_emulator():
  """Return True if the bot pulls from the ANDROID_EMULATOR task queue.

  Physical Trusty phones currently share OS_OVERRIDE=ANDROID_EMULATOR with
  virtual emulators for queue routing and Trusty crash/recovery hooks. Use
  is_android_real_device() to check for a physical USB Android bot (or
  uses_virtual_android_connection() in Android-only paths).
  """
  return 'ANDROID_EMULATOR' in get_platform_group()


def uses_virtual_android_connection() -> bool:
  """Return True if the target Android device connects without host USB.

  Assumes `host:port` serials are virtual or Cuttlefish (TCP-forwarded physical
  phones would also match). Intended for Android-specific paths (such as ADB USB
  lookup/reset) and does not check is_android(), so callers with unset
  OS_OVERRIDE still classify a physical ANDROID_SERIAL as USB. Cross-platform
  callers should use is_android_real_device() instead.
  """
  if is_android_cuttlefish():
    return True
  serial = get_value('ANDROID_SERIAL')
  if not serial:
    return is_android_emulator()
  if serial.startswith('usb:'):
    return False
  return serial.startswith('emulator-') or ':' in serial


def is_android_real_device() -> bool:
  """Return True if the bot controls a physical USB-attached Android device."""
  return is_android() and not uses_virtual_android_connection()


def is_lib():
  """Whether or not we're in libClusterFuzz."""
  return get_value('LIB_CF')


def is_i386(job_type):
  return '_i386' in job_type


def if_redis_available(func):
  """Wrap a function if redis is available and return None if not."""

  @functools.wraps(func)
  def wrapper(*args, **kwargs):
    if get_value('REDIS_HOST'):
      return func(*args, **kwargs)

    return None

  return wrapper


def is_testcase_deprecated(platform_id=None):
  """Whether or not the device or branch is deprecated."""

  if is_android(
      platform_id.upper()) and not is_android_cuttlefish(platform_id.upper()):
    # FIXME: Handle these imports in a cleaner way.
    from clusterfuzz._internal.platforms import android

    return android.util.is_testcase_deprecated(platform_id)

  return False


def can_testcase_run_on_platform(testcase_platform_id, current_platform_id):
  """Whether or not the testcase can run on the current platform."""
  if not is_android(testcase_platform_id.upper()) or not is_android(
      current_platform_id.upper()):
    return False

  if is_android_cuttlefish(
      testcase_platform_id.upper()) and is_android_cuttlefish(
          current_platform_id.upper()):
    return True

  if is_android(testcase_platform_id.upper()):
    # FIXME: Handle these imports in a cleaner way.
    from clusterfuzz._internal.platforms import android

    return android.util.can_testcase_run_on_platform(testcase_platform_id,
                                                     current_platform_id)

  return False


def is_tworker():
  return get_value('TWORKER', False)


def is_running_unit_tests() -> bool:
  """Returns whether or not we're running unit tests."""
  return get_value('PY_UNITTESTS', False)
