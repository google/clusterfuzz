# Copyright 2020 Google LLC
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
"""Stack parsing module."""
import dataclasses
import enum
import os
import re
import string
import subprocess

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.linux.lkl import constants as lkl_constants
from clusterfuzz._internal.system import environment

from .constants import *


class CrashPriority(enum.IntEnum):
  """Priority tiers for selecting among competing crashes in one log."""
  NONE = 0
  NON_SECURITY = 1
  TIMEOUT = 2
  ASSERT = 3
  GENERIC_SECURITY = 4
  SECURITY = 5
  V8_SANDBOX_VIOLATION = 6


# Types crash_analyzer.is_security_issue does not demote without a trailing
# sanitizer signal/breakpoint marker, though existing tests expect non-security
# behavior. TODO: move these into crash_analyzer.CRASH_TYPES_NON_SECURITY once
# standalone Abort/V8 API error security flags are updated.
_NON_SECURITY_RANK_TYPES = frozenset({
    'Abort',
    'V8 API error',
})


class CrashInfo:
  """Parsed crash information."""

  def __init__(self):
    self.crash_type = ''
    self.crash_address = ''
    self.crash_state = ''
    self.crash_stacktrace = ''
    self.crash_categories = set()
    self.frame_count = 0
    self.process_name: str | None = None
    self.process_died = False

    # Following fields are for internal use only and subject to change. Do not
    # rely on these.
    self.frames = []
    self.last_frame_id = -1
    self.raw_frames = []

    # Additional tracking for Java bugs.
    self.found_java_exception = False

    # Additional tracking for bad casts.
    self.found_bad_cast_crash_end_marker = False

    # Additional tracking for check failures.
    self.check_failure_source_file = ''

    # Additional tracking for fatal errors.
    self.fatal_error_occurred = False

    # Additional tracking for lkl bugs.
    self.lkl_kernel_build_id = None

    # Additional tracking for fuzzing directory frames,
    self.fuzzer_dir_frames = 0

    self.is_kasan = False
    self.is_lkl = False
    self.is_golang = False
    self.is_python = False
    self.is_js = False
    self.found_python_crash = False
    self.found_golang_crash = False
    self.found_android_kernel_crash = False
    self.is_trusty = False


@dataclasses.dataclass
class _Candidate:
  """Isolated crash record and its slice [start_line, end_line) in the log."""
  info: CrashInfo
  start_line: int
  end_line: int
  is_android_fatal: bool = False


def _new_candidate(template: CrashInfo) -> CrashInfo:
  """Return a fresh CrashInfo carrying only log-wide context."""
  candidate = CrashInfo()
  candidate.crash_stacktrace = template.crash_stacktrace
  candidate.is_kasan = template.is_kasan
  candidate.is_lkl = template.is_lkl
  candidate.is_golang = template.is_golang
  candidate.is_python = template.is_python
  candidate.is_js = template.is_js
  candidate.is_trusty = template.is_trusty
  candidate.lkl_kernel_build_id = template.lkl_kernel_build_id
  return candidate


def _filter_stack_frame(stack_frame):
  """Filter stack frame."""
  # Filter out anonymous namespaces.
  anonymous_namespaces = [
      'non-virtual thunk to ',
      '(anonymous namespace)::',
      '`anonymous namespace\'::',
  ]
  for ns in anonymous_namespaces:
    stack_frame = stack_frame.replace(ns, '')

  # Rsplit around '!', without splitting C++ operator!=.
  stack_frame = re.split(r'!(?!=)', stack_frame)[-1]

  # Lsplit around '(', '['.
  m = re.match(r'(.*?)[\(\[].*', stack_frame)
  if m and m.group(1):
    return m.group(1).strip()

  # Lsplit around ' '.
  stack_frame = stack_frame.strip().split(' ')[0]

  return stack_frame


class StackParser:
  """Stack parser."""

  def __init__(self,
               symbolized=True,
               detect_ooms_and_hangs=True,
               detect_v8_runtime_errors=False,
               custom_stack_frame_ignore_regexes=None,
               fuzz_target=None,
               include_ubsan=True):

    if not custom_stack_frame_ignore_regexes:
      custom_stack_frame_ignore_regexes = []

    self.stack_frame_ignore_regex = re.compile(
        r'(%s)' % '|'.join(STACK_FRAME_IGNORE_REGEXES +
                           custom_stack_frame_ignore_regexes))

    self.stack_frame_ignore_regex_if_symbolized = re.compile(
        r'(%s)' % '|'.join(STACK_FRAME_IGNORE_REGEXES_IF_SYMBOLIZED))

    self.detect_ooms_and_hangs = detect_ooms_and_hangs
    self.detect_v8_runtime_errors = detect_v8_runtime_errors
    self.symbolized = symbolized
    self.fuzz_target = fuzz_target
    self.include_ubsan = include_ubsan

  def ignore_stack_frame(self, stack_frame):
    """Return true if stack frame should not used in determining the
    crash state."""
    # No data, should ignore.
    if not stack_frame:
      return True

    # Too short of a stack frame, nothing to do.
    if len(stack_frame) < 3:
      return True

    # Normalize path separator in stack frame, this allows to ignore strings
    # properly cross-platform.
    normalized_stack_frame = stack_frame.replace('\\', '/')

    # Check if the stack frame matches one of the ignore list regexes.
    if self.stack_frame_ignore_regex.match(normalized_stack_frame):
      return True

    if self.symbolized and self.stack_frame_ignore_regex_if_symbolized.match(
        normalized_stack_frame):
      return True

    return False

  def get_rank(self,
               crash_type: str,
               crash_address: str = '',
               stacktrace: str = '') -> int:
    """Return the priority rank of a crash candidate."""
    if not crash_type:
      return CrashPriority.NONE
    if crash_type == 'V8 sandbox violation':
      return CrashPriority.V8_SANDBOX_VIOLATION
    if crash_type == 'Timeout':
      return CrashPriority.TIMEOUT
    if crash_type in _NON_SECURITY_RANK_TYPES:
      # Route through crash_analyzer so FuzzerSecurityIssue*, null-PC, and
      # MiraclePtr-Protected markers in the candidate slice still apply.
      check_type = 'Fatal-signal'
    else:
      check_type = crash_type
    if not crash_analyzer.is_security_issue(stacktrace, check_type,
                                            crash_address):
      return CrashPriority.NON_SECURITY
    if (crash_type in crash_analyzer.GENERIC_CRASH_TYPES or
        crash_type in ('SIGSEGV', 'Segv on unknown address', 'GPU failure')):
      return CrashPriority.GENERIC_SECURITY
    if crash_type in ('ASSERT', 'DCHECK failure', 'CHECK failure',
                      'Security DCHECK failure'):
      return CrashPriority.ASSERT
    return CrashPriority.SECURITY

  def _select_best_candidate(self, candidates: list[_Candidate],
                             lines: list[str]) -> _Candidate | None:
    """Return the highest-ranked candidate (first wins ties)."""
    if len(candidates) <= 1:
      return candidates[0] if candidates else None

    def score(candidate: _Candidate) -> tuple[int, bool, bool, bool]:
      info = candidate.info
      candidate_trace = '\n'.join(
          lines[candidate.start_line:candidate.end_line])
      rank = self.get_rank(info.crash_type, info.crash_address, candidate_trace)
      # Prefer parsed frames, then non-empty state/process name, then debuggerd
      # tombstones over "Fatal signal" summaries (which tie when #00 pc frames
      # are unparsed, as in unsymbolized Android MTE logs).
      return (rank, bool(info.raw_frames),
              bool(info.crash_state.strip() or info.process_name),
              not candidate.is_android_fatal)

    return max(candidates, key=score)

  def update_crash_type(self, state: CrashInfo, new_type):
    # Ranking runs post-parse via get_rank.
    if new_type is not None:
      state.crash_type = new_type

  def update_state_on_match(self,
                            compiled_regex: re.Pattern,
                            line: str,
                            state: CrashInfo,
                            new_type=None,
                            new_state=None,
                            new_frame_count=None,
                            new_address=None,
                            address_from_group=None,
                            type_from_group=None,
                            state_from_group=None,
                            address_filter=lambda s: s,
                            type_filter=lambda s: s,
                            reset=False,
                            match: re.Match | None = None) -> re.Match | None:
    """Update the specified parts of the state if we have a match."""
    if match is None:
      match = compiled_regex.match(line)
    if not match:
      return None

    if reset:
      state.crash_address = ''
      state.crash_state = ''
      state.frame_count = 0
      state.fuzzer_dir_frames = 0

    # Direct updates.
    self.update_crash_type(state, new_type)

    if new_state is not None:
      state.crash_state = new_state

    if new_frame_count is not None:
      state.frame_count = new_frame_count

    if new_address is not None:
      state.crash_address = new_address

    # Updates from match groups.
    if type_from_group is not None:
      self.update_crash_type(state,
                             type_filter(match.group(type_from_group)).strip())

    if address_from_group is not None:
      state.crash_address = address_filter(
          match.group(address_from_group)).strip()

    if state_from_group is not None:
      state.crash_state = match.group(state_from_group)

    return match

  def add_frame_on_match(self,
                         compiled_regex: re.Pattern,
                         line: str,
                         state: CrashInfo,
                         group=0,
                         frame_filter=_filter_stack_frame,
                         demangle=False,
                         can_ignore=True,
                         frame_spec=None,
                         frame_override_func=None):
    """Add a frame to the crash state if we have a match on this line."""
    match = compiled_regex.match(line)
    if not match:
      return None

    frame = match.group(group).strip()

    # Strip out unneeded structure. Remove this hack after modularizing tools.
    for regex in STRIP_STRUCTURE_REGEXES:
      structure_match = regex.match(frame)
      if structure_match:
        frame = structure_match.group(1)
        break

    if demangle and environment.is_posix():
      if '\x00' in frame:
        # We can't pass the frame as an argument (will be a ValueError) and if
        # there's a NULL in the "frame" it's probably not actually a frame.
        return None
      pipe = subprocess.Popen(
          ['c++filt', '-n', frame],
          stdin=subprocess.PIPE,
          stdout=subprocess.PIPE)
      frame, _ = pipe.communicate()
      frame = frame.decode('utf-8')

    # Try to parse the frame with the various stackframes.
    frame_struct = None
    if frame_spec is not None:
      frame_struct = frame_spec.parse_stack_frame(match)

      # Account for case when we have no symbols and hence don't want to strip
      # anonymous namespaces in the crash state.
      if (frame_struct and frame_struct.module_offset and
          not frame_struct.function_name):

        def new_frame_filter(s):
          return s

        frame_filter = new_frame_filter

      # Update stacktrace frames list with frame struct.
      new_thread = state.last_frame_id < 0
      try:
        # We have a 'frame_id' group, so pull the ID and check if we need to
        # start a new thread. Also update last_frame_id accordingly.
        frame_id = int(match.group('frame_id').strip())
        if frame_id < state.last_frame_id:
          new_thread = True
        state.last_frame_id = frame_id
      except IndexError:
        # If there is not 'frame_id' group, just stick everything into one
        # thread.
        state.last_frame_id += 1

      if new_thread:
        state.frames.append([])
      state.frames[-1].append(frame_struct)

    if frame_override_func:
      frame = frame_override_func(frame, frame_struct)

    # If we are ignoring a frame, we still have a match. Don't add it to the
    # state, but notify the caller that we found something.
    if can_ignore and self.ignore_stack_frame(frame):
      return match

    # Filter the frame and add to a list.
    filtered_frame = frame_filter(frame)
    state.raw_frames.append(filtered_frame)

    # Update the crash state only if we need more frames.
    if state.frame_count < MAX_CRASH_STATE_FRAMES:
      state.crash_state += filtered_frame + '\n'
      state.frame_count += 1
      if FUZZER_DIR_REGEX.match(line):
        state.fuzzer_dir_frames += 1

    return match

  def update_state_on_check_failure(self, state, line, regex, crash_type):
    """Update the state if the crash is a CHECK failure."""
    check_match = self.update_state_on_match(
        regex, line, state, new_type=crash_type, reset=True, new_frame_count=1)
    if check_match:
      failure_string = fix_check_failure_string(check_match.group(2))
      source_file = fix_filename_string(check_match.group(1))
      state.crash_state = '%s in %s\n' % (failure_string, source_file)

  def match_assert(self, line, state, regex, group=1):
    """Match an assert."""
    assert_match = self.update_state_on_match(
        regex, line, state, new_type='ASSERT', new_frame_count=1)
    if assert_match and assert_match.group(group):
      # For asserts, we want to actually use the match as the crash state.
      state.crash_state = assert_match.group(group) + '\n'

  def filter_crash_parameters(self, state):
    """Normalize crash parameters into generic format regardless of the tool
    used."""
    # Filter crash state represented in |state|.
    # Remove non-printable chars from crash state.
    state.crash_state = ''.join(
        s for s in state.crash_state if s in string.printable)

    # Shorten JNI messages.
    if JNI_ERROR_STRING in state.crash_state:
      state.crash_state = state.crash_state.replace(JNI_ERROR_STRING, 'JNI:')

    if self.symbolized:
      # Normalize addresses and numbers in crash_state.
      # Skip normalization for V8 correctness failures, which use the crash
      # state to store metadata containing numbers.
      if state.crash_type not in ['V8 correctness failure']:
        state.crash_state = filter_addresses_and_numbers(state.crash_state)

      # Truncate each line in the crash state to avoid excessive length.
      original_crash_state = state.crash_state
      state.crash_state = ''
      for line in original_crash_state.splitlines():
        # Exclude bad-cast line for bad cast testcases.
        # FIXME: Find a way to make bad-cast lines shorter and then remove this.
        if line.startswith('Bad-cast'):
          state.crash_state += line + '\n'
        else:
          state.crash_state += line[:LINE_LENGTH_CAP] + '\n'

    # Don't return an empty crash state if we have a crash type. Use the
    # process name or fuzz target if available, or set to 'NULL'.
    if state.crash_type and not state.crash_state.strip():
      state.crash_state = state.process_name or self.fuzz_target or 'NULL'

    # For timeout, OOMs, const-input-overwrites in fuzz targets, force use of
    # fuzz target name since stack itself is not usable for deduplication.
    if self.fuzz_target and state.crash_type in [
        'Out-of-memory', 'Timeout', 'Overwrites-const-input'
    ]:
      state.crash_state = self.fuzz_target

    # Add a trailing \n if it does not exist in crash state.
    if (state.crash_state and state.crash_state != 'NULL' and
        state.crash_state[-1] != '\n'):
      state.crash_state += '\n'

    # Normalize access size parameter if greater than 16 bytes.
    m = re.match('([^0-9]+)([0-9]+)', state.crash_type, re.DOTALL)
    if m:
      num = int(m.group(2))
      if num > 16:
        num = '{*}'

      state.crash_type = (
          state.crash_type[:len(m.group(1))] + str(num) +
          state.crash_type[m.end():])

    # On some platforms crash address is unnecessarily long. We can truncate it.
    if (state.crash_address.startswith('0x0000') and
        len(state.crash_address) == 18):
      state.crash_address = '0x%s' % state.crash_address[len('0x0000'):]

    # Report null dereferences as such.
    if state.crash_address and state.crash_type.startswith('UNKNOWN'):
      int_crash_address = crash_analyzer.address_to_integer(state.crash_address)
      if crash_analyzer.is_null_dereference(int_crash_address):
        state.crash_type = state.crash_type.replace('UNKNOWN',
                                                    'Null-dereference')

    return state

  def remove_lkl_kernel_times_and_set_params(self, state, crash_data):
    """Filter kernel time from crash_data if LKL."""
    result = ''
    for line in crash_data.splitlines():
      clean_line = ANDROID_KERNEL_TIME_REGEX.sub('', line)
      result += clean_line + '\n'
      if not state.lkl_kernel_build_id:
        match = lkl_constants.LINUX_VERSION_REGEX_LKL.match(clean_line)
        if match:
          state.lkl_kernel_build_id = match.group(2)
    return result

  @staticmethod
  def split_stacktrace(stacktrace: str):
    """Split stacktrace by line, and handle special cases."""
    # Fix a known malformed traceback pattern:
    # A newline character is missing between the important crash info line and
    # an ignorable sanitizer output line.
    # Insert the newline char back between them so that the crash info can be
    # preserved for parsing later.
    stacktrace = re.sub(CONCATENATED_SAN_DEADLYSIGNAL_REGEX,
                        SPLIT_CONCATENATED_SAN_DEADLYSIGNAL_REGEX, stacktrace)
    return stacktrace.splitlines()

  def parse(self, stacktrace: str) -> CrashInfo:
    """Parse a stacktrace."""
    state = CrashInfo()
    state.crash_stacktrace = stacktrace
    state.is_kasan = 'KASAN' in stacktrace
    state.is_lkl = lkl_constants.LINUX_KERNEL_MODULE_STACK_TRACE in stacktrace
    state.is_golang = '.go:' in stacktrace
    state.is_python = '.py", line' in stacktrace
    state.is_js = 'Uncaught Exception: Jazzer.js' in stacktrace
    state.is_trusty = 'Trusted App crash stacktrace' in stacktrace

    # For Android LKL (and potentially kernel output), the KASAN crash may start
    # with the time since boot.  We need to remove this so that our regexes
    # match.
    # We also want to set the kernel build id here since we are already walking
    # line by line.
    if state.is_lkl:
      stacktrace = self.remove_lkl_kernel_times_and_set_params(
          state, stacktrace)

    split_crash_stacktrace = StackParser.split_stacktrace(stacktrace)

    if state.is_python:
      split_crash_stacktrace = reverse_python_stacktrace(split_crash_stacktrace)

    candidates: list[_Candidate] = []
    first_v8_banner_line: int | None = None
    start_line: int | None = None
    is_android_fatal = False
    current_line = 0

    def seal_candidate(end_line: int) -> None:
      nonlocal state, start_line, is_android_fatal
      if state.crash_type:
        header_line = end_line if start_line is None else start_line
        candidates.append(
            _Candidate(state, header_line, end_line, is_android_fatal))
        state = _new_candidate(state)
      start_line = None
      is_android_fatal = False

    def start_candidate() -> None:
      nonlocal start_line
      if start_line == current_line:
        return
      seal_candidate(current_line)
      start_line = current_line

    def match_header(compiled_regex: re.Pattern[str], text: str,
                     **kwargs) -> re.Match[str] | None:
      match = compiled_regex.match(text)
      if not match:
        return None
      start_candidate()
      return self.update_state_on_match(
          compiled_regex, text, state, match=match, **kwargs)

    for line_idx, line in enumerate(split_crash_stacktrace):
      current_line = line_idx

      if should_ignore_line_for_crash_processing(line, state):
        continue

      # Bail out from crash paramater parsing if we detect this is a
      # out-of-memory signature.
      if not self.detect_ooms_and_hangs and OUT_OF_MEMORY_REGEX.match(line):
        return CrashInfo()

      # Ignore aborts, breakpoints, ills and traps after certain crash types
      # listed in IGNORE_CRASH_TYPES_FOR_ABRT_BREAKPOINT_AND_ILLS. The first
      # crash type is more specific and should be kept.
      if (SAN_ABRT_REGEX.match(line) or SAN_BREAKPOINT_REGEX.match(line) or
          SAN_ILL_REGEX.match(line) or SAN_TRAP_REGEX.match(line)):
        if state.crash_type in IGNORE_CRASH_TYPES_FOR_ABRT_BREAKPOINT_AND_ILLS:
          continue

      # Assertions always come first, before the actual crash stacktrace.
      # However if we already have a kernel crash, we don't want to
      # replace it with the ASSERT.
      if not state.crash_type.startswith('Kernel failure'):
        for assert_regex, assert_group in (
            (ASSERT_REGEX, 1),
            (ASSERT_REGEX_GOOGLE, 2),
            (ASSERT_REGEX_GLIBC, 1),
            (ASSERT_REGEX_GLIBC_SUFFIXED, 1),
            (RUST_ASSERT_REGEX, 1),
        ):
          if assert_regex.match(line):
            start_candidate()
            self.match_assert(line, state, assert_regex, group=assert_group)

      # ASSERT_NOT_REACHED prints a single line error then triggers a crash. We
      # set the crash state here, but look for the stack after a crash on an
      # unknown address.
      match_header(
          ASSERT_NOT_REACHED_REGEX,
          line,
          new_type='ASSERT_NOT_REACHED',
          reset=True)

      # Platform specific: Linux gdb crash type format.
      match_header(
          LINUX_GDB_CRASH_TYPE_REGEX,
          line,
          type_from_group=1,
          type_filter=lambda s: s.upper())

      # Platform specific: Linux gdb crash address format.
      self.update_state_on_match(
          LINUX_GDB_CRASH_ADDRESS_REGEX, line, state, address_from_group=1)

      # Platform specific: Linux gdb crash address format no registers
      self.update_state_on_match(
          LINUX_GDB_CRASH_ADDRESS_NO_REGISTERS_REGEX,
          line,
          state,
          address_from_group=1)

      # Platform specific: Mac gdb style crash address format.
      self.update_state_on_match(
          MAC_GDB_CRASH_ADDRESS_REGEX, line, state, address_from_group=1)

      # Platform specific: Windows cdb style crash type and address format.
      if match_header(
          WINDOWS_CDB_CRASH_TYPE_ADDRESS_REGEX,
          line,
          type_from_group=1,
          address_from_group=2,
          type_filter=lambda s: s.upper()):
        # Use a consistent format for CDB stacks.
        state.crash_address = '0x%s' % state.crash_address

      # MemorySanitizer / ThreadSanitizer crashes.
      # Make sure to skip the end marker |SUMMARY:|.
      if ' suppressions' not in line and ' warnings' not in line:
        match_header(
            MSAN_TSAN_REGEX,
            line,
            reset=True,
            type_from_group=2,
            type_filter=lambda s: s.capitalize())

      # LSan can report multiple stacks, so do not clear existing state unless
      # this is a report for an indirect leak. Direct leaks are higher priority.
      if not state.crash_type or state.crash_type == 'Indirect-leak':
        self.update_state_on_match(
            LSAN_DIRECT_LEAK_REGEX,
            line,
            state,
            new_type='Direct-leak',
            reset=True)

      # It's possible that we have a cycle that causes us to only detect
      # indirect leaks, and LSan reports them after any direct leaks. If an
      # indirect leak accompanies a direct leak, we don't care about it.
      if not state.crash_type:
        self.update_state_on_match(
            LSAN_INDIRECT_LEAK_REGEX,
            line,
            state,
            new_type='Indirect-leak',
            reset=True)

      # UndefinedBehavior Sanitizer VPTR (bad-cast) crash.
      if not state.crash_type and self.include_ubsan:
        ubsan_vptr_match = self.update_state_on_match(
            UBSAN_VPTR_REGEX,
            line,
            state,
            new_type='Bad-cast',
            new_frame_count=0,
            address_from_group=3)
        if ubsan_vptr_match:
          state.crash_state = 'Bad-cast to %s' % (
              ubsan_vptr_match.group(4)).strip("'")
          state.found_bad_cast_crash_end_marker = False

      # Get source type information for bad-cast.
      if (state.crash_type == 'Bad-cast' and
          not state.found_bad_cast_crash_end_marker):
        downcast_match = UBSAN_VPTR_INVALID_DOWNCAST_REGEX.match(line)
        if not downcast_match:
          downcast_match = CFI_INVALID_DOWNCAST_REGEX.match(line)
        if downcast_match:
          state.crash_state += ' from %s' % (downcast_match.group(1)).strip("'")
          state.found_bad_cast_crash_end_marker = True

        if (UBSAN_VPTR_INVALID_VPTR_REGEX.match(line) or
            CFI_INVALID_VPTR_REGEX.match(line)):
          state.crash_state += ' from invalid vptr'
          state.found_bad_cast_crash_end_marker = True

        if CFI_FUNC_DEFINED_HERE_REGEX.match(line):
          state.found_bad_cast_crash_end_marker = True

        # Ubsan's -fsanitize=vptr crash extra info for member access.
        invalid_offset_match = UBSAN_VPTR_INVALID_OFFSET_REGEX.match(line)
        if invalid_offset_match:
          state.crash_state += (' from base class subobject at offset %s' %
                                invalid_offset_match.group(1))
          state.found_bad_cast_crash_end_marker = True

        if state.found_bad_cast_crash_end_marker:
          state.crash_state += '\n'
          state.frame_count += 1

      # CFI bad-cast crash.
      if not state.crash_type:
        cfi_bad_cast_match = self.update_state_on_match(
            CFI_ERROR_REGEX,
            line,
            state,
            new_type='Bad-cast',
            new_frame_count=0)
        if cfi_bad_cast_match:
          state.crash_state = 'Bad-cast to %s' % (
              cfi_bad_cast_match.group(2).strip("'"))
          if cfi_bad_cast_match.group(4):
            state.crash_address = cfi_bad_cast_match.group(4)
          state.found_bad_cast_crash_end_marker = False

      # CFI bad-cast crash without extra debugging information.
      if not state.crash_type:
        self.update_state_on_match(
            CFI_NODEBUG_ERROR_MARKER_REGEX,
            line,
            state,
            new_type='Bad-cast',
            new_frame_count=0)

      # Golang stacktraces. Needs to be done before the other UBSan crash as
      # it uses the same pattern of "runtime error:".
      if state.is_golang:
        for golang_crash_regex, golang_crash_type in GOLANG_CRASH_TYPES_MAP:
          if match_header(golang_crash_regex, line, new_type=golang_crash_type):
            state.found_golang_crash = True
            state.crash_state = ''
            state.frame_count = 0
            continue

      # Other UndefinedBehavior Sanitizer crash.
      ubsan_runtime_match = UBSAN_RUNTIME_ERROR_REGEX.match(line)
      if ubsan_runtime_match and not state.crash_type and self.include_ubsan:
        reason = ubsan_runtime_match.group(2)
        state.crash_type = 'UNKNOWN'

        for ubsan_crash_regex, ubsan_crash_type in UBSAN_CRASH_TYPES_MAP:
          if self.update_state_on_match(
              ubsan_crash_regex, reason, state, new_type=ubsan_crash_type):
            break

        if state.crash_type == 'UNKNOWN':
          logs.error(
              f'Unknown UBSan crash type: {reason}',
              crash_line=line,
              is_golang=state.is_golang)

        state.crash_address = ''
        state.crash_state = ''
        state.frame_count = 0

      # AddressSanitizer for memory overlap crash.
      match_header(
          ASAN_MEMCPY_OVERLAP_REGEX,
          line,
          new_type='Memcpy-param-overlap',
          reset=True,
          address_from_group=2)

      # Python stacktraces.
      if state.is_python:
        for python_crash_regex, python_crash_type in PYTHON_CRASH_TYPES_MAP:
          if match_header(python_crash_regex, line, new_type=python_crash_type):
            state.found_python_crash = True
            state.crash_state = ''
            state.frame_count = 0
            continue

      if state.is_js:
        if match_header(
            JAZZER_JS_UNCAUGHT_EXCEPTION, line, new_type='Uncaught exception'):
          state.found_python_crash = True
          state.crash_state = ''
          state.frame_count = 0
          continue

      if state.is_trusty and not state.crash_type:
        state.crash_type = 'Trusted app crash'

      # Sanitizer SEGV crashes.
      segv_match = SAN_SEGV_REGEX.match(line)
      if segv_match:
        temp_crash_address = segv_match.group(3)
        if 'ASSERT' in state.crash_type:
          # When an ASSERT triggers an expected SEGV trap, keep collecting its
          # stack frames on the ASSERT candidate instead of starting a new one.
          int_crash_address = crash_analyzer.address_to_integer(
              temp_crash_address)
          if (crash_analyzer.is_assert_crash_address(int_crash_address) or
              SAN_SIGNAL_REGEX.match(stacktrace)):
            continue

        start_candidate()
        self.update_crash_type(state, 'UNKNOWN')
        state.crash_address = temp_crash_address
        state.crash_state = ''
        state.frame_count = 0
        continue

      # AddressSanitizer free on non malloc()-ed address.
      if match_header(
          ASAN_INVALID_FREE_REGEX,
          line,
          new_type='Invalid-free',
          reset=True,
          address_from_group=1):
        continue

      # AddressSanitizer double free crash.
      if match_header(
          ASAN_DOUBLE_FREE_REGEX,
          line,
          new_type='Heap-double-free',
          reset=True,
          address_from_group=3):
        continue

      # Sanitizer floating point exception.
      if match_header(
          SAN_FPE_REGEX, line, new_type='Floating-point-exception', reset=True):
        continue

      # Sanitizer regular crash (includes ills, abrt, etc).
      # However if we have a Go, Python, or Kernel crash, don't replace
      # this with sanitizer signal handler failure.
      if (not state.crash_type.startswith('Kernel failure') and
          not state.found_golang_crash and not state.found_python_crash):
        match_header(
            SAN_ADDR_REGEX,
            line,
            type_from_group=2,
            address_from_group=4,
            reset=True,
            type_filter=fix_sanitizer_crash_type)

      # Windows formats and surfaces ILL differently from Linux/Posix
      # Update crash type for consistency.
      match_header(WINDOWS_SAN_ILL_REGEX, line, new_type='Ill', reset=False)

      # Overwrite Unknown-crash type with more generic UNKNOWN type.
      if state.crash_type == 'Unknown-crash':
        state.crash_type = 'UNKNOWN'

      # Sanitizer SEGV type for unknown crashes.
      segv_type_match = SAN_SEGV_CRASH_TYPE_REGEX.match(line)
      if segv_type_match and state.crash_type == 'UNKNOWN':
        segv_type = segv_type_match.group(1)
        if segv_type != 'UNKNOWN':
          state.crash_type += ' ' + segv_type

      # Sanitizer crash type and address format.
      if (not state.is_kasan and state.crash_type and
          '\n' not in state.crash_type):
        crash_type_and_address_match = self.update_state_on_match(
            SAN_CRASH_TYPE_ADDRESS_REGEX, line, state, address_from_group=3)
        if (crash_type_and_address_match and
            not state.crash_type.startswith('UNKNOWN')):
          state.crash_type += '\n%s %s' % (crash_type_and_address_match.group(
              1).upper(), crash_type_and_address_match.group(2))

      # Android SEGVs. Start a fresh candidate per header; selection prefers
      # debuggerd tombstones over "Fatal signal" summaries on equal-rank ties.
      android_segv_match = ANDROID_SEGV_REGEX.match(line)
      if android_segv_match:
        start_candidate()
        is_android_fatal = 'Fatal signal' in line
        self.update_state_on_match(
            ANDROID_SEGV_REGEX,
            line,
            state,
            new_type='UNKNOWN',
            reset=True,
            match=android_segv_match)
        state.found_java_exception = False

        # If the line indicates an MTE SEGV (SEGV_MTESERR), extract the
        # access type using regex and set crash_type to "Tag-mismatch"
        # with the access type (defaulting to empty if absent).
        if 'SEGV_MTESERR' in line:
          suffix = '' if is_android_fatal else (android_segv_match.group(2) or
                                                '')
          self.update_crash_type(state, f'Tag-mismatch{suffix}')

        # Set the crash address for SEGVs.
        if 'SIGSEGV' in line:
          state.crash_address = android_segv_match.group(1)
          if not state.crash_address.startswith('0x'):
            state.crash_address = '0x%s' % state.crash_address

        # Set process name (if available).
        process_name_match = ANDROID_PROCESS_NAME_REGEX.match(
            android_segv_match.group(2))
        if process_name_match:
          state.process_name = process_name_match.group(1).capitalize()

      if (state.crash_type not in
          IGNORE_CRASH_TYPES_FOR_ABRT_BREAKPOINT_AND_ILLS):
        # Android SIGTRAP handling
        self.update_state_on_match(
            ANDROID_SIGTRAP_REGEX,
            line,
            state,
            new_type='Trap',
            address_from_group=1)

        # Android SIGABRT handling.
        self.update_state_on_match(
            ANDROID_SIGABRT_REGEX,
            line,
            state,
            new_type='Abort',
            new_address='')

      #Android Abort handling
      android_abort_match = match_header(
          ANDROID_ABORT_REGEX, line, new_type='CHECK failure', new_address='')
      if android_abort_match:
        state.found_java_exception = True
        abort_string = android_abort_match.group(1)
        parts = abort_string.split(' ', 1)
        if len(parts) == 2:
          check_failure_string = parts[1]
          filename_without_fatal = parts[0].replace('FATAL:', '')
          stack_frame = '%s in %s' % (
              fix_check_failure_string(check_failure_string),
              fix_filename_string(filename_without_fatal))
        else:
          stack_frame = fix_check_failure_string(abort_string)
        state.crash_state = stack_frame + '\n'
        state.frame_count = 1

      # Android kernel errors are only checked if this is not a KASan build.
      # Otherwise, we might overwrite the KASan report which contains more
      # useful information.
      if not state.is_kasan:
        match_header(
            ANDROID_KERNEL_ERROR_REGEX,
            line,
            new_type='Kernel failure',
            reset=True,
            type_from_group=3,
            type_filter=get_fault_description_for_android_kernel)

        # Kernel Panic
        match_header(
            KERNEL_PANIC,
            line,
            new_type='Kernel failure',
            reset=True,
            type_from_group=1,
            type_filter=filter_kernel_panic_crash_type)

      match_header(
          KERNEL_BUG,
          line,
          new_type='Kernel failure',
          type_from_group=1,
          type_filter=filter_kasan_crash_type)

      # Generic KASan errors.
      if match_header(
          KASAN_CRASH_TYPE_ADDRESS_REGEX,
          line,
          new_type='Kernel failure',
          type_from_group=1,
          address_from_group=4,
          type_filter=filter_kasan_crash_type):
        state.crash_address = f'0x{state.crash_address}'

      # Generic KASan errors with an address range.
      if match_header(
          KASAN_CRASH_TYPE_ADDRESS_RANGE_REGEX,
          line,
          new_type='Kernel failure',
          type_from_group=1,
          address_from_group=3,
          type_filter=filter_kasan_crash_type):
        state.crash_address = state.crash_address

      # Generic KASan errors without an address.
      match_header(
          KASAN_CRASH_TYPE_FUNCTION_REGEX,
          line,
          new_type='Kernel failure',
          type_from_group=1,
          type_filter=filter_kasan_crash_type)

      # KASan GPFs.
      match_header(
          KASAN_GPF_REGEX,
          line,
          new_type='Kernel failure\nGeneral-protection-fault')

      # Command injection bugs detected by extra sanitizers.
      match_header(
          EXTRA_SANITIZERS_COMMAND_INJECTION_REGEX,
          line,
          new_type='Command injection')

      # Arbitrary file open detected by extra sanitizers.
      match_header(
          EXTRA_SANITIZERS_ARBITRARY_FILE_OPEN_REGEX,
          line,
          new_type='Arbitrary file open')

      # Arbitrary DNS resolution detected by extra sanitizers.
      match_header(
          EXTRA_SANITIZERS_ARBITRARY_DNS,
          line,
          new_type='Arbitrary DNS resolution')

      # Issue detected by PySecSan
      match_header(EXTRA_SANITIZERS_PYSECSAN, line, new_type='PySecSan')

      # For KASan crashes, additional information about a bad access may come
      # from a later line. Update the type and address if this happens.
      update_kasan_crash_details(state, line)

      # Sanitizer tool check failure.
      san_check_match = match_header(
          SAN_CHECK_FAILURE_REGEX,
          line,
          new_type='Sanitizer CHECK failure',
          new_address='',
          new_frame_count=MAX_CRASH_STATE_FRAMES)
      if san_check_match:
        state.crash_state = '%s\n' % san_check_match.group(1)
        state.process_died = True
        continue

      # Security check failures.
      for check_regex, check_type in (
          (SECURITY_CHECK_FAILURE_REGEX, 'Security CHECK failure'),
          (SECURITY_DCHECK_FAILURE_REGEX, 'Security DCHECK failure'),
      ):
        if check_regex.match(line):
          start_candidate()
          self.update_state_on_check_failure(state, line, check_regex,
                                             check_type)

      # Timeout/OOM detected by libFuzzer and Centipede.
      if self.detect_ooms_and_hangs:
        for timeout_regex in [LIBFUZZER_TIMEOUT_REGEX, CENTIPEDE_TIMEOUT_REGEX]:
          match_header(timeout_regex, line, new_type='Timeout', reset=True)
        oom_match = OUT_OF_MEMORY_REGEX.match(line)
        if oom_match and state.crash_type not in ('Out-of-memory', 'Timeout'):
          # Refine the active candidate in place (e.g. PartitionAlloc TRAP
          # ending in OnNoMemoryInternal or a sanitizer internal-allocator OOM
          # after an access violation), matching the unconditional bailout when
          # detect_ooms_and_hangs is disabled while keeping Timeout above OOM.
          is_android_fatal = False
          self.update_state_on_match(
              OUT_OF_MEMORY_REGEX,
              line,
              state,
              new_type='Out-of-memory',
              reset=True,
              match=oom_match)

      # Stack overflow detected by Centipede.
      match_header(CENTIPEDE_STACK_LIMIT_REGEX, line, new_type='Stack-overflow')

      # V8 sandbox violations. Seal any active crash so a following header
      # (including inside |if not state.crash_type:|) starts cleanly; because
      # banners carry no PID, the winning candidate is relabeled before
      # finalization below.
      if V8_SANDBOX_VIOLATION_REGEX.match(line):
        if first_v8_banner_line is None:
          first_v8_banner_line = line_idx
        seal_candidate(line_idx)
        continue

      # The following parsing signatures don't lead to crash state overwrites.
      if not state.crash_type:
        # Windows cdb stack overflow.
        self.update_state_on_match(
            WINDOWS_CDB_STACK_OVERFLOW_REGEX,
            line,
            state,
            new_type='Stack-overflow')

        # Windows cdb generic type regex.
        self.update_state_on_match(
            WINDOWS_CDB_CRASH_TYPE_REGEX,
            line,
            state,
            type_from_group=1,
            type_filter=fix_win_cdb_crash_type)

        # Generic ASan regex.
        self.update_state_on_match(
            ASAN_REGEX,
            line,
            state,
            reset=True,
            type_from_group=2,
            type_filter=fix_sanitizer_crash_type)

        # HWASan object address for allocation tail overwritten is on same line
        # as crash type, so add it here.
        self.update_state_on_match(
            HWASAN_ALLOCATION_TAIL_OVERWRITTEN_ADDRESS_REGEX,
            line,
            state,
            address_from_group=1)

        # Chrome GPU Failure.
        self.update_state_on_match(
            GPU_PROCESS_FAILURE,
            line,
            state,
            new_type='GPU failure',
            new_state='',
            reset=True)

        if self.update_state_on_match(
            JAZZER_JAVA_SECURITY_EXCEPTION_REGEX,
            line,
            state,
            new_type='Security exception'):
          state.found_java_exception = True
        elif self.update_state_on_match(
            JAZZER_JAVA_EXCEPTION_REGEX,
            line,
            state,
            new_type='Uncaught exception'):
          state.found_java_exception = True

        if self.update_state_on_match(
            WYCHEPROOF_JAVA_EXCEPTION,
            line,
            state,
            new_type='Wycheproof error',
            state_from_group=1):
          state.found_java_exception = True

        # Android fatal exceptions.
        if self.update_state_on_match(
            ANDROID_FATAL_EXCEPTION_REGEX,
            line,
            state,
            new_type='Fatal Exception',
            reset=True):
          state.found_java_exception = True

        # Check failures.
        self.update_state_on_check_failure(state, line, GOOGLE_LOG_FATAL_REGEX,
                                           'Fatal error')
        self.update_state_on_check_failure(
            state, line, CHROME_CHECK_FAILURE_REGEX, 'CHECK failure')
        self.update_state_on_check_failure(
            state, line, GOOGLE_CHECK_FAILURE_REGEX, 'CHECK failure')

        # V8 and Golang fatal errors.
        fatal_error_match = self.update_state_on_match(
            FATAL_ERROR_REGEX, line, state, new_type='Fatal error', reset=True)
        if fatal_error_match:
          state.fatal_error_occurred = True
          filename = fatal_error_match.group(1)
          if filename is not None:
            state.crash_state = _filter_stack_frame(filename)

        if state.is_golang:
          golang_fatal_error_match = self.update_state_on_match(
              GOLANG_FATAL_ERROR_REGEX,
              line,
              state,
              new_type='Fatal error',
              reset=True)
          if golang_fatal_error_match:
            state.crash_state = golang_fatal_error_match.group(1) + '\n'

        # V8 runtime errors.
        if self.detect_v8_runtime_errors:
          runtime_error_match = (
              self.update_state_on_match(
                  RUNTIME_ERROR_REGEX,
                  line,
                  state,
                  new_type='RUNTIME_ASSERT',
                  reset=True))
          if runtime_error_match:
            state.crash_state = _filter_stack_frame(
                runtime_error_match.group(1))
            state.fatal_error_occurred = True

        # V8 abort errors.
        abort_error_match = self.update_state_on_match(
            V8_ABORT_FAILURE_REGEX, line, state, new_type='ASSERT', reset=True)
        if abort_error_match:
          abort_error = abort_error_match.group(1)
          match = V8_ABORT_METADATA_REGEX.match(abort_error)
          if match:
            abort_error = match.group(1)
            abort_filename = fix_filename_string(match.group(2))
            state.crash_state = '%s\n%s' % (abort_error, abort_filename)
          else:
            state.crash_state = abort_error
          state.frame_count = MAX_CRASH_STATE_FRAMES

        # V8 API errors.
        v8_error_match = self.update_state_on_match(
            V8_ERROR_REGEX, line, state, new_type='V8 API error', reset=True)
        if v8_error_match:
          state.crash_state = v8_error_match.group(1) + '\n'

        # V8 correctness failure errors.
        self.update_state_on_match(
            V8_CORRECTNESS_FAILURE_REGEX,
            line,
            state,
            new_type='V8 correctness failure',
            reset=True)

        # Generic SEGV handler errors.
        self.update_state_on_match(
            GENERIC_SEGV_HANDLER_REGEX,
            line,
            state,
            new_type='UNKNOWN',
            address_from_group=1,
            address_filter=lambda s: '0x' + s,
            reset=True)

        # Libfuzzer fatal signal errors.
        self.update_state_on_match(
            LIBFUZZER_DEADLY_SIGNAL_REGEX,
            line,
            state,
            new_type='Fatal-signal',
            reset=True)

        # Libfuzzer fuzz target exited errors.
        self.update_state_on_match(
            LIBFUZZER_FUZZ_TARGET_EXITED_REGEX,
            line,
            state,
            new_type='Unexpected-exit',
            reset=True)

        # Libfuzzer fuzz target overwrites const input errors.
        self.update_state_on_match(
            LIBFUZZER_OVERWRITES_CONST_INPUT_REGEX,
            line,
            state,
            new_type='Overwrites-const-input',
            reset=True)

        # Missing library (e.g. a shared library missing in build archive).
        self.update_state_on_match(
            LIBRARY_NOT_FOUND_ANDROID_REGEX,
            line,
            state,
            new_type='Missing-library',
            state_from_group=2,
            reset=True)
        self.update_state_on_match(
            LIBRARY_NOT_FOUND_LINUX_REGEX,
            line,
            state,
            new_type='Missing-library',
            state_from_group=1,
            reset=True)
        self.update_state_on_match(
            SYMBOL_NOT_FOUND_REGEX,
            line,
            state,
            new_type='Missing-library',
            state_from_group=2,
            reset=True)

      if state.crash_type and start_line is None:
        start_line = line_idx

      if state.fatal_error_occurred:
        error_line_match = self.update_state_on_match(
            FATAL_ERROR_LINE_REGEX, line, state, new_type='Fatal error')
        if not error_line_match and self.detect_v8_runtime_errors:
          error_line_match = self.update_state_on_match(
              RUNTIME_ERROR_LINE_REGEX, line, state, new_type='RUNTIME_ASSERT')

        if error_line_match:
          state.check_failure_source_file = fix_filename_string(
              error_line_match.group(1))
          state.crash_state = '%s\n' % state.check_failure_source_file
          continue

        # Generic fatal errors should be replaced by (D)CHECK failures.
        check_failure_match = self.update_state_on_match(
            FATAL_ERROR_DCHECK_FAILURE,
            line,
            state,
            new_type='DCHECK failure',
            reset=True)

        if not check_failure_match:
          check_failure_match = self.update_state_on_match(
              FATAL_ERROR_CHECK_FAILURE,
              line,
              state,
              new_type='CHECK failure',
              reset=True)

        if not check_failure_match:
          check_failure_match = self.update_state_on_match(
              FATAL_ERROR_GENERIC_FAILURE, line, state, reset=True)

        if check_failure_match and check_failure_match.group(2).strip():
          failure_string = fix_check_failure_string(
              check_failure_match.group(2))
          if state.check_failure_source_file:
            state.crash_state = '%s in %s\n' % (failure_string,
                                                state.check_failure_source_file)
          else:
            state.crash_state = '%s\n' % failure_string
          state.frame_count = 1

        new_state = None
        if state.check_failure_source_file:
          new_state = '%s\n' % state.check_failure_source_file
        self.update_state_on_match(
            FATAL_ERROR_UNREACHABLE,
            line,
            state,
            new_state=new_state,
            new_type='Unreachable code',
            reset=True)

      # Check if stacktrace indicates crash location in a fuzzer library.
      if FUZZER_EXIT_REGEX.match(line):
        state.crash_categories.add('Fuzzer-exit')

      # Check cases with unusual stack start markers.
      self.update_state_on_match(
          WINDOWS_CDB_STACK_START_REGEX,
          line,
          state,
          new_state='',
          new_frame_count=0)

      # Stack frame parsing signatures.
      # Don't allow more stack frames if a certain stop marker is seen.
      if (state.crash_state and
          utils.sub_string_exists_in(STATE_STOP_MARKERS, line)):
        state.frame_count = MAX_CRASH_STATE_FRAMES
        continue

      # No stack frame parsing required until we get a crash type.
      if not state.crash_type:
        continue

      # For JNI errors, don't use stack frames for crash state from art/runtime,
      # since it helps to do testcase de-duplication.
      if JNI_ERROR_STRING in state.crash_state and '/art/runtime/' in line:
        continue

      # Platform specific: Windows cdb style stack frame.
      if self.add_frame_on_match(
          WINDOWS_CDB_STACK_FRAME_REGEX,
          line,
          state,
          group=4,
          frame_spec=WINDOWS_CDB_STACK_FRAME_SPEC):
        continue

      # Platform specific: Linux and mac gdb, ASAN, MSAN, UBSAN style
      # stack frame. Try the regex with symbols first i.e. with
      # addresses and function names.
      if self.add_frame_on_match(
          SAN_STACK_FRAME_REGEX,
          line,
          state,
          group=3,
          frame_spec=SAN_STACK_FRAME_SPEC,
          frame_override_func=llvm_test_one_input_override):
        continue

      # Chrome symbolized stack frame regex.
      if self.add_frame_on_match(
          CHROME_STACK_FRAME_REGEX,
          line,
          state,
          group=4,
          frame_spec=CHROME_STACK_FRAME_SPEC):
        continue

      # Chrome symbolized stack frame regex (Mac only).
      if self.add_frame_on_match(
          CHROME_MAC_STACK_FRAME_REGEX,
          line,
          state,
          group=6,
          demangle=True,
          frame_spec=CHROME_MAC_STACK_FRAME_SPEC):
        continue

      # Chrome symbolized stack frame regex (Windows only).
      if self.add_frame_on_match(
          CHROME_WIN_STACK_FRAME_REGEX,
          line,
          state,
          group='function',
          frame_spec=CHROME_WIN_STACK_FRAME_SPEC,
          frame_override_func=llvm_test_one_input_override):
        continue

      if state.found_java_exception:
        if (state.crash_type in [
            'CHECK failure',
            'Fatal Exception',
            'Uncaught exception',
            'Security exception',
        ]):
          self.add_frame_on_match(
              JAVA_EXCEPTION_CRASH_STATE_REGEX, line, state, group=1)
          continue

      # Android kernel stack frame.
      android_kernel_match = self.add_frame_on_match(
          ANDROID_KERNEL_STACK_FRAME_REGEX, line, state, group=3)
      if android_kernel_match:
        state.found_android_kernel_crash = True

        # Update address from the first stack frame unless we already have
        # more detailed information from KASan.
        if state.frame_count == 1 and not state.is_kasan:
          state.crash_address = f'0x{android_kernel_match.group(1)}'
        continue

      # Android kernel stack frame without address
      if self.add_frame_on_match(
          ANDROID_KERNEL_STACK_FRAME_NO_ADDRESS_REGEX, line, state, group=2):
        state.found_android_kernel_crash = True
        continue

      # V8 correctness fuzzer metadata.
      if self.add_frame_on_match(
          V8_CORRECTNESS_METADATA_REGEX,
          line,
          state,
          group=1,
          frame_filter=lambda s: s):
        continue

      # Golang stack frames.
      if state.is_golang and self.add_frame_on_match(
          GOLANG_STACK_FRAME_FUNCTION_REGEX,
          line,
          state,
          group=1,
          frame_filter=lambda s: s.split('/')[-1]):
        continue

      # Python stack frames.
      if state.is_python and self.add_frame_on_match(
          PYTHON_STACK_FRAME_FUNCTION_REGEX, line, state, group=3):
        continue

      if state.is_js and self.add_frame_on_match(
          JAZZER_JS_STACK_FRAME_FUNCTION_REGEX, line, state, group=1):
        continue

      # Trusty logcat stack frames
      if state.is_trusty and self.add_frame_on_match(
          TRUSTY_STACK_FRAME_REGEX, line, state, group=4):
        continue

    seal_candidate(len(split_crash_stacktrace))
    winner = self._select_best_candidate(candidates, split_crash_stacktrace)
    if winner is not None:
      state = winner.info
    if first_v8_banner_line is not None:
      suffix = ''
      if winner is not None and first_v8_banner_line < winner.start_line:
        _, sep, rest = state.crash_type.partition('\n')
        suffix = sep + rest
        # UNKNOWN skips appending READ/WRITE above during parsing, whereas a
        # preceding V8 sandbox banner turns unknown-crash into a typed violation
        # that retains its access suffix.
        if (not suffix and not state.is_kasan and
            state.crash_type.startswith('UNKNOWN')):
          for candidate_line in split_crash_stacktrace[winner.start_line:
                                                       winner.end_line]:
            rw_match = SAN_CRASH_TYPE_ADDRESS_REGEX.match(candidate_line)
            if rw_match:
              suffix = '\n%s %s' % (rw_match.group(1).upper(),
                                    rw_match.group(2))
              break
      state.crash_type = 'V8 sandbox violation' + suffix

    # Add label if majority of crash_state arises from fuzzing directories.
    if state.fuzzer_dir_frames >= state.frame_count / 2:
      state.crash_categories.add('Fuzzer-crash-state')

    # Add label to Android crashes if frame #0 was not found outside of logcat.
    frame_0_idx, logcat_idx = stacktrace.find('    #0'), stacktrace.find(
        '\n\nLogcat:\n')
    if logcat_idx != -1 and (frame_0_idx == -1 or frame_0_idx > logcat_idx):
      state.crash_categories.add('Missing-libfuzzer-stacktrace')

    # Detect cycles in stack overflow bugs and update crash state.
    update_crash_state_for_stack_overflow_if_needed(state)

    # Convert crash parameters into a generic format regardless of the tool
    # used.
    self.filter_crash_parameters(state)

    return state


def filter_addresses_and_numbers(stack_frame):
  """Return a normalized string without unique addresses and numbers."""
  # Remove offset part from end of every line.
  result = re.sub(r'\+0x[0-9a-fA-F]+\n', '\n', stack_frame, re.DOTALL)

  # Replace sections that appear to be addresses with the string "ADDRESS".
  address_expression = r'0x[a-fA-F0-9]{4,}[U]*'
  address_replacement = r'ADDRESS'
  result = re.sub(address_expression, address_replacement, result)

  # Replace sections that appear to be numbers with the string "NUMBER".
  # Cases that we are avoiding:
  # - source.cc:1234
  # - libsomething-1.0.so (to avoid things like NUMBERso in replacements)
  # - very small integer comparisons, e.g. "x >= NUMBER" for "x >= 1"
  number_expression = r'''(?<![:0-9.])          # not preceeded by any of these
                          (?:[0-9.]{4,}         # either >= 4 digits
                             |(?<=\ )[0-9]{2,}  # or >= 2 digits after space
                             |(?<=[@#])[0-9]+)  # or preceeded by @ or #
                          (?![A-Za-z0-9.])      # not followed by any of these
                          '''
  return re.sub(number_expression, 'NUMBER', result, flags=re.X)


def should_ignore_line_for_crash_processing(line, state):
  """Check to see if a line should be displayed in a report, but ignored when
     processing crashes."""
  # If we detected that the process had died, we won't use any further stack
  # frames to make decision on crash parameters.
  if state.process_died:
    return True

  # Ignore console information messages, as they are not relevant to crash
  # parameters parsing.
  if ':INFO:CONSOLE' in line:
    return True

  # Ignore summary lines.
  if 'SUMMARY:' in line:
    return True

  # Ignore warnings from ASan, but not other sanitizer tools.
  if 'WARNING: AddressSanitizer' in line:
    return True

  # Exclusion for mprotect warning on address 0x00010000. This is a harmless
  # coverage buffer size warning, and is fixed in clang r234602.
  if 'failed to mprotect 0x00010000' in line:
    return True

  # Ignore certain lines printed by dump render tree.
  if 'text run at (' in line:
    return True

  # Ignore this unneeded JNI abort error message since it will be followed by
  # the needed stacktrace later.
  if 'Please include Java exception stack in crash report' in line:
    return True

  # Ignore DEADLYSIGNAL lines from sanitizers.
  if SAN_DEADLYSIGNAL_REGEX.match(line):
    return True

  if len(line) > 1024**2:
    logs.error('Line is too long for a stacktrace', engine_output=line)
    return True

  return False


def fix_sanitizer_crash_type(crash_type):
  """Ensure that Sanitizer crashes use generic formats."""
  # General normalization.
  crash_type = crash_type.lower().replace('_', '-').capitalize()

  # Use more generic types for certain Sanitizer ones.
  crash_type = crash_type.replace('Int-divide-by-zero', 'Divide-by-zero')

  return crash_type


def fix_win_cdb_crash_type(crash_type):
  """Convert a Windows CDB crash type into ASAN like format."""
  # Strip application verifier string from crash type suffix.
  crash_type = utils.strip_from_right(crash_type, '_AVRF')

  # Standardize crash type with lowercase, hyphens and capitalization.
  crash_type = crash_type.replace('_', '-').lower().capitalize()

  # Change crash type to other common types.
  crash_type = crash_type.replace('Status-integer-overflow', 'Integer-overflow')
  crash_type = crash_type.replace('Status-integer-divide-by-zero',
                                  'Divide-by-zero')
  return crash_type


def fix_check_failure_string(failure_string):
  """Cleanup values that should not be included in CHECK failure strings."""
  # Remove |CHECK_FAILURE_PATTERN| from start of failure string.
  failure_string = utils.strip_from_left(failure_string, CHECK_FAILURE_PATTERN)

  # Handle cases like "CHECK_EQ( (unsigned)ptr[0],1u) failed: 25 vs. 1".
  # This only happens on Android, where we cannot strip the
  # CHECK_FAILURE_PATTERN, so we looked for "failed:" as preceding string.
  failure_string = re.sub(r'(?<=failed): .*\svs\.\s.*$', r'', failure_string)

  # Handle cases like "len > 0 (-1 vs. 0)".
  failure_string = re.sub(r' \(.*\s+vs\.\s+.*', r'', failure_string)

  # Handle cases like ": '....'", '= "..."', etc.
  failure_string = re.sub(r'\s*[:=]\s*([\'"]).*\1$', r'', failure_string)

  # Strip unneeded chars at end.
  return failure_string.strip(' .\'"[]')


def fix_filename_string(filename_string):
  """Fix filename string to remove line number, path and other invalid chars."""
  # Remove invalid chars at ends first.
  filename_string = filename_string.strip(' .\'"[]')

  # Remove the source line number information.
  filename_string = filename_string.split(':')[0].split('(')[0]

  # Replace backslashes with forward slashes for platform consistency.
  filename_string = filename_string.replace('\\', '/')

  # Remove the path information.
  filename_string = os.path.basename(filename_string)

  return filename_string


def get_fault_description_for_android_kernel(code):
  """Return human readable fault description based on numeric FSR value."""
  # Convert code from string to number.
  try:
    code = int(code, 16)
  except:
    return 'BUG'

  # Figure out where is out-of-bounds read or write.
  if code & 0x800 == 0:
    fault = 'READ'
  else:
    fault = 'WRITE'
  fault += ' '

  # The full status code is bits 12, 10, and 0-3, but we're ignoring 12 and 10.
  status = code & 0b1111
  try:
    fault += ANDROID_KERNEL_STATUS_TO_STRING[status]
  except KeyError:
    fault += 'Unknown'

  fault += ' (%s)' % str(code)
  return 'Kernel failure\n' + fault


def filter_kasan_crash_type(crash_type):
  """Filter a KASan crash type."""
  return 'Kernel failure\n%s' % crash_type.replace(' ', '-').capitalize()


def filter_kernel_panic_crash_type(crash_type):
  """Filter a kernel panic crash type."""
  return 'Kernel failure\n%s' % crash_type.replace(' ', '-')


def update_crash_state_for_stack_overflow_if_needed(state):
  """For stack-overflow bugs, updates crash state based on cycle detected."""
  if state.crash_type != 'Stack-overflow':
    return

  num_frames = len(state.raw_frames)
  for frame_index in range(num_frames):
    for cycle_length in range(1, MAX_CYCLE_LENGTH + 1):
      # Create frame potential cycles of a given length starting from
      # |frame_index|.
      frame_potential_cycles = []
      end_reached = False
      for i in range(0, REPEATED_CYCLE_COUNT):
        start_index = frame_index + i * cycle_length
        end_index = frame_index + (i + 1) * cycle_length
        if end_index >= num_frames:
          end_reached = True
          break

        frame_potential_cycles.append(state.raw_frames[start_index:end_index])

      if end_reached:
        # Reached end while trying to find cycle, skip iteration.
        continue

      # Check if all the potential_cycles are equal. If yes, we found a cycle.
      potential_cycles_are_equal = all(
          frame_potential_cycle == frame_potential_cycles[0]
          for frame_potential_cycle in frame_potential_cycles)

      # Update crash state based on cycle detected.
      if potential_cycles_are_equal:
        state.crash_state = '\n'.join(
            frame_potential_cycles[0][:MAX_CRASH_STATE_FRAMES]) + '\n'
        return


def llvm_test_one_input_override(frame, frame_struct):
  """Override frame matching for LLVMFuzzerTestOneInput frames."""
  if not frame.startswith('LLVMFuzzerTestOneInput'):
    return frame

  if frame_struct and frame_struct.filename:
    # Use the filename as the frame instead.
    return frame.replace(
        'LLVMFuzzerTestOneInput',
        os.path.basename(frame_struct.filename.replace('\\', '/')))

  return frame


def reverse_python_stacktrace(stacktrace):
  """Extract a Python stacktrace.
  Python stacktraces are a bit special: they are reversed,
  and followed by a sanitizer one, so we need to extract them, reverse them,
  and put their "title" back on top."""
  python_stacktrace_split = []
  in_python_stacktrace = False

  for line in stacktrace:
    # Locate the beginning of the python stacktrace.
    if in_python_stacktrace is False:
      for regex, _ in PYTHON_CRASH_TYPES_MAP:
        if regex.match(line):
          in_python_stacktrace = True
          python_stacktrace_split = [line]  # Add the "title" of the stacktrace
          break
    else:
      # Locate beginning of the sanitizer stacktrace.
      if '=========' in line or '== ERROR: ' in line:
        break
      python_stacktrace_split.insert(1, line)

  return python_stacktrace_split


def update_kasan_crash_details(state, line):
  """For KASan crashes, additional information about a bad access may exist."""
  if state.crash_type.startswith('Kernel failure'):
    kasan_access_match = KASAN_ACCESS_TYPE_ADDRESS_REGEX.match(line)
    if kasan_access_match:
      if not state.crash_address:
        state.crash_address = '0x%s' % kasan_access_match.group(4)
    else:
      kasan_access_match = KASAN_ACCESS_TYPE_REGEX.match(line)

    if kasan_access_match:
      state.crash_type += '\n%s %s' % (kasan_access_match.group(1).upper(),
                                       kasan_access_match.group(2))
