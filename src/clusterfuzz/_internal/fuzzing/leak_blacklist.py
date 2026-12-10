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
"""Highlights and generates suppressions for LSAN reports."""

import os
import re

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import memoize
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.system import environment

# Constants for highlighting.
DIRECT_LEAK_LABEL = 'Direct-leak'
DIRECT_LEAK_REGEX = re.compile(r'^ *Direct leak of')
FIRST_LEAK_DIVIDER = ('%s\nThe following leaks are not necessarily related '
                      'to the first leak.\n\n' % ('=' * 80))
STACK_REGEX = re.compile(r'^ *#[0-9]+\s0x[A-Za-z0-9]+')
STACK_START_REGEX = re.compile(r'^ *#0 ')
BLANK_LINE_REGEX = re.compile(r'^\s*$')

LSAN_TOOL_NAME = 'lsan'
LSAN_SUPPRESSION_LINE = 'leak:{function}\n'
LSAN_HEADER_COMMENT = '# This is a LSAN suppressions file.\n'

# Validation bounds for LSan suppression function names.
MIN_FUNCTION_NAME_LENGTH = 4
MAX_FUNCTION_NAME_LENGTH = 512
MIN_ALPHA_CHARS = 3
# Allow common C/C++/Rust/template symbol characters (including leading '<' for
# Rust trait impls and single internal ASCII spaces produced by StackParser for
# multi-argument templates and return types) while excluding LSan pattern
# metacharacters (*, ^, $), path separators (/, \), and control/whitespace
# characters (\n, \r, \t).
VALID_FUNCTION_NAME_REGEX = re.compile(
    r'^[A-Za-z_~<][A-Za-z0-9_:.<>~,+=-]*(?: [A-Za-z0-9_:.<>~,+=-]+)*\Z')
# High-blast-radius generic/allocator/sentinel/runtime tokens that would
# broadly suppress unrelated leaks via LSan's unanchored substring matching.
INVALID_FUNCTION_NAMES = frozenset({
    '<null>',
    '__interceptor_malloc',
    '__libc_start_main',
    '_start',
    '_znam',
    '_znwm',
    'asan',
    'calloc',
    'free',
    'fuzz',
    'fuzzer::',
    'libc',
    'libc.so',
    'libc.so.6',
    'linux-gnu',
    'llvm',
    'llvmfuzzertestoneinput',
    'lsan',
    'main',
    'malloc',
    'null',
    'operator',
    'operator new',
    'realloc',
    'std:',
    'std::',
    'strdup',
})


def is_valid_blacklisted_function(function_name):
  """Returns True if |function_name| is safe to use as an LSan suppression."""
  if not isinstance(function_name, str):
    return False
  if not (MIN_FUNCTION_NAME_LENGTH <= len(function_name) <=
          MAX_FUNCTION_NAME_LENGTH):
    return False
  if function_name.lower() in INVALID_FUNCTION_NAMES:
    return False
  if not VALID_FUNCTION_NAME_REGEX.match(function_name):
    return False
  alpha_count = sum(1 for ch in function_name if ch.isascii() and ch.isalpha())
  return alpha_count >= MIN_ALPHA_CHARS


def _get_testcase_project_name(testcase):
  """Returns the project name associated with |testcase|, or None."""
  if testcase.project_name:
    return testcase.project_name
  if testcase.job_type:
    return data_handler.get_project_name(testcase.job_type)
  return None


def _get_testcase_fuzzer_binary_name(testcase):
  """Returns the fuzz target binary name associated with |testcase|, or None."""
  fuzz_target = testcase.get_fuzz_target()
  if fuzz_target and fuzz_target.binary:
    return fuzz_target.binary
  return testcase.get_metadata('fuzzer_binary_name')


def create_empty_local_blacklist():
  """Creates an empty local blacklist."""
  lsan_suppressions_path = get_local_blacklist_file_path()
  with open(lsan_suppressions_path, 'w') as local_blacklist:
    # Insert comment on top to avoid parsing errors on empty file.
    local_blacklist.write(LSAN_HEADER_COMMENT)


def clear_local_blacklist_if_exists():
  """Clears an existing non-empty local LSan blacklist without failing."""
  try:
    local_blacklist_path = os.path.join(
        environment.get_suppressions_directory(), 'lsan_suppressions.txt')
  except TypeError:
    return

  try:
    if (not os.path.isfile(local_blacklist_path) or
        os.path.getsize(local_blacklist_path) == 0):
      return
    with open(local_blacklist_path, 'w') as local_blacklist:
      local_blacklist.write(LSAN_HEADER_COMMENT)
  except OSError as e:
    logs.warning(
        f'Failed to clear local LSan blacklist {local_blacklist_path}: {e}')


def cleanup_global_blacklist():
  """Cleans stale/invalid entries and backfills project_name on legacy rows."""
  blacklists_to_delete = []
  blacklists_to_update = []
  global_blacklists = data_types.Blacklist.query(
      data_types.Blacklist.tool_name == LSAN_TOOL_NAME)
  for blacklist in global_blacklists:
    testcase_id = blacklist.testcase_id
    if (not testcase_id or
        not is_valid_blacklisted_function(blacklist.function_name)):
      blacklists_to_delete.append(blacklist.key)
      continue

    try:
      testcase = data_handler.get_testcase_by_id(testcase_id)
    except errors.InvalidTestcaseError:
      testcase = None

    # Delete entry if testcase is closed, deleted, unreproducible, untrusted,
    # or no longer a direct leak.
    if not testcase or not should_be_blacklisted(testcase):
      blacklists_to_delete.append(blacklist.key)
      continue

    fuzzer_binary_name = _get_testcase_fuzzer_binary_name(testcase)
    if fuzzer_binary_name and blacklist.function_name == fuzzer_binary_name:
      blacklists_to_delete.append(blacklist.key)
      continue

    project_name = _get_testcase_project_name(testcase)
    if not project_name:
      blacklists_to_delete.append(blacklist.key)
      continue

    if not blacklist.project_name:
      blacklist.project_name = project_name
      blacklists_to_update.append(blacklist)
    elif blacklist.project_name != project_name:
      blacklists_to_delete.append(blacklist.key)

  if blacklists_to_update:
    ndb_utils.put_multi(blacklists_to_update)
  if blacklists_to_delete:
    ndb_utils.delete_multi(blacklists_to_delete)


@memoize.wrap(memoize.Memcache(60 * 10))
def get_global_blacklisted_functions(project_name):
  """Gets global blacklisted functions scoped to |project_name|."""
  if not project_name:
    return []

  # Copy project-scoped blacklist into local blacklist.
  global_blacklists = data_types.Blacklist.query(
      data_types.Blacklist.tool_name == LSAN_TOOL_NAME,
      data_types.Blacklist.project_name == project_name)
  blacklisted_functions = []
  seen = set()
  for blacklist in global_blacklists:
    function_name = blacklist.function_name
    if (not is_valid_blacklisted_function(function_name) or
        function_name in seen):
      continue
    seen.add(function_name)
    blacklisted_functions.append(function_name)
  return blacklisted_functions


def copy_global_to_local_blacklist(blacklisted_functions,
                                   excluded_testcase=None):
  """Copies contents of global blacklist into local blacklist file, excluding
  a particular testcase (if any)."""
  lsan_suppressions_path = get_local_blacklist_file_path()
  excluded_function_name = (
      get_leak_function_for_blacklist(excluded_testcase)
      if excluded_testcase else None)

  with open(lsan_suppressions_path, 'w') as local_blacklist:
    # Insert comment on top to avoid parsing errors on empty file.
    local_blacklist.write(LSAN_HEADER_COMMENT)
    for function_name in blacklisted_functions:
      if (not is_valid_blacklisted_function(function_name) or
          function_name == excluded_function_name):
        continue

      local_blacklist.write(
          LSAN_SUPPRESSION_LINE.format(function=function_name))


def get_leak_function_for_blacklist(testcase):
  """Return leak function to be used for blacklisting."""
  if not testcase.crash_state:
    return None

  crash_functions = testcase.crash_state.splitlines()
  if not crash_functions:
    return None

  return crash_functions[0]


def get_local_blacklist_file_path():
  """Return the file path to the local blacklist text file."""
  local_blacklist_path = os.path.join(environment.get_suppressions_directory(),
                                      'lsan_suppressions.txt')

  # Create the directory if it does not exists, since we need to write to it.
  blacklist_directory = os.path.dirname(local_blacklist_path)
  if not os.path.exists(blacklist_directory):
    os.makedirs(blacklist_directory)

  return local_blacklist_path


def should_be_blacklisted(testcase):
  """Returns True if testcase is a trusted, reproducible, open direct leak."""
  return (bool(testcase.trusted) and testcase.open and
          testcase.crash_type == DIRECT_LEAK_LABEL and
          not testcase.one_time_crasher_flag)


def add_crash_to_global_blacklist_if_needed(testcase):
  """Adds relevant function from testcase crash state to global blacklist."""
  testcase_id = testcase.key.id()
  if not should_be_blacklisted(testcase):
    logs.info('Testcase %s is not a trusted reproducible leak, '
              'skipping leak blacklist.' % testcase_id)
    return False

  function_name = get_leak_function_for_blacklist(testcase)
  if not is_valid_blacklisted_function(function_name):
    logs.error('Testcase %s has invalid leak function %r, '
               'skipping leak blacklist.' % (testcase_id, function_name))
    return False

  fuzzer_binary_name = _get_testcase_fuzzer_binary_name(testcase)
  if fuzzer_binary_name and function_name == fuzzer_binary_name:
    logs.error('Testcase %s leak function matches fuzzer binary %r, '
               'skipping leak blacklist.' % (testcase_id, function_name))
    return False

  project_name = _get_testcase_project_name(testcase)
  if not project_name:
    logs.error('Testcase %s has no project name, skipping leak blacklist.' %
               testcase_id)
    return False

  existing_query = data_types.Blacklist.query(
      data_types.Blacklist.function_name == function_name)
  existing_query = existing_query.filter(
      data_types.Blacklist.testcase_id == testcase_id)
  existing_query = existing_query.filter(
      data_types.Blacklist.tool_name == LSAN_TOOL_NAME)

  existing_item = existing_query.get()
  if existing_item:
    if existing_item.project_name != project_name:
      existing_item.project_name = project_name
      existing_item.put()
      return existing_item
    logs.error('Item already in leak blacklist.')
    return False

  blacklist_item = data_types.Blacklist(
      function_name=function_name,
      testcase_id=testcase_id,
      tool_name=LSAN_TOOL_NAME,
      project_name=project_name)
  blacklist_item.put()
  logs.info('Added %s to leak blacklist for project %s.' % (function_name,
                                                            project_name))

  return blacklist_item


def highlight_first_direct_leak(crash_stacktrace):
  """Highlights the first direct leak in a report.

  Args:
    crash_stacktrace: The crash report.

  Returns:
    new_report: Updated crash report with first direct leak highlighted.
  """
  new_report = []
  processed_first_leak = False
  num_stacks = 0
  highlighted_stack_index = 0
  divider_index = 0

  # Used to prevent highlighting on first indirect leak.
  direct_leak = False
  currently_highlighting = False

  for line in crash_stacktrace.splitlines():
    if DIRECT_LEAK_REGEX.match(line):
      direct_leak = True

    # Marking the end of the highlighted stack with a divider.
    if BLANK_LINE_REGEX.match(line) and currently_highlighting:
      currently_highlighting = False
      processed_first_leak = True

    if STACK_REGEX.match(line):
      if STACK_START_REGEX.match(line):
        num_stacks += 1

        if direct_leak and not processed_first_leak:
          highlighted_stack_index = num_stacks
          currently_highlighting = True

      # If the line is in the first stack, highlight.
      if currently_highlighting:
        line = '<b>%s</b>' % line

    if not processed_first_leak:
      divider_index += 1

    new_report.append(line)

  # If there's only one stack, return original report.
  if num_stacks == 1:
    return crash_stacktrace

  # If there are leaks after the highlighted leak, insert a divider.
  if highlighted_stack_index != num_stacks:
    new_report.insert(divider_index + 1, FIRST_LEAK_DIVIDER)

  return '\n'.join(new_report)
