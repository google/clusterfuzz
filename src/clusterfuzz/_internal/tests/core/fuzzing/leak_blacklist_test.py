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
"""Tests for leaks functions."""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.fuzzing import leak_blacklist
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class LeaksTest(unittest.TestCase):
  """Base class for leaks test cases."""

  def setUp(self):
    self.data_directory = os.path.join(
        os.path.dirname(__file__), 'leak_blacklist_data')
    self.temp_directory = tempfile.mkdtemp()

  def tearDown(self):
    shutil.rmtree(self.temp_directory)

  def _read_test_data(self, filename):
    """Helper function to read files."""
    with open(os.path.join(self.data_directory, filename)) as file_handle:
      return file_handle.read()

  def _add_dummy_leak_testcase(self,
                               crash_state='test_foo\ntest_bar\n',
                               project_name='test-project',
                               job_type='test_job',
                               trusted=True):
    """Helper function to add a dummy testcase to Testcase database."""
    testcase_item = data_types.Testcase(
        crash_type='Direct-leak',
        crash_state=crash_state,
        project_name=project_name,
        job_type=job_type,
        trusted=trusted)
    testcase_item.put()
    return testcase_item

  def test_single_leak(self):
    """Test highlighting for report with single direct leak."""
    data = self._read_test_data('single_direct_leak.txt')
    actual_data = leak_blacklist.highlight_first_direct_leak(data)
    expected_data = data
    self.assertEqual(expected_data, actual_data)

  def test_indirect_before_direct_leak(self):
    """Test highlighting when indirect leak precedes first direct leak."""
    data = self._read_test_data('indirect_before_direct_leak.txt')
    actual_data = leak_blacklist.highlight_first_direct_leak(data)
    expected_data = self._read_test_data(
        'indirect_before_direct_leak_highlighted.txt')
    self.assertEqual(expected_data, actual_data)

  def test_multi_direct_leaks(self):
    """Test highlighting for report with multiple direct leaks."""
    data = self._read_test_data('multi_direct_leak.txt')
    actual_data = leak_blacklist.highlight_first_direct_leak(data)
    expected_data = self._read_test_data('multi_direct_leak_expected.txt')
    self.assertEqual(expected_data, actual_data)

  def test_add_to_global_blacklist(self):
    """Test adding element to global blacklist."""
    testcase = self._add_dummy_leak_testcase()
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    stored_item = blacklist_item.key.get()
    self.assertIsNotNone(stored_item)
    self.assertEqual(stored_item.project_name, 'test-project')

  def test_project_scoping_isolation(self):
    """Test blacklisted functions are isolated by project_name."""
    testcase_a = self._add_dummy_leak_testcase(
        crash_state='project_a_leak\nframe2\n', project_name='project-a')
    testcase_b = self._add_dummy_leak_testcase(
        crash_state='project_b_leak\nframe2\n', project_name='project-b')
    # Legacy unscoped entry should not leak to any project.
    data_types.Blacklist(
        function_name='legacy_unscoped_leak',
        testcase_id=999999,
        tool_name=leak_blacklist.LSAN_TOOL_NAME).put()

    self.assertTrue(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase_a))
    self.assertTrue(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase_b))

    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('project-a'),
        ['project_a_leak'])
    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('project-b'),
        ['project_b_leak'])
    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('project-c'), [])
    self.assertEqual(leak_blacklist.get_global_blacklisted_functions(''), [])
    self.assertEqual(leak_blacklist.get_global_blacklisted_functions(None), [])

  def test_untrusted_testcase_not_blacklisted(self):
    """Test untrusted testcases cannot write to the global blacklist."""
    untrusted_testcase = self._add_dummy_leak_testcase(
        crash_state='untrusted_leak_func\n', trusted=False)
    self.assertFalse(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(
            untrusted_testcase))
    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('test-project'), [])

  def test_missing_project_name_fails_closed(self):
    """Test testcase without project_name or job_type is not blacklisted."""
    testcase = self._add_dummy_leak_testcase(project_name='', job_type='')
    self.assertFalse(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase))

  @mock.patch(
      'clusterfuzz._internal.datastore.data_handler.get_project_name',
      return_value='derived-project')
  def test_project_name_fallback_from_job_type(self, mock_get_project_name):
    """Test project_name falls back to job_type when unset on testcase."""
    testcase = self._add_dummy_leak_testcase(
        project_name='', job_type='libfuzzer_asan_derived')
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    self.assertTrue(blacklist_item)
    self.assertEqual(blacklist_item.key.get().project_name, 'derived-project')
    mock_get_project_name.assert_called_once_with('libfuzzer_asan_derived')

  def test_function_name_validation(self):
    """Test valid symbol names are accepted and dangerous patterns rejected."""
    valid_names = [
        'test_foo',
        'xmlStrndup',
        'pepper::AutoBuffer::AllocateBuffer',
        'std::tr1::_Hashtable<std::string,',
        'nlohmann::basic_json<std::__1::map, std::__1::vector, std::__1::basic_string<cha',
        'void rawspeed::FujiDecompressor::copy_line<rawspeed::FujiDecompressor::copy_line',
        '<my_crate::Parser as core::str::FromStr>::from_str',
        '~MyClass',
        '_ZN3foo3barEv',
        'foo.constprop.0',
        'my-crate::alloc_buf',
    ]
    for name in valid_names:
      self.assertTrue(
          leak_blacklist.is_valid_blacklisted_function(name),
          f'Expected valid function name to be accepted: {name!r}')

    invalid_names = [
        None,
        '',
        '/',
        '\\',
        '*',
        '^',
        '$',
        'f',
        'lib',
        '0x1234',
        '.so.',
        '::::',
        '____',
        '~---',
        'NULL',
        '<null>',
        'main',
        'fuzz',
        'LLVM',
        'LLVMFuzzerTestOneInput',
        'fuzzer::',
        'libc',
        'libc.so.6',
        '__libc_start_main',
        '__interceptor_malloc',
        '_start',
        'linux-gnu',
        'std:',
        'std::',
        'malloc',
        'operator',
        'operator new',
        'operator new[]',
        '_Znwm',
        '_Znam',
        'foo/bar',
        'foo\\bar',
        'foo*bar',
        '^foo_bar',
        'foo_bar$',
        ' leading_space',
        'trailing_space ',
        'double  space',
        'tab\tchar',
        'valid_func\n',
        'foo_bar\nleak:*',
        'foo_bar\rleak:*',
        'a' * (leak_blacklist.MAX_FUNCTION_NAME_LENGTH + 1),
    ]
    for name in invalid_names:
      self.assertFalse(
          leak_blacklist.is_valid_blacklisted_function(name),
          f'Expected invalid function name to be rejected: {name!r}')

  def test_fuzzer_binary_name_not_blacklisted(self):
    """Test fallback crash state matching fuzz target binary is rejected."""
    # 1) Resolved from FuzzTarget entity (as during fuzz_task store_testcase).
    fuzz_target = data_types.FuzzTarget(
        engine='libFuzzer', project='test-project', binary='my_fuzz_target')
    fuzz_target.put()
    testcase_from_target = self._add_dummy_leak_testcase(
        crash_state='my_fuzz_target\n')
    testcase_from_target.fuzzer_name = 'libFuzzer'
    testcase_from_target.overridden_fuzzer_name = (
        fuzz_target.fully_qualified_name())
    testcase_from_target.put()
    self.assertFalse(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(
            testcase_from_target))

    # 2) Resolved from fuzzer_binary_name metadata fallback.
    testcase_from_metadata = self._add_dummy_leak_testcase(
        crash_state='meta_fuzz_target\n')
    testcase_from_metadata.fuzzer_name = 'libFuzzer'
    testcase_from_metadata.set_metadata('fuzzer_binary_name',
                                        'meta_fuzz_target')
    self.assertFalse(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(
            testcase_from_metadata))

    # 3) Existing Blacklist entry matching fuzz target binary is purged on cleanup.
    binary_item = data_types.Blacklist(
        function_name='my_fuzz_target',
        testcase_id=testcase_from_target.key.id(),
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project')
    binary_item.put()
    leak_blacklist.cleanup_global_blacklist()
    self.assertFalse(binary_item.key.get())

  def test_clear_local_blacklist_if_exists(self):
    """Test clear_local_blacklist_if_exists handles missing/empty/ro files."""
    # Missing config dir (TypeError) does not raise.
    with mock.patch(
        'clusterfuzz._internal.system.environment.get_suppressions_directory',
        side_effect=TypeError):
      leak_blacklist.clear_local_blacklist_if_exists()

    supp_dir = os.path.join(self.temp_directory, 'suppressions')
    os.makedirs(supp_dir)
    supp_path = os.path.join(supp_dir, 'lsan_suppressions.txt')

    with mock.patch(
        'clusterfuzz._internal.system.environment.get_suppressions_directory',
        return_value=supp_dir):
      # Non-existent file is not created.
      leak_blacklist.clear_local_blacklist_if_exists()
      self.assertFalse(os.path.exists(supp_path))

      # 0-byte tracked file is left untouched.
      open(supp_path, 'w').close()
      leak_blacklist.clear_local_blacklist_if_exists()
      self.assertEqual(os.path.getsize(supp_path), 0)

      # Non-empty stale file is overwritten with header comment.
      with open(supp_path, 'w') as f:
        f.write('# header\nleak:stale_func\n')
      leak_blacklist.clear_local_blacklist_if_exists()
      with open(supp_path) as f:
        self.assertEqual(f.read(), leak_blacklist.LSAN_HEADER_COMMENT)

      # OSError (e.g. read-only mount) is caught cleanly.
      with mock.patch('builtins.open', side_effect=OSError('read-only')):
        leak_blacklist.clear_local_blacklist_if_exists()

  def test_duplicate_and_project_backfill_on_add(self):
    """Test duplicate returns False and legacy unscoped row is backfilled."""
    testcase = self._add_dummy_leak_testcase(
        crash_state='backfill_func\n', project_name='project-a')
    legacy_item = data_types.Blacklist(
        function_name='backfill_func',
        testcase_id=testcase.key.id(),
        tool_name=leak_blacklist.LSAN_TOOL_NAME)
    legacy_item.put()

    updated = leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase)
    self.assertTrue(updated)
    self.assertEqual(legacy_item.key.get().project_name, 'project-a')

    # Adding the exact same entry again returns False.
    self.assertFalse(
        leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase))

  def test_invalid_function_name_not_blacklisted(self):
    """Test crafted crash states with invalid functions are rejected."""
    for bad_state in ('/\n', '*\n', 'lib\n', 'foo/bar\n', '0x1234\n', ''):
      testcase = self._add_dummy_leak_testcase(crash_state=bad_state)
      self.assertFalse(
          leak_blacklist.add_crash_to_global_blacklist_if_needed(testcase))
    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('test-project'), [])

  def test_get_global_blacklisted_functions_filters_invalid_entries(self):
    """Test invalid entries already in Datastore are filtered out on read."""
    data_types.Blacklist(
        function_name='/',
        testcase_id=1,
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project').put()
    data_types.Blacklist(
        function_name='*',
        testcase_id=2,
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project').put()
    data_types.Blacklist(
        function_name='valid_leak_func',
        testcase_id=3,
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project').put()

    self.assertEqual(
        leak_blacklist.get_global_blacklisted_functions('test-project'),
        ['valid_leak_func'])

  @mock.patch(
      'clusterfuzz._internal.fuzzing.leak_blacklist.get_local_blacklist_file_path'
  )
  def test_copy_global_to_local_blacklist(self,
                                          mock_get_local_blacklist_file_path):
    """Test copying of global to local blacklist."""
    local_blacklist_file_path = os.path.join(self.temp_directory,
                                             'lsan_suppressions.txt')
    mock_get_local_blacklist_file_path.return_value = local_blacklist_file_path

    testcase = self._add_dummy_leak_testcase()
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    self.assertTrue(blacklist_item.key.get())

    # Test that a reproducible leak gets copied to local blacklist file.
    global_blacklist = leak_blacklist.get_global_blacklisted_functions(
        'test-project')
    leak_blacklist.copy_global_to_local_blacklist(global_blacklist +
                                                  ['/', '*', 'bad\nleak:*'])
    blacklist_function = leak_blacklist.get_leak_function_for_blacklist(
        testcase)
    expected_lsan_suppression_line = (
        leak_blacklist.LSAN_SUPPRESSION_LINE.format(function=blacklist_function)
    )
    self.assertTrue(os.path.isfile(local_blacklist_file_path))
    file_contents = self._read_test_data(local_blacklist_file_path)
    self.assertIn(expected_lsan_suppression_line, file_contents)
    self.assertNotIn('leak:/', file_contents)
    self.assertNotIn('leak:*', file_contents)

    # Test that an excluded reproducible leak is not copied to blacklist file.
    global_blacklist = leak_blacklist.get_global_blacklisted_functions(
        'test-project')
    leak_blacklist.copy_global_to_local_blacklist(
        global_blacklist, excluded_testcase=testcase)
    self.assertTrue(os.path.isfile(local_blacklist_file_path))
    self.assertNotIn(expected_lsan_suppression_line,
                     self._read_test_data(local_blacklist_file_path))

  def test_clean_up_global_blacklist(self):
    """Test cleaning and legacy backfilling of global blacklist."""
    # Test that a reproducible trusted leak is not cleared from cleanup.
    testcase = self._add_dummy_leak_testcase()
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    # Legacy unscoped entry for a valid trusted testcase should be backfilled.
    legacy_item = data_types.Blacklist(
        function_name='legacy_leak_func',
        testcase_id=testcase.key.id(),
        tool_name=leak_blacklist.LSAN_TOOL_NAME)
    legacy_item.put()
    # Invalid function, missing testcase_id, and mismatched project should be
    # purged.
    invalid_item = data_types.Blacklist(
        function_name='/',
        testcase_id=testcase.key.id(),
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project')
    invalid_item.put()
    missing_id_item = data_types.Blacklist(
        function_name='orphan_leak_func',
        testcase_id=None,
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='test-project')
    missing_id_item.put()
    mismatched_project_item = data_types.Blacklist(
        function_name='mismatched_leak_func',
        testcase_id=testcase.key.id(),
        tool_name=leak_blacklist.LSAN_TOOL_NAME,
        project_name='other-project')
    mismatched_project_item.put()

    leak_blacklist.cleanup_global_blacklist()
    self.assertTrue(blacklist_item.key.get())
    self.assertEqual(legacy_item.key.get().project_name, 'test-project')
    self.assertFalse(invalid_item.key.get())
    self.assertFalse(missing_id_item.key.get())
    self.assertFalse(mismatched_project_item.key.get())

    # Test that an untrusted testcase's entry is cleared from cleanup.
    testcase.trusted = False
    testcase.put()
    leak_blacklist.cleanup_global_blacklist()
    self.assertFalse(blacklist_item.key.get())
    self.assertFalse(legacy_item.key.get())

    # Restore trusted flag and re-add.
    testcase.trusted = True
    testcase.put()
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    self.assertTrue(blacklist_item.key.get())

    # Test that an unreproducible leak is cleared from blacklist cleanup.
    testcase.one_time_crasher_flag = True
    testcase.put()
    leak_blacklist.cleanup_global_blacklist()
    self.assertFalse(blacklist_item.key.get())

    # Flip reproducibility flag and verify that testcase is in blacklist.
    testcase.one_time_crasher_flag = False
    testcase.put()
    blacklist_item = leak_blacklist.add_crash_to_global_blacklist_if_needed(
        testcase)
    self.assertTrue(blacklist_item.key.get())

    # Delete testcase and make sure it is removed from blacklist.
    testcase.key.delete()
    leak_blacklist.cleanup_global_blacklist()
    self.assertFalse(blacklist_item.key.get())


if __name__ == '__main__':
  unittest.main()
