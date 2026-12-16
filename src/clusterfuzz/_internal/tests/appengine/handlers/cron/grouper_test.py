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
"""Tests for grouper."""

import datetime
import unittest
from unittest import mock

from clusterfuzz._internal.cron import grouper
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


@test_utils.with_cloud_emulators('datastore')
class GrouperTest(unittest.TestCase):
  """Grouper tests."""

  def setUp(self):
    self.testcases = [
        test_utils.create_generic_testcase(),
        test_utils.create_generic_testcase()
    ]
    self.testcase_variants = [
        test_utils.create_generic_testcase_variant(),
        test_utils.create_generic_testcase_variant()
    ]

    helpers.patch(self, [
        'clusterfuzz._internal.cron.cleanup.get_top_crashes_for_all_projects_and_platforms',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
    ])
    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)  # pylint: disable=protected-access
    self.mock.get_top_crashes_for_all_projects_and_platforms.return_value = {
        'blah': {},
        'project1': {
            'LINUX': [{
                'crashState': 'foo\n'
                              'bar::Create\n'
                              'test\n',
                'crashType': 'Null-dereference READ',
                'isSecurity': False,
                'totalCount': 2829655
            }, {
                'crashState': 'top_crasher',
                'crashType': 'crash_type1',
                'isSecurity': True,
                'totalCount': 627778
            }],
        }
    }

  def test_same_crash_different_security(self):
    """Test that crashes with same crash states, but different security
      flags."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_state = 'abc\ndef'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'abc\ndef'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)
    self.mock.emit.assert_not_called()

  # Regression test for https://issues.chromium.org/issues/443261679
  def test_security_crash_state_null(self):
    """Test grouping of crashes with NULL state for security issues"""

    def group():
      """Helper to group and return testcase ids."""
      for t in self.testcases:
        t.put()
      grouper.group_testcases()
      return list(data_handler.get_open_testcase_id_iterator())

    # Group if the crash_type matches for security crashes.
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'NULL'
    self.testcases[0].crash_type = 'Heap-buffer-overflow'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'NULL'
    self.testcases[1].crash_type = 'Heap-buffer-overflow'
    self.assertEqual(len(group()), 1)

    # Don't group if the crash_type doesn't match for security crashes.
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'NULL'
    self.testcases[0].crash_type = 'Use-after-free'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'NULL'
    self.testcases[1].crash_type = 'Heap-buffer-overflow'
    self.assertEqual(len(group()), 2)

    # Don't group if only one of them as a 'NULL' crash state.
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'NULL'
    self.testcases[0].crash_type = 'Heap-buffer-overflow'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'abc\ndef'
    self.testcases[1].crash_type = 'Heap-buffer-overflow'
    self.assertEqual(len(group()), 2)

  def test_same_crash_same_security(self):
    """Test that crashes with same crash states and same security flags get
    de-duplicated with one of them removed."""
    for index, t in enumerate(self.testcases):
      t.security_flag = True
      t.crash_state = 'abc\ndef'
      t.timestamp = datetime.datetime.utcfromtimestamp(index)
      t.put()

    grouper.group_testcases()

    testcases = []
    for testcase_id in data_handler.get_open_testcase_id_iterator():
      testcases.append(data_handler.get_testcase_by_id(testcase_id))

    self.assertEqual(len(testcases), 1)
    self.assertEqual(testcases[0].group_id, 0)
    self.assertTrue(testcases[0].is_leader)

  def test_unminimized(self):
    """Test that unminimized testcase is not processed for grouping."""
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'abc\ndef'
    self.testcases[0].crash_type = 'Heap-buffer-overflow\nREAD {*}'
    self.testcases[0].minimized_keys = None
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'abc\ndef'
    self.testcases[1].crash_type = 'Heap-buffer-overflow\nREAD 3'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    testcases = []
    for testcase_id in data_handler.get_open_testcase_id_iterator():
      testcases.append(data_handler.get_testcase_by_id(testcase_id))

    self.assertEqual(len(testcases), 2)
    self.assertEqual(testcases[0].group_id, 0)
    self.assertFalse(testcases[0].is_leader)
    self.assertEqual(testcases[1].group_id, 0)
    self.assertTrue(testcases[1].is_leader)

  def test_different_crash_same_security(self):
    """Test that crashes with different crash states and same security flags
      don't get grouped together."""
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'abc\ndef'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'uvw\nxyz'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)
    self.mock.emit.assert_not_called()

  def test_group_of_one(self):
    """Test that a group id with just one testcase gets removed."""
    self.testcases[0].group_id = 1
    self.testcases[0].put()
    self.testcases[1].key.delete()

    grouper.group_testcases()

    testcase = data_handler.get_testcase_by_id(self.testcases[0].key.id())
    self.assertEqual(testcase.group_id, 0)
    self.assertTrue(testcase.is_leader)

    self.mock.emit.assert_called_once_with(
        events.TestcaseGroupingEvent(
            testcase_id=testcase.key.id(),
            group_id=0,
            previous_group_id=1,
            similar_testcase_id=None,
            grouping_reason=events.GroupingReason.UNGROUPED,
            group_merge_reason=None))

  def test_same_unique_crash_type_with_same_state(self):
    """Test that the crashes with same unique crash type and same state get
    de-duplicated with one of them removed.."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Timeout'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].timestamp = datetime.datetime.utcfromtimestamp(0)
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'Timeout'
    self.testcases[1].crash_state = 'abcde'
    self.testcases[1].timestamp = datetime.datetime.utcfromtimestamp(1)

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    testcases = []
    for testcase_id in data_handler.get_open_testcase_id_iterator():
      testcases.append(data_handler.get_testcase_by_id(testcase_id))

    self.assertEqual(len(testcases), 1)
    self.assertEqual(testcases[0].group_id, 0)
    self.assertTrue(testcases[0].is_leader)

  def test_same_unique_crash_type_with_different_state(self):
    """Test that the crashes with same unique crash type but different state
    don't get grouped together."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Timeout'
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'Timeout'
    self.testcases[1].crash_state = 'abcde'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)
    self.mock.emit.assert_not_called()

  def test_different_unique_crash_type_with_same_state(self):
    """Test that the crashes with different unique crash type but same state
    don't get grouped together."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Timeout'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'Out-of-memory'
    self.testcases[1].crash_state = 'abcde'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_different_unique_crash_type_with_different_state(self):
    """Test that the crashes with different unique crash type and different
    state don't get grouped together."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Timeout'
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'Out-of-memory'
    self.testcases[1].crash_state = 'abcde'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_different_crash_type_with_similar_state(self):
    """Test that the crashes with different crash types (one of them unique) and
    similar crash state don't get grouped together."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Timeout'
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'TimeoutX'
    self.testcases[1].crash_state = 'abcde'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_different_project_name_with_similar_state(self):
    """Test that the crashes with different project names and similar crash
    state don't get grouped together."""
    self.testcases[0].security_flag = False
    self.testcases[0].crash_type = 'Heap-buffer-overflow'
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[0].project_name = 'project1'
    self.testcases[1].security_flag = False
    self.testcases[1].crash_type = 'Heap-buffer-overflow'
    self.testcases[1].crash_state = 'abcde'
    self.testcases[1].project_name = 'project2'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_top_crasher_for_variant_analysis(self):
    """Test that top crashers aren't grouped."""
    self.testcases[0].job_type = 'some_type1'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].one_time_crasher_flag = False
    self.testcases[0].crash_type = 'top_crasher'
    self.testcases[0].security_flag = True

    self.testcases[1].job_type = 'some_type2'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'
    self.testcases[1].crash_type = 'crash_type2'
    self.testcases[1].one_time_crasher_flag = False
    self.testcases[1].security_flag = True

    for t in self.testcases:
      t.put()

    self.testcase_variants[1].job_type = 'some_type1'
    self.testcase_variants[1].crash_state = 'abcde'
    self.testcase_variants[1].crash_type = 'crash_type1'
    self.testcase_variants[1].testcase_id = self.testcases[1].key.id()
    self.testcase_variants[1].security_flag = True

    for v in self.testcase_variants:
      v.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())

    # Check none other testcases are grouped together.
    for testcase in self.testcases:
      self.assertEqual(testcase.group_id, 0)
      self.assertTrue(testcase.is_leader)
    self.mock.emit.assert_not_called()

  def test_same_job_type_for_variant_analysis(self):
    """Tests that testcases with the same job_type don't get grouped together"""
    self.testcases[0].job_type = 'same_type'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[1].job_type = 'same_type'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_similar_variants_for_variant_analysis(self):
    """Tests that testcases with similar variants get deduplicated."""
    self.testcases[0].job_type = 'some_type1'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].one_time_crasher_flag = False
    self.testcases[0].crash_type = 'crash_type1'
    self.testcases[0].security_flag = True
    self.testcases[1].job_type = 'some_type2'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'
    self.testcases[1].crash_type = 'crash_type2'
    self.testcases[1].one_time_crasher_flag = False
    self.testcases[1].security_flag = True

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[2].project_name = 'project1'
    self.testcases[2].crash_type = 'a3'

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[3].project_name = 'project1'
    self.testcases[3].crash_type = 'b4'

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[4].project_name = 'project1'
    self.testcases[4].crash_type = 'c5'

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[5].project_name = 'project1'
    self.testcases[5].crash_type = 'd6'

    for t in self.testcases:
      t.put()

    # testcase2's variant will be evaluated against testcase1
    self.testcase_variants[0].job_type = 'fake_engine_asan_project1'
    self.testcase_variants[0].testcase_id = self.testcases[0].key.id()
    self.testcase_variants[0].security_flag = True
    self.testcase_variants[1].job_type = 'some_type1'
    self.testcase_variants[1].crash_state = 'abcde'
    self.testcase_variants[1].crash_type = 'crash_type1'
    self.testcase_variants[1].testcase_id = self.testcases[1].key.id()
    self.testcase_variants[1].security_flag = True
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())

    for v in self.testcase_variants:
      v.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())

    # Check testcases 0 and 1 are grouped together and 0 is the leader.
    self.assertNotEqual(self.testcases[0].group_id, 0)
    self.assertNotEqual(self.testcases[1].group_id, 0)
    self.assertEqual(self.testcases[0].group_id, self.testcases[1].group_id)
    self.assertTrue(self.testcases[0].is_leader)
    self.assertFalse(self.testcases[1].is_leader)

    # Check none other testcases are grouped together.
    for i in range(2, 6):
      self.assertEqual(self.testcases[i].group_id, 0)
      self.assertTrue(self.testcases[i].is_leader)

    self.mock.emit.assert_any_call(
        events.TestcaseGroupingEvent(
            testcase_id=self.testcases[0].key.id(),
            group_id=self.testcases[0].group_id,
            previous_group_id=0,
            similar_testcase_id=self.testcases[1].key.id(),
            grouping_reason=events.GroupingReason.IDENTICAL_VARIANT,
            group_merge_reason=None))
    self.mock.emit.assert_any_call(
        events.TestcaseGroupingEvent(
            testcase_id=self.testcases[1].key.id(),
            group_id=self.testcases[1].group_id,
            previous_group_id=0,
            similar_testcase_id=self.testcases[0].key.id(),
            grouping_reason=events.GroupingReason.IDENTICAL_VARIANT,
            group_merge_reason=None))

  def test_similar_but_anomalous_variants_for_variant_analysis(self):
    """Tests that testcases with similar variants but anomalous do not
    get deduplicated. Anomalous variant matches with more than threshold
    testcases. Here, testcase1 matches all (5) testcases, no grouping
    should happen"""

    self.testcases[0].job_type = 'some_type1'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].one_time_crasher_flag = False
    self.testcases[0].crash_type = 'crash_type1'
    self.testcases[0].security_flag = True
    self.testcases[1].job_type = 'some_type2'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'
    self.testcases[1].crash_type = 'crash_type2'
    self.testcases[1].one_time_crasher_flag = False
    self.testcases[1].security_flag = True

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[2].project_name = 'project1'
    self.testcases[2].crash_type = 'crash_type3'
    self.testcases[2].crash_state = 'x2'
    self.testcases[2].security_flag = True

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[3].project_name = 'project1'
    self.testcases[3].crash_type = 'crash_type4'
    self.testcases[3].crash_state = 'y3'
    self.testcases[3].security_flag = True

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[4].project_name = 'project1'
    self.testcases[4].crash_type = 'crash_type5'
    self.testcases[4].crash_state = 'z4'
    self.testcases[4].security_flag = True

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[5].project_name = 'project1'
    self.testcases[5].crash_type = 'crash_type6'
    self.testcases[5].crash_state = 'w5'
    self.testcases[5].security_flag = True

    for t in self.testcases:
      t.put()

    # testcase2's variant will be evaluated against testcase1
    self.testcase_variants[0].job_type = 'fake_engine_asan_project1'
    self.testcase_variants[0].testcase_id = self.testcases[0].key.id()
    self.testcase_variants[0].security_flag = True
    self.testcase_variants[1].job_type = 'some_type1'
    self.testcase_variants[1].crash_state = 'abcde'
    self.testcase_variants[1].crash_type = 'crash_type1'
    self.testcase_variants[1].testcase_id = self.testcases[1].key.id()
    self.testcase_variants[1].security_flag = True
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())
    self.testcase_variants.append(test_utils.create_generic_testcase_variant())

    for i in range(2, 6):
      self.testcase_variants[i].job_type = 'some_type1'
      self.testcase_variants[i].crash_state = 'abcde'
      self.testcase_variants[i].crash_type = 'crash_type1'
      self.testcase_variants[i].testcase_id = self.testcases[i].key.id()
      self.testcase_variants[i].security_flag = True

    for v in self.testcase_variants:
      v.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)
    self.mock.emit.assert_not_called()

  def test_no_reproducible_for_variant_analysis(self):
    """Tests that no-reproducible testcases with similar variants do not
    get grouped together."""
    self.testcases[0].job_type = 'some_type1'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].one_time_crasher_flag = False
    self.testcases[0].crash_type = 'crash_type1'
    self.testcases[0].security_flag = True
    self.testcases[1].job_type = 'some_type2'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'
    self.testcases[1].crash_type = 'crash_type2'
    self.testcases[1].one_time_crasher_flag = True
    self.testcases[1].security_flag = True

    for t in self.testcases:
      t.put()

    # testcase2's variant will be evaluated against testcase1
    self.testcase_variants[0].job_type = 'fake_engine_asan_project1'
    self.testcase_variants[0].testcase_id = self.testcases[0].key.id()
    self.testcase_variants[0].security_flag = True
    self.testcase_variants[1].job_type = 'some_type1'
    self.testcase_variants[1].crash_state = 'abcde'
    self.testcase_variants[1].crash_type = 'crash_type1'
    self.testcase_variants[1].testcase_id = self.testcases[1].key.id()
    self.testcase_variants[1].security_flag = True

    for v in self.testcase_variants:
      v.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)
    self.mock.emit.assert_not_called()

  def test_ignored_crash_type_for_variant_analysis(self):
    """Tests that testcases of ignored crash type with similar variants
    do not get grouped together."""
    self.testcases[0].job_type = 'some_type1'
    self.testcases[0].project_name = 'project1'
    self.testcases[0].crash_state = 'abcde'
    self.testcases[0].one_time_crasher_flag = False
    self.testcases[0].crash_type = 'crash_type1'
    self.testcases[0].security_flag = True
    self.testcases[1].job_type = 'some_type2'
    self.testcases[1].project_name = 'project1'
    self.testcases[1].crash_state = 'vwxyz'
    self.testcases[1].crash_type = 'Data race'
    self.testcases[1].one_time_crasher_flag = False
    self.testcases[1].security_flag = True

    for t in self.testcases:
      t.put()

    # testcase2's variant will be evaluated against testcase1
    self.testcase_variants[0].job_type = 'fake_engine_asan_project1'
    self.testcase_variants[0].testcase_id = self.testcases[0].key.id()
    self.testcase_variants[0].security_flag = True
    self.testcase_variants[1].job_type = 'some_type1'
    self.testcase_variants[1].crash_state = 'abcde'
    self.testcase_variants[1].crash_type = 'crash_type1'
    self.testcase_variants[1].testcase_id = self.testcases[1].key.id()
    self.testcase_variants[1].security_flag = True

    for v in self.testcase_variants:
      v.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())
      self.assertEqual(self.testcases[index].group_id, 0)
      self.assertTrue(self.testcases[index].is_leader)

  def test_grouping_event_new_group(self):
    """Test correct grouping event for a newly formed group."""
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'abcde'

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())

    # Check testcases 0 and 1 are grouped together.
    self.assertNotEqual(self.testcases[0].group_id, 0)
    self.assertNotEqual(self.testcases[1].group_id, 0)
    self.assertEqual(self.testcases[0].group_id, self.testcases[1].group_id)

    self.mock.emit.assert_any_call(
        events.TestcaseGroupingEvent(
            testcase_id=self.testcases[0].key.id(),
            group_id=self.testcases[0].group_id,
            previous_group_id=0,
            similar_testcase_id=self.testcases[1].key.id(),
            grouping_reason=events.GroupingReason.SIMILAR_CRASH,
            group_merge_reason=None))
    self.mock.emit.assert_any_call(
        events.TestcaseGroupingEvent(
            testcase_id=self.testcases[1].key.id(),
            group_id=self.testcases[1].group_id,
            previous_group_id=0,
            similar_testcase_id=self.testcases[0].key.id(),
            grouping_reason=events.GroupingReason.SIMILAR_CRASH,
            group_merge_reason=None))

  def test_grouping_event_assign_one_testcase(self):
    """Test correct grouping event for new testcase assigned to a group."""
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[0].group_id = 1
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'abcde'
    self.testcases[1].group_id = 0

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())

    # Check testcases 0 and 1 are grouped together.
    self.assertEqual(self.testcases[0].group_id, 1)
    self.assertEqual(self.testcases[1].group_id, 1)

    self.mock.emit.assert_called_once_with(
        events.TestcaseGroupingEvent(
            testcase_id=self.testcases[1].key.id(),
            group_id=1,
            previous_group_id=0,
            similar_testcase_id=self.testcases[0].key.id(),
            grouping_reason=events.GroupingReason.SIMILAR_CRASH,
            group_merge_reason=None))

  def test_grouping_event_merge_groups(self):
    """Test correct grouping event for merging groups."""
    self.testcases[0].security_flag = True
    self.testcases[0].crash_state = 'abcdef'
    self.testcases[0].group_id = 1
    self.testcases[1].security_flag = True
    self.testcases[1].crash_state = 'ghijk'
    self.testcases[1].group_id = 1

    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[2].security_flag = True
    self.testcases[2].crash_state = 'abcde'
    self.testcases[2].group_id = 2
    self.testcases.append(test_utils.create_generic_testcase())
    self.testcases[3].security_flag = True
    self.testcases[3].crash_state = 'lmnopq'
    self.testcases[3].group_id = 2

    for t in self.testcases:
      t.put()

    grouper.group_testcases()

    for index, t in enumerate(self.testcases):
      self.testcases[index] = data_handler.get_testcase_by_id(t.key.id())

    common_group_id = self.testcases[0].group_id
    self.assertIn(common_group_id, [1, 2])
    # Check testcases are all grouped together.
    self.assertEqual(self.testcases[0].group_id, common_group_id)
    self.assertEqual(self.testcases[1].group_id, common_group_id)
    self.assertEqual(self.testcases[2].group_id, common_group_id)
    self.assertEqual(self.testcases[3].group_id, common_group_id)

    # Avoid possibly flaky test by ensuring which group was kept during merge.
    if common_group_id == 1:
      self.mock.emit.assert_any_call(
          events.TestcaseGroupingEvent(
              testcase_id=self.testcases[2].key.id(),
              group_id=1,
              previous_group_id=2,
              similar_testcase_id=self.testcases[0].key.id(),
              grouping_reason=events.GroupingReason.SIMILAR_CRASH,
              group_merge_reason=None))
      self.mock.emit.assert_any_call(
          events.TestcaseGroupingEvent(
              testcase_id=self.testcases[3].key.id(),
              group_id=1,
              previous_group_id=2,
              similar_testcase_id=self.testcases[2].key.id(),
              grouping_reason=events.GroupingReason.GROUP_MERGE,
              group_merge_reason=events.GroupingReason.SIMILAR_CRASH))
    else:
      self.mock.emit.assert_any_call(
          events.TestcaseGroupingEvent(
              testcase_id=self.testcases[0].key.id(),
              group_id=2,
              previous_group_id=1,
              similar_testcase_id=self.testcases[2].key.id(),
              grouping_reason=events.GroupingReason.SIMILAR_CRASH,
              group_merge_reason=None))
      self.mock.emit.assert_any_call(
          events.TestcaseGroupingEvent(
              testcase_id=self.testcases[1].key.id(),
              group_id=2,
              previous_group_id=1,
              similar_testcase_id=self.testcases[0].key.id(),
              grouping_reason=events.GroupingReason.GROUP_MERGE,
              group_merge_reason=events.GroupingReason.SIMILAR_CRASH))


@test_utils.with_cloud_emulators('datastore')
class GroupExceedMaxTestcasesTest(unittest.TestCase):
  """Grouper test when a group exceeds maximum number of testcases."""

  def test_group_exceed_max_testcases(self):
    """Test that group auto-shrinks when it exceeds maximum number of
    testcases."""
    for i in range(1, 31):
      testcase = test_utils.create_generic_testcase()
      testcase.crash_type = 'Heap-buffer-overflow'
      testcase.crash_state = 'abcdefgh' + str(i)
      testcase.project_name = 'project'
      testcase.one_time_crasher_flag = False

      # Attach actual issues to some testcases.
      if i in [3, 4, 5]:
        testcase.bug_information = '123'

      # Make some testcases unreproducible.
      if i in [1, 2, 3]:
        testcase.one_time_crasher_flag = True

      testcase.put()

    unrelated_testcase = test_utils.create_generic_testcase()

    grouper.group_testcases()

    testcase_ids = list(data_handler.get_open_testcase_id_iterator())

    # [1, 2] get removed since they are unreproducible testcases.
    # [3] is not removed since it has bug attached (even though unreproducible).
    # [6, 7, 8] are removed to account for max group size. Even though they
    # are reproducible, they are the ones with least weight.
    expected_testcase_ids = [3, 4, 5] + list(range(
        9, 31)) + [unrelated_testcase.key.id()]
    self.assertEqual(expected_testcase_ids, testcase_ids)


@test_utils.with_cloud_emulators('datastore')
class GrouperRejectionEventsTest(unittest.TestCase):
  """Tests for rejection event emissions in grouper."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.cron.cleanup.get_top_crashes_for_all_projects_and_platforms',
        'clusterfuzz._internal.metrics.events.emit',
        'clusterfuzz._internal.metrics.events._get_datetime_now',
    ])

    self.mock._get_datetime_now.return_value = datetime.datetime(2025, 1, 1)  # pylint: disable=protected-access
    self.mock.get_top_crashes_for_all_projects_and_platforms.return_value = {}

    self.emitted_events = []
    self.mock.emit.side_effect = self.emitted_events.append

  def test_duplicate_rejection_event(self):
    """Test that a duplicate testcase triggers a rejection event."""
    testcase1 = test_utils.create_generic_testcase()
    testcase2 = test_utils.create_generic_testcase()
    testcase1.crash_type = 'Overflow'
    testcase2.crash_type = 'Overflow'
    testcase1.crash_state = 'state'
    testcase2.crash_state = 'state'
    testcase1.put()
    testcase2.put()
    original_testcase_ids = {testcase1.key.id(), testcase2.key.id()}

    grouper.group_testcases()

    self.assertEqual(1, len(self.emitted_events))
    emitted_event = self.emitted_events[0]
    self.assertEqual(events.RejectionReason.GROUPER_DUPLICATE,
                     emitted_event.rejection_reason)
    self.assertIn(emitted_event.testcase_id, original_testcase_ids)

  def test_group_overflow_rejection_events(self):
    """Test that removing testcases from large groups emits rejection events."""
    for i in range(1, 31):
      testcase = test_utils.create_generic_testcase()
      testcase.crash_type = 'Heap-buffer-overflow'
      testcase.crash_state = 'state' + str(i)
      testcase.project_name = 'project'
      testcase.one_time_crasher_flag = False
      testcase.put()

    grouper.group_testcases()

    # Expected: 30 grouping events + 5 rejection events
    self.assertEqual(35, len(self.emitted_events))
    count_rejection_events = 0
    for event in self.emitted_events:
      if event.event_type == events.EventTypes.TESTCASE_REJECTION:
        self.assertEqual(event.rejection_reason,
                         events.RejectionReason.GROUPER_OVERFLOW)
        count_rejection_events += 1
    self.assertEqual(5, count_rejection_events)

  def test_failed_original_issue_lookup_cached_per_run(self):
    """Test that failed get_original_issue lookups are cached for the run."""
    tc1 = test_utils.create_generic_testcase()
    tc1.bug_information = '1234'
    tc1.crash_state = 'foo_func\nbar_func'
    tc1.put()

    tc2 = test_utils.create_generic_testcase()
    tc2.bug_information = '1234'
    tc2.crash_state = 'baz_other\nqux_other'
    tc2.put()

    mock_tracker = mock.MagicMock()
    mock_tracker.project = 'oss-fuzz'
    mock_tracker.get_original_issue.return_value = None

    with mock.patch(
        'clusterfuzz._internal.issue_management.issue_tracker_utils.'
        'get_issue_tracker_for_testcase',
        return_value=mock_tracker):
      grouper.group_testcases()

    mock_tracker.get_original_issue.assert_called_once_with(1234)
    refreshed_1 = data_handler.get_testcase_by_id(tc1.key.id())
    refreshed_2 = data_handler.get_testcase_by_id(tc2.key.id())
    self.assertNotEqual(0, refreshed_1.group_id)
    self.assertEqual(refreshed_1.group_id, refreshed_2.group_id)
