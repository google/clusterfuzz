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
"""Tests for the issue_tracker module."""

import unittest
from unittest import mock

from clusterfuzz._internal.issue_management import issue_tracker_policy
from clusterfuzz._internal.issue_management.issue_tracker import IssueTracker
from clusterfuzz._internal.issue_management.issue_tracker import LabelStore


class LabelStoreTest(unittest.TestCase):
  """LabelStore tests."""

  def test_init_and_iter(self):
    """Test initializing and iterating LabelStore."""
    store = LabelStore(['label1', 'label2'])
    self.assertCountEqual([], store.added)
    self.assertCountEqual([], store.removed)
    self.assertCountEqual(['label1', 'label2'], list(store))

  def test_add(self):
    """Test adding items."""
    store = LabelStore()
    store.add('laBel1')
    self.assertCountEqual(['laBel1'], store)
    self.assertCountEqual(['laBel1'], store.added)
    self.assertCountEqual([], store.removed)

    store.add('label2')
    self.assertCountEqual(['laBel1', 'label2'], store)
    self.assertCountEqual(['laBel1', 'label2'], store.added)
    self.assertCountEqual([], store.removed)

    store.add('labEl2')
    self.assertCountEqual(['laBel1', 'labEl2'], store)
    self.assertCountEqual(['laBel1', 'labEl2'], store.added)
    self.assertCountEqual([], store.removed)

  def test_remove(self):
    """Test removing items."""
    store = LabelStore(['laBel1', 'label2', 'Label3'])
    store.remove('Label1')
    self.assertCountEqual(['label2', 'Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual(['Label1'], store.removed)

    store.remove('Label2')
    self.assertCountEqual(['Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual(['Label1', 'Label2'], store.removed)

    store.remove('LaBel2')
    self.assertCountEqual(['Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual(['Label1', 'Label2'], store.removed)

    store.remove('Label4')
    self.assertCountEqual(['Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual(['Label1', 'Label2'], store.removed)

  def test_add_and_remove(self):
    """Test both adding and removing."""
    store = LabelStore(['laBel1', 'label2', 'Label3'])
    store.remove('Label1')
    self.assertCountEqual(['label2', 'Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual(['Label1'], store.removed)

    store.add('label1')
    self.assertCountEqual(['label1', 'label2', 'Label3'], store)
    self.assertCountEqual([], store.added)
    self.assertCountEqual([], store.removed)

    store.remove('Label1')
    store.add('label4')
    self.assertCountEqual(['label2', 'Label3', 'label4'], store)
    self.assertCountEqual(['label4'], store.added)
    self.assertCountEqual(['Label1'], store.removed)

  def test_reset(self):
    """Test reset."""
    store = LabelStore(['laBel1', 'label2', 'Label3'])
    store.add('label4')
    store.add('label5')
    store.remove('label1')

    store.reset_tracking()
    self.assertCountEqual([], store.added)
    self.assertCountEqual([], store.removed)

  def test_remove_by_prefix(self):
    """Test remove_by_prefix."""
    store = LabelStore(['p-0', 'P-1', 'Q-2'])
    store.remove_by_prefix('p-')
    self.assertCountEqual(['Q-2'], store)

  def test_in(self):
    """Test in operator."""
    store = LabelStore(['laBel1', 'label2', 'Label3'])
    self.assertTrue('label1' in store)
    self.assertTrue('laBel2' in store)
    self.assertTrue('labeL3' in store)
    self.assertFalse('label' in store)


class TestIssueTracker(IssueTracker):  # pylint:disable=abstract-method
  """Test issue tracker."""

  def __init__(self):
    self.issues = {}

  def get_issue(self, issue_id):
    return self.issues.get(str(issue_id))


class GetOriginalIssueTest(unittest.TestCase):
  """Tests for get_original_issue."""

  def setUp(self):
    self.issue_tracker = TestIssueTracker()
    self.issue_tracker.issues = {
        '1': mock.Mock(id=1, merged_into=2),
        '2': mock.Mock(id=2, merged_into=3),
        '3': mock.Mock(id=3, merged_into=None),
        '4': mock.Mock(id=4, merged_into=4),
        '5': mock.Mock(id=5, merged_into=6),
        '6': mock.Mock(id=6, merged_into=5),
    }

  def test_basic(self):
    """Basic tests."""
    self.assertEqual(3, self.issue_tracker.get_original_issue(1).id)
    self.assertEqual(3, self.issue_tracker.get_original_issue(2).id)
    self.assertEqual(3, self.issue_tracker.get_original_issue(3).id)

  def test_circular_merge(self):
    """Test circular merge."""
    self.assertEqual(4, self.issue_tracker.get_original_issue(4).id)
    self.assertEqual(6, self.issue_tracker.get_original_issue(5).id)
    self.assertEqual(5, self.issue_tracker.get_original_issue(6).id)

  def test_circular_merge_with_seen_issue_ids(self):
    """Test pre-seeded seen_issue_ids stops before re-fetching the start issue."""
    with mock.patch.object(
        self.issue_tracker, 'get_issue',
        wraps=self.issue_tracker.get_issue) as mock_get_issue:
      self.assertEqual(
          6,
          self.issue_tracker.get_original_issue(6, seen_issue_ids=['5']).id)
      mock_get_issue.assert_called_once_with('6')

    with mock.patch.object(
        self.issue_tracker, 'get_issue',
        wraps=self.issue_tracker.get_issue) as mock_get_issue:
      self.assertIsNone(
          self.issue_tracker.get_original_issue(4, seen_issue_ids=['4']))
      mock_get_issue.assert_not_called()


class IssueTrackerPolicyTest(unittest.TestCase):
  """Tests for IssueTrackerPolicy non_accountable_ccs parsing and validation."""

  def _make_policy(self,
                   all_section=None,
                   security_section=None,
                   non_security_section=None):
    """Builds a minimal IssueTrackerPolicy for unit testing."""
    data = {
        'status': {
            'assigned': 'Assigned',
            'duplicate': 'Duplicate',
            'verified': 'Verified',
            'new': 'New',
            'wontfix': 'WontFix',
            'fixed': 'Fixed',
        },
        'labels': {},
        'all': all_section or {},
        'security': security_section or {},
        'non_security': non_security_section or {},
    }
    return issue_tracker_policy.IssueTrackerPolicy(data)

  def test_non_accountable_ccs_inheritance_and_trimming(self):
    """Verifies section inheritance and whitespace trimming."""
    policy = self._make_policy(
        all_section={'non_accountable_ccs': ['  all-bot@example.com  ']},
        security_section={'non_accountable_ccs': ['sec-bot@example.com']},
        non_security_section={'non_accountable_ccs': ['bug-bot@example.com']})

    sec_props = policy.get_new_issue_properties(is_security=True, is_crash=True)
    self.assertEqual(['all-bot@example.com', 'sec-bot@example.com'],
                     sec_props.non_accountable_ccs)
    self.assertEqual([], sec_props.ccs)

    bug_props = policy.get_new_issue_properties(
        is_security=False, is_crash=False)
    self.assertEqual(['all-bot@example.com', 'bug-bot@example.com'],
                     bug_props.non_accountable_ccs)
    self.assertEqual([], bug_props.ccs)

  def test_non_accountable_ccs_none_or_empty_is_allowed(self):
    """Verifies None or empty non_accountable_ccs yields an empty list."""
    policy = self._make_policy(
        all_section={'non_accountable_ccs': None},
        security_section={'non_accountable_ccs': []})
    props = policy.get_new_issue_properties(is_security=True, is_crash=True)
    self.assertEqual([], props.non_accountable_ccs)

  def test_non_accountable_ccs_rejects_invalid_types_and_blanks(self):
    """Verifies scalar strings, dicts, ints, and blank entries fail closed."""
    invalid_values = [
        'bot@example.com',
        {
            'bot@example.com': True
        },
        123,
        ['   '],
        [None],
        ['valid@example.com', 42],
    ]
    for bad_value in invalid_values:
      with self.subTest(bad_value=bad_value):
        policy = self._make_policy(
            all_section={'non_accountable_ccs': bad_value})
        with self.assertRaises(issue_tracker_policy.ConfigurationError):
          policy.get_new_issue_properties(is_security=True, is_crash=True)

  def test_non_accountable_ccs_rejects_invalid_security_and_non_security(self):
    """Verifies section-scoped non_accountable_ccs fail closed on bad types."""
    sec_policy = self._make_policy(
        security_section={'non_accountable_ccs': 'sec-bot@example.com'})
    with self.assertRaises(issue_tracker_policy.ConfigurationError):
      sec_policy.get_new_issue_properties(is_security=True, is_crash=True)

    non_sec_policy = self._make_policy(
        non_security_section={'non_accountable_ccs': ['']})
    with self.assertRaises(issue_tracker_policy.ConfigurationError):
      non_sec_policy.get_new_issue_properties(is_security=False, is_crash=True)

  def test_existing_issue_properties_excludes_all_non_accountable_ccs(self):
    """Verifies get_existing_issue_properties does not inherit new-issue CCs."""
    policy = self._make_policy(
        all_section={'non_accountable_ccs': ['bot@example.com']})
    existing_props = policy.get_existing_issue_properties()
    self.assertEqual([], existing_props.non_accountable_ccs)
    self.assertEqual([], existing_props.ccs)
