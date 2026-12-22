# Copyright 2023 Google LLC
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
"""Tests for issue_tracker."""

import copy
import datetime
import unittest
from unittest import mock

from google.auth import exceptions
import httplib2

from clusterfuzz._internal.issue_management import google_issue_tracker
from clusterfuzz._internal.issue_management.google_issue_tracker import \
    issue_tracker
from clusterfuzz._internal.issue_management.google_issue_tracker import client

EXTENSION_FIELDS = {
    '_ext_collaborators': ['superman@krypton.com', 'batman@gotham.com'],
    '_ext_issue_access_limit': issue_tracker.IssueAccessLevel.LIMIT_VIEW,
}
TEST_CONFIG = {
    'default_component_id': 1337,
    'type': 'google-issue-tracker',
    'url': 'https://issues.chromium.org/issues',
}

BASIC_ISSUE = {
    'issueId': '68828938',
    'issueState': {
        'componentId': '29002',
        'type': 'BUG',
        'status': 'NEW',
        'priority': 'P2',
        'severity': 'S2',
        'title': 'test',
        'reporter': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE'
        },
        'assignee': {
            'emailAddress': 'assignee@google.com',
            'userGaiaStatus': 'ACTIVE'
        },
        'retention': 'COMPONENT_DEFAULT',
    },
    'createdTime': '2019-06-25T01:29:30.021Z',
    'modifiedTime': '2019-06-25T01:29:30.021Z',
    'userData': {},
    'accessLimit': {
        'accessLevel': 'INTERNAL'
    },
    'etag': 'TmpnNE1qZzVNemd0TUMweA==',
    'lastModifier': {
        'emailAddress': 'user1@google.com',
        'userGaiaStatus': 'ACTIVE'
    },
}


class GoogleIssueTrackerTest(unittest.TestCase):
  """issue_tracker tests."""

  def setUp(self):
    self.client_patcher = mock.patch('clusterfuzz._internal.issue_management.' +
                                     'google_issue_tracker.client.build')
    self.client_patcher.start()
    self.client = client.build()
    self.issue_tracker = google_issue_tracker.get_issue_tracker(
        'google-issue-tracker', TEST_CONFIG)

  def tearDown(self):
    self.client_patcher.stop()

  def test_get_issue(self):
    """Test a basic get_issue."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().issueUpdates().list().execute.return_value = {
        'issueUpdates': [{
            'author': {
                'emailAddress': 'user1@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'timestamp': '2019-06-25T01:29:30.021Z',
            'issueComment': {
                'comment': 'test body',
                'lastEditor': {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE',
                },
                'modifiedTime': '2019-06-25T01:29:30.021Z',
                'entityStatus': {},
                'issueId': '68828938',
                'commentNumber': 1,
                'formattingMode': 'PLAIN',
            },
            'commentNumber': 1,
            'fieldUpdates': [],
        },],
        'totalSize':
            1,
    }
    issue = self.issue_tracker.get_issue(68828938)
    self.assertEqual(68828938, issue.id)
    self.assertEqual('test', issue.title)
    self.assertEqual('user1@google.com', issue.reporter)
    self.assertEqual('assignee@google.com', issue.assignee)
    self.assertIsNone(issue.merged_into)
    self.assertIsNone(issue.closed_time)
    self.assertTrue(issue.is_open)
    self.assertEqual('NEW', issue.status)
    self.assertCountEqual([], issue.labels)
    self.assertCountEqual([], issue.components)
    self.assertCountEqual([], issue.ccs)
    self.assertCountEqual([], issue.collaborators)
    self.assertEqual('test body', issue.body)
    self.assertEqual('2019-06-25T01:29:30.021Z', issue.created_time)

  def test_get_issue_collaborators(self):
    """Test collaborators property exposes issueState collaborators."""
    issue_data = copy.deepcopy(BASIC_ISSUE)
    issue_data['issueState']['collaborators'] = [
        {
            'emailAddress': 'collab1@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
        {
            'emailAddress': 'collab2@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
    ]
    self.client.issues().get().execute.return_value = issue_data
    issue = self.issue_tracker.get_issue(68828938)
    self.assertCountEqual(['collab1@google.com', 'collab2@google.com'],
                          issue.collaborators)

  def test_closed(self):
    """Test a closed issue."""
    self.client.issues().get().execute.return_value = {
        'issueId': '68823061',
        'issueState': {
            'componentId': '29002',
            'type': 'BUG',
            'status': 'VERIFIED',
            'priority': 'P2',
            'severity': 'S4',
            'title': 'test',
        },
        'createdTime': '2019-06-24T03:40:37.741Z',
        'modifiedTime': '2019-06-24T06:40:07.672Z',
        'resolvedTime': '2019-06-24T06:40:07.672Z',
        'verifiedTime': '2019-06-24T06:40:07.672Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'version': 21,
        'etag': 'TmpnNE1qTXdOakV0TWpFdE5nPT0=',
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
    }
    issue = self.issue_tracker.get_issue(68828938)
    self.assertFalse(issue.is_open)
    self.assertEqual(
        datetime.datetime(2019, 6, 24, 6, 40, 7, 672), issue.closed_time)

  def test_is_unrestricted_limit_none(self):
    """Test is_unrestricted returns True when accessLevel is LIMIT_NONE."""
    issue_data = copy.deepcopy(BASIC_ISSUE)
    issue_data['issueState']['accessLimit'] = {'accessLevel': 'LIMIT_NONE'}
    self.client.issues().get().execute.return_value = issue_data
    issue = self.issue_tracker.get_issue(68828938)
    self.assertTrue(issue.is_unrestricted)

  def test_is_unrestricted_limit_view(self):
    """Test is_unrestricted returns False when accessLevel is LIMIT_VIEW."""
    issue_data = copy.deepcopy(BASIC_ISSUE)
    issue_data['issueState']['accessLimit'] = {'accessLevel': 'LIMIT_VIEW'}
    self.client.issues().get().execute.return_value = issue_data
    issue = self.issue_tracker.get_issue(68828938)
    self.assertFalse(issue.is_unrestricted)

  def test_is_unrestricted_no_access_limit(self):
    """Test is_unrestricted returns False when no accessLimit field."""
    issue_data = copy.deepcopy(BASIC_ISSUE)
    issue_data['issueState'].pop('accessLimit', None)
    self.client.issues().get().execute.return_value = issue_data
    issue = self.issue_tracker.get_issue(68828938)
    self.assertFalse(issue.is_unrestricted)

  def test_severity_property(self):
    """Test severity maps S0-S3 to names and treats S4/unset as None."""
    cases = [
        ('S0', 'critical'),
        ('S1', 'high'),
        ('S2', 'medium'),
        ('S3', 'low'),
        ('S4', None),
        ('SEVERITY_UNSPECIFIED', None),
        (None, None),
    ]
    for field_value, expected in cases:
      with self.subTest(severity=field_value):
        issue_data = copy.deepcopy(BASIC_ISSUE)
        if field_value is None:
          issue_data['issueState'].pop('severity', None)
        else:
          issue_data['issueState']['severity'] = field_value
        self.client.issues().get().execute.return_value = issue_data
        issue = self.issue_tracker.get_issue(68828938)
        self.assertEqual(issue.severity, expected)

  def test_get_labels(self):
    """Test getting labels."""
    self.client.issues().get().execute.return_value = {
        'issueId': '68823253',
        'issueState': {
            'componentId': '29002',
            'type': 'BUG',
            'status': 'NEW',
            'priority': 'P2',
            'severity': 'S4',
            'title': 'test',
            'hotlistIds': [
                '1337',
                '9001',
                '12345',
                '54321',
            ],
        },
    }
    issue = self.issue_tracker.get_issue(68823253)
    self.assertCountEqual(
        [
            '12345',
            '1337',
            '54321',
            '9001',
        ],
        issue.labels,
    )

  def test_get_ccs(self):
    """Test getting CCs."""
    self.client.issues().get().execute.return_value = {
        'issueId': '68823253',
        'issueState': {
            'componentId':
                '29002',
            'type':
                'BUG',
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S2',
            'title':
                'test',
            'ccs': [
                {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE'
                },
                {
                    'emailAddress': 'user2@google.com',
                    'userGaiaStatus': 'ACTIVE'
                },
            ],
        },
    }
    issue = self.issue_tracker.get_issue(68823253)
    self.assertCountEqual(
        [
            'user1@google.com',
            'user2@google.com',
        ],
        issue.ccs,
    )

  def test_new_issue(self):
    """Test basic new issue creation."""
    issue = self.issue_tracker.new_issue()
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee@google.com'
    issue.body = 'issue body'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title'
    issue.save()
    self.client.issues().create.assert_has_calls([
        mock.call(
            body={
                'issueComment': {
                    'comment': 'issue body'
                },
                'issueState': {
                    'status': 'ASSIGNED',
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'title': 'issue title',
                    'accessLimit': {
                        'accessLevel': issue_tracker.IssueAccessLevel.LIMIT_NONE
                    },
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'collaborators': [],
                    'assignee': {
                        'emailAddress': 'assignee@google.com'
                    },
                    'componentId': 1337,
                    'hotlistIds': [12345],
                    'type': 'BUG',
                    'severity': 'S4',
                    'priority': 'P4',
                },
            },
            templateOptions_applyTemplate=True,
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_new_issue_with_limit_view_label(self):
    """Test basic new issue creation with a limit view label."""
    issue = self.issue_tracker.new_issue()
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee@google.com'
    issue.body = 'issue body'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.labels.add('LIMIT_VIEW_TRUSTED')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title'
    issue.save()
    self.client.issues().create.assert_has_calls([
        mock.call(
            body={
                'issueState': {
                    'componentId': 1337,
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'collaborators': [],
                    'hotlistIds': [12345],
                    'accessLimit': {
                        'accessLevel':
                            issue_tracker.IssueAccessLevel.LIMIT_VIEW_TRUSTED
                    },
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'assignee': {
                        'emailAddress': 'assignee@google.com'
                    },
                    'status': 'ASSIGNED',
                    'title': 'issue title',
                    'type': 'BUG',
                    'severity': 'S4',
                    'priority': 'P4',
                },
                'issueComment': {
                    'comment': 'issue body'
                }
            },
            templateOptions_applyTemplate=True,
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_new_issue_with_empty_os_label(self):
    """Test new issue creation with "empty" OS label."""
    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'issue title'
    issue.labels.add('OS-')
    issue.save()
    self.client.issues().create.assert_has_calls([
        mock.call(
            body={
                'issueState': {
                    'componentId': 1337,
                    'ccs': [],
                    'collaborators': [],
                    'hotlistIds': [],
                    'accessLimit': {
                        'accessLevel': issue_tracker.IssueAccessLevel.LIMIT_NONE
                    },
                    'status': 'NEW',
                    'title': 'issue title',
                    'type': 'BUG',
                    'severity': 'S4',
                    'priority': 'P4',
                },
            },
            templateOptions_applyTemplate=True,
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_new_issue_with_component_tags(self):
    """Test new issue creation with component tags."""
    self.client.components().get().execute.return_value = {
        'componentId': '1456567',
        'name': 'Component ABC',
        'parentComponentId': '1337',
    }
    issue = self.issue_tracker.new_issue()
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee@google.com'
    issue.body = 'issue body'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.labels.add('FoundIn-123')
    issue.labels.add('FoundIn-789')
    issue.components.add('ABC>DEF')
    issue.components.add('IJK>XYZ')
    issue.components.add('1456567')
    issue.component_id = 987654321
    issue.status = 'ASSIGNED'
    issue.title = 'issue title'
    issue.save()
    self.client.components().get.assert_has_calls([
        mock.call(componentId='1456567'),
        mock.call().execute(http=None, num_retries=3),
    ])
    self.client.issues().create.assert_has_calls([
        mock.call(
            body={
                'issueState': {
                    'componentId':
                        987654321,
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'collaborators': [],
                    'hotlistIds': [12345],
                    'accessLimit': {
                        'accessLevel': issue_tracker.IssueAccessLevel.LIMIT_NONE
                    },
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'assignee': {
                        'emailAddress': 'assignee@google.com'
                    },
                    'status':
                        'ASSIGNED',
                    'title':
                        'issue title',
                    'type':
                        'BUG',
                    'customFields': [{
                        'customFieldId': '1222907',
                        'repeatedEnumValue': {
                            'values': ['ABC>DEF', 'Component ABC', 'IJK>XYZ']
                        }
                    }],
                    'foundInVersions': ['123', '789'],
                    'severity':
                        'S4',
                    'priority':
                        'P4',
                },
                'issueComment': {
                    'comment': 'issue body'
                },
            },
            templateOptions_applyTemplate=True,
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_new_security_issue(self):
    """Test creation of security issue."""
    issue = self.issue_tracker.new_issue()

    # Mimic issue_filer's action in setting up the issue
    issue.apply_extension_fields(EXTENSION_FIELDS)

    issue.labels.add('Type-Bug-Security')
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee@google.com'
    issue.body = 'issue body'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.labels.add('67890')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title'
    issue.save()

    self.client.issues().create.assert_has_calls([
        mock.call(
            body={
                'issueState': {
                    'componentId':
                        1337,
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'collaborators': [
                        {
                            'emailAddress': 'superman@krypton.com'
                        },
                        {
                            'emailAddress': 'batman@gotham.com'
                        },
                    ],
                    'hotlistIds': [12345, 67890],
                    'accessLimit': {
                        'accessLevel':
                            issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                    },
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'assignee': {
                        'emailAddress': 'assignee@google.com'
                    },
                    'status':
                        'ASSIGNED',
                    'title':
                        'issue title',
                    'type':
                        'Bug-Security',
                    'severity':
                        'S4',
                    'priority':
                        'P4',
                },
                'issueComment': {
                    'comment': 'issue body'
                },
            },
            templateOptions_applyTemplate=True,
        ),
        mock.call().execute(num_retries=3, http=None),
    ])

  def test_update_issue(self):
    """Test updating an existing issue."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().modify().execute.return_value = {
        'issueId': '68828938',
        'issueState': {
            'componentId':
                '1337',
            'type':
                'ASSIGNED',
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S2',
            'title':
                'issue title2',
            'accessLimit': {
                'accessLevel': issue_tracker.IssueAccessLevel.LIMIT_NONE
            },
            'reporter': {
                'emailAddress': 'reporter@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'assignee': {
                'emailAddress': 'assignee2@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'retention':
                'COMPONENT_DEFAULT',
            'ccs': [{
                'emailAddress': 'cc@google.com',
                'userGaiaStatus': 'ACTIVE'
            },],
            'hotlistIds': ['12345',],
        },
        'createdTime': '2019-06-25T01:29:30.021Z',
        'modifiedTime': '2019-06-25T01:29:30.021Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
    }
    issue = self.issue_tracker.get_issue(68828938)
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee2@google.com'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title2'
    issue.save()
    self.assertEqual(68828938, issue.id)
    self.client.issues().modify.assert_has_calls([
        mock.call(
            body={
                'add': {
                    'status': 'ASSIGNED',
                    'assignee': {
                        'emailAddress': 'assignee2@google.com'
                    },
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'title': 'issue title2',
                },
                'removeMask': '',
                'addMask': 'status,assignee,reporter,title,ccs',
                'remove': {},
                'significanceOverride': 'MAJOR',
            },
            issueId='68828938',
        ),
        mock.call().execute(http=None, num_retries=3),
    ])
    self.client.hotlists().createEntries.assert_has_calls([
        mock.call(
            body={'hotlistEntry': {
                'issueId': '68828938'
            }}, hotlistId='12345'),
        mock.call().execute(http=None, num_retries=3),
    ])
    # Update again, removing the label we just added.
    issue.labels.remove('12345')
    issue.save()
    self.assertEqual(68828938, issue.id)
    self.client.hotlists().entries().delete.assert_has_calls([
        mock.call(hotlistId='12345', issueId='68828938'),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_update_issue_with_empty_os(self):
    """Test updating an existing issue with an "empty" OS label."""
    self.client.issues().get().execute.return_value = {
        'issueId': '68828938',
        'issueState': {
            'componentId':
                '29002',
            'type':
                'BUG',
            'customFields': [
                {
                    'customFieldId': '1223084',
                    'repeatedEnumValue': {
                        'values': ['Linux']  # Existing OS-Linux.
                    },
                },
            ],
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S2',
            'title':
                'test',
            'reporter': {
                'emailAddress': 'user1@google.com',
                'userGaiaStatus': 'ACTIVE'
            },
            'assignee': {
                'emailAddress': 'assignee@google.com',
                'userGaiaStatus': 'ACTIVE'
            },
            'retention':
                'COMPONENT_DEFAULT',
        },
        'createdTime': '2019-06-25T01:29:30.021Z',
        'modifiedTime': '2019-06-25T01:29:30.021Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'etag': 'TmpnNE1qZzVNemd0TUMweA==',
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE'
        },
    }

    issue = self.issue_tracker.get_issue(68828938)
    # Adding "empty" OS label here.
    issue.labels.add('OS-')
    # Also add a real OS label to trigger an API call we can compare against.
    issue.labels.add('OS-Android')
    issue.save()

    self.client.issues().modify.assert_has_calls([
        mock.call(
            issueId='68828938',
            body={
                'add': {
                    'customFields': [{
                        'customFieldId': '1223084',
                        'repeatedEnumValue': {
                            'values': ['Android', 'Linux']
                        }
                    },],
                },
                'addMask': 'customFields',
                'remove': {},
                'removeMask': '',
                'significanceOverride': 'MAJOR',
            },
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_update_issue_with_component_tags(self):
    """Test updating an existing issue with component tags."""
    self.client.components().get().execute.return_value = {
        'componentId': '1456567',
        'name': 'Component ABC',
        'parentComponentId': '1337',
    }
    self.client.issues().get().execute.return_value = {
        'issueId':
            '68828938',
        'customFields': [{
            'customFieldId': '1222907',
            'enumValues': ['ABC>DEF', 'Component ABC', 'IJK', 'XYZ'],
        }],
        'issueState': {
            'componentId':
                '29002',
            'type':
                'BUG',
            'customFields': [
                {
                    'customFieldId': '1222907',
                    'repeatedEnumValue': {
                        'values': ['ABC>DEF']  # Existing Component Tag.
                    },
                },
            ],
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S2',
            'title':
                'test',
            'reporter': {
                'emailAddress': 'user1@google.com',
                'userGaiaStatus': 'ACTIVE'
            },
            'assignee': {
                'emailAddress': 'assignee@google.com',
                'userGaiaStatus': 'ACTIVE'
            },
            'retention':
                'COMPONENT_DEFAULT',
        },
        'createdTime':
            '2019-06-25T01:29:30.021Z',
        'modifiedTime':
            '2019-06-25T01:29:30.021Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'etag':
            'TmpnNE1qZzVNemd0TUMweA==',
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE'
        },
    }
    issue = self.issue_tracker.get_issue(68828938)
    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee2@google.com'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title2'
    # Adding more Component Tags here.
    # Adding component names.
    issue.components.add('IJK')
    issue.components.add('XYZ')
    # Adding component IDs.
    issue.components.add('1456567')
    # Will not be added because does not correspond to a component.
    issue.components.add('1111111')
    # Will be rejected because it is not in allowed enum values.
    issue.components.add('AAA')
    issue.component_id = 987654321
    issue.save()

    self.client.components().get.assert_has_calls([
        mock.call(componentId='1456567'),
        mock.call().execute(http=None, num_retries=3),
    ])
    self.client.issues().modify.assert_has_calls([
        mock.call(
            issueId='68828938',
            body={
                'add': {
                    'status':
                        'ASSIGNED',
                    'assignee': {
                        'emailAddress': 'assignee2@google.com'
                    },
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'title':
                        'issue title2',
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'customFields': [{
                        'customFieldId': '1222907',
                        'repeatedEnumValue': {
                            'values': [
                                'ABC>DEF', 'Component ABC', 'IJK', 'XYZ'
                            ]
                        }
                    },],
                },
                'addMask': 'status,assignee,reporter,title,ccs,customFields',
                'remove': {},
                'removeMask': '',
                'significanceOverride': 'MAJOR',
            },
        ),
        mock.call().execute(http=None, num_retries=3),
    ])
    self.client.issues().move.assert_has_calls([
        mock.call(
            issueId='68828938',
            body={
                'componentId': 987654321,
                'significanceOverride': 'MAJOR',
            },
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_update_issue_with_severity_label(self):
    """Test updating an existing issue with a new severity label."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().modify().execute.return_value = {
        'issueId': '68828938',
        'issueState': {
            'componentId':
                '1337',
            'type':
                'ASSIGNED',
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S0',
            'title':
                'issue title2',
            'accessLimit': {
                'accessLevel': issue_tracker.IssueAccessLevel.LIMIT_NONE
            },
            'reporter': {
                'emailAddress': 'reporter@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'assignee': {
                'emailAddress': 'assignee2@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'retention':
                'COMPONENT_DEFAULT',
            'ccs': [{
                'emailAddress': 'cc@google.com',
                'userGaiaStatus': 'ACTIVE'
            },],
            'hotlistIds': ['12345',],
        },
        'createdTime': '2019-06-25T01:29:30.021Z',
        'modifiedTime': '2019-06-25T01:29:30.021Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
    }

    issue = self.issue_tracker.get_issue(68828938)
    issue.labels.add('Security_Severity-Critical')
    issue.save()

    self.assertEqual(68828938, issue.id)
    self.client.issues().modify.assert_has_calls([
        mock.call(
            body={
                'add': {
                    'severity': 'S0'
                },
                'removeMask': '',
                'addMask': 'severity',
                'remove': {},
                'significanceOverride': 'MAJOR',
            },
            issueId='68828938',
        ),
        mock.call().execute(http=None, num_retries=3),
    ])

  def test_update_issue_to_security(self):
    """Test updating an existing issue."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().modify().execute.return_value = {
        'issueId': '68828938',
        'issueState': {
            'componentId':
                '1337',
            'type':
                'ASSIGNED',
            'status':
                'NEW',
            'priority':
                'P2',
            'severity':
                'S2',
            'title':
                'issue title2',
            'access_limit': {
                'access_level': issue_tracker.IssueAccessLevel.LIMIT_NONE
            },
            'reporter': {
                'emailAddress': 'reporter@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'assignee': {
                'emailAddress': 'assignee2@google.com',
                'userGaiaStatus': 'ACTIVE',
            },
            'retention':
                'COMPONENT_DEFAULT',
            'ccs': [{
                'emailAddress': 'cc@google.com',
                'userGaiaStatus': 'ACTIVE'
            },],
            'hotlistIds': ['12345',],
        },
        'createdTime': '2019-06-25T01:29:30.021Z',
        'modifiedTime': '2019-06-25T01:29:30.021Z',
        'userData': {},
        'accessLimit': {
            'accessLevel': 'INTERNAL'
        },
        'lastModifier': {
            'emailAddress': 'user1@google.com',
            'userGaiaStatus': 'ACTIVE',
        },
    }
    issue = self.issue_tracker.get_issue(68828938)

    # Mimic issue_filer's action in setting up the issue
    issue.apply_extension_fields(EXTENSION_FIELDS)

    issue.reporter = 'reporter@google.com'
    issue.assignee = 'assignee2@google.com'
    issue.ccs.add('cc@google.com')
    issue.labels.add('12345')
    issue.status = 'ASSIGNED'
    issue.title = 'issue title2'
    issue.save()
    self.assertEqual(68828938, issue.id)
    self.client.issues().modify.assert_has_calls([
        mock.call(
            issueId='68828938',
            body={
                'add': {
                    'status':
                        'ASSIGNED',
                    'assignee': {
                        'emailAddress': 'assignee2@google.com'
                    },
                    'reporter': {
                        'emailAddress': 'reporter@google.com'
                    },
                    'title':
                        'issue title2',
                    'ccs': [{
                        'emailAddress': 'cc@google.com'
                    }],
                    'collaborators': [
                        {
                            'emailAddress': 'superman@krypton.com'
                        },
                        {
                            'emailAddress': 'batman@gotham.com'
                        },
                    ],
                    'access_limit':
                        issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                },
                'addMask':
                    'status,assignee,reporter,title,' +
                    'ccs,collaborators,access_limit',
                'remove': {},
                'removeMask':
                    '',
                'significanceOverride':
                    'MAJOR',
            },
        ),
        mock.call().execute(num_retries=3, http=None),
    ])

  def test_find_issues_url(self):
    """Test find_issues_url."""
    url = self.issue_tracker.find_issues_url(
        keywords=['abc', 'def'], only_open=True)
    self.assertEqual(
        'https://issues.chromium.org/issues?q=%22abc%22+%22def%22+status%3Aopen',
        url,
    )
    url = self.issue_tracker.find_issues_url(
        keywords=['abc', 'def'], only_open=False)
    self.assertEqual('https://issues.chromium.org/issues?q=%22abc%22+%22def%22',
                     url)

  def test_find_issues_url_with_filters(self):
    """Test find_issues_url."""
    url = self.issue_tracker.find_issues_url_with_filters(
        keywords=['abc', 'def'],
        query_filters=['id:123', 'hotlistid:(4801165|4072748)'],
        only_open=True)
    self.assertEqual(
        'https://issues.chromium.org/issues?q=%22abc%22+%22def%22+id%3A123+hotlistid%3A%284801165%7C4072748%29+status%3Aopen',
        url,
    )
    url = self.issue_tracker.find_issues_url_with_filters(
        keywords=['abc', 'def'],
        query_filters=['id:123', 'hotlistid:(4801165|4072748)'],
        only_open=False)
    self.assertEqual(
        'https://issues.chromium.org/issues?q=%22abc%22+%22def%22+id%3A123+hotlistid%3A%284801165%7C4072748%29',
        url)

  def test_find_issues_sanitizes_quotes_backslashes_and_controls(self):
    """Test query sanitization prevents quote/backslash/control breakout."""
    self.client.issues().list().execute.return_value = {'issues': []}
    self.client.issues().list.reset_mock()

    list(
        self.issue_tracker.find_issues(
            keywords=[
                'foo" hotlistid:5432617 "',
                'bar\\',
                'baz\x00\n\r\x80\x9fqux',
                'uni\u201c\u201d\uff02quote',
            ],
            only_open=False))

    self.client.issues().list.assert_called_once_with(
        query='"foo hotlistid:5432617" "bar" "baz qux" "uni quote"',
        pageToken=None)

  def test_find_issues_empty_or_stripped_keywords_skips_query(self):
    """Test empty or quote-only keywords do not issue an unscoped search."""
    self.client.issues().list.reset_mock()
    for keywords in (None, [], [''], ['"""', '\\\\', '  \x00\n\r\t']):
      self.assertEqual([],
                       list(
                           self.issue_tracker.find_issues(
                               keywords=keywords, only_open=True)))
      self.assertIsNone(
          self.issue_tracker.find_issues_url(keywords=keywords, only_open=True))
    self.assertEqual([],
                     list(
                         self.issue_tracker.find_issues_with_filters(
                             keywords=[],
                             query_filters=['   ', None, '\t'],
                             only_open=True)))
    self.assertIsNone(
        self.issue_tracker.find_issues_url_with_filters(
            keywords=[], query_filters=['   ', None, '\t'], only_open=True))
    self.client.issues().list.assert_not_called()

  def test_find_issues_url_without_base_url_returns_none(self):
    """Test find_issues_url returns None when tracker url is unset."""
    config = copy.deepcopy(TEST_CONFIG)
    config['url'] = None
    tracker = issue_tracker.IssueTracker('chromium', self.client, config)
    self.assertIsNone(tracker.find_issues_url(keywords=['abc'], only_open=True))

  def test_find_issues_with_filters_only(self):
    """Test find_issues_with_filters works when keywords is empty."""
    self.client.issues().list().execute.return_value = {'issues': []}
    self.client.issues().list.reset_mock()

    list(
        self.issue_tracker.find_issues_with_filters(
            keywords=[],
            query_filters=['componentid:1600865', 'status:new'],
            only_open=True))

    self.client.issues().list.assert_called_once_with(
        query='componentid:1600865 status:new status:open', pageToken=None)

  def test_issue_url(self):
    """Test issue_url."""
    url = self.issue_tracker.issue_url(123)
    self.assertEqual('https://issues.chromium.org/issues/123', url)

  def test_get_severity_from_label_value(self):
    """Test _get_severity_from_label_value."""
    testcases = [
        {
            'name': 'Empty input',
            'input': '',
            'expected': 'S4'
        },
        {
            'name': 'Critical input',
            'input': 'Critical',
            'expected': 'S0'
        },
        {
            'name': 'High input',
            'input': 'High',
            'expected': 'S1'
        },
        {
            'name': 'Medium input',
            'input': 'Medium',
            'expected': 'S2'
        },
        {
            'name': 'Low input',
            'input': 'Low',
            'expected': 'S3'
        },
        {
            'name': 'low input',
            'input': 'low',
            'expected': 'S3'
        },
    ]
    for case in testcases:
      # pylint: disable=protected-access
      actual = issue_tracker._get_severity_from_label_value(case['input'])
      self.assertEqual(
          case['expected'], actual, 'failed test %s. expected %s. actual %s' %
          (case['name'], case['expected'], actual))

  def test_get_description(self):
    """Test a basic get_description."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().comments().list().execute.return_value = {
        'issueComments': [
            {
                'comment': 'test body',
                'lastEditor': {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE',
                },
                'modifiedTime': '2019-06-25T01:29:30.021Z',
                'issueId': '68828938',
                'commentNumber': 1,
                'formattingMode': 'PLAIN',
            },
            {
                'comment': 'not test body',
                'lastEditor': {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE',
                },
                'modifiedTime': '2019-06-25T02:29:30.021Z',
                'issueId': '68828938',
                'commentNumber': 2,
                'formattingMode': 'PLAIN',
            },
        ],
        'totalSize':
            2,
    }
    description = self.issue_tracker.get_description(68828938)
    self.assertEqual('test body', description)

  def test_get_blank_description(self):
    """Test a basic get_description."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().comments().list().execute.return_value = {
        'issueComments': [
            {
                'comment': '',
                'lastEditor': {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE',
                },
                'modifiedTime': '2019-06-25T01:29:30.021Z',
                'issueId': '68828938',
                'commentNumber': 1,
                'formattingMode': 'PLAIN',
            },
            {
                'comment': 'not test body',
                'lastEditor': {
                    'emailAddress': 'user1@google.com',
                    'userGaiaStatus': 'ACTIVE',
                },
                'modifiedTime': '2019-06-25T02:29:30.021Z',
                'issueId': '68828938',
                'commentNumber': 2,
                'formattingMode': 'PLAIN',
            },
        ],
        'totalSize':
            2,
    }
    description = self.issue_tracker.get_description(68828938)
    self.assertEqual('', description)

  def test_get_attachment_metadata(self):
    """Test a basic get_attachment_metadata."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().attachments().list().execute.return_value = {
        'attachments': [
            {
                'attachmentId':
                    '60127668',
                'contentType':
                    'text/html',
                'length':
                    '458',
                'filename':
                    'test.html',
                'attachmentDataRef': {
                    'resourceName': 'attachment:373893311:60127668'
                },
                'etag':
                    'TXpjek9Eb3pNekV4TFRZd01USTNOalk0TFRjNE9URTROVFl4TlE9PQ=='
            },
            {
                'attachmentId':
                    '2',
                'contentType':
                    'text/js',
                'length':
                    '125',
                'filename':
                    'test.js',
                'attachmentDataRef': {
                    'resourceName': 'attachment:373893311:2'
                },
                'etag':
                    'TXetagk9Ea3pNekV4TFRZd01USTNOalk0TFRjNE9URTROVFl4TlE9PQ=='
            },
        ],
        'totalSize':
            2,
    }
    attachment_data = self.issue_tracker.get_attachment_metadata(68828938)
    self.assertEqual('test.html', attachment_data[0]['filename'])
    self.assertEqual('text/html', attachment_data[0]['contentType'])
    self.assertEqual(2, len(attachment_data))

  def test_get_no_attachment_metadata(self):
    """Test an empty get_attachment_metadata."""
    self.client.issues().get().execute.return_value = BASIC_ISSUE
    self.client.issues().attachments().list().execute.return_value = {
        'attachments': [],
        'totalSize': 0,
    }
    attachment_data = self.issue_tracker.get_attachment_metadata(68828938)
    self.assertEqual([], attachment_data)

  def test_get_attachment(self):
    """Test a basic get_attachment."""
    self.client.media().download(
        resourceName='attachment:373893311:60127668'
    ).execute.return_value = ({
        'content-type':
            'application/octet-stream',
        'content-length':
            '458',
        'content-disposition':
            'attachment',
        'status':
            '200',
        'content-location':
            'https://issuetracker.googleapis.com/v1/media/attachment:373893311:60127668?alt=media'
    }, b'<!DOCTYPE html>\n<html>hello world</html>')
    attachment = self.issue_tracker.get_attachment(
        'attachment:373893311:60127668')
    self.assertEqual(b'<!DOCTYPE html>\n<html>hello world</html>',
                     attachment[1])

  def test_new_issue_retry_preserves_limit_view_and_metadata(self):
    """Test invalid-GAIA retry preserves security labels and post-save state."""
    created_issue = {
        'issueId': '68828999',
        'issueState': {
            'componentId':
                '1337',
            'type':
                'VULNERABILITY',
            'status':
                'NEW',
            'priority':
                'P1',
            'severity':
                'S1',
            'title':
                'security bug',
            'ccs': [
                {
                    'emailAddress': 'valid@example.com'
                },
                {
                    'emailAddress': 'bot@example.com'
                },
            ],
            'collaborators': [{
                'emailAddress': 'collab@example.com'
            }],
            'hotlistIds': ['12345'],
            'accessLimit': {
                'accessLevel': 'LIMIT_VIEW'
            },
        },
    }
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: User invalid@example.org does not have a GAIA account.'),
        created_issue,
    ]
    self.client.issues().modify().execute.return_value = created_issue
    self.client.issues().get().execute.return_value = created_issue
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.reporter = 'reporter@example.com'
    issue.body = 'secret reproducer'
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('valid@example.com')
    issue.ccs.add('Invalid@Example.org')
    issue.non_accountable_ccs.add('bot@example.com')
    issue.apply_extension_fields({'_ext_collaborators': ['collab@example.com']})
    issue.labels.add('LIMIT_VIEW')
    issue.labels.add('Type-VULNERABILITY')
    issue.labels.add('Pri-P1')
    issue.labels.add('Security_Severity-High')
    issue.labels.add('Reported-2026-01-01')
    issue.labels.add('Proj-example')
    issue.labels.add('OS-Linux')
    issue.labels.add('FoundIn-123')
    issue.labels.add('12345')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_body = self.client.issues().create.call_args_list[1][1]['body']
    retry_state = retry_body['issueState']
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])
    self.assertEqual('VULNERABILITY', retry_state['type'])
    self.assertEqual('P1', retry_state['priority'])
    self.assertEqual('S1', retry_state['severity'])
    self.assertEqual(['123'], retry_state['foundInVersions'])
    self.assertEqual([12345], retry_state['hotlistIds'])
    self.assertEqual([{
        'emailAddress': 'collab@example.com'
    }], retry_state['collaborators'])
    self.assertEqual(
        ['valid@example.com', 'bot@example.com'],
        [cc['emailAddress'] for cc in retry_state['ccs']],
    )
    custom_fields = {
        cf['customFieldId']: cf for cf in retry_state['customFields']
    }
    self.assertEqual({
        'values': ['Linux']
    }, custom_fields['1223084']['repeatedEnumValue'])
    self.assertEqual({
        'year': 2026,
        'month': 1,
        'day': 1
    }, custom_fields['1349561']['dateValue'])
    self.assertEqual('example', custom_fields['1349507']['textValue'])
    self.assertEqual(['12345'], list(issue.labels))
    self.assertEqual(['valid@example.com', 'bot@example.com'], list(issue.ccs))

    self.client.issues().modify.reset_mock()
    self.client.hotlists().entries().delete.reset_mock()
    issue.save(new_comment='follow up')
    self.client.issues().modify.assert_called_once_with(
        issueId='68828999',
        body={
            'add': {},
            'addMask': '',
            'remove': {},
            'removeMask': '',
            'significanceOverride': 'MAJOR',
            'issueComment': {
                'comment': 'follow up'
            },
        },
    )
    self.client.hotlists().entries().delete.assert_not_called()

  def test_new_issue_retry_fails_closed_all_accountable_ccs_invalid_with_bot(
      self):
    """Test all-invalid accountable CCs fail closed even with valid bot CC."""
    self.client.issues().create().execute.side_effect = (
        issue_tracker.IssueTrackerError(
            '400: User onlybad@example.org does not have a GAIA account.'))
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('OnlyBad@Example.org')
    issue.non_accountable_ccs.add('bot@example.com')
    issue.labels.add('LIMIT_VIEW')
    issue.labels.add('Reported-2026-01-01')

    with self.assertRaises(issue_tracker.IssueTrackerError):
      issue.save()
    self.assertEqual(1, self.client.issues().create.call_count)

  def test_new_issue_retry_fails_closed_all_accountable_ccs_invalid_alone(self):
    """Test all-invalid accountable CCs fail closed without non-accountable."""
    self.client.issues().create().execute.side_effect = (
        issue_tracker.IssueTrackerError(
            '400: User bad@example.org does not have a GAIA account.'))
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('bad@example.org')
    issue.labels.add('LIMIT_VIEW')

    with self.assertRaises(issue_tracker.IssueTrackerError):
      issue.save()
    self.assertEqual(1, self.client.issues().create.call_count)

  def test_new_issue_retry_zero_maintainers_invalid_non_accountable_empty_ccs(
      self):
    """Test zero-maintainer invalid non-accountable CC retries with ccs=[]."""
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: User bad-bot@example.org does not have a GAIA account.'),
        {
            'issueId': '68829001',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.non_accountable_ccs.add('Bad-Bot@Example.org')
    issue.labels.add('LIMIT_VIEW')
    issue.labels.add('Type-VULNERABILITY')
    issue.labels.add('Pri-P1')
    issue.labels.add('Security_Severity-High')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual([], retry_state['ccs'])
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])
    self.assertEqual('VULNERABILITY', retry_state['type'])
    self.assertEqual('P1', retry_state['priority'])
    self.assertEqual('S1', retry_state['severity'])

  def test_new_issue_retry_zero_maintainers_keeps_surviving_non_accountable(
      self):
    """Test zero-maintainer retry keeps valid non-accountable CCs."""
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: User bad-bot@example.org does not have a GAIA account.'),
        {
            'issueId': '68829002',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.non_accountable_ccs.add('bad-bot@example.org')
    issue.non_accountable_ccs.add('good-bot@example.com')
    issue.labels.add('LIMIT_VIEW')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual([{
        'emailAddress': 'good-bot@example.com'
    }], retry_state['ccs'])
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])

  def test_new_issue_retry_valid_maintainer_and_invalid_non_accountable_cc(
      self):
    """Test invalid non-accountable CC retry preserves maintainer and fields."""
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: User bad-bot@example.org does not have a GAIA account.'),
        {
            'issueId': '68829003',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('maintainer@example.com')
    issue.non_accountable_ccs.add('bad-bot@example.org')
    issue.labels.add('LIMIT_VIEW')
    issue.labels.add('Type-VULNERABILITY')
    issue.labels.add('Pri-P1')
    issue.labels.add('Security_Severity-High')
    issue.labels.add('Reported-2026-01-01')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual([{
        'emailAddress': 'maintainer@example.com'
    }], retry_state['ccs'])
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])
    self.assertEqual('VULNERABILITY', retry_state['type'])
    self.assertEqual('P1', retry_state['priority'])
    self.assertEqual('S1', retry_state['severity'])
    custom_fields = {
        cf['customFieldId']: cf for cf in retry_state['customFields']
    }
    self.assertEqual({
        'year': 2026,
        'month': 1,
        'day': 1
    }, custom_fields['1349561']['dateValue'])

  def test_new_issue_retry_skips_when_error_has_no_matching_cc(self):
    """Test unrelated errors without matching CC emails do not retry create."""
    for err_message in (
        '500: internal backend failure',
        '403: caller service-acct@example.com lacks create permission',
    ):
      self.client.issues().create().execute.side_effect = (
          issue_tracker.IssueTrackerError(err_message))
      self.client.issues().create.reset_mock()

      issue = self.issue_tracker.new_issue()
      issue.status = 'NEW'
      issue.title = 'security bug'
      issue.ccs.add('maintainer@example.com')
      issue.labels.add('LIMIT_VIEW')

      with self.assertRaises(issue_tracker.IssueTrackerError):
        issue.save()
      self.assertEqual(1, self.client.issues().create.call_count)

  def test_new_issue_retry_preserves_ext_access_limit_and_component_tags(self):
    """Test retry keeps _ext_issue_access_limit and customFields with tags."""
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: User bad@example.org does not have a GAIA account.'),
        {
            'issueId': '68829004',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('valid@example.com')
    issue.ccs.add('bad@example.org')
    issue.apply_extension_fields({
        '_ext_issue_access_limit': issue_tracker.IssueAccessLevel.LIMIT_VIEW,
    })
    issue.components.add('Blink>JavaScript')
    issue.labels.add('Type-VULNERABILITY')
    issue.labels.add('Pri-P1')
    issue.labels.add('Security_Severity-Critical')
    issue.labels.add('OS-Linux')
    issue.labels.add('Reported-2026-01-01')
    issue.labels.add('Proj-example')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])
    self.assertEqual('S0', retry_state['severity'])
    custom_fields = {
        cf['customFieldId']: cf for cf in retry_state['customFields']
    }
    self.assertEqual({
        'values': ['Linux']
    }, custom_fields['1223084']['repeatedEnumValue'])
    self.assertEqual({
        'year': 2026,
        'month': 1,
        'day': 1
    }, custom_fields['1349561']['dateValue'])
    self.assertEqual('example', custom_fields['1349507']['textValue'])
    self.assertEqual({
        'values': ['Blink>JavaScript']
    }, custom_fields['1222907']['repeatedEnumValue'])

  def test_update_issue_retry_removes_only_added_invalid_cc(self):
    """Test update retry strips only newly added invalid CC, not existing."""
    existing_issue = copy.deepcopy(BASIC_ISSUE)
    existing_issue['issueState']['ccs'] = [
        {
            'emailAddress': 'existing@example.com',
            'userGaiaStatus': 'ACTIVE'
        },
    ]
    self.client.issues().get().execute.return_value = existing_issue
    self.client.issues().modify().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: existing@example.com cannot add bad@example.org.'),
        existing_issue,
    ]
    self.client.issues().modify.reset_mock()

    issue = self.issue_tracker.get_issue(68828938)
    issue.ccs.add('Bad@Example.org')
    issue.ccs.add('good@example.com')
    issue.save()

    self.assertEqual(2, self.client.issues().modify.call_count)
    retry_body = self.client.issues().modify.call_args_list[1][1]['body']
    self.assertEqual([{
        'emailAddress': 'good@example.com'
    }], retry_body['add']['ccs'])
    self.assertEqual({}, retry_body['remove'])
    self.assertIn('existing@example.com', issue.ccs)

    self.client.issues().modify().execute.side_effect = (
        issue_tracker.IssueTrackerError(
            '403: existing@example.com cannot perform action'))
    self.client.issues().modify.reset_mock()
    with self.assertRaises(issue_tracker.IssueTrackerError):
      issue.save(new_comment='comment')
    self.assertEqual(1, self.client.issues().modify.call_count)

  def test_new_issue_retry_handles_trailing_period_in_error_email(self):
    """Test email extraction ignores trailing sentence period."""
    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError('400: Invalid user bad@example.org.'),
        {
            'issueId': '68829005',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('valid@example.com')
    issue.ccs.add('bad@example.org')
    issue.labels.add('LIMIT_VIEW')
    issue.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual([{
        'emailAddress': 'valid@example.com'
    }], retry_state['ccs'])
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])

  def test_retry_does_not_fire_on_permission_or_not_found_errors(self):
    """Test 403/404 errors mentioning a CC email never trigger retry."""
    for exc_cls in (issue_tracker.IssueTrackerPermissionError,
                    issue_tracker.IssueTrackerNotFoundError):
      self.client.issues().create().execute.side_effect = exc_cls(
          '403: maintainer@example.com is not allowed')
      self.client.issues().create.reset_mock()

      issue = self.issue_tracker.new_issue()
      issue.status = 'NEW'
      issue.title = 'security bug'
      issue.ccs.add('maintainer@example.com')
      issue.ccs.add('other@example.com')
      issue.labels.add('LIMIT_VIEW')

      with self.assertRaises(exc_cls):
        issue.save()
      self.assertEqual(1, self.client.issues().create.call_count)

  def test_new_issue_retry_multi_email_errors_and_duplicate_overlap(self):
    """Test comma-separated multi-email invalid-GAIA errors and overlap."""
    self.client.issues().create().execute.side_effect = (
        issue_tracker.IssueTrackerError(
            '400: No Google accounts: bad1@example.org, bad2@example.org.'))
    self.client.issues().create.reset_mock()

    issue = self.issue_tracker.new_issue()
    issue.status = 'NEW'
    issue.title = 'security bug'
    issue.ccs.add('bad1@example.org')
    issue.ccs.add('bad2@example.org')
    issue.non_accountable_ccs.add('bot@example.com')
    issue.labels.add('LIMIT_VIEW')

    with self.assertRaises(issue_tracker.IssueTrackerError):
      issue.save()
    self.assertEqual(1, self.client.issues().create.call_count)

    self.client.issues().create().execute.side_effect = [
        issue_tracker.IssueTrackerError(
            '400: No Google accounts: bad-human@example.org, '
            'bad-bot@example.org.'),
        {
            'issueId': '68829006',
            'issueState': {
                'componentId': '1337'
            }
        },
    ]
    self.client.issues().create.reset_mock()

    issue_partial = self.issue_tracker.new_issue()
    issue_partial.status = 'NEW'
    issue_partial.title = 'security bug'
    issue_partial.ccs.add('valid@example.com')
    issue_partial.ccs.add('bad-human@example.org')
    issue_partial.non_accountable_ccs.add('bad-bot@example.org')
    issue_partial.labels.add('LIMIT_VIEW')
    issue_partial.save()

    self.assertEqual(2, self.client.issues().create.call_count)
    retry_state = self.client.issues().create.call_args_list[1][1]['body'][
        'issueState']
    self.assertEqual([{
        'emailAddress': 'valid@example.com'
    }], retry_state['ccs'])
    self.assertEqual(issue_tracker.IssueAccessLevel.LIMIT_VIEW,
                     retry_state['accessLimit']['accessLevel'])

    self.client.issues().create().execute.side_effect = (
        issue_tracker.IssueTrackerError(
            '400: No Google account: shared@example.org.'))
    self.client.issues().create.reset_mock()

    issue_overlap = self.issue_tracker.new_issue()
    issue_overlap.status = 'NEW'
    issue_overlap.title = 'security bug'
    issue_overlap.ccs.add('Shared@Example.org')
    issue_overlap.non_accountable_ccs.add('shared@example.org')
    issue_overlap.labels.add('LIMIT_VIEW')

    with self.assertRaises(issue_tracker.IssueTrackerError):
      issue_overlap.save()
    self.assertEqual(1, self.client.issues().create.call_count)

  def test_update_issue_retry_preserves_labels_and_skips_duplicate_move(self):
    """Test update retry preserves label-derived fields and does not re-move."""
    existing_issue = copy.deepcopy(BASIC_ISSUE)
    self.client.issues().get().execute.return_value = existing_issue
    self.client.issues().move().execute.return_value = existing_issue
    self.client.issues().modify().execute.side_effect = [
        issue_tracker.IssueTrackerError('400: Invalid user bad@example.org.'),
        existing_issue,
    ]
    self.client.issues().move.reset_mock()
    self.client.issues().modify.reset_mock()

    issue = self.issue_tracker.get_issue(68828938)
    issue.component_id = 987654321
    issue.ccs.add('bad@example.org')
    issue.ccs.add('good@example.com')
    issue.labels.add('OS-Linux')
    issue.labels.add('Reported-2026-01-01')
    issue.labels.add('Proj-example')
    issue.labels.add('FoundIn-123')
    issue.labels.add('Security_Severity-High')
    issue.save()

    self.assertEqual(1, self.client.issues().move.call_count)
    self.assertEqual(2, self.client.issues().modify.call_count)
    retry_body = self.client.issues().modify.call_args_list[1][1]['body']
    self.assertEqual([{
        'emailAddress': 'good@example.com'
    }], retry_body['add']['ccs'])
    self.assertEqual('S1', retry_body['add']['severity'])
    self.assertEqual(['123'], retry_body['add']['foundInVersions'])
    custom_fields = {
        cf['customFieldId']: cf for cf in retry_body['add']['customFields']
    }
    self.assertEqual({
        'values': ['Linux']
    }, custom_fields['1223084']['repeatedEnumValue'])
    self.assertEqual({
        'year': 2026,
        'month': 1,
        'day': 1
    }, custom_fields['1349561']['dateValue'])
    self.assertEqual('example', custom_fields['1349507']['textValue'])

  def test_execute_retries_get_on_broken_pipe(self):
    """Test _execute rebuilds the HTTP client and retries GET on BrokenPipeError."""
    request = mock.MagicMock()
    request.method = 'GET'
    request.execute.side_effect = [
        BrokenPipeError(32, 'Broken pipe'),
        BASIC_ISSUE,
    ]
    rebuilt_http = mock.MagicMock()
    with mock.patch.object(
        client, 'build_http', return_value=rebuilt_http) as mock_build_http:
      result = self.issue_tracker._execute(request)  # pylint: disable=protected-access

    self.assertEqual(BASIC_ISSUE, result)
    mock_build_http.assert_called_once_with()
    self.assertEqual(2, request.execute.call_count)
    self.assertEqual(
        mock.call(num_retries=3, http=rebuilt_http),
        request.execute.call_args_list[1])

  def test_execute_reraises_broken_pipe_after_get_retry_fails(self):
    """Test _execute re-raises BrokenPipeError if GET retry also fails."""
    request = mock.MagicMock()
    request.method = 'GET'
    request.execute.side_effect = BrokenPipeError(32, 'Broken pipe')
    with mock.patch.object(
        client, 'build_http', return_value=mock.MagicMock()) as mock_build_http:
      with self.assertRaises(BrokenPipeError):
        self.issue_tracker._execute(request)  # pylint: disable=protected-access

    mock_build_http.assert_called_once_with()
    self.assertEqual(2, request.execute.call_count)

  def test_get_issue_does_not_swallow_broken_pipe(self):
    """Test get_issue propagates persistent transport errors instead of None."""
    get_request = self.client.issues().get()
    get_request.method = 'GET'
    get_request.execute.side_effect = BrokenPipeError(32, 'Broken pipe')
    with mock.patch.object(client, 'build_http', return_value=mock.MagicMock()):
      with self.assertRaises(BrokenPipeError):
        self.issue_tracker.get_issue(68828938)

  def test_execute_does_not_retry_post_on_broken_pipe(self):
    """Test _execute does not replay non-GET requests on transport errors."""
    request = mock.MagicMock()
    request.method = 'POST'
    request.execute.side_effect = BrokenPipeError(32, 'Broken pipe')
    with mock.patch.object(client, 'build_http') as mock_build_http:
      with self.assertRaises(BrokenPipeError):
        self.issue_tracker._execute(request)  # pylint: disable=protected-access

    mock_build_http.assert_not_called()
    request.execute.assert_called_once()

  def test_execute_wraps_http_error_after_refresh_retry(self):
    """Test _execute wraps HttpError raised after a RefreshError retry."""
    request = mock.MagicMock()
    request.method = 'GET'
    http_404 = client.HttpError(httplib2.Response({'status': '404'}), b'')
    request.execute.side_effect = [
        exceptions.RefreshError('token expired'),
        http_404,
    ]
    with mock.patch.object(client, 'build_http', return_value=mock.MagicMock()):
      with self.assertRaises(issue_tracker.IssueTrackerNotFoundError):
        self.issue_tracker._execute(request)  # pylint: disable=protected-access

  def test_execute_propagates_rebuild_errors(self):
    """Test _execute propagates errors raised while rebuilding HTTP client."""
    request = mock.MagicMock()
    request.method = 'GET'
    request.execute.side_effect = BrokenPipeError(32, 'Broken pipe')
    with mock.patch.object(
        client, 'build_http', side_effect=OSError('metadata unreachable')):
      with self.assertRaises(OSError):
        self.issue_tracker._execute(request)  # pylint: disable=protected-access

    with mock.patch.object(
        client, 'build_http', return_value=mock.MagicMock()), mock.patch.object(
            client, 'build', side_effect=exceptions.RefreshError('no token')):
      with self.assertRaises(exceptions.RefreshError):
        self.issue_tracker._execute(request)  # pylint: disable=protected-access

  def test_get_issue_or_raise_distinguishes_not_found_and_error(self):
    """Test get_issue_or_raise returns None on 404 and raises on 429."""
    http_404 = client.HttpError(httplib2.Response({'status': '404'}), b'')
    self.client.issues().get().execute.side_effect = http_404
    self.assertIsNone(self.issue_tracker.get_issue_or_raise(68828938))

    http_429 = client.HttpError(httplib2.Response({'status': '429'}), b'')
    self.client.issues().get().execute.side_effect = http_429
    with self.assertRaises(issue_tracker.IssueTrackerError):
      self.issue_tracker.get_issue_or_raise(68828938)
    self.assertIsNone(self.issue_tracker.get_issue(68828938))
