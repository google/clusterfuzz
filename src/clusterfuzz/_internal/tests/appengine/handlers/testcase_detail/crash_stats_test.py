# Copyright 2026 Google LLC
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
"""Tests for testcase_detail crash_stats handler."""

import json
import re
import unittest
from unittest import mock

import flask
import webtest

from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.google_cloud_utils import big_query
from clusterfuzz._internal.tests.test_libs import helpers as test_helpers
from clusterfuzz._internal.tests.test_libs import test_utils
from handlers.testcase_detail import crash_stats as td_crash_stats
from libs import crash_access

COLLIDING_TYPE = 'Heap-buffer-overflow'
COLLIDING_STATE = 'foo\nbar\nbaz\n'
TEST_END_HOUR = 495700
TEST_HOUR = 495690
TEST_DAYS = 7


def _make_bq_row(project,
                 job_type,
                 fuzzer_name,
                 count,
                 security_flag=True,
                 revision=100,
                 platform='linux'):
  """Builds a simulated main.crash_stats BigQuery row."""
  return {
      'project': project,
      'crash_type': COLLIDING_TYPE,
      'crash_state': COLLIDING_STATE,
      'security_flag': security_flag,
      'hour': TEST_HOUR,
      'fuzzer_name': fuzzer_name,
      'parent_fuzzer_name': 'libFuzzer',
      'job_type': job_type,
      'revision': revision,
      'platform': platform,
      'parent_platform': platform,
      'count': count,
      'min_crash_time_in_ms': 5,
      'max_crash_time_in_ms': 50,
      'sum_crash_time_in_ms': count * 25,
      'sum_square_crash_time_in_ms': count * 625,
      'new_flag': True,
      'reproducible_flag': True,
  }


def _split_top_level(expr, sep):
  """Splits a SQL expression on sep outside quotes and parentheses."""
  parts = []
  depth = 0
  quote_char = None
  start = 0
  idx = 0
  while idx < len(expr):
    ch = expr[idx]
    if quote_char:
      if ch == quote_char and (idx == 0 or expr[idx - 1] != '\\'):
        quote_char = None
    elif ch in ("'", '"'):
      quote_char = ch
    elif ch == '(':
      depth += 1
    elif ch == ')':
      depth -= 1
    elif depth == 0 and expr[idx:idx + len(sep)] == sep:
      parts.append(expr[start:idx])
      start = idx + len(sep)
      idx += len(sep)
      continue
    idx += 1
  parts.append(expr[start:])
  return parts


def _strip_outer_parens(expr):
  """Removes redundant outer parentheses wrapping the entire expression."""
  expr = expr.strip()
  while expr.startswith('(') and expr.endswith(')'):
    depth = 0
    wraps = True
    for idx, ch in enumerate(expr):
      if ch == '(':
        depth += 1
      elif ch == ')':
        depth -= 1
        if depth == 0 and idx != len(expr) - 1:
          wraps = False
          break
    if not wraps:
      break
    expr = expr[1:-1].strip()
  return expr


def _parse_sql_literal(token):
  """Parses a BigQuery JSON-formatted literal token."""
  token = token.strip()
  if token == 'true':
    return True
  if token == 'false':
    return False
  if token.startswith('"') and token.endswith('"'):
    return json.loads(token)
  if re.match(r'^-?\d+$', token):
    return int(token)
  return token


def _eval_where(expr, row):
  """Evaluates BigQuery WHERE boolean expressions honoring AND/OR precedence."""
  atom = _strip_outer_parens(expr)
  if not atom or atom.startswith('_PARTITIONTIME'):
    return True

  between_match = re.match(r'^(\w+)\s+BETWEEN\s+(-?\d+)\s+AND\s+(-?\d+)$', atom)
  if between_match:
    col = between_match.group(1)
    return int(between_match.group(2)) <= row[col] <= int(
        between_match.group(3))

  for op in (' OR ', ' AND '):
    parts = _split_top_level(atom, op)
    if len(parts) > 1:
      if op == ' OR ':
        return any(_eval_where(part, row) for part in parts)
      return all(_eval_where(part, row) for part in parts)

  in_match = re.match(r'^(\w+)\s+IN\s*\((.*)\)$', atom, re.DOTALL)
  if in_match:
    col = in_match.group(1)
    vals = [
        _parse_sql_literal(v) for v in _split_top_level(in_match.group(2), ',')
    ]
    return row.get(col) in vals

  eq_match = re.match(r'^(\w+)\s*=\s*(.+)$', atom, re.DOTALL)
  if eq_match:
    col = eq_match.group(1)
    return row.get(col) == _parse_sql_literal(eq_match.group(2))

  raise AssertionError(f'Unsupported WHERE clause predicate: {atom!r}')


class _InMemoryBigQueryClient:
  """Minimal BigQuery client evaluating WHERE predicates against in-memory rows."""

  def __init__(self, rows):
    self._rows = rows
    self.captured_where = None
    self.query_count = 0

  def query(self, query, offset=0, limit=None, **_kwargs):
    """Evaluates filtered crash_stats aggregation against in-memory rows."""
    self.query_count += 1
    match = re.search(r'WHERE (.*?)\n\s*GROUP BY', query, re.DOTALL)
    assert match, f'Unexpected SQL shape: {query}'
    where = match.group(1)
    self.captured_where = where

    group_by = re.search(r'ARRAY_AGG\(STRUCT\((\w+) AS name', query).group(1)
    rows = [r for r in self._rows if _eval_where(where, r)]

    by_project = {}
    for row in rows:
      bucket = by_project.setdefault(
          row['project'], {
              'project': row['project'],
              'crash_type': row['crash_type'],
              'crash_state': row['crash_state'],
              'security_flag': row['security_flag'],
              'total_count': 0,
              'min_crash_time_in_ms': row['min_crash_time_in_ms'],
              'max_crash_time_in_ms': row['max_crash_time_in_ms'],
              'sum_crash_time_in_ms': 0,
              'sum_square_crash_time_in_ms': 0,
              'is_new': False,
              'is_reproducible': False,
              'first_index': 0,
              'groups': [],
          })
      bucket['total_count'] += row['count']
      bucket['sum_crash_time_in_ms'] += row['sum_crash_time_in_ms']
      bucket['sum_square_crash_time_in_ms'] += (
          row['sum_square_crash_time_in_ms'])
      bucket['is_new'] |= row['new_flag']
      bucket['is_reproducible'] |= row['reproducible_flag']
      bucket['groups'].append({
          'name':
              str(row[group_by]),
          'indices': [{
              'index': 0,
              'is_new': row['new_flag'],
              'percent': 100,
              'count': row['count'],
          }],
      })

    ordered = sorted(by_project.values(), key=lambda x: -x['total_count'])
    if limit is not None:
      ordered = ordered[offset:offset + limit]
    return big_query.QueryResult(rows=ordered, total_count=len(by_project))


@test_utils.with_cloud_emulators('datastore')
class TestcaseDetailCrashStatsTest(unittest.TestCase):
  """Tests scoping and validation in /testcase-detail/crash-stats."""

  def setUp(self):
    app = flask.Flask('test_crash_stats')
    app.add_url_rule(
        '/testcase-detail/crash-stats',
        view_func=td_crash_stats.Handler.as_view('crash_stats'))
    self.app = webtest.TestApp(app)

    self.rows = [
        _make_bq_row(
            'victim-project',
            'victim_asan_job',
            'victim_secret_fuzzer',
            count=1000,
            revision=987654),
        _make_bq_row(
            'attacker-project',
            'attacker_asan_job',
            'attacker_fuzzer',
            count=3,
            revision=111),
        _make_bq_row(
            'chromium',
            'chrome_secret_job',
            'chrome_secret_fuzzer',
            count=500,
            revision=555555),
        _make_bq_row(
            'chromium',
            'partner_a_job',
            'partner_a_fuzzer',
            count=5,
            revision=222222),
        _make_bq_row(
            'chromium',
            'partner_a_job',
            'partner_a_sibling_secret_fuzzer',
            count=42,
            revision=333333),
    ]
    self.fake_bq = _InMemoryBigQueryClient(self.rows)

    self.testcase = data_types.Testcase(
        project_name='attacker-project',
        job_type='attacker_asan_job',
        fuzzer_name='libFuzzer',
        overridden_fuzzer_name='attacker_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    self.testcase.put()

    test_helpers.patch(self, [
        'libs.access.check_access_and_get_testcase',
        'libs.crash_access.get_scope',
        'clusterfuzz._internal.metrics.crash_stats.big_query.Client',
    ])
    self.mock.check_access_and_get_testcase.return_value = self.testcase
    self.mock.Client.return_value = self.fake_bq
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=False,
        is_privileged=False,
        job_types=['attacker_asan_job'],
        fuzzer_names=['attacker_fuzzer'],
        allowed_job_type=None)

  def _post(self,
            group_by='fuzzer_name',
            block='day',
            days=TEST_DAYS,
            end=TEST_END_HOUR):
    """Posts a JSON request to the testcase detail crash-stats endpoint."""
    return self.app.post_json(
        '/testcase-detail/crash-stats', {
            'testcaseId': self.testcase.key.id(),
            'end': end,
            'days': days,
            'block': block,
            'groupBy': group_by,
        },
        expect_errors=True)

  def test_cross_project_leak_blocked(self):
    """External user only receives stats from their own testcase project."""
    for group_by, expected_value in (
        ('fuzzer_name', 'attacker_fuzzer'),
        ('job_type', 'attacker_asan_job'),
        ('revision', '111'),
        ('platform', 'linux'),
    ):
      resp = self._post(group_by=group_by)
      self.assertEqual(200, resp.status_int)
      body = resp.json
      self.assertEqual('attacker-project', body['projectName'])
      self.assertIn('project = "attacker-project"', self.fake_bq.captured_where)
      names = {g['name'] for g in body['groups']}
      self.assertEqual({expected_value}, names)

  def test_same_project_partner_cannot_see_other_jobs(self):
    """Partner scoped to one job in a shared project cannot see sibling jobs."""
    chrome_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    chrome_tc.put()
    self.mock.check_access_and_get_testcase.return_value = chrome_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=False,
        is_privileged=False,
        job_types=['partner_a_job'],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='job_type')
    self.assertEqual(200, resp.status_int)
    names = {g['name'] for g in resp.json['groups']}
    self.assertEqual({'partner_a_job'}, names)
    self.assertNotIn('chrome_secret_job', names)

  def test_privileged_user_sees_all_jobs_in_testcase_project_only(self):
    """Privileged user sees all jobs in testcase project, not other projects."""
    chrome_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    chrome_tc.put()
    self.mock.check_access_and_get_testcase.return_value = chrome_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=True,
        is_privileged=True,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='job_type')
    self.assertEqual(200, resp.status_int)
    self.assertEqual('chromium', resp.json['projectName'])
    names = {g['name'] for g in resp.json['groups']}
    self.assertEqual({'partner_a_job', 'chrome_secret_job'}, names)

  def test_fuzzer_found_security_testcase_cc_user_sees_own_fuzzer_only(self):
    """Non-privileged user viewing fuzzer-found security bug sees own fuzzer."""
    chrome_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    chrome_tc.put()
    self.mock.check_access_and_get_testcase.return_value = chrome_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=True,
        is_privileged=False,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    names = {g['name'] for g in resp.json['groups']}
    self.assertEqual({'partner_a_fuzzer'}, names)
    self.assertNotIn('partner_a_sibling_secret_fuzzer', names)

  def test_fuzzerless_security_testcase_does_not_leak_job_fuzzers(self):
    """Security testcase without a concrete fuzzer must not leak sibling fuzzers."""
    fuzzerless_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name=None,
        overridden_fuzzer_name=None,
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    fuzzerless_tc.put()
    self.mock.check_access_and_get_testcase.return_value = fuzzerless_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=True,
        is_privileged=False,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)

  def test_manual_security_upload_does_not_expose_fuzzer_crash_stats(self):
    """Unprivileged manual security upload cannot probe fuzzer security stats."""
    uploaded_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        uploader_email='unprivileged@chromium.org',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    uploaded_tc.put()
    self.mock.check_access_and_get_testcase.return_value = uploaded_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=True,
        is_privileged=False,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)

  def test_non_security_domain_user_sees_project_stats(self):
    """Domain user viewing non-security crash sees full project stats."""
    self.rows.append(
        _make_bq_row(
            'chromium',
            'chrome_public_job',
            'chrome_public_fuzzer',
            count=20,
            security_flag=False))
    public_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=False)
    public_tc.put()
    self.mock.check_access_and_get_testcase.return_value = public_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=True,
        is_privileged=False,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='job_type')
    self.assertEqual(200, resp.status_int)
    names = {g['name'] for g in resp.json['groups']}
    self.assertEqual({'chrome_public_job'}, names)

  def test_missing_project_name_fails_closed(self):
    """Missing project_name and job_type returns empty result without BQ call."""
    orphan_tc = data_types.Testcase(
        project_name=None,
        job_type=None,
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    orphan_tc.put()
    self.mock.check_access_and_get_testcase.return_value = orphan_tc

    resp = self._post()
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)

  def test_legacy_missing_project_falls_back_to_job_project_name(self):
    """Legacy testcase without project_name resolves project from job."""
    job = data_types.Job(
        name='attacker_asan_job',
        environment_string='PROJECT_NAME = attacker-project\n')
    job.put()
    legacy_tc = data_types.Testcase(
        project_name=None,
        job_type='attacker_asan_job',
        fuzzer_name='attacker_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    legacy_tc.put()
    self.mock.check_access_and_get_testcase.return_value = legacy_tc

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual('attacker-project', resp.json['projectName'])

  def test_deleted_job_missing_project_name_fails_closed(self):
    """Missing project_name with nonexistent Job returns empty without BQ."""
    orphan_tc = data_types.Testcase(
        project_name=None,
        job_type='deleted_nonexistent_job',
        fuzzer_name='attacker_fuzzer',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=True)
    orphan_tc.put()
    self.mock.check_access_and_get_testcase.return_value = orphan_tc

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)

  def test_invalid_parameters_rejected_with_400(self):
    """SQL injection groupBy, invalid hourly days, and bad types return 400."""
    for kwargs in (
        {
            'group_by': 'fuzzer_name; DROP TABLE'
        },
        {
            'block': 'hour',
            'days': 4
        },
        {
            'days': 'not-an-int'
        },
        {
            'end': 'not-an-int'
        },
        {
            'end': 10**18
        },
    ):
      resp = self._post(**kwargs)
      self.assertEqual(400, resp.status_int, f'Failed for {kwargs}')
      self.assertEqual(0, self.fake_bq.query_count)

  def test_bigquery_oserror_not_swallowed_as_400(self):
    """Network or TLS OSError from BigQuery returns 500 instead of HTTP 400."""
    self.mock.Client.return_value = mock.Mock(
        query=mock.Mock(side_effect=ConnectionError('backend unavailable')))

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(500, resp.status_int)
    with self.assertRaises(ConnectionError):
      td_crash_stats.get_result(self.testcase, TEST_END_HOUR, 'day', TEST_DAYS,
                                'fuzzer_name')

  def test_external_uploader_non_security_upload_cannot_probe_victim_job(self):
    """External UPLOADER-only user cannot probe victim job via non-security upload."""
    self.rows.append(
        _make_bq_row(
            'chromium',
            'partner_a_job',
            'partner_a_fuzzer',
            count=12,
            security_flag=False))
    uploaded_tc = data_types.Testcase(
        project_name='chromium',
        job_type='partner_a_job',
        fuzzer_name='partner_a_fuzzer',
        uploader_email='external-uploader@vendor.example',
        crash_type=COLLIDING_TYPE,
        crash_state=COLLIDING_STATE,
        security_flag=False)
    uploaded_tc.put()
    self.mock.check_access_and_get_testcase.return_value = uploaded_tc
    self.mock.get_scope.return_value = crash_access.Scope(
        everything=False,
        is_privileged=False,
        job_types=[],
        fuzzer_names=[],
        allowed_job_type=None)

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)

  def test_empty_crash_type_or_state_returns_empty_without_bq(self):
    """Pending testcase without crash_type/crash_state skips BigQuery."""
    pending_tc = data_types.Testcase(
        project_name='attacker-project',
        job_type='attacker_asan_job',
        fuzzer_name='attacker_fuzzer',
        crash_type='',
        crash_state='',
        security_flag=False)
    pending_tc.put()
    self.mock.check_access_and_get_testcase.return_value = pending_tc

    resp = self._post(group_by='fuzzer_name')
    self.assertEqual(200, resp.status_int)
    self.assertEqual([], resp.json['groups'])
    self.assertEqual(0, self.fake_bq.query_count)
