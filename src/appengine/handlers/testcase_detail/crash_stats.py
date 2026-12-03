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
"""Handler for showing crash stats inside the testcase detail page."""

import http

from flask import request

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.datastore import data_types
from handlers import base_handler
from libs import crash_access
from libs import crash_stats
from libs import handler
from libs import helpers


def _empty_result(end, days, block):
  """Returns an empty crash stats payload."""
  return {'end': end, 'days': days, 'block': block, 'groups': []}


def _resolve_project_name(testcase):
  """Resolves the project name for a testcase, or None if unavailable."""
  if testcase.project_name:
    return testcase.project_name
  if not testcase.job_type:
    return None
  job = data_types.Job.query(data_types.Job.name == testcase.job_type).get()
  if not job:
    return None
  return (job.get_environment().get('PROJECT_NAME') or
          utils.default_project_name())


def _apply_access_scope(query, testcase):
  """Applies user access scoping to prevent cross-job/fuzzer leaks."""
  scope = crash_access.get_scope()
  if scope.is_privileged:
    return True
  if scope.everything and not testcase.security_flag:
    return True

  subqueries = crash_access.build_scope_subqueries(query, scope, 'job_type',
                                                   'fuzzer_name')

  fuzzer_name = testcase.actual_fuzzer_name()
  if testcase.job_type and fuzzer_name and not testcase.uploader_email:
    own_query = query.new_subquery()
    own_query.filter('job_type', testcase.job_type)
    own_query.filter('fuzzer_name', fuzzer_name)
    subqueries.append(own_query)

  if not subqueries:
    return False

  query.union(*subqueries)
  return True


def get_result(testcase, end, block, days, group_by):
  """Get slots for crash stats."""
  if not testcase.crash_type or not testcase.crash_state:
    return _empty_result(end, days, block)

  project_name = _resolve_project_name(testcase)
  if not project_name:
    return _empty_result(end, days, block)

  query = crash_stats.Query()
  query.group_by = group_by
  query.sort_by = 'total_count'
  query.set_time_params(end, days, block)

  query.filter('project', project_name)
  query.filter('crash_type', testcase.crash_type)
  query.filter('crash_state', testcase.crash_state)
  query.filter('security_flag', testcase.security_flag)

  if not _apply_access_scope(query, testcase):
    return _empty_result(end, days, block)

  try:
    _, rows = crash_stats.get(query, crash_stats.Query(), 0, 1)
  except (ValueError, OverflowError) as err:
    raise helpers.EarlyExitError('Invalid filters.',
                                 http.HTTPStatus.BAD_REQUEST) from err

  if not rows:
    return _empty_result(end, days, block)

  return rows[0]


class Handler(base_handler.Handler):
  """Serve crash stats data on testcase detail."""

  @handler.post(handler.JSON, handler.JSON)
  @handler.check_testcase_access
  def post(self, testcase):
    """Serve crash stats."""
    end = helpers.cast(request.get('end'), int, "'end' is not an int.")
    days = helpers.cast(request.get('days'), int, "'days' is not an int.")
    group_by = helpers.cast(
        request.get('groupBy'), str, "'groupBy' is not a string.")
    block = helpers.cast(request.get('block'), str, "'block' is not a string.")
    return self.render_json(get_result(testcase, end, block, days, group_by))
