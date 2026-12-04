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
"""Tests for dates helpers."""

import datetime
import unittest

from clusterfuzz._internal.base import dates


class NormalizeUtcNaiveTest(unittest.TestCase):
  """Tests for dates.normalize_utc_naive."""

  def test_naive_datetime_returned_unchanged(self):
    """Returns naive datetimes without modification."""
    value = datetime.datetime(2026, 12, 4, 10, 30, 0)
    self.assertEqual(dates.normalize_utc_naive(value), value)

  def test_timezone_aware_datetime_converted_to_naive_utc(self):
    """Converts timezone-aware datetimes to naive UTC."""
    tz_plus_2 = datetime.timezone(datetime.timedelta(hours=2))
    value = datetime.datetime(2026, 12, 4, 12, 30, 0, tzinfo=tz_plus_2)
    self.assertEqual(
        dates.normalize_utc_naive(value),
        datetime.datetime(2026, 12, 4, 10, 30, 0))

  def test_non_datetime_returns_none(self):
    """Returns None for non-datetime values."""
    self.assertIsNone(dates.normalize_utc_naive(None))
    self.assertIsNone(dates.normalize_utc_naive('2026-12-04T10:30:00'))
    self.assertIsNone(dates.normalize_utc_naive(12345))
