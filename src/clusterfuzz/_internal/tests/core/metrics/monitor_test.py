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
"""Tests for monitor."""
# pylint: disable=protected-access

import datetime
import os
import queue
import threading
import time
import unittest
from unittest import mock
from unittest.mock import patch

from clusterfuzz._internal.metrics import monitor
from clusterfuzz._internal.metrics import monitoring_metrics
from clusterfuzz._internal.platforms.android import flash
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers


class InitializeTest(unittest.TestCase):
  """Tests for initialize."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.config.local_config.ProjectConfig.get',
        'clusterfuzz._internal.metrics.monitor.check_module_loaded',
        'google.cloud.monitoring_v3.MetricServiceClient',
        'threading.Thread.start',
    ])
    helpers.patch_environ(self, {})
    self.mock.check_module_loaded.return_value = True
    self.mock.get.return_value = True

    os.environ['BOT_NAME'] = 'somebot'
    self._reset_monitor_state()
    self.addCleanup(self._reset_monitor_state)

  def _reset_monitor_state(self):
    monitor._active_monitoring_count = 0
    monitor._monitoring_daemon = None
    monitor._preemption_poller = None

  def test_local(self):
    """Tests no initialization on local development."""
    os.environ['LOCAL_DEVELOPMENT'] = '1'
    monitor.initialize()
    self.assertEqual(0, self.mock.start.call_count)

  def test_disabled(self):
    """Tests no initialization when monitoring is disabled in config."""
    self.mock.get.return_value = False
    monitor.initialize()
    self.assertEqual(0, self.mock.start.call_count)

  def test_error(self):
    """Tests error."""
    self.mock.check_module_loaded.return_value = False
    monitor.initialize()
    self.assertEqual(0, self.mock.start.call_count)

  def test_initialize(self):
    """Tests initialization."""
    monitor.initialize()
    self.assertEqual(1, self.mock.start.call_count)

  def test_initialize_swarming_monitored_resource(self):
    """Tests Swarming bots populate instance_id from BOT_NAME even with IS_K8S_ENV."""
    os.environ['SWARMING_BOT'] = 'True'
    os.environ['IS_K8S_ENV'] = 'True'
    os.environ['BOT_NAME'] = 'mac-103-h527'
    os.environ['APPLICATION_ID'] = 'clusterfuzz-development'

    monitor.initialize()

    self.assertEqual(1, self.mock.start.call_count)
    self.assertEqual(monitor._monitored_resource.labels['instance_id'],
                     'mac-103-h527')
    self.assertEqual(monitor._monitored_resource.labels['project_id'],
                     'clusterfuzz-development')
    self.assertEqual(monitor._monitored_resource.labels['zone'],
                     'us-central1-f')


class MonitorTest(unittest.TestCase):
  """Tests for monitor functions."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.monitor.check_module_loaded',
        'clusterfuzz._internal.base.persistent_cache.get_value',
        'clusterfuzz._internal.base.persistent_cache.set_value',
        'clusterfuzz._internal.base.persistent_cache.delete_value',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.get',
        'clusterfuzz._internal.platforms.android.settings.is_google_device',
        'clusterfuzz._internal.platforms.android.fetch_artifact.get_latest_artifact_info',
        'clusterfuzz._internal.system.environment.is_android_cuttlefish',
        'clusterfuzz._internal.platforms.android.flash.download_latest_build',
        'clusterfuzz._internal.platforms.android.adb.connect_to_cuttlefish_device',
        'clusterfuzz._internal.platforms.android.adb.recreate_cuttlefish_device',
        'clusterfuzz._internal.platforms.android.adb.get_device_state',
        'clusterfuzz._internal.platforms.android.adb.bad_state_reached',
    ])
    self.mock.check_module_loaded.return_value = True
    self.mock.get_value.return_value = None
    self.mock.is_google_device.return_value = True
    self.mock.get_latest_artifact_info.return_value = {
        'bid': 'test-bid',
        'branch': 'test-branch',
        'target': 'test-target'
    }
    self.mock.is_android_cuttlefish.return_value = True
    environment.set_value('BUILD_BRANCH', 'test-branch')
    environment.set_value('BUILD_TARGET', 'test-target')
    monitor.metrics_store().reset_for_testing()

  def _setup_monitoring_daemon(self, mock_client):
    """Setup and start monitoring daemon."""
    monitor.credentials._use_anonymous_credentials = lambda: False
    monitor._monitoring_v3_client = mock_client.return_value
    monitor.FLUSH_INTERVAL_SECONDS = 10
    monitor._monitoring_daemon = monitor._MonitoringDaemon(
        monitor._flush_metrics, monitor.FLUSH_INTERVAL_SECONDS)
    monitor.utils.get_application_id = lambda: 'google.com:clusterfuzz'
    os.environ['BOT_NAME'] = 'bot-1'
    monitor._initialize_monitored_resource()
    monitor._monitored_resource.labels['zone'] = 'us-central1-b'
    call_queue = queue.Queue()
    mock_create_time_series = mock_client.return_value.create_time_series
    mock_create_time_series.side_effect = (
        lambda **kwargs: call_queue.put(kwargs))
    monitor._monitoring_daemon.start()
    return call_queue

  def _assert_cuttlefish_boot_metric(self, time_series, instance_id,
                                     is_candidate, is_succeeded):
    """Asserts Cuttlefish boot failure metric presence and correctness in time series."""
    for ts in time_series:
      if ts.metric.type == "custom.googleapis.com/tip_boot_failure":
        if instance_id is not None and ts.metric.labels['instance_id'] != str(
            instance_id):
          continue
        if is_candidate is not None and ts.metric.labels['is_candidate'] != str(
            is_candidate):
          continue
        if is_succeeded is not None and ts.metric.labels['is_succeeded'] != str(
            is_succeeded):
          continue
        self.assertEqual(ts.metric.labels['instance_id'], str(instance_id))
        self.assertEqual(ts.metric.labels['is_candidate'], str(is_candidate))
        self.assertEqual(ts.metric.labels['is_succeeded'], str(is_succeeded))
        self.assertEqual(ts.metric.labels['build_id'], "test-bid")

  def _fake_get(self, path):
    if path == "instance/zone":
      return "projects/1234567890/zones/us-central1-b"
    if path == "instance/id":
      return "1234567890"
    return ""

  @patch(
      'clusterfuzz._internal.metrics.monitor.monitoring_v3.MetricServiceClient')
  def test_cuttlefish_boot_success_metric_for_candidate_fleet(
      self, mock_client):
    """Tests the metric emission for a successful Cuttlefish boot."""
    self.mock.get.side_effect = self._fake_get
    call_queue = self._setup_monitoring_daemon(mock_client)
    self.mock.get_device_state.return_value = 'device'
    flash.flash_to_latest_build_if_needed()
    args = call_queue.get(timeout=20)
    time_series = args['time_series']
    self._assert_cuttlefish_boot_metric(time_series, '1234567890', True, True)
    monitor._monitoring_daemon.stop()

  @patch(
      'clusterfuzz._internal.metrics.monitor.monitoring_v3.MetricServiceClient')
  def test_cuttlefish_boot_failure_metric_for_candidate_fleet(
      self, mock_client):
    """Tests the metric emission for a failed Cuttlefish boot."""
    self.mock.get.side_effect = self._fake_get
    call_queue = self._setup_monitoring_daemon(mock_client)
    flash.flash_to_latest_build_if_needed()
    args = call_queue.get(timeout=20)
    time_series = args['time_series']
    self._assert_cuttlefish_boot_metric(time_series, '1234567890', True, False)
    monitor._monitoring_daemon.stop()

  @patch(
      'clusterfuzz._internal.metrics.monitor.monitoring_v3.MetricServiceClient')
  def test_cuttlefish_boot_success_metric_for_production_fleet(
      self, mock_client):
    """Tests the metric emission for a successful Cuttlefish boot."""
    self.mock.get.side_effect = self._fake_get
    call_queue = self._setup_monitoring_daemon(mock_client)
    self.mock.get_device_state.return_value = 'device'
    flash.flash_to_latest_build_if_needed()
    args = call_queue.get(timeout=20)
    time_series = args['time_series']
    self._assert_cuttlefish_boot_metric(time_series, '1234567890', False, True)
    monitor._monitoring_daemon.stop()

  @patch(
      'clusterfuzz._internal.metrics.monitor.monitoring_v3.MetricServiceClient')
  def test_cuttlefish_boot_failure_metric_for_production_fleet(
      self, mock_client):
    """Tests the metric emission for a failed Cuttlefish boot."""
    self.mock.get.side_effect = self._fake_get
    call_queue = self._setup_monitoring_daemon(mock_client)
    flash.flash_to_latest_build_if_needed()
    args = call_queue.get(timeout=20)
    time_series = args['time_series']
    self._assert_cuttlefish_boot_metric(time_series, '1234567890', False, False)
    monitor._monitoring_daemon.stop()

  def test_counter_metric_success(self):
    self.assertIsInstance(
        monitor.CounterMetric('t', 'desc', field_spec=None),
        monitor._CounterMetric)

  def test_counter_metric_failure(self):
    """Test counter metric failure."""
    self.mock.check_module_loaded.return_value = False
    counter = monitor.CounterMetric(
        't', 'desc', field_spec=[
            monitor.StringField('name'),
        ])
    counter.increment()
    counter.increment({'name': 'test'})
    counter.increment_by(5)
    self.assertIsInstance(counter, monitor._MockMetric)

  def test_cumulative_distribution_metric_success(self):
    self.assertIsInstance(
        monitor.CumulativeDistributionMetric(
            'd', 'desc', bucketer=None, field_spec=None),
        monitor._CumulativeDistributionMetric)

  def test_cumulative_distribution_metric_failure(self):
    self.mock.check_module_loaded.return_value = False
    counter = monitor.CumulativeDistributionMetric(
        'd', 'desc', bucketer=None, field_spec=None)
    counter.add(10)
    self.assertIsInstance(counter, monitor._MockMetric)

  def test_get_region(self):
    """Ensure it assigns the right region"""
    self.assertEqual('linux', monitor._get_region('clusterfuzz-linux-0123'))
    self.assertEqual('linux', monitor._get_region('clusterfuzz-linux-hijk'))
    self.assertEqual('linux-high-end',
                     monitor._get_region('clusterfuzz-linux-high-end-0017'))
    self.assertEqual('linux-pre',
                     monitor._get_region('clusterfuzz-linux-pre-0123'))
    self.assertEqual('windows', monitor._get_region('clusterfuzz-windows-0010'))
    self.assertEqual('windows-pre',
                     monitor._get_region('clusterfuzz-windows-pre-0017'))
    self.assertEqual('android', monitor._get_region('clusterfuzz-android-1337'))
    self.assertEqual('mac', monitor._get_region('clusterfuzz-mac-1337'))
    self.assertEqual('unknown', monitor._get_region('diwejfwlejf'))

  def test_cumulative_distribution_metric_fixed(self):
    """Test _CumulativeDistributionMetric with fixed bucketer."""
    # Buckets:
    #   [-Inf, 0.1)
    #   [0.1, 0.2)
    #   [0.2, 0.3)
    #   ...
    #   [1.0, Inf)
    metric = monitor.CumulativeDistributionMetric(
        'name',
        description='test metric',
        bucketer=monitor.FixedWidthBucketer(width=0.1, num_finite_buckets=10),
        field_spec=None)

    metric.add(-1)
    metric.add(0.05)
    metric.add(0.1)
    metric.add(0.15)
    metric.add(0.3)
    metric.add(0.75)
    metric.add(1)
    metric.add(2)

    result = monitor.metrics_store().get(metric, None).value

    self.assertListEqual([
        1,
        1,
        2,
        1,
        0,
        0,
        0,
        0,
        1,
        0,
        0,
        2,
    ], result.buckets)

  def test_gauge_metric_success(self):
    """Test gauge metric success."""
    self.assertIsInstance(
        monitor.GaugeMetric('g', 'desc', field_spec=None), monitor._GaugeMetric)

  def test_gauge_metric_failure(self):
    """Test gauge metric failure."""
    self.mock.check_module_loaded.return_value = False
    gauge = monitor.GaugeMetric(
        'g', 'desc', field_spec=[
            monitor.StringField('name'),
        ])
    gauge.set(5)
    self.assertIsInstance(gauge, monitor._MockMetric)


class FlushMetricsTest(unittest.TestCase):
  """Tests for _flush_metrics and _MetricsStore clearing behavior."""

  def setUp(self):
    monitor.metrics_store().reset_for_testing()
    helpers.patch_environ(self, {})
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.get_application_id',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.is_gce',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.metrics.logs.warning',
        'clusterfuzz._internal.metrics.monitor.check_module_loaded',
        'time.time',
    ])
    self.mock.check_module_loaded.return_value = True
    self.mock.get_application_id.return_value = 'test-project'
    self.mock.is_gce.return_value = False
    self.mock_time = helpers.MockTime(start_time=100.0)
    self.mock.time.side_effect = self.mock_time.time

    self.uploaded_batches = []
    self.mock_client = unittest.mock.MagicMock()
    self.mock_client.common_project_path.return_value = 'projects/test-project'
    self.mock_client.create_time_series.side_effect = (
        lambda name, time_series: self.uploaded_batches.append(
            list(time_series)))

    client_patcher = patch.object(monitor, '_monitoring_v3_client',
                                  self.mock_client)
    client_patcher.start()
    self.addCleanup(client_patcher.stop)

    prev_resource = monitor._monitored_resource
    monitor._initialize_monitored_resource()
    self.addCleanup(setattr, monitor, '_monitored_resource', prev_resource)

  def _uploaded_types(self, batch):
    prefix = monitor.CUSTOM_METRIC_PREFIX
    return [ts.metric.type.removeprefix(prefix) for ts in batch]

  def test_flush_clears_cumulative_metrics_and_keeps_gauges(self):
    """Test that idle cumulative metrics are evicted on the next flush while gauges remain."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    dist = monitor.CumulativeDistributionMetric(
        'd',
        'desc',
        bucketer=monitor.FixedWidthBucketer(width=1.0, num_finite_buckets=5),
        field_spec=None)
    gauge = monitor.GaugeMetric('g', 'desc', field_spec=None)

    counter.increment()
    dist.add(2.0)
    gauge.set(1)

    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual({'c', 'd', 'g'},
                     set(self._uploaded_types(self.uploaded_batches[0])))
    first_counter_ts = next(
        ts for ts in self.uploaded_batches[0] if ts.metric.type.endswith('/c'))
    self.assertEqual(1, first_counter_ts.points[0].value.int64_value)
    # Cumulative metrics remain in the store until the next idle flush.
    self.assertEqual(1, monitor.metrics_store().get(counter, None).value)
    self.assertEqual(1, monitor.metrics_store().get(dist, None).value.count)

    # Second flush with no updates evicts idle cumulative metrics and only
    # emits the gauge.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(['g'], self._uploaded_types(self.uploaded_batches[0]))
    with self.assertRaises(KeyError):
      monitor.metrics_store().get(counter, None)
    with self.assertRaises(KeyError):
      monitor.metrics_store().get(dist, None)

    # Updating the counter after eviction starts a fresh cumulative interval.
    counter.increment_by(3)
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual({'c', 'g'},
                     set(self._uploaded_types(self.uploaded_batches[0])))
    updated_counter_ts = next(
        ts for ts in self.uploaded_batches[0] if ts.metric.type.endswith('/c'))
    self.assertEqual(3, updated_counter_ts.points[0].value.int64_value)
    self.assertGreater(updated_counter_ts.points[0].interval.start_time,
                       first_counter_ts.points[0].interval.end_time)

  def test_active_metric_not_evicted_across_flushes(self):
    """Test that a metric updated between flushes keeps its cumulative series."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    counter.increment()
    initial_start_time = monitor.metrics_store().get(counter, None).start_time

    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    first_point = self.uploaded_batches[0][0].points[0]
    self.assertEqual(1, first_point.value.int64_value)

    # Update before the next flush: metric should not be evicted or reset.
    counter.increment_by(3)
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    second_point = self.uploaded_batches[0][0].points[0]
    self.assertEqual(4, second_point.value.int64_value)
    self.assertEqual(
        int(initial_start_time),
        int(second_point.interval.start_time.timestamp()))

    # Next flush with no updates evicts the counter and uploads nothing.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_flush_retains_metrics_on_upload_failure(self):
    """Test that failed uploads keep metrics in the store for the next flush."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    dist = monitor.CumulativeDistributionMetric(
        'd',
        'desc',
        bucketer=monitor.FixedWidthBucketer(width=1.0, num_finite_buckets=5),
        field_spec=None)

    counter.increment_by(2)
    dist.add(1.5)
    initial_start_time = monitor.metrics_store().get(counter, None).start_time

    self.mock_client.create_time_series.side_effect = RuntimeError('rpc error')
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    # Metrics should still be in the store with the original start_time.
    stored_counter = monitor.metrics_store().get(counter, None)
    self.assertEqual(2, stored_counter.value)
    self.assertEqual(initial_start_time, stored_counter.start_time)
    self.assertEqual(1, monitor.metrics_store().get(dist, None).value.count)

    # Next flush succeeds; metrics stay in the store until the following idle
    # flush.
    self.mock_client.create_time_series.side_effect = (
        lambda name, time_series: self.uploaded_batches.append(
            list(time_series)))
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual({'c', 'd'},
                     set(self._uploaded_types(self.uploaded_batches[0])))
    self.assertEqual(2, monitor.metrics_store().get(counter, None).value)
    self.assertEqual(1, monitor.metrics_store().get(dist, None).value.count)

    # Following idle flush evicts both metrics and uploads nothing.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_flush_failure_after_prior_flush_does_not_evict_updated_metric(self):
    """Test that a failed flush does not leave stale flushed keys that evict updates."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    counter.increment()

    # Flush 1 succeeds.
    self.mock_time.advance(10.0)
    monitor._flush_metrics()
    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(1, self.uploaded_batches[0][0].points[0].value.int64_value)

    # Update counter, then Flush 2 fails.
    counter.increment()
    self.uploaded_batches.clear()
    self.mock_client.create_time_series.side_effect = RuntimeError('rpc error')
    self.mock_time.advance(10.0)
    monitor._flush_metrics()
    self.assertEqual([], self.uploaded_batches)

    # Flush 3 succeeds and must still upload the updated value (not evict it).
    self.mock_client.create_time_series.side_effect = (
        lambda name, time_series: self.uploaded_batches.append(
            list(time_series)))
    self.mock_time.advance(10.0)
    monitor._flush_metrics()
    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(2, self.uploaded_batches[0][0].points[0].value.int64_value)

    # Flush 4 (idle) evicts the counter.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()
    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_flush_partial_batch_failure(self):
    """Test that succeeded batches are evicted on the next idle flush while failed batches retry."""
    counter = monitor.CounterMetric(
        'c', 'desc', field_spec=[monitor.StringField('k')])
    counter.increment({'k': '1'})
    counter.increment({'k': '2'})
    counter.increment({'k': '3'})

    call_count = 0

    def fail_second_batch(name, time_series):
      del name
      nonlocal call_count
      call_count += 1
      if call_count == 2:
        raise RuntimeError('batch 2 failed')
      self.uploaded_batches.append(list(time_series))

    self.mock_client.create_time_series.side_effect = fail_second_batch
    self.mock_time.advance(10.0)
    with patch.object(monitor, 'MAX_TIME_SERIES_PER_CALL', 2):
      monitor._flush_metrics()

    # Batch 1 (2 items) uploaded; batch 2 (1 item) failed. All remain in store
    # until the next flush.
    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(2, len(self.uploaded_batches[0]))
    self.assertEqual(1, monitor.metrics_store().get(counter, {'k': '3'}).value)

    # Next flush evicts batch 1 items and retries only batch 2 ('k': '3').
    self.uploaded_batches.clear()
    self.mock_client.create_time_series.side_effect = (
        lambda name, time_series: self.uploaded_batches.append(
            list(time_series)))
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(1, len(self.uploaded_batches[0]))
    self.assertEqual('3', self.uploaded_batches[0][0].metric.labels['k'])

    # Following idle flush evicts 'k': '3' and uploads nothing.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_flush_preserves_metrics_modified_during_upload(self):
    """Test that a metric updated during upload is not evicted on the next flush."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    counter.increment()
    initial_start_time = monitor.metrics_store().get(counter, None).start_time

    def upload_and_mutate(name, time_series):
      del name
      self.uploaded_batches.append(list(time_series))
      # Simulate a concurrent write while the RPC is in flight.
      counter.increment_by(3)

    self.mock_client.create_time_series.side_effect = upload_and_mutate
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    # First upload sent value 1, and concurrent update (+3) is retained.
    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(1, self.uploaded_batches[0][0].points[0].value.int64_value)
    stored = monitor.metrics_store().get(counter, None)
    self.assertEqual(4, stored.value)
    self.assertEqual(initial_start_time, stored.start_time)

    # Next flush (without concurrent update) uploads 4 with same start_time.
    self.uploaded_batches.clear()
    self.mock_client.create_time_series.side_effect = (
        lambda name, time_series: self.uploaded_batches.append(
            list(time_series)))
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    point = self.uploaded_batches[0][0].points[0]
    self.assertEqual(4, point.value.int64_value)
    self.assertEqual(
        int(initial_start_time), int(point.interval.start_time.timestamp()))

    # Following idle flush evicts the counter and uploads nothing.
    self.uploaded_batches.clear()
    self.mock_time.advance(10.0)
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_flush_skips_metrics_with_start_time_gte_end_time(self):
    """Test that cumulative metrics with start_time >= end_time are skipped."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    counter.increment()

    # Flush at the same timestamp: start_time == end_time.
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual(1, monitor.metrics_store().get(counter, None).value)

    # Advancing time allows the metric to flush.
    self.mock_time.advance(1.0)
    monitor._flush_metrics()

    self.assertEqual(1, len(self.uploaded_batches))
    self.assertEqual(1, self.uploaded_batches[0][0].points[0].value.int64_value)
    self.assertEqual(1, monitor.metrics_store().get(counter, None).value)

    # Following idle flush evicts the counter and uploads nothing.
    self.uploaded_batches.clear()
    self.mock_time.advance(1.0)
    monitor._flush_metrics()

    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

  def test_reset_start_time_respects_min_reset_gap(self):
    """Test that recreated metrics start strictly after the last flush."""
    counter = monitor.CounterMetric('c', 'desc', field_spec=None)
    counter.increment()

    self.mock_time.advance(10.0)  # t = 110.0
    monitor._flush_metrics()
    self.assertEqual(1, len(self.uploaded_batches))

    # Idle flush evicts the counter while preserving last_flush_end_time=110.0.
    self.uploaded_batches.clear()
    monitor._flush_metrics()
    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))

    # Simulate coarse clock or NTP step-back (t = 109.0 < last_flush_end 110.0).
    self.mock_time.advance(-1.0)
    counter.increment()

    stored = monitor.metrics_store().get(counter, None)
    expected_start_time = 110.0 + monitor.MIN_RESET_GAP_SECONDS
    self.assertAlmostEqual(expected_start_time, stored.start_time)

    # Flushing before wall clock passes start_time skips it safely.
    self.uploaded_batches.clear()
    monitor._flush_metrics()
    self.assertEqual([], self.uploaded_batches)
    self.assertEqual(1, monitor.metrics_store().get(counter, None).value)

    # Once time advances past start_time, it flushes cleanly.
    self.mock_time.advance(2.0)  # t = 111.0
    monitor._flush_metrics()
    self.assertEqual(1, len(self.uploaded_batches))

    # Following idle flush evicts the counter.
    self.uploaded_batches.clear()
    self.mock_time.advance(1.0)
    monitor._flush_metrics()
    self.assertEqual([], self.uploaded_batches)
    self.assertEqual([], list(monitor.metrics_store().iter_store()))


class TestMonitoringDaemon(unittest.TestCase):
  """Tests that the monitoring daemon correctly flushes, and terminates."""

  def test_monitoring_daemon_calls_flush_while_looping(self):
    """Tests that flushes happen during the flushing loop."""
    calls = 0

    def mock_flush():
      nonlocal calls
      calls += 1

    daemon = monitor._MonitoringDaemon(mock_flush, 1)
    daemon.start()
    time.sleep(2)
    assert calls > 0
    daemon.stop()
    assert not daemon._flushing_thread.is_alive()

  def test_monitoring_daemon_flushes_after_stop(self):
    """Tests that flushes happen during prior to exit."""
    calls = 0

    def mock_flush():
      nonlocal calls
      calls += 1

    # Impose an absurdly large ticking interval, so only the
    # closing flush happens
    daemon = monitor._MonitoringDaemon(mock_flush, 10000)
    daemon.start()
    assert calls == 0
    daemon.stop()
    assert not daemon._flushing_thread.is_alive()
    assert calls == 1

  def test_monitoring_daemon_flush_triggers_flush_without_stopping(self):
    """Tests that flush() wakes the daemon to flush without terminating it."""
    flushed = threading.Event()
    calls = 0

    def mock_flush():
      nonlocal calls
      calls += 1
      flushed.set()

    daemon = monitor._MonitoringDaemon(mock_flush, 10000)
    daemon.start()
    self.assertEqual(0, calls)

    daemon.flush()
    self.assertTrue(flushed.wait(timeout=5))
    self.assertEqual(1, calls)
    self.assertTrue(daemon._flushing_thread.is_alive())

    daemon.stop()
    self.assertFalse(daemon._flushing_thread.is_alive())
    self.assertEqual(2, calls)

  def test_monitoring_daemons_serialize_flushes(self):
    """Tests that concurrent _MonitoringDaemon instances never flush in parallel."""
    first_flush_started = threading.Event()
    release_first_flush = threading.Event()
    second_flush_started = threading.Event()

    in_flight = 0
    max_in_flight = 0
    call_num = 0
    state_lock = threading.Lock()

    def controlled_flush():
      nonlocal in_flight, max_in_flight, call_num
      with state_lock:
        call_num += 1
        current_call = call_num
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)

      try:
        if current_call == 1:
          first_flush_started.set()
          self.assertTrue(release_first_flush.wait(timeout=5))
        else:
          second_flush_started.set()
      finally:
        with state_lock:
          in_flight -= 1

    daemon1 = monitor._MonitoringDaemon(controlled_flush, 10000)
    daemon2 = monitor._MonitoringDaemon(controlled_flush, 10000)
    daemon1.start()
    daemon2.start()

    daemon1.flush()
    self.assertTrue(first_flush_started.wait(timeout=5))

    daemon2.flush()
    self.assertFalse(second_flush_started.wait(timeout=0.05))

    release_first_flush.set()
    self.assertTrue(second_flush_started.wait(timeout=5))

    daemon1.stop()
    daemon2.stop()
    self.assertEqual(1, max_in_flight)


class WrapWithMonitoringTest(unittest.TestCase):
  """Tests for reference-counted wrap_with_monitoring."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.config.local_config.ProjectConfig.get',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.is_gce',
        'clusterfuzz._internal.google_cloud_utils.compute_metadata.is_preemptible',
        'clusterfuzz._internal.metrics.monitor.check_module_loaded',
        'clusterfuzz._internal.metrics.monitor._flush_metrics',
        'google.cloud.monitoring_v3.MetricServiceClient',
        'signal.signal',
    ])
    helpers.patch_environ(self, {'BOT_NAME': 'somebot'})
    self.mock.check_module_loaded.return_value = True
    self.mock.get.return_value = True
    self.mock.is_gce.return_value = False
    self.mock.is_preemptible.return_value = False

    monitor.stop(force=True)
    self.addCleanup(monitor.stop, force=True)

  def test_concurrent_wrap_with_monitoring(self):
    """Tests 0->1 initializes once, 2->1 flushes without stopping, 1->0 stops."""
    flushed = threading.Event()
    self.mock._flush_metrics.side_effect = flushed.set

    t1_entered = threading.Event()
    t2_entered = threading.Event()
    release_t1 = threading.Event()
    release_t2 = threading.Event()

    def worker(entered_event, release_event):
      with monitor.wrap_with_monitoring():
        entered_event.set()
        self.assertTrue(release_event.wait(timeout=5))

    t1 = threading.Thread(target=worker, args=(t1_entered, release_t1))
    t2 = threading.Thread(target=worker, args=(t2_entered, release_t2))

    with patch.object(monitor, 'FLUSH_INTERVAL_SECONDS', 10000):
      t1.start()
      self.assertTrue(t1_entered.wait(timeout=5))
      daemon = monitor._monitoring_daemon
      self.assertIsNotNone(daemon)
      self.assertEqual(1, monitor._active_monitoring_count)
      self.assertEqual(1, self.mock.MetricServiceClient.call_count)

      t2.start()
      self.assertTrue(t2_entered.wait(timeout=5))
      self.assertEqual(2, monitor._active_monitoring_count)
      self.assertEqual(1, self.mock.MetricServiceClient.call_count)
      self.assertIs(daemon, monitor._monitoring_daemon)

      # Exiting first context (2->1) triggers a flush without stopping daemon.
      release_t1.set()
      t1.join(timeout=5)
      self.assertFalse(t1.is_alive())
      self.assertEqual(1, monitor._active_monitoring_count)
      self.assertIs(daemon, monitor._monitoring_daemon)
      self.assertTrue(flushed.wait(timeout=5))
      self.assertTrue(daemon._flushing_thread.is_alive())

      # Exiting last context (1->0) stops and clears the daemon.
      release_t2.set()
      t2.join(timeout=5)
      self.assertFalse(t2.is_alive())
      self.assertEqual(0, monitor._active_monitoring_count)
      self.assertIsNone(monitor._monitoring_daemon)
      self.assertFalse(daemon._flushing_thread.is_alive())
      self.assertEqual(2, self.mock._flush_metrics.call_count)

  def test_sequential_wrap_with_monitoring(self):
    """Tests sequential wrap_with_monitoring calls initialize and stop cleanly."""
    with patch.object(monitor, 'FLUSH_INTERVAL_SECONDS', 10000):
      with monitor.wrap_with_monitoring():
        first_daemon = monitor._monitoring_daemon
        self.assertIsNotNone(first_daemon)
        self.assertEqual(1, monitor._active_monitoring_count)
      self.assertEqual(0, monitor._active_monitoring_count)
      self.assertIsNone(monitor._monitoring_daemon)
      self.assertFalse(first_daemon._flushing_thread.is_alive())

      with monitor.wrap_with_monitoring():
        second_daemon = monitor._monitoring_daemon
        self.assertIsNotNone(second_daemon)
        self.assertIsNot(first_daemon, second_daemon)
        self.assertEqual(1, monitor._active_monitoring_count)
      self.assertEqual(0, monitor._active_monitoring_count)
      self.assertIsNone(monitor._monitoring_daemon)
      self.assertFalse(second_daemon._flushing_thread.is_alive())

  def test_force_stop_with_active_contexts(self):
    """Tests stop(force=True) stops daemon even when count > 1."""
    with patch.object(monitor, 'FLUSH_INTERVAL_SECONDS', 10000):
      with monitor.wrap_with_monitoring():
        with monitor.wrap_with_monitoring():
          daemon = monitor._monitoring_daemon
          self.assertEqual(2, monitor._active_monitoring_count)
          monitor.stop(force=True)
          self.assertEqual(0, monitor._active_monitoring_count)
          self.assertIsNone(monitor._monitoring_daemon)
          self.assertFalse(daemon._flushing_thread.is_alive())
      self.assertEqual(0, monitor._active_monitoring_count)

  def test_initialize_exception_leaves_count_unchanged(self):
    """Tests that an exception in initialize() leaves the count unchanged."""
    self.mock.MetricServiceClient.side_effect = RuntimeError('init failed')
    with self.assertRaises(RuntimeError):
      with monitor.wrap_with_monitoring():
        pass
    self.assertEqual(0, monitor._active_monitoring_count)

  def test_trigger_shutdown_cleanup(self):
    """Tests _trigger_shutdown_cleanup runs callbacks and force-stops."""
    callback = mock.Mock()
    with patch.object(monitor, 'FLUSH_INTERVAL_SECONDS', 10000):
      with patch.object(monitor, '_on_sigterm_callbacks', [callback]):
        with monitor.wrap_with_monitoring():
          with monitor.wrap_with_monitoring():
            daemon = monitor._monitoring_daemon
            self.assertEqual(2, monitor._active_monitoring_count)
            monitor._trigger_shutdown_cleanup()
            callback.assert_called_once()
            self.assertEqual(0, monitor._active_monitoring_count)
            self.assertIsNone(monitor._monitoring_daemon)
            self.assertFalse(daemon._flushing_thread.is_alive())
        self.assertEqual(0, monitor._active_monitoring_count)

  def test_preemptible_poller_refcounting(self):
    """Tests _PreemptionPoller starts once on 0->1 and stops on 1->0."""
    self.mock.is_preemptible.return_value = True
    with patch.object(monitor, 'FLUSH_INTERVAL_SECONDS', 10000):
      with patch.object(monitor, '_PreemptionPoller') as mock_poller_cls:
        poller = mock_poller_cls.return_value
        with monitor.wrap_with_monitoring():
          self.assertEqual(1, monitor._active_monitoring_count)
          self.assertIs(poller, monitor._preemption_poller)
          mock_poller_cls.assert_called_once_with(
              monitor.PREEMPTION_CHECK_INTERVAL)
          poller.start.assert_called_once()
          poller.stop.assert_not_called()

          with monitor.wrap_with_monitoring():
            self.assertEqual(2, monitor._active_monitoring_count)
            self.assertIs(poller, monitor._preemption_poller)
            mock_poller_cls.assert_called_once()
            poller.start.assert_called_once()
            poller.stop.assert_not_called()

          self.assertEqual(1, monitor._active_monitoring_count)
          self.assertIs(poller, monitor._preemption_poller)
          poller.stop.assert_not_called()

        self.assertEqual(0, monitor._active_monitoring_count)
        self.assertIsNone(monitor._preemption_poller)
        poller.stop.assert_called_once()


@unittest.skip('Skip this because it\'s only used by metzman for debugging.')
class JonathanDebugTest(unittest.TestCase):
  """Sets up the flusher thread so we can debug it."""

  def test_flush(self):
    """Sets up the flusher thread so we can debug it."""
    monitor.credentials._use_anonymous_credentials = lambda: False
    monitor._monitoring_v3_client = monitor.monitoring_v3.MetricServiceClient(
        credentials=monitor.credentials.get_default()[0])
    monitor.FLUSH_INTERVAL_SECONDS = 1
    monitor._monitoring_daemon = monitor._MonitoringDaemon(
        monitor._flush_metrics, monitor.FLUSH_INTERVAL_SECONDS)
    labels = {
        'revision': '1',
        'os_type': 'linux',
        'release': 'candidate',
        'os_version': 'v5'
    }
    monitoring_metrics.BOT_COUNT.set(1, labels)
    monitoring_metrics.CHROME_TEST_SYNCER_SUCCESS.increment()
    monitor.utils.get_application_id = lambda: 'google.com:clusterfuzz'
    os.environ['BOT_NAME'] = 'bot-1'
    monitor._initialize_monitored_resource()
    monitor._monitored_resource.labels['zone'] = 'us-central1-b'
    monitor._monitoring_daemon.start()

  def test_cumulative_distribution_metric_geometric(self):
    """Test _CumulativeDistributionMetric with geometric bucketer."""
    # Buckets:
    #   [-Inf, 1)
    #   [1, 2)
    #   [2, 4)
    #   [4, 8)
    #   [8, 16)
    #   [16, 32)
    #   [32, 64)
    #   [64, Inf)
    metric = monitor.CumulativeDistributionMetric(
        'name',
        description='test metric',
        bucketer=monitor.GeometricBucketer(
            scale=1.0, growth_factor=2, num_finite_buckets=6),
        field_spec=None)

    metric.add(0)
    metric.add(1)
    metric.add(2)
    metric.add(3)
    metric.add(12)
    metric.add(17)
    metric.add(31)
    metric.add(32.1)
    metric.add(40)
    metric.add(64.1)
    result = monitor.metrics_store().get(metric, None).value

    self.assertListEqual([
        1,
        1,
        2,
        0,
        1,
        2,
        2,
        1,
    ], result.buckets)


class TimeStatTrackerTest(unittest.TestCase):
  """Tests for TimeStatTracker."""

  def setUp(self):
    monitor.metrics_store().reset_for_testing()
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.monitor.check_module_loaded',
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.metrics.logs.warning',
        'time.time',
    ])
    self.mock.check_module_loaded.return_value = True
    self.mock_time = helpers.MockTime(start_time=10.0)
    self.mock.time.side_effect = self.mock_time.time
    self.metric = monitor.CumulativeDistributionMetric(
        'test_steps_duration',
        description='test',
        bucketer=monitor.FixedWidthBucketer(width=1.0, num_finite_buckets=10),
        field_spec=[
            monitor.StringField('tag'),
            monitor.StringField('step'),
            monitor.BooleanField('success'),
        ])

  def test_track_success(self):
    """Test tracking step time on success."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1'):
      self.mock_time.advance(4.5)

    self.assertEqual({'step_1': datetime.timedelta(seconds=4.5)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': True})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(4.5, dist.sum)

  def test_track_step_fail(self):
    """Test if step.fail() marks failure."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1') as step:
      self.mock_time.advance(3.2)
      step.fail()

    self.assertEqual({'step_1': datetime.timedelta(seconds=3.2)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': False})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(3.2, dist.sum)

  def test_track_unhandled_exception_reraised(self):
    """Test unhandled exception marks failure and is re-raised."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with self.assertRaises(RuntimeError):
      with tracker.track('step_1'):
        self.mock_time.advance(6.0)
        raise RuntimeError('boom')

    self.assertEqual({'step_1': datetime.timedelta(seconds=6.0)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': False})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(6.0, dist.sum)

  def test_track_without_metric(self):
    """Test tracking stats when metric is None."""
    tracker = monitor.TimeStatTracker()
    with tracker.track('step_1'):
      self.mock_time.advance(2.0)

    self.assertEqual({'step_1': datetime.timedelta(seconds=2.0)}, tracker.stats)

  def test_missing_required_fields_in_metric(self):
    """Test error logged and metric disabled when step/success fields missing."""
    invalid_metric = monitor.CounterMetric(
        'invalid_metric',
        description='test',
        field_spec=[monitor.StringField('tag')])
    tracker = monitor.TimeStatTracker(invalid_metric, {'tag': 'val'})
    self.assertIsNone(tracker.metric)
    self.assertGreater(self.mock.error.call_count, 0)

    with tracker.track('step_1'):
      self.mock_time.advance(1.5)
    self.assertEqual({'step_1': datetime.timedelta(seconds=1.5)}, tracker.stats)

  def test_time_accumulation(self):
    """Test if time measurements are accumulated in stats."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1'):
      self.mock_time.advance(4.5)
    with tracker.track('step_1'):
      self.mock_time.advance(3.2)
    tracker.record('step_1', 2.3)

    self.assertEqual(
        {
            'step_1': datetime.timedelta(seconds=10.0)
        }, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': True})
    self.assertEqual(3, dist.count)
    self.assertAlmostEqual(10.0, dist.sum)

  def test_sequential_steps_no_error(self):
    """Test that sequential (non-nested) steps do not log errors."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1'):
      self.mock_time.advance(1.0)
    with tracker.track('step_2'):
      self.mock_time.advance(2.0)

    self.mock.error.assert_not_called()
    self.assertIsNone(tracker.current_step)

  def test_nested_step_logs_error(self):
    """Test that a nested step logs an error but is still tracked."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      self.mock_time.advance(1.0)
      with tracker.track('inner'):
        self.mock_time.advance(2.0)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('outer', error_message)
    self.assertIn('inner', error_message)
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=3.0),
            'inner': datetime.timedelta(seconds=2.0),
        },
        tracker.stats)
    self.assertIsNone(tracker.current_step)

  def test_nested_step_restores_parent(self):
    """Test that the parent step is restored after a nested step exits."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      with tracker.track('inner_1'):
        self.assertEqual('inner_1', tracker.current_step)
        with tracker.track('inner_1.2'):
          self.assertEqual('inner_1.2', tracker.current_step)
        self.assertEqual('inner_1', tracker.current_step)
      self.assertEqual('outer', tracker.current_step)
      with tracker.track('inner_2'):
        pass

    expected_nested_steps = [
        ('outer', 'inner_1'),
        ('inner_1', 'inner_1.2'),
        ('outer', 'inner_2'),
    ]
    self.assertEqual(len(expected_nested_steps), self.mock.error.call_count)
    for (parent_step, current_step), call_args in zip(
        expected_nested_steps, self.mock.error.call_args_list):
      error_message = call_args[0][0]
      self.assertIn(parent_step, error_message)
      self.assertIn(current_step, error_message)
    self.assertIsNone(tracker.current_step)

  def test_current_step_reset_on_exception(self):
    """Test that current step is reset when the step raises."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with self.assertRaises(RuntimeError):
      with tracker.track('step_1'):
        raise RuntimeError('boom')

    self.assertIsNone(tracker.current_step)
    with tracker.track('step_2'):
      pass
    self.mock.error.assert_not_called()

  def test_track_nested_expected_parent(self):
    """Test that explicitly specifying expected_parent_step logs no error."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      self.mock_time.advance(1.0)
      with tracker.track('inner', expected_parent_step='outer'):
        self.assertEqual('inner', tracker.current_step)
        self.mock_time.advance(2.0)
      self.assertEqual('outer', tracker.current_step)

    self.mock.error.assert_not_called()
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=3.0),
            'inner': datetime.timedelta(seconds=2.0),
        },
        tracker.stats)
    outer_dist = self.metric.get({
        'tag': 'val',
        'step': 'outer',
        'success': True
    })
    self.assertEqual(1, outer_dist.count)
    self.assertAlmostEqual(3.0, outer_dist.sum)
    inner_dist = self.metric.get({
        'tag': 'val',
        'step': 'inner',
        'success': True
    })
    self.assertEqual(1, inner_dist.count)
    self.assertAlmostEqual(2.0, inner_dist.sum)
    self.assertIsNone(tracker.current_step)

  def test_track_expected_parent_mismatch(self):
    """Test that track logs an error when expected_parent_step does not match."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      with tracker.track('inner', expected_parent_step='other'):
        self.mock_time.advance(2.0)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('outer', error_message)
    self.assertIn('other', error_message)
    self.assertIn('inner', error_message)
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=2.0),
            'inner': datetime.timedelta(seconds=2.0),
        },
        tracker.stats)
    self.assertIsNone(tracker.current_step)

  def test_track_expected_parent_without_active_step(self):
    """Test that track logs an error when expected_parent_step is set at top level."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('inner', expected_parent_step='outer'):
      self.mock_time.advance(1.5)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('outer', error_message)
    self.assertIn('inner', error_message)
    self.assertEqual({'inner': datetime.timedelta(seconds=1.5)}, tracker.stats)
    self.assertIsNone(tracker.current_step)

  def test_record_success(self):
    """Test recording a manual measurement on success."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    tracker.record('step_1', 4.5)

    self.mock.error.assert_not_called()
    self.assertEqual({'step_1': datetime.timedelta(seconds=4.5)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': True})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(4.5, dist.sum)

  def test_record_failure(self):
    """Test recording a manual measurement on failure."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    tracker.record('step_1', 3.2, False)

    self.mock.error.assert_not_called()
    self.assertEqual({'step_1': datetime.timedelta(seconds=3.2)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': False})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(3.2, dist.sum)

  def test_record_nested_expected_parent(self):
    """Test manual measurement nested inside an expected parent step."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      self.mock_time.advance(1.0)
      tracker.record('inner', 2.5, expected_parent_step='outer')
      self.assertEqual('outer', tracker.current_step)
      self.mock_time.advance(2.0)

    self.mock.error.assert_not_called()
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=3.0),
            'inner': datetime.timedelta(seconds=2.5),
        },
        tracker.stats)
    inner_dist = self.metric.get({
        'tag': 'val',
        'step': 'inner',
        'success': True
    })
    self.assertEqual(1, inner_dist.count)
    self.assertAlmostEqual(2.5, inner_dist.sum)
    self.assertIsNone(tracker.current_step)

  def test_record_nested_unexpected_parent(self):
    """Test manual measurement logs an error when nested without expected parent."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('outer'):
      tracker.record('inner', 2.0)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('outer', error_message)
    self.assertIn('inner', error_message)
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=0.0),
            'inner': datetime.timedelta(seconds=2.0),
        },
        tracker.stats)
    self.assertIsNone(tracker.current_step)

  def test_track_self_nesting_logs_error(self):
    """Test that track logs an error when expected_parent_step equals step."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1'):
      with tracker.track('step_1', expected_parent_step='step_1'):
        self.mock_time.advance(1.5)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('step_1', error_message)
    self.assertIsNone(tracker.current_step)

  def test_record_self_nesting_logs_error(self):
    """Test that record logs an error when expected_parent_step equals step."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with tracker.track('step_1'):
      tracker.record('step_1', 2.0, expected_parent_step='step_1')

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('step_1', error_message)
    self.assertIsNone(tracker.current_step)

  def test_record_negative_duration_clamped_to_zero(self):
    """Test that negative durations log an error and are clamped to 0."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    tracker.record('step_1', -1.5)

    self.mock.error.assert_called_once()
    error_message = self.mock.error.call_args[0][0]
    self.assertIn('step_1', error_message)
    self.assertEqual({'step_1': datetime.timedelta(seconds=0.0)}, tracker.stats)
    dist = self.metric.get({'tag': 'val', 'step': 'step_1', 'success': True})
    self.assertEqual(1, dist.count)
    self.assertAlmostEqual(0.0, dist.sum)

  def test_track_nested_exception_unwinds(self):
    """Test that an exception in a nested step fails both and unwinds state."""
    tracker = monitor.TimeStatTracker(self.metric, {'tag': 'val'})
    with self.assertRaises(ValueError):
      with tracker.track('outer'):
        self.mock_time.advance(1.0)
        with tracker.track('inner', expected_parent_step='outer'):
          self.mock_time.advance(2.0)
          raise ValueError('boom')

    self.mock.error.assert_not_called()
    self.assertIsNone(tracker.current_step)
    self.assertEqual(
        {
            'outer': datetime.timedelta(seconds=3.0),
            'inner': datetime.timedelta(seconds=2.0),
        },
        tracker.stats)
    outer_dist = self.metric.get({
        'tag': 'val',
        'step': 'outer',
        'success': False
    })
    self.assertEqual(1, outer_dist.count)
    self.assertAlmostEqual(3.0, outer_dist.sum)
    inner_dist = self.metric.get({
        'tag': 'val',
        'step': 'inner',
        'success': False
    })
    self.assertEqual(1, inner_dist.count)
    self.assertAlmostEqual(2.0, inner_dist.sum)
