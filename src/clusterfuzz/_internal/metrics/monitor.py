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
"""Monitoring."""
# pylint: disable=invalid-name
# TODO(ochang): Remove V3 from names once all metrics are migrated to
# stackdriver.

import bisect
import collections
import contextlib
import dataclasses
import datetime
import functools
import itertools
import re
import signal
import threading
import time
from typing import Iterable
from typing import List

import requests

try:
  from google.cloud import monitoring_v3
except (ImportError, RuntimeError):
  monitoring_v3 = None

from google.api import label_pb2
from google.api import metric_pb2
from google.api import monitored_resource_pb2
from google.api_core import exceptions
from google.api_core import retry
from google.protobuf import timestamp_pb2

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.config import local_config
from clusterfuzz._internal.google_cloud_utils import compute_metadata
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.system import environment

CUSTOM_METRIC_PREFIX = 'custom.googleapis.com/'
FLUSH_INTERVAL_SECONDS = 10 * 60  # 10 minutes.
PREEMPTION_CHECK_INTERVAL = 15  # seconds
RETRY_DEADLINE_SECONDS = 5 * 60  # 5 minutes.
INITIAL_DELAY_SECONDS = 16
MAXIMUM_DELAY_SECONDS = 2 * 60  # 2 minutes.
MAX_TIME_SERIES_PER_CALL = 200
# Cloud Monitoring uses closed intervals and requires >= 1ms between
# prev_end_time and a reset's new start_time. Use 2ms to account for float64 to
# nanosecond truncation in _time_to_timestamp.
MIN_RESET_GAP_SECONDS = 0.002
# Cloud Monitoring requires time intervals to be at least 1 microsecond long.
MIN_INTERVAL_GAP_SECONDS = 1e-6

# Since `monitoring_v3` is only conditionally imported, pylint complains about
# any accesses to its members. Define type aliases here once and for all, for
# use below.
if monitoring_v3 is not None:
  _TimeInterval = monitoring_v3.types.TimeInterval  # pylint: disable=no-member
  _Point = monitoring_v3.types.Point  # pylint: disable=no-member
  _TimeSeries = monitoring_v3.types.TimeSeries  # pylint: disable=no-member
else:
  _TimeInterval = None
  _Point = None
  _TimeSeries = None


@retry.Retry(
    predicate=retry.if_exception_type((
        exceptions.Aborted,
        exceptions.DeadlineExceeded,
        exceptions.ResourceExhausted,
        exceptions.ServerError,
        exceptions.ServiceUnavailable,
    )),
    initial=INITIAL_DELAY_SECONDS,
    maximum=MAXIMUM_DELAY_SECONDS,
    deadline=RETRY_DEADLINE_SECONDS)
def _create_time_series(name: str, time_series: List[_TimeSeries]) -> bool:
  """Wraps `create_time_series()` from the monitoring client.

  Adds retries and logging. Returns True on success, or False otherwise.
  """
  try:
    _monitoring_v3_client.create_time_series(name=name, time_series=time_series)
  except Exception as e:
    logs.warning(f'Error uploading time series: {e}')
    logs.warning(f'Time series - {name} - contents: {time_series}')
    return False
  return True


class _MockMetric:
  """Mock metric object, used for when monitoring isn't available."""

  def _mock_method(self, *args, **kwargs):  # pylint: disable=unused-argument
    pass

  def __getattr__(self, _):
    return self._mock_method


def _time_series_sort_key(ts):
  return ts.points[-1].interval.start_time


def _flush_metrics():
  """Flushes all metrics stored in _metrics_store"""
  project_path = _monitoring_v3_client.common_project_path(  # pylint: disable=no-member
      utils.get_application_id())
  flushed_non_gauge_keys = []
  end_time = time.time()
  try:
    _metrics_store.clear_flushed_keys()
    time_series = []
    keys = []
    for key, (metric, labels, start_time, value) in _metrics_store.iter_store():
      if (metric.metric_kind == metric_pb2.MetricDescriptor.MetricKind.GAUGE  # pylint: disable=no-member
         ):
        start_time = end_time
        key = None  # Do not clear Gauge metrics
      elif end_time - start_time <= MIN_INTERVAL_GAP_SECONDS:
        # Avoid sending time series that will be rejected by Cloud Monitoring
        continue
      series = _TimeSeries()
      metric.monitoring_v3_time_series(series, labels, start_time, end_time,
                                       value)
      time_series.append(series)
      keys.append(key)

    for start in range(0, len(time_series), MAX_TIME_SERIES_PER_CALL):
      end = min(start + MAX_TIME_SERIES_PER_CALL, len(time_series))
      batch = time_series[start:end]
      key_batch = keys[start:end]
      batch.sort(key=_time_series_sort_key)
      if _create_time_series(project_path, batch):
        flushed_non_gauge_keys.extend(k for k in key_batch if k is not None)
  except Exception as e:
    if environment.is_android():
      # FIXME: This exception is extremely common on Android. We are already
      # aware of the problem, don't make more noise about it.
      logs.warning(f'Failed to flush metrics: {e}')
    else:
      logs.error(f'Failed to flush metrics: {e}')
  finally:
    if flushed_non_gauge_keys:
      _metrics_store.mark_flushed_keys(flushed_non_gauge_keys, end_time)


_on_sigterm_callbacks = []


def register_on_sigterm(callback):
  """Register a callback to be called on SIGTERM."""
  _on_sigterm_callbacks.append(callback)


def _trigger_shutdown_cleanup():
  """Runs registered callbacks and stops the monitoring daemon."""
  for callback in _on_sigterm_callbacks:
    try:
      callback()
    except Exception as e:
      logs.error(f'Error in callback: {e}')
  logs.info('Stopping monitoring daemon.')
  stop(force=True)


def handle_sigterm(signo, stack_frame):  #pylint: disable=unused-argument
  logs.info('Handling SIGTERM.')
  _trigger_shutdown_cleanup()
  logs.info('SIGTERM handled, metrics flushed.')


@contextlib.contextmanager
def wrap_with_monitoring():
  """Wraps execution so we flush metrics on exit"""
  initialize()
  try:
    # Signals can only be handled in the main thread/interpreter
    # GAE crons do not satisfy this condition
    if not environment.is_running_on_app_engine():
      signal.signal(signal.SIGTERM, handle_sigterm)
    yield
  finally:
    stop()


class _MonitoringDaemon():
  """Wrapper for the daemon threads responsible for flushing metrics."""

  _flush_lock = threading.Lock()

  def __init__(self, flush_function, tick_interval):
    self._tick_interval = tick_interval
    self._flush_function = flush_function
    self._flushing_thread = threading.Thread(
        name='flushing_thread', target=self._flush_loop, daemon=True)
    self._wake_event = threading.Event()
    self._should_stop = False

  def _flush_loop(self):
    while True:
      self._wake_event.wait(timeout=self._tick_interval)
      self._wake_event.clear()
      should_stop = self._should_stop
      with _MonitoringDaemon._flush_lock:
        self._flush_function()
      if should_stop:
        break

  def start(self):
    self._flushing_thread.start()

  def flush(self):
    self._wake_event.set()

  def stop(self):
    self._should_stop = True
    self._wake_event.set()
    self._flushing_thread.join()


class _PreemptionPoller():
  """Background thread to poll GCP metadata for preemption."""

  def __init__(self, check_interval):
    self._check_interval = check_interval
    self._poller_thread = threading.Thread(
        name='preemption_poller', target=self._poll_loop, daemon=True)
    self._poller_thread_stop_event = threading.Event()

  def _poll_loop(self):
    """Polls GCP metadata for preemption status."""
    if not compute_metadata.is_gce():
      return

    while True:
      should_stop = self._poller_thread_stop_event.wait(
          timeout=self._check_interval)
      if should_stop:
        break

      try:
        status = compute_metadata.get_preempted_status()
        if status and status.strip().upper() == 'TRUE':
          logs.info('Preemption detected via metadata!')
          _trigger_shutdown_cleanup()
          break
      except requests.exceptions.HTTPError as e:
        if e.response.status_code != 404:
          logs.warning(f'HTTP error checking preemption metadata: {e}')
      except Exception as e:
        logs.warning(f'Unknown error checking preemption metadata: {e}')

  def start(self):
    self._poller_thread.start()

  def stop(self):
    self._poller_thread_stop_event.set()
    if threading.current_thread() != self._poller_thread:
      self._poller_thread.join()


_StoreValue = collections.namedtuple(
    '_StoreValue', ['metric', 'labels', 'start_time', 'value'])


class _MetricsStore:
  """In-process metrics store."""

  def __init__(self):
    self._store = {}
    self._dirty = set()
    self._flushed_keys = set()
    self._last_flush_end_time = 0.0
    self._lock = threading.RLock()

  def _get_key(self, metric_name, labels):
    """Get the key used for storing values."""
    if labels:
      normalized_labels = tuple(sorted(labels.items()))
    else:
      normalized_labels = None

    return (metric_name, normalized_labels)

  def _get_new_start_time(self):
    """Get a start_time strictly after the last flush's end_time."""
    return max(time.time(), self._last_flush_end_time + MIN_RESET_GAP_SECONDS)

  def iter_store(self):
    with self._lock:
      self._dirty.clear()
      yield from self._store.items()

  def mark_flushed_keys(self, key_list: Iterable, end_time: float):
    with self._lock:
      self._last_flush_end_time = max(self._last_flush_end_time, end_time)
      self._flushed_keys = set(key_list)

  def clear_flushed_keys(self):
    with self._lock:
      for key in self._flushed_keys:
        if key not in self._dirty and key in self._store:
          del self._store[key]
      self._flushed_keys.clear()

  def get(self, metric, labels):
    """Get the stored value for the metric."""
    with self._lock:
      key = self._get_key(metric.name, labels)
      return self._store[key]

  def put(self, metric, labels, value):
    """Store new value for the metric."""
    with self._lock:
      key = self._get_key(metric.name, labels)
      if key in self._store:
        start_time = self._store[key].start_time
      else:
        start_time = self._get_new_start_time()

      self._store[key] = _StoreValue(metric, labels, start_time, value)
      self._dirty.add(key)

  def increment(self, metric, labels, delta):
    """Increment a value by |delta|."""
    with self._lock:
      key = self._get_key(metric.name, labels)

      if key in self._store:
        start_time = self._store[key].start_time
        value = self._store[key].value + delta
      else:
        start_time = self._get_new_start_time()
        value = metric.default_value + delta

      self._store[key] = _StoreValue(metric, labels, start_time, value)
      self._dirty.add(key)

  def reset_for_testing(self):
    """Reset all data. Used for tests."""
    with self._lock:
      self._store.clear()
      self._dirty.clear()
      self._flushed_keys.clear()
      self._last_flush_end_time = 0.0


class _Field:
  """_Field is the base class used for field specs."""

  def __init__(self, name):
    self.name = name

  @property
  def value_type(self):
    raise NotImplementedError


class StringField(_Field):
  """StringField spec."""

  @property
  def value_type(self):
    return label_pb2.LabelDescriptor.ValueType.STRING  # pylint: disable=no-member


class BooleanField(_Field):
  """BooleanField spec."""

  @property
  def value_type(self):
    return label_pb2.LabelDescriptor.ValueType.BOOL  # pylint: disable=no-member


class IntegerField(_Field):
  """IntegerField spec."""

  @property
  def value_type(self):
    return label_pb2.LabelDescriptor.ValueType.INT64  # pylint: disable=no-member


class Metric:
  """Base metric class."""

  def __init__(self, name, description, field_spec):
    self.name = name
    self.description = description
    self.field_spec = field_spec or []

  @property
  def value_type(self):
    raise NotImplementedError

  @property
  def metric_kind(self):
    raise NotImplementedError

  @property
  def default_value(self):
    raise NotImplementedError

  def _set_value(self, point, value):
    raise NotImplementedError

  def get(self, labels=None):
    """Return the current value for the labels. Used for testing."""
    try:
      return _metrics_store.get(self, labels).value
    except KeyError:
      return self.default_value

  def insert(self, value, labels=None):
    """Generic method for adding a value to the metric."""
    raise NotImplementedError

  def monitoring_v3_metric(self, metric, labels=None):
    """Get the monitoring_v3 Metric."""
    metric.type = CUSTOM_METRIC_PREFIX + self.name

    if not labels:
      return metric

    for key, value in labels.items():
      metric.labels[key] = str(value)

    bot_name = environment.get_value('BOT_NAME', None)
    metric.labels['region'] = _get_region(bot_name)

    return metric

  def monitoring_v3_metric_descriptor(self, descriptor):
    """Get the monitoring_v3 MetricDescriptor."""
    descriptor.name = self.name
    descriptor.type = CUSTOM_METRIC_PREFIX + self.name
    descriptor.metric_kind = self.metric_kind
    descriptor.value_type = self.value_type
    descriptor.description = self.description

    for field in itertools.chain(DEFAULT_FIELDS, self.field_spec):
      label_descriptor = descriptor.labels.add()
      label_descriptor.key = field.name
      label_descriptor.value_type = field.value_type

    return descriptor

  def monitoring_v3_time_series(self, time_series, labels, start_time, end_time,
                                value):
    """Get the TimeSeries corresponding to the metric."""
    self.monitoring_v3_metric(time_series.metric, labels)
    time_series.resource.CopyFrom(_monitored_resource)
    time_series.metric_kind = self.metric_kind
    time_series.value_type = self.value_type

    interval = _TimeInterval()
    point = _Point(interval=interval)

    _time_to_timestamp(point.interval, 'start_time', start_time)
    _time_to_timestamp(point.interval, 'end_time', end_time)
    self._set_value(point.value, value)
    # Need to do this after setting interval because the values are copied to
    # time_series.
    time_series.points.append(point)

    return time_series

  def has_field(self, field):
    for f in self.field_spec:
      if f.value_type == field.value_type and f.name == field.name:
        return True
    return False


class _CounterMetric(Metric):
  """Counter metric."""

  @property
  def value_type(self):
    return metric_pb2.MetricDescriptor.ValueType.INT64  # pylint: disable=no-member

  @property
  def metric_kind(self):
    return metric_pb2.MetricDescriptor.MetricKind.CUMULATIVE  # pylint: disable=no-member

  @property
  def default_value(self):
    return 0

  def increment(self, labels=None):
    self.increment_by(1, labels=labels)

  def increment_by(self, count, labels=None):
    _metrics_store.increment(self, labels, count)

  def insert(self, value: float, labels=None):
    self.increment_by(int(value), labels=labels)

  def _set_value(self, point, value):
    """Get Point."""
    point.int64_value = value


class _GaugeMetric(Metric):
  """Gauge metric."""

  @property
  def value_type(self):
    return metric_pb2.MetricDescriptor.ValueType.INT64  # pylint: disable=no-member

  @property
  def metric_kind(self):
    return metric_pb2.MetricDescriptor.MetricKind.GAUGE  # pylint: disable=no-member

  @property
  def default_value(self):
    return 0

  def set(self, value, labels=None):
    _metrics_store.put(self, labels, value)

  def insert(self, value: float, labels=None):
    self.set(int(value), labels=labels)

  def _set_value(self, point, value):
    """Get Point."""
    point.int64_value = value


class _Bucketer:
  """Bucketer."""

  def __init__(self):
    self._lower_bounds = None

  def bucket_for_value(self, value):
    """Get the bucket index for the given value."""
    return bisect.bisect(self._lower_bounds, value) - 1

  @property
  def num_buckets(self):
    return len(self._lower_bounds)


class FixedWidthBucketer(_Bucketer):
  """Fixed width bucketer."""

  def __init__(self, width, num_finite_buckets=100):
    super().__init__()
    self.width = width
    self.num_finite_buckets = num_finite_buckets

    # [-Inf, 0), [0, width), [width, 2*width], ... , [n*width, Inf)
    self._lower_bounds = [float('-Inf')]
    self._lower_bounds.extend(
        [width * i for i in range(num_finite_buckets + 1)])


class GeometricBucketer(_Bucketer):
  """Geometric bucketer."""

  def __init__(self, growth_factor=10**0.2, num_finite_buckets=100, scale=1.0):
    super().__init__()
    self.growth_factor = growth_factor
    self.num_finite_buckets = num_finite_buckets
    self.scale = scale

    # [-Inf, scale), [scale, scale*growth),
    # [scale*growth^i, scale*growth^(i+1)), ..., [scale*growth^n, Inf)
    self._lower_bounds = [float('-Inf')]
    self._lower_bounds.extend(
        [scale * growth_factor**i for i in range(num_finite_buckets + 1)])


class _Distribution:
  """Holds a distribution."""

  def __init__(self, bucketer):
    self.bucketer = bucketer
    self.buckets = [0 for _ in range(bucketer.num_buckets)]
    self.sum = 0
    self.count = 0

  def add(self, value):
    self.buckets[self.bucketer.bucket_for_value(value)] += 1
    self.count += 1
    self.sum += value
    return self

  __add__ = add

  def monitoring_v3_distribution(self, distribution):
    """Set the monitoring_v3 Distribution value."""
    distribution.count = self.count
    if self.count:
      distribution.mean = float(self.sum) / self.count
    else:
      distribution.mean = 0.0

    if isinstance(self.bucketer, FixedWidthBucketer):
      distribution.bucket_options.linear_buckets.offset = 0
      distribution.bucket_options.linear_buckets.width = self.bucketer.width
      distribution.bucket_options.linear_buckets.num_finite_buckets = (
          self.bucketer.num_finite_buckets)
    else:
      assert isinstance(self.bucketer, GeometricBucketer)

      distribution.bucket_options.exponential_buckets.scale = (
          self.bucketer.scale)
      distribution.bucket_options.exponential_buckets.growth_factor = (
          self.bucketer.growth_factor)
      distribution.bucket_options.exponential_buckets.num_finite_buckets = (
          self.bucketer.num_finite_buckets)

    distribution.bucket_counts.extend(self.buckets)


class _CumulativeDistributionMetric(Metric):
  """Cumulative distribution metric."""

  def __init__(self, name, description, bucketer, field_spec=None):
    super().__init__(name, description=description, field_spec=field_spec)
    self.bucketer = bucketer

  @property
  def value_type(self):
    return metric_pb2.MetricDescriptor.ValueType.DISTRIBUTION  # pylint: disable=no-member

  @property
  def metric_kind(self):
    return metric_pb2.MetricDescriptor.MetricKind.CUMULATIVE  # pylint: disable=no-member

  @property
  def default_value(self):
    return _Distribution(self.bucketer)

  def add(self, value, labels=None):
    _metrics_store.increment(self, labels, value)

  def insert(self, value: float, labels=None):
    self.add(value, labels=labels)

  def _set_value(self, point, value):
    value.monitoring_v3_distribution(point.distribution_value)


class SplitMetricHelper:
  """Helper class to emit FUZZER_* and JOB_* metrics at once."""

  def __init__(self, fuzzer_metric: Metric, job_metric: Metric):
    self.fuzzer_metric = fuzzer_metric
    self.job_metric = job_metric

  def insert(self, value: float, labels: dict):
    """Call insert with appropiate labels in the fuzzer and job metrics."""
    if 'fuzzer' not in labels or 'job' not in labels:
      logs.error('Missing "fuzzer" or "job" label in SplitMetricHelper.')
      return

    labels = dict(labels)
    fuzzer = labels.pop('fuzzer')
    job = labels.pop('job')

    fuzzer_labels = {**labels, 'fuzzer': fuzzer}
    job_labels = {**labels, 'job': job}
    self.fuzzer_metric.insert(value, labels=fuzzer_labels)
    self.job_metric.insert(value, labels=job_labels)


@dataclasses.dataclass
class _StepTracker:
  success: bool = True

  def fail(self):
    self.success = False


class TimeStatTracker:
  """Keeps track of time stats.

  Time measurements are emitted to the supplied Cloud Monitoring metric and
  are saved as datetime.timedelta in the |self.stats| dictionary as well.
  There should be only one instance of this class per metric type for the
  nested steps safety checks to work.
  """

  def __init__(self, metric: Metric | None = None, common_labels=None):
    """Initializes the tracker.

    Args:
      metric: The Cloud Monitoring metric to submit measurements to, if not
      None. The metric must contain the fields "step" and "success", which
      are automatically filled by the tracker upon emission.
      common_labels: The dictionary of labels to be submitted to the metric.
        The "step" and "success" labels are ignored if present.
    """
    self.stats: dict[str, datetime.timedelta] = {}
    self.metric = metric
    self.common_labels = dict(common_labels) if common_labels else {}
    if metric:
      if not metric.has_field(StringField('step')):
        logs.error('Missing "step" string field in the metric.')
        self.metric = None
      if not metric.has_field(BooleanField('success')):
        logs.error('Missing "success" boolean field in the metric.')
        self.metric = None
    if 'step' in self.common_labels or 'success' in self.common_labels:
      logs.warning('Labels "step" or "success" are in common_labels '
                   'and will be overwritten.')
    self.current_step: str | None = None

  def _check_parent_step(self, name: str, expected_parent_step: str | None):
    """Logs an error if parent step is invalid or mismatches current step."""
    if expected_parent_step == name:
      logs.error(f'Step "{name}" cannot be nested inside itself.')
      return
    if self.current_step == expected_parent_step:
      return
    if expected_parent_step is None:
      logs.error(f'Step "{name}" is nested inside step "{self.current_step}".')
    elif self.current_step is None:
      logs.error(f'Step "{name}" expected to be nested inside step '
                 f'"{expected_parent_step}", but no step is active.')
    else:
      logs.error(f'Step "{name}" expected to be nested inside step '
                 f'"{expected_parent_step}", but is nested inside step '
                 f'"{self.current_step}".')

  def _record(self, name: str, duration_secs: float, success: bool):
    """Records a duration measurement for |name| in stats and metric."""
    if duration_secs < 0:
      # Clamp negative durations (e.g., from wall-clock adjustments) to 0.
      logs.error(f'Negative duration ({duration_secs}s) recorded for step '
                 f'"{name}", clamping to 0.')
      duration_secs = 0.0
    duration = datetime.timedelta(seconds=duration_secs)
    if name in self.stats:
      self.stats[name] += duration
    else:
      self.stats[name] = duration
    if self.metric:
      self.metric.insert(
          duration_secs,
          labels={
              **self.common_labels, 'step': name,
              'success': success
          })

  def record(self,
             name: str,
             duration_secs: float,
             success: bool = True,
             expected_parent_step: str | None = None):
    """Records a manual time measurement for the stat named |name|.

    Args:
      name: The name of the step being measured.
      duration_secs: The measured duration in seconds.
      success: Whether the step succeeded.
      expected_parent_step: The name of the parent step this measurement is
        expected to be nested inside, or None if it should not be nested. An
        error is logged if the current step does not match and the method
        executes normally.
    """
    self._check_parent_step(name, expected_parent_step)
    self._record(name, duration_secs, success)

  @contextlib.contextmanager
  def track(self, name: str, expected_parent_step: str | None = None):
    """Context manager that tracks the stat named |name|.

    Yields a step tracker whose fail() method, when invoked, marks the step as
    failed without interrupting the block. Any raised exception is also treated
    as a failure and re-raised.

    Args:
      name: The name of the step being tracked.
      expected_parent_step: The name of the parent step this step is expected to
        be nested inside, or None if it should not be nested. An error is logged
        if the current step does not match and the method executes normally.
    """
    parent_step = self.current_step
    self._check_parent_step(name, expected_parent_step)
    start = time.time()
    step = _StepTracker()

    self.current_step = name
    try:
      yield step
    except:
      step.fail()
      raise
    finally:
      self.current_step = parent_step
      duration_secs = time.time() - start
      self._record(name, duration_secs, step.success)


# Global state.
_metrics_store = _MetricsStore()
_monitoring_v3_client = None
_monitoring_daemon = None
_preemption_poller = None
_monitored_resource = None
_active_monitoring_count = 0
# This is reentrant in order to avoid deadlock in signal handler
_monitoring_lock = threading.RLock()

# Add fields very conservatively here. There is a limit of 10 labels per metric
# descriptor, and metrics should be low in cardinality. That is, only add fields
# which have a small number of possible values.
DEFAULT_FIELDS = [
    StringField('region'),
]


def check_module_loaded(module):
  """Used for mocking."""
  return module is not None


def stub_unavailable(module):
  """Decorator to stub out functions on failed imports."""

  def decorator(func):

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
      if check_module_loaded(module):
        return func(*args, **kwargs)

      return _MockMetric()

    return wrapper

  return decorator


def _initialize_monitored_resource():
  """Monitored resources."""
  global _monitored_resource
  resource = monitored_resource_pb2.MonitoredResource()  # pylint: disable=no-member

  # TODO(ochang): Use generic_node when that is available.
  resource.type = 'gce_instance'

  # The project ID must be the same as the one we write metrics to, not the ID
  # where the instance lives.
  resource.labels['project_id'] = utils.get_application_id()

  resource.labels['instance_id'] = utils.get_instance_name()

  if compute_metadata.is_gce():
    # Returned in the form projects/{id}/zones/{zone}
    zone = compute_metadata.get('instance/zone').split('/')[-1]
    resource.labels['zone'] = zone
  else:
    # Default zone for instances not on GCE.
    resource.labels['zone'] = 'us-central1-f'
  _monitored_resource = resource


def _time_to_timestamp(interval, attr, time_seconds):
  """Convert result of time.time() to Timestamp."""
  seconds = int(time_seconds)
  nanos = int((time_seconds - seconds) * 10**9)
  timestamp = timestamp_pb2.Timestamp(seconds=seconds, nanos=nanos)  # pylint: disable=no-member
  setattr(interval, attr, timestamp)


def initialize():
  """Initializes monitoring if enabled.

  Reference-counted across concurrent callers: only the first active caller
  initializes the client, monitored resource, and background daemons. Each call
  should be paired with a corresponding stop() call.
  """
  global _active_monitoring_count
  global _monitoring_v3_client
  global _monitoring_daemon
  global _preemption_poller

  if environment.get_value('LOCAL_DEVELOPMENT'):
    return

  if not local_config.ProjectConfig().get('monitoring.enabled'):
    return

  if not check_module_loaded(monitoring_v3):
    return

  with _monitoring_lock:
    if _active_monitoring_count == 0:
      _initialize_monitored_resource()
      _monitoring_v3_client = monitoring_v3.MetricServiceClient(
          credentials=credentials.get_default()[0])
      monitoring_daemon = _MonitoringDaemon(_flush_metrics,
                                            FLUSH_INTERVAL_SECONDS)
      monitoring_daemon.start()

      try:
        if compute_metadata.is_preemptible():
          preemption_poller = _PreemptionPoller(PREEMPTION_CHECK_INTERVAL)
          preemption_poller.start()
          _preemption_poller = preemption_poller
        _monitoring_daemon = monitoring_daemon
      except:
        monitoring_daemon.stop()
        raise

    _active_monitoring_count += 1


def stop(force=False):
  """Stops monitoring and flushes metrics (only if monitoring is enabled).

  Decrements the active caller count and flushes metrics. When the count
  reaches 0 (or when |force| is True), stops and cleans up the background
  daemons.
  """
  global _active_monitoring_count
  global _monitoring_daemon
  global _preemption_poller
  daemon_to_stop = None
  poller_to_stop = None
  daemon_to_flush = None
  with _monitoring_lock:
    if force:
      _active_monitoring_count = 0
    elif _active_monitoring_count > 0:
      _active_monitoring_count -= 1

    if _active_monitoring_count == 0:
      daemon_to_stop = _monitoring_daemon
      poller_to_stop = _preemption_poller
      _monitoring_daemon = None
      _preemption_poller = None
    else:
      daemon_to_flush = _monitoring_daemon

  # This is done outside of the lock to make sure it does not deadlock.
  if daemon_to_stop:
    daemon_to_stop.stop()
  if poller_to_stop:
    poller_to_stop.stop()
  if daemon_to_flush:
    daemon_to_flush.flush()


def metrics_store():
  """Get the per-process metrics store."""
  return _metrics_store


def _get_region(bot_name):
  """Get bot region."""
  if not bot_name:
    return 'unknown'

  try:
    regions = local_config.MonitoringRegionsConfig()
  except errors.BadConfigError:
    return 'unknown'

  for pattern in regions.get('patterns', []):
    if re.match(pattern['pattern'], bot_name):
      return pattern['name']

  return 'unknown'


@stub_unavailable(monitoring_v3)
def CounterMetric(name, description, field_spec):
  """Build _CounterMetric."""
  return _CounterMetric(name, field_spec=field_spec, description=description)


@stub_unavailable(monitoring_v3)
def GaugeMetric(name, description, field_spec):
  """Build _CounterMetric."""
  return _GaugeMetric(name, field_spec=field_spec, description=description)


@stub_unavailable(monitoring_v3)
def CumulativeDistributionMetric(name, description, bucketer, field_spec):
  """Build _CounterMetric."""
  return _CumulativeDistributionMetric(
      name, description=description, bucketer=bucketer, field_spec=field_spec)
