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
"""FeatureFlags."""

from enum import Enum

from google.cloud import ndb

from clusterfuzz._internal.datastore import data_types


class FeatureFlags(Enum):
  """Feature flags"""
  # Example flag.
  TEST_FLAG = 'test_flag'
  TEST_FLOAT_FLAG = 'test_float_flag'

  K8S_JOBS_FREQUENCY = 'k8s_jobs_frequency'
  K8S_JOBS_PENDING_LIMIT = 'k8s_jobs_pending_limit'

  UTASK_MAIN_QUEUE_LIMIT = 'utask_main_queue_limit'

  GCP_BATCH_JOBS_FREQUENCY = 'gcp_batch_jobs_frequency'

  # Sends a share of new GCP Batch jobs to an alternative region.
  # string_value: the region, e.g. 'us-east1'. value: the share of new jobs,
  # from 0 to 1. Both are required.
  BATCH_ALTERNATIVE_REGION = 'batch_alternative_region'

  PREPROCESS_QUEUE_SIZE_LIMIT = 'preprocess_queue_size_limit'

  SWARMING_REMOTE_EXECUTION = 'swarming_remote_execution'
  # TODO(b/516630567): Set this value based off dev & stage metrics and tests.
  SWARMING_PREPROCESS_QUEUE_SIZE_LIMIT = 'swarming_preprocess_queue_size_limit'
  SWARMING_UTASK_MAIN_QUEUE_SIZE_LIMIT = 'swarming_utask_main_queue_size_limit'
  # TODO(b/591905081): Derive per-platform queue-size feature flag IDs
  # dynamically from the queue name instead of adding enum entries per platform.
  SWARMING_PREPROCESS_QUEUE_SIZE_LIMIT_MAC_ARM64 = (
      'swarming_preprocess_queue_size_limit_mac_arm64')
  SWARMING_UTASK_MAIN_QUEUE_SIZE_LIMIT_MAC_ARM64 = (
      'swarming_utask_main_queue_size_limit_mac_arm64')
  # TODO(b/516836939): Migrate feature flag to static config value.
  SWARMING_MAX_PENDING_TASKS = 'swarming_max_pending_tasks'
  SWARMING_NON_FUZZ_QUEUE_LIMIT_MULTIPLIER = (
      'swarming_non_fuzz_queue_limit_multiplier')

  ENABLE_FUZZ_FOR_BOTS = 'enable_fuzz_for_bots'
  STORAGE_THREADED_OPS_FUZZ_TARGETS = 'storage_threaded_ops_fuzz_targets'
  CALL_ANDROID_API = 'call_android_api'

  # Authenticate requests to Git-on-Borg (*.googlesource.com) hosts.
  GOB_AUTHENTICATED_REQUESTS = 'gob_authenticated_requests'

  @property
  def flag(self):
    """Get the feature flag."""
    flag = ndb.Key(data_types.FeatureFlag, self.value).get()
    if not flag:
      return None
    return flag

  @property
  def enabled(self):
    """Check if a feature flag is enabled."""
    flag = self.flag
    if not flag:
      return False
    return flag.enabled

  @property
  def content(self):
    """Get the feature flag content."""
    flag = self.flag
    if not flag or flag.value is None:
      return None
    return flag.value

  @property
  def description(self):
    """Get the feature flag description."""
    flag = self.flag
    if not flag or flag.description is None:
      return ''
    return flag.description

  @property
  def string_value(self):
    """Get the feature flag string value."""
    flag = self.flag
    if not flag or flag.string_value is None:
      return ''
    return flag.string_value
