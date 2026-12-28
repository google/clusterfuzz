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
"""Corpus pruning task."""
import asyncio
import collections
import datetime
import json
import math
import ntpath
import os
import random
import shutil
import tempfile
import time
from typing import List
import zipfile

import aiohttp
from google.auth.transport import requests as google_auth_requests
from google.cloud import ndb
from google.protobuf import timestamp_pb2

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import feature_flags
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.bot.fuzzers import engine_common
from clusterfuzz._internal.bot.fuzzers import options
from clusterfuzz._internal.bot.fuzzers.libFuzzer import constants
from clusterfuzz._internal.bot.fuzzers.libFuzzer import fuzzer
from clusterfuzz._internal.bot.tasks import setup
from clusterfuzz._internal.bot.tasks import task_creation
from clusterfuzz._internal.bot.tasks.utasks import uworker_handle_errors
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.build_management import build_manager
from clusterfuzz._internal.crash_analysis import crash_analyzer
from clusterfuzz._internal.crash_analysis.stack_parsing import stack_analyzer
from clusterfuzz._internal.crash_analysis.stack_parsing import stack_symbolizer
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import fuzz_target_utils
from clusterfuzz._internal.fuzzing import corpus_manager
from clusterfuzz._internal.fuzzing import leak_blacklist
from clusterfuzz._internal.google_cloud_utils import big_query
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.google_cloud_utils import credentials
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.metrics import events
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import fast_http
from clusterfuzz._internal.system import shell
from clusterfuzz.fuzz import engine

# TODO(ochang): Move common libFuzzer code from fuzzer into CF.

# Redzone size for running testcase.
DEFAULT_REDZONE = 32

# Minimum redzone size for use during merging.
MIN_REDZONE = 16

# Timeout for corpus pruning. Note that our priority is to make sure fuzzer's
# own corpus is minimized. If time remains, we spend time on using units from
# shared corpus. This combined timeout should be lower than task lease timeout.
CORPUS_PRUNING_TIMEOUT = 22 * 60 * 60

# Time to allow libFuzzer to timeout on its own.
SINGLE_UNIT_TIMEOUT = 5
TIMEOUT_FLAG = f'-timeout={SINGLE_UNIT_TIMEOUT}'

# Corpus files limit for cases when corpus pruning task failed in the last
# execution.
CORPUS_FILES_LIMIT_FOR_FAILURES = 50_000

# Corpus total size limit for cases when corpus pruning task failed in the last
# execution.
CORPUS_SIZE_LIMIT_FOR_FAILURES = 10 * 1024 * 1024 * 1024  # 10 GB.

# Maximum number of units to restore from quarantine in one run.
MAX_QUARANTINE_UNITS_TO_RESTORE = 128

# Flag to enforce length limit for a single corpus element.
MAX_LEN_FLAG = '-max_len=%d'

# Flag to control memory leaks detection.
DETECT_LEAKS_FLAG = '-detect_leaks=%d'

# Longer than default sync timeout to fix broken (overly large) corpora without
# losing coverage.
SYNC_TIMEOUT = 2 * 60 * 60

# Number of fuzz targets whose backup corpus is used to cross pollinate with our
# current fuzz target corpus.
CROSS_POLLINATE_FUZZER_COUNT = 3

# From https://cloud.google.com/storage/docs/batch
GOOGLE_CLOUD_MAX_BATCH_SIZE = 100

# Maximum number of crashes to process per corpus pruning run (matches
# fuzz_task.MAX_CRASHES_UPLOADED).
MAX_CORPUS_CRASHES = 64

# Maximum decompressed size of a single crash unit extracted from the corpus
# crashes archive (matches fuzz_task.MAX_TESTCASE_PAYLOAD_SIZE).
MAX_CORPUS_CRASH_UNIT_SIZE = 10 * 1024 * 1024  # 10 MB.

# Maximum compressed size of the uploaded corpus crashes zip archive downloaded
# on a tworker.
MAX_CORPUS_CRASHES_ZIP_SIZE = 100 * 1024 * 1024  # 100 MB.

# Chunk size for streaming reads when extracting crash units from zip archives.
_CRASH_UNIT_READ_CHUNK_SIZE = 64 * 1024  # 64 KB.

CorpusPruningResult = collections.namedtuple('CorpusPruningResult', [
    'coverage_info', 'crashes', 'fuzzer_binary_name', 'revision',
    'cross_pollination_stats'
])

CrossPollinationStats = collections.namedtuple('CrossPollinationStats', [
    'project_qualified_name', 'sources', 'initial_corpus_size', 'corpus_size',
    'initial_edge_coverage', 'edge_coverage', 'initial_feature_coverage',
    'feature_coverage'
])


def _get_corpus_file_paths(corpus_path):
  """Return full paths to corpus files in |corpus_path|."""
  return [
      os.path.join(corpus_path, filename)
      for filename in os.listdir(corpus_path)
  ]


async def _limit_corpus_sizes(corpus_urls):
  try:
    await asyncio.gather(
        *[_limit_corpus_size_async(corpus_url) for corpus_url in corpus_urls])
  except Exception as e:
    logs.error(f'Error in _limit_corpus_sizes: {e}')


async def _limit_corpus_size_async(corpus_url):
  """Limits corpus size using async listing and deleting."""
  logs.info(f'Limiting corpus size {corpus_url} asynchronously.')
  creds, _ = credentials.get_default()
  creds.refresh(google_auth_requests.Request())
  bucket, path = storage.get_bucket_name_and_path(corpus_url)

  async def _delete_corpus_element(name, session):
    await fast_http.delete_blob_async(bucket, name, session, creds.token)

  deleting = False
  corpus_size = 0
  num_deleted = 0
  delete_tasks = []

  async with aiohttp.ClientSession() as session:
    start_time = time.time()
    idx = 0
    num_deleted = 1
    async for blob in fast_http.list_blobs_async(bucket, path, creds.token):
      idx += 1
      if idx >= 5_000_000:
        break
      if not deleting:
        corpus_size += blob['size']
        if idx >= CORPUS_FILES_LIMIT_FOR_FAILURES:
          deleting = True
        elif corpus_size >= CORPUS_SIZE_LIMIT_FOR_FAILURES:
          deleting = True
        continue

      assert deleting
      if idx % 20_000 == 0:
        # TODO: Support debug as a log method.
        logs.info(f'Deleting: {blob["name"]}.')

      # We must refresh ocassionally.
      if idx % 100_000 == 0:
        creds.refresh(google_auth_requests.Request())

      blob_name = blob['name']
      delete_tasks.append(
          asyncio.create_task(_delete_corpus_element(blob_name, session)))
      num_deleted += 1
      # Arbitrary limit so we don't use too much RAM.
      if len(delete_tasks) >= 1_000:
        # If *any* tasks complete, we can schedule more.
        _, pending = await asyncio.wait(
            delete_tasks, return_when=asyncio.FIRST_COMPLETED)
        delete_tasks = list(pending)

    await asyncio.gather(*delete_tasks)
  logs.info(f'Deleted {num_deleted} corpus elements. '
            f'Took {time.time() - start_time} seconds.')


def _get_time_remaining(start_time):
  """Return time remaining."""
  time_used = int((datetime.datetime.utcnow() - start_time).total_seconds())
  return CORPUS_PRUNING_TIMEOUT - time_used


class CorpusPruningError(Exception):
  """Corpus pruning exception."""


class CrossPollinateFuzzer:
  """Cross Pollinate Fuzzer."""

  def __init__(self, fuzz_target, backup_bucket_name, corpus_engine_name):
    self.fuzz_target = fuzz_target
    self.backup_bucket_name = backup_bucket_name
    self.corpus_engine_name = corpus_engine_name


class Context:
  """Pruning state."""

  def __init__(self, uworker_input, fuzz_target, cross_pollinate_fuzzers):

    self.fuzz_target = fuzz_target
    self.cross_pollinate_fuzzers = cross_pollinate_fuzzers

    self.merge_tmp_dir = None
    self.engine = engine.get(self.fuzz_target.engine)
    if not self.engine:
      raise CorpusPruningError(
          f'Engine not found for fuzz_target: {fuzz_target}')

    self._created_directories = []

    # Set up temporary directories where corpora will be synced to.
    # Initial synced corpus.
    self.initial_corpus_path = self._create_temp_corpus_directory(
        f'{self.fuzz_target.project_qualified_name()}_initial_corpus')
    # Minimized corpus.
    self.minimized_corpus_path = self._create_temp_corpus_directory(
        f'{self.fuzz_target.project_qualified_name()}_minimized_corpus')
    # Synced quarantine corpus.
    self.quarantine_corpus_path = self._create_temp_corpus_directory(
        f'{self.fuzz_target.project_qualified_name()}_quarantine')
    # Synced shared corpus.
    self.shared_corpus_path = self._create_temp_corpus_directory(
        f'{self.fuzz_target.project_qualified_name()}_shared')
    # Bad units.
    self.bad_units_path = self._create_temp_corpus_directory(
        f'{self.fuzz_target.project_qualified_name()}_bad_units')
    self.merge_tmp_dir = self._create_temp_corpus_directory('merge_workdir')

    self.corpus = corpus_manager.ProtoFuzzTargetCorpus(
        self.fuzz_target.engine, self.fuzz_target.project_qualified_name(),
        uworker_input.corpus_pruning_task_input.corpus)
    self.quarantine_corpus = corpus_manager.ProtoFuzzTargetCorpus(
        self.fuzz_target.engine, self.fuzz_target.project_qualified_name(),
        uworker_input.corpus_pruning_task_input.quarantine_corpus)
    self.dated_backup_gcs_url = (
        uworker_input.corpus_pruning_task_input.dated_backup_gcs_url)
    self.dated_backup_signed_url = (
        uworker_input.corpus_pruning_task_input.dated_backup_signed_url)

  def restore_quarantined_units(self):
    """Restore units from the quarantine."""
    logs.info('Restoring units from quarantine.')
    # Limit the number of quarantine units to restore, in case there are a lot.
    quarantine_unit_paths = _get_corpus_file_paths(self.quarantine_corpus_path)
    if len(quarantine_unit_paths) > MAX_QUARANTINE_UNITS_TO_RESTORE:
      logs.info('Getting a random sample of quarantine_unit_paths.')
      quarantine_unit_paths = random.sample(quarantine_unit_paths,
                                            MAX_QUARANTINE_UNITS_TO_RESTORE)

    for unit_path in quarantine_unit_paths:
      unit_filename = os.path.basename(unit_path)
      shutil.move(unit_path,
                  os.path.join(self.initial_corpus_path, unit_filename))

  def _create_temp_corpus_directory(self, name):
    """Create temporary corpus directory. Returns path to the created
    directory."""
    testcases_directory = environment.get_value('FUZZ_INPUTS_DISK')
    directory_path = os.path.join(testcases_directory, name)
    shell.create_directory(directory_path)
    self._created_directories.append(directory_path)

    return directory_path

  def sync_to_disk(self):
    """Sync required corpora to disk."""
    if not self.corpus.rsync_to_disk(self.initial_corpus_path):
      raise CorpusPruningError('Failed to sync corpus to disk.')

    if not self.quarantine_corpus.rsync_to_disk(self.initial_corpus_path):
      logs.error(
          'Failed to sync quarantine corpus to disk.',
          fuzz_target=self.fuzz_target)

    self._cross_pollinate_other_fuzzer_corpuses()

  def sync_to_gcs(self):
    """Sync corpora to GCS post merge."""
    if not self.corpus.rsync_from_disk(self.minimized_corpus_path):
      raise CorpusPruningError('Failed to sync minimized corpus to gcs.')

  def cleanup(self):
    """Cleanup state."""
    for path in self._created_directories:
      shell.remove_directory(path)

  def _cross_pollinate_other_fuzzer_corpuses(self):
    """Add other fuzzer corpuses to shared corpus path for cross-pollination."""
    corpus_backup_date = utils.utcnow().date() - datetime.timedelta(
        days=data_types.CORPUS_BACKUP_PUBLIC_LOOKBACK_DAYS)

    for cross_pollinate_fuzzer in self.cross_pollinate_fuzzers:
      project_qualified_name = (
          cross_pollinate_fuzzer.fuzz_target.project_qualified_name())
      backup_bucket_name = cross_pollinate_fuzzer.backup_bucket_name
      corpus_engine_name = cross_pollinate_fuzzer.corpus_engine_name

      corpus_backup_url = corpus_manager.gcs_url_for_backup_file(
          backup_bucket_name, corpus_engine_name, project_qualified_name,
          corpus_backup_date)
      corpus_backup_local_filename = '%s-%s' % (
          project_qualified_name, os.path.basename(corpus_backup_url))
      corpus_backup_local_path = os.path.join(self.shared_corpus_path,
                                              corpus_backup_local_filename)

      if not storage.exists(corpus_backup_url, ignore_errors=True):
        # This can happen in cases when a new fuzz target is checked in or if
        # missed to capture a backup for a particular day (for OSS-Fuzz, this
        # will result in a 403 instead of 404 since that GCS path belongs to
        # other project). So, just log a warning for debugging purposes only.
        logs.warning(
            'Corpus backup does not exist, ignoring: %s.' % corpus_backup_url)
        continue

      if not storage.copy_file_from(corpus_backup_url,
                                    corpus_backup_local_path):
        continue

      corpus_backup_output_directory = os.path.join(self.shared_corpus_path,
                                                    project_qualified_name)
      shell.create_directory(corpus_backup_output_directory)
      with archive.open(corpus_backup_local_path) as reader:
        result = reader.extract_all(corpus_backup_output_directory)
      shell.remove_file(corpus_backup_local_path)

      if result:
        logs.info(
            'Corpus backup url %s successfully unpacked into shared corpus.' %
            corpus_backup_url)
      else:
        logs.error(
            'Failed to unpack corpus backup from url %s.' % corpus_backup_url)


class BaseRunner:
  """Base Runner"""

  def __init__(self, build_directory, context):
    self.build_directory = build_directory
    self.context = context

    self.target_path = engine_common.find_fuzzer_path(
        self.build_directory, self.context.fuzz_target.binary)
    if not self.target_path:
      raise CorpusPruningError(
          f'Failed to get fuzzer path for {self.context.fuzz_target.binary}')
    self.fuzzer_options = options.get_fuzz_target_options(self.target_path)

  def get_fuzzer_flags(self):
    return []

  def process_sanitizer_options(self):
    """Process sanitizer options overrides."""
    if not self.fuzzer_options:
      return

    # Only need to look as ASan, as that's what we prune with.
    overrides = self.fuzzer_options.get_asan_options()
    if not overrides:
      return

    asan_options = environment.get_memory_tool_options('ASAN_OPTIONS')
    if not asan_options:
      return
    asan_options.update(overrides)
    environment.set_memory_tool_options('ASAN_OPTIONS', asan_options)

  def reproduce(self, input_path, arguments, max_time):
    return self.context.engine.reproduce(self.target_path, input_path,
                                         arguments, max_time)

  def minimize_corpus(self, arguments, input_dirs, output_dir, reproducers_dir,
                      max_time):
    return self.context.engine.minimize_corpus(self.target_path, arguments,
                                               input_dirs, output_dir,
                                               reproducers_dir, max_time)


class LibFuzzerRunner(BaseRunner):
  """Runner for libFuzzer."""

  def get_fuzzer_flags(self):
    """Get default libFuzzer options for pruning."""
    rss_limit = fuzzer.get_rss_limit_mb(self.fuzzer_options)

    max_len = engine_common.CORPUS_INPUT_SIZE_LIMIT
    detect_leaks = 1
    if self.fuzzer_options:
      # Default values from above can be customized for a given fuzz target.
      libfuzzer_arguments = self.fuzzer_options.get_engine_arguments(
          'libfuzzer')

      custom_max_len = libfuzzer_arguments.get('max_len', constructor=int)
      if custom_max_len and custom_max_len < max_len:
        max_len = custom_max_len

      # Some targets might falsely report leaks all the time, so allow this to
      # be disabled.
      custom_detect_leaks = libfuzzer_arguments.get(
          'detect_leaks', constructor=int)
      if custom_detect_leaks is not None:
        detect_leaks = custom_detect_leaks

    arguments = options.FuzzerArguments({
        constants.TIMEOUT_FLAGNAME: SINGLE_UNIT_TIMEOUT,
        constants.RSS_LIMIT_FLAGNAME: rss_limit,
        constants.MAX_LEN_FLAGNAME: max_len,
        constants.DETECT_LEAKS_FLAGNAME: detect_leaks,
        constants.VALUE_PROFILE_FLAGNAME: 1,
    })

    return arguments.list()

  def reproduce(self, input_path, arguments, max_time):
    return self.context.engine.reproduce(self.target_path, input_path,
                                         arguments, max_time)

  def minimize_corpus(self, arguments, input_dirs, output_dir, reproducers_dir,
                      max_time):
    return self.context.engine.minimize_corpus(self.target_path, arguments,
                                               input_dirs, output_dir,
                                               reproducers_dir, max_time)


class CentipedeRunner(BaseRunner):
  """Runner implementation for Centipede fuzzing engine."""


class CorpusPrunerBase:
  """Base class for corpus pruning that is engine‐agnostic."""

  def __init__(self, runner):
    self.runner = runner
    self.context = runner.context

  def run(self, initial_corpus_path, minimized_corpus_path, bad_units_path):
    """Running generic corpus prunning"""
    if not shell.get_directory_file_count(initial_corpus_path):
      # Empty corpus, nothing to do.
      return None

    # Unpack seed corpus if needed.
    engine_common.unpack_seed_corpus_if_needed(
        self.runner.target_path, initial_corpus_path, force_unpack=True)

    environment.reset_current_memory_tool_options(
        redzone_size=MIN_REDZONE, leaks=True)
    self.runner.process_sanitizer_options()

    additional_args = self.runner.get_fuzzer_flags()
    logs.info('Running merge...')
    try:
      result = self.runner.minimize_corpus(
          additional_args, [initial_corpus_path], minimized_corpus_path,
          bad_units_path, CORPUS_PRUNING_TIMEOUT)
    except TimeoutError as e:
      raise CorpusPruningError(
          'Corpus pruning timed out while minimizing corpus') from e
    except engine.Error as e:
      raise CorpusPruningError(
          'Corpus pruning failed to minimize corpus due to an engine error'
      ) from e

    symbolized_output = stack_symbolizer.symbolize_stacktrace(result.logs)

    if not shell.get_directory_file_count(minimized_corpus_path):
      logs.warning(
          'No files in minimized corpus after merging.',
          symbolized_output=symbolized_output)
      raise CorpusPruningError(
          'Corpus pruning failed to minimize corpus as the output directory '
          'is empty')

    logs.info('Corpus merge finished successfully.', output=symbolized_output)
    return result.stats

  def process_bad_units(self, bad_units_path, quarantine_corpus_path):
    del bad_units_path
    del quarantine_corpus_path
    return {}


class LibFuzzerPruner(CorpusPrunerBase):
  """
  LibFuzzerPruner is a specialized pruner for libFuzzer that handles
  quarantining of problematic units and related special cases.
  """

  def _run_single_unit(self, unit_path):
    arguments = self.runner.get_fuzzer_flags()  # Expect libFuzzer flags.
    return self.runner.reproduce(unit_path, arguments, SINGLE_UNIT_TIMEOUT)

  def _quarantine_unit(self, unit_path, quarantine_corpus_path):
    quarantined_unit_path = os.path.join(quarantine_corpus_path,
                                         os.path.basename(unit_path))
    shutil.move(unit_path, quarantined_unit_path)
    return quarantined_unit_path

  def process_bad_units(self, bad_units_path, quarantine_corpus_path):
    """
    Process bad units by running each test case individually,
    quarantining those that timeout, OOM, or crash due to memory sanitizer
    errors.
    """
    crashes = {}

    environment.reset_current_memory_tool_options(redzone_size=DEFAULT_REDZONE)
    self.runner.process_sanitizer_options()

    logs.info('Processing bad units.')
    corpus_file_paths = _get_corpus_file_paths(bad_units_path)
    num_bad_units = 0

    for i, unit_path in enumerate(corpus_file_paths, 1):
      if i % 100 == 0:
        logs.info('Up to %d' % i)

      unit_name = os.path.basename(unit_path)
      if unit_name.startswith('timeout-') or unit_name.startswith('oom-'):
        # Immediately quarantine timeouts/oom testcases.
        self._quarantine_unit(unit_path, quarantine_corpus_path)
        num_bad_units += 1
        continue

      try:
        result = self._run_single_unit(unit_path)
      except TimeoutError:
        self._quarantine_unit(unit_path, quarantine_corpus_path)
        num_bad_units += 1
        continue

      if not crash_analyzer.is_memory_tool_crash(result.output):
        continue

      state = stack_analyzer.get_crash_data(result.output, symbolize_flag=True)

      # Quarantine the crashing unit.
      unit_path = self._quarantine_unit(unit_path, quarantine_corpus_path)
      num_bad_units += 1

      if crash_analyzer.ignore_stacktrace(state.crash_stacktrace):
        continue

      if state.crash_state not in crashes:
        security_flag = crash_analyzer.is_security_issue(
            state.crash_stacktrace, state.crash_type, state.crash_address)
        crashes[state.crash_state] = uworker_msg_pb2.CrashInfo(  # pylint: disable=no-member
            crash_state=state.crash_state,
            crash_type=state.crash_type,
            crash_address=state.crash_address,
            crash_stacktrace=state.crash_stacktrace,
            unit_path=unit_path,
            security_flag=security_flag)
    logs.info(
        f'Found {num_bad_units} bad units, {len(crashes)} unique crashes.')
    return crashes


class CentipedePruner(CorpusPrunerBase):
  """Centipede pruner."""


class CrossPollinator:
  """Cross pollination."""

  def __init__(self, runner):
    self.runner = runner
    self.context = self.runner.context

  def run(self, timeout):
    """Merge testcases from corpus from other fuzz targets."""
    if not shell.get_directory_file_count(self.context.shared_corpus_path):
      logs.info('No files found in shared corpus, skip merge.')
      return None

    # Run pruning on the shared corpus and log the result in case of error.
    logs.info('Merging shared corpus...')
    environment.reset_current_memory_tool_options(redzone_size=DEFAULT_REDZONE)
    self.runner.process_sanitizer_options()

    additional_args = self.runner.get_fuzzer_flags()

    try:
      result = self.runner.minimize_corpus(additional_args,
                                           [self.context.shared_corpus_path],
                                           self.context.minimized_corpus_path,
                                           self.context.bad_units_path, timeout)
      symbolized_output = stack_symbolizer.symbolize_stacktrace(result.logs)
      logs.info(
          'Shared corpus merge finished successfully.',
          output=symbolized_output)
    except TimeoutError as e:
      # Other cross pollinated fuzzer corpuses can have unexpected test cases
      # that time us out. This is expected, so bail out.
      logs.warning('Corpus pruning timed out while merging shared corpus\n' +
                   repr(e))
      return None
    except engine.Error as e:
      # Other cross pollinated fuzzer corpuses can be large, so we can run out
      # of disk space and exception out. This is expected, so bail out.
      logs.warning('Corpus pruning failed to merge shared corpus\n' + repr(e))
      return None

    return result.stats


def _fill_cross_pollination_stats(stats, output):
  """Fills the cross pollination statistics in the corpus pruning output."""
  if not stats:
    return

  statistics = uworker_msg_pb2.CrossPollinationStatistics(  # pylint: disable=no-member
      project_qualified_name=stats.project_qualified_name,
      sources=stats.sources,
      initial_corpus_size=stats.initial_corpus_size,
      corpus_size=stats.corpus_size,
      initial_edge_coverage=stats.initial_edge_coverage,
      edge_coverage=stats.edge_coverage,
      initial_feature_coverage=stats.initial_feature_coverage,
      feature_coverage=stats.feature_coverage)

  output.corpus_pruning_task_output.cross_pollination_stats.CopyFrom(statistics)


def _record_cross_pollination_stats(output):
  """Log stats about cross pollination in BigQuery."""
  # If no stats were gathered due to a timeout or lack of corpus, return.

  if not output.corpus_pruning_task_output.HasField('cross_pollination_stats'):
    return
  stats = output.corpus_pruning_task_output.cross_pollination_stats
  bigquery_row = {
      'project_qualified_name': stats.project_qualified_name,
      'sources': stats.sources,
      'initial_corpus_size': stats.initial_corpus_size,
      'corpus_size': stats.corpus_size,
      'initial_edge_coverage': stats.initial_edge_coverage,
      'edge_coverage': stats.edge_coverage,
      'initial_feature_coverage': stats.initial_feature_coverage,
      'feature_coverage': stats.feature_coverage
  }

  # BigQuery not available in local development. This is necessary because the
  # untrusted runner is in a separate process and can't be easily mocked.
  # Check here instead of earlier to test as much of the function as we can.
  if environment.get_value('LOCAL_DEVELOPMENT') or environment.get_value(
      'PY_UNITTESTS'):
    return

  client = big_query.Client(
      dataset_id='main', table_id='cross_pollination_statistics')
  client.insert([big_query.Insert(row=bigquery_row, insert_id=None)])


def _get_pruner_and_runner(context):
  """Get pruner and runner object acording with the FuzzTarget into the context
  """
  build_directory = environment.get_value('BUILD_DIR')
  if context.fuzz_target.engine.lower() == 'libfuzzer':
    runner = LibFuzzerRunner(build_directory, context)
    pruner = LibFuzzerPruner(runner)
  elif context.fuzz_target.engine.lower() == 'centipede':
    runner = CentipedeRunner(build_directory, context)
    pruner = CentipedePruner(runner)
  else:
    raise CorpusPruningError(
        'Corpus pruner task does not support the given engine.')
  return pruner, runner


def do_corpus_pruning(context, revision) -> CorpusPruningResult:
  """Run corpus pruning."""
  # Set |FUZZ_TARGET| environment variable to help with unarchiving only fuzz
  # target and its related files.
  environment.set_value('FUZZ_TARGET', context.fuzz_target.binary)

  if not build_manager.setup_build(
      revision=revision, fuzz_target=context.fuzz_target.binary):
    raise CorpusPruningError('Failed to setup build.')

  start_time = datetime.datetime.utcnow()
  pruner, runner = _get_pruner_and_runner(context)
  fuzzer_binary_name = os.path.basename(runner.target_path)

  logs.info('Getting the initial corpus to process from GCS.')
  context.sync_to_disk()
  initial_corpus_size = shell.get_directory_file_count(
      context.initial_corpus_path)

  logs.info('Restoring a small batch of quarantined units back to corpus.')
  context.restore_quarantined_units()

  # Shrink to a minimized corpus using corpus merge.
  pruner_stats = pruner.run(context.initial_corpus_path,
                            context.minimized_corpus_path,
                            context.bad_units_path)

  logs.info('Syncing the minimized corpus back to GCS.')
  context.sync_to_gcs()

  logs.info('Saved minimize corpus.')

  # Create corpus backup.
  # Temporarily copy the past crash regressions folder into the minimized corpus
  # so that corpus backup archive can have both.
  regressions_input_dir = os.path.join(context.initial_corpus_path,
                                       'regressions')
  regressions_output_dir = os.path.join(context.minimized_corpus_path,
                                        'regressions')
  if shell.get_directory_file_count(regressions_input_dir):
    shutil.copytree(regressions_input_dir, regressions_output_dir)
  backup_succeeded = corpus_manager.backup_corpus(
      context.dated_backup_signed_url, context.corpus,
      context.minimized_corpus_path)
  corpus_backup_location = (
      context.dated_backup_gcs_url if backup_succeeded else None)
  shell.remove_directory(regressions_output_dir)

  minimized_corpus_size_units = shell.get_directory_file_count(
      context.minimized_corpus_path)
  minimized_corpus_size_bytes = shell.get_directory_size(
      context.minimized_corpus_path)

  logs.info(f'Corpus pruned from {initial_corpus_size} '
            f'to {minimized_corpus_size_units} units.')

  # Process bad units found during merge.
  # Mapping of crash state -> CrashInfo
  crashes = pruner.process_bad_units(context.bad_units_path,
                                     context.quarantine_corpus_path)
  crash_hashes = {}
  for state, crash in crashes.items():
    if os.path.isfile(crash.unit_path):
      try:
        crash_hashes[state] = utils.file_hash(crash.unit_path)
      except OSError as e:
        logs.error(f'Failed to hash crash unit {crash.unit_path}: {e}')
  if shell.get_directory_file_count(context.quarantine_corpus_path):
    context.quarantine_corpus.rsync_from_disk(context.quarantine_corpus_path)
  for state, crash in crashes.items():
    if not os.path.exists(crash.unit_path) and state in crash_hashes:
      hashed_path = os.path.join(
          os.path.dirname(crash.unit_path), crash_hashes[state])
      if os.path.isfile(hashed_path):
        crash.unit_path = hashed_path

  # Store corpus stats into CoverageInformation entity.
  project_qualified_name = context.fuzz_target.project_qualified_name()
  today = datetime.datetime.utcnow()
  coverage_info = data_types.CoverageInformation(
      fuzzer=project_qualified_name, date=today)

  quarantine_corpus_size = shell.get_directory_file_count(
      context.quarantine_corpus_path)
  quarantine_corpus_dir_size = shell.get_directory_size(
      context.quarantine_corpus_path)

  # Save the minimize corpus size before cross pollination to put in BigQuery.
  pre_pollination_corpus_size = minimized_corpus_size_units

  # Populate coverage stats.
  coverage_info.corpus_size_units = minimized_corpus_size_units
  coverage_info.corpus_size_bytes = minimized_corpus_size_bytes
  coverage_info.quarantine_size_units = quarantine_corpus_size
  coverage_info.quarantine_size_bytes = quarantine_corpus_dir_size
  coverage_info.corpus_backup_location = corpus_backup_location
  coverage_info.corpus_location = context.corpus.get_gcs_url()
  coverage_info.quarantine_location = context.quarantine_corpus.get_gcs_url()

  # Calculate remaining time to use for shared corpus merging.
  time_remaining = _get_time_remaining(start_time)
  if time_remaining <= 0:
    logs.warning('Not enough time for shared corpus merging.')
    return None

  cross_pollinator = CrossPollinator(runner)
  pollinator_stats = cross_pollinator.run(time_remaining)

  context.sync_to_gcs()

  # Update corpus size stats.
  minimized_corpus_size_units = shell.get_directory_file_count(
      context.minimized_corpus_path)
  minimized_corpus_size_bytes = shell.get_directory_size(
      context.minimized_corpus_path)
  coverage_info.corpus_size_units = minimized_corpus_size_units
  coverage_info.corpus_size_bytes = minimized_corpus_size_bytes

  logs.info('Finished.')

  sources = ','.join([
      fuzzer.fuzz_target.project_qualified_name()
      for fuzzer in context.cross_pollinate_fuzzers
  ])

  cross_pollination_stats = None
  if pruner_stats and pollinator_stats:
    cross_pollination_stats = CrossPollinationStats(
        project_qualified_name, sources, initial_corpus_size,
        pre_pollination_corpus_size, pruner_stats['edge_coverage'],
        pollinator_stats['edge_coverage'], pruner_stats['feature_coverage'],
        pollinator_stats['feature_coverage'])

  return CorpusPruningResult(
      coverage_info=coverage_info,
      crashes=list(crashes.values()),
      fuzzer_binary_name=fuzzer_binary_name,
      revision=environment.get_value('APP_REVISION'),
      cross_pollination_stats=cross_pollination_stats)


def _get_temp_dir():
  """Returns BOT_TMPDIR (creating it if needed), or None for system temp."""
  temp_dir = environment.get_value('BOT_TMPDIR') or None
  if temp_dir:
    os.makedirs(temp_dir, exist_ok=True)
  return temp_dir


def _upload_corpus_crashes_zip(result: CorpusPruningResult,
                               corpus_crashes_upload_url):
  """Packs the corpus crashes in a zip file and uploads it using the signed
  upload url from the input. Returns the crashes included in the uploaded zip,
  or an empty list if nothing was uploaded."""
  if not result.crashes or not corpus_crashes_upload_url:
    return []
  crashes_to_upload = list(result.crashes)
  if len(crashes_to_upload) > MAX_CORPUS_CRASHES:
    logs.error(f'Too many corpus crashes ({len(crashes_to_upload)}), capping '
               f'upload to {MAX_CORPUS_CRASHES}.')
    crashes_to_upload = crashes_to_upload[:MAX_CORPUS_CRASHES]
  temp_dir = _get_temp_dir()
  uploaded_crashes = []
  added_units = {}
  with tempfile.TemporaryDirectory(dir=temp_dir) as work_dir:
    zip_filename = os.path.join(work_dir, 'crashes.zip')
    with zipfile.ZipFile(zip_filename, 'w') as zip_file:
      for crash in crashes_to_upload:
        if not os.path.isfile(crash.unit_path):
          logs.error(f'Skipping missing crash unit file: {crash.unit_path}')
          continue
        unit_size = os.path.getsize(crash.unit_path)
        if unit_size > MAX_CORPUS_CRASH_UNIT_SIZE:
          logs.error(f'Skipping oversized crash unit file ({unit_size} > '
                     f'{MAX_CORPUS_CRASH_UNIT_SIZE} bytes): {crash.unit_path}')
          continue
        unit_name = os.path.basename(crash.unit_path)
        real_unit_path = os.path.realpath(crash.unit_path)
        if unit_name in added_units:
          if added_units[unit_name] != real_unit_path:
            logs.error(f'Skipping crash unit with colliding name '
                       f'{unit_name!r}: {crash.unit_path}')
            continue
        else:
          zip_file.write(crash.unit_path, unit_name, zipfile.ZIP_DEFLATED)
          added_units[unit_name] = real_unit_path
        uploaded_crashes.append(crash)

    if not uploaded_crashes:
      return []

    zip_size = os.path.getsize(zip_filename)
    if zip_size > MAX_CORPUS_CRASHES_ZIP_SIZE:
      logs.error(f'Corpus crashes zip exceeds maximum size ({zip_size} > '
                 f'{MAX_CORPUS_CRASHES_ZIP_SIZE} bytes), skipping upload.')
      return []

    with open(zip_filename, 'rb') as fp:
      data = fp.read()
      if not storage.upload_signed_url(data, corpus_crashes_upload_url):
        logs.error('Failed to upload corpus crashes zip to signed URL.')
        return []
  return uploaded_crashes


_STRING_ISSUE_METADATA_KEYS = frozenset({
    'issue_labels',
    'issue_components',
    'issue_owners',
})

_MAX_ISSUE_METADATA_DEPTH = 32


def _reject_json_constant(constant):
  raise ValueError(f'Unsupported JSON constant: {constant}')


def _is_valid_json_value(value, max_depth=_MAX_ISSUE_METADATA_DEPTH):
  """Returns False if |value| has non-finite floats or exceeds |max_depth|."""
  stack = [(value, 0)]
  while stack:
    current, depth = stack.pop()
    if depth > max_depth:
      return False
    if isinstance(current, float):
      if not math.isfinite(current):
        return False
    elif isinstance(current, dict):
      stack.extend((v, depth + 1) for v in current.values())
    elif isinstance(current, list):
      stack.extend((v, depth + 1) for v in current)
  return True


def _sanitize_nested_issue_metadata(nested):
  """Validates the nested 'issue_metadata' dict for downstream consumers."""
  if not isinstance(nested, dict) or not _is_valid_json_value(nested):
    logs.warning('Ignoring invalid nested issue_metadata.')
    return None
  sanitized_nested = {}
  for key, value in nested.items():
    if not isinstance(key, str):
      continue
    if key == 'additional_fields':
      if not isinstance(value, dict) or not all(
          isinstance(k, str) for k in value):
        logs.warning('Ignoring invalid issue_metadata.additional_fields.')
        continue
    elif key == 'assignee' and not isinstance(value, str):
      logs.warning('Ignoring non-string issue_metadata.assignee.')
      continue
    sanitized_nested[key] = value
  return sanitized_nested or None


def _parse_corpus_pruning_issue_metadata(raw_issue_metadata):
  """Parses, sanitizes, and allowlists untrusted issue_metadata JSON."""
  if not raw_issue_metadata:
    return {}
  try:
    parsed = json.loads(
        raw_issue_metadata, parse_constant=_reject_json_constant)
  except (json.JSONDecodeError, TypeError, ValueError, OverflowError,
          RecursionError) as e:
    logs.warning(f'Ignoring invalid issue metadata: {e}')
    return {}

  if not isinstance(parsed, dict):
    logs.warning(f'Ignoring non-dict issue metadata: {type(parsed).__name__}')
    return {}

  allowed = {}
  for key, value in parsed.items():
    if key in _STRING_ISSUE_METADATA_KEYS:
      if isinstance(value, str):
        allowed[key] = value
      else:
        logs.warning(f'Ignoring non-string issue metadata for {key}.')
    elif key == 'issue_metadata':
      nested = _sanitize_nested_issue_metadata(value)
      if nested:
        allowed[key] = nested
    else:
      logs.warning(f'Ignoring disallowed corpus pruning issue metadata: {key}')

  try:
    return data_handler.sanitize_issue_metadata(allowed)
  except (TypeError, ValueError, OverflowError, RecursionError) as e:
    logs.warning(f'Ignoring invalid issue metadata: {e}')
    return {}


def _is_valid_platform_value(value, allow_colons=False):
  """Returns whether |value| is a safe, well-formed platform identifier."""
  if not value:
    return False
  if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
    return False
  if not allow_colons and ':' in value:
    return False
  return bool(environment.base_platform(value))


def _resolve_testcase_platform(output: uworker_msg_pb2.Output):  # pylint: disable=no-member
  """Validates and returns (platform, platform_id) from |output|."""
  platform = output.platform.strip().lower() if output.platform else None
  platform_id = (
      output.platform_id.strip().lower() if output.platform_id else None)
  if platform and not _is_valid_platform_value(platform, allow_colons=False):
    logs.warning(f'Ignoring invalid platform value: {output.platform!r}')
    platform = None
  if platform_id and not _is_valid_platform_value(
      platform_id, allow_colons=True):
    logs.warning(f'Ignoring invalid platform_id value: {output.platform_id!r}')
    platform_id = None
  if platform and platform_id:
    base_platform_id = environment.base_platform(platform_id)
    is_android_subplatform = (
        base_platform_id == 'android' and platform.startswith('android_'))
    if base_platform_id != platform and not is_android_subplatform:
      logs.warning(f'Ignoring mismatched platform {platform!r} and platform_id '
                   f'{platform_id!r}.')
      return None, None
  return platform, platform_id


def _extract_crash_blob(zip_reader, unit_name, temp_dir):
  """Extracts |unit_name| from |zip_reader| and writes it to blobstore.

  Streams decompressed bytes up to MAX_CORPUS_CRASH_UNIT_SIZE so a crafted
  archive cannot exhaust tworker disk space. Returns the blob key on success,
  or None if extraction fails or is unsafe.
  """
  if (not unit_name or unit_name in ('.', '..') or '/' in unit_name or
      '\\' in unit_name or ':' in unit_name or os.sep in unit_name or
      (os.altsep and os.altsep in unit_name) or '\x00' in unit_name):
    logs.error(f'Invalid crash unit name: {unit_name!r}.')
    return None

  with tempfile.TemporaryDirectory(dir=temp_dir) as extract_dir:
    extracted_path = os.path.join(extract_dir, unit_name)
    if not shell.is_path_inside_directory(
        extracted_path, extract_dir, allow_missing=True):
      logs.error(f'Invalid crash unit extraction path: {unit_name!r}.')
      return None

    try:
      member_stream = zip_reader.open(unit_name)
    except Exception as e:
      logs.error(f'Failed to open crash unit {unit_name!r} from archive: {e}')
      return None

    if member_stream is None:
      logs.error(f'Failed to open crash unit {unit_name!r} from archive.')
      return None

    bytes_read = 0
    try:
      with member_stream, open(extracted_path, 'wb') as dst:
        while True:
          read_size = min(_CRASH_UNIT_READ_CHUNK_SIZE,
                          MAX_CORPUS_CRASH_UNIT_SIZE - bytes_read + 1)
          chunk = member_stream.read(read_size)
          if not chunk:
            break
          bytes_read += len(chunk)
          if bytes_read > MAX_CORPUS_CRASH_UNIT_SIZE:
            logs.error(f'Crash unit {unit_name!r} exceeds maximum size '
                       f'({MAX_CORPUS_CRASH_UNIT_SIZE} bytes), skipping.')
            return None
          dst.write(chunk)
    except Exception as e:
      logs.error(f'Failed to extract crash unit {unit_name!r} from archive: '
                 f'{e}')
      return None

    return blobs.write_blob(extracted_path)


def _process_corpus_crash(
    output: uworker_msg_pb2.Output,  # pylint: disable=no-member
    crash,
    fuzz_target,
    job_type,
    project_name,
    zip_reader,
    temp_dir):
  """Processes and stores a single crash found during corpus pruning."""
  existing_testcase = data_handler.find_testcase(
      project_name,
      crash.crash_type,
      crash.crash_state,
      crash.security_flag,
      fuzz_target=fuzz_target.fully_qualified_name())
  if existing_testcase:
    return

  corpus_pruning_output = output.corpus_pruning_task_output
  crash_revision = corpus_pruning_output.crash_revision
  minimized_arguments = f'%TESTCASE% {fuzz_target.binary}'
  comment = (f'Fuzzer {fuzz_target.project_qualified_name()} generated corpus'
             f' testcase crashed (r{crash_revision})')

  unit_name = ntpath.basename(crash.unit_path)
  key = _extract_crash_blob(zip_reader, unit_name, temp_dir)
  if not key:
    return

  # Set the absolute_path property of the Testcase to a file in FUZZ_INPUTS
  # instead of the local quarantine directory.
  absolute_testcase_path = os.path.join(
      environment.get_value('FUZZ_INPUTS'), 'testcase')

  # Validate untrusted metadata and platform fields before storing the Testcase
  # so a parse or validation failure cannot leave an orphaned Datastore entity.
  issue_metadata = _parse_corpus_pruning_issue_metadata(output.issue_metadata)
  platform, platform_id = _resolve_testcase_platform(output)

  # TODO(b/556173460): Set trusted based on
  # the job when we start doing untrusted engine fuzzing
  testcase_id = data_handler.store_testcase(
      crash=crash,
      fuzzed_keys=key,
      minimized_keys='',
      regression='',
      fixed='',
      one_time_crasher_flag=False,
      crash_revision=crash_revision,
      comment=comment,
      absolute_path=absolute_testcase_path,
      fuzzer_name=fuzz_target.engine,
      fully_qualified_fuzzer_name=fuzz_target.fully_qualified_name(),
      job_type=job_type,
      archived=False,
      archive_filename='',
      http_flag=False,
      gestures=None,
      redzone=DEFAULT_REDZONE,
      disable_ubsan=False,
      window_argument=None,
      timeout_multiplier=1.0,
      minimized_arguments=minimized_arguments,
      trusted=True,
      platform=platform,
      platform_id=platform_id)

  testcase = data_handler.get_testcase_by_id(testcase_id)
  for metadata_key, metadata_value in issue_metadata.items():
    testcase.set_metadata(metadata_key, metadata_value, update_testcase=False)

  # Set fuzzer_binary_name from the trusted FuzzTarget entity after untrusted
  # issue_metadata so it cannot be spoofed or overwritten.
  testcase.set_metadata(
      'fuzzer_binary_name', fuzz_target.binary, update_testcase=False)
  testcase.put()

  events.emit(
      events.TestcaseCreationEvent(
          testcase=testcase,
          creation_origin=events.TestcaseOrigin.CORPUS_PRUNING))

  # Create additional tasks for testcase (starting with minimization).
  testcase = data_handler.get_testcase_by_id(testcase_id)
  task_creation.create_tasks(testcase)


def _delete_corpus_crashes_blob(corpus_crashes_blob_name):
  """Best-effort cleanup of the uploaded corpus crashes zip blob."""
  try:
    blobs.delete_blob(corpus_crashes_blob_name)
  except Exception as e:
    logs.error(
        f'Failed to delete corpus crashes blob {corpus_crashes_blob_name}: {e}')


def _process_corpus_crashes(output: uworker_msg_pb2.Output):  # pylint: disable=no-member
  """Process crashes found in the corpus."""
  if not output.corpus_pruning_task_output.crashes:
    return

  corpus_pruning_output = output.corpus_pruning_task_output
  fuzz_target = data_handler.get_fuzz_target(output.uworker_input.fuzzer_name)
  job_type = output.uworker_input.job_type
  corpus_crashes_blob_name = (
      output.uworker_input.corpus_pruning_task_input.corpus_crashes_blob_name)
  gcs_path = (
      blobs.get_gcs_path(corpus_crashes_blob_name)
      if corpus_crashes_blob_name else None)

  if not fuzz_target:
    logs.error(f'Fuzz target {output.uworker_input.fuzzer_name!r} not found, '
               'skipping corpus crashes.')
    if gcs_path and storage.get_object_size(gcs_path) is not None:
      _delete_corpus_crashes_blob(corpus_crashes_blob_name)
    return

  if not job_type:
    logs.error('Missing job_type, skipping corpus crashes.')
    if gcs_path and storage.get_object_size(gcs_path) is not None:
      _delete_corpus_crashes_blob(corpus_crashes_blob_name)
    return

  if not corpus_crashes_blob_name:
    logs.error('Missing corpus_crashes_blob_name, skipping corpus crashes.')
    return

  if not gcs_path:
    logs.error(
        f'Corpus crashes zip blob {corpus_crashes_blob_name} does not exist, '
        'skipping.')
    return

  blob_size = storage.get_object_size(gcs_path)
  if blob_size is None:
    logs.error(
        f'Corpus crashes zip blob {corpus_crashes_blob_name} does not exist, '
        'skipping.')
    return

  project_name = data_handler.get_project_name(job_type)

  # Copy the crashes zip file from cloud storage into a temporary directory.
  temp_dir = _get_temp_dir()
  should_delete_blob = True
  try:
    if blob_size <= 0:
      logs.error(
          f'Corpus crashes zip {corpus_crashes_blob_name} is empty, skipping.')
      return
    if blob_size > MAX_CORPUS_CRASHES_ZIP_SIZE:
      logs.error(
          f'Corpus crashes zip {corpus_crashes_blob_name} exceeds maximum size '
          f'({blob_size} > {MAX_CORPUS_CRASHES_ZIP_SIZE} bytes), skipping.')
      return

    with tempfile.TemporaryDirectory(dir=temp_dir) as work_dir:
      corpus_crashes_zip_local_path = os.path.join(work_dir, 'crashes.zip')
      try:
        copied = storage.copy_file_from(gcs_path, corpus_crashes_zip_local_path)
      except Exception as e:
        if getattr(e, 'code', None) == 404:
          should_delete_blob = False
        logs.error(
            f'Failed to download corpus crashes zip {corpus_crashes_blob_name}:'
            f' {e}')
        return
      if not copied or not os.path.exists(corpus_crashes_zip_local_path):
        logs.error(
            f'Failed to download corpus crashes zip {corpus_crashes_blob_name}.'
        )
        return
      local_size = os.path.getsize(corpus_crashes_zip_local_path)
      if not local_size:
        logs.error(
            f'Corpus crashes zip {corpus_crashes_blob_name} is empty, skipping.'
        )
        return
      if local_size > MAX_CORPUS_CRASHES_ZIP_SIZE:
        logs.error(
            f'Corpus crashes zip {corpus_crashes_blob_name} exceeds maximum '
            f'size ({local_size} > {MAX_CORPUS_CRASHES_ZIP_SIZE} bytes), '
            'skipping.')
        return
      try:
        zip_context = archive.open(corpus_crashes_zip_local_path)
      except Exception as e:
        logs.error(
            f'Corpus crashes zip {corpus_crashes_blob_name} is not a valid '
            f'zip file: {e}')
        return

      crashes = list(corpus_pruning_output.crashes)
      if len(crashes) > MAX_CORPUS_CRASHES:
        logs.error(f'Too many corpus crashes ({len(crashes)}), capping to '
                   f'{MAX_CORPUS_CRASHES}.')
        crashes = crashes[:MAX_CORPUS_CRASHES]

      with zip_context as zip_reader:
        for crash in crashes:
          try:
            _process_corpus_crash(output, crash, fuzz_target, job_type,
                                  project_name, zip_reader, work_dir)
          except Exception as e:
            logs.error(
                f'Failed to process corpus crash {crash.crash_state!r}: {e}')
  finally:
    if should_delete_blob:
      # Cleanup the uploaded zip file.
      _delete_corpus_crashes_blob(corpus_crashes_blob_name)


def _select_targets_and_jobs_for_pollination(engine_name, current_fuzzer_name):
  """Select jobs to use for cross pollination."""
  target_jobs = list(fuzz_target_utils.get_fuzz_target_jobs(engine=engine_name))
  targets = fuzz_target_utils.get_fuzz_targets_for_target_jobs(target_jobs)

  targets_and_jobs = [
      (target, target_job)
      for target, target_job in zip(targets, target_jobs)
      if target and target_job.fuzz_target_name != current_fuzzer_name
  ]
  selected_targets_and_jobs = random.SystemRandom().sample(
      targets_and_jobs, min(
          len(targets_and_jobs), CROSS_POLLINATE_FUZZER_COUNT))

  return selected_targets_and_jobs


def _get_cross_pollinate_fuzzers(
    engine_name: str, current_fuzzer_name: str
) -> List[uworker_msg_pb2.CrossPollinateFuzzerProto]:  # pylint: disable=no-member
  """Return a list of fuzzer objects to use for cross pollination."""
  cross_pollinate_fuzzers = []

  selected_targets_and_jobs = _select_targets_and_jobs_for_pollination(
      engine_name, current_fuzzer_name)

  default_backup_bucket = utils.default_backup_bucket()
  for target, target_job in selected_targets_and_jobs:
    job = data_types.Job.query(data_types.Job.name == target_job.job).get()
    if not job:
      continue

    job_environment = job.get_environment()
    backup_bucket_name = job_environment.get('BACKUP_BUCKET',
                                             default_backup_bucket)
    if not backup_bucket_name:
      continue
    corpus_engine_name = job_environment.get('CORPUS_FUZZER_NAME_OVERRIDE',
                                             engine_name)

    cross_pollinate_fuzzers.append(
        uworker_msg_pb2.CrossPollinateFuzzerProto(  # pylint: disable=no-member
            fuzz_target=uworker_io.entity_to_protobuf(target),
            backup_bucket_name=backup_bucket_name,
            corpus_engine_name=corpus_engine_name,
        ))

  return cross_pollinate_fuzzers


def _get_cross_pollinate_fuzzers_from_protos(cross_pollinate_fuzzers_protos):
  return [
      CrossPollinateFuzzer(
          uworker_io.entity_from_protobuf(proto.fuzz_target,
                                          data_types.FuzzTarget),
          proto.backup_bucket_name,
          proto.corpus_engine_name,
      ) for proto in cross_pollinate_fuzzers_protos
  ]


MAX_COVERAGE_DATE_DRIFT_DAYS = 1

TrustedCoverageLocations = collections.namedtuple('TrustedCoverageLocations', [
    'project_name', 'corpus_location', 'quarantine_location',
    'dated_backup_location'
])


def _get_trusted_coverage_locations(task_input):
  """Recomputes target name and corpus GCS URLs from trusted task input."""
  fuzz_target = uworker_io.entity_from_protobuf(task_input.fuzz_target,
                                                data_types.FuzzTarget)
  return TrustedCoverageLocations(
      project_name=fuzz_target.project_qualified_name(),
      corpus_location=task_input.corpus.corpus.gcs_url,
      quarantine_location=task_input.quarantine_corpus.corpus.gcs_url,
      dated_backup_location=task_input.dated_backup_gcs_url)


def _resolve_coverage_date(cov_info):
  """Returns a validated CoverageInformation date within 1 day of UTC today."""
  today = utils.utcnow().date()
  if not cov_info.HasField('timestamp'):
    return today
  reported_date = cov_info.timestamp.ToDatetime().date()
  if abs((today - reported_date).days) <= MAX_COVERAGE_DATE_DRIFT_DAYS:
    return reported_date
  return today


def _save_coverage_information(output):
  """Saves coverage information in datastore using an atomic transaction."""
  if not output.corpus_pruning_task_output.HasField('coverage_info'):
    return

  cov_info = output.corpus_pruning_task_output.coverage_info
  trusted_locations = _get_trusted_coverage_locations(
      output.uworker_input.corpus_pruning_task_input)
  coverage_date = _resolve_coverage_date(cov_info)
  has_backup = (
      output.corpus_pruning_task_output.corpus_backup_uploaded or
      bool(cov_info.corpus_backup_location))

  def _try_save_coverage_information():
    """Persists validated coverage metrics in Datastore."""
    coverage_info = data_handler.get_coverage_information(
        trusted_locations.project_name, coverage_date, create_if_needed=True)

    # Intentionally skip edge and function coverage values as those would come
    # from fuzzer coverage cron task (see src/go/server/cron/coverage.go).
    coverage_info.corpus_size_units = cov_info.corpus_size_units
    coverage_info.corpus_size_bytes = cov_info.corpus_size_bytes
    coverage_info.corpus_location = trusted_locations.corpus_location
    if has_backup and trusted_locations.dated_backup_location:
      coverage_info.corpus_backup_location = (
          trusted_locations.dated_backup_location)
    coverage_info.quarantine_size_units = cov_info.quarantine_size_units
    coverage_info.quarantine_size_bytes = cov_info.quarantine_size_bytes
    coverage_info.quarantine_location = trusted_locations.quarantine_location
    coverage_info.put()

  try:
    ndb.transaction(
        _try_save_coverage_information,
        retries=data_handler.DEFAULT_FAIL_RETRIES)
  except Exception as e:
    raise CorpusPruningError(
        'Failed to save corpus pruning result: %s.' % repr(e))


def _get_proto_timestamp(initial_timestamp):
  timestamp = timestamp_pb2.Timestamp()  # pylint: disable=no-member
  timestamp.FromDatetime(initial_timestamp)
  return timestamp


def _extract_coverage_information(context, result):
  """Extracts and stores the coverage information in a proto."""
  coverage_info = uworker_msg_pb2.CoverageInformation()  # pylint: disable=no-member
  coverage_info.project_name = context.fuzz_target.project_qualified_name()
  proto_timestamp = _get_proto_timestamp(result.coverage_info.date)
  coverage_info.timestamp.CopyFrom(proto_timestamp)
  # Intentionally skip edge and function coverage values as those would come
  # from fuzzer coverage cron task.
  coverage_info.corpus_size_units = result.coverage_info.corpus_size_units
  coverage_info.corpus_size_bytes = result.coverage_info.corpus_size_bytes
  coverage_info.corpus_location = result.coverage_info.corpus_location
  if result.coverage_info.corpus_backup_location:
    coverage_info.corpus_backup_location = (
        result.coverage_info.corpus_backup_location)
  coverage_info.quarantine_size_units = (
      result.coverage_info.quarantine_size_units)
  coverage_info.quarantine_size_bytes = (
      result.coverage_info.quarantine_size_bytes)
  coverage_info.quarantine_location = result.coverage_info.quarantine_location
  return coverage_info


def _utask_main(uworker_input):
  """Execute corpus pruning task."""
  fuzz_target = uworker_io.entity_from_protobuf(
      uworker_input.corpus_pruning_task_input.fuzz_target,
      data_types.FuzzTarget)
  revision = 0  # Trunk revision

  if not setup.update_fuzzer_and_data_bundles(uworker_input.setup_input):
    logs.error(f'Failed to set up fuzzer {fuzz_target.engine}.')
    return uworker_msg_pb2.Output(  # pylint: disable=no-member
        error_type=uworker_msg_pb2.ErrorType.CORPUS_PRUNING_FUZZER_SETUP_FAILED)  # pylint: disable=no-member

  cross_pollinate_fuzzers = _get_cross_pollinate_fuzzers_from_protos(
      uworker_input.corpus_pruning_task_input.cross_pollinate_fuzzers)
  context = Context(uworker_input, fuzz_target, cross_pollinate_fuzzers)

  if uworker_input.setup_input.global_blacklisted_functions:
    leak_blacklist.copy_global_to_local_blacklist(
        uworker_input.setup_input.global_blacklisted_functions)
  elif environment.get_value('LSAN'):
    leak_blacklist.create_empty_local_blacklist()

  uworker_output = None
  try:
    result = do_corpus_pruning(context, revision)
    issue_metadata = engine_common.get_fuzz_target_issue_metadata(fuzz_target)
    issue_metadata = issue_metadata or {}
    crashes = []
    if result.crashes:
      try:
        crashes = _upload_corpus_crashes_zip(
            result,
            uworker_input.corpus_pruning_task_input.corpus_crashes_upload_url)
      except Exception as e:
        logs.error(f'Failed to upload corpus crashes zip: {e}')
    uworker_output = uworker_msg_pb2.Output(  # pylint: disable=no-member
        corpus_pruning_task_output=uworker_msg_pb2.CorpusPruningTaskOutput(  # pylint: disable=no-member
            coverage_info=_extract_coverage_information(context, result),
            fuzzer_binary_name=result.fuzzer_binary_name,
            crash_revision=result.revision,
            crashes=crashes,
            corpus_backup_uploaded=bool(
                result.coverage_info.corpus_backup_location)),
        issue_metadata=json.dumps(issue_metadata))
    _fill_cross_pollination_stats(result.cross_pollination_stats,
                                  uworker_output)
  except Exception as e:
    # TODO(metzman): Don't catch every exception, it makes testing almost
    # impossible.
    logs.error(f'Corpus pruning failed: {e}')
    uworker_output = uworker_msg_pb2.Output(  # pylint: disable=no-member
        error_type=uworker_msg_pb2.CORPUS_PRUNING_ERROR)  # pylint: disable=no-member
  finally:
    context.cleanup()

  return uworker_output


def utask_main(uworker_input):
  """Sets logs context and executes corpus pruning task."""
  fuzz_target = uworker_io.entity_from_protobuf(
      uworker_input.corpus_pruning_task_input.fuzz_target,
      data_types.FuzzTarget)
  with logs.fuzzer_log_context(uworker_input.fuzzer_name,
                               uworker_input.job_type, fuzz_target):
    return _utask_main(uworker_input)


def handle_corpus_pruning_failures(output: uworker_msg_pb2.Output):  # pylint: disable=no-member
  task_name = (f'corpus_pruning_{output.uworker_input.fuzzer_name}_'
               f'{output.uworker_input.job_type}')
  data_handler.update_task_status(task_name, data_types.TaskState.ERROR)


def _create_backup_urls(fuzz_target: data_types.FuzzTarget,
                        corpus_pruning_task_input):
  """Creates the backup urls if a backup bucket is provided."""
  backup_bucket_name = environment.get_value('BACKUP_BUCKET')
  if not backup_bucket_name:
    logs.info('No backup bucket provided, corpus backup will be skipped.')
    return

  timestamp = str(utils.utcnow().date())
  engine_name = environment.get_value('CORPUS_FUZZER_NAME_OVERRIDE',
                                      fuzz_target.engine)
  dated_backup_gcs_url = corpus_manager.gcs_url_for_backup_file(
      backup_bucket_name, engine_name, fuzz_target.project_qualified_name(),
      timestamp)
  latest_backup_gcs_url = corpus_manager.gcs_url_for_backup_file(
      backup_bucket_name, engine_name, fuzz_target.project_qualified_name(),
      corpus_manager.LATEST_BACKUP_TIMESTAMP)

  dated_backup_signed_url = storage.get_signed_upload_url(dated_backup_gcs_url)

  corpus_pruning_task_input.dated_backup_gcs_url = dated_backup_gcs_url
  corpus_pruning_task_input.latest_backup_gcs_url = latest_backup_gcs_url
  corpus_pruning_task_input.dated_backup_signed_url = dated_backup_signed_url


def _should_use_threaded_ops(fuzzer_name: str) -> bool:
  """Returns True if threaded storage ops should be used."""
  threaded_ops_flag = (
      feature_flags.FeatureFlags.STORAGE_THREADED_OPS_FUZZ_TARGETS)
  if not threaded_ops_flag.enabled:
    return False

  threaded_ops_targets = threaded_ops_flag.string_value.strip()
  if not threaded_ops_targets:
    return False

  allowed_targets = [
      t.strip().lower() for t in threaded_ops_targets.split(',') if t.strip()
  ]

  if '*' in allowed_targets:
    # TODO(paulovlb): Remove this once fixed.
    logs.info('[Corpus Fix] Enabled threaded storage ops for ALL targets.')
    return True

  if fuzzer_name.lower() in allowed_targets:
    # TODO(paulovlb): Remove this once fixed.
    logs.info(f'[Corpus Fix] Enabled threaded storage ops for target: '
              f'{fuzzer_name}')
    return True

  return False


def _utask_preprocess(fuzzer_name, job_type, uworker_env):
  """Runs preprocessing for corpus pruning task."""
  fuzz_target = data_handler.get_fuzz_target(fuzzer_name)
  if not fuzz_target:
    logs.warning(f'FuzzTarget {fuzzer_name} not found. Bailing out.')
    return None

  task_name = f'corpus_pruning_{fuzzer_name}_{job_type}'

  # Get status of last execution.
  last_execution_metadata = data_handler.get_task_status(task_name)
  last_execution_failed = not bool(
      last_execution_metadata and
      last_execution_metadata.status == data_types.TaskState.FINISHED)

  try:
    setup_input = (
        setup.preprocess_update_fuzzer_and_data_bundles(fuzz_target.engine))
  except errors.InvalidFuzzerError:
    logs.warning(f'Fuzzer {fuzz_target.engine} is invalid. Bailing out.')
    return None

  # Make sure we're the only instance running for the given fuzzer and
  # job_type.
  if not data_handler.update_task_status(task_name,
                                         data_types.TaskState.STARTED):
    logs.info('A previous corpus pruning task is still running, exiting.')
    return None

  # TODO(unassigned): Use coverage information for better selection here.
  cross_pollinate_fuzzers = _get_cross_pollinate_fuzzers(
      fuzz_target.engine, fuzzer_name)

  # If our last execution failed, shrink to a randomized corpus of usable size
  # to prevent corpus from growing unbounded and recurring failures when trying
  # to minimize it.
  logs.info('checking last')
  if last_execution_failed:
    logs.info('last')
    # TODO(metzman): Is this too expensive to do in preprocess?
    corpus_urls = corpus_manager.get_pruning_corpora_urls(
        fuzz_target.engine, fuzz_target.project_qualified_name())
    asyncio.run(_limit_corpus_sizes(corpus_urls))

  corpus, quarantine_corpus = corpus_manager.get_corpuses_for_pruning(
      fuzz_target.engine, fuzz_target.project_qualified_name())

  (corpus_crashes_blob_name,
   corpus_crashes_upload_url) = blobs.get_blob_signed_upload_url()

  corpus_pruning_task_input = uworker_msg_pb2.CorpusPruningTaskInput(  # pylint: disable=no-member
      fuzz_target=uworker_io.entity_to_protobuf(fuzz_target),
      last_execution_failed=last_execution_failed,
      cross_pollinate_fuzzers=cross_pollinate_fuzzers,
      corpus=corpus.proto_corpus,
      quarantine_corpus=quarantine_corpus.proto_corpus,
      corpus_crashes_blob_name=corpus_crashes_blob_name,
      corpus_crashes_upload_url=corpus_crashes_upload_url)

  _create_backup_urls(fuzz_target, corpus_pruning_task_input)

  if environment.get_value('LSAN'):
    # Copy global blacklist into local suppressions file if LSan is enabled.
    project_name = data_handler.get_project_name(job_type)
    setup_input.global_blacklisted_functions.extend(
        leak_blacklist.get_global_blacklisted_functions(project_name))

  if uworker_env is None:
    uworker_env = {}

  if _should_use_threaded_ops(fuzzer_name):
    uworker_env['USE_THREADED_STORAGE_OPS'] = 'True'

  logs.info('done preprocess')
  return uworker_msg_pb2.Input(  # pylint: disable=no-member
      job_type=job_type,
      fuzzer_name=fuzzer_name,
      uworker_env=uworker_env,
      setup_input=setup_input,
      corpus_pruning_task_input=corpus_pruning_task_input)


def utask_preprocess(fuzzer_name, job_type, uworker_env):
  """Sets logs context and runs preprocessing for corpus pruning task."""
  fuzz_target = data_handler.get_fuzz_target(fuzzer_name)
  with logs.fuzzer_log_context(fuzzer_name, job_type, fuzz_target):
    return _utask_preprocess(fuzzer_name, job_type, uworker_env)


_ERROR_HANDLER = uworker_handle_errors.CompositeErrorHandler({
    uworker_msg_pb2.ErrorType.CORPUS_PRUNING_FUZZER_SETUP_FAILED:  # pylint: disable=no-member
        uworker_handle_errors.noop_handler,
    uworker_msg_pb2.ErrorType.CORPUS_PRUNING_ERROR:  # pylint: disable=no-member
        handle_corpus_pruning_failures,
})


def _update_latest_backup(output):
  """Updates the latest_backup with the dated_backup uploaded in utask_main
  if any."""
  if not output.corpus_pruning_task_output.corpus_backup_uploaded:
    return

  dated_backup_gcs_url = (
      output.uworker_input.corpus_pruning_task_input.dated_backup_gcs_url)
  latest_backup_gcs_url = (
      output.uworker_input.corpus_pruning_task_input.latest_backup_gcs_url)

  try:
    if not storage.copy_blob(dated_backup_gcs_url, latest_backup_gcs_url):
      logs.error('backup_corpus: Failed to update latest corpus backup at '
                 f'{latest_backup_gcs_url}.')
  except:
    logs.error('backup_corpus: Failed to update latest corpus backup at '
               f'{latest_backup_gcs_url}.')


def _utask_postprocess(output):
  """Trusted: Handles errors and writes anything needed to the db."""
  if output.error_type != uworker_msg_pb2.ErrorType.NO_ERROR:  # pylint: disable=no-member
    _ERROR_HANDLER.handle(output)
    return
  task_name = (f'corpus_pruning_{output.uworker_input.fuzzer_name}_'
               f'{output.uworker_input.job_type}')

  _update_latest_backup(output)
  _record_cross_pollination_stats(output)
  _save_coverage_information(output)
  try:
    _process_corpus_crashes(output)
  except Exception as e:
    logs.error(f'Failed to process corpus crashes: {e}')
  data_handler.update_task_status(task_name, data_types.TaskState.FINISHED)


def utask_postprocess(output):
  """Sets logs context and runs postprocess for corpus pruning task."""
  fuzzer_name = output.uworker_input.fuzzer_name
  job_type = output.uworker_input.job_type
  fuzz_target = data_handler.get_fuzz_target(fuzzer_name)
  with logs.fuzzer_log_context(fuzzer_name, job_type, fuzz_target):
    return _utask_postprocess(output)
