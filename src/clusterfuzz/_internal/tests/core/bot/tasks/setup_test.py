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
"""Tests for setup."""

import io
import os
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from pyfakefs import fake_filesystem_unittest

from clusterfuzz._internal.base import errors
from clusterfuzz._internal.bot import testcase_manager
from clusterfuzz._internal.bot.tasks import setup
from clusterfuzz._internal.bot.tasks.utasks import fuzz_task
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import test_utils


# pylint: disable=protected-access
@test_utils.with_cloud_emulators('datastore')
class GetApplicationArgumentsTest(unittest.TestCase):
  """Tests _get_application_arguments."""

  def setUp(self):
    helpers.patch_environ(self)

    data_types.Job(
        name='linux_asan_chrome',
        environment_string='APP_ARGS = --orig-arg1 --orig-arg2').put()
    data_types.Job(
        name='linux_msan_chrome_variant',
        environment_string=(
            'APP_ARGS = --arg1 --arg2 --arg3="--flag1 --flag2"')).put()

    data_types.Job(name='libfuzzer_asan_chrome', environment_string='').put()
    data_types.Job(
        name='libfuzzer_msan_chrome_variant', environment_string='').put()
    data_types.Job(name='afl_asan_chrome_variant', environment_string='').put()

    self.testcase = test_utils.create_generic_testcase()

  def test_no_minimized_arguments(self):
    """Test that None is returned when minimized arguments is not set."""
    self.testcase.minimized_arguments = ''
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        None,
        setup._get_application_arguments(self.testcase, 'linux_asan_chrome',
                                         'minimize'))
    self.assertEqual(
        None,
        setup._get_application_arguments(
            self.testcase, 'linux_msan_chrome_variant', 'variant'))

  def test_minimized_arguments_for_non_variant_task(self):
    """Test that minimized arguments are returned for non-variant tasks."""
    self.testcase.minimized_arguments = '--orig-arg2'
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '--orig-arg2',
        setup._get_application_arguments(self.testcase, 'linux_asan_chrome',
                                         'minimize'))

  def test_no_unique_minimized_arguments_for_variant_task(self):
    """Test that only APP_ARGS is returned if minimized arguments have no
    unique arguments, for variant task."""
    self.testcase.minimized_arguments = '--arg2'
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '--arg1 --arg2 --arg3="--flag1 --flag2"',
        setup._get_application_arguments(
            self.testcase, 'linux_msan_chrome_variant', 'variant'))

  def test_some_duplicate_minimized_arguments_for_variant_task(self):
    """Test that both minimized arguments and APP_ARGS are returned with
    duplicate args stripped from minimized arguments for variant task."""
    self.testcase.minimized_arguments = '--arg3="--flag1 --flag2" --arg4'
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '--arg4 --arg1 --arg2 --arg3="--flag1 --flag2"',
        setup._get_application_arguments(
            self.testcase, 'linux_msan_chrome_variant', 'variant'))

  def test_unique_minimized_arguments_for_variant_task(self):
    """Test that both minimized arguments and APP_ARGS are returned when they
    don't have common args for variant task."""
    self.testcase.minimized_arguments = '--arg5'
    self.testcase.job_type = 'linux_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '--arg5 --arg1 --arg2 --arg3="--flag1 --flag2"',
        setup._get_application_arguments(
            self.testcase, 'linux_msan_chrome_variant', 'variant'))

  def test_no_job_app_args_for_variant_task(self):
    """Test that only minimized arguments is returned when APP_ARGS is not set
    in job definition."""
    self.testcase.minimized_arguments = '--arg5'
    self.testcase.job_type = 'libfuzzer_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '--arg5',
        setup._get_application_arguments(
            self.testcase, 'libfuzzer_msan_chrome_variant', 'variant'))

  def test_afl_job_for_variant_task(self):
    """Test that we use a different argument list if this is an afl variant
    task."""
    self.testcase.minimized_arguments = '--arg5'
    self.testcase.job_type = 'libfuzzer_asan_chrome'
    self.testcase.put()

    self.assertEqual(
        '%TESTCASE%',
        setup._get_application_arguments(self.testcase,
                                         'afl_asan_chrome_variant', 'variant'))


# pylint: disable=protected-access
class ClearOldDataBundlesIfNeededTest(fake_filesystem_unittest.TestCase):
  """Tests _clear_old_data_bundles_if_needed."""

  def setUp(self):
    test_utils.set_up_pyfakefs(self)
    helpers.patch_environ(self)

    self.data_bundles_dir = '/data-bundles'
    os.mkdir(self.data_bundles_dir)
    environment.set_value('DATA_BUNDLES_DIR', self.data_bundles_dir)

  def test_evict(self):
    """Tests that eviction works when more than certain number of bundles."""
    for i in range(1, 15):
      os.mkdir(os.path.join(self.data_bundles_dir, str(i)))

    setup._clear_old_data_bundles_if_needed()
    self.assertEqual([str(i) for i in range(5, 15)],
                     sorted(os.listdir(self.data_bundles_dir), key=int))

  def test_no_evict(self):
    """Tests that no eviction is required when less than certain number of
    bundles."""
    for i in range(1, 5):
      os.mkdir(os.path.join(self.data_bundles_dir, str(i)))

    setup._clear_old_data_bundles_if_needed()
    self.assertEqual([str(i) for i in range(1, 5)],
                     sorted(os.listdir(self.data_bundles_dir), key=int))


# pylint: disable=protected-access
class UpdateDataBundleTest(unittest.TestCase):
  """Tests update_data_bundle."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.setup._prepare_update_data_bundle',
        'clusterfuzz._internal.bot.tasks.setup._should_update_data_bundle',
        ('clusterfuzz._internal.bot.tasks.utasks.uworker_io.'
         'entity_from_protobuf'),
        'clusterfuzz._internal.system.environment.is_uworker',
    ])
    self.mock._prepare_update_data_bundle.return_value = '/data-bundles/bundle'
    self.mock._should_update_data_bundle.return_value = False

  def test_uworker_empty_urls_returns_false(self):
    """Tests that update_data_bundle returns False on uworker when corpus_urls
    is empty."""
    self.mock.is_uworker.return_value = True
    fuzzer = data_types.Fuzzer(name='test_fuzzer', data_bundle_name='mybundle')
    bundle = data_types.DataBundle(name='mybundle', sync_to_worker=True)
    self.mock.entity_from_protobuf.return_value = bundle
    bundle_corpus = uworker_msg_pb2.DataBundleCorpus()

    self.assertFalse(setup.update_data_bundle(fuzzer, bundle_corpus))
    self.mock._prepare_update_data_bundle.assert_not_called()

  def test_uworker_search_index_empty_urls_proceeds(self):
    """Tests that search-index bundles pass through on uworker when corpus_urls
    is empty."""
    self.mock.is_uworker.return_value = True
    bundle_name = f'{testcase_manager.SEARCH_INDEX_BUNDLE_PREFIX}mybundle'
    fuzzer = data_types.Fuzzer(name='test_fuzzer', data_bundle_name=bundle_name)
    bundle = data_types.DataBundle(name=bundle_name, sync_to_worker=True)
    self.mock.entity_from_protobuf.return_value = bundle
    bundle_corpus = uworker_msg_pb2.DataBundleCorpus()

    self.assertTrue(setup.update_data_bundle(fuzzer, bundle_corpus))
    self.mock._prepare_update_data_bundle.assert_called_once_with(
        fuzzer, bundle)

  def test_non_uworker_empty_urls_proceeds(self):
    """Tests that non-uworkers pass through when corpus_urls is empty."""
    self.mock.is_uworker.return_value = False
    fuzzer = data_types.Fuzzer(name='test_fuzzer', data_bundle_name='mybundle')
    bundle = data_types.DataBundle(name='mybundle', sync_to_worker=True)
    self.mock.entity_from_protobuf.return_value = bundle
    bundle_corpus = uworker_msg_pb2.DataBundleCorpus()

    self.assertTrue(setup.update_data_bundle(fuzzer, bundle_corpus))
    self.mock._prepare_update_data_bundle.assert_called_once_with(
        fuzzer, bundle)


@test_utils.with_cloud_emulators('datastore')
class PreprocessGetDataBundlesTest(unittest.TestCase):
  """Tests for preprocess_get_data_bundles."""

  def setUp(self):
    self.setup_input = uworker_msg_pb2.SetupInput()
    helpers.patch_environ(self)
    environment.set_value('TASK_NAME', 'fuzz')
    environment.set_value('JOB_NAME', 'libfuzzer_chrome_asan')

  def test_no_bundles(self):
    """Tests that preprocess_get_data_bundles works when there are no data
    bundles."""
    setup.preprocess_get_data_bundles('fake', self.setup_input)
    self.assertEqual(list(self.setup_input.data_bundle_corpuses), [])

  def test_bundles(self):
    """Tests that preprocess_get_data_bundles works when there are bundles."""
    bundles_name = 'mybundle'
    bundles = [
        data_types.DataBundle(name=bundles_name),
        data_types.DataBundle(name=bundles_name)
    ]
    for bundle in bundles:
      bundle.put()
    setup.preprocess_get_data_bundles(bundles_name, self.setup_input)
    saved_bundles = [
        uworker_io.entity_from_protobuf(corpus.data_bundle,
                                        data_types.DataBundle)
        for corpus in self.setup_input.data_bundle_corpuses
    ]
    self.assertEqual(bundles, saved_bundles)


@test_utils.with_cloud_emulators('datastore')
class TestPreprocessUpdateFuzzerAndDataBundles(unittest.TestCase):
  """Tests for preprocess_update_fuzzer_and_data_bundles."""

  def setUp(self):
    helpers.patch(self, [
        'clusterfuzz._internal.google_cloud_utils.storage.get_signed_upload_url',
        'clusterfuzz._internal.google_cloud_utils.blobs.get_signed_download_url',
        'clusterfuzz._internal.bot.tasks.task_types.is_remote_utask',
        'clusterfuzz._internal.bot.tasks.setup._update_fuzzer',
        'clusterfuzz._internal.bot.tasks.setup._clear_old_data_bundles_if_needed',
        'clusterfuzz._internal.bot.tasks.setup.update_data_bundle',
    ])
    self.mock.get_signed_upload_url.return_value = 'https://fake/upload'
    self.mock.get_signed_download_url.return_value = 'https://fake/download'
    self.fuzzer_name = 'fuzzer'
    data_bundle_name = 'data_bundle_name'
    data_types.Fuzzer(
        name=self.fuzzer_name,
        data_bundle_name=data_bundle_name,
        builtin=False,
        blobstore_key='blobstore_key').put()
    self.data_bundle = data_types.DataBundle(name=data_bundle_name)
    self.data_bundle.put()
    data_types.DataBundle(name=data_bundle_name).put()
    helpers.patch_environ(self)
    environment.set_value('FUZZERS_DIR', '/fuzzer')

  def test_data_bundles(self):
    """Tests that data bundles are set properly in preprocess."""
    self.mock.is_remote_utask.return_value = False
    setup_input = setup.preprocess_update_fuzzer_and_data_bundles(
        self.fuzzer_name)
    setup.update_fuzzer_and_data_bundles(setup_input)
    self.assertEqual(self.mock.update_data_bundle.call_count, 2)

  def test_invalid_fuzzer_no_blobstore_key(self):
    """Tests that a blackbox fuzzer without a blobstore_key raises an error."""
    fuzzer_name = 'invalid_fuzzer'
    data_types.Fuzzer(name=fuzzer_name, builtin=False, blobstore_key=None).put()

    with self.assertRaises(errors.InvalidFuzzerError):
      setup.preprocess_update_fuzzer_and_data_bundles(fuzzer_name)

  def test_builtin_fuzzer_no_blobstore_key(self):
    """
    Tests that a builtin fuzzer without a blobstore_key does not raise an error.
    """
    fuzzer_name = 'builtin_fuzzer'
    data_types.Fuzzer(name=fuzzer_name, builtin=True, blobstore_key=None).put()

    setup_input = setup.preprocess_update_fuzzer_and_data_bundles(fuzzer_name)

    self.assertEqual(setup_input.fuzzer_name, fuzzer_name)


class SetupLocalFuzzerTest(unittest.TestCase):
  """Tests for the setup_local_fuzzer function."""

  def setUp(self):
    super().setUp()
    helpers.patch_environ(self)
    self.addCleanup(unittest.mock.patch.stopall)

    self.mock_logs = unittest.mock.patch.multiple(
        'local.butler.reproduce.logs',
        error=unittest.mock.DEFAULT,
        info=unittest.mock.DEFAULT,
        warning=unittest.mock.DEFAULT).start()

    helpers.patch(self, [
        'clusterfuzz._internal.datastore.data_types.Fuzzer.query',
        'clusterfuzz._internal.system.environment.set_value',
        'clusterfuzz._internal.bot.tasks.setup.get_fuzzer_directory',
        'clusterfuzz._internal.system.shell.remove_directory',
        'clusterfuzz._internal.google_cloud_utils.blobs.read_blob_to_disk',
        'clusterfuzz._internal.system.archive.open',
        'clusterfuzz._internal.system.shell.remove_file',
        'os.path.exists',
        'os.chmod',
    ])

    # Alias for clarity
    self.mock_fuzzer_query = self.mock.query
    self.mock_get = self.mock_fuzzer_query.return_value.get

    # Default return values for success paths
    self.mock.get_fuzzer_directory.return_value = '/tmp/fuzzer_dir'
    self.mock.remove_directory.return_value = True
    self.mock.read_blob_to_disk.return_value = True

    self.mock_archive_reader = unittest.mock.create_autospec(
        spec=archive.ArchiveReader, instance=True, spec_set=True)
    self.mock.open.return_value.__enter__.return_value = self.mock_archive_reader

    # Common fuzzer object
    self.fuzzer = data_types.Fuzzer(
        name='test_fuzzer',
        builtin=False,
        data_bundle_name='test_bundle',
        launcher_script=None,
        filename='fuzzer.zip',
        executable_path='fuzzer_exe',
        blobstore_key='some_key')
    self.mock_get.return_value = self.fuzzer

  def test_setup_fuzzer_builtin_success(self):
    """Test successful setup of a builtin fuzzer."""
    self.fuzzer.builtin = True
    self.assertTrue(setup.setup_local_fuzzer('builtin_fuzzer'))
    self.mock.set_value.assert_called_once()
    self.mock.remove_directory.assert_not_called()
    self.mock_logs['info'].assert_any_call(
        'Fuzzer builtin_fuzzer is builtin, no setup required.')

  def test_setup_fuzzer_external_success(self):
    """Test successful setup of an external fuzzer."""
    self.mock.exists.side_effect = [True, True]  # archive, executable
    self.assertTrue(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock.remove_directory.assert_called_once_with(
        '/tmp/fuzzer_dir', recreate=True)
    self.mock.read_blob_to_disk.assert_called_once_with(
        'some_key', '/tmp/fuzzer_dir/fuzzer.zip')
    self.mock.open.assert_called_once_with('/tmp/fuzzer_dir/fuzzer.zip')
    self.mock_archive_reader.extract_all.assert_called_once_with(
        '/tmp/fuzzer_dir')
    self.mock.remove_file.assert_called_once_with('/tmp/fuzzer_dir/fuzzer.zip')
    self.mock.chmod.assert_called_once_with('/tmp/fuzzer_dir/fuzzer_exe',
                                            setup._EXECUTABLE_PERMISSIONS)

  def test_fuzzer_not_found(self):
    """Test when the fuzzer is not found in the database."""
    self.mock_get.return_value = None
    self.assertFalse(setup.setup_local_fuzzer('nonexistent_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Fuzzer nonexistent_fuzzer not found.')

  def test_launcher_script_unsupported(self):
    """Test that fuzzers with launcher scripts are not supported."""
    self.fuzzer.launcher_script = 'launcher.sh'
    self.assertFalse(setup.setup_local_fuzzer('launcher_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Fuzzers with launch script not supported yet.')

  def test_remove_directory_fails(self):
    """Test failure when clearing the fuzzer directory."""
    self.mock.remove_directory.return_value = False
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Failed to clear fuzzer directory: /tmp/fuzzer_dir')

  def test_remove_directory_exception(self):
    """Test exception when clearing the fuzzer directory."""
    self.mock.remove_directory.side_effect = Exception('mock remove error')
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Error clearing fuzzer directory /tmp/fuzzer_dir: mock remove error')

  def test_download_archive_fails(self):
    """Test failure when downloading the fuzzer archive."""
    self.mock.read_blob_to_disk.return_value = False
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Failed to download fuzzer archive from blobstore: some_key')

  def test_unpack_archive_fails_archiveerror(self):
    """Test failure when unpacking the fuzzer archive with ArchiveError."""
    self.mock.open.side_effect = archive.ArchiveError('mock unpack error')
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Failed to unpack fuzzer archive fuzzer.zip: mock unpack error')

  def test_unpack_archive_fails_exception(self):
    """Test failure when unpacking with a generic exception."""
    self.mock.open.side_effect = Exception('mock generic error')
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Unexpected error unpacking fuzzer archive fuzzer.zip: mock generic error'
    )

  def test_executable_not_found(self):
    """Test when the executable is not found after unpacking."""
    self.mock.exists.side_effect = [True, False]  # archive, executable
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Fuzzer executable fuzzer_exe not found in archive. Check fuzzer configuration.'
    )

  def test_chmod_fails(self):
    """Test failure when setting permissions on the executable."""
    self.mock.exists.side_effect = [True, True]
    self.mock.chmod.side_effect = OSError('mock chmod error')
    self.assertFalse(setup.setup_local_fuzzer('external_fuzzer'))
    self.mock_logs['error'].assert_called_with(
        'Failed to set permissions on fuzzer executable /tmp/fuzzer_dir/fuzzer_exe: mock chmod error'
    )


class SetupLocalTestcaseTest(unittest.TestCase):
  """Tests for the setup_local_testcase function."""

  def setUp(self):
    super().setUp()
    self.addCleanup(unittest.mock.patch.stopall)
    self.mock_logs = unittest.mock.patch.multiple(
        'local.butler.reproduce.logs',
        error=unittest.mock.DEFAULT,
        info=unittest.mock.DEFAULT,
        warning=unittest.mock.DEFAULT).start()

    helpers.patch(self, [
        'clusterfuzz._internal.system.shell.clear_testcase_directories',
        'clusterfuzz._internal.bot.tasks.setup._get_testcase_file_and_path',
        'clusterfuzz._internal.google_cloud_utils.blobs.read_blob_to_disk',
        'clusterfuzz._internal.bot.tasks.setup.prepare_environment_for_testcase'
    ])

    self.testcase = data_types.Testcase(
        fuzzed_keys='testcase_key', minimized_keys=None)

  def test_success_fuzzed_keys(self):
    """Test successful local setup of a testcase."""
    self.mock._get_testcase_file_and_path.return_value = (unittest.mock.ANY,
                                                          '/tmp/testcase')
    self.mock.read_blob_to_disk.return_value = True

    path = setup.setup_local_testcase(self.testcase)
    self.assertEqual(path, '/tmp/testcase')
    self.mock.clear_testcase_directories.assert_called_once()
    self.mock.read_blob_to_disk.assert_called_once_with('testcase_key',
                                                        '/tmp/testcase')
    self.mock.prepare_environment_for_testcase.assert_called_once_with(
        self.testcase)

  def test_success_minimized_keys(self):
    """Test successful local setup of a testcase with minimized keys."""
    self.testcase.minimized_keys = 'minimized_key'
    self.mock._get_testcase_file_and_path.return_value = (unittest.mock.ANY,
                                                          '/tmp/testcase')
    self.mock.read_blob_to_disk.return_value = True

    path = setup.setup_local_testcase(self.testcase)
    self.assertEqual(path, '/tmp/testcase')
    self.mock.clear_testcase_directories.assert_called_once()
    self.mock.read_blob_to_disk.assert_called_once_with('minimized_key',
                                                        '/tmp/testcase')
    self.mock.prepare_environment_for_testcase.assert_called_once_with(
        self.testcase)

  def test_clear_directories_fails(self):
    """Test handling an exception from clear_testcase_directories."""
    self.mock.clear_testcase_directories.side_effect = Exception(
        'mock clear error')
    path = setup.setup_local_testcase(self.testcase)
    self.assertIsNone(path)
    self.mock_logs['error'].assert_called_with(
        'Error clearing testcase directories: mock clear error')

  def test_download_fails_fuzzed_keys(self):
    """Test handling a download failure from read_blob_to_disk."""
    self.mock._get_testcase_file_and_path.return_value = (unittest.mock.ANY,
                                                          '/tmp/testcase')
    self.mock.read_blob_to_disk.return_value = False
    path = setup.setup_local_testcase(self.testcase)
    self.assertIsNone(path)
    self.mock_logs['error'].assert_called_with(
        'Failed to download testcase from blobstore: testcase_key')

  def test_download_fails_minimized_keys(self):
    """Test handling a download failure from read_blob_to_disk with minimized keys."""
    self.testcase.minimized_keys = 'minimized_key'
    self.mock._get_testcase_file_and_path.return_value = (unittest.mock.ANY,
                                                          '/tmp/testcase')
    self.mock.read_blob_to_disk.return_value = False
    path = setup.setup_local_testcase(self.testcase)
    self.assertIsNone(path)
    self.mock_logs['error'].assert_called_with(
        'Failed to download testcase from blobstore: minimized_key')

  def test_prepare_env_fails(self):
    """Test handling an exception from prepare_environment_for_testcase."""
    self.mock._get_testcase_file_and_path.return_value = (unittest.mock.ANY,
                                                          '/tmp/testcase')
    self.mock.read_blob_to_disk.return_value = True
    self.mock.prepare_environment_for_testcase.side_effect = Exception(
        'mock prepare error')
    path = setup.setup_local_testcase(self.testcase)
    self.assertIsNone(path)
    self.mock_logs['error'].assert_called_with(
        'Error setting up testcase locally: mock prepare error')


class SetupMemoryToolsEnvironmentTest(unittest.TestCase):
  """Tests for _setup_memory_tools_environment."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.metrics.logs.error',
        'clusterfuzz._internal.system.environment.platform',
        'clusterfuzz._internal.system.environment.'
        'reset_current_memory_tool_options',
    ])
    self.mock.platform.return_value = 'LINUX'
    self.testcase = data_types.Testcase()

  def test_no_env(self):
    """Test that the default options are used without env metadata."""
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.mock.reset_current_memory_tool_options.assert_called_once()

  def test_memory_tool_options(self):
    """Test that memory tool options are set or removed."""
    os.environ['UBSAN_OPTIONS'] = 'halt_on_error=1'
    self.testcase.set_metadata(
        'env', {
            'ASAN_OPTIONS': {
                'redzone': 64,
                'symbolize': 1
            },
            'UBSAN_OPTIONS': {},
        },
        update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertEqual('redzone=64:symbolize=1', os.environ['ASAN_OPTIONS'])
    self.assertNotIn('UBSAN_OPTIONS', os.environ)
    self.mock.error.assert_not_called()
    self.mock.reset_current_memory_tool_options.assert_not_called()

  def test_unexpected_variables(self):
    """Test that variables other than memory tool options are neither set nor
    removed."""
    os.environ['CF_TRIAGE_MARKER'] = 'marker=1'
    self.testcase.set_metadata(
        'env', {
            'CF_TRIAGE_MARKER': {},
            'CF_TRIAGE_MARKER_2': {
                'marker': 1
            },
            'ASAN_OPTIONS': {
                'redzone': 64
            },
        },
        update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertEqual('marker=1', os.environ['CF_TRIAGE_MARKER'])
    self.assertNotIn('CF_TRIAGE_MARKER_2', os.environ)
    self.assertEqual('redzone=64', os.environ['ASAN_OPTIONS'])
    self.assertEqual(2, self.mock.error.call_count)
    self.mock.reset_current_memory_tool_options.assert_not_called()

  def test_only_unexpected_variables(self):
    """Test that the default options are used if the env metadata only has
    unexpected variables."""
    self.testcase.redzone = 64
    self.testcase.disable_ubsan = True
    self.testcase.set_metadata(
        'env', {'CF_TRIAGE_MARKER': {
            'marker': 1
        }}, update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('CF_TRIAGE_MARKER', os.environ)
    self.mock.reset_current_memory_tool_options.assert_called_once_with(
        redzone_size=64, disable_ubsan=True)

  def test_env_not_a_dict(self):
    """Test that env metadata that is not a dict is ignored without raising,
    and that the default options are used."""
    for env in ('ASAN_OPTIONS=redzone=64', ['ASAN_OPTIONS'], 1):
      with self.subTest(env=env):
        self.mock.reset_current_memory_tool_options.reset_mock()
        self.testcase.set_metadata('env', env, update_testcase=False)
        setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
        self.assertNotIn('ASAN_OPTIONS', os.environ)
        self.mock.reset_current_memory_tool_options.assert_called_once()

  def test_options_not_a_dict(self):
    """Test that options that are not a dict neither set nor remove the
    variable, and that the default options are used."""
    os.environ['UBSAN_OPTIONS'] = 'halt_on_error=1'
    self.testcase.set_metadata(
        'env', {
            'ASAN_OPTIONS': 'redzone=64',
            'UBSAN_OPTIONS': None,
            'MSAN_OPTIONS': ['x'],
        },
        update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)
    self.assertNotIn('MSAN_OPTIONS', os.environ)
    self.assertEqual('halt_on_error=1', os.environ['UBSAN_OPTIONS'])
    self.assertEqual(3, self.mock.error.call_count)
    self.mock.reset_current_memory_tool_options.assert_called_once()

  def test_options_cannot_be_set(self):
    """Test that options that cannot be set in the environment are ignored
    without raising, and that the default options are used."""
    self.testcase.set_metadata(
        'env', {'ASAN_OPTIONS': {
            'a': 'b\x00c'
        }}, update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)
    self.mock.error.assert_called_once()
    self.mock.reset_current_memory_tool_options.assert_called_once()

  def test_options_cannot_be_set_with_valid_options(self):
    """Test that options that cannot be set are ignored while valid options for
    another variable are applied, without using the default options."""
    self.testcase.set_metadata(
        'env', {
            'ASAN_OPTIONS': {
                'a': 'b\x00c'
            },
            'UBSAN_OPTIONS': {
                'halt_on_error': 1
            },
        },
        update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)
    self.assertEqual('halt_on_error=1', os.environ['UBSAN_OPTIONS'])
    self.mock.error.assert_called_once()
    self.mock.reset_current_memory_tool_options.assert_not_called()

  def test_empty_options(self):
    """Test that empty options remove the variable without using the default
    options."""
    os.environ['ASAN_OPTIONS'] = 'redzone=64'
    self.testcase.set_metadata(
        'env', {'ASAN_OPTIONS': {}}, update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)
    self.mock.error.assert_not_called()
    self.mock.reset_current_memory_tool_options.assert_not_called()

  def test_windows_pins_required_asan_options(self):
    """Test that Windows fills in missing handle_sigill=1 and symbolize=0 when
    loading stored ASAN_OPTIONS on an ASan job while preserving explicit
    overrides."""
    cases = [
        ({}, 'handle_sigill=1:symbolize=0'),
        ({
            'redzone': 64
        }, 'handle_sigill=1:redzone=64:symbolize=0'),
        ({
            'redzone': 64,
            'symbolize': 1
        }, 'handle_sigill=1:redzone=64:symbolize=1'),
        ({
            'redzone': 64,
            'symbolize': 1,
            'handle_sigill': 0
        }, 'handle_sigill=0:redzone=64:symbolize=1'),
    ]
    self.mock.platform.return_value = 'WINDOWS'
    environment.set_value('JOB_NAME', 'libfuzzer_chrome_asan')
    for stored_options, expected in cases:
      with self.subTest(stored_options=stored_options):
        os.environ.pop('ASAN_OPTIONS', None)
        self.testcase.set_metadata(
            'env', {'ASAN_OPTIONS': stored_options}, update_testcase=False)
        setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
        self.assertEqual(expected, os.environ['ASAN_OPTIONS'])
        self.mock.error.assert_not_called()
        self.mock.reset_current_memory_tool_options.assert_not_called()

  def test_windows_pins_asan_options_when_missing_from_env(self):
    """Test that Windows fills in missing required ASAN_OPTIONS when env
    metadata omits ASAN_OPTIONS on an ASan job, without affecting non-ASan
    jobs."""
    self.mock.platform.return_value = 'WINDOWS'
    environment.set_value('JOB_NAME', 'libfuzzer_chrome_asan')
    self.testcase.set_metadata(
        'env', {'UBSAN_OPTIONS': {
            'halt_on_error': 1
        }}, update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertEqual('halt_on_error=1', os.environ['UBSAN_OPTIONS'])
    self.assertEqual('handle_sigill=1:symbolize=0', os.environ['ASAN_OPTIONS'])

    os.environ['ASAN_OPTIONS'] = 'symbolize=1'
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertEqual('handle_sigill=1:symbolize=1', os.environ['ASAN_OPTIONS'])

    os.environ.pop('ASAN_OPTIONS', None)
    environment.set_value('JOB_NAME', 'windows_ubsan_chrome')
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)

    # A non-ASan Windows job (e.g. a UBSan variant task) replaying an ASan
    # testcase with empty stored ASAN_OPTIONS should unset ASAN_OPTIONS.
    os.environ['ASAN_OPTIONS'] = 'redzone=64'
    self.testcase.set_metadata(
        'env', {'ASAN_OPTIONS': {}}, update_testcase=False)
    setup._setup_memory_tools_environment(self.testcase)  # pylint: disable=protected-access
    self.assertNotIn('ASAN_OPTIONS', os.environ)


@test_utils.with_cloud_emulators('datastore')
class SetupLeakBlacklistTest(unittest.TestCase):
  """Tests project-scoped LSan blacklist handling in setup."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.setup.get_signed_testcase_download_url',
        'clusterfuzz._internal.bot.tasks.setup.prepare_environment_for_testcase',
        'clusterfuzz._internal.bot.tasks.setup.set_default_app_args',
        'clusterfuzz._internal.bot.tasks.setup.unpack_testcase',
        'clusterfuzz._internal.fuzzing.leak_blacklist.copy_global_to_local_blacklist',
        'clusterfuzz._internal.fuzzing.leak_blacklist.create_empty_local_blacklist',
        'clusterfuzz._internal.fuzzing.leak_blacklist.get_global_blacklisted_functions',
        'clusterfuzz._internal.system.shell.clear_testcase_directories',
    ])
    self.mock.get_signed_testcase_download_url.return_value = 'https://signed'
    self.mock.unpack_testcase.return_value = (['input'], '/tmp/input')
    self.mock.get_global_blacklisted_functions.return_value = ['proj_a_leak']
    os.environ['LSAN'] = 'True'

    self.testcase = test_utils.create_generic_testcase()
    self.testcase.project_name = 'project-a'
    self.testcase.fuzzer_name = ''
    self.testcase.put()

  def test_preprocess_scopes_blacklist_by_project(self):
    """Test preprocess fetches blacklisted functions scoped to project_name."""
    uworker_env = {'JOB_NAME': 'libfuzzer_asan_a', 'TASK_NAME': 'minimize'}
    setup_input = setup.preprocess_setup_testcase(
        self.testcase, uworker_env, with_deps=False)
    self.mock.get_global_blacklisted_functions.assert_called_once_with(
        'project-a')
    self.assertEqual(
        list(setup_input.global_blacklisted_functions), ['proj_a_leak'])

  def test_preprocess_skips_blacklist_for_analyze_task(self):
    """Test analyze tasks do not receive project leak blacklists."""
    uworker_env = {'JOB_NAME': 'libfuzzer_asan_a', 'TASK_NAME': 'analyze'}
    setup_input = setup.preprocess_setup_testcase(
        self.testcase, uworker_env, with_deps=False)
    self.mock.get_global_blacklisted_functions.assert_not_called()
    self.assertEqual(list(setup_input.global_blacklisted_functions), [])

  def test_setup_testcase_clears_local_blacklist_when_empty(self):
    """Test empty global blacklist clears stale local lsan_suppressions.txt."""
    setup_input = uworker_msg_pb2.SetupInput(
        testcase_download_url='https://signed')
    setup.setup_testcase(self.testcase, 'libfuzzer_asan_a', setup_input)
    self.mock.copy_global_to_local_blacklist.assert_not_called()
    self.mock.create_empty_local_blacklist.assert_called_once_with()


class UnpackTestcaseFlagsFilteringTest(unittest.TestCase):
  """Tests that unpack_testcase skips sibling flags-<suffix> archive members."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.bot.tasks.setup.download_testcase',
        'clusterfuzz._internal.metrics.logs.warning',
        'clusterfuzz._internal.metrics.logs.error',
    ])
    self.temp_dir = tempfile.mkdtemp(prefix='unpack-flags-test-')
    self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)
    self.fuzz_inputs = os.path.join(self.temp_dir, 'fuzz-inputs')
    os.makedirs(self.fuzz_inputs)
    os.environ['FUZZ_INPUTS'] = self.fuzz_inputs
    os.environ['ROOT_DIR'] = self.temp_dir
    os.environ['TASK_NAME'] = 'fuzz'

  def _make_testcase(self, absolute_path, archive_filename):
    testcase = data_types.Testcase(
        fuzzed_keys='blob-key',
        archive_state=data_types.ArchiveStatus.FUZZED,
        archive_filename=archive_filename,
        absolute_path=absolute_path)
    return testcase

  def _install_archive_download(self, archive_bytes):

    def _download(unused_url, dst):
      with open(dst, 'wb') as f:
        f.write(archive_bytes)
      return True

    self.mock.download_testcase.side_effect = _download

  def _make_zip_bytes(self, entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
      for name, content in entries:
        zf.writestr(name, content)
    return buf.getvalue()

  def test_skips_matching_flags_file_in_zip(self):
    """Tests that flags-x is skipped while fuzz-x and other files unpack."""
    archive_bytes = self._make_zip_bytes([
        ('fuzz-x', b'A'),
        ('flags-x', b'; id > /tmp/pwned #'),
        ('helper.js', b'1;'),
    ])
    self._install_archive_download(archive_bytes)
    testcase = self._make_testcase('fuzz-x', 'payload.zip')

    file_list, testcase_path = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(os.path.join(self.fuzz_inputs, 'fuzz-x'), testcase_path)
    self.assertEqual(['fuzz-x', 'helper.js'], file_list)
    self.assertTrue(os.path.exists(os.path.join(self.fuzz_inputs, 'fuzz-x')))
    self.assertTrue(os.path.exists(os.path.join(self.fuzz_inputs, 'helper.js')))
    self.assertFalse(os.path.lexists(os.path.join(self.fuzz_inputs, 'flags-x')))
    self.assertEqual(
        '', testcase_manager.get_additional_command_line_flags(testcase_path))

  def test_skips_case_and_subdir_flags_variants(self):
    """Tests that case and trailing-dot/space variants are skipped."""
    archive_bytes = self._make_zip_bytes([
        ('sub/fuzz-x', b'A'),
        ('sub/FLAGS-X', b'--bad'),
        ('sub/flags-x.', b'--bad2'),
    ])
    self._install_archive_download(archive_bytes)
    testcase = self._make_testcase('sub/fuzz-x', 'payload.zip')

    file_list, _ = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(['sub/fuzz-x'], file_list)
    self.assertTrue(
        os.path.exists(os.path.join(self.fuzz_inputs, 'sub', 'fuzz-x')))
    self.assertEqual(['fuzz-x'],
                     os.listdir(os.path.join(self.fuzz_inputs, 'sub')))

  def test_archive_with_only_flags_file_extracts_nothing(self):
    """Tests that filtering out every member does not trigger extract_all."""
    archive_bytes = self._make_zip_bytes([
        ('flags-x', b'; id #'),
    ])
    self._install_archive_download(archive_bytes)
    testcase = self._make_testcase('fuzz-x', 'only_flags.zip')

    file_list, _ = setup.unpack_testcase(testcase, 'https://signed')

    self.assertIsNone(file_list)
    self.assertEqual([], os.listdir(self.fuzz_inputs))

  def test_tar_symlink_overwrite_cannot_create_flags_file(self):
    """Tests that a tar symlink targeting flags-x cannot create flags-x."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
      fuzz = tarfile.TarInfo('fuzz-x')
      fuzz.size = 1
      tf.addfile(fuzz, io.BytesIO(b'A'))

      link = tarfile.TarInfo('evil')
      link.type = tarfile.SYMTYPE
      link.linkname = 'flags-x'
      tf.addfile(link)

      payload = b'; id #'
      regular = tarfile.TarInfo('evil')
      regular.size = len(payload)
      tf.addfile(regular, io.BytesIO(payload))

      dir_link = tarfile.TarInfo('sub')
      dir_link.type = tarfile.SYMTYPE
      dir_link.linkname = '.'
      tf.addfile(dir_link)

      nested_flags = tarfile.TarInfo('sub/flags-x')
      nested_flags.size = len(payload)
      tf.addfile(nested_flags, io.BytesIO(payload))

    self._install_archive_download(buf.getvalue())
    testcase = self._make_testcase('fuzz-x', 'payload.tar')

    file_list, testcase_path = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(['fuzz-x', 'sub'], file_list)
    self.assertTrue(os.path.exists(testcase_path))
    self.assertFalse(os.path.lexists(os.path.join(self.fuzz_inputs, 'flags-x')))

  def test_preserves_unrelated_flags_files(self):
    """Tests that unrelated flags-* files are preserved."""
    archive_bytes = self._make_zip_bytes([
        ('index.html', b'<html></html>'),
        ('flags-helper.js', b'1;'),
    ])
    self._install_archive_download(archive_bytes)
    testcase = self._make_testcase('index.html', 'web.zip')

    file_list, _ = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(['index.html', 'flags-helper.js'], file_list)
    self.assertTrue(
        os.path.exists(os.path.join(self.fuzz_inputs, 'flags-helper.js')))

  def test_skips_zip_dotdot_and_windows_variants(self):
    """Tests that zip 'flags-x/..' (even read-only) and drive/ADS variants
    are skipped before extraction."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
      zf.writestr('fuzz-x', b'A')
      readonly = zipfile.ZipInfo('flags-x/..')
      readonly.create_system = 3
      readonly.external_attr = 0o100400 << 16
      zf.writestr(readonly, b'--gpu-launcher=probe')
      zf.writestr('c:flags-x', b'--gpu-launcher=probe')
      zf.writestr('flags-x::$DATA', b'--gpu-launcher=probe')
    self._install_archive_download(buf.getvalue())
    testcase = self._make_testcase('fuzz-x', 'bypass.zip')

    file_list, testcase_path = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(['fuzz-x'], file_list)
    self.assertEqual(['fuzz-x'], os.listdir(self.fuzz_inputs))
    self.assertEqual(
        '', testcase_manager.get_additional_command_line_flags(testcase_path))

  def test_remove_matching_flags_file_clears_readonly_and_fails_closed(self):
    """Tests post-unpack cleanup handles read-only files and fails closed if
    removal fails."""
    testcase_path = os.path.join(self.fuzz_inputs, 'fuzz-x')
    flags_path = os.path.join(self.fuzz_inputs, 'flags-x')
    with open(testcase_path, 'wb') as f:
      f.write(b'A')
    with open(flags_path, 'wb') as f:
      f.write(b'--bad')
    os.chmod(flags_path, 0o440)

    safe, removed = setup._remove_matching_flags_file(testcase_path)
    self.assertTrue(safe)
    self.assertTrue(removed)
    self.assertFalse(os.path.lexists(flags_path))

    # If removal raises OSError and the file remains, fail closed.
    with open(flags_path, 'wb') as f:
      f.write(b'--bad')
    with mock.patch('os.remove', side_effect=PermissionError('ro')):
      safe, removed = setup._remove_matching_flags_file(testcase_path)
    self.assertFalse(safe)
    self.assertFalse(removed)

  def test_tar_flags_directory_skipped_before_extraction(self):
    """Tests that nested flags-* directory members (including shell
    metacharacters) are skipped before extraction."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
      for name, data in [
          ('fuzz-a$(id)', b'A'),
          ('flags-a$(id)/dummy', b'B'),
      ]:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    self._install_archive_download(buf.getvalue())
    testcase = self._make_testcase('fuzz-a$(id)', 'flags_dir.tar')

    file_list, _ = setup.unpack_testcase(testcase, 'https://signed')

    self.assertEqual(['fuzz-a$(id)'], file_list)
    self.assertFalse(
        os.path.lexists(os.path.join(self.fuzz_inputs, 'flags-a$(id)')))

  def test_remove_matching_flags_dir_no_shell_and_handles_readonly(self):
    """Tests post-unpack directory removal uses shutil.rmtree (no os.system /
    shell) and clears read-only/000 permissions safely."""
    suffix = 'a$(touch SHELL_RAN)'
    testcase_path = os.path.join(self.fuzz_inputs, f'fuzz-{suffix}')
    flags_dir = os.path.join(self.fuzz_inputs, f'flags-{suffix}')
    nested_dir = os.path.join(flags_dir, 'nested')
    nested_file = os.path.join(nested_dir, 'dummy')
    with open(testcase_path, 'wb') as f:
      f.write(b'A')
    os.makedirs(nested_dir)
    with open(nested_file, 'wb') as f:
      f.write(b'B')
    os.chmod(nested_file, 0o400)
    os.chmod(nested_dir, 0o000)
    os.chmod(flags_dir, 0o500)

    with mock.patch('os.system') as mock_os_system:
      with mock.patch('clusterfuzz._internal.system.shell.remove_directory'
                     ) as mock_shell_rm:
        safe, removed = setup._remove_matching_flags_file(
            testcase_path, input_directory=self.fuzz_inputs)

    self.assertTrue(safe)
    self.assertTrue(removed)
    self.assertFalse(os.path.lexists(flags_dir))
    mock_os_system.assert_not_called()
    mock_shell_rm.assert_not_called()

  def test_tar_symlink_parent_dir_cannot_delete_outside_flags(self):
    """Tests that a tar symlink parent_dir cannot delete flags-* outside
    input_directory."""
    outside_dir = tempfile.mkdtemp(prefix='outside-victim-')
    self.addCleanup(shutil.rmtree, outside_dir, ignore_errors=True)
    outside_flags_dir = os.path.join(outside_dir, 'flags-dir')
    os.makedirs(outside_flags_dir)
    precious = os.path.join(outside_flags_dir, 'precious')
    with open(precious, 'wb') as f:
      f.write(b'keep')

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
      sym = tarfile.TarInfo('sub')
      sym.type = tarfile.SYMTYPE
      sym.linkname = outside_dir
      tf.addfile(sym)
      fuzz = tarfile.TarInfo('sub/fuzz-dir')
      fuzz.size = 1
      tf.addfile(fuzz, io.BytesIO(b'A'))
    self._install_archive_download(buf.getvalue())
    testcase = self._make_testcase('sub/fuzz-dir', 'escape.tar')

    file_list, _ = setup.unpack_testcase(testcase, 'https://signed')

    self.assertIsNone(file_list)
    self.assertTrue(os.path.exists(precious))

  def test_rmtree_onerror_non_unlink_func_fails_closed(self):
    """Tests _handle_rmtree_error handles os.open without raising TypeError."""
    testcase_path = os.path.join(self.fuzz_inputs, 'fuzz-x')
    flags_dir = os.path.join(self.fuzz_inputs, 'flags-x')
    with open(testcase_path, 'wb') as f:
      f.write(b'A')
    os.makedirs(flags_dir)

    def _fake_rmtree(path, onerror=None):
      onerror(os.open, path, (PermissionError, PermissionError('denied'), None))

    with mock.patch('shutil.rmtree', side_effect=_fake_rmtree):
      safe, removed = setup._remove_matching_flags_file(
          testcase_path, input_directory=self.fuzz_inputs)

    self.assertFalse(safe)
    self.assertFalse(removed)

  def test_readonly_parent_dir_0400_still_removes_flags_file(self):
    """Tests that a 0o400 parent dir does not make _remove_matching_flags_file
    fail open via os.path.lexists."""
    sub_dir = os.path.join(self.fuzz_inputs, 'sub')
    os.makedirs(sub_dir)
    testcase_path = os.path.join(sub_dir, 'fuzz-x')
    flags_path = os.path.join(sub_dir, 'flags-x')
    with open(testcase_path, 'wb') as f:
      f.write(b'A')
    with open(flags_path, 'wb') as f:
      f.write(b'--bad')
    os.chmod(sub_dir, 0o400)
    self.addCleanup(lambda: os.chmod(sub_dir, 0o700))

    safe, removed = setup._remove_matching_flags_file(
        testcase_path, input_directory=self.fuzz_inputs)

    self.assertTrue(safe)
    self.assertTrue(removed)
    self.assertFalse(os.path.lexists(flags_path))

  def test_out_of_input_dir_testcase_path_does_not_fail_or_delete(self):
    """Tests legacy paths outside FUZZ_INPUTS (e.g. data bundles or
    FUZZ_INPUTS_DISK) are not broken and never touched by cleanup."""
    other_dir = tempfile.mkdtemp(prefix='other-bundle-')
    self.addCleanup(shutil.rmtree, other_dir, ignore_errors=True)
    testcase_path = os.path.join(other_dir, 'fuzz-1.html')
    flags_path = os.path.join(other_dir, 'flags-1.html')
    with open(flags_path, 'wb') as f:
      f.write(b'untouched')

    safe, removed = setup._remove_matching_flags_file(
        testcase_path, input_directory=self.fuzz_inputs)

    self.assertTrue(safe)
    self.assertFalse(removed)
    self.assertTrue(os.path.exists(flags_path))


class ArchiveTestcaseAndDependenciesSecurityTest(unittest.TestCase):
  """Tests archive-time symlink and containment checks."""

  SECRET = b'HOST-SECRET-DO-NOT-UPLOAD'

  def setUp(self):
    helpers.patch_environ(self)
    self.base_dir = tempfile.mkdtemp(prefix='cf-archive-sec-')
    self.root_dir = os.path.join(self.base_dir, 'clusterfuzz')
    self.input_dir = os.path.join(self.root_dir, 'bot', 'inputs')
    self.fuzz_inputs = os.path.join(self.input_dir, 'fuzzer-testcases')
    self.data_bundles = os.path.join(self.input_dir, 'data-bundles')
    os.makedirs(self.fuzz_inputs)
    os.makedirs(self.data_bundles)

    self.secret_path = os.path.join(self.base_dir, 'access_tokens.db')
    with open(self.secret_path, 'wb') as f:
      f.write(self.SECRET)

    os.environ['ROOT_DIR'] = self.root_dir
    os.environ['INPUT_DIR'] = self.input_dir
    os.environ['FUZZ_INPUTS'] = self.fuzz_inputs
    os.environ['DATA_BUNDLES_DIR'] = self.data_bundles

  def tearDown(self):
    shutil.rmtree(self.base_dir, ignore_errors=True)

  def _archive(self, testcase_path, resource_list=None):
    """Run archive_testcase_and_dependencies_in_gcs and capture uploads."""
    uploaded = []

    def fake_upload(data, url):
      del url
      uploaded.append(data.read() if hasattr(data, 'read') else data)
      return True

    with mock.patch(
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url',
        side_effect=fake_upload):
      result = setup.archive_testcase_and_dependencies_in_gcs(
          resource_list=resource_list or [],
          testcase_path=testcase_path,
          upload_url='https://storage.googleapis.com/fake-upload')
    return result, uploaded

  def test_valid_testcase_archived(self):
    """Regular file inside FUZZ_INPUTS uploads cleanly."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    crash_path = os.path.join(self.fuzz_inputs, 'crash-1234')
    with open(crash_path, 'wb') as f:
      f.write(b'REAL-CRASH')

    (archived, abs_path, zip_name), uploaded = self._archive(crash_path)
    self.assertFalse(archived)
    self.assertEqual(abs_path, crash_path)
    self.assertIsNone(zip_name)
    self.assertEqual(uploaded, [b'REAL-CRASH'])

  def test_symlink_swapped_testcase_rejected(self):
    """Multi-round TOCTOU symlink swap of crash-* is rejected at archive time."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    crash_path = os.path.join(self.fuzz_inputs, 'crash-1234')
    os.symlink(self.secret_path, crash_path)

    result, uploaded = self._archive(crash_path)
    self.assertEqual(result, (None, None, None))
    self.assertEqual(uploaded, [])

  def test_symlinked_subdir_escaping_fuzz_inputs_rejected(self):
    """Testcase inside a symlinked subdir escaping FUZZ_INPUTS is rejected."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    escape_dir = os.path.join(self.fuzz_inputs, 'sub')
    os.symlink(self.base_dir, escape_dir)
    escape_path = os.path.join(escape_dir, 'access_tokens.db')

    result, uploaded = self._archive(escape_path)
    self.assertEqual(result, (None, None, None))
    self.assertEqual(uploaded, [])

  def test_engine_job_skips_blackbox_symlink_dependencies(self):
    """Engine jobs never archive cfdependency-* or fuzz-extension-* symlinks."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    crash_path = os.path.join(self.fuzz_inputs, 'crash-fuzz-extension-1')
    with open(crash_path, 'wb') as f:
      f.write(b'cfdependency-1 cfdependency-2')
    os.symlink(self.secret_path, os.path.join(self.fuzz_inputs,
                                              'cfdependency-1'))
    os.symlink(self.secret_path, os.path.join(self.fuzz_inputs,
                                              'cfdependency-2'))

    (archived, _, zip_name), uploaded = self._archive(crash_path)
    self.assertFalse(archived)
    self.assertIsNone(zip_name)
    self.assertEqual(uploaded, [b'cfdependency-1 cfdependency-2'])
    self.assertNotIn(self.SECRET, b''.join(uploaded))

  def test_blackbox_job_filters_escaping_and_symlink_dependencies(self):
    """Blackbox jobs archive safe sibling resources and drop escaping ones."""
    os.environ['JOB_NAME'] = 'linux_asan_chrome'
    tc_path = os.path.join(self.fuzz_inputs, 'fuzz-1.html')
    good_dep = os.path.join(self.fuzz_inputs, 'helper.js')
    with open(tc_path, 'wb') as f:
      f.write(b'<script src="helper.js"></script>')
    with open(good_dep, 'wb') as f:
      f.write(b'console.log(1);')
    os.symlink(self.secret_path, os.path.join(self.fuzz_inputs,
                                              'cfdependency-s'))
    with open(
        os.path.join(self.fuzz_inputs, 'resources-1.html'),
        'w',
        encoding='utf-8') as f:
      f.write('fuzz-1.html\nhelper.js\n../../../access_tokens.db\n')

    (archived, _, _), uploaded = self._archive(tc_path)
    self.assertTrue(archived)
    self.assertEqual(len(uploaded), 1)
    with zipfile.ZipFile(io.BytesIO(uploaded[0])) as zf:
      names = set(zf.namelist())
      self.assertEqual(names, {'fuzz-1.html', 'helper.js'})
      for name in names:
        self.assertNotIn(self.SECRET, zf.read(name))

  def test_blackbox_data_bundle_testcase_archived(self):
    """Blackbox testcases inside DATA_BUNDLES_DIR archive cleanly."""
    os.environ['JOB_NAME'] = 'linux_asan_chrome'
    bundle_tc = os.path.join(self.data_bundles, 'bundle', 'fuzz-1.html')
    os.makedirs(os.path.dirname(bundle_tc))
    with open(bundle_tc, 'wb') as f:
      f.write(b'<html>bundle</html>')

    (archived, abs_path, zip_name), uploaded = self._archive(bundle_tc)
    self.assertFalse(archived)
    self.assertEqual(abs_path, bundle_tc)
    self.assertIsNone(zip_name)
    self.assertEqual(uploaded, [b'<html>bundle</html>'])

  def test_engine_job_rejects_testcase_outside_fuzz_inputs(self):
    """Engine jobs reject testcases outside FUZZ_INPUTS/FUZZ_INPUTS_DISK."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    bundle_tc = os.path.join(self.data_bundles, 'crash-1234')
    with open(bundle_tc, 'wb') as f:
      f.write(b'not-in-fuzz-inputs')

    result, uploaded = self._archive(bundle_tc)
    self.assertEqual(result, (None, None, None))
    self.assertEqual(uploaded, [])

  def test_unset_allowed_dirs_fails_closed(self):
    """Refuses to archive when no allowed input directories are configured."""
    for var in ('FUZZ_INPUTS', 'FUZZ_INPUTS_DISK', 'DATA_BUNDLES_DIR',
                'FUZZ_DATA'):
      os.environ.pop(var, None)

    result, uploaded = self._archive(self.secret_path)
    self.assertEqual(result, (None, None, None))
    self.assertEqual(uploaded, [])

  def test_crash_to_proto_survives_rejected_archive(self):
    """Rejected archive marks crash invalid and does not crash to_proto."""
    os.environ['JOB_NAME'] = 'libfuzzer_asan_linux'
    crash_path = os.path.join(self.fuzz_inputs, 'crash-swapped')
    os.symlink(self.secret_path, crash_path)

    crash = fuzz_task.Crash(
        file_path=crash_path,
        crash_time=1.0,
        return_code=1,
        resource_list=[],
        gestures=[],
        unsymbolized_crash_stacktrace='ERROR: AddressSanitizer',
        arguments='',
        application_command_line='',
        fuzzing_strategies=[])
    upload_url = uworker_msg_pb2.BlobUploadUrl(
        key='blob-key-1', url='https://storage.googleapis.com/fake-upload')

    with mock.patch(
        'clusterfuzz._internal.google_cloud_utils.storage.upload_signed_url',
        return_value=True):
      crash.archive_testcase_in_blobstore(upload_url)

    self.assertFalse(crash.archived)
    self.assertEqual(crash.fuzzed_key, '')
    self.assertFalse(crash.is_valid())
    self.assertIn('Unable to store testcase in blobstore', crash.get_error())
    proto = crash.to_proto()
    self.assertFalse(proto.is_valid)
    self.assertFalse(proto.archived)
    self.assertEqual(proto.fuzzed_key, '')
