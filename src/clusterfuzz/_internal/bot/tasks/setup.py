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
"""Common helper functions for setup at the start of tasks."""

import datetime
import os
import shlex
import shutil
import stat
import time
from typing import Optional
import zipfile

from clusterfuzz._internal.base import dates
from clusterfuzz._internal.base import errors
from clusterfuzz._internal.base import tasks
from clusterfuzz._internal.base import utils
from clusterfuzz._internal.base.tasks import task_utils
from clusterfuzz._internal.bot import testcase_manager
from clusterfuzz._internal.bot.tasks.utasks import uworker_handle_errors
from clusterfuzz._internal.bot.tasks.utasks import uworker_io
from clusterfuzz._internal.build_management import revisions
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.datastore import ndb_utils
from clusterfuzz._internal.fuzzing import corpus_manager
from clusterfuzz._internal.fuzzing import leak_blacklist
from clusterfuzz._internal.google_cloud_utils import blobs
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.metrics import fuzzer_logs
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms import android
from clusterfuzz._internal.protos import uworker_msg_pb2
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import shell

_BOT_DIR = 'bot'
_DATA_BUNDLE_CACHE_COUNT = 10
_DATA_BUNDLE_SYNC_INTERVAL_IN_SECONDS = 6 * 60 * 60
_SYNC_FILENAME = '.sync'
_TESTCASE_ARCHIVE_EXTENSION = '.zip'
_EXECUTABLE_PERMISSIONS = 0o750


def _set_timeout_value_from_user_upload(testcase_id, uworker_env):
  """Get the timeout associated with this testcase."""
  metadata = data_types.TestcaseUploadMetadata.query(
      data_types.TestcaseUploadMetadata.testcase_id == int(testcase_id)).get()
  if metadata and metadata.timeout:
    uworker_env['TEST_TIMEOUT'] = str(metadata.timeout)


def set_default_app_args(job_type, uworker_env):
  """Sets default app args for the job in the uworker environment."""
  job_app_args = data_handler.get_value_from_job_definition(
      job_type, 'APP_ARGS', default='')
  uworker_env['JOB_DEFAULT_APP_ARGS'] = job_app_args


def _copy_testcase_to_device_and_setup_environment(testcase,
                                                   testcase_file_path):
  """Android specific setup steps for testcase."""
  # Copy test(s) to device.
  android.device.push_testcases_to_device()

  # The following steps need privileged job access.
  job_type_has_privileged_access = environment.get_value('PRIVILEGED_ACCESS')
  if not job_type_has_privileged_access:
    return

  # Install testcase if it is an app.
  package_name = android.app.get_package_name(testcase_file_path)
  if package_name:
    # Set the package name for later use.
    environment.set_value('PKG_NAME', package_name)

    # Install the application apk.
    android.device.install_application_if_needed(
        testcase_file_path, force_update=True)

  # Set app launch command if available from upload.
  app_launch_command = testcase.get_metadata('app_launch_command')
  if app_launch_command:
    environment.set_value('APP_LAUNCH_COMMAND', app_launch_command)

  # Set executable bit on the testcase (to allow binary executable testcases
  # to work in app launch command, e.g. shell %TESTCASE%).
  local_testcases_directory = environment.get_value('FUZZ_INPUTS')
  if (testcase_file_path and
      testcase_file_path.startswith(local_testcases_directory)):
    relative_testcase_file_path = (
        testcase_file_path[len(local_testcases_directory) + 1:])
    device_testcase_file_path = os.path.join(
        android.app.get_testcases_directory(), relative_testcase_file_path)
    android.adb.run_shell_command(['chmod', '0755', device_testcase_file_path])


def _get_application_arguments(testcase, job_type, task_name):
  """Get application arguments to use for setting up |testcase|. Use minimized
   arguments if available. For variant task, where we run a testcase against
   another job type, use both minimized arguments and application arguments
   from job."""
  testcase_args = testcase.minimized_arguments
  if not testcase_args:
    return None

  if task_name != 'variant':
    return testcase_args

  # TODO(aarya): Use %TESTCASE% explicitly since it will not exist with new
  # engine impl libFuzzer testcases and AFL's launcher.py requires it as the
  # first argument. Remove once AFL is migrated to the new engine impl.
  if environment.is_afl_job(job_type):
    return '%TESTCASE%'

  job_args = data_handler.get_value_from_job_definition(
      job_type, 'APP_ARGS', default='')
  job_args_list = shlex.split(job_args)
  testcase_args_list = shlex.split(testcase_args)
  testcase_args_filtered_list = [
      arg for arg in testcase_args_list if arg not in job_args_list
  ]

  app_args = ' '.join(testcase_args_filtered_list)
  if job_args:
    if app_args:
      app_args += ' '
    app_args += job_args

  return app_args


def _setup_memory_tools_environment(testcase):
  """Sets up the environment for the memory tools used.

  The testcase env metadata is derived from the output of an untrusted worker.
  Only memory tool options are applied from it, where empty options remove the
  variable. It must never set or remove any other environment variable. If
  nothing in it can be applied, the default options are used."""
  env = testcase.get_metadata('env') or {}
  if not isinstance(env, dict):
    logs.error('Ignoring testcase env metadata that is not a dict.')
    env = {}

  job_name = environment.get_value('JOB_NAME') or testcase.job_type
  is_windows_asan_job = (
      environment.platform() == 'WINDOWS' and bool(job_name) and
      environment.get_memory_tool_name(job_name) == 'ASAN')
  options_applied = False
  asan_options_applied = False
  for options_name, options_value in env.items():
    if not environment.is_memory_tool_options_variable(options_name):
      logs.error('Ignoring unexpected variable in testcase env metadata: '
                 f'{options_name!r}.')
      continue

    if not isinstance(options_value, dict):
      logs.error(f'Ignoring {options_name} in testcase env metadata: the '
                 'options are not a dict.')
      continue

    if is_windows_asan_job and options_name == 'ASAN_OPTIONS':
      # Fill in missing required Windows ASan options for existing testcases
      # whose stored env metadata previously stripped them during minimization,
      # while preserving any explicit overrides (e.g. ADDITIONAL_ASAN_OPTIONS).
      options_value = {
          **environment.REQUIRED_WINDOWS_ASAN_OPTIONS,
          **options_value,
      }

    if not options_value:
      environment.remove_key(options_name)
      options_applied = True
      continue

    try:
      environment.set_memory_tool_options(options_name, options_value)
    except ValueError:
      logs.error(f'Ignoring {options_name} in testcase env metadata: the '
                 'options cannot be set in the environment.')
      continue

    options_applied = True
    if options_name == 'ASAN_OPTIONS':
      asan_options_applied = True

  if not options_applied:
    environment.reset_current_memory_tool_options(
        redzone_size=testcase.redzone, disable_ubsan=testcase.disable_ubsan)
  elif is_windows_asan_job and not asan_options_applied:
    asan_options = {
        **environment.REQUIRED_WINDOWS_ASAN_OPTIONS,
        **environment.get_memory_tool_options('ASAN_OPTIONS', {}),
    }
    environment.set_memory_tool_options('ASAN_OPTIONS', asan_options)


def prepare_environment_for_testcase(testcase):
  """Set various environment variables based on the test case."""
  _setup_memory_tools_environment(testcase)

  # Setup environment variable for windows size and location properties.
  # Explicit override to avoid using the default one from job definition since
  # that contains unsubsituted vars like $WIDTH, etc.
  environment.set_value('WINDOW_ARG', testcase.window_argument)

  # Adjust timeout based on the stored multiplier (if available).
  if testcase.timeout_multiplier:
    test_timeout = environment.get_value('TEST_TIMEOUT')
    environment.set_value('TEST_TIMEOUT',
                          int(test_timeout * testcase.timeout_multiplier))

  # Add FUZZ_TARGET to environment if this is a fuzz target testcase.
  fuzz_target = testcase.get_metadata('fuzzer_binary_name')
  if fuzz_target:
    environment.set_value('FUZZ_TARGET', fuzz_target)


def handle_setup_testcase_error(uworker_output: uworker_msg_pb2.Output):  # pylint: disable=no-member
  """Error handler for setup_testcase that is called by uworker_postprocess."""
  # Get the testcase again because it is too hard to set the testcase for
  # partially migrated tasks.
  # TODO(metzman): Experiment with making this unnecessary.
  # First update comment.
  testcase = data_handler.get_testcase_by_id(
      uworker_output.uworker_input.testcase_id)
  data_handler.update_testcase_comment(testcase, data_types.TaskState.ERROR,
                                       uworker_output.error_message)

  # Then reschedule the task.
  command = task_utils.get_command_from_module(
      uworker_output.uworker_input.module_name)

  testcase_fail_wait = environment.get_value('FAIL_WAIT')
  job_type = (
      uworker_output.uworker_input.uworker_env.get('ORIGINAL_JOB_NAME') or
      uworker_output.uworker_input.job_type)
  tasks.add_task(
      command,
      uworker_output.uworker_input.testcase_id,
      job_type,
      wait_time=testcase_fail_wait)


ERROR_HANDLER = uworker_handle_errors.CompositeErrorHandler({
    uworker_msg_pb2.ErrorType.TESTCASE_SETUP: handle_setup_testcase_error,  # pylint: disable=no-member
})


def preprocess_setup_testcase(testcase,
                              uworker_env,
                              fuzzer_override=None,
                              with_deps=True):
  """Preprocessing for setup_testcase function."""
  fuzzer_name = fuzzer_override or testcase.fuzzer_name
  testcase_id = testcase.key.id()
  if fuzzer_name and not with_deps:
    logs.info(f'Skipping fuzzer preprocess: {fuzzer_name}.')
  if fuzzer_name and with_deps:
    # This branch is taken when we assume fuzzer needs to be set up for a
    # testcase to be executed (i.e. when a testcase was found by a fuzzer).
    # It's not the case for testcases uploaded by users.
    try:
      setup_input = preprocess_update_fuzzer_and_data_bundles(fuzzer_name)
    except errors.InvalidFuzzerError:
      # Close testcase and don't recreate tasks if this fuzzer is invalid.
      logs.error('Closed testcase %d with invalid fuzzer %s.' % (testcase_id,
                                                                 fuzzer_name))
      error_message = f'Fuzzer {fuzzer_name} no longer exists.'
      # First update comment.
      testcase = data_handler.get_testcase_by_id(testcase_id)
      data_handler.update_testcase_comment(testcase, data_types.TaskState.ERROR,
                                           error_message)
      testcase.open = False
      testcase.fixed = 'NA'
      testcase.set_metadata('fuzzer_was_deleted', True)
      testcase.put()
      raise
  else:
    setup_input = uworker_msg_pb2.SetupInput()  # pylint: disable=no-member
  setup_input.testcase_download_url = get_signed_testcase_download_url(testcase)
  if (environment.get_value('LSAN') and
      uworker_env.get('TASK_NAME') != 'analyze'):
    project_name = (
        testcase.project_name or
        data_handler.get_project_name(uworker_env['JOB_NAME']))
    setup_input.global_blacklisted_functions.extend(
        leak_blacklist.get_global_blacklisted_functions(project_name))
  if testcase.uploader_email:
    _set_timeout_value_from_user_upload(testcase_id, uworker_env)

  set_default_app_args(uworker_env['JOB_NAME'], uworker_env)

  # Override APP_ARGS with minimized arguments (if available). Don't do this
  # for variant task since other job types can have its own set of required
  # arguments, so use the full set of arguments of that job.
  app_args = _get_application_arguments(testcase, uworker_env['JOB_NAME'],
                                        uworker_env['TASK_NAME'])
  if app_args:
    environment.set_value('APP_ARGS', app_args, uworker_env)
  return setup_input


def setup_testcase(testcase: data_types.Testcase, job_type: str,
                   setup_input: uworker_msg_pb2.SetupInput):  # pylint: disable=no-member
  """Sets up the testcase and needed dependencies like fuzzer, data bundle,
  etc."""
  testcase_id = testcase.key.id()
  # Prepare an error result to return in case of error.
  # Only include uworker_input for callers that aren't deserializing the output
  # and thus, uworker_io is not adding the input to.
  # TODO(metzman): Remove the input when the consolidation is complete.
  uworker_error_input = uworker_msg_pb2.Input(  # pylint: disable=no-member
      testcase_id=str(testcase_id),
      job_type=job_type)
  uworker_error_output = uworker_msg_pb2.Output(  # pylint: disable=no-member
      uworker_input=uworker_error_input,
      error_type=uworker_msg_pb2.ErrorType.TESTCASE_SETUP)  # pylint: disable=no-member

  testcase_setup_error_result = (None, None, uworker_error_output)

  # Clear testcase directories.
  shell.clear_testcase_directories()

  # Update the fuzzer if necessary in order to get the updated data bundle.
  if setup_input.fuzzer_name:
    update_successful = update_fuzzer_and_data_bundles(setup_input)
    if not update_successful:
      error_message = f'Unable to setup fuzzer {setup_input.fuzzer_name}'
      uworker_error_output.error_message = error_message
      return testcase_setup_error_result

  # Extract the testcase and any of its resources to the input directory.
  file_list, testcase_file_path = unpack_testcase(
      testcase, setup_input.testcase_download_url)
  if not file_list:
    error_message = f'Unable to setup testcase {testcase_file_path}'
    uworker_error_output.error_message = error_message
    return testcase_setup_error_result

  # For Android/Fuchsia, we need to sync our local testcases directory with the
  # one on the device.
  if environment.is_android():
    _copy_testcase_to_device_and_setup_environment(testcase, testcase_file_path)

  # Push testcases to worker.
  if take_trusted_host_path():
    from clusterfuzz._internal.bot.untrusted_runner import file_host
    file_host.push_testcases_to_worker()

  # Copy global blacklist into local blacklist, or clear stale entries.
  if setup_input.global_blacklisted_functions:
    # Get local blacklist without this testcase's entry.
    leak_blacklist.copy_global_to_local_blacklist(
        setup_input.global_blacklisted_functions, excluded_testcase=testcase)
  elif environment.get_value('LSAN'):
    leak_blacklist.create_empty_local_blacklist()

  prepare_environment_for_testcase(testcase)

  return file_list, testcase_file_path, None


def _get_testcase_file_and_path(testcase):
  """Figure out the relative path and input directory for this testcase."""
  testcase_absolute_path = testcase.absolute_path

  # This hack is needed so that we can run a testcase generated on windows, on
  # linux. os.path.isabs return false on paths like c:\a\b\c.
  testcase_path_is_absolute = (
      testcase_absolute_path[1:3] == ':\\' or
      os.path.isabs(testcase_absolute_path))

  # Fix os.sep in testcase path if we are running this on non-windows platform.
  # It is unusual to have '\\' on linux paths, so substitution should be safe.
  if environment.platform() != 'WINDOWS' and '\\' in testcase_absolute_path:
    testcase_absolute_path = testcase_absolute_path.replace('\\', os.sep)

  # Default directory for testcases.
  input_directory = environment.get_value('FUZZ_INPUTS')
  if not testcase_path_is_absolute:
    testcase_path = os.path.join(input_directory, testcase_absolute_path)
    return input_directory, testcase_path

  # Root directory can be different on bots. Fix the path to account for this.
  root_directory = environment.get_value('ROOT_DIR')
  search_string = '%s%s%s' % (os.sep, _BOT_DIR, os.sep)
  search_index = testcase_absolute_path.find(search_string)
  relative_path = testcase_absolute_path[search_index + len(search_string):]
  testcase_path = os.path.join(root_directory, _BOT_DIR, relative_path)

  return input_directory, testcase_path


def get_signed_testcase_download_url(testcase):
  """Returns a signed download URL for the testcase."""
  key, _ = _get_testcase_key_and_archive_status(testcase)
  return blobs.get_signed_download_url(key)


def _get_testcase_key_and_archive_status(testcase):
  """Returns the testcase's key and whether or not it is archived."""
  if _is_testcase_minimized(testcase):
    key = testcase.minimized_keys
    archived = bool(testcase.archive_state & data_types.ArchiveStatus.MINIMIZED)
    return key, archived

  key = testcase.fuzzed_keys
  archived = bool(testcase.archive_state & data_types.ArchiveStatus.FUZZED)
  return key, archived


def _is_testcase_minimized(testcase):
  """Returns True if the testcase is minimized."""
  return testcase.minimized_keys and testcase.minimized_keys != 'NA'


def download_testcase(testcase_download_url, dst):
  """Downloads a testcase from a signed url"""
  return storage.download_signed_url_to_filepath(testcase_download_url, dst)


def _add_owner_rwx(path):
  """Adds owner rwx bits to |path| without stripping existing permissions."""
  if not path or os.path.islink(path):
    return
  try:
    mode = stat.S_IMODE(os.lstat(path).st_mode)
    os.chmod(path, mode | 0o700)
  except OSError:
    pass


def _make_tree_writable(root_dir):
  """Makes |root_dir| and descendants writable without following symlinks."""
  _add_owner_rwx(root_dir)
  for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
    for name in dirnames:
      _add_owner_rwx(os.path.join(dirpath, name))
    for name in filenames:
      _add_owner_rwx(os.path.join(dirpath, name))


def _handle_rmtree_error(func, path, unused_exc_info):
  """Clears read-only permissions and retries removal without a shell."""
  _add_owner_rwx(path)
  _add_owner_rwx(os.path.dirname(path))
  if func in (os.unlink, os.remove, os.rmdir):
    try:
      func(path)
    except OSError as error:
      logs.error(f'Failed to remove unexpected flags path {path}: {error}')
  else:
    logs.error(f'Failed to remove unexpected flags path {path} via {func}.')


def _lstat_exists_strict(path, parent_dir):
  """Checks if |path| exists via lstat, distinguishing missing vs EACCES.

  Returns:
    True if |path| exists, False if definitely absent, or None on permission or
    other stat errors (caller must fail closed).
  """
  for attempt in range(2):
    try:
      os.lstat(path)
      return True
    except (FileNotFoundError, NotADirectoryError):
      return False
    except PermissionError:
      if attempt == 0 and parent_dir:
        _add_owner_rwx(parent_dir)
        continue
      return None
    except OSError:
      return None
  return None


def _unlink_file_or_link(path):
  """Removes a regular file or symlink (including Windows dir symlinks)."""
  try:
    os.remove(path)
  except (PermissionError, IsADirectoryError):
    if os.path.islink(path):
      os.rmdir(path)
    else:
      raise


def _is_path_within(path, base_dir):
  """Returns whether |path| is equal to or inside |base_dir|."""
  try:
    return os.path.commonpath([base_dir, path]) == base_dir
  except ValueError:
    return False


def _remove_matching_flags_file(testcase_file_path, input_directory=None):
  """Removes any sibling flags-<suffix> file for a fuzz-<suffix> testcase.

  Returns:
    Tuple of (safe, removed), where |safe| is False if a flags file still
    exists on disk after cleanup (caller must fail closed), and |removed| is
    True if an entry was removed.
  """
  testcase_filename = os.path.basename(testcase_file_path)
  if not testcase_filename.startswith(testcase_manager.FUZZ_PREFIX):
    return True, False

  flags_filename = (
      testcase_manager.FLAGS_PREFIX +
      testcase_filename[len(testcase_manager.FUZZ_PREFIX):])
  parent_dir = os.path.dirname(testcase_file_path)
  if input_directory:
    real_input_dir = os.path.realpath(input_directory)
    real_parent_dir = os.path.realpath(parent_dir)
    if not _is_path_within(real_parent_dir, real_input_dir):
      abs_input_dir = os.path.abspath(input_directory)
      abs_parent_dir = os.path.abspath(parent_dir)
      if _is_path_within(abs_parent_dir, abs_input_dir):
        logs.error(f'Refusing to inspect flags path outside {input_directory}: '
                   f'{parent_dir}')
        return False, False
      # testcase_file_path points outside input_directory (e.g. a data bundle
      # or FUZZ_INPUTS_DISK), where extract_all(input_directory) did not write.
      return True, False

  flags_file_path = os.path.join(parent_dir, flags_filename)
  exists = _lstat_exists_strict(flags_file_path, parent_dir)
  if exists is False:
    return True, False
  if exists is None:
    logs.error(f'Unable to inspect unexpected flags path {flags_file_path}.')
    return False, False

  logs.warning(
      f'Removing unexpected flags file {flags_file_path} after unpack.')
  if os.path.isdir(flags_file_path) and not os.path.islink(flags_file_path):
    _make_tree_writable(flags_file_path)
    try:
      shutil.rmtree(flags_file_path, onerror=_handle_rmtree_error)
    except OSError as error:
      logs.error(f'Failed to remove unexpected flags directory '
                 f'{flags_file_path}: {error}')
  else:
    _add_owner_rwx(flags_file_path)
    try:
      _unlink_file_or_link(flags_file_path)
    except OSError:
      try:
        _add_owner_rwx(parent_dir)
        _unlink_file_or_link(flags_file_path)
      except OSError as error:
        logs.error(f'Failed to remove unexpected flags file {flags_file_path}: '
                   f'{error}')

  if _lstat_exists_strict(flags_file_path, parent_dir) is not False:
    logs.error(
        f'Unexpected flags file {flags_file_path} still exists after cleanup.')
    return False, False
  return True, True


def unpack_testcase(testcase, testcase_download_url):
  """Unpacks a testcase and returns all files it is composed of."""
  # Figure out where the testcase file should be stored.
  input_directory, testcase_file_path = _get_testcase_file_and_path(testcase)

  key, archived = _get_testcase_key_and_archive_status(testcase)
  if _is_testcase_minimized(testcase) and archived:
    temp_filename = (
        os.path.join(input_directory,
                     str(testcase.key.id()) + _TESTCASE_ARCHIVE_EXTENSION))
  elif archived:
    temp_filename = os.path.join(input_directory, testcase.archive_filename)
  else:
    temp_filename = testcase_file_path

  if not download_testcase(testcase_download_url, temp_filename):
    logs.info(f'Couldn\'t download testcase {key} {testcase_download_url}.')
    return None, testcase_file_path

  file_list = []
  if archived:
    with archive.open(temp_filename) as reader:
      all_members = reader.list_members()
      skipped_names = {
          member.name
          for member in all_members
          if archive.is_flags_member_for_testcase(member, testcase_file_path)
      }
      for skipped_name in sorted(skipped_names):
        logs.warning(
            f'Skipping flags file {skipped_name} from testcase archive.')
      members = [
          member.name
          for member in all_members
          if member.name not in skipped_names
      ]
      if members:
        reader.extract_all(input_directory, members=members)
      file_list = members

    shell.remove_file(temp_filename)
    flags_safe, flags_removed = _remove_matching_flags_file(
        testcase_file_path, input_directory=input_directory)
    if not flags_safe:
      return None, testcase_file_path
    if flags_removed:
      file_list = [
          name for name in file_list
          if os.path.lexists(os.path.join(input_directory, name))
      ]

    file_exists = False
    for file_name in file_list:
      if os.path.basename(file_name) == os.path.basename(testcase_file_path):
        file_exists = True
        break

    if not file_exists:
      logs.error(
          'Expected file to run %s is not in archive. Base directory is %s and '
          'files in archive are [%s].' % (testcase_file_path, input_directory,
                                          ','.join(file_list)))
      return None, testcase_file_path
  else:
    file_list.append(testcase_file_path)

  return file_list, testcase_file_path


def _get_data_bundle_update_lock_name(data_bundle_name):
  """Return the lock key name for the given data bundle."""
  return f'update:data_bundle:{data_bundle_name}'


def _get_data_bundle_sync_file_path(data_bundle_directory):
  """Return path to data bundle sync file."""
  return os.path.join(data_bundle_directory, _SYNC_FILENAME)


def _clear_old_data_bundles_if_needed():
  """Clear old data bundles so as to keep the disk cache restricted to
  |_DATA_BUNDLE_CACHE_COUNT| data bundles and prevent potential out-of-disk
  spaces."""
  data_bundles_directory = environment.get_value('DATA_BUNDLES_DIR')

  dirs = []
  for filename in os.listdir(data_bundles_directory):
    file_path = os.path.join(data_bundles_directory, filename)
    if not os.path.isdir(file_path):
      continue
    dirs.append(file_path)

  dirs_to_remove = sorted(
      dirs, key=os.path.getmtime, reverse=True)[_DATA_BUNDLE_CACHE_COUNT:]
  for dir_to_remove in dirs_to_remove:
    logs.info('Removing data bundle directory to keep disk cache small: %s' %
              dir_to_remove)
    shell.remove_directory(dir_to_remove)


def _should_update_data_bundle(data_bundle, data_bundle_directory):
  """Returns True if the data bundle should be updated because it is out of
  date."""
  # Check if data bundle is up to date. If yes, skip the update.
  if _is_data_bundle_up_to_date(data_bundle, data_bundle_directory):
    logs.info('Data bundle was recently synced, skip.')
    return False

  # Re-check if another bot did the sync already. If yes, skip.
  # TODO(metzman): Figure out if is this even needed without NFS?
  if _is_data_bundle_up_to_date(data_bundle, data_bundle_directory):
    logs.info('Another bot finished the sync, skip.')
    return False

  return True


def _prepare_update_data_bundle(fuzzer, data_bundle):
  """Create necessary directories to download the data bundle."""
  data_bundle_directory = _get_data_bundle_directory(fuzzer, data_bundle)
  if not data_bundle_directory:
    logs.error('Failed to setup data bundle %s.' % data_bundle.name)
    return None

  if not shell.create_directory(
      data_bundle_directory, create_intermediates=True):
    logs.error('Failed to create data bundle %s directory.' % data_bundle.name)
    return None

  return data_bundle_directory


def take_trusted_host_path():
  if environment.is_uworker():
    return False
  return environment.is_trusted_host()


def update_data_bundle(
    fuzzer: data_types.Fuzzer,
    data_bundle_corpus: uworker_msg_pb2.DataBundleCorpus) -> bool:  # pylint: disable=no-member
  """Updates a data bundle to the latest version.

  Returns:
    True if the data bundle is already up to date or was synced successfully
    (including search-index bundles that do not sync files to disk).
    False if required signed URLs are missing on a uworker or syncing the
    data bundle fails.
  """
  data_bundle = uworker_io.entity_from_protobuf(data_bundle_corpus.data_bundle,
                                                data_types.DataBundle)
  num_urls = len(data_bundle_corpus.corpus_urls)

  # If this is executing on an untrusted worker, we require signed URLs
  # Missing the signed URLs results in attempting to run the fuzzer without its
  # required data bundle
  # Search index data bundles are the exception, which don't sync via this path.
  if (environment.is_uworker() and
      not _is_search_index_data_bundle(data_bundle.name) and num_urls == 0):
    logs.error(
        f'Uworker missing required signed URLs for data bundle '
        f'{data_bundle.name}, and the fuzzer is configured with '
        f'{fuzzer.data_bundle_name}. The Tworker failed to generate signed URLs'
        ' during preprocess.')
    return False
  logs.info(f'Setting up data bundle {data_bundle.name}.')
  data_bundle_directory = _prepare_update_data_bundle(fuzzer, data_bundle)

  if not _should_update_data_bundle(data_bundle, data_bundle_directory):
    return True

  time_before_sync_start = time.time()

  # No need to sync anything if this is a search index data bundle. In that
  # case, the fuzzer will generate testcases from a gcs bucket periodically.
  if not _is_search_index_data_bundle(data_bundle.name):

    if not (take_trusted_host_path() and data_bundle.sync_to_worker):
      logs.info('Data bundles: normal path.')
      result = corpus_manager.sync_data_bundle_corpus_to_disk(
          data_bundle_corpus, data_bundle_directory)
    else:
      logs.info('Data bundles: untrusted runner path.')
      from clusterfuzz._internal.bot.untrusted_runner import \
          corpus_manager as untrusted_corpus_manager
      from clusterfuzz._internal.bot.untrusted_runner import file_host
      worker_data_bundle_directory = file_host.rebase_to_worker_root(
          data_bundle_directory)

      file_host.create_directory(
          worker_data_bundle_directory, create_intermediates=True)
      result = untrusted_corpus_manager.RemoteGSUtilRunner().rsync(
          data_bundle_corpus.gcs_url,
          worker_data_bundle_directory,
          delete=False)
      result = result.return_code == 0

    if not result:
      logs.error(f'Failed to sync data bundle {data_bundle.name}.')
      return False

  # Update the testcase list file.
  testcase_manager.create_testcase_list_file(data_bundle_directory)
  logs.info('Synced data bundle.')

  #  Write last synced time in the sync file.
  sync_file_path = _get_data_bundle_sync_file_path(data_bundle_directory)
  utils.write_data_to_file(time_before_sync_start, sync_file_path)
  if take_trusted_host_path() and data_bundle.sync_to_worker:
    from clusterfuzz._internal.bot.untrusted_runner import file_host
    worker_sync_file_path = file_host.rebase_to_worker_root(sync_file_path)
    file_host.copy_file_to_worker(sync_file_path, worker_sync_file_path)

  return True


def _set_fuzzer_env_vars(fuzzer):
  """Sets fuzzer env vars for fuzzer set up."""
  environment.set_value('UNTRUSTED_CONTENT', fuzzer.untrusted_content)
  # Adjust the test timeout, if user has provided one.
  if fuzzer.timeout:
    environment.set_value('TEST_TIMEOUT', fuzzer.timeout)

    # Increase fuzz test timeout if the fuzzer timeout is higher than its
    # current value.
    fuzz_test_timeout = environment.get_value('FUZZ_TEST_TIMEOUT')
    if fuzz_test_timeout and fuzz_test_timeout < fuzzer.timeout:
      environment.set_value('FUZZ_TEST_TIMEOUT', fuzzer.timeout)

  # Adjust the max testcases if this fuzzer has specified a lower limit.
  max_testcases = environment.get_value('MAX_TESTCASES')
  if fuzzer.max_testcases and fuzzer.max_testcases < max_testcases:
    environment.set_value('MAX_TESTCASES', fuzzer.max_testcases)

  # If the fuzzer generates large testcases or a large number of small ones
  # that don't fit on tmpfs, then use the larger disk directory.
  if fuzzer.has_large_testcases:
    testcase_disk_directory = environment.get_value('FUZZ_INPUTS_DISK')
    environment.set_value('FUZZ_INPUTS', testcase_disk_directory)


def preprocess_get_data_bundles(data_bundle_name, setup_input):
  """Gets the data bundels corresponding to data_bundle_name (if any)
  and adds them to setup_input."""
  if not data_bundle_name:
    logs.info('No data_bundle_name provided.')
    return

  data_bundles = list(
      ndb_utils.get_all_from_query(
          data_types.DataBundle.query(
              data_types.DataBundle.name == data_bundle_name)))
  logs.info(f'Data bundles: {data_bundles}')
  setup_input.data_bundle_corpuses.extend([
      corpus_manager.get_proto_data_bundle_corpus(bundle_entity)
      for bundle_entity in data_bundles
  ])


def preprocess_update_fuzzer_and_data_bundles(
    fuzzer_name: str) -> uworker_msg_pb2.SetupInput:  # pylint: disable=no-member
  """Does preprocessing for calls to update_fuzzer_and_data_bundles in
  uworker_main. Returns a SetupInput object."""
  fuzzer = data_types.Fuzzer.query(data_types.Fuzzer.name == fuzzer_name).get()
  if not fuzzer:
    logs.error('No fuzzer exists with name %s.' % fuzzer_name)
    raise errors.InvalidFuzzerError

  update_input = uworker_msg_pb2.SetupInput(  # pylint: disable=no-member
      fuzzer_name=fuzzer_name,
      fuzzer=uworker_io.entity_to_protobuf(fuzzer))
  preprocess_get_data_bundles(fuzzer.data_bundle_name, update_input)
  update_input.fuzzer_log_upload_url = storage.get_signed_upload_url(
      fuzzer_logs.get_logs_gcs_path(fuzzer_name=fuzzer_name))
  if not fuzzer.builtin:
    if not fuzzer.blobstore_key:
      logs.error(f'Blackbox fuzzer {fuzzer_name} does not have a '
                 'blobstore_key.')
      raise errors.InvalidFuzzerError

    update_input.fuzzer_download_url = blobs.get_signed_download_url(
        fuzzer.blobstore_key)

  # TODO(https://github.com/google/clusterfuzz/issues/3008): Finish migrating
  # update data bundles.

  return update_input


def _update_fuzzer(
    update_input: uworker_msg_pb2.SetupInput,  # pylint: disable=no-member
    fuzzer_directory: str,
    version_file: str) -> bool:
  """Updates the fuzzer.

  Returns True if the fuzzer is valid and up to date, False if there was a
  problem updating the fuzzer.
  """
  fuzzer = uworker_io.entity_from_protobuf(update_input.fuzzer,
                                           data_types.Fuzzer)
  fuzzer_name = update_input.fuzzer_name
  if fuzzer.builtin:
    return True

  if not revisions.needs_update(version_file, fuzzer.revision):
    return True

  logs.info('Fuzzer update was found, updating.')

  # Clear the old fuzzer directory if it exists.
  if not shell.remove_directory(fuzzer_directory, recreate=True):
    logs.error('Failed to clear fuzzer directory.')
    return False

  # Copy the archive to local disk and unpack it.
  archive_path = os.path.join(fuzzer_directory, fuzzer.filename)
  if not storage.download_signed_url_to_filepath(
      update_input.fuzzer_download_url, archive_path):
    logs.error('Failed to copy fuzzer archive.')
    return False

  try:
    with archive.open(archive_path) as reader:
      reader.extract_all(fuzzer_directory)
  except Exception:
    error_message = (f'Failed to unpack fuzzer archive {fuzzer.filename} '
                     '(bad archive or unsupported format).')
    logs.error(error_message)
    fuzzer_logs.upload_script_log(
        'Fatal error: ' + error_message,
        signed_upload_url=update_input.fuzzer_log_upload_url)

    return False

  fuzzer_path = os.path.join(fuzzer_directory, fuzzer.executable_path)
  if not os.path.exists(fuzzer_path):
    error_message = ('Fuzzer executable %s not found. '
                     'Check fuzzer configuration.') % fuzzer.executable_path
    logs.error(error_message)
    fuzzer_logs.upload_script_log(
        'Fatal error: ' + error_message,
        fuzzer_name=fuzzer_name,
        signed_upload_url=update_input.fuzzer_log_upload_url)
    return False

  # Make fuzzer executable.
  os.chmod(fuzzer_path, _EXECUTABLE_PERMISSIONS)

  # Cleanup unneeded archive.
  shell.remove_file(archive_path)

  # Save the current revision of this fuzzer in a file for later checks.
  revisions.write_revision_to_revision_file(version_file, fuzzer.revision)
  logs.info('Updated fuzzer to revision %d.' % fuzzer.revision)
  return True


def _set_up_data_bundles(update_input: uworker_msg_pb2.SetupInput):  # pylint: disable=no-member
  """Sets up data bundles. Helper for update_fuzzer_and_data_bundles."""
  # Setup data bundles associated with this fuzzer.
  logs.info('Setting up data bundles.')
  fuzzer = uworker_io.entity_from_protobuf(update_input.fuzzer,
                                           data_types.Fuzzer)
  for data_bundle_corpus in update_input.data_bundle_corpuses:
    if not update_data_bundle(fuzzer, data_bundle_corpus):
      return False

  return True


def update_fuzzer_and_data_bundles(
    update_input: uworker_msg_pb2.SetupInput) -> Optional[data_types.Fuzzer]:  # pylint: disable=no-member
  """Updates the fuzzer specified by |update_input| and its data bundles."""
  fuzzer = uworker_io.entity_from_protobuf(update_input.fuzzer,
                                           data_types.Fuzzer)

  _set_fuzzer_env_vars(fuzzer)
  # Set some helper environment variables.
  fuzzer_directory = get_fuzzer_directory(update_input.fuzzer_name)
  logs.info(f'Setting env var FUZZER_DIR to {fuzzer_directory}')
  environment.set_value('FUZZER_DIR', fuzzer_directory)

  # Check for updates to this fuzzer.
  version_file = os.path.join(fuzzer_directory,
                              f'.{update_input.fuzzer_name}_version')
  if not _update_fuzzer(update_input, fuzzer_directory, version_file):
    return None
  _clear_old_data_bundles_if_needed()
  if not _set_up_data_bundles(update_input):
    return None

  # Setup environment variable for launcher script path.
  if fuzzer.launcher_script:
    fuzzer_launcher_path = os.path.join(fuzzer_directory,
                                        fuzzer.launcher_script)
    logs.info(f'Setting env var LAUNCHER_PATH to {fuzzer_launcher_path}')
    environment.set_value('LAUNCHER_PATH', fuzzer_launcher_path)

    # For launcher script usecase, we need the entire fuzzer directory on the
    # worker.
    if take_trusted_host_path():
      from clusterfuzz._internal.bot.untrusted_runner import file_host
      worker_fuzzer_directory = file_host.rebase_to_worker_root(
          fuzzer_directory)
      file_host.copy_directory_to_worker(
          fuzzer_directory, worker_fuzzer_directory, replace=True)

  return fuzzer


def _is_search_index_data_bundle(data_bundle_name):
  """Return true on if this is a search index data bundle, false otherwise."""
  return data_bundle_name.startswith(
      testcase_manager.SEARCH_INDEX_BUNDLE_PREFIX)


def _is_data_bundle_up_to_date(data_bundle, data_bundle_directory):
  """Return true if the data bundle is up to date, false otherwise."""
  sync_file_path = _get_data_bundle_sync_file_path(data_bundle_directory)

  if take_trusted_host_path() and data_bundle.sync_to_worker:
    from clusterfuzz._internal.bot.untrusted_runner import file_host
    worker_sync_file_path = file_host.rebase_to_worker_root(sync_file_path)
    shell.remove_file(sync_file_path)
    file_host.copy_file_from_worker(worker_sync_file_path, sync_file_path)

  if not os.path.exists(sync_file_path):
    return False

  sync_timestamp = utils.read_data_from_file(sync_file_path)
  if not isinstance(sync_timestamp, (int, float)):
    # Malformed sync file: treat the bundle as not up to date so it is
    # re-synced instead of crashing setup on every run.
    return False

  last_sync_time = datetime.datetime.utcfromtimestamp(sync_timestamp)

  # Check if we recently synced.
  if not dates.time_has_expired(
      last_sync_time, seconds=_DATA_BUNDLE_SYNC_INTERVAL_IN_SECONDS):
    return True

  # For search index data bundle, we don't sync them from bucket. Instead, we
  # rely on the fuzzer to generate testcases periodically.
  if _is_search_index_data_bundle(data_bundle.name):
    return False

  # Check when the bucket url had last updates. If no new updates, no need to
  # update directory.
  last_updated_time = storage.last_updated(data_bundle.bucket_url())
  if last_updated_time and last_sync_time > last_updated_time:
    logs.info(
        'Data bundle %s has no new content from last sync.' % data_bundle.name)
    return True

  return False


def get_data_bundle_directory(fuzzer, setup_input):
  """Public interface for _get_data_bundle_directory."""
  if not setup_input.data_bundle_corpuses:
    data_bundle = None
  else:
    # TODO(metzman): The old behavior was to call .get() on a query and get an
    # arbitrary data bundle. What should we actually do when there's more than
    # one?
    data_bundle = setup_input.data_bundle_corpuses[0].data_bundle
    data_bundle = uworker_io.entity_from_protobuf(data_bundle,
                                                  data_types.DataBundle)
  return _get_data_bundle_directory(fuzzer, data_bundle)


def _get_data_bundle_directory(fuzzer, data_bundle):
  """Return data bundle data directory."""
  # Store corpora for built-in fuzzers like libFuzzer in the same directory
  # as other local data bundles. This makes it easy to clear them when we run
  # out of disk space.
  local_data_bundles_directory = environment.get_value('DATA_BUNDLES_DIR')
  if fuzzer.builtin:
    return local_data_bundles_directory

  if not data_bundle:
    # Generic data bundle directory. Available to all fuzzers if they don't
    # have their own data bundle.
    return environment.get_value('FUZZ_DATA')

  local_data_bundle_directory = os.path.join(local_data_bundles_directory,
                                             data_bundle.name)

  return local_data_bundle_directory


def get_fuzzer_directory(fuzzer_name):
  """Return directory used by a fuzzer."""
  fuzzer_directory = environment.get_value('FUZZERS_DIR')
  fuzzer_directory = os.path.join(fuzzer_directory, fuzzer_name)
  return fuzzer_directory


def _is_safe_archive_file(file_path, allowed_dirs):
  """Returns True if |file_path| is a non-symlink regular file strictly inside
  one of |allowed_dirs|."""
  if not isinstance(file_path, str) or not file_path or '\x00' in file_path:
    return False
  try:
    if os.path.islink(file_path):
      return False
  except (OSError, ValueError):
    return False
  return any(
      shell.is_path_inside_directory(
          file_path, allowed_dir, allow_missing=False)
      for allowed_dir in allowed_dirs)


def archive_testcase_and_dependencies_in_gcs(resource_list, testcase_path: str,
                                             upload_url: str):
  """Archive testcase and its dependencies, and store in blobstore. Returns
  whether it is archived, the absolute_filename, and the zip_filename."""
  if (not isinstance(testcase_path, str) or not testcase_path or
      '\x00' in testcase_path):
    logs.error(f'Unable to find testcase {testcase_path!r}.')
    return None, None, None

  job_name = environment.get_value('JOB_NAME')
  is_engine_job = bool(
      job_name and environment.is_engine_fuzzer_job(job_name.lower()))
  if is_engine_job:
    allowed_dir_vars = ('FUZZ_INPUTS', 'FUZZ_INPUTS_DISK')
  else:
    allowed_dir_vars = ('FUZZ_INPUTS', 'FUZZ_INPUTS_DISK', 'DATA_BUNDLES_DIR',
                        'FUZZ_DATA')

  allowed_testcase_dirs = [
      directory for directory in (environment.get_value(var)
                                  for var in allowed_dir_vars) if directory
  ]

  if not _is_safe_archive_file(testcase_path, allowed_testcase_dirs):
    logs.error(f'Refusing to archive invalid testcase path {testcase_path!r}.')
    return None, None, None

  absolute_filename = testcase_path
  archived = False
  zip_filename = None
  zip_path = None

  if not resource_list:
    resource_list = []
  else:
    resource_list = list(resource_list)

  # Engine fuzzers never use blackbox dependency discovery (cfdependency-*,
  # resources-*, fuzz-apps-*, fuzz-extension-*).
  if not is_engine_job:
    # Add resource dependencies based on testcase path. These include
    # stuff like extensions directory, dependency files, etc.
    dependencies = [
        os.path.normpath(dep)
        for dep in testcase_manager.get_resource_dependencies(testcase_path)
        if _is_safe_archive_file(dep, allowed_testcase_dirs)
    ]
    resource_list.extend(dependencies)

  # Filter out duplicates, directories, and files that do not exist.
  resource_list = utils.filter_file_list(resource_list)
  if is_engine_job:
    resource_list = [
        file_path for file_path in resource_list
        if _is_safe_archive_file(file_path, allowed_testcase_dirs)
    ]
  else:
    resource_list = [
        file_path for file_path in resource_list
        if not os.path.islink(file_path) and os.path.isfile(file_path)
    ]

  logs.info(f'Testcase and related files :\n{resource_list}')

  upload_file_path = testcase_path
  if len(resource_list) <= 1:
    # If this does not have any resources, just save the testcase.
    # TODO(flowerhack): Update this when we teach CF how to download testcases.
    try:
      with open(testcase_path, 'rb') as _:
        # Verify file can be opened.
        pass
    except OSError:
      logs.error(f'Unable to open testcase {testcase_path}.')
      return None, None, None
  else:
    # If there are resources, create an archive.

    # Find the common root directory for all of the resources.
    # Assumption: resource_list[0] is the testcase path.
    base_directory_list = resource_list[0].split(os.path.sep)
    for list_index in range(1, len(resource_list)):
      current_directory_list = resource_list[list_index].split(os.path.sep)
      length = min(len(base_directory_list), len(current_directory_list))
      for directory_index in range(length):
        if (current_directory_list[directory_index] !=
            base_directory_list[directory_index]):
          base_directory_list = base_directory_list[0:directory_index]
          break

    base_directory = os.path.sep.join(base_directory_list)
    logs.info(f'Subresource common base directory: {base_directory}')
    if base_directory:
      # Common parent directory, archive sub-paths only.
      base_len = len(base_directory) + len(os.path.sep)
    else:
      # No common parent directory, archive all paths as it-is.
      base_len = 0

    # Prepare the filename for the archive.
    zip_filename, _ = os.path.splitext(os.path.basename(testcase_path))
    zip_filename += _TESTCASE_ARCHIVE_EXTENSION

    # Create the archive.
    zip_path = os.path.join(environment.get_value('INPUT_DIR'), zip_filename)
    with zipfile.ZipFile(zip_path, 'w') as zip_file:
      for file_name in resource_list:
        if os.path.exists(file_name):
          relative_filename = file_name[base_len:]
          zip_file.write(file_name, relative_filename, zipfile.ZIP_DEFLATED)

    try:
      with open(zip_path, 'rb') as _:
        # Verify file can be opened.
        pass
      upload_file_path = zip_path
    except OSError:
      logs.error(f'Unable to open testcase archive {zip_path}.')
      return None, None, None

    archived = True
    absolute_filename = testcase_path[base_len:]

  try:
    with open(upload_file_path, 'rb') as file_handle:
      if not storage.upload_signed_url(file_handle, upload_url):
        logs.error('Failed to upload testcase.')
        return None, None, None

  finally:
    # Don't need the archive after writing testcase to blobstore.
    if zip_path:
      shell.remove_file(zip_path)

  return archived, absolute_filename, zip_filename


def setup_local_testcase(testcase: data_types.Testcase) -> str | None:
  """Sets up the testcase file locally.

  Args:
    testcase: The Testcase object.

  Returns:
    - str | None : The local file path to the testcase, or None on failure.
  """
  try:
    shell.clear_testcase_directories()
  except Exception as e:
    logs.error(f'Error clearing testcase directories: {e}')
    return None

  try:
    _, testcase_file_path = _get_testcase_file_and_path(testcase)
    if _is_testcase_minimized(testcase):
      blob_key = testcase.minimized_keys
    else:
      blob_key = testcase.fuzzed_keys
    if not blobs.read_blob_to_disk(blob_key, testcase_file_path):
      logs.error(f'Failed to download testcase from blobstore: {blob_key}')
      # Returning None for path when download fails
      return None
    prepare_environment_for_testcase(testcase)
  except Exception as e:
    logs.error(f'Error setting up testcase locally: {e}')
    return None

  return testcase_file_path


def setup_local_fuzzer(fuzzer_name: str) -> bool:
  """Sets up the fuzzer binaries and environment.

  Args:
    fuzzer_name: The name of the fuzzer to set up.

  Returns:
    True if setup was successful, False otherwise.
  """
  fuzzer = data_types.Fuzzer.query(data_types.Fuzzer.name == fuzzer_name).get()
  if not fuzzer:
    logs.error(f'Fuzzer {fuzzer_name} not found.')
    return False

  if fuzzer.untrusted_content:
    logs.warning('You are about to run an untrusted fuzzer locally. '
                 'This can be dangerous.')

  environment.set_value('UNTRUSTED_CONTENT', fuzzer.untrusted_content)

  if fuzzer.data_bundle_name:
    logs.info(
        f'Fuzzer {fuzzer_name} uses data bundle: {fuzzer.data_bundle_name}')

  if fuzzer.launcher_script:
    logs.error('Fuzzers with launch script not supported yet.')
    return False

  if fuzzer.builtin:
    logs.info(f'Fuzzer {fuzzer_name} is builtin, no setup required.')
    return True

  fuzzer_directory: str = get_fuzzer_directory(fuzzer.name)

  try:
    if not shell.remove_directory(fuzzer_directory, recreate=True):
      logs.error(f'Failed to clear fuzzer directory: {fuzzer_directory}')
      return False
  except Exception as e:
    logs.error(f'Error clearing fuzzer directory {fuzzer_directory}: {e}')
    return False

  archive_path = os.path.join(fuzzer_directory, fuzzer.filename)
  if not blobs.read_blob_to_disk(fuzzer.blobstore_key, archive_path):
    logs.error('Failed to download fuzzer archive from blobstore: '
               f'{fuzzer.blobstore_key}')
    return False

  try:
    with archive.open(archive_path) as reader:
      reader.extract_all(fuzzer_directory)
  except archive.ArchiveError as e:
    logs.error(f'Failed to unpack fuzzer archive {fuzzer.filename}: {e}')
    return False
  except Exception as e:
    logs.error(
        f'Unexpected error unpacking fuzzer archive {fuzzer.filename}: {e}')
    return False
  finally:
    if os.path.exists(archive_path):
      try:
        shell.remove_file(archive_path)
      except Exception as e:
        logs.warning(
            f'Failed to remove temporary archive file {archive_path}: {e}')

  fuzzer_path = os.path.join(fuzzer_directory, fuzzer.executable_path)
  if not os.path.exists(fuzzer_path):
    logs.error(
        f'Fuzzer executable {fuzzer.executable_path} not found in archive. '
        'Check fuzzer configuration.')
    return False

  try:
    os.chmod(fuzzer_path, _EXECUTABLE_PERMISSIONS)
  except OSError as e:
    logs.error(
        f'Failed to set permissions on fuzzer executable {fuzzer_path}: {e}')
    return False

  return True
