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
"""Build setup host (client)."""

from clusterfuzz._internal.build_management import build_manager
from clusterfuzz._internal.datastore import data_handler
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.protos import untrusted_runner_pb2
from clusterfuzz._internal.system import environment

from . import host


def _clear_env():
  """Clear build env vars."""
  environment.remove_key('APP_PATH')
  environment.remove_key('APP_REVISION')
  environment.remove_key('APP_PATH_DEBUG')
  environment.remove_key('APP_DIR')
  environment.remove_key('BUILD_DIR')
  environment.remove_key('BUILD_URL')
  environment.remove_key('FUZZ_TARGET')


def _sanitize_response_build_url(build_url):
  """Returns a validated build URL from an untrusted response, or empty."""
  if not build_url:
    return ''

  sanitized = data_handler.sanitize_build_url(build_url)
  if not sanitized:
    logs.warning(f'Ignoring invalid build_url from worker: {build_url!r}')
    return ''

  return sanitized


def _update_env_from_response(response):
  """Update environment variables from response."""
  environment.set_value('APP_PATH', response.app_path)
  environment.set_value('APP_PATH_DEBUG', response.app_path_debug)
  environment.set_value('APP_DIR', response.app_dir)
  environment.set_value('BUILD_DIR', response.build_dir)
  environment.set_value('BUILD_URL',
                        _sanitize_response_build_url(response.build_url))
  environment.set_value('FUZZ_TARGET', response.fuzz_target)
  environment.set_value('FUZZ_TARGET_COUNT', response.fuzz_target_count)


class RemoteRegularBuild(build_manager.RegularBuild):
  """Remote regular build."""

  def __init__(self, *args, **kwargs):
    super().__init__(*args, **kwargs)
    self._fuzz_targets = []

  def _handle_response(self, response):
    """Handle build setup response."""
    if not response.result:
      _clear_env()
      return False

    _update_env_from_response(response)

    if not environment.get_value('APP_PATH'):
      fuzzer_directory = environment.get_value('FUZZER_DIR')
      if fuzzer_directory:
        build_manager.set_environment_vars([fuzzer_directory])

    environment.set_value('APP_REVISION', self.revision)
    self._fuzz_targets = list(response.fuzz_targets)

    return True

  def setup(self):
    request = untrusted_runner_pb2.SetupRegularBuildRequest(  # pylint: disable=no-member
        base_build_dir=self.base_build_dir,
        revision=self.revision,
        build_url=self.build_url,
        fuzz_target=self.fuzz_target,
        build_prefix=self.build_prefix)
    return self._handle_response(host.stub().SetupRegularBuild(request))

  @property
  def fuzz_targets(self):
    return self._fuzz_targets
