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
"""Tests for the revisions module."""

import ast
import base64
import hashlib
import os
import unittest
from unittest import mock

from clusterfuzz._internal.build_management import revisions
from clusterfuzz._internal.datastore import data_types
from clusterfuzz._internal.tests.core.datastore import ds_test_utils
from clusterfuzz._internal.tests.test_libs import helpers
from clusterfuzz._internal.tests.test_libs import mock_config
from clusterfuzz._internal.tests.test_libs import test_utils

ANDROID_JOB_TYPE = 'android_asan_chrome'
BASIC_JOB_TYPE = 'linux_asan_chrome_mp'
SRCMAP_JOB_TYPE = 'linux_asan_libass'
CUSTOM_BINARY_JOB_TYPE = 'linux_asan_custom'
DATA_DIRECTORY = os.path.join(os.path.dirname(__file__), 'revisions_data')
GOOGLESOURCE_DEPS_URL = (
    'https://chromium.googlesource.com/chromium/src/+/abc123/DEPS?format=text')

# For simplicity, the mocked URLs all end with the revision. They do not match
# the ones in use in production exactly.
REVISION_VARS_URL = (
    'default;https://chromium.googlesource.com/'
    'chromium/src/+/%s/DEPS?format=text\n'
    'android_asan_chrome;https://commondatastorage.googleapis.com/'
    'chrome-test-builds/android/revisions/%s\n'
    'linux_asan_libass;'
    'https://commondatastorage.googleapis.com/blah-%s.srcmap.json\n'
    'v8;https://test-repository/src.git/+/%s?format=JSON')

# Revisions that would let a poisoned metadata value reshape the url they are
# interpolated into.
INVALID_REVISIONS = [
    'EVIL/DEPS?x=',
    '../DEPS',
    '123#fragment',
    '123?query=1',
    '123%20space',
    '123 456',
    'rev/path',
    'rev\\path',
]


class FormatRevisionListTest(unittest.TestCase):
  """Tests for format_revision_list, focused on the escaping of
  component/link_text/link_url -- these can come from a DEPS file's own
  dependency keys and 'rev'/'url' string literals, which
  deps_to_revisions_dict's AST-based parser restricts by *operation* (no
  exec()), not by *content*. This is the same untrusted-content boundary
  _get_revision_range_html in show.py escapes for its own fallback string,
  since the result of this function is likewise bound with inner-h-t-m-l
  there. No cloud emulator needed: this function is pure.
  """

  def test_escapes_malicious_component(self):
    """A crafted DEPS dependency name/key must not inject markup."""
    result = revisions.format_revision_list([{
        'component': '"><script>alert(document.cookie)</script>',
        'link_text': 'irrelevant',
    }])
    self.assertNotIn('<script>alert(document.cookie)</script>', result)
    self.assertIn(
        '&quot;&gt;&lt;script&gt;alert(document.cookie)&lt;/script&gt;',
        result)

  def test_escapes_malicious_link_text(self):
    """A crafted 'rev' value must not inject markup via link_text."""
    result = revisions.format_revision_list([{
        'component': 'src/v8',
        'link_text': '"><img src=x onerror=alert(1)>',
    }])
    self.assertNotIn('<img src=x onerror=alert(1)>', result)
    self.assertIn('&quot;&gt;&lt;img src=x onerror=alert(1)&gt;', result)

  def test_escapes_malicious_link_url_breakout(self):
    """A crafted 'url' value must not be able to break out of the href
    attribute it is placed in."""
    result = revisions.format_revision_list([{
        'component': 'src/v8',
        'link_text': 'irrelevant',
        'link_url': 'https://x/" onmouseover="alert(1)',
    }])
    self.assertNotIn('" onmouseover="alert(1)', result)
    self.assertIn('&quot; onmouseover=&quot;alert(1)', result)

  def test_escapes_ampersand_in_legitimate_url(self):
    """A real query string, e.g. Gitiles' '?pretty=fuller&n=10000', must be
    escaped to &amp; -- browsers decode this correctly when following the
    link, so this does not break legitimate URLs."""
    result = revisions.format_revision_list([{
        'component': 'V8',
        'link_text': 'abc123:def456',
        'link_url': ('https://chromium.googlesource.com/v8/v8/+log/'
                     'abc123..def456?pretty=fuller&n=10000'),
    }])
    self.assertIn('pretty=fuller&amp;n=10000', result)
    self.assertNotIn('pretty=fuller&n=10000', result)

  def test_use_html_false_is_unaffected(self):
    """The plain-text path (use_html=False) is for non-HTML consumers and
    must not be escaped."""
    result = revisions.format_revision_list(
        [{
            'component': 'src/v8',
            'link_text': 'abc123',
        }], use_html=False)
    self.assertEqual(result, 'src/v8: abc123\n')

  def test_legitimate_case_still_renders_a_working_link(self):
    """Confirms the fix does not break normal, non-malicious output."""
    result = revisions.format_revision_list([{
        'component': 'src/v8',
        'link_text': 'abc123..def456',
        'link_url': 'https://chromium.googlesource.com/v8/v8/+log/abc123..def456',
    }])
    self.assertEqual(
        result, 'src/v8: <a target="_blank" '
        'href="https://chromium.googlesource.com/v8/v8/+log/abc123..def456">'
        'abc123..def456</a><br />')


@test_utils.with_cloud_emulators('datastore')
class RevisionsTestcase(unittest.TestCase):
  """Revisions tests."""

  def setUp(self):
    helpers.patch_environ(self)
    helpers.patch(self, [
        'clusterfuzz._internal.base.utils.default_project_name',
        'clusterfuzz._internal.base.memoize.FifoOnDisk.get',
        'clusterfuzz._internal.base.memoize.FifoOnDisk.put',
        'clusterfuzz._internal.config.local_config.ProjectConfig',
    ])

    self.mock.get.return_value = None
    self.mock.default_project_name.return_value = 'project'
    self.mock.ProjectConfig.return_value = mock_config.MockConfig({
        'env': {
            'REVISION_VARS_URL':
                'https://chromium.googlesource.com/chromium/src/+/%s/DEPS'
                '?format=text'
        }
    })

    os.environ['REVISION_VARS_URL'] = (
        'https://chromium.googlesource.com/chromium/src/+/%s/DEPS?format=text')
    data_types.Job(
        name=ANDROID_JOB_TYPE,
        environment_string=(
            'HELP_URL = help_url\n'
            'REVISION_VARS_URL = https://commondatastorage.googleapis.com/'
            'chrome-test-builds/android/revisions/%s')).put()
    data_types.Job(
        name=BASIC_JOB_TYPE, environment_string='HELP_URL = help_url\n').put()
    data_types.Job(
        name=SRCMAP_JOB_TYPE,
        environment_string=(
            'PROJECT_NAME = libass\n'
            'HELP_URL = help_url\n'
            'REVISION_VARS_URL = https://commondatastorage.googleapis.com/'
            'blah-%s.srcmap.json')).put()
    data_types.Job(
        name=CUSTOM_BINARY_JOB_TYPE,
        environment_string='CUSTOM_BINARY = True\n').put()

  # General helper functions.
  @staticmethod
  def _read_data_file(data_file):
    """Helper function to read the contents of a data file."""
    with open(os.path.join(DATA_DIRECTORY, data_file)) as handle:
      return handle.read()

  # Helper classes and functions for mocks.
  class MockConfigChromium:
    """Simple mocked configuration for chromium."""

    def __init__(self):
      self.component_repository_mappings = 'default;chromium/src\nv8;v8/v8\n'

  class MockConfigOSSFuzz:
    """Simple mocked configuration."""

    def __init__(self):
      self.component_repository_mappings = ''

  @staticmethod
  def mock_get_url_content(url):
    """Read a local file based on the specified URL."""
    # Check to see if the URL specified is based on the default url.
    for line in REVISION_VARS_URL.splitlines():
      prefix = line[:line.find(';')]
      current_url = line[len(prefix) + 1:]
      format_index = current_url.find('%s')
      if url[:format_index] != current_url[:format_index]:
        continue

      revision_without_path = url[format_index:].split('/')[0]
      revision_without_path_and_query = revision_without_path.split('?')[0]
      deps_file = 'deps_%s_%s.txt' % (prefix, revision_without_path_and_query)
      data = RevisionsTestcase._read_data_file(deps_file)
      return data

    raise NotImplementedError(url)

  @staticmethod
  def mock_get_git_hash_for_git_commit_pos(git_commit_pos, _):
    """Return a fake git hash for a git commit position."""
    return hashlib.sha1(str(git_commit_pos).encode('utf-8')).hexdigest()

  # Tests.
  def test_convert_revision_to_integer_simple(self):
    """Test the simple revision case of convert_revision_to_integer."""
    revision = revisions.convert_revision_to_integer('12345')
    self.assertEqual(revision, 12345)

  @mock.patch('clusterfuzz._internal.metrics.logs.error')
  def test_convert_revision_to_integer_version_string(self, _):
    """Test version string conversions in convert_revision_to_integer."""
    revision = revisions.convert_revision_to_integer('1.1.1.1')

    # See the full comment in convert_revision_to_integer, but we pad this with
    # zeros to allow sorting.
    self.assertEqual(revision, 1000010000100001)

    # Ensure that the max lengths for each part are supported.
    revision = revisions.convert_revision_to_integer('12345.67890.12345.67890')
    self.assertEqual(revision, 12345678901234567890)

    # Ensure that we raise an exception if any of the individual parts are too
    # long.
    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('123456.12345.12345.12345')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('12345.123456.12345.12345')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('12345.12345.123456.12345')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('12345.12345.12345.123456')

    # Ensure that junk strings also raise value errors.
    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('123junk')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('junk')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('junk123')

    with self.assertRaises(ValueError):
      revisions.convert_revision_to_integer('...')

  @mock.patch('clusterfuzz._internal.base.utils.fetch_url')
  def test_get_url_content_exception(self, mock_fetch_url):
    """Test that _get_url_content returns None when fetch_url raises an exception."""
    mock_fetch_url.side_effect = Exception('Network error')
    result = revisions._get_url_content('https://example.com/api')  # pylint: disable=protected-access
    self.assertIsNone(result)

  @mock.patch('clusterfuzz._internal.base.utils.fetch_url')
  def test_get_url_content_googlesource_anonymous(self, mock_fetch_url):
    """Test that googlesource.com URLs are anonymous when the flag is off."""
    mock_fetch_url.return_value = base64.b64encode(b'deps').decode('utf-8')
    result = revisions._get_url_content(GOOGLESOURCE_DEPS_URL)  # pylint: disable=protected-access
    self.assertEqual(b'deps', result)
    mock_fetch_url.assert_called_once_with(GOOGLESOURCE_DEPS_URL)

  @ds_test_utils.with_flags(gob_authenticated_requests=True)
  @mock.patch('clusterfuzz._internal.build_management.revisions.'
              '_get_gob_credentials')
  @mock.patch('clusterfuzz._internal.base.utils.fetch_url')
  def test_get_url_content_googlesource_authenticated(self, mock_fetch_url,
                                                      mock_get_gob_credentials):
    """Test that googlesource.com URLs are authenticated when the flag is on."""
    mock_get_gob_credentials.return_value = mock.Mock(valid=True, token='token')
    mock_fetch_url.return_value = base64.b64encode(b'deps').decode('utf-8')
    result = revisions._get_url_content(GOOGLESOURCE_DEPS_URL)  # pylint: disable=protected-access
    self.assertEqual(b'deps', result)
    mock_fetch_url.assert_called_once_with(
        'https://chromium.googlesource.com/a/chromium/src/+/abc123/DEPS'
        '?format=text',
        headers={'Authorization': 'Bearer token'})

  @mock.patch(
      'clusterfuzz._internal.google_cloud_utils.credentials.get_default')
  def test_gob_credentials_cached(self, mock_get_default):
    """Test that the googlesource.com credentials are reused between calls."""
    mock_get_default.return_value = (mock.Mock(), '')
    creds = revisions._get_gob_credentials(__memoize_force__=True)  # pylint: disable=protected-access
    self.assertIs(creds, revisions._get_gob_credentials())  # pylint: disable=protected-access
    mock_get_default.assert_called_once()

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  @mock.patch('clusterfuzz._internal.build_management.revisions.'
              '_git_commit_position_to_git_hash_for_chromium')
  def test_get_component_range_list_chromium(
      self, mock_get_git_hash, mock_get_url_content, mock_get_config):
    """Test that get_component_range_list works properly for the Chromium
    repo."""
    mock_get_config.return_value = self.MockConfigChromium()
    self.mock.default_project_name.return_value = 'chromium'
    mock_get_url_content.side_effect = self.mock_get_url_content
    mock_get_git_hash.side_effect = self.mock_get_git_hash_for_git_commit_pos

    result = revisions.get_component_range_list(336903, 336983, BASIC_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)

    expected_html = self._read_data_file('chromium_expected_html.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  @mock.patch('clusterfuzz._internal.build_management.revisions.'
              '_git_commit_position_to_git_hash_for_chromium')
  def test_get_component_range_list_clank(
      self, mock_get_git_hash, mock_get_url_content, mock_get_config):
    """Test that get_component_range_list works properly for the Clank repo."""
    mock_get_config.return_value = self.MockConfigChromium()
    self.mock.default_project_name.return_value = 'chromium'
    mock_get_url_content.side_effect = self.mock_get_url_content
    mock_get_git_hash.side_effect = self.mock_get_git_hash_for_git_commit_pos

    result = revisions.get_component_range_list(260548, 260552,
                                                ANDROID_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)

    expected_html = self._read_data_file('clank_expected_html.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_git_hash_for_git_commit_pos(self, mock_get_url_content,
                                           mock_get_config):
    """Test git hash for git commit position."""
    mock_get_config.return_value = self.MockConfigChromium()
    self.mock.default_project_name.return_value = 'chromium'
    expected_hash = '95a3bc965ed80186215cea788caa5faae0898839'
    mock_get_url_content.return_value = ('{\n'
                                         '  "git_sha": "%s"\n'
                                         '}' % expected_hash)

    actual_hash = revisions._git_commit_position_to_git_hash_for_chromium(  # pylint: disable=protected-access
        '29124', 'v8/v8')
    self.assertEqual(actual_hash, expected_hash)

    # This is not perfect in that it assumes a specific order to the arguments,
    # but should be sufficient. A format string is not being used to make the
    # URL encoding easier to understand.
    mock_get_url_content.assert_called_once_with(
        revisions.CRREV_NUMBERING_URL +
        '?number=29124&numbering_identifier=refs%2Fheads%2Fmain&'
        'numbering_type=COMMIT_POSITION&project=chromium&'
        'repo=v8%2Fv8&fields=git_sha')

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  @mock.patch('clusterfuzz._internal.build_management.revisions.'
              '_git_commit_position_to_git_hash_for_chromium')
  def test_get_real_revision_chromium(self, mock_get_git_hash,
                                      mock_get_url_content, mock_get_config):
    """Test that get_real_revision works properly for chromium revisions."""
    mock_get_config.return_value = self.MockConfigChromium()
    self.mock.default_project_name.return_value = 'chromium'
    mock_get_url_content.side_effect = self.mock_get_url_content
    mock_get_git_hash.side_effect = self.mock_get_git_hash_for_git_commit_pos

    self.assertEqual('1d783bc2a3629b94c963debfa3feaee27092dd92',
                     revisions.get_real_revision(336903, BASIC_JOB_TYPE))

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_real_revision_oss_fuzz(self, mock_get_url_content,
                                      mock_get_config):
    """Test that get_real_revision works properly for non-chromium revisions."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.side_effect = self.mock_get_url_content

    self.assertEqual('35dc4dd0e14e3afb4a2c7e319a3f4110e20c7cf2',
                     revisions.get_real_revision(9002, SRCMAP_JOB_TYPE))
    self.assertEqual('54444451414e3efb4a4c7e319a3f4110e20c7cf2',
                     revisions.get_real_revision(9003, SRCMAP_JOB_TYPE))

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_revision_list_src_map(self, mock_get_url_content,
                                               mock_get_config):
    """Test get_component_range_list for srcmap jobs."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.side_effect = self.mock_get_url_content

    result = revisions.get_component_range_list(1337, 9001, SRCMAP_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)
    expected_html = self._read_data_file('srcmap_expected_html.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_revision_none(self, mock_get_url_content,
                                       mock_get_config):
    """Test get_component_range_list for srcmap jobs with no components."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.return_value = '{}'

    result = revisions.get_component_range_list(1337, 9001, SRCMAP_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)
    self.assertEqual(result_as_html, '')

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_revision_list_src_map_text(self, mock_get_url_content,
                                                    mock_get_config):
    """Test get_component_range_list for srcmap jobs (text only)."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.side_effect = self.mock_get_url_content

    result = revisions.get_component_range_list(1337, 9001, SRCMAP_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result, use_html=False)
    expected_html = self._read_data_file('srcmap_expected_text.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_range_list_same_hash(self, mock_get_url_content,
                                              mock_get_config):
    """Test get_component_range_list for 2 builds that have different revision
    numbers, but same revision hash after mapping."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.side_effect = self.mock_get_url_content

    result = revisions.get_component_range_list(1337, 1338, SRCMAP_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)
    expected_html = self._read_data_file('srcmap_expected_html_2.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_range_list_0_start_custom(self, mock_get_url_content,
                                                   mock_get_config):
    """Test get_component_range_list with a '0' start_revision."""
    mock_get_config.return_value = self.MockConfigOSSFuzz()
    self.mock.default_project_name.return_value = 'oss-fuzz'
    mock_get_url_content.side_effect = self.mock_get_url_content

    result = revisions.get_component_range_list(0, 1338, SRCMAP_JOB_TYPE)
    result_as_html = revisions.format_revision_list(result)
    expected_html = self._read_data_file('srcmap_expected_html_3.txt')
    self.assertEqual(result_as_html, expected_html)

  @mock.patch('clusterfuzz._internal.config.db_config.get')
  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_get_component_range_list_custom_binary_job(
      self, mock_get_url_content, mock_get_config):
    """Test get_component_range_list with a custom binary job."""
    mock_get_config.return_value = self.MockConfigChromium()
    self.mock.default_project_name.return_value = 'chromium'
    mock_get_url_content.side_effect = self.mock_get_url_content

    self.assertEqual([],
                     revisions.get_component_range_list(1337, 1338,
                                                        CUSTOM_BINARY_JOB_TYPE))

  def test_find_build_url(self):
    """Tests test_find_build_url."""
    bucket_path = 'gs://bucket/path/asan-([0-9]+).zip'
    build_urls_list = [
        'gs://bucket/path/asan-1000.zip',
        'gs://bucket/path/asan-2000.zip',
        'gs://bucket/path/asan-3000.zip',
        'gs://bucket/path/asan-4000.zip',
    ]
    self.assertEqual(
        revisions.find_build_url(bucket_path, build_urls_list, 1000),
        'gs://bucket/path/asan-1000.zip')
    self.assertEqual(
        revisions.find_build_url(bucket_path, build_urls_list, 2000),
        'gs://bucket/path/asan-2000.zip')
    self.assertEqual(
        revisions.find_build_url(bucket_path, build_urls_list, 3000),
        'gs://bucket/path/asan-3000.zip')
    self.assertEqual(
        revisions.find_build_url(bucket_path, build_urls_list, 4000),
        'gs://bucket/path/asan-4000.zip')
    self.assertIsNone(
        revisions.find_build_url(bucket_path, build_urls_list, 5000))

  def test_find_min_revision_index(self):
    """Tests find_min_revision_index()."""
    revisions_list = [1000, 2000, 3000, 4000]
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 1000), 0)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 2000), 1)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 3000), 2)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 4000), 3)

    self.assertIsNone(revisions.find_min_revision_index(revisions_list, 1))
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 1001), 0)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 2001), 1)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 3001), 2)
    self.assertEqual(revisions.find_min_revision_index(revisions_list, 4001), 3)

  def test_find_max_revision_index(self):
    """Tests find_max_revision_index()."""
    revisions_list = [1000, 2000, 3000, 4000]
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 1000), 0)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 2000), 1)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 3000), 2)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 4000), 3)

    self.assertEqual(revisions.find_max_revision_index(revisions_list, 1), 0)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 1001), 1)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 2001), 2)
    self.assertEqual(revisions.find_max_revision_index(revisions_list, 3001), 3)
    self.assertIsNone(revisions.find_max_revision_index(revisions_list, 4001))

  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_revision_to_branched_from(self, mock_get_url_content):
    """Test revision_to_branched_from() with normal branch."""
    mock_get_url_content.side_effect = self.mock_get_url_content
    val = revisions.revision_to_branched_from('https://test-repository/src.git',
                                              'abcd')
    self.assertEqual('36884', val)

  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_revision_to_branched_from_no_branched_from(self,
                                                      mock_get_url_content):
    """Test revision_to_branched_from() where commit has no branch-from"""
    mock_get_url_content.side_effect = self.mock_get_url_content
    val = revisions.revision_to_branched_from('https://test-repository/src.git',
                                              'f00d')
    self.assertEqual(None, val)

  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_revision_to_branched_from_no_message(self, mock_get_url_content):
    """Test revision_to_branched_from() with no commit message at all"""
    mock_get_url_content.side_effect = self.mock_get_url_content
    val = revisions.revision_to_branched_from('https://test-repository/src.git',
                                              'd00d')
    self.assertEqual(None, val)

  def test_is_valid_revision(self):
    """Test is_valid_revision helper with valid and invalid values."""
    valid_revisions = [
        0,
        '0',
        12345,
        '12345',
        '336903',
        '35dc4dd0e14e3afb4a2c7e319a3f4110e20c7cf2',
        '1.2.3.4',
        'release-1.0_beta',
    ]
    for rev in valid_revisions:
      self.assertTrue(revisions.is_valid_revision(rev), f'{rev!r} is valid')

    for rev in INVALID_REVISIONS + [None, '', '   ']:
      self.assertFalse(revisions.is_valid_revision(rev), f'{rev!r} is invalid')

  @mock.patch(
      'clusterfuzz._internal.build_management.revisions._get_url_content')
  def test_invalid_revisions_rejected(self, mock_get_url_content):
    """Test that revisions that reshape the url are rejected before fetching."""
    for rev in INVALID_REVISIONS + ['']:
      result = revisions.get_component_revisions_dict(rev, SRCMAP_JOB_TYPE)
      self.assertIsNone(result, f'Expected None for revision {rev!r}')
    mock_get_url_content.assert_not_called()

  def test_zero_or_none_revision_returns_empty_dict(self):
    """Test that zero or None revisions return an empty dict."""
    for zero_rev in [0, '0', None]:
      result = revisions.get_component_revisions_dict(zero_rev, SRCMAP_JOB_TYPE)
      self.assertEqual(result, {})


@test_utils.with_cloud_emulators('datastore')
class GetComponentsListTest(unittest.TestCase):
  """Tests get_components_list."""

  def setUp(self):
    helpers.patch_environ(self)

  def test_get_components_list(self):
    """Test get_components_list."""
    data_types.Job(
        name='libfuzzer_asan_libass',
        environment_string=('PROJECT_NAME = libass\n'
                            'HELP_URL = help_url\n')).put()
    revisions_dict = {
        '/src/libass': {
            'url': 'https://github.com/libass/libass.git',
            'rev': '35dc4dd0e14e3afb4a2c7e319a3f4110e20c7cf2',
        },
        '/src/fribidi': {
            'url': 'https://github.com/behdad/fribidi.git',
            'rev': '881b8d891cc61989ab8811b74d0e721f72bf913b',
        }
    }

    expected_components_list = ['/src/libass', '/src/fribidi']
    actual_components_list = revisions.get_components_list(
        revisions_dict, 'libfuzzer_asan_libass')
    self.assertEqual(expected_components_list, actual_components_list)

  def test_get_components_list_main_repo(self):
    """Test get_components_list with a main_repo set."""
    data_types.Job(
        name='libfuzzer_asan_project',
        environment_string=('PROJECT_NAME = project\n'
                            'MAIN_REPO = https://github.com/org/main.git\n'
                            'HELP_URL = help_url\n')).put()
    revisions_dict = {
        '/src/main': {
            'url': 'https://github.com/org/main.git',
            'rev': '35dc4dd0e14e3afb4a2c7e319a3f4110e20c7cf2',
        },
        '/src/project-fuzzing-corpus': {
            'url': 'https://github.com/org/project-fuzzing-corpus.git',
            'rev': '881b8d891cc61989ab8811b74d0e721f72bf913b',
        }
    }

    expected_components_list = ['/src/main', '/src/project-fuzzing-corpus']
    actual_components_list = revisions.get_components_list(
        revisions_dict, 'libfuzzer_asan_project')
    self.assertEqual(expected_components_list, actual_components_list)

  def test_get_components_list_no_exact_matches(self):
    """Test get_components_list (no exact matches)."""
    data_types.Job(
        name='libfuzzer_asan_php',
        environment_string=('PROJECT_NAME = php\n'
                            'HELP_URL = help_url\n')).put()
    revisions_dict = {
        '/src/afl': {
            'type': 'git',
            'url': 'https://github.com/AFLplusplus/AFLplusplus.git',
            'rev': '7cfa690d1c677e04e0935d6ac3c6b94b5fed50ad'
        },
        '/src/PHP-src': {
            'type': 'git',
            'url': 'https://github.com/php/php-src.git',
            'rev': '853b7945bc6c97d7d1643f5f8b22851e323829cd'
        },
        '/src/php-src/oniguruma': {
            'type': 'git',
            'url': 'https://github.com/kkos/oniguruma.git',
            'rev': '2b7b94122c696ffb5ed7fbe9a42c73d4563e3498'
        },
    }

    expected_components_list = [
        '/src/PHP-src', '/src/afl', '/src/php-src/oniguruma'
    ]
    actual_components_list = revisions.get_components_list(
        revisions_dict, 'libfuzzer_asan_php')
    self.assertEqual(expected_components_list, actual_components_list)

    revisions_dict = {
        '/src/afl': {
            'type': 'git',
            'url': 'https://github.com/AFLplusplus/AFLplusplus.git',
            'rev': '7cfa690d1c677e04e0935d6ac3c6b94b5fed50ad'
        },
        '/src/php-src': {
            'type': 'git',
            'url': 'https://github.com/php/php-src.git',
            'rev': '853b7945bc6c97d7d1643f5f8b22851e323829cd'
        },
        '/src/php': {
            'type': 'git',
            'url': 'https://github.com/kkos/oniguruma.git',
            'rev': '2b7b94122c696ffb5ed7fbe9a42c73d4563e3498'
        },
    }

    expected_components_list = ['/src/php', '/src/afl', '/src/php-src']
    actual_components_list = revisions.get_components_list(
        revisions_dict, 'libfuzzer_asan_php')
    self.assertEqual(expected_components_list, actual_components_list)


class DepsToRevisionsDictTest(unittest.TestCase):
  """Tests deps_to_revisions_dict"""

  # General helper function.
  @staticmethod
  def _read_data_file(data_file):
    """Helper function to read the contents of a data file."""
    with open(os.path.join(DATA_DIRECTORY, data_file)) as handle:
      return handle.read()

  def test(self):
    """Test that deps is correctly parsed without exceptions."""
    self.maxDiff = None
    deps_content = self._read_data_file('chromium_deps.txt')
    actual_revisions_dict = revisions.deps_to_revisions_dict(deps_content)
    expected_revisions_dict = ast.literal_eval(
        self._read_data_file('chromium_expected_deps_revisions_dict.txt'))
    self.assertEqual(expected_revisions_dict, actual_revisions_dict)

  def test_bad_deps(self):
    """Test that bad deps is correctly parsed without exceptions."""
    self.maxDiff = None
    deps_content = 'vars = {}'
    actual_revisions_dict = revisions.deps_to_revisions_dict(deps_content)
    self.assertEqual(None, actual_revisions_dict)

  def test_malicious_deps_not_executed(self):
    """Test that malicious python code in DEPS is not executed."""
    malicious_deps = """
import os
os.environ['__MALICIOUS_DEPS_EXEC__'] = 'pwned'
vars = {'chromium_git': 'https://chromium.googlesource.com'}
deps = {'src/safe': Var('chromium_git') + '/safe.git@12345'}
"""
    expected_revisions_dict = {
        'src/safe': {
            'name': 'Safe',
            'rev': '12345',
            'url': 'https://chromium.googlesource.com/safe.git'
        }
    }
    os.environ.pop('__MALICIOUS_DEPS_EXEC__', None)
    actual_revisions_dict = revisions.deps_to_revisions_dict(malicious_deps)
    self.assertNotIn('__MALICIOUS_DEPS_EXEC__', os.environ)
    self.assertEqual(expected_revisions_dict, actual_revisions_dict)

  def test_deps_os_parsed(self):
    """Test that deps_os is correctly parsed."""
    deps_content = """
vars = {'chromium_git': 'https://chromium.googlesource.com'}
deps = {'src/common': Var('chromium_git') + '/common.git@111'}
deps_os = {
    'win': {'src/win_dep': Var('chromium_git') + '/win.git@222'}
}
"""
    expected_revisions_dict = {
        'src/common': {
            'name': 'Common',
            'rev': '111',
            'url': 'https://chromium.googlesource.com/common.git'
        },
        'src/win_dep': {
            'name': 'Win_dep',
            'rev': '222',
            'url': 'https://chromium.googlesource.com/win.git'
        }
    }
    actual_revisions_dict = revisions.deps_to_revisions_dict(deps_content)
    self.assertEqual(expected_revisions_dict, actual_revisions_dict)


class GooglesourceUrlTest(unittest.TestCase):
  """Tests for _is_googlesource_url."""

  def test_is_googlesource_url(self):
    """Test that only https URLs on googlesource.com hosts are accepted."""
    for url in [
        GOOGLESOURCE_DEPS_URL,
        'https://skia.googlesource.com/skia.git/+/abc123?format=JSON',
    ]:
      self.assertTrue(revisions._is_googlesource_url(url), url)  # pylint: disable=protected-access

    for url in [
        'http://chromium.googlesource.com/chromium/src',
        'https://googlesource.com.evil.com/chromium/src',
        'https://chromium.googlesource.com@evil.com/chromium/src',
        'https://cr-rev.appspot.com/_ah/api/crrev/v1/get_numbering',
    ]:
      self.assertFalse(revisions._is_googlesource_url(url), url)  # pylint: disable=protected-access


class FormatRevisionListTest(unittest.TestCase):
  """Tests for format_revision_list."""

  def setUp(self):
    # Components, revisions and urls are set by the build (e.g. srcmap.json).
    self.revisions = [{
        'component': '<img src=1 onerror=alert(1)>',
        'link_text': '<img src=1 onerror=alert(2)>:"2"',
        'link_url': 'https://github.com/x"><img src=1 onerror=alert(3)>',
    }, {
        'component': 'Name',
        'link_text': '<img src=1 onerror=alert(4)>',
    }]

  def test_html_is_escaped(self):
    """Test that values can't inject html."""
    self.assertEqual(
        revisions.format_revision_list(self.revisions),
        '&lt;img src=1 onerror=alert(1)&gt;: <a target="_blank" href="'
        'https://github.com/x&quot;&gt;&lt;img src=1 onerror=alert(3)&gt;">'
        '&lt;img src=1 onerror=alert(2)&gt;:&quot;2&quot;</a><br />'
        'Name: &lt;img src=1 onerror=alert(4)&gt;<br />')

  def test_text_is_not_escaped(self):
    """Test that plain text (e.g. for issue descriptions) is left as is."""
    self.assertEqual(
        revisions.format_revision_list(self.revisions, use_html=False),
        '<img src=1 onerror=alert(1)>: <img src=1 onerror=alert(2)>:"2"\n'
        'Name: <img src=1 onerror=alert(4)>\n')
