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
"""archive tests."""
import io
import ntpath
import os
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import shell
from clusterfuzz._internal.tests.test_libs import helpers

TESTDATA_PATH = os.path.join(os.path.dirname(__file__), 'archive_data')


def _create_test_zip(zip_path, file_entries):
  """Helper to create a test zip file with specified attributes."""
  with zipfile.ZipFile(zip_path, 'w') as zip_file:
    for filename, content, external_attr in file_entries:
      info = zipfile.ZipInfo(filename)
      info.create_system = 3
      info.external_attr = external_attr
      zip_file.writestr(info, content)


class UnpackTest(unittest.TestCase):
  """Unpack tests."""

  def test_unpack_file_with_cwd_prefix(self):
    """Test unpack with trusted=False passes with file having './' prefix."""
    tgz_path = os.path.join(TESTDATA_PATH, 'cwd-prefix.tgz')
    output_directory = tempfile.mkdtemp(prefix='cwd-prefix')
    self.addCleanup(shell.remove_directory, output_directory)
    with archive.open(tgz_path) as reader:
      reader.extract_all(output_directory, trusted=False)

    test_file_path = os.path.join(output_directory, 'test')
    self.assertTrue(os.path.exists(test_file_path))
    self.assertEqual(open(test_file_path).read(), 'abc\n')

  def test_extract(self):
    tar_xz_path = os.path.join(TESTDATA_PATH, 'archive.tar.xz')
    with archive.open(tar_xz_path) as reader:
      self.assertEqual(reader.extracted_size(), 7)

  def test_file_list(self):
    tar_xz_path = os.path.join(TESTDATA_PATH, 'archive.tar.xz')
    with archive.open(tar_xz_path) as reader:
      self.assertCountEqual(
          [f.name for f in reader.list_members()],
          ["archive_dir", "archive_dir/bye", "archive_dir/hi"])

  def test_unpack_absolute_path_traversal(self):
    """Test that unpacking an archive with an absolute path fails."""
    # Create a temporary TAR archive file on disk.
    with tempfile.NamedTemporaryFile(suffix='.tar') as tmp_tar_file:
      malicious_archive_path = tmp_tar_file.name

      # Create a malicious archive with an absolute path payload.
      with tarfile.open(malicious_archive_path, 'w') as tar:
        file_data = b'malicious content'
        # Creating a TarInfo object with an absolute path.
        tarinfo = tarfile.TarInfo(name='/tmp/pwned')
        tarinfo.size = len(file_data)
        tar.addfile(tarinfo, io.BytesIO(file_data))

      output_directory = tempfile.mkdtemp()
      self.addCleanup(shell.remove_directory, output_directory)

      # The function should return False, indicating an error occurred.
      with archive.open(malicious_archive_path) as reader:
        result = reader.extract_all(output_directory, trusted=False)
        self.assertFalse(result)

  def test_zip_extract_permissions_mocked_chmod(self):
    """Test zip extraction only calls chmod when permissions change or execute bit is set."""
    helpers.patch(self, ['os.chmod'])
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      zip_path = tmp_zip_file.name
      _create_test_zip(zip_path, [
          ('exe.sh', b'echo hi', 0o100755 << 16),
          ('reg_644.txt', b'hello', 0o100644 << 16),
          ('reg_640.txt', b'world', 0o100640 << 16),
          ('reg_600.txt', b'secret', 0o100600 << 16),
          ('reg_444.txt', b'read only', 0o100444 << 16),
      ])

      output_directory = tempfile.mkdtemp(prefix='zip-chmod-test')
      self.addCleanup(shell.remove_directory, output_directory)
      with archive.open(zip_path) as reader:
        reader.extract_all(output_directory, trusted=True)

      expected_calls = [
          mock.call(os.path.join(output_directory, 'exe.sh'), 0o750),
          mock.call(os.path.join(output_directory, 'reg_600.txt'), 0o640),
      ]
      self.mock.chmod.assert_has_calls(expected_calls, any_order=True)
      self.assertEqual(self.mock.chmod.call_count, 2)

  def test_zip_extract_permissions_filesystem(self):
    """Test actual filesystem execution bits when extracting a zip archive."""
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      zip_path = tmp_zip_file.name
      _create_test_zip(zip_path, [
          ('exe.sh', b'echo hi', 0o100755 << 16),
          ('reg.txt', b'hello', 0o100644 << 16),
      ])

      output_directory = tempfile.mkdtemp(prefix='zip-fs-test')
      self.addCleanup(shell.remove_directory, output_directory)
      with archive.open(zip_path) as reader:
        reader.extract_all(output_directory, trusted=True)

      exe_path = os.path.join(output_directory, 'exe.sh')
      reg_path = os.path.join(output_directory, 'reg.txt')

      self.assertTrue(os.access(exe_path, os.X_OK))
      self.assertFalse(os.access(reg_path, os.X_OK))
      self.assertEqual(os.stat(exe_path).st_mode & 0o777, 0o750)

  def test_zip_unpack_absolute_path_traversal(self):
    """Test that unpacking a zip archive with an absolute path fails when untrusted."""
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      malicious_archive_path = tmp_zip_file.name

      with zipfile.ZipFile(malicious_archive_path, 'w') as zip_file:
        info = zipfile.ZipInfo('/tmp/pwned')
        zip_file.writestr(info, b'malicious content')

      output_directory = tempfile.mkdtemp()
      self.addCleanup(shell.remove_directory, output_directory)

      with archive.open(malicious_archive_path) as reader:
        result = reader.extract_all(output_directory, trusted=False)
        self.assertFalse(result)


class ArchiveReaderTest(unittest.TestCase):
  """Tests for the archive.iterator function."""

  def test_tar_xz(self):
    """Test that a .tar.xz file is handled properly by iterator()."""
    tar_xz_path = os.path.join(TESTDATA_PATH, 'archive.tar.xz')
    expected_results = {'archive_dir/hi': b'hi\n', 'archive_dir/bye': b'bye\n'}
    with archive.open(tar_xz_path) as reader:
      actual_results = {}
      for member in reader.list_members():
        if not member.is_dir:
          with reader.open(member.name) as f:
            actual_results[member.name] = f.read()
      self.assertEqual(actual_results, expected_results)

  def test_cwd_prefix(self):
    """Test that a .tgz file with cwd prefix is handled."""
    tgz_path = os.path.join(TESTDATA_PATH, 'cwd-prefix.tgz')
    expected_results = {'./test': b'abc\n'}
    with archive.open(tgz_path) as reader:
      actual_results = {}
      for member in reader.list_members():
        if not member.is_dir:
          with reader.open(member.name) as f:
            actual_results[member.name] = f.read()
      self.assertEqual(actual_results, expected_results)

  def test_tar_xz_broken_links(self):
    """Test that a .tar file with broken links is handled properly by
    iterator()."""
    helpers.patch(self, ['clusterfuzz._internal.metrics.logs.warning'])

    archive_name = 'broken-links.tar.xz'
    archive_path = os.path.join(TESTDATA_PATH, archive_name)
    with archive.open(archive_path) as reader:

      # Get the results we expect from iterator().
      actual_results = []
      for file in reader.list_members():
        # This means we can read the file.
        handle = reader.try_open(file.name)
        if handle is not None:
          actual_results.append((file.name, file.size_bytes, handle.read()))
          handle.close()
        else:
          actual_results.append((file.name, file.size_bytes, None))

      # Check that iterator returns what we expect it to.
      expected_results = [
          ('testdir', 0, None),
          ('testdir/1', 0, None),
          ('testdir/1/a', 12, b'hello world\n'),
          ('testdir/2', 0, None),
          ('testdir/2/c', 0, b'hello world\n'),  # Working link
          ('testdir/2/a', 0, None),
          ('testdir/2/b', 0, None)
      ]

      self.assertEqual(expected_results, actual_results)

  def test_zip(self):
    """Test that a .zip file is handled properly by list_members() and open()."""
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      zip_path = tmp_zip_file.name
      _create_test_zip(zip_path, [
          ('archive_dir/hi', b'hi\n', 0o100644 << 16),
          ('archive_dir/bye', b'bye\n', 0o100644 << 16),
      ])

      expected_results = {
          'archive_dir/hi': b'hi\n',
          'archive_dir/bye': b'bye\n'
      }
      with archive.open(zip_path) as reader:
        actual_results = {}
        for member in reader.list_members():
          self.assertEqual(member.mode, 0o644)
          if not member.is_dir:
            with reader.open(member.name) as f:
              actual_results[member.name] = f.read()
        self.assertEqual(actual_results, expected_results)

  def test_root_dir_uses_forward_slashes(self):
    """Tests that root_dir() joins path components with '/' whatever the host
    OS, since archive member names always use '/'."""
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      zip_path = tmp_zip_file.name
      _create_test_zip(zip_path, [
          ('top/sub/a.txt', b'a', 0o100644 << 16),
          ('top/sub/b/c.txt', b'c', 0o100644 << 16),
      ])

      with archive.open(zip_path) as reader:
        self.assertEqual(reader.root_dir(), 'top/sub')
        with helpers.emulate_host_os(ntpath, (archive,)):
          self.assertEqual(reader.root_dir(), 'top/sub')


class FlagsMemberMatchingTest(unittest.TestCase):
  """Tests for archive flags-<suffix> matching helpers."""

  def test_is_matching_flags_member_variants(self):
    """Tests cross-platform normalization, zip/tar quirks, and path variants."""
    matching_cases = [
        ('flags-x', 'fuzz-x'),
        ('sub/flags-x', 'sub/fuzz-x'),
        ('./sub/a/../flags-x', 'sub/fuzz-x'),
        (r'sub\flags-x', r'sub\fuzz-x'),
        ('FLAGS-X', 'fuzz-x'),
        ('SUB/Flags-x', 'sub/fuzz-x'),
        ('flags-x ', 'fuzz-x'),
        ('flags-x.', 'fuzz-x'),
        ('dir/flags-x', 'fuzz-x'),
        ('flags-', 'fuzz-'),
        ('flags-e\u0301', 'fuzz-\u00e9'),
        ('\ufb02ags-x', 'fuzz-x'),
        ('flags-x/..', 'fuzz-x'),
        ('flags-x/...', 'fuzz-x'),
        ('flags-x/ ', 'fuzz-x'),
        ('flags-x/ . ', 'fuzz-x'),
        ('sub/flags-x/..', 'sub/fuzz-x'),
        ('sub/flags-x/...', 'sub/fuzz-x'),
        ('sub/flags-x/ /dummy', 'sub/fuzz-x'),
        ('flags-x/dummy', 'fuzz-x'),
        ('flags-a$(id)/dummy', 'fuzz-a$(id)'),
        ('dir$(id)/flags-1/dummy', 'dir$(id)/fuzz-1'),
        ('flags-x///..', 'fuzz-x'),
        ('flags-x/./..', 'fuzz-x'),
        ('c:flags-x', 'fuzz-x'),
        ('//a/flags-x', 'fuzz-x'),
        ('flags-x::$DATA', 'fuzz-x'),
        ('flags-x', 'fuzz-x::$DATA'),
        ('flags-x', r'c:\afuzz-x::$DATA'),
        ('c:flags-x::$DATA/..', 'fuzz-x'),
        ('flags-a:b', 'fuzz-a:b'),
        ('flags-a?b', 'fuzz-a_b'),
        ('flags-a*b', 'fuzz-a_b'),
        ('flags-a:b', 'fuzz-a_b'),
        ('flags-x', r'c:\afuzz-x'),
        ('flags-x', '/abcfuzz-x'),
        ('flags-x', '/a/bfuzz-x'),
        ('flags-x\x00', 'fuzz-x'),
        ('flags-x', 'fuzz-x\x00'),
    ]
    for member_name, testcase_path in matching_cases:
      with self.subTest(member=member_name, testcase=testcase_path):
        self.assertTrue(
            archive.is_matching_flags_member(member_name, testcase_path))

  def test_extract_all_empty_members_extracts_nothing(self):
    """Tests that passing an explicit empty members list extracts nothing."""
    with tempfile.NamedTemporaryFile(suffix='.zip') as tmp_zip_file:
      _create_test_zip(tmp_zip_file.name, [
          ('a.txt', b'hello', 0o100644 << 16),
      ])
      output_directory = tempfile.mkdtemp(prefix='zip-empty-members-')
      self.addCleanup(shell.remove_directory, output_directory)

      with archive.open(tmp_zip_file.name) as reader:
        self.assertTrue(reader.extract_all(output_directory, members=[]))

      self.assertEqual([], os.listdir(output_directory))

  def test_is_matching_flags_member_non_matching_and_hostile(self):
    """Tests non-matching files and hostile inputs return False safely."""
    non_matching_cases = [
        ('flags-helper.js', 'index.html'),
        ('fuzz-dir/flags-helper.js', 'fuzz-dir/index.html'),
        ('flags-other/dummy', 'fuzz-x'),
        ('flags-testcase-123.html',
         '/mnt/scratch0/bot/inputs/clusterfuzz-testcase-123.html'),
        ('flags-y', 'fuzz-x'),
        ('flags-x', 'FUZZ-x'),
        ('fuzz-x', 'fuzz-x'),
        ('flags-y\x00', 'fuzz-x'),
        ('', 'fuzz-x'),
        ('flags-x', ''),
        ('/', 'fuzz-x'),
        ('.', 'fuzz-x'),
        ('..', 'fuzz-x'),
        (None, 'fuzz-x'),
        ('flags-x', None),
        (b'flags-x', 'fuzz-x'),
    ]
    for member_name, testcase_path in non_matching_cases:
      with self.subTest(member=member_name, testcase=testcase_path):
        self.assertFalse(
            archive.is_matching_flags_member(member_name, testcase_path))

  def test_is_flags_member_for_testcase_tar_linkname(self):
    """Tests matching tar symlink/hardlink targets via ArchiveMemberInfo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as tf:
      link = tarfile.TarInfo('evil')
      link.type = tarfile.SYMTYPE
      link.linkname = 'flags-x'
      tf.addfile(link)
      safe = tarfile.TarInfo('other')
      safe.type = tarfile.SYMTYPE
      safe.linkname = 'resource.js'
      tf.addfile(safe)
    buf.seek(0)

    with archive.open('test.tar', buf) as reader:
      members = reader.list_members()

    self.assertEqual(2, len(members))
    self.assertTrue(archive.is_flags_member_for_testcase(members[0], 'fuzz-x'))
    self.assertFalse(archive.is_flags_member_for_testcase(members[1], 'fuzz-x'))
