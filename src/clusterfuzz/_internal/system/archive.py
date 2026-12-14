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
"""Functions for handling archives."""

import abc
import dataclasses
import io
import ntpath
import os
import posixpath
import tarfile
from typing import BinaryIO
from typing import Callable
from typing import List
from typing import Optional
from typing import Union
import unicodedata
import zipfile

import requests

from clusterfuzz._internal.metrics import logs

FILE_ATTRIBUTE = '0o10'
SYMLINK_ATTRIBUTE = '0o12'

# File extensions for archive files.
ZIP_FILE_EXTENSIONS = ['.zip']
TAR_FILE_EXTENSIONS = [
    '.tar', '.tar.bz2', '.tar.gz', '.tb2', '.tbz', '.tbz2', '.tgz'
]
LZMA_FILE_EXTENSIONS = ['.tar.lzma', '.tar.xz']

ARCHIVE_FILE_EXTENSIONS = (
    ZIP_FILE_EXTENSIONS + TAR_FILE_EXTENSIONS + LZMA_FILE_EXTENSIONS)

# This is the size of the internal buffer that we're using to cache HTTP
# range bytes.
HTTP_BUFFER_SIZE = 50 * 1024 * 1024  # 50 MB
HTTP_REQUEST_TIMEOUT = 5  # 5 seconds

StrBytesPathLike = Union[str, bytes, os.PathLike]
MatchCallback = Callable[[str], bool]


def _is_attempting_path_traversal(archive_name: StrBytesPathLike,
                                  output_dir: StrBytesPathLike,
                                  filename: StrBytesPathLike) -> bool:
  """Detects whether there is a path traversal attempt.

  Args:
      archive_name: the name of the archive.
      output_dir: the output directory.
      filename: the name of the file being checked.

  Returns:
      Whether there is a path traversal attempt
  """
  output_dir = os.path.realpath(output_dir)
  if os.path.isabs(filename):
    logs.error('Directory traversal attempted while unpacking archive %s '
               '(absolute file path=%s). Aborting.' % (archive_name, filename))
    return True

  real_file_path = os.path.realpath(os.path.join(output_dir, filename))
  if (not real_file_path.startswith(output_dir + os.sep) and
      real_file_path != output_dir):
    logs.error(
        'Directory traversal attempted while unpacking archive %s '
        '(file path=%s, real file path=%s). Aborting.' %
        (archive_name, os.path.join(output_dir, filename), real_file_path))
    return True

  return False


_FUZZ_PREFIX = 'fuzz-'
_FLAGS_PREFIX = 'flags-'
_WINDOWS_ILLEGAL_CHARS_TABLE = str.maketrans(':<>|"?*', '_______')


def _normalize_component(name: str) -> str:
  """Normalizes a filename component across POSIX/Windows/macOS quirks."""
  return unicodedata.normalize('NFC', name).rstrip(' .').casefold()


def _candidate_components(path: str,
                          strip_ads: bool = False,
                          all_components: bool = False) -> set[str]:
  """Returns path components |path| could resolve to across extractors."""
  _, path_no_drive = ntpath.splitdrive(path)
  unified_paths = {path.replace('\\', '/')}
  if path_no_drive:
    unified_paths.add(path_no_drive.replace('\\', '/'))

  raw_names = set()
  for unified in unified_paths:
    # Standard POSIX normalization (tar / os.path).
    norm_parts = [
        p for p in posixpath.normpath(unified).lstrip('/').split('/')
        if p not in ('', '.', '..')
    ]
    # zipfile._extract_member drops '', '.', and '..' segments instead of
    # collapsing '..', so 'flags-x/..' extracts as 'flags-x'.
    zip_parts = [p for p in unified.split('/') if p not in ('', '.', '..')]

    # zipfile._sanitize_windows_name / Win32 translate illegal characters to '_'
    # and strip trailing spaces and dots from each path segment (e.g.
    # 'flags-x/...' or 'flags-x/ ' -> 'flags-x', 'flags-a?b' -> 'flags-a_b').
    win_sanitized = unified.translate(_WINDOWS_ILLEGAL_CHARS_TABLE)
    win_parts = [
        p.rstrip(' .')
        for p in win_sanitized.split('/')
        if p not in ('', '.', '..')
    ]
    win_parts = [p for p in win_parts if p]

    for parts in (norm_parts, zip_parts, win_parts):
      if not parts:
        continue
      if all_components:
        raw_names.update(parts)
      else:
        raw_names.add(parts[-1])

  candidates = set()
  for name in raw_names:
    variants = [name]
    if '\x00' in name:
      prefix = name.split('\x00', 1)[0]
      if prefix:
        variants.append(prefix)
    for variant in variants:
      candidates.add(variant)
      if strip_ads and ':' in variant:
        # NTFS alternate data streams (e.g. "flags-x::$DATA") write to
        # "flags-x".
        candidates.add(variant.split(':', 1)[0])
  return candidates


def _expected_flags_names(testcase_path: str) -> set[str]:
  """Returns normalized flags-<suffix> names |testcase_path| could load."""
  if not isinstance(testcase_path, str) or not testcase_path:
    return set()

  unified = testcase_path.replace('\\', '/')
  is_absolute = (
      testcase_path[1:3] == ':\\' or testcase_path.startswith(('/', '\\')) or
      bool(ntpath.splitdrive(testcase_path)[0]))

  candidate_bases = set(_candidate_components(testcase_path, strip_ads=True))
  if is_absolute and '/bot/' not in unified and len(unified) > 4:
    # setup._get_testcase_file_and_path slices absolute paths lacking '/bot/'
    # at [-1 + len('/bot/'):] == [4:], turning e.g. 'c:\afuzz-x' or '/abcfuzz-x'
    # into '<ROOT>/bot/fuzz-x'.
    candidate_bases.update(_candidate_components(unified[4:], strip_ads=True))

  expected = set()
  for base in candidate_bases:
    if base.startswith(_FUZZ_PREFIX):
      expected.add(
          _normalize_component(_FLAGS_PREFIX + base[len(_FUZZ_PREFIX):]))
  return expected


def is_matching_flags_member(member_name: str, testcase_path: str) -> bool:
  """Returns whether |member_name| is a flags file for |testcase_path|."""
  if not isinstance(member_name, str) or not member_name:
    return False
  expected = _expected_flags_names(testcase_path)
  if not expected:
    return False

  member_candidates = {
      _normalize_component(name) for name in _candidate_components(
          member_name, strip_ads=True, all_components=True)
  }
  return bool(expected & member_candidates)


@dataclasses.dataclass
class ArchiveMemberInfo:
  """Represents an archive member. A member can either be a file or a directory.
  Members:
    name: the name of the archive member. It can represent a file or a directory
    name.
    is_dir: whether this member is a directory.
    size_bytes: the extracted size of the member.
    mode: the mode of the member (file system attributes).
    linkname: link target for tar symlink/hardlink members, if any.
  """
  name: str
  is_dir: bool
  size_bytes: int
  mode: int
  linkname: str = ''


def is_flags_member_for_testcase(member: ArchiveMemberInfo,
                                 testcase_path: str) -> bool:
  """Returns whether |member| names or links to a flags file for
  |testcase_path|."""
  if is_matching_flags_member(getattr(member, 'name', ''), testcase_path):
    return True
  linkname = getattr(member, 'linkname', '')
  return bool(linkname and is_matching_flags_member(linkname, testcase_path))


class ArchiveReader(abc.ABC):
  """Abstract class for representing an archive reader.

  Archive member names, and paths derived from them such as `root_dir()`,
  always use '/' as the separator, no matter the host OS. Use `posixpath` rather
  than `os.path` (which is `ntpath` on Windows and produces '\\') when
  manipulating archive-internal paths.
  """

  def __enter__(self):
    return self

  def __exit__(self, *args):
    self.close()

  @abc.abstractmethod
  def list_members(self) -> List[ArchiveMemberInfo]:
    """Lists all members contained in the archives.

    Returns:
        List[ArchiveMemberInfo]: All the archive members
    """
    raise NotImplementedError

  @abc.abstractmethod
  def extract(self,
              member: str,
              path: Union[str, os.PathLike],
              trusted: bool = False) -> str:
    """Extracts `member` out of the archive to the provided path.
    If `member` is a directory in the archive, only the directory itself will
    be extracted, not its content.

    Args:
        member: the member name
        path: the path where the member should be extracted.
        trusted: whether the archive is trusted.

    Returns:
        The path to the extracted member
    """
    raise NotImplementedError

  @abc.abstractmethod
  def open(self, member: str) -> BinaryIO:
    """Opens `member`.

    Args:
        member: the member name

    Returns:
        a file-like object that can be `read`.
    """
    raise NotImplementedError

  @abc.abstractmethod
  def close(self) -> None:
    """Closes the archive.
    """
    raise NotImplementedError

  def extract_all(self,
                  path: Union[str, os.PathLike],
                  members: Optional[List[str]] = None,
                  trusted: bool = False) -> bool:
    """Extract the whole archive content or the members listed in `members`.

    Args:
        path: the path where the members should be extracted.
        members: the member names.
        trusted: whether the archive is trusted or not.

    Returns:
        whether the extraction was successful.
    """
    if members is None:
      members = [f.name for f in self.list_members()]

    archive_file_unpack_count = 0
    archive_file_total_count = len(members)
    error_occurred = False
    for file in members:
      error_occurred |= self.extract(
          member=file, path=path, trusted=trusted) is None
      # Keep heartbeat happy by updating with our progress.
      archive_file_unpack_count += 1
      if archive_file_unpack_count % 1000 == 0:
        logs.info('Unpacked %d/%d.' % (archive_file_unpack_count,
                                       archive_file_total_count))
    logs.info('Unpacked %d/%d. Done.' % (archive_file_unpack_count,
                                         archive_file_total_count))

    return not error_occurred

  def try_open(self, member: str) -> Optional[BinaryIO]:
    """Tries to open the archive. Does not throw.

    Args:
        member: the member name

    Returns:
        a file-like object that can be `read` or None if an error occured.
    """
    try:
      return self.open(member)
    except:
      return None

  def get_first_file_matching(self, search_string: str) -> str:
    """Gets the name of the first matching member.

    Args:
        search_string: the string to be searched for.

    Returns:
        the member name that matched.
    """
    for file in self.list_members():
      if file.name.startswith('__MACOSX/'):
        # Exclude MAC resource forks.
        continue

      if search_string in file.name:
        return file.name
    return None

  def extracted_size(self, file_match_callback: MatchCallback = None) -> int:
    """Gets the total extracted size of the files matched by
    file_match_callback. If file_match_callback is None, gets the extracted
    size of the whole archive.

    Args:
        file_match_callback: the file matching callback.

    Returns:
        the sum of the extract size in bytes of members matched with the
        callback. If the callback isn't specified, returns the extracted size
        of the whole archive.
    """
    return sum(f.size_bytes
               for f in self.list_members()
               if not file_match_callback or file_match_callback(f.name))

  def root_dir(self) -> str:
    """Returns the root directory of this archive. If there is None, returns an
    empty string.
    """
    if not self.list_members():
      return ''
    return posixpath.commonpath([f.name for f in self.list_members()])

  def file_exists(self, path: str) -> bool:
    """Returns whether the path exists in the archive. The path must exactly
    match.

    Args:
        path: the path

    Returns:
        bool: whether the archive contains the file.
    """
    members = self.list_members()
    return any(member.name == path for member in members)


class TarArchiveReader(ArchiveReader):
  """A tar archive reader. Currently supports TAR and TAR_LZMA archives.
  """

  def __init__(self,
               archive_path: Union[str, os.PathLike],
               file_obj: BinaryIO = None) -> None:
    if file_obj:
      self._archive = tarfile.open(fileobj=file_obj)
    else:
      archive_type = get_archive_type(archive_path)
      mode = 'r' if archive_type == ArchiveType.TAR else 'r:xz'
      self._archive = tarfile.open(archive_path, mode=mode)
    self._archive_path = archive_path

  def list_members(self) -> List[ArchiveMemberInfo]:
    return [
        ArchiveMemberInfo(
            name=f.name,
            is_dir=f.isdir(),
            size_bytes=f.size,
            mode=f.mode,
            linkname=f.linkname or '') for f in self._archive.getmembers()
    ]

  def open(self, member: str):
    return self._archive.extractfile(member)

  def close(self) -> None:
    self._archive.close()

  def extract(self,
              member: str,
              path: Union[str, os.PathLike],
              trusted: bool = False):
    # If the output directory is a symlink, get its actual path since we will be
    # doing directory traversal checks later when unpacking the archive.
    output_directory = os.path.realpath(path)

    if not trusted:
      if (_is_attempting_path_traversal(self._archive_path, output_directory,
                                        member)):
        return None

    self._archive.extract(member=member, path=output_directory)
    return os.path.realpath(os.path.join(output_directory, member))


class ZipArchiveReader(ArchiveReader):
  """A zip archive reader.
  """

  def __init__(self, file) -> None:
    self._zip_archive = zipfile.ZipFile(file, mode='r')

  def list_members(self) -> List[ArchiveMemberInfo]:
    return [
        ArchiveMemberInfo(
            name=f.filename,
            is_dir=f.is_dir(),
            size_bytes=f.file_size,
            mode=(f.external_attr >> 16) & 0o7777)
        for f in self._zip_archive.infolist()
    ]

  def open(self, member):
    return self._zip_archive.open(name=member)

  def close(self) -> None:
    self._zip_archive.close()

  def extract(self,
              member: str,
              path: Union[str, os.PathLike],
              trusted: bool = False):
    # If the output directory is a symlink, get its actual path since we will be
    # doing directory traversal checks later when unpacking the archive.
    output_directory = os.path.realpath(path)

    # If the archive is not trusted, do file path checks to make
    # sure this archive is safe and is not attempting to do path
    # traversals.
    if not trusted:
      if (_is_attempting_path_traversal(self._zip_archive.filename,
                                        output_directory, member)):
        return None

    try:
      extracted_path = self._zip_archive.extract(member, output_directory)

      # Preserve permissions for regular files. 640 is the default
      # permission for extract. If we need execute permission, we need
      # to chmod it explicitly. Also, get rid of suid bit for security
      # reasons.
      external_attr = self._zip_archive.getinfo(member).external_attr >> 16
      if oct(external_attr).startswith(FILE_ATTRIBUTE):
        old_mode = external_attr & 0o7777
        new_mode = external_attr & 0o777
        new_mode |= 0o440
        needs_execute_permission = external_attr & 0o100

        if new_mode != old_mode or needs_execute_permission:
          # Default extract condition is 640 which is safe.
          # |new_mode| might have read+write+execute bit for
          # others, so remove those.
          new_mode &= 0o770

          os.chmod(extracted_path, new_mode)

      # Create symlink if needed (only on unix platforms).
      if (trusted and hasattr(os, 'symlink') and
          oct(external_attr).startswith(SYMLINK_ATTRIBUTE)):
        symlink_source = self._zip_archive.read(member)
        if os.path.exists(extracted_path):
          os.remove(extracted_path)
        os.symlink(symlink_source, extracted_path)

      return extracted_path
    except Exception as e:
      # In case of errors, we try to extract whatever we can without errors.
      logs.warning('An error occured while extracting %s from the archive: %s.'
                   % (member, repr(e)))
      return None


class ArchiveError(Exception):
  """ArchiveError"""


def open(  # pylint: disable=redefined-builtin
    archive_path: str,
    file_obj: Optional[BinaryIO] = None) -> ArchiveReader:
  """Opens the archive and gets the appropriate archive reader based on the
  `archive_path`. If `file_obj` is not none, the binary file-like object will be
  used to read the archive instead of opening `archive_path`.

  Args:
      archive_path: the path to the archive.
      file_obj: a file-like object containing the archive.

  Raises:
      If the file could not be opened or if the archive type cannot be handled.
      See `is_archive()` to check whether the archive type is handled.

  Returns:
      the archive reader.
  """
  archive_type = get_archive_type(archive_path)
  if archive_type == ArchiveType.ZIP:
    return ZipArchiveReader(file_obj or archive_path)
  if archive_type in (ArchiveType.TAR_LZMA, ArchiveType.TAR):
    return TarArchiveReader(archive_path, file_obj=file_obj)
  raise ArchiveError('Unhandled archive type.')


class ArchiveType:
  """Type of the archive."""
  UNKNOWN = 0
  ZIP = 1
  TAR = 2
  TAR_LZMA = 3


@dataclasses.dataclass
class CacheBlock:
  """Represents a cache entry for the HttpZipFile.
  Members:
    start: the start of the byte range in the file.
    end: the end of the byte range in the file (inclusive).
    content: the sequence of bytes for this range.
  """
  start: int
  end: int
  content: bytes


class HttpZipFile(io.IOBase):
  """This class is a very simple file-like object representation of a zip file
  over HTTP.
  It uses the 'Accept-Ranges' feature of HTTP to fetch parts (or all) of the
  file.
  See https://docs.python.org/3/glossary.html#term-file-like-object for the
  definition of a file-like object.
  """

  @staticmethod
  def is_uri_compatible(uri: str) -> bool:
    try:
      res = requests.head(uri, timeout=HTTP_REQUEST_TIMEOUT)
      return res.headers.get('Accept-Ranges') is not None
    except Exception as e:
      logs.warning(f'Request to {uri} failed: {e}')
      return False

  def __init__(self, uri: str):
    self.uri = uri
    self.session = requests.Session()
    # This slows down the overall performances, because compressing something
    # that's already encoded is unlikely to shrink its size, and we'll just
    # waste time decoding the data twice.
    self.session.headers.pop('Accept-Encoding')
    resp = self.session.head(self.uri)
    self.file_size = int(resp.headers.get('Content-Length', default=0))
    self._current_block = CacheBlock(0, 0, b'')
    self._pos = 0
    self._read_bytes = 0
    assert resp.headers.get('Accept-Ranges') is not None

  def close(self):
    logs.info('HttpZipFile: read %d / %d (bytes) from %s' %
              (self._read_bytes, self.file_size, self.uri))
    super().close()

  def seekable(self) -> bool:
    """Whether this is seekable."""
    return True

  def readable(self) -> bool:
    """Whether this stream is readable."""
    return True

  def seek(self, offset: int, from_what: int = 0) -> int:
    """Provides a seek implementation.

    Args:
        offset: the offset
        from_what: from where the offset should be computed. Defaults to 0.
    """
    if from_what == 0:
      self._pos = offset
    elif from_what == 1:
      self._pos = self._pos + offset
    else:
      self._pos = self.file_size + offset
    self._pos = max(min(self._pos, self.file_size), 0)
    return self._pos

  def tell(self) -> int:
    """Provides a tell implementation. Returns the current cursor position.

    Returns:
        the current cursor position.
    """
    return self._pos

  def _fetch_from_http(self, start: int, end: int) -> bytes:
    """Fetches the bytes from the HTTP URI using the ranges.

    Args:
        start: the start of the range.
        end (int): the end of the range (inclusive).

    Returns:
        the read bytes.
    """
    resp = self.session.get(self.uri, headers={'Range': f'bytes={start}-{end}'})
    self._read_bytes += (end - start + 1)
    return resp.content

  def _fetch_from_cache(self, start: int, end: int) -> bytes:
    """Fetches the bytes from the cache. If the cache does not contain the
    bytes, it will read bytes from HTTP and cache the result.

    Args:
        start: the start of the range.
        end: the end of the range (inclusive).

    Returns:
        the read bytes.
    """
    if self._current_block.start > start or self._current_block.end < end:
      # We're reading at most `HTTP_BUFFER_SIZE` from the HTTP range request.
      read_ahead_end = min(self.file_size - 1, start + HTTP_BUFFER_SIZE - 1)
      self._current_block = CacheBlock(
          start, read_ahead_end, self._fetch_from_http(start, read_ahead_end))
    inner_start = start - self._current_block.start
    inner_end = end - self._current_block.start
    return self._current_block.content[inner_start:inner_end + 1]

  def read(self, size: Optional[int] = -1) -> bytes:
    """Read into this file-object.

    Args:
        size: the size of the read. If not specified, reads all.

    Returns:
        the read bytes.
    """
    if not size or size == -1:
      size = self.file_size - self._pos
    read_size = min(self.file_size - self._pos, size)
    end_range = self._pos + read_size - 1
    # If the request if greater than the buffer size, we're not caching
    # the request, because it is likely that we are trying to read a big
    # file in the archive, in which case it's unlikely that we read it again
    # in a subsequent read. For small reads, however, it is likely that we are,
    # for example, unpacking a whole directory. In this case, reading ahead
    # helps reducing the number of HTTP requests that are being made.
    if read_size > HTTP_BUFFER_SIZE:
      content = self._fetch_from_http(self._pos, end_range)
    else:
      content = self._fetch_from_cache(self._pos, end_range)
    self._pos += read_size
    return content

  def read1(self, size: Optional[int] = -1) -> bytes:
    """Read into the file-object in at most on system call.
    This is exactly similar to the read implementation in our case.

    Args:
        size: The size to read. Defaults to -1.

    Returns:
        the read bytes.
    """
    return self.read(size)


def get_archive_type(archive_path: str) -> ArchiveType:
  """Get the type of the archive.

  Args:
      archive_path: the path to the archive.

  Returns:
      the type of the archive, or ArchiveType.UNKNOWN if unknown.
  """

  def has_extension(extensions):
    """Returns True if |archive_path| endswith an extension in |extensions|."""
    for extension in extensions:
      if archive_path.endswith(extension):
        return True
    return False

  if has_extension(ZIP_FILE_EXTENSIONS):
    return ArchiveType.ZIP

  if has_extension(TAR_FILE_EXTENSIONS):
    return ArchiveType.TAR

  if has_extension(LZMA_FILE_EXTENSIONS):
    return ArchiveType.TAR_LZMA

  return ArchiveType.UNKNOWN


def is_archive(filename: str) -> bool:
  """Return true if the file is an archive.

  Args:
      filename: the path to a file.

  Returns:
      whether the provided file is an archive.
  """
  return get_archive_type(filename) != ArchiveType.UNKNOWN
