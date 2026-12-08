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

#===- lib/asan/scripts/asan_symbolize.py -----------------------------------===#
#
#                     The LLVM Compiler Infrastructure
#
# This file is distributed under the University of Illinois Open Source
# License. See LICENSE.TXT for details.
#
#===------------------------------------------------------------------------===#

#
# This file has local modifications needed for ClusterFuzz project.
#

# Disable all pylint warnings/errors as this is based on external code.
# pylint: disable-all

import collections
import os
import re
import struct
import subprocess
import sys
import threading

from clusterfuzz._internal.base import utils
from clusterfuzz._internal.google_cloud_utils import storage
from clusterfuzz._internal.metrics import logs
from clusterfuzz._internal.platforms.android import fetch_artifact
from clusterfuzz._internal.platforms.android import settings
from clusterfuzz._internal.platforms.android import symbols_downloader
from clusterfuzz._internal.platforms.linux import lkl
from clusterfuzz._internal.platforms.linux.lkl import constants as lkl_constants
from clusterfuzz._internal.system import archive
from clusterfuzz._internal.system import environment
from clusterfuzz._internal.system import shell

try:
  import pty
  import termios
except ImportError:
  # Applies only on unix platforms.
  pass

stack_inlining = 'false'
llvm_symbolizer_path = ''
pipes = []
symbolizers = {}

# 0 0x7f6e35cf2e45  (/blah/foo.so+0x11fe45)
STACK_TRACE_LINE_REGEX = re.compile(
    r'^( *#([0-9]+) *)(0x[0-9a-fA-F]+) *\((.+?)\+(0x[0-9a-fA-F]+)\)')
_APK_OFFSET_SUFFIX_REGEX = re.compile(r'\s+\(offset\s+(0x[0-9a-fA-F]+)\)')
# [    0.058680] #0 [<0x000000000062a66a>] print_address_description+0x6a/0x5c0
STACK_TRACE_LINE_REGEX_LKL = re.compile(
    r'^\[ *\d+\.\d+\]( *#([0-9]+) *)\[\<([x0-9a-fA-F]+)\>\] *'
    r'\(?(([\w]+)\+([\w]+)/[\w]+)\)?')
# uSP+0x7c80: 0x00000000000922a8 libc_start_main_stage2+0x3c/0x40
STACK_TRACE_LINE_TRUSTY = re.compile(
    r'(^kSP|^uSP)\+([a-zA-Z0-9]{6}): (0x[a-fA-F0-9]{16})')


def get_pe_image_base_and_size(binary_path):
  """Returns (ImageBase, SizeOfImage) from the PE header of |binary_path|, or
  None if it can't be read. See
  https://learn.microsoft.com/en-us/windows/win32/debug/pe-format."""
  try:
    with open(binary_path, 'rb') as f:
      # The DOS header has the file offset of the PE signature at 0x3c.
      f.seek(0x3c)
      f.seek(struct.unpack('<I', f.read(4))[0])
      # Signature (4 bytes) and file header (20 bytes), then optional header.
      signature, optional_header = f.read(4), f.read(20 + 60)[20:]

    if signature != b'PE\0\0':
      return None
    # ImageBase is 4 bytes at offset 28 in PE32, 8 bytes at offset 24 in PE32+.
    magic = struct.unpack_from('<H', optional_header)[0]
    image_base_format = {0x10b: '<28xI', 0x20b: '<24xQ'}[magic]
    image_base = struct.unpack_from(image_base_format, optional_header)[0]
    size_of_image = struct.unpack_from('<56xI', optional_header)[0]
    return image_base, size_of_image
  except (OSError, ValueError, KeyError, struct.error):
    # The file is missing, unreadable, truncated or not a PE file.
    return None


def add_pe_image_base_if_missing(binary, offset):
  """Returns |offset| in the PE file |binary|, with ImageBase added if it is
  missing.

  llvm-symbolizer expects ImageBase + RVA rather than a plain RVA. The
  sanitizer runtime reads ImageBase from the module on disk at crash time,
  which fails in tightly sandboxed processes (e.g. Chrome renderers). In that
  case it reports the plain RVA, which llvm-symbolizer can't symbolize.
  """
  image_base_and_size = get_pe_image_base_and_size(binary)
  if not image_base_and_size:
    return offset

  # An offset that includes ImageBase is in
  # [ImageBase, ImageBase + SizeOfImage), and a plain RVA is in
  # [0, SizeOfImage). These don't overlap when ImageBase >= SizeOfImage, so an
  # offset in the latter range is unambiguously a plain RVA.
  image_base, size_of_image = image_base_and_size
  offset_value = int(offset, 16)
  if image_base >= size_of_image and offset_value < size_of_image:
    return '0x%x' % (image_base + offset_value)

  return offset


class LineBuffered:
  """Disable buffering on a file object."""

  def __init__(self, stream):
    self.stream = stream

  def write(self, data):
    self.stream.write(data)
    if '\n' in data:
      self.stream.flush()

  def __getattr__(self, attr):
    return getattr(self.stream, attr)


# Construct a path to the .dSYM bundle for the given binary.
# There are three possible cases for binary location in Chromium:
# 1. The binary is a standalone executable or dynamic library in the product
#    dir, the debug info is in "binary.dSYM" in the product dir.
# 2. The binary is a standalone framework or .app bundle, the debug info is in
#    "Framework.dSYM" or "App.dSYM" in the product dir.
# 3. The binary is a framework or an .app bundle within another .app bundle
#    (e.g. Outer.app/Contents/Versions/1.2.3.4/Inner.app), and the debug info
#    is in Inner.dSYM in the product dir.
# The first case is handled by llvm-symbolizer, so we only need to construct
# .dSYM paths for .app bundles and frameworks.
# We're assuming that there're no more than two nested bundles in the binary
# path. Only one of these bundles may be a framework and frameworks cannot
# contain other bundles.
def chrome_dsym_hints(binary):
  """Construct a path to the .dSYM bundle for the given binary.
  There are three possible cases for binary location in Chromium:
  1. The binary is a standalone executable or dynamic library in the product
     dir, the debug info is in "binary.dSYM" in the product dir.
  2. The binary is a standalone framework or .app bundle, the debug info is in
     "Framework.framework.dSYM" or "App.app.dSYM" in the product dir.
  3. The binary is a framework or an .app bundle within another .app bundle
     (e.g. Outer.app/Contents/Versions/1.2.3.4/Inner.app), and the debug info
     is in Inner.app.dSYM in the product dir.
  The first case is handled by llvm-symbolizer, so we only need to construct
  .dSYM paths for .app bundles and frameworks."""
  path_parts = binary.split(os.path.sep)
  app_positions = []
  framework_positions = []
  for index, part in enumerate(path_parts):
    if part.endswith('.app'):
      app_positions.append(index)
    elif part.endswith('.framework'):
      framework_positions.append(index)

  bundle_positions = app_positions + framework_positions
  if len(bundle_positions) == 0:
    # Case 1: this is a standalone executable or dylib.
    return []

  # Cases 2 and 3. The outermost bundle (which is the only bundle in the case 2)
  # is located in the product dir.
  bundle_positions.sort()
  outermost_bundle = bundle_positions[0]
  product_dir = path_parts[:outermost_bundle]
  # In case 2 this is the same as |outermost_bundle|.
  innermost_bundle = bundle_positions[-1]
  innermost_bundle_dir = path_parts[innermost_bundle]
  innermost_bundle_dir = utils.strip_from_right(innermost_bundle_dir, '.app')
  innermost_bundle_dir = utils.strip_from_right(innermost_bundle_dir,
                                                '.framework')
  dsym_path = product_dir + [innermost_bundle_dir]
  result = '%s.dSYM' % os.path.sep.join(dsym_path)
  return [result]


def disable_buffering():
  """Make this process and child processes stdout unbuffered."""
  os.environ['PYTHONUNBUFFERED'] = '1'

  if not isinstance(sys.stdout, LineBuffered):
    # Don't wrap sys.stdout if it is already wrapped.
    # See https://github.com/google/clusterfuzz/issues/234 for why.
    # Since sys.stdout is a C++ object, it's impossible to do sys.stdout.write =
    # lambda...
    sys.stdout = LineBuffered(sys.stdout)


def fix_filename(file_name):
  """Clean up the filename, nulls out tool specific ones."""
  file_name = re.sub('.*asan_[a-z_]*.cc:[0-9]*', '_asan_rtl_', file_name)
  file_name = re.sub('.*crtstuff.c:0', '', file_name)
  file_name = re.sub(':0$', '', file_name)

  # If we don't have a file name, just bail out.
  if not file_name or file_name.startswith('??'):
    return ''

  return os.path.normpath(file_name)


def fix_function_name(function_name):
  """Clean up function name."""
  if function_name.startswith('??'):
    return ''

  return function_name


def get_stack_frame(binary, addr, function_name, file_name):
  """Return a stack frame entry."""
  # Cleanup file and function name.
  file_name = fix_filename(file_name)
  function_name = fix_function_name(function_name)

  # Check if we don't have any symbols at all. If yes, this is probably
  # a system library. In this case, just return the binary name.
  if not function_name and not file_name:
    return '%s in %s' % (addr, os.path.basename(binary))

  # We just have a file name. Probably running in global context.
  if not function_name:
    # Filter the filename to act as a function name.
    filtered_file_name = os.path.basename(file_name)
    return '%s in %s %s' % (addr, filtered_file_name, file_name)

  # Regular stack frame.
  return '%s in %s %s' % (addr, function_name, file_name)


def is_valid_arch(s):
  """Check if this is a valid supported architecture."""
  return s in [
      "i386", "x86_64", "x86_64h", "arm", "armv6", "armv7", "armv7s", "armv7k",
      "arm64", "arm64e", "powerpc64", "powerpc64le", "s390x", "s390"
  ]


def guess_arch(address):
  """Guess which architecture we're running on (32/64).
  10 = len('0x') + 8 hex digits."""
  if len(address) > 10:
    if environment.get_host_cpu_arch() == 'arm64':
      return 'arm64'
    return 'x86_64'
  else:
    return 'i386'


class Symbolizer:

  def __init__(self):
    pass

  def symbolize(self, addr, binary, offset):
    """Symbolize the given address (pair of binary and offset).

    Overridden in subclasses.
    Args:
        addr: virtual address of an instruction.
        binary: path to executable/shared object containing this instruction.
        offset: instruction offset in the @binary.
    Returns:
        list of strings (one string for each inlined frame) describing
        the code locations for this instruction (that is, function name, file
        name, line and column numbers).
    """
    return None


class LLVMSymbolizer(Symbolizer):

  def __init__(self, symbolizer_path, default_arch, system, dsym_hints=[]):
    super().__init__()
    self.symbolizer_path = symbolizer_path
    self.default_arch = default_arch
    self.system = system
    self.dsym_hints = dsym_hints
    self.stderr_buffer = collections.deque(maxlen=100)
    self.pipe = self.open_llvm_symbolizer()
    self.crashed = False
    self.last_successful_frame = None

  def open_llvm_symbolizer(self):
    if not os.path.exists(self.symbolizer_path):
      logs.info(f'os.path() does not have {self.symbolizer_path}')
      return None

    # Setup symbolizer command line.
    cmd = [
        self.symbolizer_path,
        '--default-arch=%s' % self.default_arch,
        '--demangle',
        '--functions=linkage',
        '--inlining=%s' % stack_inlining,
    ]
    if self.system == 'darwin' and self.symbolizer_path != environment.get_default_tool_path(
        'llvm-symbolizer'):
      # TODO(crbug.com/532093354): Remove --cache-size once llvm-symbolizer is fixed.
      cmd.append('--cache-size=%d' % (5 * 1024 * 1024 * 1024))  # 5 GiB
      for hint in self.dsym_hints:
        cmd.append('--dsym-hint=%s' % hint)

    env_copy = environment.get_llvm_symbolizer_env(self.symbolizer_path)

    # Run the symbolizer.
    pipe = subprocess.Popen(
        cmd,
        env=env_copy,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE)

    def read_stderr(p, buffer):
      for line in iter(p.stderr.readline, b''):
        buffer.append(line.decode('utf-8', errors='replace'))

    self.stderr_thread = threading.Thread(
        target=read_stderr, args=(pipe, self.stderr_buffer), daemon=True)
    self.stderr_thread.start()

    global pipes
    pipes.append(pipe)

    logs.info(f'created pipe - {pipe}')
    return pipe

  def symbolize(self, addr, binary, offset):
    """Overrides Symbolizer.symbolize."""
    if self.crashed:
      return None

    if not binary.strip():
      return ['%s in' % addr]

    result = []
    try:
      symbolizer_input = '"%s" %s' % (binary, offset)
      self.pipe.stdin.write(symbolizer_input.encode('utf-8') + b'\n')
      self.pipe.stdin.flush()
      while True:
        function_name = self.pipe.stdout.readline().rstrip().decode('utf-8')
        if not function_name:
          break

        file_name = self.pipe.stdout.readline().rstrip().decode('utf-8')
        frame = get_stack_frame(binary, addr, function_name, file_name)
        result.append(frame)
        self.last_successful_frame = frame

      if self.pipe.poll() is not None:
        raise RuntimeError("llvm-symbolizer process ended")

    except Exception as e:
      self.crashed = True
      return_code = self.pipe.poll()
      if return_code is not None:
        self.stderr_thread.join(timeout=0.1)
      stderr_content = ''.join(self.stderr_buffer).strip()
      stderr_msg = f' Stderr: {stderr_content}' if stderr_content else ''
      exit_msg = f' (exit code {return_code})' if return_code is not None else ''

      log_msg = f'Symbolization using llvm-symbolizer failed{exit_msg} for: "{symbolizer_input}".\n'
      log_msg += f' Previously symbolized: {self.last_successful_frame}.\n'
      log_msg += stderr_msg
      logs.error(log_msg)

      result = []
    if not result:
      result = None
    return result


def LLVMSymbolizerFactory(system, default_arch, dsym_hints=[]):
  return LLVMSymbolizer(llvm_symbolizer_path, default_arch, system, dsym_hints)


class Addr2LineSymbolizer(Symbolizer):

  def __init__(self, binary):
    super().__init__()
    self.binary = binary
    self.pipe = self.open_addr2line()

  def open_addr2line(self):
    cmd = ['addr2line', '--demangle', '-f', '-e', self.binary]
    pipe = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    global pipes
    pipes.append(pipe)
    return pipe

  def symbolize(self, addr, binary, offset):
    """Overrides Symbolizer.symbolize."""
    if self.binary != binary:
      return None
    if not binary.strip():
      return ['%s in' % addr]

    try:
      symbolizer_input = str(offset).encode('utf-8')
      self.pipe.stdin.write(symbolizer_input + b'\n')
      self.pipe.stdin.flush()
      function_name = self.pipe.stdout.readline().rstrip().decode('utf-8')
      file_name = self.pipe.stdout.readline().rstrip().decode('utf-8')
    except Exception:
      logs.error('Symbolization using addr2line failed for: "%s %s".' %
                 (binary, str(offset)))
      function_name = ''
      file_name = ''

    return [get_stack_frame(binary, addr, function_name, file_name)]


class UnbufferedLineConverter:
  """Wrap a child process that responds to each line of input with one line of output.

  Uses pty to trick the child into providing unbuffered output.
  """

  def __init__(self, args, close_stderr=False):
    pid, fd = pty.fork()
    if pid == 0:
      # We're the child. Transfer control to command.
      if close_stderr:
        dev_null = os.open('/dev/null', 0)
        os.dup2(dev_null, 2)
      os.execvp(args[0], args)
    else:
      # Disable echoing.
      attr = termios.tcgetattr(fd)
      attr[3] = attr[3] & ~termios.ECHO
      termios.tcsetattr(fd, termios.TCSANOW, attr)
      # Set up a file()-like interface to the child process
      self.r = os.fdopen(fd, 'r', 1)
      self.w = os.fdopen(os.dup(fd), 'w', 1)

  def convert(self, line):
    self.w.write(line + '\n')
    return self.readline()

  def readline(self):
    return self.r.readline().rstrip()


class DarwinSymbolizer(Symbolizer):

  def __init__(self, addr, binary, arch):
    super().__init__()
    self.binary = binary
    self.arch = arch
    self.open_atos()

  def open_atos(self):
    cmdline = ['atos', '-o', self.binary, '-arch', self.arch]
    self.atos = UnbufferedLineConverter(cmdline, close_stderr=True)

  def symbolize(self, addr, binary, offset):
    """Overrides Symbolizer.symbolize."""
    if self.binary != binary:
      return None

    try:
      atos_line = self.atos.convert('0x%x' % int(offset, 16))
      while 'got symbolicator for' in atos_line:
        atos_line = self.atos.readline()
      # A well-formed atos response looks like this:
      #   foo(type1, type2) (in object.name) (filename.cc:80)
      match = re.match(r'^(.*) \(in (.*)\) \((.*:\d*)\)$', atos_line)
      if match:
        function_name = match.group(1)
        function_name = re.sub(r'\(.*?\)', '', function_name)
        file_name = match.group(3)
        return [get_stack_frame(binary, addr, function_name, file_name)]
      else:
        return ['%s in %s' % (addr, atos_line)]
    except Exception:
      logs.error('Symbolization using atos failed for: "%s %s".' %
                 (binary, str(offset)))
      return ['{} ({}:{}+{})'.format(addr, binary, self.arch, offset)]


# Chain several symbolizers so that if one symbolizer fails, we fall back
# to the next symbolizer in chain.
class ChainSymbolizer(Symbolizer):

  def __init__(self, symbolizer_list):
    super().__init__()
    self.symbolizer_list = symbolizer_list

  def symbolize(self, addr, binary, offset):
    """Overrides Symbolizer.symbolize."""
    for symbolizer in self.symbolizer_list:
      if symbolizer:
        result = symbolizer.symbolize(addr, binary, offset)
        if result:
          return result
    return None

  def append_symbolizer(self, symbolizer):
    self.symbolizer_list.append(symbolizer)


def SystemSymbolizerFactory(system, addr, binary, arch):
  if system == 'darwin':
    return DarwinSymbolizer(addr, binary, arch)
  elif system.startswith('linux'):
    return Addr2LineSymbolizer(binary)


class SymbolizationLoop:

  def __init__(self,
               binary_path_filter=None,
               dsym_hint_producer=None,
               binary_offset_filter=None):
    # Used by clients who may want to supply a different binary name.
    # E.g. in Chrome several binaries may share a single .dSYM.
    self.binary_path_filter = binary_path_filter
    self.binary_offset_filter = binary_offset_filter
    self.dsym_hint_producer = dsym_hint_producer
    self.system = sys.platform
    self.llvm_symbolizers = {}
    self.last_llvm_symbolizers = {}
    self.dsym_hints = collections.defaultdict(set)
    self.lkl_binary_name = None
    self.added_pe_image_base = False

  def symbolize_address(self, addr, binary, offset, arch):
    if self.system == 'win32':
      original_offset = offset
      offset = add_pe_image_base_if_missing(binary, offset)
      if offset != original_offset:
        self.added_pe_image_base = True

    # On non-Darwin (i.e. on platforms without .dSYM debug info) always use
    # a single symbolizer binary.
    # On Darwin, if the dsym hint producer is present:
    #  1. check whether we've seen this (binary, arch) already; if so,
    #     use |llvm_symbolizers[binary_key]|, which has already loaded the debug
    #     info for this binary and arch (might not be the case for
    #     |last_llvm_symbolizers[arch]|);
    #  2. otherwise check if we've seen all the hints for this binary and arch
    #     already; if so, reuse |last_llvm_symbolizers[arch]| which has the full
    #     set of hints for |arch|;
    #  3. otherwise create a new symbolizer for |arch| and pass all currently
    #     known .dSYM hints for |arch| to it.
    binary_key = (binary, arch)
    if binary_key not in self.llvm_symbolizers:
      use_new_symbolizer = True
      hints = self.dsym_hints[arch]
      if self.system == 'darwin' and self.dsym_hint_producer:
        dsym_hints_for_binary = set(self.dsym_hint_producer(binary))
        use_new_symbolizer = bool(dsym_hints_for_binary - hints)
        hints |= dsym_hints_for_binary
      last_symbolizer = self.last_llvm_symbolizers.get(arch)
      if last_symbolizer and not use_new_symbolizer:
        self.llvm_symbolizers[binary_key] = last_symbolizer
      else:
        last_symbolizer = LLVMSymbolizerFactory(self.system, arch, set(hints))
        self.last_llvm_symbolizers[arch] = last_symbolizer
        self.llvm_symbolizers[binary_key] = last_symbolizer

    # Use the chain of symbolizers:
    # LLVM symbolizer -> addr2line/atos
    # (fall back to next symbolizer if the previous one fails).
    if binary_key not in symbolizers:
      symbolizers[binary_key] = ChainSymbolizer(
          [self.llvm_symbolizers[binary_key]])
    result = symbolizers[binary_key].symbolize(addr, binary, offset)
    if result is None:
      # Initialize system symbolizer only if other symbolizers failed.
      symbolizers[binary_key].append_symbolizer(
          SystemSymbolizerFactory(self.system, addr, binary, arch))
      result = symbolizers[binary_key].symbolize(addr, binary, offset)
    # The system symbolizer must produce some result.
    assert result
    return result

  def _parse_line_with_apk_offset(self, line: str) -> tuple[
      str | None, str | None, str | None, str | None, str | None, str | None]:
    """Parses a stack trace line including any trailing APK mmap offset.

    Args:
      line: Stack trace line to parse.

    Returns:
      ``(frameno_str, addr, binary, offset, arch, apk_offset)`` tuple, with all
      ``None`` elements if ``line`` does not match ``STACK_TRACE_LINE_REGEX``.
    """
    match = STACK_TRACE_LINE_REGEX.match(line)
    if match:
      _, frameno_str, addr, binary, offset = match.groups()
      arch = ""
      # Arch can be embedded in the filename, e.g.: "libabc.dylib:x86_64h"
      colon_pos = binary.rfind(":")
      if colon_pos != -1:
        maybe_arch = binary[colon_pos + 1:]
        if is_valid_arch(maybe_arch):
          arch = maybe_arch
          binary = binary[0:colon_pos]
      if arch == "":
        arch = guess_arch(addr)

      apk_offset_match = _APK_OFFSET_SUFFIX_REGEX.match(line, match.end())
      apk_offset = apk_offset_match.group(1) if apk_offset_match else None
      return frameno_str, addr, binary, offset, arch, apk_offset

    return None, None, None, None, None, None

  def _line_parser(self, line):
    """Parses line for frameno_str, addr, binary, offset, arch."""
    frameno_str, addr, binary, offset, arch, _ = (
        self._parse_line_with_apk_offset(line))
    return frameno_str, addr, binary, offset, arch

  def _lkl_line_parser(self, line):
    """Parses line for frameno_str, addr, binary, offset, arch."""
    match = STACK_TRACE_LINE_REGEX_LKL.match(line)
    if match:
      # LKL is always ran on x86_64 host.
      arch = 'x86_64'
      _, frameno_str, addr, _, _, _ = match.groups()
      # In LKL the offset from the base of kernel lib is the address.
      offset = addr
      binary = self.lkl_binary_name
      return frameno_str, addr, binary, offset, arch

    return None, None, None, None, None

  def _trusty_line_parser(self, line):
    """Parses line for memory_space, offset, and addr."""
    match = STACK_TRACE_LINE_TRUSTY.match(line)
    if match:
      memory_space, offset, addr = match.groups()
      return memory_space, offset, addr

    return None, None, None

  def _extract_trusty_app_name(self, stacktrace):
    """Returns the name of the crashed Trusted App."""
    #(app: keymaster)
    match = re.compile(r'\(app:\s(\w+)\)').search(stacktrace)
    if match:
      return match.group(1)

    return ''

  def _extract_trusty_bid(self, stacktrace):
    """Returns the build of the crashed Trusted App."""
    #, Build: 1234567
    match = re.compile(r',\sBuild:\s(\d+),\sBuilt:').search(stacktrace)
    if match:
      return match.group(1)

    return ''

  def _close_pipes(self):
    """Closes any open pipes."""
    for pipe in pipes:
      try:
        pipe.stdin.close()
      except Exception as e:
        logs.warning(f'Failed to close symbolizer stdin pipe: {e}')

      try:
        pipe.stdout.close()
      except Exception as e:
        logs.warning(f'Failed to close symbolizer stdout pipe: {e}')

      try:
        pipe.kill()
      except ProcessLookupError:
        pass

  def process_trusty_stacktrace(self, unsymbolized_crash_stacktrace):
    """Adds debug line information to a Trusted App stacktrace."""
    trusty_app = self._extract_trusty_app_name(unsymbolized_crash_stacktrace)
    trusty_bid = self._extract_trusty_bid(unsymbolized_crash_stacktrace)
    if not trusty_app or not trusty_bid:
      return unsymbolized_crash_stacktrace

    symbols_dir = environment.get_value('SYMBOLS_DIR')
    symbols_downloader.download_trusty_symbols_if_needed(
        symbols_dir, trusty_app, trusty_bid)
    kernel_binary = os.path.join(symbols_dir, 'lk.elf')
    trusty_binary = os.path.join(symbols_dir, f'{trusty_app}.syms.elf')
    if not os.path.exists(kernel_binary) or not os.path.exists(trusty_binary):
      logs.debug('Skipping trusty stacktrace symbolization, symbols are not '
                 f'available for trusty_app={trusty_app}, '
                 f'trusty_bid={trusty_bid} in SYMBOLS_DIR={symbols_dir}.')
      return unsymbolized_crash_stacktrace

    symbolized_stacktrace = ''
    unsymbolized_crash_stacktrace_lines = \
      unsymbolized_crash_stacktrace.splitlines()
    for line in unsymbolized_crash_stacktrace_lines:
      line = line.strip()
      memory_space, offset, addr = self._trusty_line_parser(line)
      if memory_space == 'kSP':
        addr2line = Addr2LineSymbolizer(kernel_binary)
        symbolized_stacktrace += '{}+{}: {}\n'.format(
            memory_space, offset,
            addr2line.symbolize(addr, kernel_binary, addr)[0])
      elif memory_space == 'uSP':
        addr2line = Addr2LineSymbolizer(trusty_binary)
        symbolized_stacktrace += '{}+{}: {}\n'.format(
            memory_space, offset,
            addr2line.symbolize(addr, trusty_binary, addr)[0])
      else:
        symbolized_stacktrace += '%s\n' % line

    self._close_pipes()

    return symbolized_stacktrace

  def process_stacktrace(self, unsymbolized_crash_stacktrace):
    """Symbolizes a crash stacktrace."""
    self.frame_no = 0
    self.added_pe_image_base = False
    symbolized_crash_stacktrace = ''
    unsymbolized_crash_stacktrace_lines = \
      unsymbolized_crash_stacktrace.splitlines()
    is_lkl = lkl.is_lkl_stack_trace(unsymbolized_crash_stacktrace)
    if is_lkl:
      self.lkl_binary_name = lkl.get_lkl_binary_name(
          unsymbolized_crash_stacktrace_lines)
      # This should never happen but if it does, lets just return the unsymbolized stack.
      # We can't symbolize anything anyways.
      if not self.lkl_binary_name:
        return unsymbolized_crash_stacktrace

    for line in unsymbolized_crash_stacktrace_lines:
      self.current_line = utils.decode_to_unicode(line.rstrip())
      if is_lkl:
        frameno_str, addr, binary, offset, arch = self._lkl_line_parser(line)
        apk_offset = None
      else:
        frameno_str, addr, binary, offset, arch, apk_offset = (
            self._parse_line_with_apk_offset(line))
      if not binary or not offset:
        symbolized_crash_stacktrace += '%s\n' % self.current_line
        continue

      if frameno_str == '0':
        # Assume that frame #0 is the first frame of new stack trace.
        self.frame_no = 0
      original_binary = binary
      original_offset = offset
      if self.binary_offset_filter:
        binary, offset = self.binary_offset_filter(binary, offset, apk_offset)
      elif self.binary_path_filter:
        binary = self.binary_path_filter(binary)
      if not binary:
        symbolized_crash_stacktrace += '%s\n' % re.sub(
            r'#\d+', '#%d' % self.frame_no, self.current_line, count=1)
        self.frame_no += 1
        continue
      symbolized_line = self.symbolize_address(addr, binary, offset, arch)
      if not symbolized_line:
        if original_binary != binary:
          symbolized_line = self.symbolize_address(addr, original_binary,
                                                   original_offset, arch)

      if not symbolized_line:
        symbolized_crash_stacktrace += '%s\n' % self.current_line
      else:
        for symbolized_frame in symbolized_line:
          symbolized_crash_stacktrace += '%s\n' % (
              '    #' + str(self.frame_no) + ' ' + symbolized_frame.rstrip())
          self.frame_no += 1

    if self.added_pe_image_base:
      # TODO(crbug.com/585119860): Remove add_pe_image_base_if_missing once
      # builds from after the compiler-rt fix stop logging this.
      logs.info(
          'Added missing PE ImageBase to stack frame offsets.',
          revision=environment.get_value('APP_REVISION'))

    self._close_pipes()

    return symbolized_crash_stacktrace


def filter_binary_path(binary_path):
  """Filters binary path to provide a local copy."""
  if environment.is_android() or environment.is_lkl_job():
    return symbols_downloader.filter_binary_path(binary_path)

  if environment.platform() == 'CHROMEOS':
    # FIXME: Add code to pull binaries from ChromeOS device.
    return binary_path

  if environment.is_chromeos_system_job():
    # This conditional is True for ChromeOS system fuzzers that are running on
    # Linux. Ensure that the binary is always looked for in the chroot and not
    # in system directories.
    build_dir = environment.get_value('BUILD_DIR')
    if not binary_path.startswith(build_dir):
      # Fixup path so |binary_path| points to a binary in the chroot (probably
      # a system library).
      return os.path.join(build_dir, binary_path[1:])

  # For Linux and Mac, the binary exists locally. No work to do,
  # just return the same binary path.
  return binary_path


def filter_binary_and_offset(
    binary_path: str,
    offset: str,
    apk_offset: str | None = None,
) -> tuple[str, str]:
  """Filters binary path and translates Android APK offsets to local ELFs.

  Args:
    binary_path: Binary path parsed from a stack trace frame.
    offset: Hexadecimal offset parsed from ``(<binary>+<offset>)``.
    apk_offset: Optional hexadecimal APK mmap offset from ``(offset 0x...)``.

  Returns:
    ``(local_binary_path, symbolizer_offset)`` tuple.
  """
  if environment.is_android() or environment.is_lkl_job():
    return symbols_downloader.resolve_binary_and_offset(
        binary_path, offset, apk_offset=apk_offset)

  return filter_binary_path(binary_path), offset


def symbolize_stacktrace(unsymbolized_crash_stacktrace,
                         enable_inline_frames=True):
  """Symbolize a crash stacktrace."""
  if environment.is_trusted_host():
    from clusterfuzz._internal.bot.untrusted_runner import symbolize_host
    return symbolize_host.symbolize_stacktrace(unsymbolized_crash_stacktrace,
                                               enable_inline_frames)

  platform = environment.platform()
  if platform == 'FUCHSIA':
    # Fuchsia Clang ASAN provides symbolized stacktraces anyway.
    return unsymbolized_crash_stacktrace

  # FIXME: Support symbolization on ChromeOS device.
  if platform == 'CHROMEOS':
    return unsymbolized_crash_stacktrace

  # Initialize variables.
  global llvm_symbolizer_path
  global pipes
  global stack_inlining
  global symbolizers
  pipes = []
  stack_inlining = str(enable_inline_frames).lower()
  symbolizers = {}

  # Make sure we have a llvm symbolizer for this platform.
  llvm_symbolizer_path = environment.get_llvm_symbolizer_path()
  if not llvm_symbolizer_path:
    return unsymbolized_crash_stacktrace

  # Disable buffering for stdout.
  disable_buffering()

  loop = SymbolizationLoop(
      binary_path_filter=filter_binary_path,
      dsym_hint_producer=chrome_dsym_hints,
      binary_offset_filter=filter_binary_and_offset)
  symbolized_crash_stacktrace = unsymbolized_crash_stacktrace
  if environment.is_android_emulator():
    symbolized_crash_stacktrace = loop.process_trusty_stacktrace(
        symbolized_crash_stacktrace)

  symbolized_crash_stacktrace = loop.process_stacktrace(
      symbolized_crash_stacktrace)

  return symbolized_crash_stacktrace
