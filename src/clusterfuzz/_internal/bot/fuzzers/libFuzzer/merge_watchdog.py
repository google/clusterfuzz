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
"""Watchdog for Windows libFuzzer -merge_inner shutdown deadlocks.

On Windows Server 2025, a libFuzzer -merge_inner child that hits a per-unit
timeout calls _Exit(), which can deadlock in LdrShutdownProcess when unloading
COM/Media DLLs. Because the outer MERGE-OUTER process waits synchronously for
the inner child to exit, the entire merge hangs until the outer task timeout.

This module recovers those merges by monitoring live byte growth on libFuzzer's
merge control file (MCF). When an active -merge_inner process makes no MCF byte
progress for longer than the worst-case libFuzzer alarm interval plus exit
headroom, the watchdog terminates that -merge_inner process tree so MERGE-OUTER
can skip the stalled input and continue with the next attempt.
"""

from collections.abc import Sequence
import os
from typing import Any
from typing import NamedTuple

try:
  import psutil
except ImportError:
  psutil = None

from clusterfuzz._internal.bot.fuzzers.libFuzzer import constants
from clusterfuzz._internal.metrics import logs

# Post-alarm headroom for DumpCurrentUnit, PrintStackTrace, and clean exit.
STALL_GRACE_PERIOD_SEC = 30.0
# Floor for small -timeout values (e.g. 5s) so DLL load and MCF parsing finish.
MIN_STALL_TIMEOUT_SEC = 60.0

# Brief wait after kill() so the terminated -merge_inner exits before the next
# poll without blocking the watchdog thread on slow Windows handle teardown.
_KILL_WAIT_TIMEOUT_SEC = 1.0
_WINDOWS_SHELL_NAMES = frozenset({'cmd.exe', 'cmd'})


class _MergeInnerProcess(NamedTuple):
  """Snapshot of an active libFuzzer -merge_inner descendant process.

  Attributes:
    proc: Inspected psutil.Process handle preserving create_time PID-reuse
      protection when calling kill().
    pid: Process ID of the matched -merge_inner process.
    create_time: Process creation timestamp used as part of process identity.
    control_file: Value of -merge_control_file from the process command line,
      or None if absent.
  """
  proc: Any
  pid: int
  create_time: float
  control_file: str | None


def _parse_libfuzzer_flags(args: Sequence[str]) -> dict[str, str]:
  """Parses single-dash -flag=value arguments matching libFuzzer's parser.

  Upstream libFuzzer only parses single-dash -name=value flags, ignores
  --name=value flags, and stops scanning further flags once
  -ignore_remaining_args is set to a non-zero integer. See FlagValue,
  ParseOneFlag, and ParseFlags in:
  https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerDriver.cpp

  Args:
    args: Command-line arguments excluding argv[0].

  Returns:
    Mapping from flag name to the last parsed string value for that flag.
  """
  flags: dict[str, str] = {}
  for arg in args:
    if not arg.startswith('-') or arg.startswith('--') or '=' not in arg:
      continue
    name, value = arg[1:].split('=', 1)
    if not name:
      continue
    flags[name] = value
    if name == 'ignore_remaining_args':
      try:
        if int(value) != 0:
          break
      except ValueError:
        pass
  return flags


def _parse_positive_int(value: str | None) -> int | None:
  """Parses a strictly positive integer string.

  Args:
    value: Raw flag value string, or None if the flag was absent.

  Returns:
    The parsed integer if value represents an integer > 0, otherwise None.
  """
  if value is None:
    return None
  try:
    parsed = int(value)
  except (TypeError, ValueError):
    return None
  return parsed if parsed > 0 else None


def get_merge_config(args: Sequence[str]) -> tuple[int, str | None] | None:
  """Extracts watchdog configuration from outer libFuzzer merge arguments.

  The watchdog requires psutil and a strictly positive -timeout=<N> flag so it
  can bound stall detection safely above libFuzzer's own per-unit alarm.

  Args:
    args: Effective command-line arguments passed to the outer merge process.

  Returns:
    A (unit_timeout, fallback_control_file) tuple if the watchdog should run,
    where fallback_control_file is the outer -merge_control_file path or None.
    Returns None if psutil is unavailable or -timeout is missing/non-positive.
  """
  if psutil is None:
    return None
  flags = _parse_libfuzzer_flags(args)
  unit_timeout = _parse_positive_int(flags.get(constants.TIMEOUT_FLAGNAME))
  if unit_timeout is None:
    return None
  return unit_timeout, flags.get(constants.MERGE_CONTROL_FILE_FLAGNAME) or None


def compute_stall_timeout(unit_timeout: int) -> float:
  """Computes the control-file stall threshold for a Windows libFuzzer merge.

  Windows libFuzzer schedules AlarmHandler every (unit_timeout // 2 + 1)
  seconds, so a single unit can run up to unit_timeout + (unit_timeout // 2)
  + 1 seconds before libFuzzer's own alarm fires. See AlarmHandler and
  SetSignalHandler in:
  https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/fuzzer/FuzzerUtilWindows.cpp

  Adding STALL_GRACE_PERIOD_SEC leaves room for timeout artifact dumping and
  clean exit, and MIN_STALL_TIMEOUT_SEC protects cold-start DLL loading and
  MCF parsing when unit_timeout is small.

  Args:
    unit_timeout: Positive per-unit libFuzzer -timeout value in seconds.

  Returns:
    Seconds without MCF byte growth before treating -merge_inner as stalled.
  """
  alarm_worst_case = unit_timeout + (unit_timeout // 2) + 1
  return max(
      float(alarm_worst_case) + STALL_GRACE_PERIOD_SEC, MIN_STALL_TIMEOUT_SEC)


def _get_live_file_size(path: str) -> int | None:
  """Returns the live byte length of a file via SEEK_END.

  On Windows NTFS, directory metadata read by os.path.getsize() can lag behind
  unflushed or actively open writers in another process. Opening the file
  read-only and seeking to SEEK_END queries the live end-of-file position.

  Args:
    path: Filesystem path to the merge control file.

  Returns:
    Current byte length of the file, or None if it does not exist or cannot be
    opened/seeked.
  """
  try:
    with open(path, 'rb') as handle:
      return handle.seek(0, os.SEEK_END)
  except OSError:
    return None


def _has_matched_ancestor(pid: int, pid_to_ppid: dict[int, int],
                          matched_pids: set[int]) -> bool:
  """Checks whether any ancestor of a process is also a matched -merge_inner.

  Walks the parent chain recorded in pid_to_ppid while guarding against cycles
  caused by transient OS PID reuse during process enumeration.

  Args:
    pid: Process ID whose ancestor chain should be inspected.
    pid_to_ppid: Mapping of child PID to parent PID from the current scan.
    matched_pids: Set of PIDs matching a positive -merge_inner flag.

  Returns:
    True if an ancestor of pid appears in matched_pids, False otherwise.
  """
  seen = {pid}
  parent_pid = pid_to_ppid.get(pid)
  while parent_pid is not None and parent_pid not in seen:
    if parent_pid in matched_pids:
      return True
    seen.add(parent_pid)
    parent_pid = pid_to_ppid.get(parent_pid)
  return False


def _find_merge_inner_process(root_proc: Any) -> _MergeInnerProcess | None:
  """Finds the active top-most -merge_inner descendant of root_proc.

  Skips Windows cmd.exe shell intermediaries (which carry the full command line
  via system()) and selects the highest matched ancestor so wrapper-launched
  fuzzers are terminated as a unit rather than leaving the wrapper alive. When
  multiple top-most matches exist, tie-breaks by oldest (create_time, pid).

  Args:
    root_proc: psutil.Process for the outer libFuzzer MERGE-OUTER process.

  Returns:
    The selected _MergeInnerProcess, or None if no active -merge_inner child
    is running or descendants cannot be enumerated.

  Raises:
    psutil.NoSuchProcess: If root_proc has already exited.
  """
  assert psutil is not None
  try:
    children = root_proc.children(recursive=True)
  except (psutil.AccessDenied, OSError):
    return None

  pid_to_ppid: dict[int, int] = {}
  matches: list[_MergeInnerProcess] = []
  for proc in children:
    try:
      pid_to_ppid[proc.pid] = proc.ppid()
      if proc.name().lower() in _WINDOWS_SHELL_NAMES:
        continue
      cmdline = proc.cmdline()
      if not cmdline:
        continue
      flags = _parse_libfuzzer_flags(cmdline[1:])
      # FuzzerMerge.cpp passes -merge_inner=1 for standard merge and
      # -merge_inner=2 for set-cover merge; 0 disables inner mode.
      if _parse_positive_int(flags.get(constants.MERGE_INNER_FLAGNAME)) is None:
        continue
      cf_path = flags.get(constants.MERGE_CONTROL_FILE_FLAGNAME) or None
      matches.append(
          _MergeInnerProcess(proc, proc.pid, proc.create_time(), cf_path))
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess,
            OSError):
      continue

  if not matches:
    return None

  matched_pids = {match.pid for match in matches}
  top_matches = [
      match for match in matches
      if not _has_matched_ancestor(match.pid, pid_to_ppid, matched_pids)
  ]
  return min(top_matches or matches, key=lambda m: (m.create_time, m.pid))


def _kill_process_tree(proc: Any) -> bool:
  """Terminates proc and all of its descendants bottom-up.

  Kills descendants in reverse discovery order before killing proc itself,
  reusing the already-inspected psutil.Process handles so psutil enforces
  create_time PID-reuse protection on every kill() call.

  Args:
    proc: Inspected psutil.Process handle for the stalled -merge_inner process.

  Returns:
    True if at least one live process in the tree was killed, False if proc had
    already exited before termination began.
  """
  assert psutil is not None
  try:
    children = proc.children(recursive=True)
  except psutil.NoSuchProcess:
    return False
  except (psutil.AccessDenied, OSError) as err:
    logs.warning(
        f'Failed to enumerate children of merge_inner {proc.pid}: {err}')
    children = []

  killed = False
  proc_killed = False
  for target in (*reversed(children), proc):
    try:
      target.kill()
      killed = True
      if target is proc:
        proc_killed = True
    except psutil.NoSuchProcess:
      continue
    except (psutil.AccessDenied, OSError) as err:
      logs.warning(f'Failed to kill merge_inner process {target.pid}: {err}')

  if proc_killed:
    try:
      proc.wait(timeout=_KILL_WAIT_TIMEOUT_SEC)
    except (psutil.NoSuchProcess, psutil.TimeoutExpired, psutil.AccessDenied,
            OSError):
      pass

  return killed
