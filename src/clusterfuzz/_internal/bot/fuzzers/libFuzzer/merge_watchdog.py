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

try:
  import psutil
except ImportError:
  psutil = None

from clusterfuzz._internal.bot.fuzzers.libFuzzer import constants

# Post-alarm headroom for DumpCurrentUnit, PrintStackTrace, and clean exit.
STALL_GRACE_PERIOD_SEC = 30.0
# Floor for small -timeout values (e.g. 5s) so DLL load and MCF parsing finish.
MIN_STALL_TIMEOUT_SEC = 60.0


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
