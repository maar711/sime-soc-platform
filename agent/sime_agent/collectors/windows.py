"""Windows Event Log collector — PowerShell built-in, no Winlogbeat/Wazuh.

Records are sent as JSON lines in the shape the platform's Windows normalizer
already understands:

    {"Timestamp": "...", "EventID": "4625", "Channel": "Security",
     "Computer": "HOST", "Provider": "...", "Level": "...", "RecordId": 123,
     "Data": {"TargetUserName": "..."}, "Message": "..."}

All configured channels are queried in **one** PowerShell process per poll.
That matters once firewall/DNS/DHCP/VPN channels are enabled: spawning one
PowerShell process per channel every few seconds is the difference between a
lightweight agent and a machine that feels busy all day.

Checkpoint: ``EventRecordID`` per channel. It advances only after the batch is
acknowledged, so a network outage re-reads the same records instead of losing
them.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from ..config import AgentConfig
from ..state import StateStore
from .base import Batch, SourceInfo

logger = logging.getLogger(__name__)

_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$channels = ConvertFrom-Json '__CHANNELS_JSON__'
$afterMap = @{}
$parsedAfter = ConvertFrom-Json '__AFTER_JSON__'
if ($parsedAfter) {
  foreach ($p in $parsedAfter.PSObject.Properties) { $afterMap[$p.Name] = [int]$p.Value }
}
$limit = __LIMIT__
$lookbackHours = __LOOKBACK__
$out = @()
foreach ($channel in $channels) {
  $after = 0
  if ($afterMap.ContainsKey($channel)) { $after = [int]$afterMap[$channel] }
  $events = @()
  $errorText = $null
  try {
    if ($after -gt 0) {
      $events = @(Get-WinEvent -LogName $channel -FilterXPath "*[System[EventRecordID > $after]]" -Oldest -MaxEvents $limit -ErrorAction Stop)
    } else {
      $since = (Get-Date).AddHours(-$lookbackHours)
      $events = @(Get-WinEvent -FilterHashtable @{LogName=$channel; StartTime=$since} -Oldest -MaxEvents $limit -ErrorAction Stop)
    }
  } catch {
    $msg = $_.Exception.Message
    if ($msg -notmatch 'No events were found|NoMatchingEvents') { $errorText = $msg }
  }
  $records = @()
  foreach ($e in $events) {
    $data = @{}
    try {
      $xml = [xml]$e.ToXml()
      $nodes = $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")
      $i = 0
      foreach ($n in $nodes) {
        $name = [string]$n.GetAttribute('Name')
        if ([string]::IsNullOrEmpty($name)) { $name = 'Data' + $i }
        $i++
        if ($data.ContainsKey($name)) {
          $data[$name] = @($data[$name]) + @($n.InnerText)
        } else {
          $data[$name] = [string]$n.InnerText
        }
      }
    } catch { }
    $msg = $null
    try { $msg = [string]$e.Message } catch { }
    $ts = $null
    try { $ts = $e.TimeCreated.ToUniversalTime().ToString('o') } catch { }
    $records += [pscustomobject]@{
      Timestamp = $ts
      EventID = [string]$e.Id
      Channel = [string]$channel
      Computer = [string]$e.MachineName
      Provider = [string]$e.ProviderName
      Level = [string]$e.LevelDisplayName
      RecordId = [long]$e.RecordId
      Data = [pscustomobject]$data
      Message = $msg
    }
  }
  $out += [pscustomobject]@{
    channel = [string]$channel
    error = $errorText
    events = @($records)
  }
}
ConvertTo-Json -InputObject @($out) -Depth 10 -Compress
"""


class WindowsEventLogCollector:
    def __init__(self, config: AgentConfig, state: StateStore) -> None:
        self.config = config
        self._state_store = state
        self._powershell = _resolve_powershell()
        self._last_warning: dict[str, float] = {}

    def sources(self) -> list[SourceInfo]:
        if not self._powershell:
            return []
        return [
            SourceInfo(self.config.windows.source_type_for(channel), channel, "json")
            for channel in self.config.windows.channels
        ]

    def collect(self, limit: int) -> list[Batch]:
        if not self._powershell or not self.config.windows.channels:
            return []

        channels = self.config.windows.channels
        after_map = {}
        for channel in channels:
            state = (
                self._state_store.get(f"windows:{channel}", {})
                if self._state_store
                else {}
            )
            after_map[channel] = int(state.get("last_record_id", 0) or 0)

        try:
            payload = self._query_multi(channels, after_map, limit)
        except _PowerShellError as exc:
            self._warn_throttled("*", str(exc))
            return []

        batches: list[Batch] = []
        for channel in channels:
            entry = payload.get(channel)
            if not isinstance(entry, dict):
                continue
            error = entry.get("error")
            if error:
                self._warn_throttled(channel, str(error))
            records = _as_records(entry.get("events"))
            if not records:
                continue

            lines: list[str] = []
            record_ids: list[int] = []
            for record in records:
                compact = _compact(record)
                try:
                    lines.append(
                        json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
                    )
                except (TypeError, ValueError):
                    continue
                try:
                    record_ids.append(int(record.get("RecordId") or 0))
                except (TypeError, ValueError):
                    pass

            if not lines or not record_ids:
                continue

            batches.append(
                Batch(
                    source_type=self.config.windows.source_type_for(channel),
                    source_name=channel,
                    original_format="json",
                    lines=lines,
                    state_updates=[
                        (f"windows:{channel}", {"last_record_id": max(record_ids)})
                    ],
                )
            )
        return batches

    # ── internals ───────────────────────────────────────────────────
    def _query_multi(
        self,
        channels: list[str],
        after_map: dict[str, int],
        limit: int,
    ) -> dict[str, Any]:
        script = (
            _PS_TEMPLATE.replace("__CHANNELS_JSON__", json.dumps(channels))
            .replace("__AFTER_JSON__", json.dumps(after_map))
            .replace("__LIMIT__", str(limit))
            .replace("__LOOKBACK__", str(self.config.windows.initial_lookback_hours))
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        command = [
            self._powershell or "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=240,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise _PowerShellError(f"PowerShell unavailable: {exc}") from exc

        stderr = result.stderr.decode("utf-8", "replace").strip()
        stdout = result.stdout.decode("utf-8-sig", "replace").strip()
        if result.returncode != 0:
            raise _PowerShellError(stderr or f"PowerShell exited {result.returncode}")
        if not stdout:
            return {}
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise _PowerShellError(f"invalid event JSON: {exc}: {stdout[:200]}") from exc

        if isinstance(parsed, list):
            return {
                str(item.get("channel")): item
                for item in parsed
                if isinstance(item, dict) and item.get("channel")
            }
        if isinstance(parsed, dict):
            return parsed
        return {}

    def _warn_throttled(self, channel: str, message: str) -> None:
        now = time.monotonic()
        last = self._last_warning.get(channel, 0.0)
        if last == 0.0 or now - last >= 300:
            self._last_warning[channel] = now
            logger.warning("channel %s unavailable: %s", channel, message)
        else:
            logger.debug("channel %s still unavailable: %s", channel, message)


class _PowerShellError(Exception):
    pass


def _as_records(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _resolve_powershell() -> str | None:
    found = shutil.which("powershell") or shutil.which("powershell.exe")
    if found:
        return found
    system_root = os.environ.get("SystemRoot")
    if system_root:
        candidate = (
            Path(system_root)
            / "System32"
            / "WindowsPowerShell"
            / "v1.0"
            / "powershell.exe"
        )
        if candidate.is_file():
            return str(candidate)
    return None


def _compact(record: dict[str, Any]) -> dict[str, Any]:
    """Keep JSON lines below the platform's 16 KiB per-line limit."""
    compacted = dict(record)
    message = compacted.get("Message")
    if isinstance(message, str) and len(message) > 4000:
        compacted["Message"] = message[:4000] + " ...[truncated by SIME agent]"
    data = compacted.get("Data")
    if isinstance(data, dict):
        compacted["Data"] = {
            str(key)[:128]: _clip(value)
            for key, value in list(data.items())[:200]
        }
    return compacted


def _clip(value: Any) -> Any:
    if isinstance(value, str) and len(value) > 2000:
        return value[:2000] + "...[truncated]"
    if isinstance(value, list):
        return [_clip(item) for item in value[:20]]
    return value
