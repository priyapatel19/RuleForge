// Capture process execution telemetry & include Windows process creation events to extend visibility.
(#Vendor=crowdstrike event.dataset=falcon.sensor #event_simpleName=ProcessRollup2) OR (#Vendor=microsoft #event.dataset=windows.security event.code=4688)

// Normalize fields to correlate activity across telemetry sources.
| coalesce([host.hostname, host.name], as="host.name")
| coalesce([user.name, user.full_name], as="user.name")

| // Detect CreateDump; it can be abused to dump process memory, potentially exposing credentials.
  ((process.executable=/createdump.exe/i OR process.name="FX_VER_INTERNALNAME_STR") AND process.command_line="*-u *" AND process.command_line="*-f *")
  OR
  // Detect ProcDump; it can extract LSASS memory containing sensitive authentication material.
  ((process.executable=/procdump(64|64a)?\.exe$/i OR process.name="procdump") AND process.command_line=/[-\/]([a|p])/i AND (process.command_line="*lsass.exe*" OR process.command_line="*lsass*"))
  OR
  // Detect Rundll32; attackers can leverage comsvcs MiniDump functionality to dump LSASS memory.
  ((process.executable=/([\\\/])rundll32\.exe$/i OR process.name=/^rundll32\.exe$/i) AND process.command_line="*comsvcs.dll*" AND (process.command_line="*MiniDump*" OR process.command_line="*#24*"))

// Exclude approved endpoints to reduce known benign activity.
| $endpoint_infra_allowlist(rule="lsass_memory_access_by_non_system_process")
// Aggregate block-mode events by normalized host; count total records, distinct event IDs, policies and channels while preserving supporting SOC investigation context.
| groupBy([host.name], function=[count(as=hits), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), collect([#Vendor, #event.dataset, process.executable, process.command_line, process.name, process.parent.name, user.id, user.name])])
// Convert the activity timestamps into readable values.
| $formatFirstTime()
| $formatLastTime()
