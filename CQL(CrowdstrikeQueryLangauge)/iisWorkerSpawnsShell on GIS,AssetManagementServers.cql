#Vendor="crowdstrike" #event.dataset="falcon.sensor" #event_simpleName="ProcessRollup2" event_platform="Win" event.type[0]="start"

| process.parent.name=/w3wp.exe/i  // Identify IIS worker process(w3wp.exe) that spawn child processes
| file.name=/^(cmd|powershell(_ise)?|pwsh)\.exe$/i  // Detect command interpreters spawned by IIS.
| match(file="aid_master_main.csv", field=aid, include=[OU], strict=true) // Enrich process events with the organizational unit (OU) associated with each host's AID.
| OU=/GIS/i  // Restrict detection to IIS servers belonging to GIS organizational unit.

// Exclude approved IIS shell execution activity using the configured allowlist.
| $network_web_allowlist(rule=iis_worker_spawns_shell_on_gis/asset_management_servers)
// Aggregate block-mode events by normalized host & its parent processID; count total records, distinct process IDs, policies and channels while preserving supporting SOC investigation context.
| groupBy([host.hostname, process.parent.entity_id],
          function=[count(as=hits), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime),
                    collect([file.name, process.parent.name, process.executable, process.command_line, process.pid, process.entity_id, ParentProcessId, user.name, user.id, aid, source.ip, process.hash.sha256])])
// Convert the activity timestamps into readable values.
| $formatFirstTime()
| $formatLastTime()
