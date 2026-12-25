#Vendor="microsoft" OR #Vendor="crowdstrike"

// Normalize fields to correlate activity across telemetry sources.
| rename(field=[[Vendor.Event.EventData.ObjectType, "object.type"], [Vendor.Event.EventData.ShareName, "share.name"], [Vendor.Event.EventData.RelativeTargetName, "relative.target.name"]])
| coalesce([OriginalFilename, ImageFileName, Vendor.properties.ProcessVersionInfoOriginalFileName, Vendor.properties.InitiatingProcessVersionInfoOriginalFileName], as="process.pe.original_file_name")
| coalesce([process.executable, file.name], as="process.executable")
| coalesce([user.name, user.full_name], as="user.name")
| coalesce([host.name, host.hostname], as="OriginalHostName")
// Normalize OriginalHostName by removing domain suffixes (e.g., fgh345.nu.com → fgh345)
| regex(field=OriginalHostName, regex="^(?<ShortHostName>[^.]+)")
| host.name := ShortHostName
| drop([OriginalHostName, ShortHostName])

| case {
    // Case1: Windows Security-4688 & Defender365 events
    #event.dataset="windows-defender-365.event" OR (#event.dataset="windows.security" event.code=4688) OR (#event.dataset="falcon.sensor" #event_simpleName=ProcessRollup2)
        // Remote execution over WMI: Using /node: to identify remote WMI targets and process call create to detect remote process creation attempts via WMIC.
        | (((process.executable=/wmic.exe/i OR process.pe.original_file_name=/WMIC.exe/i) AND process.command_line=/\/node:/i AND process.command_line=/process/i AND process.command_line=/call/i AND process.command_line=/create/i)
          OR
          // Remote execution over PsExec: Using \\ or @file to identify remote targets in PsExec commands and -accepteula to identify EULA acceptance.
          ((process.executable=/^(psexec|psexec64)\.exe$/i OR process.pe.original_file_name=/^psexec\.c$/i) AND (process.command_line="*\\\\*" OR process.command_line="*@*") AND process.command_line="*accepteula*"));

    // Case2: Windows Security-5145 events
    #event.dataset=windows.security event.code=5145
        // Remote execution over SBM: Using file extensions to identify executable-related files, administrative SMB shares to identify remote file access, and AccessMask flags to detect file write or append attempts.
        | relative.target.name=/\.(cpl|dll|exe|sys)$/i AND object.type="File" AND share.name=/\\(Admin|C|IPC)\$$/i
        | parseInt(Vendor.Event.EventData.AccessMask, radix=16, as=AccessMask)
        | bitfield:extractFlags(field="AccessMask", output=[[1, WriteData], [2, AppendData]])
        | (WriteData=true OR AppendData=true);
}

// Exclude approved endpoints to reduce known benign activity.
| $endpoint_infra_allowlist(rule=remote_execution_via_smb/wmi/psexec_tooling)
// Aggregate block-mode events by normalized host; count total records, distinct process IDs, policies and channels while preserving supporting SOC investigation context.
| groupBy([host.name], function=[count(as=hits), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), collect([#Vendor, #event.dataset, event.code, event.action, process.executable, process.command_line, process.pid, process.pe.original_file_name, relative.target.name, object.type, share.name, user.name, user.id])])
// Convert the activity timestamps into readable values.
| $formatFirstTime()
| $formatLastTime()
