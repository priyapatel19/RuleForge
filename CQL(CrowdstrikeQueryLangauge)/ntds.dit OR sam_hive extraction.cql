case {
    // Windows Security (4688): Identify processes executing credential-store extraction or shadow-copy commands.
    #Vendor="microsoft" #event.module="windows" #event.dataset="windows.security" event.code="4688"
        process.command_line=/(ntdsutil.*ifm)|(reg(\.exe)?\s+save\s+(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SYSTEM|SECURITY)\b)|(esentutl.*ntds\.dit)|(diskshadow(\.exe)?\s+\/s\b)|(vssadmin.*create\s+shadow)|(shadowcopy\s+call\s+create)/i;
    // Defender 365: Detect suspicious extraction commands and access/creation events involving credential-store files.
    #Vendor="microsoft" #event.module="windows-defender-365" #event.dataset="windows-defender-365.event" (event.type[0]="access" OR event.type[0]="creation" OR event.type[0]="start")
        (process.command_line=/(ntdsutil.*ifm)|(reg(\.exe)?\s+save\s+(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SYSTEM|SECURITY)\b)|(esentutl.*ntds\.dit)|(diskshadow(\.exe)?\s+\/s\b)|(vssadmin.*create\s+shadow)|(shadowcopy\s+call\s+create)/i)
        OR (process.executable=/(ntds\.dit|\\(sam|system|security)(\.save|\.hiv|\.bak)?$)/i);
    // Falcon: Identify extraction-related process activity and credential-store file access/creation.
    #Vendor="crowdstrike" #event.module="falcon" (#event.dataset="falcon.sensor" OR #event.dataset="falcon.cloud") (event.type[0]="access" OR event.type[0]="creation" OR event.type[0]="start")
        (process.command_line=/(ntdsutil.*ifm)|(reg(\.exe)?\s+save\s+(HKLM|HKEY_LOCAL_MACHINE)\\(SAM|SYSTEM|SECURITY)\b)|(esentutl.*ntds\.dit)|(diskshadow(\.exe)?\s+\/s\b)|(vssadmin.*create\s+shadow)|(shadowcopy\s+call\s+create)/i)
        OR (process.executable=/(ntds\.dit|\\(sam|system|security)(\.save|\.hiv|\.bak)?$)/i);
}

// Normalize fields to correlate activity across telemetry sources.
| coalesce([user.name, user.full_name], as="user.name")
| coalesce([host.name, host.hostname], as=OriginalHostName)
// Normalize host.name and host.hostname by removing domain suffixes (e.g., fgh345.nu.com → fgh345)
| regex(field=OriginalHostName, regex="^(?<ShortHostName>[^.]+)")
| host.name := ShortHostName
| drop([OriginalHostName, ShortHostName])

// Exclude approved endpoints to reduce known benign activity.
| $endpoint_infra_allowlist(rule="ntds.dit/sam_hive_extraction")
// Calculate fixed 30-minute windows.
| math:mod(field=@timestamp, divisor=1800000, as=offsetMs)
| windowStart := @timestamp - offsetMs
// Aggregate block-mode events by normalized host & observation time; count total records, distinct process IDs, policies and channels while preserving supporting SOC investigation context.
| groupBy([windowStart, host.name], function=[count(as=hits), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), collect([#Vendor, #event.dataset, #type, event.action, process.command_line, process.executable, process.pid, process.parent.executable, user.name, user.id])])
| hits>5  // Adding threshold
// Convert the aggregation window and first/last activity times into readable values.
| $formatWindowStart(timeField="windowStart")
| $formatFirstTime()
| $formatLastTime()
