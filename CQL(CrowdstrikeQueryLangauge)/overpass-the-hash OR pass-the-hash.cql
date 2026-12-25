#Vendor=microsoft #event.dataset=windows.security event.code=4624
| case {
    // Overpass-the-Hash
    Vendor.Event.EventData.LogonType=9 Vendor.Event.EventData.LogonProcessName=seclogo Vendor.Event.EventData.AuthenticationPackageName=Negotiate
    | DetectionType := "Potential Overpass-the-Hash";
    // Pass-the-Hash
    Vendor.Event.EventData.LogonType=3 Vendor.Event.EventData.AuthenticationPackageName=NTLM
    | DetectionType := "Potential Pass-the-Hash";
}

// Normalize fields to correlate activity across telemetry sources.
| coalesce([user.target.name, user.target.full_name], as=user.target.name)
// Fiter-out machine accounts and anonymous authentication
| user.target.name != "*$"
| user.target.name != "ANONYMOUS LOGON"

// Calculate fixed five-minute windows.
| math:mod(field=@timestamp, divisor=300000, as=offsetMs)
| windowStart := @timestamp - offsetMs
// Exclude approved identities to reduce known benign activity.
| $identity_allowlist(rule=overpass_the_hash/pass_the_hash)
// Aggregate block-mode events by normalized entity and observation window; count total records, policies and channels while preserving supporting SOC investigation evidence.
| groupBy([windowStart, DetectionType, user.target.name, source.ip], function=[count(as=hits), count(host.name, distinct=true, as=uniqueHosts), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), collect([host.name, event.code, event.reason, event.category[0], Vendor.Event.EventData.LogonType, Vendor.Event.EventData.LogonProcessName, Vendor.Event.EventData.AuthenticationPackageName, user.target.name, user.target.id], limit=100)], limit=max)
// Apply technique-specific thresholds
| (DetectionType="Potential Overpass-the-Hash") OR (DetectionType="Potential Pass-the-Hash" AND uniqueHosts>30 AND hits>50)
// Convert the aggregation window and activity timestamps into readable values for SOC investigation.
| $formatWindowStart(timeField="windowStart")
| $formatFirstTime()
| $formatLastTime()
