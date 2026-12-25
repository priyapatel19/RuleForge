// Detect authentication using the OAuth device-code flow
#Vendor=microsoft #event.dataset=entraid.signin
| event.provider=SignInLogs
| Vendor.properties.authenticationProtocol=deviceCode

// Exclude approved cloud authentications to reduce known benign activity.
| $cloud_allowlist(rule=device_code_phishing_authentication_flow)
// Aggregate activity per user and retain authentication, IP, risk, and application context
| groupBy([user.name], function=[count(as=count), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), count(field=source.ip, distinct=true, as=ip_count), collect([#event.outcome, #type, event.action, host.os.name, event.type[0], source.ip, source.geo.country_name, Vendor.properties.resourceDisplayName, Vendor.properties.userAgent, Vendor.properties.authenticationRequirement, Vendor.properties.status.errorCode, Vendor.properties.riskLevelDuringSignIn, Vendor.properties.appDisplayName, user.email], limit=20)], limit=max)
// Convert the activity timestamps into readable values for SOC investigation.
| $formatFirstTime()
| $formatLastTime()
