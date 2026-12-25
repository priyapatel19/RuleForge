| case {
    // Case1: Detect LDAP searches targeting AD accounts, groups, privileged objects, and directory structure.
    #Vendor="corelight" (#event.dataset="ndr.ldap_search" OR #event.dataset="ndr.ldap")
    | ( Vendor.filter=/groupType:1\.2\.840\.113556\.1\.4\.803:=(2147483648|2147483656|2147483652|2147483650)/i //Security group enumeration
        OR Vendor.filter=/sAMAccountType=(805306369|805306368|536870913|536870912|268435457|268435456)/i //Account enumeration
        OR Vendor.filter=/objectCategory=(groupPolicyContainer|organizationalUnit|nTDSDSA|server|domain|person|group|user|computer)/i //AD object enumeration
        OR Vendor.filter=/objectClass=(trustedDomain|computer|server|group|user|organizationalUnit)/i //Directory object enumeration
        OR Vendor.filter=/primaryGroupID=(512|516|519|520|521|515)/i //Group-related enumeration
        OR Vendor.filter=/Domain Admins|Enterprise Admins|Schema Admins/i //Administrative group discovery
        OR Vendor.filter=/objectGUID=\*/i //Object and schema discovery
        OR Vendor.filter=/schemaIDGUID=\*/i //Object and schema discovery
        OR Vendor.filter=/adminCount=1/i //Protected account enumeration
        OR Vendor.filter=/domainSid=/i //Security identifier discovery: Domain SID discovery
        OR Vendor.filter=/objectSid=/i //Security identifier discovery: Account/group SID discovery
        OR Vendor.filter=/servicePrincipalName=\*/i //SPN enumeration
        OR Vendor.filter=/msDS-AllowedToDelegateTo=\*/i //Delegation enumeration
        OR Vendor.filter=/msDS-PrincipalName=/i //Principal name discovery
        OR Vendor.filter=/userAccountControl:1\.2\.840\.113556\.1\.4\.803:/i //Account configuration enumeration
      )
    | DetectionType := "LDAP_Enumeration" | entity := format("%s", field=[source.ip]);
    // Case2: Detect Microsoft Graph requests involving service principals in Entra ID.
    #Vendor="microsoft" #event.dataset="entraid.graphactivity" Vendor.properties.requestUri=/servicePrincipals/i
    | regex( field=Vendor.properties.requestUri, regex="https://graph.microsoft.com/beta/servicePrincipals/(?<servicePrincipalb>.*?)/", strict=false )
    | regex( field=Vendor.properties.requestUri, regex="https://graph.microsoft.com/v1.0/servicePrincipals/(?<servicePrincipalv1>.*?)/", strict=false )
    | spn:=coalesce(servicePrincipalb, servicePrincipalv1)
    | DetectionType := "GraphActivity_Enumeration" | entity := user.id;
}
// Calculate fixed one-minute windows.
| math:mod(field=@timestamp, divisor=60000, as=offsetMs)
| windowStart := @timestamp - offsetMs
// Exclude approved identities to reduce known benign activity.
| $identity_allowlist(rule=mass_ad_enumeration_bloodhound/azurehound)
// Aggregate block-mode events by normalized entity and observation window; count total records, policies and channels while preserving supporting SOC investigation evidence.
| groupBy([windowStart, DetectionType, entity], function=[count(as=hits), min(@timestamp, as=firstTime), max(@timestamp, as=lastTime), count(Vendor.filter, distinct=true, as=distinct_filters), count(field=spn, distinct=true, as=spn_count), collect([source.ip,destination.ip,user.id,Vendor.filter,Vendor.base_object,Vendor.scope,#Vendor,#event.outcome,#event.dataset,event.type[0],http.response.status_code,user_agent.original,Vendor.properties.roles], limit=20),selectLast(Vendor.properties.requestUri)], limit=max)
// Apply detection-specific thresholds
| (DetectionType="LDAP_Enumeration" AND hits>100 AND distinct_filters>10) OR (DetectionType="GraphActivity_Enumeration" AND spn_count>=10 AND hits>100)
// Convert the aggregation window and activity timestamps into readable values.
| $formatWindowStart(timeField="windowStart")
| $formatFirstTime()
| $formatLastTime()
