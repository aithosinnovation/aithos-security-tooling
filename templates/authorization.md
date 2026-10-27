# Assessment authorization and rules of engagement

**Client legal name:** [name]
**Authorized signer and role:** [name/role]
**Asset owner and technical operator:** [names]
**Engagement dates/time zone:** [window]
**Emergency stop contact and channel:** [details]
**Structured scope ID/version and SHA256:** [identifier/version/hash of approved scope body]
**Authorizer private-key custodian:** [authorized role; do not put key in this document]
**Trusted public signer file custodian:** [authorized role and protected storage]
**Ledger key and storage custodian:** [authorized role and protected storage]
**Connection/request budget and concurrency:** [numbers; retries consume budget]
**Maximum session duration and expiration UTC:** [limits]

## In-scope assets and ownership proof

| Asset ID | Ownership proof | Environment | Source vantage | Permitted methods and rate limits |
|---|---|---|---|---|
| [id] | [record] | [env] | [source] | [explicit tests] |

List exact numeric endpoint addresses and approved network CIDRs in the **private** structured scope, with each collection module's SHA256. Keep that scope and credential material out of public repositories and reports.

## Exclusions and forbidden activities

[Name shared-provider systems, third-party assets, production blackouts, credential attacks, phishing, exploitation, denial of service and any other excluded activities.]

## Data handling and continuity

[Define data classes, credential custodian, encryption, access list, permitted processing location, evidence retention/deletion, incident escalation, backup/rollback owner and stop conditions. For healthcare, separately address ePHI, clinical continuity, vendor contracts and qualified compliance oversight.]

## Approval

Assessment authority does not authorize production remediation. Record signatures and UTC dates for the legal owner and Aithos lead. A new scope or method requires an amended signed agreement.
