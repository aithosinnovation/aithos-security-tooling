# Fictional small-business fixture

Import/report time: 2026-10-27T12\:30\:00Z
Independent review: synthetic fixture only

## Scope

Synthetic offline demonstration only; no real asset, client, endpoint or authorization\.

Scope ID: fictional-scope-not-verified; declared scope SHA256 (unverified at import): 0000000000000000000000000000000000000000000000000000000000000000

## Assets

- demo-web: Fictional web application
- demo-win: Fictional Windows workstation record
- demo-win-skip: Separate fictional Windows workstation whose firewall collection was not attempted

## Findings and controls

### ATH-61DC1B70DF93: Fictional SMB1 disabled flag

Status: potential requiring validation; priority: unrated; asset: demo-win

Observation: Synthetic false flag requiring validation if observed on a real asset

Basis: historical; collected unknown; scope fictional-scope-not-verified; parser 1\.0\.0; confidence not assessed

Criterion: Selected control passed flag is literal true

Impact: Potential control gap requires current validation

Controls: Selected historical source field only

Action: Recheck this setting on the live asset in an authorized window (owner: Asset owner)

Verification: Confirm on live asset before remediation

Residual risk: Current endpoint state unknown

Review: Historical selected-control import; live-state review pending

Evidence: windows\.json

### ATH-6E36C7DC5327: Dependency advisory CVE-2099-0001

Status: potential requiring validation; priority: unrated; asset: demo-web

Observation: Installed 1\.0\.0; fixed 1\.0\.1

Basis: scanner-candidate; collected unknown; scope fictional-scope-not-verified; parser 1\.0\.0; confidence not assessed

Criterion: not supplied

Impact: Scanner severity requires contextual validation

Controls: not supplied

Action: not supplied (owner: not supplied)

Verification: not supplied

Residual risk: not supplied

Review: not supplied

Evidence: trivy\.json

### ATH-ADB32712AAC3: Fictional debug route enabled

Status: confirmed configuration weakness; priority: medium; asset: demo-web

Observation: Synthetic configuration flag only; no request was sent

Basis: reviewer-interpretation; collected unknown; scope fictional-scope-not-verified; parser 1\.0\.0; confidence not assessed

Criterion: not supplied

Impact: A real deployment could expose diagnostic data if the route were reachable

Controls: None assessed in this fictional example

Action: Disable or protect the route after owner-approved testing (owner: Fictional application owner)

Verification: Inspect the intended deployment and verify the route is unavailable to unauthorized users

Residual risk: Unknown outside this fixture

Review: Synthetic demonstration, not an independent review

Evidence: manual\.json

### ATH-C1D19DA4B2CE: Fictional firewall enabled flag

Status: historical control; priority: informational; asset: demo-win

Observation: Synthetic true flag

Basis: historical; collected unknown; scope fictional-scope-not-verified; parser 1\.0\.0; confidence not assessed

Criterion: Selected control passed flag is literal true

Impact: No current weakness established by this historical flag

Controls: Selected historical source field only

Action: Recheck this setting on the live asset in an authorized window (owner: Asset owner)

Verification: Recheck live state before relying on this historical control

Residual risk: Current endpoint state unknown

Review: Historical selected-control import; live-state review pending

Evidence: windows\.json

### ATH-F5638DC62002: Fictional browser storage key is not a credential

Status: false positive; priority: informational; asset: demo-web

Observation: Synthetic redacted scanner match represents a non-secret storage label

Basis: reviewer-interpretation; collected unknown; scope fictional-scope-not-verified; parser 1\.0\.0; confidence not assessed

Criterion: not supplied

Impact: No credential exposure in this fictional example

Controls: Manual type/context review in fixture

Action: Retain the adjudication and re-evaluate if source meaning changes (owner: Fictional reviewer)

Verification: Review source context in a real engagement without printing secret values

Residual risk: None established for this synthetic match

Review: Synthetic manual classification only

Evidence: gitleaks\.json, manual\.json

## Collection results

- demo-win / firewall\_domain: ERROR; Collection did not establish this profile state; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-error\.json; review required True
- demo-win / firewall\_private: ERROR; Collection did not establish this profile state; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-error\.json; review required True
- demo-win / firewall\_public: ERROR; Collection did not establish this profile state; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-error\.json; review required True
- demo-win-skip / firewall\_domain: NOT\_TESTED; Collection explicitly skipped; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-not-tested\.json; review required False
- demo-win-skip / firewall\_private: NOT\_TESTED; Collection explicitly skipped; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-not-tested\.json; review required False
- demo-win-skip / firewall\_public: NOT\_TESTED; Collection explicitly skipped; criterion ActiveStore Enabled=1 and DefaultInboundAction=4 \(Block\); source firewall-not-tested\.json; review required False

Collection errors: firewall\_query\_failed (demo-win/firewall-error\.json)

## Evidence provenance

- trivy\.json: synthetic Trivy-shaped fixture fixture-1; method synthetic-import; observed unknown; SHA256 ef17690ca1344c72c34e3adfda84db0a45262c9f71d374e8ae0a1ad2b475c5ca
- gitleaks\.json: synthetic Gitleaks-shaped fixture fixture-1; method synthetic-import; observed unknown; SHA256 4bd72f158bcee49b41e576278440be220acc742e13304c31d0404819f70dffea
- windows\.json: synthetic control fixture fixture-1; method synthetic-import; observed unknown; SHA256 90faf71b535fe6b17d50c30b9d9f8e7de6d43a4b346575193439bb236e4794f8; basis historical

  Selection: Synthetic Windows flags exercise both historical-control and potential-issue branches; no real system was examined\.
- manual\.json: fictional reviewer fixture fixture-1; method synthetic-import; observed unknown; SHA256 b35cb046b5e481200eea0af6ad9760e382f1459f03bcd2c4661194f0c66a494d
- firewall-error\.json: fictional Windows Firewall collector output fixture-1; method synthetic-import; observed 2026-10-27T12\:00\:00Z; SHA256 ea67b082780c2751782ad18a3b81c679688c8d1178c2015517e43f7fb6dd11a1
- firewall-not-tested\.json: fictional Windows Firewall collector output fixture-1; method synthetic-import; observed 2026-10-27T12\:00\:00Z; SHA256 5ac2934dad920d67e5ac9223d9ed4a64e98f546c26c948925978082fbf0b1f29

## Limitations

All observations, tool results, scope labels and review statements are invented test data\. The scope hash is a fictional, unverified placeholder\. This example cannot establish any real security posture or legal authorization\.

An empty finding set does not prove an asset is secure. Scanner candidates require validation.
