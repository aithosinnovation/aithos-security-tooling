# Read-only, selected Windows Firewall effective-policy collection.
# Run only through an approved scope and existing SSH identity.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$result = [ordered]@{
  schema = 'aithos.windows-firewall/1.0'
  collector = 'windows-firewall-active'
  collector_version = '1.0.0'
  observed_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
  completed_utc = $null
  policy_store = 'ActiveStore'
  collection_status = 'error'
  profiles = @()
  error_code = $null
}
try {
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
  foreach ($profile in $profiles) {
    $enabledValue = $null
    $inboundValue = $null
    if ($null -ne $profile.Enabled) { $enabledValue = [int]$profile.Enabled }
    if ($null -ne $profile.DefaultInboundAction) { $inboundValue = [int]$profile.DefaultInboundAction }
    $result.profiles += [ordered]@{
      name = [string]$profile.Name
      enabled = $enabledValue
      default_inbound_action = $inboundValue
    }
  }
  $result.collection_status = 'ok'
} catch {
  # Avoid copying exception text, which may contain internal paths or identity data.
  $result.profiles = @()
  $result.error_code = 'firewall_query_failed'
}
$result.completed_utc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
ConvertTo-Json -InputObject $result -Depth 4 -Compress
