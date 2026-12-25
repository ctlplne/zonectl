# Imitates the reading commands of the Windows DhcpServer module, with the value
# types that Microsoft documents. It is not Windows.
$ip = { param($x) [Net.IPAddress]::Parse($x) }
function Get-DhcpServerv4Scope { param($ScopeId)
    [pscustomobject]@{ ScopeId = (& $ip $ScopeId); SubnetMask = (& $ip '255.255.255.0'); StartRange = (& $ip '192.0.2.50'); EndRange = (& $ip '192.0.2.99')
        State = 'Active'; LeaseDuration = [TimeSpan]::FromHours(8); SuperscopeName = ''; ActivatePolicies = $true }
}
function Get-DhcpServerv4ExclusionRange { param($ScopeId) [pscustomobject]@{ StartRange = (& $ip '192.0.2.60'); EndRange = (& $ip '192.0.2.69') } }
function Get-DhcpServerv4Reservation { param($ScopeId)
    [pscustomobject]@{ IPAddress = (& $ip '192.0.2.46'); ClientId = '02-00-00-00-00-46'; Name = 'plotter.lab.test'; Type = 'Both' }
}
function Get-DhcpServerv4Lease { param($ScopeId, [switch]$AllLeases)
    $end = [DateTime]::new(2026, 12, 25, 14, 0, 0, [DateTimeKind]::Utc)
    foreach ($l in @('192.0.2.46', '02-00-00-00-00-46', 'plotter.lab.test', 'ActiveReservation', $null),
        @('192.0.2.50', '02-00-00-00-00-50', 'laptop.lab.test', 'Active', $end), @('192.0.2.51', 'ff-01-02', $null, 'Declined', $null)) {
        [pscustomobject]@{ IPAddress = (& $ip $l[0]); ClientId = $l[1]; HostName = $l[2]; AddressState = $l[3]; LeaseExpiryTime = $l[4] }
    }
}
function Get-DhcpServerv4DnsSetting { param($ScopeId) [pscustomobject]@{ DynamicUpdates = 'OnClientRequest' } }
function Get-DhcpServerv4Policy { param($ScopeId) if ($ScopeId) { [pscustomobject]@{ Name = 'phones'; Enabled = $true } } }
function Get-DhcpServerv4FilterList { [pscustomobject]@{ Allow = $false; Deny = $true } }
function Get-DhcpServerv4Failover { [pscustomobject]@{ Name = 'pair'; PartnerServer = 'dhcp2.lab.test'; Mode = 'HotStandby'; State = 'Normal'; ScopeId = @((& $ip '192.0.2.0'), (& $ip '198.51.100.0')) } }
function Get-DhcpServerv4OptionValue { param($ScopeId, [switch]$All)
    $o = { param($id, $value, $policy = '') [pscustomobject]@{ OptionId = [uint32]$id; PolicyName = $policy; UserClass = ''; VendorClass = ''; Value = [string[]]$value } }
    if (-not $ScopeId) { & $o 6 @('192.0.2.10', '192.0.2.11'); return }
    & $o 3 @('192.0.2.1')
    & $o 51 @('28800')
    & $o 66 @('192.0.2.7') 'phones'
}
