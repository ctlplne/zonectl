# Imitates the reading commands of the Windows DnsServer module, with the value
# types that Microsoft documents. It is not Windows.
$ip = { param($x) [Net.IPAddress]::Parse($x) }
function Record($name, $type, $seconds, $data, $stamp = $null, $number = 0) {
    [pscustomobject]@{ HostName = $name; RecordType = $type; Type = [uint16]$number; TimeToLive = [TimeSpan]::FromSeconds($seconds)
        Timestamp = $stamp; RecordData = [pscustomobject]$data }
}
function Get-DnsServerZone { param($Name)
    if ($Name -eq 'missing.test') { throw "The zone $Name was not found on server B$([char]0xfc)ro." }
    [pscustomobject]@{ ZoneName = $Name; ZoneType = 'Primary'; IsDsIntegrated = $true; IsSigned = $false; IsPaused = $false
        IsShutdown = $false; IsReverseLookupZone = $Name.EndsWith('.arpa'); IsWinsEnabled = $false; DynamicUpdate = 'Secure' }
}
function Get-DnsServerZoneScope { param($ZoneName) foreach ($n in $ZoneName, 'branch') { [pscustomobject]@{ ZoneScope = $n } } }
function Get-DnsServerQueryResolutionPolicy { param($ZoneName)
    if ($ZoneName -eq 'lab.test') {
        [pscustomobject]@{ Name = 'branch first'; IsEnabled = $true }
        [pscustomobject]@{ Name = 'old'; IsEnabled = $false }
    }
}
function Get-DnsServerResourceRecord { param($ZoneName)
    $time = { param($s) [TimeSpan]::FromSeconds($s) }
    Record '@' 'SOA' 3600 @{ PrimaryServer = 'ns.lab.test.'; ResponsiblePerson = 'admin.lab.test.'; SerialNumber = [uint32]4000000000
        RefreshInterval = (& $time 900); RetryDelay = (& $time 600); ExpireLimit = (& $time 86400); MinimumTimeToLive = (& $time 3600) }
    Record '@' 'NS' 3600 @{ NameServer = 'ns.lab.test.' }
    if ($ZoneName -eq 'big.test') {
        $a = & $ip '10.0.0.1'
        foreach ($i in 1..50000) { Record "host-$i" 'A' 1200 @{ IPv4Address = $a } }
        return
    }
    if ($ZoneName.EndsWith('.arpa')) {
        Record '46' 'PTR' 1200 @{ PtrDomainName = 'plotter.lab.test.' }
        return
    }
    Record 'ns' 'A' 3600 @{ IPv4Address = (& $ip '192.0.2.10') }
    Record 'plotter' 'A' 1200 @{ IPv4Address = (& $ip '192.0.2.46') } ([DateTime]::new(2026, 12, 25, 6, 0, 0, [DateTimeKind]::Utc))
    Record 'plotter' 'AAAA' 1200 @{ IPv6Address = (& $ip '2001:db8::46') }
    Record 'print' 'CNAME' 300 @{ HostNameAlias = 'plotter.lab.test.' }
    Record '@' 'MX' 3600 @{ Preference = [uint16]10; MailExchange = 'mail.lab.test.' }
    Record '_ldap._tcp' 'SRV' 600 @{ Priority = [uint16]0; Weight = [uint16]100; Port = [uint16]389; DomainName = 'dc.lab.test.' }
    Record 'note' 'TXT' 60 @{ DescriptiveText = "say `"hi`" \ B$([char]0xfc)ro" }
    Record 'odd' 'UNKNOWN' 60 @{ Data = '00' } $null 65280
}
