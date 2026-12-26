# Reads DNS zones and one DHCP scope for zonectl. It changes nothing.
#
# Install it as C:\Program Files\zonectl\zonectl-read.ps1, so that only
# administrators can change it. zonectl starts it over SSH as a restricted user.
# It writes one JSON object in plain ASCII, whatever the code page is.
param(
    [string]$Zones = '',   # for example lab.test,2.0.192.in-addr.arpa
    [string]$Scope = ''    # for example 192.0.2.0
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

# ConvertTo-Json changes single values, dates and numbers between versions, so
# the few shapes needed here are written directly.
function Text($value) {
    if ($null -eq $value) { return '""' }
    if ([string]$value -cmatch '\A[ !#-\[\]-~]*\z') { return '"' + $value + '"' }   # most texts, and much faster
    $out = New-Object System.Text.StringBuilder
    [void]$out.Append('"')
    foreach ($c in ([string]$value).ToCharArray()) {
        $n = [int]$c
        if ($n -lt 32 -or $n -gt 126 -or $n -eq 34 -or $n -eq 92) {
            [void]$out.Append('\u').Append($n.ToString('x4'))
        } else {
            [void]$out.Append($c)
        }
    }
    [void]$out.Append('"')
    return $out.ToString()
}
function Flag($value) { if ($value) { return 'true' } else { return 'false' } }
function Number($value) { return ([long]$value).ToString([Globalization.CultureInfo]::InvariantCulture) }
function Seconds($value) {
    if ($null -eq $value) { return '0' }
    if ($value -is [TimeSpan]) { return Number ([Math]::Floor($value.TotalSeconds)) }
    return Number $value
}
function Moment($value) {
    if ($null -eq $value) { return '0' }
    $zero = New-Object DateTime(1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc))
    return Number ([Math]::Floor((([DateTime]$value).ToUniversalTime() - $zero).TotalSeconds))
}
function Join-List($items) { return '[' + ((@($items) | Where-Object { $null -ne $_ }) -join ',') + ']' }
# A zone can have very many records, so this avoids pipelines, which are slow.
function Texts($items) {
    $out = ''
    foreach ($item in @($items)) {
        if ($null -eq $item) { continue }
        if ($out -ne '') { $out += ',' }
        $out += Text $item
    }
    return '[' + $out + ']'
}
# A property that an older server does not have reads as empty.
function Get-Part($object, $name) {
    if ($null -eq $object) { return $null }
    $p = $object.PSObject.Properties[$name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Read-Data($type, $d) {
    switch ($type) {
        'A'     { return Texts @($d.IPv4Address) }
        'AAAA'  { return Texts @($d.IPv6Address) }
        'PTR'   { return Texts @($d.PtrDomainName) }
        'CNAME' { return Texts @($d.HostNameAlias) }
        'NS'    { return Texts @($d.NameServer) }
        'MX'    { return Texts @($d.Preference, $d.MailExchange) }
        'SRV'   { return Texts @($d.Priority, $d.Weight, $d.Port, $d.DomainName) }
        'TXT'   { return Texts @($d.DescriptiveText) }
        'SOA'   {
            return Texts @($d.PrimaryServer, $d.ResponsiblePerson, $d.SerialNumber, (Seconds $d.RefreshInterval),
                (Seconds $d.RetryDelay), (Seconds $d.ExpireLimit), (Seconds $d.MinimumTimeToLive))
        }
    }
    return '[]'
}

function Read-Zone($name) {
    $zone = Get-DnsServerZone -Name $name
    $scopes = @()
    $policies = @()
    # Servers before 2016 have neither.
    if (Get-Command Get-DnsServerZoneScope -ErrorAction SilentlyContinue) {
        if (-not $zone.IsReverseLookupZone) { $scopes = @(Get-DnsServerZoneScope -ZoneName $name | ForEach-Object { $_.ZoneScope }) }
        $policies = @(@(Get-DnsServerQueryResolutionPolicy -ZoneName $name) + @(Get-DnsServerQueryResolutionPolicy) |
            Where-Object { $null -ne $_ -and $_.IsEnabled } | ForEach-Object { $_.Name })
    }
    $records = New-Object System.Collections.Generic.List[string]
    $known = @{}   # the lifetimes seen so far, as text
    foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $name)) {
        if ($null -eq $r) { continue }
        $type = ([string]$r.RecordType).ToUpperInvariant()
        if ($type -eq 'TEXT') { $type = 'TXT' }   # the class documentation uses this name
        if ($type -eq 'UNKNOWN') { $type = 'TYPE' + [string](Get-Part $r 'Type') }
        $life = $r.TimeToLive
        if ($null -eq $life) { $ttl = '0' } else {
            $ttl = $known[$life]
            if ($null -eq $ttl) { $ttl = Seconds $life; $known[$life] = $ttl }
        }
        $stamp = $r.Timestamp
        if ($null -eq $stamp) { $stamp = '0' } else { $stamp = Moment $stamp }
        # Most entries in a large zone are addresses. A typed IP address
        # prints only JSON-safe address characters. Avoid several PowerShell
        # function calls per entry, keeping the general encoder for strings.
        if ($type -eq 'A' -and $r.RecordData.IPv4Address -is [Net.IPAddress]) {
            $kind = '"A"'
            $data = '["' + $r.RecordData.IPv4Address.ToString() + '"]'
        } elseif ($type -eq 'AAAA' -and $r.RecordData.IPv6Address -is [Net.IPAddress]) {
            $kind = '"AAAA"'
            $data = '["' + $r.RecordData.IPv6Address.ToString() + '"]'
        } else {
            $kind = Text $type
            $data = Read-Data $type $r.RecordData
        }
        $records.Add('{"Name":' + (Text $r.HostName) + ',"Type":' + $kind + ',"TTL":' + $ttl +
            ',"Stamp":' + $stamp + ',"Data":' + $data + '}')
    }
    return '{"Name":' + (Text $name) + ',"Type":' + (Text $zone.ZoneType) + ',"Integrated":' + (Flag $zone.IsDsIntegrated) +
        ',"Signed":' + (Flag $zone.IsSigned) + ',"Paused":' + (Flag $zone.IsPaused) + ',"Shutdown":' + (Flag $zone.IsShutdown) +
        ',"Wins":' + (Flag (Get-Part $zone 'IsWinsEnabled')) + ',"Updates":' + (Text (Get-Part $zone 'DynamicUpdate')) +
        ',"Scopes":' + (Texts $scopes) + ',"Policies":' + (Texts $policies) + ',"Records":[' + ($records -join ',') + ']}'
}

function Read-Options($list) {
    return Join-List @(@($list) | Where-Object { $null -ne $_ } | ForEach-Object {
        '{"ID":' + (Number $_.OptionId) + ',"Policy":' + (Text (Get-Part $_ 'PolicyName')) + ',"Class":' +
            (Text ([string](Get-Part $_ 'UserClass') + [string](Get-Part $_ 'VendorClass'))) + ',"Value":' + (Texts $_.Value) + '}'
    })
}

function Read-Scope($id) {
    $s = Get-DhcpServerv4Scope -ScopeId $id
    $exclusions = Join-List @(@(Get-DhcpServerv4ExclusionRange -ScopeId $id) | Where-Object { $null -ne $_ } | ForEach-Object {
        '[' + (Text $_.StartRange) + ',' + (Text $_.EndRange) + ']' })
    $reservations = Join-List @(@(Get-DhcpServerv4Reservation -ScopeId $id) | Where-Object { $null -ne $_ } | ForEach-Object {
        '{"IP":' + (Text $_.IPAddress) + ',"Client":' + (Text $_.ClientId) + ',"Name":' + (Text $_.Name) + ',"Type":' + (Text $_.Type) + '}' })
    $leases = Join-List @(@(Get-DhcpServerv4Lease -ScopeId $id -AllLeases) | Where-Object { $null -ne $_ } | ForEach-Object {
        '{"IP":' + (Text $_.IPAddress) + ',"Client":' + (Text $_.ClientId) + ',"Name":' + (Text $_.HostName) +
            ',"State":' + (Text $_.AddressState) + ',"Ends":' + (Moment $_.LeaseExpiryTime) + '}' })
    $dns = Get-DhcpServerv4DnsSetting -ScopeId $id
    $policies = Texts @(@(@(Get-DhcpServerv4Policy -ScopeId $id) + @(Get-DhcpServerv4Policy)) | Where-Object { $null -ne $_ -and $_.Enabled } | ForEach-Object { $_.Name })
    $filters = Get-DhcpServerv4FilterList
    # A scope without a partner is an error for a query by scope.
    $pair = @(Get-DhcpServerv4Failover | Where-Object { @($_.ScopeId | ForEach-Object { [string]$_ }) -contains $id })
    $partner = 'null'
    if ($pair.Count -gt 0) {
        $partner = '{"Name":' + (Text $pair[0].Name) + ',"Partner":' + (Text $pair[0].PartnerServer) + ',"Mode":' + (Text $pair[0].Mode) + ',"State":' + (Text $pair[0].State) + '}'
    }
    return '{"ID":' + (Text $s.ScopeId) + ',"Mask":' + (Text $s.SubnetMask) + ',"First":' + (Text $s.StartRange) + ',"Last":' + (Text $s.EndRange) +
        ',"State":' + (Text $s.State) + ',"Lease":' + (Seconds $s.LeaseDuration) + ',"Superscope":' + (Text $s.SuperscopeName) +
        ',"UsesPolicies":' + (Flag $s.ActivatePolicies) + ',"Policies":' + $policies + ',"Exclusions":' + $exclusions +
        ',"Reservations":' + $reservations + ',"Leases":' + $leases +
        ',"ServerOptions":' + (Read-Options (Get-DhcpServerv4OptionValue -All)) + ',"ScopeOptions":' + (Read-Options (Get-DhcpServerv4OptionValue -ScopeId $id -All)) +
        ',"Updates":' + (Text $dns.DynamicUpdates) + ',"AllowList":' + (Flag $filters.Allow) + ',"DenyList":' + (Flag $filters.Deny) + ',"Failover":' + $partner + '}'
}

$code = 0
try {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($z in @($Zones.Split(',') | Where-Object { $_ -ne '' })) {
        if ($z -notmatch '^[a-z0-9.-]{1,253}$') { throw 'unexpected zone name' }
        $parts.Add((Read-Zone $z))
    }
    $dhcp = 'null'
    if ($Scope -ne '') {
        if ($Scope -notmatch '^[0-9.]{7,15}$') { throw 'unexpected scope' }
        $dhcp = Read-Scope $Scope
    }
    $answer = '{"Format":"zonectl.windows/1","System":' + (Text ([Environment]::OSVersion.Version)) +
        ',"Zones":[' + ($parts -join ',') + '],"Scope":' + $dhcp + ',"Problem":""}'
} catch {
    $answer = '{"Format":"zonectl.windows/1","Problem":' + (Text $_.Exception.Message) + '}'
    $code = 1
}
[Console]::Out.Write($answer)
exit $code
