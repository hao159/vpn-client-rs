# Configures RRAS on a Windows Server lab host for SSTP, IKEv2 and L2TP/IPsec.
# lab.sh copies this file and the files it reads into one directory and runs it there.
# Safe to run again. It leaves the addresses, routes and SSH of the host alone.
param(
    [Parameter(Mandatory)][string]$PublicNic,
    [Parameter(Mandatory)][string]$PrivateNic,
    [Parameter(Mandatory)][string]$PrivateNet,      # 172.30.54.0
    [Parameter(Mandatory)][string]$PoolNet,         # 10.240.17.0, always a /24
    [Parameter(Mandatory)][string]$ClientNetworks,  # comma separated, may reach the VPN ports
    [Parameter(Mandatory)][string]$Dns,             # the resolver that clients get
    [ValidateSet('Certificates', 'PreSharedKey')][string]$TunnelAuth = 'Certificates'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$here = $PSScriptRoot
$secret = { param($name) (Get-Content -Raw (Join-Path $here $name)).Trim() }
$mask = '255.255.255.0'
$pool = $PoolNet -replace '0$', ''

function Netsh-Checked {
    $out = & netsh @args
    if ($LASTEXITCODE -ne 0) { throw "netsh $($args[0..3] -join ' '): $out" }
}

# RRAS restarts itself after most changes and refuses the next one until it is back.
function Wait-Rras {
    foreach ($try in 1..60) {
        try { Get-VpnAuthProtocol | Out-Null; return } catch { Start-Sleep 1 }
    }
    throw 'RRAS did not come back within a minute'
}

# The lab CA and the server certificate, whose key cannot be exported again.
Import-Certificate -FilePath "$here\ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$pfxPassword = ConvertTo-SecureString (& $secret 'pfx.pass') -AsPlainText -Force
$cert = Import-PfxCertificate -FilePath "$here\server.pfx" -Password $pfxPassword -CertStoreLocation Cert:\LocalMachine\My

# One login without any group, allowed to dial in.
$user = 'vpnrs-win'
$password = ConvertTo-SecureString (& $secret 'user.pass') -AsPlainText -Force
if (Get-LocalUser $user -ErrorAction SilentlyContinue) {
    Set-LocalUser $user -Password $password
} else {
    New-LocalUser $user -Password $password -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
}

if ((Get-RemoteAccess).VpnStatus -ne 'Installed') {
    Install-RemoteAccess -VpnType Vpn -IPAddressRange "${pool}1", "${pool}200" | Out-Null
}
Set-Service RemoteAccess -StartupType Automatic
Start-Service RemoteAccess
Wait-Rras
Netsh-Checked ras set user name=$user dialin=permit cbpolicy=none

# Only the lab's client networks reach the VPN ports, so the rules of Windows that let
# anyone in are off. PPTP stays closed.
Get-NetFirewallRule -Group 'vpnrs-lab' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$from = $ClientNetworks -split ','
Get-NetFirewallRule -Direction Inbound | Where-Object DisplayName -match 'PPTP|GRE-In|L2TP-In|SSTP-In|HTTPS Traffic-In' |
    Disable-NetFirewallRule
New-NetFirewallRule -Group 'vpnrs-lab' -DisplayName 'vpnrs lab IKE' -Direction Inbound `
    -Protocol UDP -LocalPort 500, 4500 -RemoteAddress $from -Action Allow | Out-Null
New-NetFirewallRule -Group 'vpnrs-lab' -DisplayName 'vpnrs lab SSTP' -Direction Inbound `
    -Protocol TCP -LocalPort 443 -RemoteAddress $from -Action Allow | Out-Null

# L2TP itself only for packets that IPsec has protected, never in the clear.
New-NetFirewallRule -Group 'vpnrs-lab' -DisplayName 'vpnrs lab L2TP inside IPsec' -Direction Inbound `
    -Protocol UDP -LocalPort 1701 -RemoteAddress $from -Action Allow -Authentication Required | Out-Null

# The defaults are 3DES, SHA-1 and a 1024 bit group, which the library never accepts.
Set-VpnServerConfiguration -TunnelType IKEv2 -CustomPolicy -EncryptionMethod AES256 `
    -IntegrityCheckMethod SHA256 -DHGroup ECP256 -CipherTransformConstants GCMAES256 `
    -AuthenticationTransformConstants GCMAES256 -PfsGroup None -Confirm:$false | Out-Null
Wait-Rras
Set-VpnServerConfiguration -TunnelType L2TP -CustomPolicy -EncryptionMethod AES256 `
    -IntegrityCheckMethod SHA256 -DHGroup ECP256 -CipherTransformConstants GCMAES256 `
    -AuthenticationTransformConstants GCMAES256 -PfsGroup None -Confirm:$false | Out-Null
Wait-Rras

# RRAS takes one of the two at a time: IKEv2 needs the certificate, L2TP the key.
if ($TunnelAuth -eq 'Certificates') {
    $proof = @{ CertificateAdvertised = $cert }
} else {
    $proof = @{ SharedSecret = (& $secret 'ipsec.psk') }
}
Set-VpnAuthProtocol -UserAuthProtocolAccepted EAP, MsChapv2 `
    -TunnelAuthProtocolsAdvertised $TunnelAuth @proof -Confirm:$false | Out-Null
Wait-Rras
Set-RemoteAccess -SslCertificate $cert | Out-Null

# Clients get the resolver of the private interface.
Set-DnsClientServerAddress -InterfaceAlias $PrivateNic -ServerAddresses $Dns
$guid = (Get-NetAdapter -Name $PrivateNic).InterfaceGuid
Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess\Parameters\Ip NetworkAdapterGUID $guid

Restart-Service RemoteAccess -Force
Wait-Rras

# Nothing crosses the public interface from or to a VPN client or the private LAN, so a
# test cannot pass around the tunnel and a client cannot reach the management network.
# "forward" is what happens to a packet that no filter names.
foreach ($type in 'input', 'output') {
    Netsh-Checked routing ip set filter name=$PublicNic filtertype=$type action=forward
}
foreach ($net in $PoolNet, $PrivateNet) {
    & netsh routing ip delete filter name=$PublicNic filtertype=input srcaddr=0.0.0.0 srcmask=0.0.0.0 dstaddr=$net dstmask=$mask proto=any 2>&1 | Out-Null
    & netsh routing ip delete filter name=$PublicNic filtertype=output srcaddr=$net srcmask=$mask dstaddr=0.0.0.0 dstmask=0.0.0.0 proto=any 2>&1 | Out-Null
    Netsh-Checked routing ip add filter name=$PublicNic filtertype=input srcaddr=0.0.0.0 srcmask=0.0.0.0 dstaddr=$net dstmask=$mask proto=any
    Netsh-Checked routing ip add filter name=$PublicNic filtertype=output srcaddr=$net srcmask=$mask dstaddr=0.0.0.0 dstmask=0.0.0.0 proto=any
}
'configured'
