#Requires -RunAsAdministrator

$LogPath = "C:\log.txt"
$ReportPath = "C:\report.html"
Start-Transcript -Path $LogPath -Force

$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$csInfo = Get-CimInstance -ClassName Win32_ComputerSystem
$isServer = $osInfo.ProductType -ne 1
$isDC = $csInfo.DomainRole -ge 4

Write-Host "`n`nCyberPatriots Windows Hardening Script - $($osInfo.Caption)`n`n" -ForegroundColor Cyan

function Confirm-Action {
    param(
        [Parameter(Mandatory)]
        [string]$Prompt,
        [ValidateSet("Y", "N")]
        [string]$Default = "Y"
    )

    $suffix = if ($Default -eq "Y") { "[Y/n]" } else { "[y/N]" }
    Write-Host "$Prompt " -NoNewline -ForegroundColor Yellow
    Write-Host "$suffix`: " -NoNewline -ForegroundColor DarkCyan
    $reply = Read-Host
    if ([string]::IsNullOrWhiteSpace($reply)) {
        $reply = $Default
    }
    return $reply.Trim().ToUpper() -eq "Y"
}

function Set-RegistryValue {
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [Parameter(Mandatory)]
        [string]$Name,
        [Parameter(Mandatory)]
        $Value,
        [Microsoft.Win32.RegistryValueKind]$Type = [Microsoft.Win32.RegistryValueKind]::DWord
    )

    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
}

function Disable-ServiceIfPresent {
    param([Parameter(Mandatory)][string]$Name)

    $svc = Get-Service | Where-Object { $_.Name -eq $Name }
    if (-not $svc) {
        return $false
    }

    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $Name -Force
    }
    if ($svc.StartType -ne "Disabled") {
        Set-Service -Name $Name -StartupType Disabled
    }
    return $true
}

function Enable-ServiceIfPresent {
    param([Parameter(Mandatory)][string]$Name)

    $svc = Get-Service | Where-Object { $_.Name -eq $Name }
    if (-not $svc) {
        return $false
    }

    if ($svc.StartType -ne "Automatic") {
        Set-Service -Name $Name -StartupType Automatic
    }
    if ($svc.Status -ne "Running") {
        Start-Service -Name $Name
    }
    return $true
}

function Set-SecurityPolicy {
    param(
        [Parameter(Mandatory)]
        [string]$SectionContent,
        [string]$Areas = "SECURITYPOLICY"
    )

    $id = [guid]::NewGuid().ToString("N")
    $cfgPath = Join-Path $env:TEMP "secedit_$id.cfg"
    $dbPath = Join-Path $env:TEMP "secedit_$id.sdb"

    $cfg = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
$SectionContent
"@

    $cfg | Set-Content -Path $cfgPath -Encoding Unicode
    & secedit.exe /configure /db $dbPath /cfg $cfgPath /areas $Areas /quiet

    if (Test-Path $cfgPath) { Remove-Item $cfgPath -Force }
    if (Test-Path $dbPath) { Remove-Item $dbPath -Force }
}

Write-Host "Authorized admins " -NoNewline -ForegroundColor Yellow
Write-Host "(comma-separated, excluding current user): " -NoNewline -ForegroundColor DarkCyan
$Admins = (Read-Host) -split "," |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" }

Write-Host "Authorized standard users " -NoNewline -ForegroundColor Yellow
Write-Host "(comma-separated): " -NoNewline -ForegroundColor DarkCyan
$Users = (Read-Host) -split "," |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -ne "" }

$AllUsers = @($env:USERNAME) + $Admins + $Users

if (Confirm-Action "`nAudit users and apply password policies?" "Y") {
    if (-not $isDC) {
        $builtInUsers = @("Administrator", "DefaultAccount", "Guest", "WDAGUtilityAccount")
        $localUsers = Get-LocalUser | Where-Object {
            $_.Name -ne $env:USERNAME -and $builtInUsers -notcontains $_.Name
        }

        foreach ($user in $localUsers) {
            if ($AllUsers -notcontains $user.Name) {
                Write-Host "Removing unauthorized user: $($user.Name)"
                Remove-LocalUser -Name $user.Name
            }
        }

        $securePassword = ConvertTo-SecureString "Cyb3rP@ss2026!!" -AsPlainText -Force
        $usersGroup = @((Get-LocalGroupMember -Group "Users").Name | ForEach-Object { ($_ -split "\\")[-1] })
        $adminsGroup = @((Get-LocalGroupMember -Group "Administrators").Name | ForEach-Object { ($_ -split "\\")[-1] })

        foreach ($admin in $Admins) {
            if (-not (Get-LocalUser | Where-Object { $_.Name -eq $admin })) {
                Write-Warning "Authorized admin '$admin' does not exist locally."
                continue
            }

            Set-LocalUser -Name $admin -Password $securePassword -PasswordNeverExpires $false -UserMayChangePassword $true
            & net user "$admin" /passwordreq:yes 2>&1 | Out-Null

            if ($adminsGroup -notcontains $admin) {
                Write-Host "Adding $admin to Administrators"
                Add-LocalGroupMember -Group "Administrators" -Member $admin
            }
        }

        foreach ($stdUser in $Users) {
            if (-not (Get-LocalUser | Where-Object { $_.Name -eq $stdUser })) {
                Write-Warning "Authorized user '$stdUser' does not exist locally."
                continue
            }

            Set-LocalUser -Name $stdUser -Password $securePassword -PasswordNeverExpires $false -UserMayChangePassword $true
            & net user "$stdUser" /passwordreq:yes 2>&1 | Out-Null

            try {
                $adsiUser = [ADSI]"WinNT://$env:COMPUTERNAME/$stdUser,user"
                $adsiUser.PasswordExpired = 1
                $adsiUser.SetInfo()
            } catch {
                Write-Warning "Could not force password expiration for '$stdUser': $_"
            }

            if ($usersGroup -notcontains $stdUser) {
                Add-LocalGroupMember -Group "Users" -Member $stdUser
            }
            if ($adminsGroup -contains $stdUser) {
                Write-Host "Removing $stdUser from Administrators"
                Remove-LocalGroupMember -Group "Administrators" -Member $stdUser
            }
        }
    }

    & net accounts /minpwlen:12 /maxpwage:90 /minpwage:1 /uniquepw:10
    & net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30

    Set-SecurityPolicy -Areas "SECURITYPOLICY" -SectionContent @"
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 90
MinimumPasswordLength = 12
PasswordComplexity = 1
PasswordHistorySize = 10
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
"@
    Write-Host "Password policies applied."
} else {
    Write-Host "Skipped password policies."
}

if (Confirm-Action "`nDisable reversible encryption?" "Y") {
    Set-SecurityPolicy -Areas "SECURITYPOLICY" -SectionContent @"
[System Access]
ClearTextPassword = 0
"@
    Write-Host "Reversible encryption disabled."
} else {
    Write-Host "Skipped reversible encryption."
}

if (Confirm-Action "`nDisable Guest account?" "Y") {
    Disable-LocalUser -Name "Guest"
    Write-Host "Guest account disabled."
} else {
    Write-Host "Skipped Guest account."
}

if (Confirm-Action "`nDisable Administrator account?" "Y") {
    if ($env:USERNAME -eq "Administrator") {
        Write-Warning "Currently logged in as Administrator; skipping disable."
    } else {
        Disable-LocalUser -Name "Administrator"
        Write-Host "Administrator account disabled."
    }
} else {
    Write-Host "Skipped Administrator account."
}

if (Confirm-Action "`nLimit blank passwords to console?" "Y") {
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LimitBlankPasswordUse" -Value 1
    Write-Host "Blank password use restricted to console."
} else {
    Write-Host "Skipped blank password restriction."
}

if (Confirm-Action "`nHarden user rights?" "Y") {
    Set-SecurityPolicy -Areas "USER_RIGHTS" -SectionContent @"
[Privilege Rights]
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeDebugPrivilege = *S-1-5-32-544
SeBackupPrivilege = *S-1-5-32-544
SeRestorePrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeLoadDriverPrivilege = *S-1-5-32-544
SeSecurityPrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeSystemtimePrivilege = *S-1-5-32-544,*S-1-5-19
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDenyInteractiveLogonRight = *S-1-5-32-546
SeDenyBatchLogonRight = *S-1-5-32-546
SeDenyServiceLogonRight = *S-1-5-32-546
SeDenyRemoteInteractiveLogonRight = *S-1-5-32-546
"@

    if ($isServer) {
        Set-SecurityPolicy -Areas "USER_RIGHTS" -SectionContent @"
[Privilege Rights]
SeShutdownPrivilege = *S-1-5-32-544
"@
    }
    Write-Host "User rights assignments hardened."
} else {
    Write-Host "Skipped user rights assignments."
}

if (Confirm-Action "`nRestrict network logon to Admins?" "Y") {
    Set-SecurityPolicy -Areas "USER_RIGHTS" -SectionContent @"
[Privilege Rights]
SeNetworkLogonRight = *S-1-5-32-544
"@
    Write-Host "Network logon restricted to Administrators."
} else {
    Write-Host "Skipped network logon restriction."
}

if (Confirm-Action "`nEnable UAC?" "Y") {
    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $uacSettings = @{
        EnableLUA                  = 1
        ConsentPromptBehaviorAdmin = 2
        ConsentPromptBehaviorUser  = 0
        EnableInstallerDetection   = 1
        EnableSecureUIAPaths       = 1
        EnableUIADesktopToggle     = 0
        EnableVirtualization       = 1
        PromptOnSecureDesktop      = 1
        FilterAdministratorToken   = 1
    }
    foreach ($key in $uacSettings.Keys) {
        Set-RegistryValue -Path $uacPath -Name $key -Value $uacSettings[$key]
    }
    Write-Host "UAC hardened."
} else {
    Write-Host "Skipped UAC."
}

if (Confirm-Action "`nDisable enumerating administrator accounts on elevation?" "Y") {
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI" -Name "EnumerateAdministrators" -Value 0
    Write-Host "Administrator enumeration on elevation disabled."
} else {
    Write-Host "Skipped administrator enumeration setting."
}

if (Confirm-Action "`nEnable LSA protection and disable WDigest?" "Y") {
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0
    Write-Host "LSA protection enabled and WDigest disabled."
} else {
    Write-Host "Skipped LSA protection."
}

if (Confirm-Action "`nHarden logon policies?" "Y") {
    $polPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $winlogonPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

    Set-RegistryValue -Path $polPath -Name "DisableCAD" -Value 0
    Set-RegistryValue -Path $winlogonPath -Name "DisableCAD" -Value 0
    Set-RegistryValue -Path $polPath -Name "DontDisplayLastUserName" -Value 1
    Set-RegistryValue -Path $polPath -Name "ShutdownWithoutLogon" -Value 0
    Set-RegistryValue -Path $polPath -Name "InactivityTimeoutSecs" -Value 900
    Set-RegistryValue -Path $winlogonPath -Name "PasswordExpiryWarning" -Value 14
    Set-RegistryValue -Path $winlogonPath -Name "CachedLogonsCount" -Value "0" -Type String
    Write-Host "Interactive logon policies configured."
} else {
    Write-Host "Skipped interactive logon policies."
}

if (Confirm-Action "`nHarden NTLM and disable LM hashes?" "Y") {
    $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-RegistryValue -Path $lsaPath -Name "NoLMHash" -Value 1
    Set-RegistryValue -Path $lsaPath -Name "LmCompatibilityLevel" -Value 5
    Set-RegistryValue -Path $lsaPath -Name "DisableDomainCreds" -Value 1
    Set-RegistryValue -Path $lsaPath -Name "UseMachineId" -Value 1
    Set-RegistryValue -Path $lsaPath -Name "AllowNullSessionFallback" -Value 0

    $msvPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
    Set-RegistryValue -Path $msvPath -Name "NTLMMinClientSec" -Value 537395200
    Set-RegistryValue -Path $msvPath -Name "NTLMMinServerSec" -Value 537395200
    Write-Host "NTLM hardened."
} else {
    Write-Host "Skipped NTLM hardening."
}

if (Confirm-Action "`nDisable AutoRun, MS accounts, and clear pagefile?" "Y") {
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name "NoAutoplayfornonVolume" -Value 1
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "NoConnectedUser" -Value 3
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" -Name "ClearPageFileAtShutdown" -Value 1
    Write-Host "AutoRun disabled, Microsoft accounts blocked, and pagefile clearing enabled."
} else {
    Write-Host "Skipped AutoRun/account/pagefile settings."
}

if (Confirm-Action "`nSet logon legal notice?" "N") {
    $polPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    Set-RegistryValue -Path $polPath -Name "LegalNoticeCaption" -Value "Authorized Access Only" -Type String
    Set-RegistryValue -Path $polPath -Name "LegalNoticeText" -Value "This system is for authorized use only. All activity is monitored and logged." -Type String
    Write-Host "Legal notice banner configured."
} else {
    Write-Host "Skipped legal notice banner."
}

if (Confirm-Action "`nEnable Windows Firewall?" "Y") {
    Enable-ServiceIfPresent -Name "mpssvc" | Out-Null
    Set-NetFirewallProfile `
        -Profile Domain, Private, Public `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction Allow `
        -LogAllowed True `
        -LogBlocked True `
        -LogMaxSizeKilobytes 16384
    Write-Host "Windows Firewall enabled."
} else {
    Write-Host "Skipped Windows Firewall."
}

if (Confirm-Action "`nEnable Defender and SmartScreen?" "Y") {
    Enable-ServiceIfPresent -Name "WinDefend" | Out-Null

    $defPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
    Set-RegistryValue -Path $defPath -Name "DisableAntiSpyware" -Value 0
    Set-RegistryValue -Path $defPath -Name "DisableAntiVirus" -Value 0

    $rtpPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
    foreach ($name in @(
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableOnAccessProtection",
        "DisableScanOnRealtimeEnable",
        "DisableIOAVProtection"
    )) {
        Set-RegistryValue -Path $rtpPath -Name $name -Value 0
    }

    $mpParams = @{
        DisableRealtimeMonitoring     = $false
        DisableBehaviorMonitoring     = $false
        DisableIOAVProtection         = $false
        DisableScriptScanning         = $false
        DisableArchiveScanning        = $false
        DisableEmailScanning          = $false
        DisableRemovableDriveScanning = $false
        PUAProtection                 = "Enabled"
        MAPSReporting                 = "Advanced"
        SubmitSamplesConsent          = "SendSafeSamples"
        EnableNetworkProtection       = "Enabled"
    }
    Set-MpPreference @mpParams

    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableSmartScreen" -Value 1
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "ShellSmartScreenLevel" -Value "Block" -Type String
    Write-Host "Microsoft Defender and SmartScreen hardened."
} else {
    Write-Host "Skipped Defender and SmartScreen."
}

if (Confirm-Action "`nEnable Automatic Updates?" "Y") {
    Enable-ServiceIfPresent -Name "wuauserv" | Out-Null
    Enable-ServiceIfPresent -Name "UsoSvc" | Out-Null
    $wuPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    Set-RegistryValue -Path $wuPath -Name "NoAutoUpdate" -Value 0
    Set-RegistryValue -Path $wuPath -Name "AUOptions" -Value 4
    Set-RegistryValue -Path $wuPath -Name "AutoInstallMinorUpdates" -Value 1
    Write-Host "Automatic Updates enabled."
} else {
    Write-Host "Skipped Automatic Updates."
}

if (Confirm-Action "`nDisable Remote Desktop?" "Y") {
    Set-RegistryValue -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 1
    Get-NetFirewallRule | Where-Object { $_.DisplayGroup -eq "Remote Desktop" } | Disable-NetFirewallRule
    foreach ($svcName in @("TermService", "UmRdpService", "SessionEnv")) {
        Disable-ServiceIfPresent -Name $svcName | Out-Null
    }
    Write-Host "Remote Desktop disabled."
} else {
    Write-Host "Skipped disabling Remote Desktop."
}

if (Confirm-Action "`nHarden Remote Desktop (NLA/TLS)?" "Y") {
    $rdpTcp = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    $tsPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

    foreach ($path in @($rdpTcp, $tsPol)) {
        Set-RegistryValue -Path $path -Name "UserAuthentication" -Value 1
        Set-RegistryValue -Path $path -Name "SecurityLayer" -Value 2
        Set-RegistryValue -Path $path -Name "MinEncryptionLevel" -Value 3
        Set-RegistryValue -Path $path -Name "fPromptForPassword" -Value 1
    }
    Set-RegistryValue -Path $tsPol -Name "fEncryptRPCTraffic" -Value 1
    Set-RegistryValue -Path $tsPol -Name "fDisableCdm" -Value 1
    Write-Host "Remote Desktop hardened."
} else {
    Write-Host "Skipped RDP hardening."
}

if (Confirm-Action "`nDisable Remote Assistance?" "Y") {
    $raPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance"
    Set-RegistryValue -Path $raPath -Name "fAllowToGetHelp" -Value 0
    Set-RegistryValue -Path $raPath -Name "fAllowFullControl" -Value 0
    Get-NetFirewallRule | Where-Object { $_.DisplayGroup -eq "Remote Assistance" } | Disable-NetFirewallRule
    Write-Host "Remote Assistance disabled."
} else {
    Write-Host "Skipped Remote Assistance."
}

if (Confirm-Action "`nDisable SMBv1?" "Y") {
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
    Get-WindowsOptionalFeature -Online |
        Where-Object { $_.FeatureName -eq "SMB1Protocol" -and $_.State -eq "Enabled" } |
        Disable-WindowsOptionalFeature -Online -NoRestart | Out-Null
    if ($isServer) {
        Get-WindowsFeature -Name "FS-SMB1" | Where-Object { $_.Installed } | Uninstall-WindowsFeature | Out-Null
    }
    Write-Host "SMBv1 disabled."
} else {
    Write-Host "Skipped SMBv1."
}

if (Confirm-Action "`nDisable SMBv2/v3?" "N") {
    Set-SmbServerConfiguration -EnableSMB2Protocol $false -Force
    Write-Host "SMBv2/v3 disabled."
} else {
    Write-Host "Skipped SMBv2/v3."
}

if (Confirm-Action "`nRequire SMB signing?" "Y") {
    Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
    Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force

    $lanmanSrv = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    Set-RegistryValue -Path $lanmanSrv -Name "RequireSecuritySignature" -Value 1
    Set-RegistryValue -Path $lanmanSrv -Name "EnableSecuritySignature" -Value 1
    Set-RegistryValue -Path $lanmanSrv -Name "AutoDisconnect" -Value 15

    $lanmanWks = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
    Set-RegistryValue -Path $lanmanWks -Name "RequireSecuritySignature" -Value 1
    Set-RegistryValue -Path $lanmanWks -Name "EnableSecuritySignature" -Value 1
    Set-RegistryValue -Path $lanmanWks -Name "EnablePlainTextPassword" -Value 0
    Write-Host "SMB signing enforced."
} else {
    Write-Host "Skipped SMB signing."
}

if (Confirm-Action "`nRestrict anonymous access and simple sharing?" "Y") {
    $lanmanPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    Set-RegistryValue -Path $lanmanPath -Name "RestrictNullSessAccess" -Value 1
    Set-ItemProperty -Path $lanmanPath -Name "NullSessionShares" -Value ([string[]]@())
    Set-ItemProperty -Path $lanmanPath -Name "NullSessionPipes" -Value ([string[]]@())

    $lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
    Set-RegistryValue -Path $lsaPath -Name "RestrictAnonymous" -Value 1
    Set-RegistryValue -Path $lsaPath -Name "RestrictAnonymousSAM" -Value 1
    Set-RegistryValue -Path $lsaPath -Name "EveryoneIncludesAnonymous" -Value 0
    Set-RegistryValue -Path $lsaPath -Name "ForceGuest" -Value 0

    $lanmanWks = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"
    Set-RegistryValue -Path $lanmanWks -Name "AllowInsecureGuestAuth" -Value 0
    Set-SmbClientConfiguration -EnableInsecureGuestLogons $false -Force
    Write-Host "Anonymous access restricted."
} else {
    Write-Host "Skipped anonymous access restrictions."
}

if (Confirm-Action "`nAudit SMB shares?" "Y") {
    $defaultShares = @("ADMIN$", "C$", "D$", "E$", "IPC$", "NETLOGON", "SYSVOL", "print$")
    $customShares = Get-SmbShare | Where-Object { $defaultShares -notcontains $_.Name }

    if ($customShares) {
        foreach ($share in $customShares) {
            Write-Host "Share '$($share.Name)' -> '$($share.Path)'" -ForegroundColor DarkCyan
            if (Confirm-Action "`nRemove share '$($share.Name)'?" "N") {
                Remove-SmbShare -Name $share.Name -Force
                Write-Host "Removed share '$($share.Name)'."
            }
        }
    } else {
        Write-Host "No non-default SMB shares found."
    }
} else {
    Write-Host "Skipped SMB share audit."
}

if (Confirm-Action "`nDisable NetBIOS over TCP/IP?" "Y") {
    $netbtPath = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
    if (Test-Path $netbtPath) {
        Get-ChildItem -Path $netbtPath | ForEach-Object {
            Set-ItemProperty -Path $_.PSPath -Name "NetbiosOptions" -Value 2
        }
    }

    $adapters = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled = 'true'"
    foreach ($adapter in $adapters) {
        Invoke-CimMethod -InputObject $adapter -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [UInt32]2 } | Out-Null
    }

    Disable-ServiceIfPresent -Name "lmhosts" | Out-Null
    Write-Host "NetBIOS over TCP/IP disabled."
} else {
    Write-Host "Skipped NetBT."
}

if (Confirm-Action "`nDisable LLMNR/mDNS and harden TCP/IP?" "Y") {
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableMDNS" -Value 0

    $tcpPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    Set-RegistryValue -Path $tcpPath -Name "EnableICMPRedirect" -Value 0
    Set-RegistryValue -Path $tcpPath -Name "DisableIPSourceRouting" -Value 2
    Set-RegistryValue -Path $tcpPath -Name "PerformRouterDiscovery" -Value 0
    Set-RegistryValue -Path $tcpPath -Name "SynAttackProtect" -Value 1
    Set-RegistryValue -Path $tcpPath -Name "KeepAliveTime" -Value 300000
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" -Name "DisableIPSourceRouting" -Value 2
    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" -Name "NoNameReleaseOnDemand" -Value 1
    Write-Host "TCP/IP stack hardened."
} else {
    Write-Host "Skipped TCP/IP stack hardening."
}

if ($isServer) {
    if (Confirm-Action "`nHarden WinRM?" "Y") {
        $winrmSvc = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service"
        Set-RegistryValue -Path $winrmSvc -Name "AllowBasic" -Value 0
        Set-RegistryValue -Path $winrmSvc -Name "AllowUnencryptedTraffic" -Value 0
        Set-RegistryValue -Path $winrmSvc -Name "DisableRunAs" -Value 1

        $winrmCli = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client"
        Set-RegistryValue -Path $winrmCli -Name "AllowBasic" -Value 0
        Set-RegistryValue -Path $winrmCli -Name "AllowUnencryptedTraffic" -Value 0
        Set-RegistryValue -Path $winrmCli -Name "AllowDigest" -Value 0
        Write-Host "WinRM hardened."
    } else {
        Write-Host "Skipped WinRM hardening."
    }
}

if (Confirm-Action "`nEnforce TLS 1.2/1.3 only?" "Y") {
    $protocols = @{
        "SSL 2.0" = @{ Enabled = 0; DisabledByDefault = 1 }
        "SSL 3.0" = @{ Enabled = 0; DisabledByDefault = 1 }
        "TLS 1.0" = @{ Enabled = 0; DisabledByDefault = 1 }
        "TLS 1.1" = @{ Enabled = 0; DisabledByDefault = 1 }
        "TLS 1.2" = @{ Enabled = 1; DisabledByDefault = 0 }
        "TLS 1.3" = @{ Enabled = 1; DisabledByDefault = 0 }
    }

    $basePath = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
    foreach ($proto in $protocols.Keys) {
        foreach ($sub in @("Client", "Server")) {
            $path = "$basePath\$proto\$sub"
            Set-RegistryValue -Path $path -Name "Enabled" -Value $protocols[$proto].Enabled
            Set-RegistryValue -Path $path -Name "DisabledByDefault" -Value $protocols[$proto].DisabledByDefault
        }
    }

    foreach ($netPath in @(
        "HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319"
    )) {
        if (Test-Path $netPath) {
            Set-RegistryValue -Path $netPath -Name "SchUseStrongCrypto" -Value 1
            Set-RegistryValue -Path $netPath -Name "SystemDefaultTlsVersions" -Value 1
        }
    }
    Write-Host "SSL/TLS protocols configured."
} else {
    Write-Host "Skipped SSL/TLS protocols."
}

if (Confirm-Action "`nDisable ActiveX?" "Y") {
    $zoneRoots = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Zones",
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Zones"
    )
    foreach ($root in $zoneRoots) {
        foreach ($zone in @("1", "2", "3", "4")) {
            foreach ($id in @("1200", "1201", "1405", "2201")) {
                Set-RegistryValue -Path "$root\$zone" -Name $id -Value 3
            }
        }
    }
    Write-Host "ActiveX controls disabled."
} else {
    Write-Host "Skipped ActiveX."
}

if (Confirm-Action "`nHarden Chrome, Edge, and Firefox?" "Y") {
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "DefaultPopupsSetting" -Value 2
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "SafeBrowsingProtectionLevel" -Value 1
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "DefaultPopupsSetting" -Value 2
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenEnabled" -Value 1
    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "SmartScreenPuaEnabled" -Value 1

    $ffPolicyPath = "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\PopupBlocking"
    Set-RegistryValue -Path $ffPolicyPath -Name "Default" -Value 1
    Set-RegistryValue -Path $ffPolicyPath -Name "Locked" -Value 1

    $ffJson = '{"policies":{"PopupBlocking":{"Default":true,"Locked":true}}}'
    foreach ($installDir in @(
        "C:\Program Files\Mozilla Firefox\distribution",
        "C:\Program Files (x86)\Mozilla Firefox\distribution"
    )) {
        if (Test-Path (Split-Path $installDir)) {
            if (-not (Test-Path $installDir)) {
                New-Item -Path $installDir -ItemType Directory -Force | Out-Null
            }
            Set-Content -Path "$installDir\policies.json" -Value $ffJson -Encoding UTF8
        }
    }
    Write-Host "Browser policies configured."
} else {
    Write-Host "Skipped browser policies."
}

if (Confirm-Action "`nDelete browser extensions?" "Y") {
    Get-Process | Where-Object { @("chrome", "msedge", "firefox") -contains $_.ProcessName } | Stop-Process -Force
    Start-Sleep -Seconds 1

    $userFolders = Get-ChildItem -Path "C:\Users" -Directory -Force -Attributes !ReparsePoint
    foreach ($u in $userFolders) {
        $chromeExt = "$($u.FullName)\AppData\Local\Google\Chrome\User Data\Default\Extensions"
        if (Test-Path $chromeExt) { Remove-Item -Path "$chromeExt\*" -Recurse -Force }

        $edgeExt = "$($u.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\Extensions"
        if (Test-Path $edgeExt) { Remove-Item -Path "$edgeExt\*" -Recurse -Force }

        $ffProfiles = "$($u.FullName)\AppData\Roaming\Mozilla\Firefox\Profiles"
        if (Test-Path $ffProfiles) {
            Get-ChildItem -Path $ffProfiles -Directory | ForEach-Object {
                $extDir = Join-Path $_.FullName "extensions"
                $extJson = Join-Path $_.FullName "extensions.json"
                if (Test-Path $extDir) { Remove-Item -Path "$extDir\*" -Recurse -Force }
                if (Test-Path $extJson) { Remove-Item -Path $extJson -Force }
            }
        }
    }

    foreach ($reg in @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        "HKLM:\SOFTWARE\Google\Chrome\Extensions",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"
    )) {
        if (Test-Path $reg) { Remove-Item -Path $reg -Recurse -Force }
    }

    foreach ($dir in @(
        "C:\Program Files\Mozilla Firefox\distribution\extensions",
        "C:\Program Files (x86)\Mozilla Firefox\distribution\extensions"
    )) {
        if (Test-Path $dir) { Remove-Item -Path "$dir\*" -Recurse -Force }
    }

    Write-Host "Browser extensions removed."
} else {
    Write-Host "Skipped browser extensions."
}

$serviceChecks = @(
    @{ Name = "RemoteRegistry"; Prompt = "`nDisable Remote Registry?"; Default = "Y" },
    @{ Name = "TlntSvr";        Prompt = "`nDisable Telnet?"; Default = "Y" },
    @{ Name = "upnphost";       Prompt = "`nDisable UPnP?"; Default = "Y" },
    @{ Name = "SSDPSRV";        Prompt = "`nDisable SSDP Discovery?"; Default = "Y" },
    @{ Name = "ftpsvc";         Prompt = "`nDisable FTP?"; Default = "Y" },
    @{ Name = "W3SVC";          Prompt = "`nDisable IIS?"; Default = "Y" },
    @{ Name = "WMSvc";          Prompt = "`nDisable Web Management Service?"; Default = "Y" },
    @{ Name = "Spooler";        Prompt = "`nDisable Print Spooler?"; Default = "Y" }
)

foreach ($item in $serviceChecks) {
    if (Confirm-Action $item.Prompt $item.Default) {
        Disable-ServiceIfPresent -Name $item.Name | Out-Null
        if ($item.Name -eq "TlntSvr") {
            Get-WindowsOptionalFeature -Online |
                Where-Object { $_.FeatureName -eq "TelnetClient" -and $_.State -eq "Enabled" } |
                Disable-WindowsOptionalFeature -Online -NoRestart | Out-Null
        }
        Write-Host "$($item.Name) disabled."
    } else {
        Write-Host "Skipped $($item.Name)."
    }
}

if (Confirm-Action "`nDisable Simple TCP/IP Services?" "Y") {
    Disable-ServiceIfPresent -Name "simptcp" | Out-Null
    Get-WindowsOptionalFeature -Online |
        Where-Object { $_.FeatureName -eq "SimpleTCP" -and $_.State -eq "Enabled" } |
        Disable-WindowsOptionalFeature -Online -NoRestart | Out-Null
    Write-Host "Simple TCP/IP Services disabled."
} else {
    Write-Host "Skipped Simple TCP/IP Services."
}

if (Confirm-Action "`nDisable SNMP?" "Y") {
    Disable-ServiceIfPresent -Name "SNMP" | Out-Null
    Disable-ServiceIfPresent -Name "SNMPTRAP" | Out-Null
    Write-Host "SNMP services disabled."
} else {
    Write-Host "Skipped SNMP."
}

if (Confirm-Action "`nDisable unnecessary services?" "Y") {
    $extraServices = @(
        "SharedAccess", "Browser", "RpcLocator", "TapiSrv", "bthserv",
        "XblAuthManager", "XblGameSave", "XboxNetApiSvc", "XboxGipSvc",
        "DiagTrack", "dmwappushservice", "MapsBroker", "lfsvc",
        "PeerDistSvc", "p2psvc", "p2pimsvc", "PNRPsvc", "lltdsvc",
        "NetTcpPortSharing", "RasAuto", "irmon"
    )
    foreach ($svcName in $extraServices) {
        Disable-ServiceIfPresent -Name $svcName | Out-Null
    }
    Write-Host "Unnecessary services disabled."
} else {
    Write-Host "Skipped extra services."
}

if (Confirm-Action "`nDisable legacy Windows features?" "Y") {
    $features = @(
        "MicrosoftWindowsPowerShellV2Root",
        "MicrosoftWindowsPowerShellV2",
        "TFTP",
        "FaxServicesClientPackage"
    )
    $enabledFeatures = Get-WindowsOptionalFeature -Online | Where-Object {
        $features -contains $_.FeatureName -and $_.State -eq "Enabled"
    }
    foreach ($feat in $enabledFeatures) {
        Disable-WindowsOptionalFeature -Online -FeatureName $feat.FeatureName -NoRestart | Out-Null
    }
    Write-Host "Insecure Windows features disabled."
} else {
    Write-Host "Skipped Windows features."
}

if (Confirm-Action "`nEnable auditing and expand logs?" "Y") {
    $auditCategories = @(
        "Account Logon", "Account Management", "DS Access", "Logon/Logoff",
        "Object Access", "Policy Change", "Privilege Use", "Detailed Tracking", "System"
    )
    foreach ($cat in $auditCategories) {
        & auditpol.exe /set /category:"$cat" /success:enable /failure:enable 2>&1 | Out-Null
    }
    & auditpol.exe /set /category:* /success:enable /failure:enable 2>&1 | Out-Null

    Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Value 1

    & wevtutil.exe sl Security /ms:201326592 2>&1 | Out-Null
    & wevtutil.exe sl Application /ms:33554432 2>&1 | Out-Null
    & wevtutil.exe sl System /ms:33554432 2>&1 | Out-Null

    Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
    Write-Host "Auditing and Event Log sizes configured."
} else {
    Write-Host "Skipped auditing."
}

if (Confirm-Action "`nCheck hosts file?" "Y") {
    $hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
    if (Test-Path $hostsPath) {
        $customHosts = Get-Content $hostsPath | Where-Object {
            $_ -match '\S' -and $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$'
        }
        if ($customHosts) {
            Write-Warning "Non-standard entries found in hosts file:"
            $customHosts | ForEach-Object { Write-Host "  $_" }
            if (Confirm-Action "`nReset hosts file?" "N") {
                @"
# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
# This file contains the mappings of IP addresses to host names. Each
# entry should be kept on an individual line. The IP address should
# be placed in the first column followed by the corresponding host name.
# The IP address and the host name should be separated by at least one
# space.
#
# Additionally, comments (such as these) may be inserted on individual
# lines or following the machine name denoted by a '#' symbol.
#
# For example:
#
#      102.54.94.97     ://acme.com          # source server
#       38.25.63.10     ://acme.com              # x client host

# localhost name resolution is handled within DNS itself.
#	127.0.0.1       localhost
#	::1             localhost
"@ | Set-Content -Path $hostsPath -Encoding ASCII
                Write-Host "Hosts file reset."
            }
        } else {
            Write-Host "Hosts file is clean."
        }
    }
} else {
    Write-Host "Skipped hosts file check."
}

if (Confirm-Action "`nAudit scheduled tasks and Run keys?" "Y") {
    $customTasks = Get-ScheduledTask | Where-Object {
        $_.TaskPath -notlike "\Microsoft\*" -and $_.State -ne "Disabled"
    }
    if ($customTasks) {
        Write-Warning "Non-Microsoft scheduled tasks found:"
        foreach ($t in $customTasks) {
            Write-Host "  $($t.TaskPath)$($t.TaskName) -> $($t.Actions.Execute) $($t.Actions.Arguments)"
        }
    } else {
        Write-Host "No non-Microsoft scheduled tasks found."
    }

    foreach ($runKey in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
    )) {
        if (Test-Path $runKey) {
            $props = Get-ItemProperty -Path $runKey
            $props.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
                Write-Host "  [$runKey] $($_.Name) = $($_.Value)"
            }
        }
    }
} else {
    Write-Host "Skipped startup/task audit."
}

if (Confirm-Action "`nScan for netcat backdoors?" "Y") {
    $ncNames = @('nc', 'nc32', 'nc64', 'ncat', 'netcat')
    $ncBinaries = @('nc.exe', 'nc32.exe', 'nc64.exe', 'ncat.exe', 'netcat.exe')
    $ncPattern = '(?i)(^|[\\/\s])(nc(?:32|64)?|ncat|netcat)(\.(exe|bat|cmd|ps1|vbs))?(\s|$)'
    $ncCmdPattern = '(?i)(\s-[a-z]*e\s+(cmd|powershell|pwsh)|-(lvp|lnvp|lvnp)\s+\d+)'
    $foundAny = $false

    $procs = Get-CimInstance -ClassName Win32_Process
    $procMap = @{}

    foreach ($p in $procs) {
        $procMap[[int]$p.ProcessId] = $p
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($p.Name).ToLower()
        if (($ncNames -contains $baseName) -or ($p.CommandLine -match $ncPattern) -or ($p.CommandLine -match $ncCmdPattern)) {
            Write-Warning "Netcat process running: $($p.Name) (PID $($p.ProcessId)) | $($p.CommandLine)"
            $foundAny = $true
        }
    }

    foreach ($c in (Get-NetTCPConnection)) {
        $proc = $procMap[[int]$c.OwningProcess]
        if ($proc) {
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($proc.Name).ToLower()
            if (($ncNames -contains $baseName) -or ($proc.CommandLine -match $ncPattern) -or ($proc.CommandLine -match $ncCmdPattern)) {
                Write-Warning "Netcat TCP $($c.State) on $($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) (PID $($c.OwningProcess))"
                $foundAny = $true
            }
        }
    }

    foreach ($u in (Get-NetUDPEndpoint)) {
        $proc = $procMap[[int]$u.OwningProcess]
        if ($proc) {
            $baseName = [System.IO.Path]::GetFileNameWithoutExtension($proc.Name).ToLower()
            if (($ncNames -contains $baseName) -or ($proc.CommandLine -match $ncPattern) -or ($proc.CommandLine -match $ncCmdPattern)) {
                Write-Warning "Netcat UDP endpoint on $($u.LocalAddress):$($u.LocalPort) (PID $($u.OwningProcess))"
                $foundAny = $true
            }
        }
    }

    Get-CimInstance -ClassName Win32_Service | Where-Object {
        ($_.PathName -match $ncPattern) -or ($_.PathName -match $ncCmdPattern)
    } | ForEach-Object {
        Write-Warning "Netcat service found: $($_.Name) -> $($_.PathName)"
        $foundAny = $true
    }

    Get-ScheduledTask | Where-Object {
        $_.Actions | Where-Object {
            ($_.Execute -match $ncPattern) -or ($_.Arguments -match $ncPattern) -or ($_.Arguments -match $ncCmdPattern)
        }
    } | ForEach-Object {
        Write-Warning "Netcat scheduled task found: $($_.TaskPath)$($_.TaskName)"
        $foundAny = $true
    }

    foreach ($runKey in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )) {
        if (Test-Path $runKey) {
            $props = Get-ItemProperty -Path $runKey
            $props.PSObject.Properties | Where-Object {
                $_.Name -notlike 'PS*' -and (($_.Value -match $ncPattern) -or ($_.Value -match $ncCmdPattern))
            } | ForEach-Object {
                Write-Warning "Netcat startup entry: [$runKey] $($_.Name) = $($_.Value)"
                $foundAny = $true
            }
        }
    }

    $queue = [System.Collections.Generic.Queue[string]]::new()
    foreach ($scanRoot in @(
        'C:\Users',
        'C:\ProgramData',
        'C:\Program Files',
        'C:\Program Files (x86)',
        'C:\Temp',
        'C:\Windows\Temp',
        'C:\Windows\System32',
        'C:\Windows\SysWOW64',
        'C:\inetpub'
    )) {
        if (Test-Path $scanRoot) {
            $queue.Enqueue($scanRoot)
        }
    }

    foreach ($rootFile in (Get-ChildItem -Path 'C:\' -File -Force)) {
        if ($ncBinaries -contains $rootFile.Name.ToLower()) {
            Write-Warning "Netcat binary found: $($rootFile.FullName)"
            $foundAny = $true
        }
    }

    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        try {
            foreach ($file in [System.IO.Directory]::EnumerateFiles($dir)) {
                $name = [System.IO.Path]::GetFileName($file).ToLower()
                if ($ncBinaries -contains $name) {
                    Write-Warning "Netcat binary found: $file"
                    $foundAny = $true
                }
            }
            foreach ($subDir in [System.IO.Directory]::EnumerateDirectories($dir)) {
                $attrs = [System.IO.File]::GetAttributes($subDir)
                if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $queue.Enqueue($subDir)
                }
            }
        }
        catch [System.UnauthorizedAccessException] { }
        catch [System.PathTooLongException] { }
    }

    if (-not $foundAny) {
        Write-Host 'No netcat backdoors found.'
    } else {
        Write-Host 'Netcat backdoor scan complete.'
    }
} else {
    Write-Host "Skipped netcat backdoor scan."
}

if (Confirm-Action "`nClear other users' personal folders?" "Y") {
    $targetFolders = @("Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos")
    $otherUsers = ($Admins + $Users) | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" -and $_ -ne $env:USERNAME }

    foreach ($user in $otherUsers) {
        $userPath = "C:\Users\$user"
        if (-not (Test-Path $userPath)) { continue }

        Write-Host "Cleaning personal folders for $user"
        foreach ($folder in $targetFolders) {
            $folderPath = Join-Path $userPath $folder
            if (Test-Path $folderPath) {
                Get-ChildItem -Path $folderPath -Force | Remove-Item -Recurse -Force
            }
        }
    }
    Write-Host "Personal folder cleanup complete."
} else {
    Write-Host "Skipped personal folder cleanup."
}

$defaultExts = @(
    # Audio
    "mp3", "wav", "aac", "flac", "ogg", "wma", "m4a", "m4b", "m4p", "alac", "aiff", "opus", "mid", "midi", "amr", "ape", "ra", "rm",
    # Video
    "mp4", "avi", "mkv", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "3gp", "3g2", "vob", "ts", "m2ts", "mts", "ogv", "swf", "divx", "xvid", "rmvb", "asf",
    # Images
    "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "svg", "ico", "heic", "heif", "raw", "cr2", "nef", "arw", "psd", "ai", "eps",
    # Executables and binaries
    "exe", "msi", "msp", "msu", "com", "scr", "pif", "cpl", "dll", "sys", "drv", "ocx", "bin", "elf", "appimage", "dmg", "pkg", "deb", "rpm", "apk", "ipa",
    # Scripts, web code, and shortcuts
    "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "bash", "zsh", "py", "pyw", "pyc", "rb", "pl",
    "php", "php3", "php4", "php5", "phtml", "asp", "aspx", "jsp", "jspx", "cfm", "cgi", "reg", "inf", "lnk", "url", "scf",
    # Archives
    "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "z", "cab", "lzh", "ace", "arj", "jar", "war", "ear",
    # Disk images and virtual machines
    "iso", "img", "vhd", "vhdx", "vmdk", "vdi", "ova", "ovf", "qcow2", "nrg", "cue",
    # P2P, captures, keys, and databases
    "torrent", "pcap", "pcapng", "cap", "hccapx", "key", "pem", "pfx", "p12", "ppk", "kdbx", "sql", "sqlite", "sqlite3", "db", "mdb", "accdb", "dmp", "bak"
) -join ", "

Write-Host "`nProhibited file extensions " -NoNewline -ForegroundColor Yellow
Write-Host "(press Enter for exhaustive default): " -NoNewline -ForegroundColor DarkCyan
$inputExts = Read-Host
if ([string]::IsNullOrWhiteSpace($inputExts)) {
    $inputExts = $defaultExts
}

$extArray = $inputExts -split "," | ForEach-Object { $_.Trim().TrimStart(".*").ToLower() } | Where-Object { $_ -ne "" }
$extFilter = $extArray | ForEach-Object { ".$_" }

Write-Host "Scanning user profiles for prohibited files..."
$foundFiles = [System.Collections.Generic.List[PSObject]]::new()
$userDirs = Get-ChildItem -Path "C:\Users" -Directory -Force -Attributes !ReparsePoint

foreach ($uDir in $userDirs) {
    $subDirs = Get-ChildItem -Path $uDir.FullName -Directory -Force -Attributes !ReparsePoint |
        Where-Object { $_.Name -ne "AppData" }

    foreach ($subDir in $subDirs) {
        $subFiles = Get-ChildItem -Path $subDir.FullName -Recurse -File -Force -Attributes !ReparsePoint |
            Where-Object { $extFilter -contains $_.Extension.ToLower() }
        if ($subFiles) { $foundFiles.AddRange([PSObject[]]$subFiles) }
    }

    $rootFiles = Get-ChildItem -Path $uDir.FullName -File -Force |
        Where-Object { $extFilter -contains $_.Extension.ToLower() }
    if ($rootFiles) { $foundFiles.AddRange([PSObject[]]$rootFiles) }
}

if ($foundFiles.Count -gt 0) {
    foreach ($file in $foundFiles) {
        Write-Host "$($file.Extension.TrimStart('.').ToUpper()): $($file.FullName)"
    }
    Write-Host "$($foundFiles.Count) prohibited files logged to $LogPath."
} else {
    Write-Host "No prohibited files found."
}

if (Confirm-Action "`nUpdate Defender and run full scan?" "Y") {
    Update-MpSignature
    Start-MpScan -ScanType FullScan -AsJob
    Write-Host "Defender full scan started in background."
} else {
    Write-Host "Skipped Defender scan."
}

Stop-Transcript

& gpresult.exe /h $ReportPath /f
Write-Host "Done. Log: $LogPath | Group Policy Report: $ReportPath"
