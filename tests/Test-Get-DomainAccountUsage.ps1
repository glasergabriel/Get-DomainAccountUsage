# Checks for Get-DomainAccountUsage.ps1. Reads this computer only; no domain, no
# network. Run: powershell -File .\tests\Test-Get-DomainAccountUsage.ps1
$ErrorActionPreference = 'Stop'
$Script = Join-Path $PSScriptRoot '..\Get-DomainAccountUsage.ps1'
. $Script

$script:Failed = 0
function Assert {
    param([string]$Name, [bool]$Condition)
    if ($Condition) { Write-Host "ok    $Name" }
    else { Write-Host "FAIL  $Name"; $script:Failed++ }
}

$Temp = Join-Path ([IO.Path]::GetTempPath()) "DomainAccountUsage_$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $Temp | Out-Null
$RealName = $env:COMPUTERNAME
try {
    # Names
    Set-Content -LiteralPath "$Temp\list.txt" -Value 'SRV1', '# comment', '', ' SRV2 ', 'srv1'
    Assert 'a file is read without comments and duplicates' ((@(Read-NameList "$Temp\list.txt") -join '|') -eq 'SRV1|SRV2')
    Assert 'a comma list is split' ((@(Read-NameList 'a, b') -join '|') -eq 'a|b')
    Assert 'domain of an OU' ((Get-OuDomain 'OU=Servers,DC=contoso,DC=com') -eq 'contoso.com')

    # AD values
    $Now = Get-Date '2026-12-30 12:00'
    $Set = $Now.AddDays(-100).AddHours(-1)
    $Info = ConvertTo-AccountInfo -Now $Now -Values @{ pwdlastset = "$($Set.ToFileTime())"; useraccountcontrol = '66048'; objectcategory = 'CN=Person,CN=Schema' }
    Assert 'password date and age' ($Info.PasswordLastSet -eq $Set.ToString('yyyy-MM-dd HH:mm') -and $Info.AgeDays -eq 100)
    Assert 'enabled, password never expires' ($Info.Enabled -eq 'Yes' -and $Info.NeverExpires -eq 'Yes' -and $Info.Type -eq 'User')
    $Info = ConvertTo-AccountInfo -Values @{ pwdlastset = '0'; useraccountcontrol = '514'; objectcategory = 'CN=Person,CN=Schema' }
    Assert 'date 0 is not shown as 1601' ($Info.PasswordLastSet -eq '' -and $null -eq $Info.AgeDays -and $Info.Note -like 'no date*')
    Assert 'disabled account' ($Info.Enabled -eq 'No')
    $Info = ConvertTo-AccountInfo -Values @{ pwdlastset = "$($Set.ToFileTime())"; useraccountcontrol = '4096'; objectcategory = 'CN=ms-DS-Group-Managed-Service-Account,CN=Schema' }
    Assert 'gMSA is recognised' ($Info.Type -eq 'gMSA')
    Assert 'account not in AD' ((ConvertTo-AccountInfo).Note -eq 'not found in AD')

    # WinRM messages
    Assert 'Kerberos message keeps the cause' ((Get-ShortMessage 'Connecting to remote server a.b failed with the following error message : WinRM cannot process the request. The following error occurred while using Kerberos authentication: Cannot find the computer a. Verify that') -like '*Cannot find the computer a.')

    # Scan of this computer. With another computer name its local accounts look
    # like domain accounts, so finding and leaving out can both be checked.
    $User = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $Config = "<configuration><system.applicationHost><applicationPools>
        <add name='Own'><processModel identityType='SpecificUser' userName='$User' /></add>
        <add name='Inherits' />
        <add name='BuiltIn'><processModel identityType='ApplicationPoolIdentity' userName='$User' /></add>
        <add name='Deleted'><processModel identityType='SpecificUser' userName='NODOMAIN\gone' /></add>
        <applicationPoolDefaults><processModel identityType='SpecificUser' userName='$User' /></applicationPoolDefaults>
        </applicationPools><sites><site name='Web'><application path='/app'><virtualDirectory path='/files' userName='$User' /></application>
        <application path='/'><virtualDirectory path='/' /></application></site></sites></system.applicationHost>
        <system.webServer><security><authentication><anonymousAuthentication userName='IUSR' /></authentication></security></system.webServer>
        <location path='Web/pub'><system.webServer><security><authentication><anonymousAuthentication userName='$User' /></authentication></security></system.webServer></location>
        </configuration>"
    Set-Content -LiteralPath "$Temp\applicationHost.config" -Value $Config

    $Rows = @(& $Scan $Temp)
    Assert 'scan ends with Done' ($Rows[-1].Kind -eq 'Done')
    Assert 'local accounts are left out' (-not @($Rows | Where-Object { $_.Account -eq $User }).Count)
    foreach ($P in $Rows | Where-Object { $_.Kind -eq 'Problem' }) { Write-Host "note  $($P.Item): $($P.Note)" }

    $env:COMPUTERNAME = 'OTHER'
    $Rows = @(& $Scan $Temp)
    $Iis = @($Rows | Where-Object { $_.Kind -eq 'AppPool' -or $_.Kind -like 'IIS*' })
    Assert 'pool with an own account' (@($Iis | Where-Object { $_.Item -eq 'Own' -and $_.Account -eq $User -and $_.Sid }).Count -eq 1)
    Assert 'pool that inherits the default account' (@($Iis | Where-Object { $_.Item -eq 'Inherits' }).Count -eq 1)
    Assert 'pool with a built-in identity is left out' (-not @($Iis | Where-Object { $_.Item -eq 'BuiltIn' }).Count)
    Assert 'unknown account is listed without a SID' (@($Iis | Where-Object { $_.Item -eq 'Deleted' -and $_.Account -eq 'NODOMAIN\gone' -and -not $_.Sid }).Count -eq 1)
    Assert 'Connect as' (@($Iis | Where-Object { $_.Kind -eq 'IIS ConnectAs' -and $_.Item -eq 'Web/app/files' }).Count -eq 1)
    Assert 'anonymous account, IUSR left out' ((@($Iis | Where-Object { $_.Kind -eq 'IIS Anonymous' } | ForEach-Object { $_.Item }) -join '|') -eq 'Web/pub')
    Assert 'no built-in account is listed' (-not @($Rows | Where-Object { $_.Account -match '^(NT |LocalSystem|IIS APPPOOL)' }).Count)

    Set-Content -LiteralPath "$Temp\redirection.config" -Value "<configuration><configurationRedirection enabled='true' path='x' /></configuration>"
    Assert 'shared configuration is a problem' (@(& $Scan $Temp | Where-Object { $_.Kind -eq 'Problem' -and $_.Item -eq 'IIS' }).Count -eq 1)
    $env:COMPUTERNAME = $RealName

    # Whole run with a stand-in for the servers, in its own process
    $Runner = "$Temp\run.ps1"
    Set-Content -LiteralPath $Runner -Value @"
function global:Invoke-Command {
    [CmdletBinding()] param([string[]]`$ComputerName, `$ScriptBlock)
    foreach (`$C in `$ComputerName | Where-Object { `$_ -ne 'DEAD' }) {
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Service'; Item = 'SvcA'; State = 'Running'; Account = 'NODOMAIN\gone'; Sid = ''; Note = '' }
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Task'; Item = '\TaskB'; State = 'Ready'; Account = 'NODOMAIN\gone'; Sid = ''; Note = 'no stored password' }
        [pscustomobject]@{ PSComputerName = `$C; Kind = 'Done'; Item = ''; State = ''; Account = ''; Sid = ''; Note = '' }
    }
}
& '$Script' -ComputerName `$args[0] -ExcludeServers OLD.contoso.com,TYPO -CsvPath '$Temp\out.csv'
exit `$LASTEXITCODE
"@
    $Text = (powershell -NoProfile -ExecutionPolicy Bypass -File $Runner 'WEB1,OLD,DEAD') -join "`n"
    Assert 'an unreachable server exits 3' ($LASTEXITCODE -eq 3)
    Assert 'the unreachable server is named' ($Text -match 'DEAD: NOT CHECKED')
    Assert 'an excluded server is left out, a typo is reported' ($Text -match "'TYPO' matches none" -and $Text -match 'Checking 2 server')
    Assert 'a task without a stored password is only counted' ($Text -match '1 task\(s\) without' -and $Text -notmatch 'TaskB')
    $Csv = @(Import-Csv -LiteralPath "$Temp\out.csv")
    Assert 'CSV has one row per place' ($Csv.Count -eq 2 -and $Csv[0].Server -eq 'WEB1' -and $Csv[0].Account -eq 'NODOMAIN\gone')
    powershell -NoProfile -ExecutionPolicy Bypass -File $Runner 'WEB1' | Out-Null
    Assert 'everything checked exits 0' ($LASTEXITCODE -eq 0)
    powershell -NoProfile -ExecutionPolicy Bypass -File $Script | Out-Null
    Assert 'no server given exits 2' ($LASTEXITCODE -eq 2)
}
finally {
    $env:COMPUTERNAME = $RealName
    Remove-Item -LiteralPath $Temp -Recurse -Force
}

if ($script:Failed) { Write-Host "$script:Failed failed"; exit 1 }
Write-Host 'All passed'
exit 0
