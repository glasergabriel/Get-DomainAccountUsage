# Get-DomainAccountUsage

Finds every domain account that is used on the servers of an AD OU, and shows
when its password was last changed, oldest first. **Read only.** Windows
PowerShell 5.1; the ActiveDirectory module is not needed.

## Usage

```powershell
.\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com'
.\Get-DomainAccountUsage.ps1 -ServerOU 'OU=Servers,DC=contoso,DC=com' -ExcludeServers .\old.txt
.\Get-DomainAccountUsage.ps1 -ComputerName WEB01,WEB02      # or a text file
.\Get-DomainAccountUsage.ps1 -ServerOU '...' -Debug         # mail the masked output
```

The OU's enabled computers are checked, those in the OUs under it too. They need
PowerShell remoting (WinRM), and you need local admin rights there
(`-Credential` for another account).

## What it looks at

| Kind | Account of |
|------|------------|
| Service | a Windows service |
| AppPool | an IIS application pool |
| IIS ConnectAs | a site, application or virtual directory ("Connect as") |
| IIS Anonymous | anonymous access |
| Task | a scheduled task ("no stored password": a password change does not affect it) |
| COM+ | a COM+ application |

Local and built-in accounts are left out. "Not found" means that the server
does not know the name: the account was deleted, or its domain does not answer.

IIS is read from `applicationHost.config`, so the WebAdministration module is not
needed. A server with an IIS shared configuration is reported as a problem.

**Not covered:** `web.config` files and connection strings, SQL Server
credentials and jobs, stored credentials, mapped drives, automatic logon,
cluster resources.

## Output

A table of the accounts, then the places of each one (tasks without a stored
password are only counted), then the servers that could not be checked. An account can be in use on those too.

The CSV has one row per place, with real names:
`%ProgramData%\DomainAccountUsage\DomainAccountUsage_<time>.csv`, or `-CsvPath`.

| Exit code | Meaning |
|-----------|---------|
| 0 | Done |
| 2 | Script error |
| 3 | A server or an account could not be (completely) checked |

## Mail and settings

`-Debug` mails the output with server, account and item names replaced by
placeholders. Read a mail before you forward it. Copy
`gab_scripts.settings.example.psd1` to `gab_scripts.settings.psd1` and fill it in,
or use `-MailTo`, `-MailFrom` and `-SmtpServer`.

`-Report` sends the run to InfraPortal, an internal web portal that is not part of
this repository. Without a portal address nothing is sent.

## Tests

```powershell
powershell -File .\tests\Test-Get-DomainAccountUsage.ps1
```

They need no domain and no servers. Use at your own risk.
