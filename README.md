# AD Bulk Deprovisioning

A reusable PowerShell script for offboarding leavers in any Active Directory environment. Nothing is hard-coded: pass a list of usernames (or a terminations CSV) and the script looks each person up, snapshots their access, removes it, and writes an audit CSV.

## What it does, per user

1. **Looks up the account**: display name, department, manager, enabled state, groups.
2. **Snapshots access** before changing anything (audit trail and rollback reference).
3. **Removes group memberships**, keeping the primary group (normally Domain Users) and anything in `-ExcludeGroups`.
4. **Disables the account** and stamps the description: `Deprovisioned 2026-12-14 - RITM0012345`.
5. **Optionally moves it** to a Disabled Users OU (`-DisabledOU`).

One user failing (typo, not found, no rights on a group) is recorded and the rest carry on.

## Usage

Requires the `ActiveDirectory` module (RSAT) and rights to modify the users and groups.

```powershell
# 1. Dry run first: shows every change, makes none, still writes the report
.\Remove-UserAccess.ps1 -Users jsmith, adoe -TicketNumber RITM0012345 -WhatIf

# 2. Live run from a terminations CSV (prompts per change; add -Confirm:$false to skip prompts)
.\Remove-UserAccess.ps1 -CsvPath .\leavers.csv -TicketNumber RITM0012345

# Different domain/DC, move to a Disabled OU, protect extra groups
.\Remove-UserAccess.ps1 -CsvPath .\leavers.csv -CsvColumn Username -TicketNumber CHG0042 `
    -Server dc01.contoso.com -DisabledOU "OU=Disabled Users,DC=contoso,DC=com" `
    -ExcludeGroups "Payroll-Retention" -OutputPath C:\Audit
```

| Parameter | Purpose |
|---|---|
| `-Users` | One or more sAMAccountNames / UPNs / DNs |
| `-CsvPath`, `-CsvColumn` | Read usernames from a CSV column (default `SamAccountName`) |
| `-TicketNumber` | Stamped on accounts; names the report |
| `-Server` | Target domain or DC (default: current domain) |
| `-DisabledOU` | Move disabled accounts here |
| `-ExcludeGroups` | Groups never to remove |
| `-OutputPath` | Where the CSV and log go (default: current folder) |
| `-WhatIf` / `-Confirm` | Standard PowerShell dry run / confirmation |

## Output

- `<Ticket>-deprovisioning-<timestamp>.csv`: one row per user with groups before, groups removed, failures, status (`Success`, `Partial`, `Failed`, `DryRun`). Attach to the ticket for IT Risk / audit.
- `<Ticket>-deprovisioning-<timestamp>.log`: full transcript.

These files are git-ignored so real leaver data never ends up in the repo.

## Where it fits

In an IGA-governed environment (SailPoint, Saviynt, etc.) the leaver lifecycle event should own removal so it stays governed. Use this script to verify the IGA removed everything, clean up access it doesn't manage, or handle emergency terminations where your process allows it.

## Scope

Covers on-prem Active Directory only. Entra ID / Microsoft 365 sessions, licences, mailboxes and SaaS apps need separate steps (e.g. Microsoft Graph `Revoke-MgUserSignInSession`).
