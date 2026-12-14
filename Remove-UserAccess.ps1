<#
.SYNOPSIS
    Bulk deprovisioning of Active Directory leavers, with an access snapshot and audit CSV.

.DESCRIPTION
    Environment-agnostic leaver script. Nothing about the users or the domain is hard-coded:
    pass any number of usernames (or a CSV of terminations) and the script, for each user:

      1. Looks up the account and its details (name, department, manager, groups).
      2. Snapshots their current access (audit trail + rollback reference).
      3. Removes every group membership except the primary group (normally Domain Users).
      4. Disables the account and stamps the description with the date and ticket number.
      5. Optionally moves the account to a "Disabled Users" OU.

    A single CSV of everything processed is written at the end, ready to attach to the
    change/ticket (ServiceNow, Jira, etc.) for IT Risk and audit.

    In an IGA-governed environment (SailPoint, Saviynt, etc.) the leaver lifecycle event should
    normally own removal. Use this script to verify the IGA removed everything, to clean up access
    it does not manage, or for emergency terminations where your process allows it.

.PARAMETER Users
    One or more sAMAccountNames (or UPNs / distinguished names).

.PARAMETER CsvPath
    Path to a CSV of leavers. Use -CsvColumn to name the column holding the username
    (default: SamAccountName).

.PARAMETER TicketNumber
    Change / request number stamped on each account and used to name the report.

.PARAMETER Server
    Domain controller or domain to target. Defaults to the current domain.

.PARAMETER DisabledOU
    Optional distinguished name of an OU to move disabled accounts into.

.PARAMETER ExcludeGroups
    Extra group names that must never be removed (the primary group is always kept).

.PARAMETER OutputPath
    Folder for the audit CSV and transcript log. Defaults to the current folder.

.EXAMPLE
    # Dry run first: shows what would happen, changes nothing.
    .\Remove-UserAccess.ps1 -Users jsmith, adoe -TicketNumber RITM0012345 -WhatIf

.EXAMPLE
    .\Remove-UserAccess.ps1 -CsvPath .\leavers.csv -TicketNumber RITM0012345 `
        -DisabledOU "OU=Disabled Users,DC=contoso,DC=com"

.NOTES
    Requires the ActiveDirectory module (RSAT) and rights to modify the target users and groups.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'ByName')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByName')]
    [string[]]$Users,

    [Parameter(Mandatory, ParameterSetName = 'ByCsv')]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]$CsvPath,

    [Parameter(ParameterSetName = 'ByCsv')]
    [string]$CsvColumn = 'SamAccountName',

    [Parameter(Mandatory)]
    [ValidatePattern('^[\w\-]+$')]
    [string]$TicketNumber,

    [string]$Server,

    [string]$DisabledOU,

    [string[]]$ExcludeGroups = @(),

    [string]$OutputPath = (Get-Location).Path
)

Import-Module ActiveDirectory -ErrorAction Stop

# Common AD parameters (lets the same script target any domain / DC)
$ad = @{ ErrorAction = 'Stop' }
if ($Server) { $ad.Server = $Server }

if ($PSCmdlet.ParameterSetName -eq 'ByCsv') {
    $Users = Import-Csv $CsvPath | ForEach-Object { $_.$CsvColumn } | Where-Object { $_ }
    if (-not $Users) { throw "No usernames found in column '$CsvColumn' of $CsvPath." }
}
$Users = $Users | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique

if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -WhatIf:$false | Out-Null }
$stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportFile = Join-Path $OutputPath "$TicketNumber-deprovisioning-$stamp.csv"
$logFile    = Join-Path $OutputPath "$TicketNumber-deprovisioning-$stamp.log"
Start-Transcript -Path $logFile -WhatIf:$false | Out-Null

$mode   = if ($WhatIfPreference) { 'DryRun' } else { 'Live' }
$report = [System.Collections.Generic.List[object]]::new()

foreach ($id in $Users) {
    $row = [ordered]@{
        Input          = $id
        SamAccountName = $null
        DisplayName    = $null
        Department     = $null
        Manager        = $null
        WasEnabled     = $null
        GroupsBefore   = $null
        GroupsRemoved  = $null
        GroupsFailed   = $null
        Disabled       = $false
        MovedTo        = $null
        Ticket         = $TicketNumber
        Mode           = $mode
        Status         = 'Pending'
        Error          = $null
        Timestamp      = (Get-Date).ToString('s')
    }

    try {
        # 1. Look the user up - nothing is known in advance
        $user = Get-ADUser -Identity $id @ad -Properties DisplayName, Department, Manager, Enabled, PrimaryGroup, Description
        $row.SamAccountName = $user.SamAccountName
        $row.DisplayName    = $user.DisplayName
        $row.Department     = $user.Department
        $row.WasEnabled     = $user.Enabled
        if ($user.Manager) {
            $row.Manager = (Get-ADUser -Identity $user.Manager @ad -Properties DisplayName).DisplayName
        }

        # 2. Snapshot access before touching anything
        $allGroups = @(Get-ADPrincipalGroupMembership -Identity $user @ad)
        $row.GroupsBefore = ($allGroups.Name | Sort-Object) -join '; '

        $toRemove = $allGroups | Where-Object {
            $_.DistinguishedName -ne $user.PrimaryGroup -and $_.Name -notin $ExcludeGroups
        }

        # 3. Remove group memberships (one failure doesn't stop the rest)
        $removed = @(); $failed = @()
        foreach ($g in $toRemove) {
            if ($PSCmdlet.ShouldProcess("$($user.SamAccountName)", "Remove from group '$($g.Name)'")) {
                try {
                    Remove-ADGroupMember -Identity $g -Members $user -Confirm:$false @ad
                    $removed += $g.Name
                } catch {
                    $failed += "$($g.Name) ($($_.Exception.Message))"
                }
            } else {
                $removed += $g.Name   # would be removed (dry run)
            }
        }
        $row.GroupsRemoved = $removed -join '; '
        $row.GroupsFailed  = $failed -join '; '

        # 4. Disable and stamp the description
        $desc = "Deprovisioned $(Get-Date -Format yyyy-MM-dd) - $TicketNumber"
        if ($PSCmdlet.ShouldProcess($user.SamAccountName, 'Disable account and set description')) {
            Disable-ADAccount -Identity $user @ad
            Set-ADUser -Identity $user -Description $desc @ad
            $row.Disabled = $true
        }

        # 5. Optionally move to a Disabled Users OU
        if ($DisabledOU -and $PSCmdlet.ShouldProcess($user.SamAccountName, "Move to '$DisabledOU'")) {
            Move-ADObject -Identity $user.DistinguishedName -TargetPath $DisabledOU @ad
            $row.MovedTo = $DisabledOU
        }

        $row.Status = if ($failed) { 'Partial' } elseif ($mode -eq 'DryRun') { 'DryRun' } else { 'Success' }
    }
    catch {
        $row.Status = 'Failed'
        $row.Error  = $_.Exception.Message
        Write-Warning "[$id] $($_.Exception.Message)"
    }

    $report.Add([pscustomobject]$row)
    Write-Host ("[{0}] {1} - {2}" -f $row.Status, $id, $row.DisplayName)
}

# Export evidence (always written, even in a dry run, so it can be reviewed before going live)
$report | Export-Csv -Path $reportFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
Stop-Transcript | Out-Null

$summary = $report | Group-Object Status | ForEach-Object { "$($_.Name): $($_.Count)" }
Write-Host "`nProcessed $($report.Count) user(s) [$mode] - $($summary -join ', ')"
Write-Host "Report: $reportFile"
Write-Host "Log:    $logFile"
