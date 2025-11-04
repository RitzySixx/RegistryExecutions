$ErrorActionPreference = "SilentlyContinue"

function Get-Signature {
    [CmdletBinding()]
    param (
        [string[]]$FilePath
    )

    $Existence = Test-Path -PathType "Leaf" -Path $FilePath
    $Authenticode = (Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction SilentlyContinue).Status
    $Signature = "Invalid Signature (UnknownError)"

    if ($Existence) {
        if ($Authenticode -eq "Valid") {
            $Signature = "Valid Signature"
        }
        elseif ($Authenticode -eq "NotSigned") {
            $Signature = "Invalid Signature (NotSigned)"
        }
        elseif ($Authenticode -eq "HashMismatch") {
            $Signature = "Invalid Signature (HashMismatch)"
        }
        elseif ($Authenticode -eq "NotTrusted") {
            $Signature = "Invalid Signature (NotTrusted)"
        }
        elseif ($Authenticode -eq "UnknownError") {
            $Signature = "Invalid Signature (UnknownError)"
        }
        return $Signature
    } else {
        $Signature = "File Was Not Found"
        return $Signature
    }
}

function Get-FileTimestamps {
    param([string]$FilePath)
    
    $result = @{
        CreationTime = $null
        LastWriteTime = $null
        LastAccessTime = $null
        Exists = $false
    }
    
    if (Test-Path -Path $FilePath -PathType Leaf) {
        Try {
            $fileInfo = Get-Item -Path $FilePath -ErrorAction SilentlyContinue
            $result.CreationTime = $fileInfo.CreationTime
            $result.LastWriteTime = $fileInfo.LastWriteTime
            $result.LastAccessTime = $fileInfo.LastAccessTime
            $result.Exists = $true
        }
        Catch {
            # If we can't get timestamps, mark as not exists
            $result.Exists = $false
        }
    }
    
    return $result
}

Clear-Host

Write-Host ""
Write-Host -ForegroundColor Red "Registry Parser to Gather Executed Files"
Write-Host ""

function Test-Admin {
    $currentUser = New-Object Security.Principal.WindowsPrincipal $([Security.Principal.WindowsIdentity]::GetCurrent())
    $currentUser.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}

if (!(Test-Admin)) {
    Write-Warning "Please Run This Script as Admin."
    Start-Sleep 10
    Exit
}

$sw = [Diagnostics.Stopwatch]::StartNew()

if (!(Get-PSDrive -Name HKLM -PSProvider Registry)) {
    Try {
        New-PSDrive -Name HKLM -PSProvider Registry -Root HKEY_LOCAL_MACHINE
    }
    Catch {
        Write-Warning "Error Mounting HKEY_Local_Machine"
    }
}

$bv = ("bam", "bam\State")
Try {
    $Users = foreach ($ii in $bv) { 
        Get-ChildItem -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($ii)\UserSettings\" | Select-Object -ExpandProperty PSChildName 
    }
}
Catch {
    Write-Warning "Error Parsing BAM Key. Likely unsupported Windows Version"
    Exit
}

$rpath = @("HKLM:\SYSTEM\CurrentControlSet\Services\bam\", "HKLM:\SYSTEM\CurrentControlSet\Services\bam\state\")

$UserTime = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation").TimeZoneKeyName
$UserBias = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation").ActiveTimeBias
$UserDay = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation").DaylightBias

$Bam = Foreach ($Sid in $Users) {
    foreach ($rp in $rpath) {
        Write-Host -ForegroundColor Red "Extracting " -NoNewLine
        Write-Host -ForegroundColor Blue "$($rp)UserSettings\$SID"
        
        $BamItems = Get-Item -Path "$($rp)UserSettings\$Sid" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Property
        
        Try {
            $objSID = New-Object System.Security.Principal.SecurityIdentifier($Sid)
            $User = $objSID.Translate([System.Security.Principal.NTAccount])
            $User = $User.Value
        }
        Catch { $User = "" }
        
        ForEach ($Item in $BamItems) {
            $Key = Get-ItemProperty -Path "$($rp)UserSettings\$Sid" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty $Item

            If ($key.length -eq 24) {
                $Hex = [System.BitConverter]::ToString($key[7..0]) -replace "-", ""
                $TimeLocal = Get-Date ([DateTime]::FromFileTime([Convert]::ToInt64($Hex, 16))) -Format "yyyy-MM-dd HH:mm:ss"
                $TimeUTC = Get-Date ([DateTime]::FromFileTimeUtc([Convert]::ToInt64($Hex, 16))) -Format "yyyy-MM-dd HH:mm:ss"
                $Bias = -([convert]::ToInt32([Convert]::ToString($UserBias, 2), 2))
                $Day = -([convert]::ToInt32([Convert]::ToString($UserDay, 2), 2))
                $Biasd = $Bias / 60
                $Dayd = $Day / 60
                $TimeUser = (Get-Date ([DateTime]::FromFileTimeUtc([Convert]::ToInt64($Hex, 16))).addminutes($Bias) -Format "yyyy-MM-dd HH:mm:ss")
                
                $d = if ((((split-path -path $item) | ConvertFrom-String -Delimiter "\\").P3) -match '\d{1}') {
                    ((split-path -path $item).Remove(23)).trimstart("\Device\HarddiskVolume")
                } else { $d = "" }
                
                $f = if ((((split-path -path $item) | ConvertFrom-String -Delimiter "\\").P3) -match '\d{1}') {
                    Split-path -leaf ($item).TrimStart()
                } else { $item }
                
                $cp = if ((((split-path -path $item) | ConvertFrom-String -Delimiter "\\").P3) -match '\d{1}') {
                    ($item).Remove(1, 23)
                } else { $cp = "" }
                
                $path = if ((((split-path -path $item) | ConvertFrom-String -Delimiter "\\").P3) -match '\d{1}') {
                    Join-Path -Path "C:" -ChildPath $cp
                } else { $path = "" }
                
                $sig = if ((((split-path -path $item) | ConvertFrom-String -Delimiter "\\").P3) -match '\d{1}') {
                    Get-Signature -FilePath $path
                } else { $sig = "" }
                
                [PSCustomObject]@{
                    'Examiner Time'            = $TimeLocal
                    'Last Execution Time (UTC)' = $TimeUTC
                    'Last Execution User Time'  = $TimeUser
                    Application                = $f
                    Path                       = $path
                    Signature                  = $Sig
                    User                       = $User
                    SID                        = $Sid
                    Regpath                    = $rp
                    'Source'                   = 'BAM'  # Added to identify source for deduplication
                }
            }
        }
    }
}

# Get current user info for store entries
$CurrentSID = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Try {
    $CurrentObjSID = New-Object System.Security.Principal.SecurityIdentifier($CurrentSID)
    $CurrentUserName = $CurrentObjSID.Translate([System.Security.Principal.NTAccount]).Value
} 
Catch { $CurrentUserName = "" }

# FIXED STORE PARSING - Grab timestamps DIRECTLY from files on system
$Compat = @()
$CompatPaths = @(
    "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
    "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store64"
)

foreach ($CompatPath in $CompatPaths) {
    Write-Host -ForegroundColor Red "Extracting " -NoNewLine
    Write-Host -ForegroundColor Blue "$CompatPath"
    
    Try {
        $CompatItems = Get-Item -Path $CompatPath -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Property
    } 
    Catch {
        $CompatItems = @()
        continue
    }

    if ($CompatItems) {
        foreach ($Item in $CompatItems) {
            $path = $Item
            $f = Split-Path -Leaf $Item
            
            # Initialize variables
            $Bias = -([convert]::ToInt32([Convert]::ToString($UserBias, 2), 2))
            
            # Check if file exists on system
            if (Test-Path -Path $path -PathType Leaf) {
                # FILE EXISTS: Get timestamps DIRECTLY from the file
                Try {
                    $fileInfo = Get-Item -Path $path -ErrorAction SilentlyContinue
                    
                    # Use LastWriteTime as the primary timestamp (most reliable file timestamp)
                    $fileTime = $fileInfo.LastWriteTime
                    
                    # Set all three timestamp fields from the actual file
                    $TimeLocal = Get-Date $fileTime -Format "yyyy-MM-dd HH:mm:ss"
                    $TimeUTC = $fileTime.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                    $TimeUser = $fileTime.AddMinutes($Bias).ToString("yyyy-MM-dd HH:mm:ss")
                    
                    $timestampSource = "File LastWriteTime"
                    $sig = Get-Signature -FilePath $path
                }
                Catch {
                    # If we can't read the file, leave timestamps blank
                    $TimeLocal = ""
                    $TimeUTC = ""
                    $TimeUser = ""
                    $timestampSource = "Error Reading File"
                    $sig = "Error Accessing File"
                }
            } else {
                # FILE NOT FOUND: Leave all timestamps BLANK
                $TimeLocal = ""
                $TimeUTC = ""
                $TimeUser = ""
                $timestampSource = "File Deleted"
                $sig = "File Was Not Found"
            }
            
            $Compat += [PSCustomObject]@{
                'Examiner Time'            = $TimeLocal
                'Last Execution Time (UTC)' = $TimeUTC
                'Last Execution User Time'  = $TimeUser
                Application                = $f
                Path                       = $path
                Signature                  = $sig
                User                       = $CurrentUserName
                SID                        = $CurrentSID
                Regpath                    = $CompatPath
                'Timestamp Source'         = $timestampSource
                'Source'                   = 'Store'  # Added to identify source for deduplication
            }
        }
    }
}

# COMBINE AND REMOVE DUPLICATES - Prioritize BAM entries over Store entries
$AllEntries = @()
$seenPaths = @{}

# First add all BAM entries (higher priority)
foreach ($entry in $Bam) {
    if ($entry.Path -and $entry.Path -ne "" -and -not $seenPaths.ContainsKey($entry.Path)) {
        $seenPaths[$entry.Path] = $true
        $AllEntries += $entry
    }
}

# Then add Store entries only if not already in BAM
foreach ($entry in $Compat) {
    if ($entry.Path -and $entry.Path -ne "" -and -not $seenPaths.ContainsKey($entry.Path)) {
        $seenPaths[$entry.Path] = $true
        $AllEntries += $entry
    }
}

$UtcTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$CurrentUserTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

Write-Host ""
Write-Host -ForegroundColor Green "BAM Entries: $($Bam.count)"
Write-Host -ForegroundColor Green "Store Entries: $($Compat.count)" 
Write-Host -ForegroundColor Green "Unique Entries: $($AllEntries.count)"
Write-Host -ForegroundColor Yellow "Duplicates Removed: $(($Bam.count + $Compat.count) - $AllEntries.count)"

$AllEntries | Out-GridView -PassThru -Title "BAM Entries: $($Bam.count) Store Entries: $($Compat.count) Unique Entries: $($AllEntries.count) User Time: ($CurrentUserTime) UTC Time: ($UtcTime)"

$sw.stop()
$t = $sw.Elapsed.TotalMinutes
Write-Host ""
Write-Host "Elapsed Time $t Minutes" -ForegroundColor Yellow
