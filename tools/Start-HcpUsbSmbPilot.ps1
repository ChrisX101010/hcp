# Project one opt-in HCP lab share into the current Windows logon session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Tunnel', 'Mount', 'Check', 'Unmount')]
    [string]$Mode,
    [ValidatePattern('\A[A-Z]\z')]
    [string]$DriveLetter = 'H',
    [ValidatePattern('\A[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\z')]
    [string]$VendorProduct,
    [ValidateRange(1, 14400)]
    [int]$Seconds = 180,
    [string]$CertificateDirectory,
    [guid]$RunId,
    [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\z')]
    [string]$PhoneUser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$local = "${DriveLetter}:"
$remote = '\\127.0.0.1\hcp-lab'
$port = 47446

function Get-LabMapping {
    @(Get-SmbMapping -ErrorAction Stop | Where-Object { $_.LocalPath -eq $local })
}

function Assert-LabMapping {
    $mapping = @(Get-LabMapping)
    if ($mapping.Count -ne 1 -or $mapping[0].RemotePath -cne $remote) {
        throw 'The selected drive is not mapped to the HCP lab share.'
    }
}

function Confirm-LabConnection {
    Assert-LabMapping
    # Re-open the mapped root so this verifies a live session after reconnect.
    if (-not (Test-Path -LiteralPath "${local}\" -PathType Container)) {
        throw 'The HCP lab share is disconnected.'
    }
    $connection = @(Get-SmbConnection -ServerName '127.0.0.1' -ErrorAction Stop |
        Where-Object { $_.ShareName -eq 'hcp-lab' })
    if ($connection.Count -ne 1 -or $connection[0].Dialect -ne '3.1.1' -or -not $connection[0].Encrypted) {
        throw 'An encrypted SMB 3.1.1 connection to the lab share is required.'
    }
    if ($RunId -eq [guid]::Empty) {
        throw 'Select the disposable run ID printed by Samsung.'
    }
    $marker = Get-Item -LiteralPath "${local}\.hcp-smb-volume-v1" -Force -ErrorAction Stop
    if ($marker.PSIsContainer -or $marker.Length -notin @(36, 37, 38) -or
        ($marker.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-Content -Raw -LiteralPath $marker.FullName).TrimEnd("`r", "`n") -cne $RunId.ToString('D')) {
        throw 'The mapped share has a different lab run ID.'
    }
    '{"schema":"hcp.usb-smb-mapping.v1","event":"mounted","dialect":"3.1.1","encrypted":true,"persistent":false}'
}

switch ($Mode) {
    'Preflight' {
        $mappingCommand = Get-Command New-SmbMapping
        foreach ($option in 'TcpPort', 'Credential', 'RequireIntegrity', 'RequirePrivacy', 'UseWriteThrough') {
            if (-not $mappingCommand.Parameters.ContainsKey($option)) {
                throw 'This Windows version lacks required SMB client options.'
            }
        }
        '{"schema":"hcp.usb-smb-mapping.v1","event":"windows_ready","tcp_alternate_port":true,"native_smb":true}'
    }
    'Tunnel' {
        if (-not $CertificateDirectory) {
            throw 'An explicitly approved USB storage certificate directory is required.'
        }
        $python = (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source
        $detector = Join-Path $PSScriptRoot 'Get-HcpUsbPeerLink.ps1'
        if ($VendorProduct) {
            $link = & $detector -VendorProduct $VendorProduct
        } else {
            $link = & $detector
        }
        $link | & $python -I -B (Join-Path $PSScriptRoot 'hcp_usb_smb.py') client --link - `
            --certificate-directory $CertificateDirectory --seconds $Seconds
        exit $LASTEXITCODE
    }
    'Mount' {
        if (-not $PhoneUser -or $RunId -eq [guid]::Empty) {
            throw 'Enter the temporary Samba username and run ID printed by the phone lab.'
        }
        if (@(Get-LabMapping).Count -or (Get-PSDrive -Name $DriveLetter -ErrorAction SilentlyContinue)) {
            throw 'That drive letter is in use. Choose an unused letter.'
        }
        $credential = Get-Credential -UserName "HCP-PHONE\$PhoneUser" -Message 'Enter the temporary Samsung lab password'
        if (-not $credential) {
            throw 'Mount cancelled.'
        }
        $created = $false
        try {
            New-SmbMapping -LocalPath $local -RemotePath $remote -TcpPort $port -Credential $credential `
                -Persistent:$false -RequireIntegrity:$true -RequirePrivacy:$true -UseWriteThrough:$true |
                Out-Null
            $created = $true
            Confirm-LabConnection
        } catch {
            if ($created) {
                Assert-LabMapping
                Remove-SmbMapping -LocalPath $local -Force | Out-Null
            }
            throw
        }
    }
    'Check' { Confirm-LabConnection }
    'Unmount' {
        Assert-LabMapping
        Remove-SmbMapping -LocalPath $local -Force | Out-Null
        '{"schema":"hcp.usb-smb-mapping.v1","event":"unmounted"}'
    }
}
