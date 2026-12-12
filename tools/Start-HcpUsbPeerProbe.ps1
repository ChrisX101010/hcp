# Discover the USB route immediately before running the isolated peer probe.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$CertificateDirectory,

    [ValidatePattern('\A[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\z')]
    [string]$VendorProduct,

    [ValidateRange(1, 16777215)]
    [int]$InterfaceIndex,

    [string]$ServerName = 'phone.hcp-usb.test'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$files = @{}
foreach ($name in @('windows-cert.pem', 'windows-key.pem', 'phone-cert.pem', 'peer.sha256')) {
    $path = Join-Path $CertificateDirectory $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing local pairing file: $name"
    }
    $files[$name] = (Resolve-Path -LiteralPath $path).ProviderPath
}

$selection = @{}
foreach ($name in @('VendorProduct', 'InterfaceIndex')) {
    if ($PSBoundParameters.ContainsKey($name)) { $selection[$name] = $PSBoundParameters[$name] }
}
$python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$link = & (Join-Path $PSScriptRoot 'Get-HcpUsbPeerLink.ps1') @selection
$link | & $python -I -B (Join-Path $PSScriptRoot 'hcp_usb_peer.py') connect --link - `
    --cert $files['windows-cert.pem'] --key $files['windows-key.pem'] --peer-cert $files['phone-cert.pem'] `
    --approval $files['peer.sha256'] --server-name $ServerName
exit $LASTEXITCODE
