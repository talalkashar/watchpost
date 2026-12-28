# Starts Watchpost on a Windows machine with live log ingestion on. Linux: use start.sh or deploy/.
# The web UI is http://127.0.0.1:8080. -WebBind 0.0.0.0 opens it to the network, over plain HTTP.
#
#   .\start_live.ps1                               syslog from this computer only, 127.0.0.1:5514
#   .\start_live.ps1 -Tls                          syslog over TLS, port 6514, from any address
#   .\start_live.ps1 -TlsAllow '10.0.0.12,10.0.1.0/24'   the same, from these addresses only
#
#   .\start_live.ps1 -Shipper                      TLS on port 8443 for scripts/shipper.py agents,
#                                                  through scripts/tls_gateway.py. Turns syslog off.
#
# TLS needs server.pem, server.key and ca.pem in -TlsDir. With -Tls every sender needs a certificate
# signed by that CA, and TLS replaces the plaintext listener. With -Shipper every agent
# needs an API token. See docs/LIVE_INGEST.md.
param(
    [int]$WebPort = 8080,
    [int]$SyslogPort = 5514,
    [int]$TlsPort = 6514,
    [int]$ShipperPort = 8443,
    [switch]$Tls,
    [switch]$Shipper,
    [string]$WebBind = '127.0.0.1',
    [string]$TlsAllow = '',
    [string]$TlsDir = (Join-Path $HOME 'watchpost-tls')
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$useTls = $Tls -or $TlsAllow.Trim() -ne ''
if ($Shipper -and $useTls) { Write-Host 'Use -Shipper or -Tls, not both.'; exit 1 }
$listenPort = if ($Shipper) { $ShipperPort } elseif ($useTls) { $TlsPort } else { $SyslogPort }

# Two copies must not run at once: on Windows a second one can bind the same web port.
$busy = @(Get-NetTCPConnection -State Listen -LocalPort $WebPort, $listenPort -ErrorAction SilentlyContinue)
if ($busy.Count -gt 0) {
    $busy | ForEach-Object { Write-Host "Port $($_.LocalPort) is already in use by process $($_.OwningProcess)." }
    Write-Host 'Stop the running Watchpost first (Ctrl+C in its window), then run this again.'
    exit 1
}

$env:SIEM_HOST = $WebBind
$env:SIEM_PORT = "$WebPort"
$env:SIEM_SYSLOG = '1'
$env:SIEM_TRUST_PROXY = '0'

if ($useTls -or $Shipper) {
    foreach ($name in 'server.pem', 'server.key', 'ca.pem') {
        if (-not (Test-Path -LiteralPath (Join-Path $TlsDir $name) -PathType Leaf)) {
            Write-Host "Missing $name in $TlsDir. Create the certificates first."
            exit 1
        }
    }
}

if ($Shipper) {
    $env:SIEM_SYSLOG = '0'
    $env:SIEM_AGENT_CA = Join-Path $TlsDir 'ca.pem'   # goes into the installers on the Admin page
    $env:SIEM_TRUST_PROXY = '1'   # rate limits count each agent separately, not the gateway as one client
    $gatewayArgs = "scripts/tls_gateway.py --port $ShipperPort --watchpost-port $WebPort " +
        "--cert `"$(Join-Path $TlsDir 'server.pem')`" --key `"$(Join-Path $TlsDir 'server.key')`""
    $gateway = Start-Process python -ArgumentList $gatewayArgs -NoNewWindow -PassThru
    Start-Sleep -Seconds 2
    if ($gateway.HasExited) { Write-Host 'The TLS gateway did not start. Its message above says why.'; exit 1 }
    try { python main.py } finally {
        if (-not $gateway.HasExited) { Stop-Process -Id $gateway.Id }
    }
    exit $LASTEXITCODE
}

if ($useTls) {
    $env:SIEM_SYSLOG_BIND = '0.0.0.0'
    $env:SIEM_SYSLOG_ALLOW = $TlsAllow   # empty: any address, but a certificate is always required
    $env:SIEM_SYSLOG_PLAINTEXT = '0'
    $env:SIEM_SYSLOG_TLS_PORT = "$TlsPort"
    $env:SIEM_SYSLOG_TLS_CERT = Join-Path $TlsDir 'server.pem'
    $env:SIEM_SYSLOG_TLS_KEY = Join-Path $TlsDir 'server.key'
    $env:SIEM_SYSLOG_TLS_CLIENT_CA = Join-Path $TlsDir 'ca.pem'
} else {
    $env:SIEM_SYSLOG_BIND = '127.0.0.1'
    $env:SIEM_SYSLOG_PORT = "$SyslogPort"
    $env:SIEM_SYSLOG_ALLOW = '127.0.0.1'
    # Clear TLS settings left in this window, so this mode is always local plaintext.
    Remove-Item Env:SIEM_SYSLOG_PLAINTEXT, Env:SIEM_SYSLOG_TLS_CERT, Env:SIEM_SYSLOG_TLS_KEY, Env:SIEM_SYSLOG_TLS_CLIENT_CA -ErrorAction SilentlyContinue
}

python main.py
exit $LASTEXITCODE
