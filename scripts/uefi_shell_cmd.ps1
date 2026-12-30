param(
    [string]$Port = "COM9",
    [Parameter(Mandatory = $true)][string]$SendText,
    [int]$CaptureSec = 8,
    [string]$LogFile = (Join-Path $PSScriptRoot "..\out\uefi-shell-cmd.log")
)

function Log([string]$line) {
    $ts = (Get-Date).ToString("HH:mm:ss.fff")
    $msg = "[$ts] $line"
    Write-Output $msg
    Add-Content -Path $LogFile -Value $msg -Encoding ASCII
}

$sp = New-Object System.IO.Ports.SerialPort $Port,115200,([System.IO.Ports.Parity]::None),8,([System.IO.Ports.StopBits]::One)
$sp.DtrEnable = $true
$sp.RtsEnable = $true
$sp.ReadTimeout = 250
$sp.Open()
try {
    Start-Sleep -Milliseconds 200
    while ($sp.BytesToRead -gt 0) { [void]$sp.ReadExisting() }
    $sp.Write("$SendText`r")
    Log "TX $SendText"
    $end = (Get-Date).AddSeconds($CaptureSec)
    while ((Get-Date) -lt $end) {
        try {
            $chunk = $sp.ReadExisting()
            if ($chunk) {
                Log ("RX " + $chunk.Replace("`r", "<CR>").Replace("`n", "<LF>"))
            }
        } catch {}
        Start-Sleep -Milliseconds 150
    }
} finally {
    if ($sp.IsOpen) { $sp.Close() }
}
