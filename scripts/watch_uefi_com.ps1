param(
    [int]$WaitAppearSec = 90,
    [int]$CaptureSec = 40,
    [string]$LogFile = (Join-Path $PSScriptRoot "..\out\uefi-com.log")
)

function Log([string]$line) {
    $ts = (Get-Date).ToString("HH:mm:ss.fff")
    $msg = "[$ts] $line"
    Write-Output $msg
    Add-Content -Path $LogFile -Value $msg -Encoding ASCII
}

New-Item -ItemType Directory -Force -Path (Split-Path $LogFile) | Out-Null
"--- uefi com watch ---" | Out-File -FilePath $LogFile -Encoding ASCII
$before = @([System.IO.Ports.SerialPort]::GetPortNames())
Log ("baseline ports: " + ($before -join ","))

$deadline = (Get-Date).AddSeconds($WaitAppearSec)
$portName = $null
while ((Get-Date) -lt $deadline) {
    $now = @([System.IO.Ports.SerialPort]::GetPortNames())
    $new = @($now | Where-Object { $before -notcontains $_ })
    if ($new.Count -gt 0) {
        $portName = $new[0]
        Log ("appeared $portName all=" + ($now -join ","))
        break
    }
    if ($now -contains "COM14") {
        $portName = "COM14"
        Log "COM14 present"
        break
    }
    Start-Sleep -Milliseconds 400
}

if (-not $portName) {
    Log "no new COM port"
    exit 2
}

$sp = New-Object System.IO.Ports.SerialPort $portName,115200,([System.IO.Ports.Parity]::None),8,([System.IO.Ports.StopBits]::One)
$sp.DtrEnable = $true
$sp.RtsEnable = $true
$sp.ReadTimeout = 300
try {
    $sp.Open()
    Log "opened $portName"
    $end = (Get-Date).AddSeconds($CaptureSec)
    $buf = New-Object byte[] 4096
    while ((Get-Date) -lt $end) {
        try {
            $n = $sp.Read($buf, 0, $buf.Length)
            if ($n -gt 0) {
                $text = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
                Log ("RX " + $text.Replace("`r", "<CR>").Replace("`n", "<LF>"))
            }
        } catch [TimeoutException] {
        }
    }
    try {
        $sp.Write("ver`r")
        Log "TX ver"
        Start-Sleep -Seconds 2
        $n = $sp.BytesToRead
        if ($n -gt 0) {
            $got = $sp.ReadExisting()
            Log ("RX " + $got.Replace("`r", "<CR>").Replace("`n", "<LF>"))
        }
    } catch {
        Log ("TX failed " + $_.Exception.Message)
    }
} catch {
    Log ("open failed " + $_.Exception.Message)
    exit 3
} finally {
    if ($sp.IsOpen) { $sp.Close() }
}
exit 0
