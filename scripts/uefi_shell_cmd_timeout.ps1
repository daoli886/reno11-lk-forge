param(
    [string]$Port = "COM9",
    [Parameter(Mandatory = $true)][string]$SendText,
    [int]$CaptureSec = 8,
    [string]$LogFile = (Join-Path $PSScriptRoot "..\out\uefi-shell-cmd.log"),
    [int]$OpenTimeoutSec = 5,
    [switch]$ChildWorker
)

# Parent slack covers child powershell startup plus the 200 ms drain.
$ChildSlackSec = 5

function Ensure-LogFile {
    $logDir = Split-Path -Parent $LogFile
    if ($logDir) {
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    }
    if (-not (Test-Path -LiteralPath $LogFile)) {
        New-Item -ItemType File -Path $LogFile | Out-Null
    }
}

function Log([string]$line) {
    $ts = (Get-Date).ToString("HH:mm:ss.fff")
    $msg = "[$ts] $line"
    Write-Output $msg
    Add-Content -Path $LogFile -Value $msg -Encoding ASCII
}

function ConvertTo-ProcessArg([string]$Value) {
    if ($null -eq $Value) { $Value = "" }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
            continue
        }
        if ($ch -eq '"') {
            if ($backslashes -gt 0) {
                [void]$sb.Append(('\' * ($backslashes * 2 + 1)))
            } else {
                [void]$sb.Append('\')
            }
            [void]$sb.Append('"')
            $backslashes = 0
            continue
        }
        if ($backslashes -gt 0) {
            [void]$sb.Append(('\' * $backslashes))
            $backslashes = 0
        }
        [void]$sb.Append($ch)
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append(('\' * ($backslashes * 2)))
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-SerialChild {
    Ensure-LogFile

    $sp = $null
    $exitCode = 0
    try {
        $sp = New-Object System.IO.Ports.SerialPort $Port,115200,([System.IO.Ports.Parity]::None),8,([System.IO.Ports.StopBits]::One)
        $sp.DtrEnable = $true
        $sp.RtsEnable = $true
        $sp.ReadTimeout = 250
        $sp.Open()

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
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        Log ("OPEN FAIL $Port " + $ex.Message)
        $exitCode = 1
    } finally {
        if ($sp -and $sp.IsOpen) {
            try { $sp.Close() } catch {}
        }
        if ($sp) {
            try { $sp.Dispose() } catch {}
        }
    }

    exit $exitCode
}

function Invoke-SerialParent {
    Ensure-LogFile

    if ($OpenTimeoutSec -lt 0) { $OpenTimeoutSec = 0 }
    if ($CaptureSec -lt 0) { $CaptureSec = 0 }

    $scriptPath = $PSCommandPath
    if (-not $scriptPath) {
        $scriptPath = $MyInvocation.MyCommand.Path
    }

    $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $waitSec = $OpenTimeoutSec + $CaptureSec + $ChildSlackSec
    $waitMs = $waitSec * 1000

    $argList = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", (ConvertTo-ProcessArg $scriptPath),
        "-ChildWorker",
        "-Port", (ConvertTo-ProcessArg $Port),
        "-SendText", (ConvertTo-ProcessArg $SendText),
        "-CaptureSec", "$CaptureSec",
        "-LogFile", (ConvertTo-ProcessArg $LogFile),
        "-OpenTimeoutSec", "$OpenTimeoutSec"
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psExe
    $psi.Arguments = ($argList -join " ")
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = (Get-Location).Path

    $child = New-Object System.Diagnostics.Process
    $child.StartInfo = $psi

    try {
        [void]$child.Start()
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        Log ("OPEN FAIL $Port failed to start serial child: " + $ex.Message)
        exit 1
    }

    $exited = $false
    try {
        $exited = $child.WaitForExit($waitMs)
    } catch {
        $exited = $child.HasExited
    }

    if (-not $exited) {
        try { Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue } catch {}
        try { [void]$child.WaitForExit(2000) } catch {}
        Log ("OPEN FAIL $Port child still running after ${waitSec}s (OpenTimeoutSec+CaptureSec+slack); killed child")
        exit 1
    }

    $code = 1
    try { $code = $child.ExitCode } catch { $code = 1 }
    if ($null -eq $code) { $code = 1 }
    exit $code
}

if ($ChildWorker) {
    Invoke-SerialChild
} else {
    Invoke-SerialParent
}
