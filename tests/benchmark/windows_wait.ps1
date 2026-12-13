# Sample only processes started by this test, after the expected output.
param(
    [Parameter(Mandatory)][string]$Control,
    [Parameter(Mandatory)][string]$Knix,
    [Parameter(Mandatory)][string]$Report
)
$ErrorActionPreference = 'Stop'
$paths = @{ c = (Resolve-Path $Control).Path; knix = (Resolve-Path $Knix).Path }
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Report)
$stream = [IO.File]::Open($outputPath, [IO.FileMode]::CreateNew)
$writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
try {
    $writer.WriteLine((@{ system = [Environment]::OSVersion.Version.ToString()
        c = (Get-FileHash $paths.c).Hash
        knix = (Get-FileHash $paths.knix).Hash
    } | ConvertTo-Json -Compress))
    foreach ($label in 'c','knix','knix','c','c','knix') {
        $psi = [Diagnostics.ProcessStartInfo]::new($paths[$label])
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardError = $true
        $psi.RedirectStandardOutput = $true
        if ($label -eq 'knix') { $psi.Arguments = 'version --json' }
        $proc = [Diagnostics.Process]::Start($psi)
        try {
            $line = $proc.StandardOutput.ReadLineAsync()
            if (-not $line.Wait(30000)) { throw 'Missing output' }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $samples = @()
            while (-not $proc.WaitForExit(20)) {
                if ($clock.Elapsed.TotalSeconds -ge 30) { throw 'Process exit timed out' }
                $proc.Refresh()
                if ($proc.HasExited) { break }
                $threads = @()
                foreach ($thread in $proc.Threads) {
                    $state = $thread.ThreadState.ToString()
                    $reason = if ($state -eq 'Wait') { $thread.WaitReason.ToString() } else { '' }
                    $threads += @{ state = $state; reason = $reason }
                }
                $samples += @{ seconds = $clock.Elapsed.TotalSeconds; threads = $threads }
            }
            $elapsed = $clock.Elapsed.TotalSeconds
            if ($proc.StandardError.ReadToEnd() -or $proc.StandardOutput.ReadToEnd()) { throw 'Unexpected output' }
            if ($label -eq 'c') {
                if ($line.Result -ne 'minimal' -or $proc.ExitCode -ne 42) { throw 'Control failed' }
            } elseif (($line.Result | ConvertFrom-Json).name -ne 'knix' -or $proc.ExitCode -ne 0) {
                throw 'Knix failed'
            }
            $writer.WriteLine((@{ program = $label; samples = $samples; elapsed = $elapsed; exit = $proc.ExitCode } |
                ConvertTo-Json -Depth 6 -Compress))
        } finally {
            if (-not $proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
            $proc.Dispose()
        }
    }
} finally { $writer.Dispose() }
