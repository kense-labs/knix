# Observe the fixture started by the calling Python harness.
param([Parameter(Mandatory)][string]$ExpectedPath)
$ErrorActionPreference = 'Stop'
[Console]::WriteLine('ready')
$ChildId = [int][Console]::ReadLine()
$proc = [Diagnostics.Process]::GetProcessById($ChildId)
try {
    if ($proc.ProcessName -ne [IO.Path]::GetFileNameWithoutExtension($ExpectedPath)) { throw 'Unexpected test process' }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 16; $i++) {
        if ($clock.Elapsed.TotalSeconds -ge 15) { throw 'Late process exit' }
        $proc.Refresh()
        if ($proc.ProcessName -ne [IO.Path]::GetFileNameWithoutExtension($ExpectedPath)) { break }
        $threads = @()
        foreach ($thread in $proc.Threads) {
            $state = $thread.ThreadState.ToString()
            $reason = if ($state -eq 'Wait') { $thread.WaitReason.ToString() } else { '' }
            $threads += @{ state = $state; reason = $reason }
        }
        @{ seconds = $clock.Elapsed.TotalSeconds; threads = $threads } | ConvertTo-Json -Depth 5 -Compress
        Start-Sleep -Milliseconds 100
    }
} finally { $proc.Dispose() }
