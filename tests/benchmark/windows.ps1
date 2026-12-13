param([ValidateRange(3,500)][int]$Samples = 5, [string]$Report = 'benchmark.json')
$ErrorActionPreference = 'Stop'
$buf = [byte[]]::new(64 * 4096)
for ($i = 0; $i -lt $buf.Length; $i++) {
    $buf[$i] = ($i * 31 + [int][Math]::Floor($i / 4096) * 7) % 256
}
[IO.File]::WriteAllBytes("$PWD/bench-input.bin", $buf)
$checks = [ordered]@{
    'startup' = ''
    'compute' = '7D0C955AD249B449'
    'compute-mem' = 'EC18BA5A1F91059D'
    'syscall-micro' = 'F5AB653FA6EB8CCD'
    'read-blocks' = '2523F21121FC23A5'
    'compute-mem-16x' = 'EC18BA5A1F91059D' * 16
    'read-blocks-16x' = '2523F21121FC23A5' * 16
}
$results = [ordered]@{
    system = [Environment]::OSVersion.VersionString
    architecture = $env:PROCESSOR_ARCHITECTURE
    sha = $env:GITHUB_SHA
    warmup = 2
    workloads = [ordered]@{}
}
foreach ($name in $checks.Keys) {
    $options = @('run')
    $inputFile = $name -match '^(syscall-micro|read-blocks)'
    if ($inputFile) { $options += @('--ro','/input',"$PWD/bench-input.bin") }
    $options += @('--',"$PWD/benchmark-workload.elf",$name)
    if ($inputFile) { $options += '/input' }
    $times = foreach ($r in 1..($Samples+2)) {
        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo.FileName = "$PWD/knix.exe"
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.RedirectStandardOutput = $true
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            # These arguments are fixed switches, workload names and complete file paths.
            $proc.StartInfo.Arguments = '"' + ($options -join '" "') + '"'
        } else {
            foreach ($option in $options) { $proc.StartInfo.ArgumentList.Add($option) }
        }
        $bytes = [IO.MemoryStream]::new()
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $null = $proc.Start()
            $copy = $proc.StandardOutput.BaseStream.CopyToAsync($bytes)
            if (!$proc.WaitForExit(15000)) {
                if ($PSVersionTable.PSEdition -eq 'Desktop') { $proc.Kill() } else { $proc.Kill($true) }
                throw "$name timed out"
            }
            $sw.Stop()
            $copy.Wait()
            $hex = [BitConverter]::ToString($bytes.ToArray()).Replace('-', '')
            if ($proc.ExitCode -ne 0 -or $hex -cne $checks[$name]) {
                throw "$name exit $($proc.ExitCode) output $hex"
            }
            if ($r -gt 2) { [long]($sw.Elapsed.TotalMilliseconds * 1e6) }
        } finally { $bytes.Dispose(); $proc.Dispose() }
    }
    $sorted = $times | Sort-Object
    $results.workloads[$name] = @{knix=@{
        samples_ns = $times
        median_ns = ($sorted[[math]::Floor(($Samples-1)/2)] + $sorted[[math]::Floor($Samples/2)]) / 2
        p95_ns = $sorted[([math]::Ceiling(.95 * $Samples)-1)]
    }}
    $results | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 $Report
    Write-Host "$name median_ns=$($results.workloads[$name].knix.median_ns)"
}
