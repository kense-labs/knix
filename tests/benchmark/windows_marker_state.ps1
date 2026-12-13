# The caller retains handles for each child and verifies liveness around each request.
$ErrorActionPreference = 'Stop'
[Console]::WriteLine('ready')
while ($null -ne ($request = [Console]::ReadLine())) {
    $childId, $threadId = $request.Split(' ')
    $child = $null
    $answer = 'missing'
    try {
        $child = [Diagnostics.Process]::GetProcessById([int]$childId)
        if ($child.ProcessName -ne 'knix') { throw 'Unexpected child' }
        $threads = $child.Threads
        foreach ($thread in $threads) {
            if ($thread.Id -ne [int]$threadId) { continue }
            $state = $thread.ThreadState.ToString()
            $reason = if ($state -eq 'Wait') { $thread.WaitReason.ToString() } else { '-' }
            $answer = "$($threads.Count) $state $reason"
            break
        }
    } catch [ArgumentException], [InvalidOperationException] {
        # The caller discards requests spanning thread exit.
    } finally {
        if ($null -ne $child) { $child.Dispose() }
    }
    [Console]::WriteLine($answer)
}
