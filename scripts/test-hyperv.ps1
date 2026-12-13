# Run only against a dedicated, bootable, preconfigured Windows generation 2 template.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Template,
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$Directory,
    [PSCredential]$Credential
)
$ErrorActionPreference = 'Stop'
$Template = (Resolve-Path -LiteralPath $Template).Path
$Payload = (Resolve-Path -LiteralPath $Payload).Path
if (Test-Path -LiteralPath $Directory) { throw 'A fresh output directory is required' }
if ($Template -notlike '*.vhdx') { throw 'Expected a dedicated Windows VHDX template' }
if ((Get-FileHash -LiteralPath $Payload).Hash -ne $Sha256) { throw 'Payload digest mismatch' }
$name = 'knix-test-' + [guid]::NewGuid().ToString('N').Substring(0,12)
if (!$PSCmdlet.ShouldProcess($Directory, "Create isolated Hyper-V VM $name from $Template")) { return }

Import-Module Hyper-V
if (!(Get-CimInstance Win32_ComputerSystem).HypervisorPresent) { throw 'Host hypervisor unavailable' }
if ((Get-VHD -Path $Template).Attached -or (Get-VM | Get-VMHardDiskDrive | Where-Object Path -eq $Template)) {
    throw 'Use a dedicated, detached template, not a registered VM disk'
}
if (!$Credential) { $Credential = Get-Credential -Message 'Local administrator of the test guest' }
$root = (New-Item -ItemType Directory -Path $Directory).FullName
$disk = Join-Path $root 'guest.vhdx'
New-VHD -Path $disk -ParentPath $Template -Differencing | Out-Null
$vm = New-VM -Name $name -Generation 2 -Path $root -VHDPath $disk -MemoryStartupBytes 4GB
$session = $null
try {
    Set-VM -VM $vm -AutomaticStartAction Nothing -AutomaticCheckpointsEnabled $false
    Set-VMProcessor -VM $vm -Count 2 -ExposeVirtualizationExtensions $false
    if (Get-VMNetworkAdapter -VM $vm | Where-Object SwitchName) { throw 'Unexpected guest network' }
    $processor = Get-VMProcessor -VM $vm
    if ($processor.ExposeVirtualizationExtensions -ne $false) { throw 'Nested virtualization unexpectedly enabled' }
    $info = [ordered]@{
        id = $vm.Id.ToString()
        name = $name
        generation = $vm.Generation
        expose_virtualization_extensions = $processor.ExposeVirtualizationExtensions
        payload_sha256 = $Sha256
        started = [datetime]::UtcNow.ToString('o')
    }
    $info | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $root 'start.json')
    Start-VM -VM $vm | Out-Null
    $deadline = [datetime]::UtcNow.AddMinutes(5)
    do {
        Start-Sleep -Seconds 5
        $active = Get-VM -Id $vm.Id
        if ($active.Heartbeat -like 'Ok*') { break }
    } while ([datetime]::UtcNow -lt $deadline)
    # Try the supplied guest credential once. No network or guest SSH is needed.
    $session = New-PSSession -VMId $vm.Id -Credential $Credential
    $remote = Invoke-Command -Session $session -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        (New-Item -Type Directory -Path ("C:\knix-" + [guid]::NewGuid().ToString('N'))).FullName
    }
    Copy-Item -ToSession $session -LiteralPath $Payload -Destination "$remote\payload.zip"
    try {
        Invoke-Command -Session $session -ArgumentList $remote,$Sha256 -ScriptBlock {
            param($work, $hash)
            $ErrorActionPreference = 'Stop'
            Set-Location $work
            if ((Get-FileHash payload.zip).Hash -ne $hash) { throw 'Guest payload digest mismatch' }
            $ProgressPreference = 'SilentlyContinue'
            Expand-Archive payload.zip -DestinationPath .
            $env:PATH = "$work\python;$env:PATH"
            & .\python\python.exe -u tests\qualify_windows.py record.json package suite results --hyper-v --bundle bundle
            if ($LASTEXITCODE) { throw "Windows tests exited $LASTEXITCODE" }
        }
    } finally {
        Copy-Item -FromSession $session -Path "$remote\results" -Destination $root -Recurse
    }
    $end = Get-VM -Id $vm.Id
    if ((Get-VMProcessor -VM $end).ExposeVirtualizationExtensions -ne $false) { throw 'VM settings changed' }
    $info.end_id = $end.Id.ToString()
    $info.finished = [datetime]::UtcNow.ToString('o')
    $info | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $root 'results\vm.json')
} finally {
    if ($session) { Remove-PSSession $session }
    $active = Get-VM -Id $vm.Id
    if ($active.State -eq 'Running') { Stop-VM -VM $active -Confirm:$false }
    Write-Output "Test VM $name and its differencing disk retained in $root"
}
