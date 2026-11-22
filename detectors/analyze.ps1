<#
.SYNOPSIS
  Run the ebpfkit-monitor detector on a single eBPF ELF object.
.EXAMPLE
  ./analyze.ps1 .\prog.o
  ./analyze.ps1 .\prog.o prog --helper BpfProbeWriteUser
#>
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [string]$Object,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$Args
)
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$obj = Resolve-Path $Object
$objdir = Split-Path -Parent $obj
$objname = Split-Path -Leaf $obj

if (-not (docker image inspect ebpfkit-monitor 2>$null)) {
  Write-Host ">> building ebpfkit-monitor image..."
  docker build -t ebpfkit-monitor $here
}

if (-not $Args -or $Args.Count -eq 0) {
  $cmd = @('report', '--asset', "/samples/$objname")
} else {
  $cmd = $Args + @('--asset', "/samples/$objname")
}

docker run --rm -v "${objdir}:/samples:ro" ebpfkit-monitor @cmd
