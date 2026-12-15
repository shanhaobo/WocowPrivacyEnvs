param(
    [Parameter(Mandatory)][ValidateSet('isAdmin','elevate')][string]$Action,
    [string]$PayloadPath
)
. "$PSScriptRoot\common.ps1"
if ($Action -eq 'isAdmin') { Write-Result (Test-WocowAdmin); return }
$launch = Read-Payload $PayloadPath
$options = @{ FilePath=$launch.exe; Verb='RunAs'; WorkingDirectory=$launch.cwd; WindowStyle='Hidden' }
if ($launch.project) { $options.ArgumentList = '"' + $launch.project + '"' }
Start-Process @options
Write-Result $true
