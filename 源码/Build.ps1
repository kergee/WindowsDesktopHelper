param([string]$Output,[switch]$Tests)
$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$root = Split-Path -Parent $PSScriptRoot
if (!$Output) {
    $Output = Join-Path $root 'Windows桌面排障助手.exe'
    if ($Tests) { $Output = Join-Path $env:TEMP 'DesktopHelperTests.exe' }
}
$files = @('Native.cs','WindowChanges.cs','Details.cs','Inspector.cs','Usage.cs','OwnerAction.cs','FilePage.cs','Recycle.cs','ExplorerMenu.cs') | ForEach-Object { Join-Path $PSScriptRoot $_ }
$options = @('/nologo','/optimize+','/platform:x64','/warnaserror+','/codepage:65001',
    "/out:$Output","/win32manifest:$PSScriptRoot\app.manifest","/resource:$PSScriptRoot\Main.xaml,Main.xaml",
    "/r:$framework\System.Xaml.dll",'/r:System.Drawing.dll','/r:System.Management.dll','/r:System.Windows.Forms.dll')
foreach ($assembly in 'WindowsBase','PresentationCore','PresentationFramework','UIAutomationTypes','UIAutomationClient') {
    $options += "/r:$framework\WPF\$assembly.dll"
}
if ($Tests) {
    $files += Join-Path $root '测试\Checks.cs'
    $options += '/target:exe','/main:Inspector.Checks'
} else { $options += '/target:winexe' }
if (Test-Path -LiteralPath "$PSScriptRoot\Inspector.ico") { $options += "/win32icon:$PSScriptRoot\Inspector.ico" }
& "$framework\csc.exe" @options @files
if ($LASTEXITCODE) { throw "编译失败 $LASTEXITCODE" }
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'app.config') -Destination "$Output.config"
Get-Item -LiteralPath $Output,"$Output.config" | Select-Object FullName,Length
