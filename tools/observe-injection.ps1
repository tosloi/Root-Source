param([int]$TargetPid,[string]$OutputPath,[int]$Seconds=180)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class InjectionObservation {
 [DllImport("kernel32.dll")] public static extern IntPtr OpenThread(uint rights,bool inherit,uint id);
 [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
 [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr h,int kind,out IntPtr value,int length,IntPtr returned);
 public static long Start(uint id) {
   var h=OpenThread(0x40,false,id);if(h==IntPtr.Zero)return 0;
   try {IntPtr value;return NtQueryInformationThread(h,9,out value,IntPtr.Size,IntPtr.Zero)>=0?value.ToInt64():0;}
   finally {CloseHandle(h);}
 }
}
'@
$target=Get-Process -Id $TargetPid
$born=$target.StartTime.ToUniversalTime().ToString('o')
$seenModules=@{}
$seenThreads=@{}
$writer=[IO.StreamWriter]::new($OutputPath,$false)
$writer.AutoFlush=$true
function Write-Observation($value) {$writer.WriteLine(($value|ConvertTo-Json -Compress -Depth 5))}
try {
 Write-Observation @{kind='start';pid=$TargetPid;created=$born;utc=[DateTime]::UtcNow.ToString('o')}
 $until=[DateTime]::UtcNow.AddSeconds($Seconds)
 $baseline=$true
 while([DateTime]::UtcNow -lt $until) {
  $target.Refresh()
  if($target.HasExited -or $target.StartTime.ToUniversalTime().ToString('o') -ne $born){Write-Observation @{kind='target-ended'};break}
  $now=[DateTime]::UtcNow.ToString('o')
  try {
   foreach($module in $target.Modules) {
    $key=$module.BaseAddress.ToInt64().ToString()+':'+$module.FileName
    if(-not $seenModules.ContainsKey($key)) {
     $seenModules[$key]=$true
     Write-Observation @{kind='module';baseline=$baseline;utc=$now;path=$module.FileName;base=$module.BaseAddress.ToInt64();size=$module.ModuleMemorySize}
    }
   }
   foreach($thread in $target.Threads) {
    try {$birth=$thread.StartTime.ToUniversalTime().ToString('o')}catch{$birth='unavailable'}
    $key=$thread.Id.ToString()+':'+$birth
    if(-not $seenThreads.ContainsKey($key)) {
     $seenThreads[$key]=$true
     Write-Observation @{kind='thread';baseline=$baseline;utc=$now;tid=$thread.Id;created=$birth;start=[InjectionObservation]::Start($thread.Id)}
    }
   }
  }catch{Write-Observation @{kind='unavailable';utc=$now;message=$_.Exception.Message}}
  if($baseline){Write-Observation @{kind='ready';utc=$now};Write-Output 'READY: baseline captured; module/thread observation active.';$baseline=$false}
  Start-Sleep -Milliseconds 200
 }
 Write-Observation @{kind='finished';utc=[DateTime]::UtcNow.ToString('o');note='Polling may miss short-lived activity. New threads/modules do not independently establish injection or source identity.'}
}finally{$writer.Dispose();$target.Dispose()}
