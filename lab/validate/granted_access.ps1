# What GrantedAccess does Windows give when a caller requests 0x410 (POSGrabber.c:307)?
# Opens a handle to a harmless child process, reads the handle's real access mask, closes it.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class H {
    [StructLayout(LayoutKind.Sequential)]
    public struct BASIC { public uint Attributes; public uint GrantedAccess;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 12)] public uint[] Rest; }
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] public static extern int NtQueryObject(IntPtr h, int cls, out BASIC info, int len, IntPtr ret);
}
'@
$child = Start-Process -FilePath "$env:SystemRoot\System32\PING.EXE" -ArgumentList '-n','20','127.0.0.1' -WindowStyle Hidden -PassThru
try {
    foreach ($req in 0x0410, 0x0010, 0x1010) {
        $h = [H]::OpenProcess($req, $false, $child.Id)
        if ($h -eq [IntPtr]::Zero) { "requested 0x{0:X4}: OpenProcess failed" -f $req; continue }
        $info = New-Object H+BASIC
        $st = [H]::NtQueryObject($h, 0, [ref]$info, [Runtime.InteropServices.Marshal]::SizeOf([type][H+BASIC]), [IntPtr]::Zero)
        if ($st -eq 0) { "requested 0x{0:X4} -> granted 0x{1:X4}" -f $req, $info.GrantedAccess }
        else { "NtQueryObject failed: 0x{0:X8}" -f $st }
        [void][H]::CloseHandle($h)
    }
} finally { Stop-Process -Id $child.Id -ErrorAction SilentlyContinue }
