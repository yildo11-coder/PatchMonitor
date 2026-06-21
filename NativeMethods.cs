// NativeMethods.cs — Win32 P/Invoke
using System.Runtime.InteropServices;

namespace PatchMonitorGUI
{
    internal static class NativeMethods
    {
        // ── Process ───────────────────────────────────────────────────
        public const uint PROCESS_VM_READ            = 0x0010;
        public const uint PROCESS_QUERY_INFORMATION  = 0x0400;
        public const uint PROCESS_ALL_ACCESS         = 0x001FFFFF;

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nint OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(
            nint hProcess, nint lpBaseAddress,
            byte[] lpBuffer, int nSize, out nint lpNumberOfBytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(nint hObject);

        // ── ToolHelp ──────────────────────────────────────────────────
        public const uint TH32CS_SNAPMODULE   = 0x00000008;
        public const uint TH32CS_SNAPMODULE32 = 0x00000010;
        public const uint TH32CS_SNAPPROCESS  = 0x00000002;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        public struct MODULEENTRY32
        {
            public uint   dwSize;
            public uint   th32ModuleID;
            public uint   th32ProcessID;
            public uint   GlblcntUsage;
            public uint   ProccntUsage;
            public nint   modBaseAddr;
            public uint   modBaseSize;
            public nint   hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExePath;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
        public struct PROCESSENTRY32
        {
            public uint   dwSize;
            public uint   cntUsage;
            public uint   th32ProcessID;
            public nint   th32DefaultHeapID;
            public uint   th32ModuleID;
            public uint   cntThreads;
            public uint   th32ParentProcessID;
            public int    pcPriClassBase;
            public uint   dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nint CreateToolhelp32Snapshot(uint dwFlags, int th32ProcessID);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern bool Module32First(nint hSnapshot, ref MODULEENTRY32 lpme);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern bool Module32Next(nint hSnapshot, ref MODULEENTRY32 lpme);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern bool Process32First(nint hSnapshot, ref PROCESSENTRY32 lppe);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern bool Process32Next(nint hSnapshot, ref PROCESSENTRY32 lppe);

        // ── CreateProcess (inject için hâlâ kullanılıyor) ─────────────
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int    cb;
            public string? lpReserved, lpDesktop, lpTitle;
            public int    dwX, dwY, dwXSize, dwYSize;
            public int    dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short  wShowWindow, cbReserved2;
            public nint   lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public nint hProcess, hThread;
            public int  dwProcessId, dwThreadId;
        }

        public const int CREATE_SUSPENDED = 0x00000004;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool CreateProcess(
            string? lpApplicationName, string lpCommandLine,
            nint lpProcessAttributes, nint lpThreadAttributes,
            bool bInheritHandles, int dwCreationFlags,
            nint lpEnvironment, string? lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(nint hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nint VirtualAllocEx(
            nint hProcess, nint lpAddress, nint dwSize,
            uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(
            nint hProcess, nint lpBaseAddress,
            byte[] lpBuffer, nint nSize, out nint lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nint CreateRemoteThread(
            nint hProcess, nint lpThreadAttributes, uint dwStackSize,
            nint lpStartAddress, nint lpParameter, uint dwCreationFlags, out uint lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(nint hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nint GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        public static extern nint GetProcAddress(nint hModule, string lpProcName);

        public const uint MEM_COMMIT    = 0x1000;
        public const uint MEM_RESERVE   = 0x2000;
        public const uint PAGE_READWRITE = 0x04;
        public const uint INFINITE       = 0xFFFFFFFF;
    }
}
