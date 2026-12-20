using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using MrSecScan.VisualStudio.Core;

namespace MrSecScan.VisualStudio;

/// <summary>
/// Keeps the API key in the Windows Credential Manager (per user, per server origin), never in the solution. The
/// <c>MRSECSCAN_API_KEY</c> environment variable, as used by the CLI, is the fallback.
/// </summary>
internal sealed class ApiKeyStore
{
    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;

    public string? Get(string serverUrl)
    {
        if (NativeMethods.CredRead(ApiKeyTarget.For(serverUrl), CredTypeGeneric, 0, out var handle))
        {
            try
            {
                var credential = Marshal.PtrToStructure<NativeMethods.Credential>(handle);
                if (credential.CredentialBlobSize > 0 && credential.CredentialBlob != IntPtr.Zero)
                {
                    var bytes = new byte[credential.CredentialBlobSize];
                    Marshal.Copy(credential.CredentialBlob, bytes, 0, bytes.Length);
                    return Encoding.Unicode.GetString(bytes);
                }
            }
            finally
            {
                NativeMethods.CredFree(handle);
            }
        }

        var fromEnvironment = Environment.GetEnvironmentVariable(ApiKeyTarget.EnvironmentVariable);
        return string.IsNullOrWhiteSpace(fromEnvironment) ? null : fromEnvironment.Trim();
    }

    public void Set(string serverUrl, string apiKey)
    {
        var target = ApiKeyTarget.For(serverUrl);
        var blob = Encoding.Unicode.GetBytes(apiKey);
        var pointer = Marshal.AllocHGlobal(blob.Length);
        try
        {
            Marshal.Copy(blob, 0, pointer, blob.Length);
            var credential = new NativeMethods.Credential
            {
                Type = CredTypeGeneric,
                TargetName = target,
                UserName = "mrSecScan API key",
                CredentialBlob = pointer,
                CredentialBlobSize = (uint)blob.Length,
                Persist = CredPersistLocalMachine,
            };
            if (!NativeMethods.CredWrite(ref credential, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not save the API key in the Windows Credential Manager.");
            }
        }
        finally
        {
            Marshal.Copy(new byte[blob.Length], 0, pointer, blob.Length);
            Marshal.FreeHGlobal(pointer);
        }
    }

    public void Delete(string serverUrl)
    {
        if (!NativeMethods.CredDelete(ApiKeyTarget.For(serverUrl), CredTypeGeneric, 0) && Marshal.GetLastWin32Error() != ErrorNotFound)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not remove the API key from the Windows Credential Manager.");
        }
    }

    private static class NativeMethods
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct Credential
        {
            public uint Flags;
            public uint Type;
            public string TargetName;
            public string? Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public uint CredentialBlobSize;
            public IntPtr CredentialBlob;
            public uint Persist;
            public uint AttributeCount;
            public IntPtr Attributes;
            public string? TargetAlias;
            public string? UserName;
        }

        [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

        [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CredWrite(ref Credential credential, uint flags);

        [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CredDelete(string target, uint type, uint flags);

        [DllImport("advapi32.dll", EntryPoint = "CredFree")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern void CredFree(IntPtr buffer);
    }
}
