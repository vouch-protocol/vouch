using System;
using System.Buffers;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace VouchProtocol.Core;

/// <summary>
/// Finds and reads the policy file, by the rules every Vouch Protocol SDK uses: a
/// regular file of at most 1 MiB that no other user can change.
/// </summary>
internal static class PolicyFile
{
    internal const string DefaultName = "vouch-policy.json";
    private const int MaxBytes = 1024 * 1024;

    /// <summary>The file to read: <paramref name="path"/>, else VOUCH_POLICY, else ./vouch-policy.json. One that is named and is not there is an error later, never a reason to look further.</summary>
    internal static string Find(string? path)
    {
        if (!string.IsNullOrEmpty(path)) return path;
        string? named = Environment.GetEnvironmentVariable("VOUCH_POLICY")?.Trim();
        if (!string.IsNullOrEmpty(named)) return named;
        if (IsThere(DefaultName)) return DefaultName;
        throw new PolicyException("no policy file: pass one in code, set VOUCH_POLICY, or put vouch-policy.json in the working "
            + "directory. To write one: pip install vouch-protocol, then vouch policy init --root yourcompany.com");
    }

    internal static byte[] Read(string file)
    {
        string kind = Path.GetExtension(file).ToLowerInvariant();
        if (kind is ".yaml" or ".yml")
            throw new PolicyException(file + ": the .NET SDK reads a policy as JSON only. Write it as vouch-policy.json");
        try
        {
            return ReadOwn(file, "policy file");
        }
        catch (FileNotFoundException)
        {
            throw new PolicyException($"{file}: there is no such file. To make it: pip install vouch-protocol, then "
                + $"vouch policy init {ShellQuote(file)} --root yourcompany.com");
        }
    }

    /// <summary>Whether there is anything at this path, a link that leads nowhere included.</summary>
    internal static bool IsThere(string path)
        => File.Exists(path) || Directory.Exists(path) || new FileInfo(path).LinkTarget is not null;

    /// <summary>
    /// Read a file that only this user (or root) can change. The checks are made on
    /// the open file, so nobody can swap it in between.
    /// </summary>
    /// <exception cref="FileNotFoundException">There is no such file.</exception>
    /// <exception cref="PolicyException">It cannot be read, or it breaks a rule.</exception>
    internal static byte[] ReadOwn(string file, string kind)
    {
        PolicyException Unreadable(string why) => new($"{file}: cannot read the {kind} ({why})");
        PolicyException TooLarge() => new($"{file}: {kind} is larger than 1 MiB");
        try
        {
            using SafeFileHandle open = OperatingSystem.IsWindows()
                ? File.OpenHandle(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)
                : UnixFile.Open(file);
            if (OperatingSystem.IsWindows())
            {
                // The access rules of Windows are not in the mode bits, so who can write is not checked.
                FileAttributes found = File.GetAttributes(open);
                if ((found & (FileAttributes.Directory | FileAttributes.Device)) != 0) throw Unreadable("not a regular file");
            }
            else
            {
                UnixFile.Owner owner = UnixFile.OwnerOf(open);
                if (!owner.IsRegularFile) throw Unreadable("not a regular file");
                if (UnixFile.OthersCanWrite(owner))
                {
                    string fix = UnixFile.OwnedByAnother(owner) ? "it belongs to another user" : "to fix it, run: chmod go-w " + ShellQuote(file);
                    throw new PolicyException($"{file}: {kind} can be changed by other users ({fix})");
                }
            }
            if (RandomAccess.GetLength(open) > MaxBytes) throw TooLarge();
            // The file may grow while it is read, so it is read up to one byte more than the most.
            byte[] bytes = ArrayPool<byte>.Shared.Rent(MaxBytes + 1);
            try
            {
                int length = 0;
                for (int read = -1; read != 0 && length <= MaxBytes; length += read)
                    read = RandomAccess.Read(open, bytes.AsSpan(length, MaxBytes + 1 - length), length);
                if (length > MaxBytes) throw TooLarge();
                return bytes[..length];
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(bytes);
            }
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new FileNotFoundException("there is no such file", file);
        }
        catch (UnauthorizedAccessException)
        {
            throw Unreadable("PermissionError");
        }
        catch (Exception e) when (e is not PolicyException)
        {
            throw Unreadable("OSError");
        }
    }

    /// <summary>The file a path leads to, with every link followed, or null when it leads to none.</summary>
    internal static string? RealPath(string path)
    {
        if (!OperatingSystem.IsWindows()) return UnixFile.RealPath(path);
        try
        {
            FileSystemInfo there = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
            return there.Exists ? (there.ResolveLinkTarget(returnFinalTarget: true) ?? there).FullName : null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>A file name as a POSIX shell reads it.</summary>
    internal static string ShellQuote(string text)
        => Regex.IsMatch(text, @"\A[A-Za-z0-9_@%+=:,./-]+\z") ? text : "'" + text.Replace("'", "'\"'\"'") + "'";
}

/// <summary>What .NET does not say about a file on Linux and macOS: who owns it, and who else can write it.</summary>
internal static class UnixFile
{
    internal readonly record struct Owner(uint Mode, uint Uid, uint Gid)
    {
        internal bool IsRegularFile => (Mode & 0xF000) == 0x8000;
    }

    [DllImport("libc", SetLastError = true)] private static extern int open(byte[] path, int flags);
    [DllImport("libc")] private static extern uint geteuid();
    [DllImport("libc")] private static extern IntPtr realpath(byte[] path, byte[] resolved);
    // int statx(int dirfd, const char *path, int flags, unsigned mask, struct statx *out)
    [DllImport("libc", SetLastError = true)] private static extern nint syscall(nint number, nint dirfd, byte[] path, nint flags, nint mask, byte[] stat);
    [DllImport("libc", EntryPoint = "fstat", SetLastError = true)] private static extern int fstat_arm64(SafeFileHandle fd, byte[] stat);
    [DllImport("libc", EntryPoint = "fstat$INODE64", SetLastError = true)] private static extern int fstat_x64(SafeFileHandle fd, byte[] stat);

    /// <summary>Open for reading, without waiting for the other end of a pipe and without taking a terminal.</summary>
    internal static SafeFileHandle Open(string file)
    {
        // O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC
        int flags = OperatingSystem.IsMacOS() ? 0x4 | 0x20000 | 0x1000000 : 0x800 | 0x100 | 0x80000;
        int fd = open(CString(file), flags);
        if (fd >= 0) return new SafeFileHandle(fd, ownsHandle: true);
        throw Marshal.GetLastPInvokeError() switch
        {
            2 => new FileNotFoundException("there is no such file", file),
            1 or 13 => new UnauthorizedAccessException(),
            _ => new IOException(),
        };
    }

    internal static Owner OwnerOf(SafeFileHandle file)
    {
        var stat = new byte[256];
        if (OperatingSystem.IsMacOS())
        {
            int failed = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? fstat_arm64(file, stat) : fstat_x64(file, stat);
            if (failed != 0) throw new IOException();
            return new Owner(BitConverter.ToUInt16(stat, 4), BitConverter.ToUInt32(stat, 16), BitConverter.ToUInt32(stat, 20));
        }
        nint statx = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => 332,
            Architecture.Arm64 => 291,
            _ => throw new PlatformNotSupportedException(),
        };
        const int emptyPath = 0x1000; // AT_EMPTY_PATH: the file that is open, not a name
        const int wanted = 0x1 | 0x2 | 0x8 | 0x10; // type, mode, uid, gid
        if (!OperatingSystem.IsLinux() || syscall(statx, file.DangerousGetHandle(), new byte[1], emptyPath, wanted, stat) != 0
            || (BitConverter.ToUInt32(stat, 0) & wanted) != wanted)
            throw new IOException();
        return new Owner(BitConverter.ToUInt16(stat, 28), BitConverter.ToUInt32(stat, 20), BitConverter.ToUInt32(stat, 24));
    }

    internal static bool OwnedByAnother(Owner file) => file.Uid != 0 && file.Uid != geteuid();

    /// <summary>Whether a user other than the owner (and root) can change the file. What cannot be told counts as yes.</summary>
    internal static bool OthersCanWrite(Owner file, string passwd = "/etc/passwd", string group = "/etc/group")
    {
        if (OwnedByAnother(file) || (file.Mode & 0x2) != 0) return true;
        if ((file.Mode & 0x10) == 0) return false;
        // The group may write. That is harmless only for the owner's own group with nobody else in it.
        try
        {
            string gid = file.Gid.ToString(), uid = file.Uid.ToString();
            string? owner = null;
            foreach (string line in File.ReadLines(passwd))
            {
                string[] user = line.Split(':');
                if (user.Length < 4) continue;
                if (user[2] != uid)
                {
                    if (user[3] == gid) return true;
                }
                else if (owner is null)
                {
                    owner = user[0];
                    if (user[3] != gid) return true;
                }
            }
            if (owner is null) return true;
            foreach (string line in File.ReadLines(group))
            {
                string[] parts = line.Split(':');
                if (parts.Length < 4 || parts[2] != gid) continue;
                foreach (string member in parts[3].Split(','))
                    if (member.Length > 0 && member != owner) return true;
                return false;
            }
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    internal static string? RealPath(string path)
    {
        var found = new byte[4096]; // PATH_MAX, the most realpath writes
        if (realpath(CString(path), found) == IntPtr.Zero) return null;
        return GuardNative.Utf8.GetString(found, 0, Array.IndexOf(found, (byte)0));
    }

    private static byte[] CString(string text)
    {
        if (text.Contains('\0')) throw new IOException();
        return GuardNative.Utf8.GetBytes(text + "\0");
    }
}
