using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace VouchProtocol.Core;

/// <summary>
/// The file of agents and grants this server has revoked for itself. "vouch
/// revoke" (from the Python package) writes it, next to the policy or where
/// checks.revokedList says. It is read again for every call.
///
/// The core decides what a list refuses. This class only finds the file and reads
/// it. No list means nothing is revoked, until there has been one: once the
/// policy names it, or this process has read it, a list that is gone refuses every
/// call. So does one that cannot be read.
/// </summary>
internal sealed class RevokedList
{
    private const string DefaultName = "vouch-revoked.json";

    /// <summary>The lists this process has read, and the policies they were read for.</summary>
    private static readonly ConcurrentDictionary<string, bool> Seen = new(StringComparer.Ordinal);

    private readonly string? _policyFile;
    private readonly string? _named;
    private readonly string _folder;
    private readonly Action<string> _log;
    // What the log was last told, so that it is told once.
    private string? _told;

    private RevokedList(string? policyFile, string? named, Action<string> log)
    {
        _policyFile = policyFile;
        _named = named;
        _folder = WorkingFolder(policyFile, named);
        _log = log;
    }

    /// <summary>The current folder. When it was removed, a list found from an absolute path does not need it: the folder of that path stands in.</summary>
    private static string WorkingFolder(string? policyFile, string? named)
    {
        try
        {
            return Directory.GetCurrentDirectory();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            string? known = named is not null && Path.IsPathRooted(named) ? named
                : policyFile is not null && Path.IsPathRooted(policyFile) ? policyFile : null;
            return (known is null ? null : Path.GetDirectoryName(known))
                ?? throw new IOException("the working directory is not known", e);
        }
    }

    /// <summary>The list of a policy, or null for one that was written in code and names no list: it has no folder to look in.</summary>
    internal static RevokedList? Of(Policy policy, Action<string> log)
        => policy.File is null && policy.RevokedListName is null ? null : new RevokedList(policy.File, policy.RevokedListName, log);

    /// <summary>Where the list is. The policy's folder is the one of the file a link leads to, so the command and the server always mean one place.</summary>
    internal string FilePath
    {
        get
        {
            string folder = _folder;
            if (_policyFile is not null)
            {
                string beside = Path.GetDirectoryName(_policyFile) ?? _folder;
                // When the policy file itself is gone, the folder it was in counts.
                folder = PolicyFile.RealPath(_policyFile) is string real ? Path.GetDirectoryName(real) ?? beside : PolicyFile.RealPath(beside) ?? beside;
            }
            return Path.Combine(folder, _named ?? DefaultName);
        }
    }

    /// <summary>Where Guard.Revoke changes the list: the policy's file, or else the list a policy written in code names, at the place this guard reads it.</summary>
    internal (string? Policy, string? List) Place => _policyFile is not null ? (_policyFile, null) : (null, FilePath);

    /// <summary>The list for one call: its text, null when there is none, and the empty text, which refuses the call, when it cannot be read.</summary>
    internal string? ForCall()
    {
        string? text = "", problem = null;
        try
        {
            text = Read();
        }
        catch (PolicyException e)
        {
            problem = e.Message;
        }
        catch (Exception e)
        {
            problem = "the revoked list cannot be read (" + e.GetType().Name + ")";
        }
        if (problem != _told)
        {
            _told = problem;
            if (problem is not null) Say(problem);
        }
        return text;
    }

    /// <summary>The list when a guard is made. One that cannot be read stops the start. The log says when "vouch revoke" would not reach this server.</summary>
    internal string? AtStart()
    {
        if (MountedAlone() is string alone)
            Say(alone + " is mounted by itself, so this server does not see what `vouch revoke` changes outside this container. "
                + "Mount the folder it is in: -v \"$PWD:/policy:ro\" -e VOUCH_POLICY=/policy/vouch-policy.json");
        string? text = Read();
        if (text is not null) SayWhatTheOtherListStops(text);
        return text;
    }

    private void Say(string message) => _log("Vouch Protocol: " + GuardNative.OneLine(message, 1000));

    private string? Read()
    {
        string path = FilePath;
        byte[] raw;
        try
        {
            raw = PolicyFile.ReadOwn(path, "revoked list");
        }
        catch (FileNotFoundException)
        {
            // The policy counts too: a link may now lead to another folder.
            bool known = Seen.ContainsKey(path) || (_policyFile is not null && Seen.ContainsKey(_policyFile));
            if (_named is null && !known && !PolicyFile.IsThere(path)) return null;
            throw new PolicyException(path + ": the revoked list is not there, so every call is refused. Put the file back. "
                + "In a container, mount the folder it is in, at the same path. If there never was one, start it: vouch revoke --new-list");
        }
        Seen[path] = true;
        if (_policyFile is not null) Seen[_policyFile] = true;
        try
        {
            return GuardNative.Utf8.GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new PolicyException(path + ": the revoked list is not UTF-8 text");
        }
    }

    /// <summary>The log says when a list next to the policy stops someone this server lets in: the policy names another list, and only that one counts.</summary>
    private void SayWhatTheOtherListStops(string text)
    {
        if (_named is null || _policyFile is null) return;
        var other = new RevokedList(_policyFile, null, _log);
        string there = other.FilePath, here = FilePath;
        if (!File.Exists(there) || PolicyFile.RealPath(there) == PolicyFile.RealPath(here)) return;
        int missed;
        try
        {
            HashSet<string> theirs = Names(other.Read() ?? "");
            theirs.ExceptWith(Names(text));
            missed = theirs.Count;
        }
        catch (Exception e) when (e is PolicyException or JsonException or InvalidOperationException)
        {
            Say(there + ": the policy names another list, and this one cannot be read");
            return;
        }
        if (missed > 0)
            Say($"{there} stops {(missed == 1 ? "one agent or grant" : missed + " agents or grants")} that this server lets in, because "
                + $"the policy names another list ({here}). To stop them here too: vouch revoke --new-list. To let one in for good: vouch revoke --undo DID");
    }

    private static HashSet<string> Names(string text)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (GuardNative.Parse(text).TryGetProperty("revoked", out JsonElement revoked))
            foreach (JsonElement entry in revoked.EnumerateArray())
                if ((entry.Text("did") ?? entry.Text("grant")) is string name) names.Add(name);
        return names;
    }

    /// <summary>The policy or its list when a container has only that file and not its folder. A new version of such a file never arrives.</summary>
    private string? MountedAlone()
    {
        if (!OperatingSystem.IsLinux()) return null;
        try
        {
            var mounts = new HashSet<string>(StringComparer.Ordinal);
            foreach (string line in File.ReadLines("/proc/self/mountinfo"))
            {
                string[] parts = line.Split(' ');
                if (parts.Length > 4) mounts.Add(parts[4]);
            }
            string? policy = _policyFile is null || Path.IsPathRooted(_named) ? null : _policyFile;
            foreach (string? file in new[] { policy, FilePath })
            {
                if (file is null) continue;
                string real = PolicyFile.RealPath(file) ?? file;
                // A mount is written with these four as octal.
                if (mounts.Contains(real.Replace("\\", "\\134").Replace(" ", "\\040").Replace("\t", "\\011").Replace("\n", "\\012")))
                    return real;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or DecoderFallbackException)
        {
            // Only a hint for the log.
        }
        return null;
    }
}
