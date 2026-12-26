using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text.Json;
using VouchProtocol.Core;
using Xunit;

namespace VouchProtocol.Core.Tests;

/// <summary>Every .NET name in sdks/features.json is public in the SDK.</summary>
public class FeatureNamesTests
{
    private static JsonDocument List()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "sdks", "features.json");
            if (File.Exists(path)) return JsonDocument.Parse(File.ReadAllText(path));
        }
        throw new FileNotFoundException("sdks/features.json");
    }

    public static IEnumerable<object[]> Names()
    {
        using var list = List();
        foreach (var row in list.RootElement.GetProperty("features").EnumerateArray())
        {
            var cell = row.GetProperty("names").GetProperty("dotnet");
            if (cell.ValueKind == JsonValueKind.Object && !cell.TryGetProperty("today", out cell)) continue;
            yield return new object[] { row.GetProperty("id").GetString()!, cell.GetString()! };
        }
    }

    /// <summary>"Type", "Type.Nested" or "Type.Member", public all the way.</summary>
    private static bool Exists(string name)
    {
        var parts = name.Split('.');
        var type = typeof(Vouch).Assembly.GetType("VouchProtocol.Core." + parts[0]);
        for (var i = 1; i < parts.Length && type is { IsVisible: true }; i++)
        {
            var nested = type.GetNestedType(parts[i]);
            if (nested is null)
            {
                const BindingFlags all = BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance
                    | BindingFlags.FlattenHierarchy;
                return i == parts.Length - 1 && type.GetMember(parts[i], all).Length > 0;
            }
            type = nested;
        }
        return type is { IsVisible: true };
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void TheNameExists(string feature, string name) =>
        Assert.True(Exists(name), $"{feature}: {name} is not a public .NET name");

    [Fact]
    public void ANameThatIsNotThereIsNoticed()
    {
        Assert.False(Exists("GuardTwice"));
        Assert.False(Exists("Vouch.GuardTwice"));
    }
}
