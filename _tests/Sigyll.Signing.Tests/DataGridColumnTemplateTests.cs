using System.Text.RegularExpressions;
using Shouldly;

namespace Sigyll.Signing.Tests;

/// <summary>
/// A data grid's GridTemplateColumns must give one width for each column. With a width missing, the
/// last column falls outside the template and the resize handles no longer sit on the column edges.
/// </summary>
public partial class DataGridColumnTemplateTests
{
    [Fact]
    public void Every_data_grid_template_has_one_width_per_column()
    {
        var root = FindRepositoryRoot();
        var problems = new List<string>();
        var gridsChecked = 0;

        foreach (var file in Directory.EnumerateFiles(root, "*.razor", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(root, file).Replace('\\', '/');
            if (relative.StartsWith("artifacts/") || relative.Contains("/bin/") || relative.Contains("/obj/"))
            {
                continue;
            }

            foreach (Match grid in GridWithTemplate().Matches(File.ReadAllText(file)))
            {
                gridsChecked++;
                // A minmax(a, b) track holds a space, so collapse the brackets before splitting.
                var widths = Brackets().Replace(grid.Groups["template"].Value, "()")
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
                var columns = Column().Matches(grid.Groups["body"].Value).Count;

                if (widths != columns)
                {
                    problems.Add($"{relative}: {columns} columns but {widths} widths in GridTemplateColumns");
                }
            }
        }

        gridsChecked.ShouldBeGreaterThan(0);
        problems.ShouldBeEmpty();
    }

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Sigyll.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Sigyll.slnx was not found above the test output folder.");
    }

    [GeneratedRegex("""<FluentDataGrid\b[^>]*?GridTemplateColumns="(?<template>[^"]*)"[^>]*>(?<body>.*?)</FluentDataGrid>""", RegexOptions.Singleline)]
    private static partial Regex GridWithTemplate();

    [GeneratedRegex(@"\([^)]*\)")]
    private static partial Regex Brackets();

    [GeneratedRegex(@"<(?:PropertyColumn|TemplateColumn|SelectColumn)\b")]
    private static partial Regex Column();
}
