#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Sigyll.Common.Security;

namespace Sigyll.Common.Services;

/// <summary>Reads a file an operator names by its path on the server, for one who may operate a CA: the server reads
/// it with its own rights, and what a refusal says tells whether the file is there.</summary>
public class ServerFileReader(IOperatorContext operatorContext)
{
    /// <summary>The largest file read, the same as for an upload.</summary>
    public const int MaxBytes = 10 * 1024 * 1024;

    /// <summary>The file's bytes and its name without the folder.</summary>
    /// <exception cref="FileNotFoundException">There is no such file.</exception>
    /// <exception cref="InvalidDataException">The file is larger than <see cref="MaxBytes"/>.</exception>
    public async Task<(byte[] Bytes, string Name)> ReadAsync(string path, CancellationToken ct = default)
    {
        await operatorContext.DemandAsync(Permission.Operate);

        var file = path.Trim().Trim('"');
        if (!File.Exists(file))
            throw new FileNotFoundException($"File not found on the server: {file}");

        await using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
        // Read to one byte past the limit and no further: a device or a pipe has no length to look at first.
        using var read = new MemoryStream();
        var buffer = new byte[81920];
        int count;
        while ((count = await stream.ReadAsync(buffer, ct)) > 0)
        {
            read.Write(buffer, 0, count);
            if (read.Length > MaxBytes)
                throw new InvalidDataException($"The file is larger than {MaxBytes / (1024 * 1024)} MB: {file}");
        }
        return (read.ToArray(), Path.GetFileName(file));
    }
}
