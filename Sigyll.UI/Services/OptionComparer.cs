#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   JoeShook@Gmail.com
//                    Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Sigyll.UI.Services;

/// <summary>
/// Tells a FluentSelect which of its options is the chosen one by a key (its id), so the choice still shows
/// after the list has been loaded again and holds new objects for the same rows.
/// </summary>
public static class OptionComparer
{
    public static IEqualityComparer<T> By<T, TKey>(Func<T, TKey> key) where TKey : notnull => new KeyComparer<T, TKey>(key);

    private sealed class KeyComparer<T, TKey>(Func<T, TKey> key) : IEqualityComparer<T> where TKey : notnull
    {
        public bool Equals(T? x, T? y) =>
            x is null || y is null ? x is null && y is null : EqualityComparer<TKey>.Default.Equals(key(x), key(y));

        public int GetHashCode(T obj) => obj is null ? 0 : key(obj).GetHashCode();
    }
}
