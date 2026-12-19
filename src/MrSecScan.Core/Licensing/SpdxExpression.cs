namespace MrSecScan.Core.Licensing;

/// <summary>Parsed SPDX licence expression: a licence (optionally WITH an exception), or AND/OR of sub-expressions.</summary>
public abstract record SpdxExpression
{
    public sealed record Licence(string Id, string? Exception) : SpdxExpression
    {
        public override string ToString() => Exception is null ? Id : $"{Id} WITH {Exception}";
    }

    public sealed record AllOf(SpdxExpression Left, SpdxExpression Right) : SpdxExpression
    {
        public override string ToString() => $"({Left} AND {Right})";
    }

    public sealed record AnyOf(SpdxExpression Left, SpdxExpression Right) : SpdxExpression
    {
        public override string ToString() => $"({Left} OR {Right})";
    }

    /// <summary>
    /// Parses an SPDX 2.3 licence expression. Operators are case-insensitive; AND binds tighter than OR.
    /// Deprecated forms are normalised ("GPL-2.0+" to "GPL-2.0-or-later", "GPL-2.0" to "GPL-2.0-only").
    /// Returns null if the text is not a valid expression.
    /// </summary>
    public static SpdxExpression? TryParse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        var tokens = Tokenise(text);
        var position = 0;
        try
        {
            var expression = ParseOr(tokens, ref position);
            return position == tokens.Count ? expression : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static List<string> Tokenise(string text)
    {
        var tokens = new List<string>();
        var current = new System.Text.StringBuilder();
        foreach (var ch in text)
        {
            if (char.IsWhiteSpace(ch) || ch is '(' or ')')
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }

                if (ch is '(' or ')')
                {
                    tokens.Add(ch.ToString());
                }
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString());
        }

        return tokens;
    }

    private static bool Is(List<string> tokens, int position, string keyword) =>
        position < tokens.Count && string.Equals(tokens[position], keyword, StringComparison.OrdinalIgnoreCase);

    private static SpdxExpression ParseOr(List<string> tokens, ref int position)
    {
        var left = ParseAnd(tokens, ref position);
        while (Is(tokens, position, "OR"))
        {
            position++;
            left = new AnyOf(left, ParseAnd(tokens, ref position));
        }

        return left;
    }

    private static SpdxExpression ParseAnd(List<string> tokens, ref int position)
    {
        var left = ParsePrimary(tokens, ref position);
        while (Is(tokens, position, "AND"))
        {
            position++;
            left = new AllOf(left, ParsePrimary(tokens, ref position));
        }

        return left;
    }

    private static SpdxExpression ParsePrimary(List<string> tokens, ref int position)
    {
        if (position >= tokens.Count)
        {
            throw new FormatException("Unexpected end of expression.");
        }

        if (tokens[position] == "(")
        {
            position++;
            var inner = ParseOr(tokens, ref position);
            if (!Is(tokens, position, ")"))
            {
                throw new FormatException("Missing ')'.");
            }

            position++;
            return inner;
        }

        var id = tokens[position];
        if (id is ")" || Is(tokens, position, "AND") || Is(tokens, position, "OR") || Is(tokens, position, "WITH"))
        {
            throw new FormatException($"Unexpected '{id}'.");
        }

        position++;
        string? exception = null;
        if (Is(tokens, position, "WITH"))
        {
            position++;
            if (position >= tokens.Count || tokens[position] is "(" or ")")
            {
                throw new FormatException("WITH needs an exception id.");
            }

            exception = tokens[position++];
        }

        return new Licence(Normalise(id), exception);
    }

    /// <summary>Maps deprecated SPDX ids to current ones.</summary>
    public static string Normalise(string id)
    {
        if (id.EndsWith('+') && id.Length > 1)
        {
            return id[..^1] + "-or-later";
        }

        return id switch
        {
            "GPL-1.0" or "GPL-2.0" or "GPL-3.0" or "LGPL-2.0" or "LGPL-2.1" or "LGPL-3.0" or "AGPL-1.0" or "AGPL-3.0" or "GFDL-1.1" or "GFDL-1.2" or "GFDL-1.3" => id + "-only",
            _ => id,
        };
    }
}
