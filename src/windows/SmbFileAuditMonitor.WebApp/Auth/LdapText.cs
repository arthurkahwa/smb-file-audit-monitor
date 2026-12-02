using System.Text;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Reine Textfunktionen für LDAP (testbar ohne Verzeichnis).</summary>
public static class LdapText
{
    /// <summary>Escaped einen Wert für LDAP-Filter nach RFC 4515.</summary>
    public static string EscapeFilter(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            switch (c)
            {
                case '\\': sb.Append("\\5c"); break;
                case '*': sb.Append("\\2a"); break;
                case '(': sb.Append("\\28"); break;
                case ')': sb.Append("\\29"); break;
                case '\0': sb.Append("\\00"); break;
                default: sb.Append(c); break;
            }
        }

        return sb.ToString();
    }

    /// <summary>Erlaubt nur sAMAccountName-übliche Zeichen (verhindert Bind-Tricks über <c>@</c>, <c>\</c>, Steuerzeichen).</summary>
    public static bool IsValidUserName(string? userName) =>
        !string.IsNullOrEmpty(userName) && userName.Length <= 64 &&
        userName.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
}
