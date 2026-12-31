using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Muara.Core.Common;

namespace Muara.Server.Security;

/// <summary>
/// CSPRNG token generator, SHA-256 hashing, constant-time comparison, and PKCE S256 verification.
/// Prefixes match <see cref="OutputRedactor"/> scrubbing patterns.
/// </summary>
public static partial class TokenCrypto
{
    private const int DefaultTokenBytes = 32;
    private const int ClientIdBytes = 16;

    [GeneratedRegex(@"^[A-Za-z0-9\-_]{43,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex PkceChallengeRegex();

    [GeneratedRegex(@"^[A-Za-z0-9\-._~]{43,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex PkceVerifierRegex();

    public static string GeneratePat() =>
        MuaraConstants.TokenPrefixes.PatLive + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateAccessToken() =>
        MuaraConstants.TokenPrefixes.OAuthAccess + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateRefreshToken() =>
        MuaraConstants.TokenPrefixes.OAuthRefresh + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateClientSecret() =>
        MuaraConstants.TokenPrefixes.ClientSecret + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateClientId() =>
        MuaraConstants.TokenPrefixes.ClientId + GenerateBase64Url(ClientIdBytes);

    public static string GenerateAuthCode() =>
        ServerConstants.OAuthCodePrefix + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateAdminSessionToken() =>
        ServerConstants.AdminSessionPrefix + GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateNonce() =>
        GenerateBase64Url(DefaultTokenBytes);

    public static string GenerateFamilyId() =>
        "fam_" + GenerateBase64Url(16);

    public static string GenerateBase64Url(int byteLength = DefaultTokenBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(byteLength, 1);
        var bytes = RandomNumberGenerator.GetBytes(byteLength);
        try
        {
            return Base64Url.EncodeToString(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string ExtractTokenPrefix(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return token.Length <= ServerConstants.TokenPrefixLength
            ? token
            : token[..ServerConstants.TokenPrefixLength];
    }

    public static string ComputeSha256Hex(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var bytes = Encoding.UTF8.GetBytes(value);
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Computes a per-record randomly salted SHA-256 hash formatted as <c>{saltHex}:{digestHex}</c>
    /// so client IPs are never stored raw or vulnerable to unsalted rainbow tables.
    /// </summary>
    public static string ComputeSaltedSha256(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var salt = RandomNumberGenerator.GetBytes(16);
        var valueBytes = Encoding.UTF8.GetBytes(value);
        var combined = new byte[salt.Length + 1 + valueBytes.Length];
        try
        {
            salt.CopyTo(combined, 0);
            combined[salt.Length] = (byte)':';
            valueBytes.CopyTo(combined, salt.Length + 1);
            var digest = SHA256.HashData(combined);
            return $"{Convert.ToHexStringLower(salt)}:{Convert.ToHexStringLower(digest)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(valueBytes);
            CryptographicOperations.ZeroMemory(combined);
        }
    }

    /// <summary>
    /// Compares two strings in constant time by hashing both UTF-8 representations before
    /// <see cref="CryptographicOperations.FixedTimeEquals"/> so length differences do not short-circuit.
    /// </summary>
    public static bool FixedTimeEquals(string? left, string? right)
    {
        if (left is null || right is null)
        {
            return false;
        }

        var leftBytes = Encoding.UTF8.GetBytes(left);
        var rightBytes = Encoding.UTF8.GetBytes(right);
        try
        {
            var leftHash = SHA256.HashData(leftBytes);
            var rightHash = SHA256.HashData(rightBytes);
            return CryptographicOperations.FixedTimeEquals(leftHash, rightHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }

    public static bool IsValidPkceCodeChallenge(string? challenge) =>
        !string.IsNullOrEmpty(challenge) && PkceChallengeRegex().IsMatch(challenge);

    public static bool IsValidPkceCodeVerifier(string? verifier) =>
        !string.IsNullOrEmpty(verifier) && PkceVerifierRegex().IsMatch(verifier);

    public static string ComputePkceS256Challenge(string codeVerifier)
    {
        ArgumentNullException.ThrowIfNull(codeVerifier);
        var ascii = Encoding.ASCII.GetBytes(codeVerifier);
        try
        {
            return Base64Url.EncodeToString(SHA256.HashData(ascii));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ascii);
        }
    }

    public static bool VerifyPkceS256(string? codeVerifier, string? expectedChallenge)
    {
        if (!IsValidPkceCodeVerifier(codeVerifier) || !IsValidPkceCodeChallenge(expectedChallenge))
        {
            return false;
        }

        var actualChallenge = ComputePkceS256Challenge(codeVerifier!);
        return FixedTimeEquals(actualChallenge, expectedChallenge);
    }
}
