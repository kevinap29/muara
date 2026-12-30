using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Muara.Server.Cli;

/// <summary>
/// PBKDF2-HMAC-SHA256 passphrase hasher for Muara's OwnerPassphraseHash.
/// Format: <c>pbkdf2-sha256$&lt;iterations&gt;$&lt;salt_b64&gt;$&lt;hash_b64&gt;</c>.
/// </summary>
public static class PassphraseHasher
{
    public const string AlgorithmId = "pbkdf2-sha256";
    public const int DefaultIterations = 310_000;
    public const int MinIterations = 310_000;
    public const int MaxIterations = 5_000_000;
    public const int SaltSizeBytes = 16;
    public const int HashSizeBytes = 32;
    public const int MinPassphraseLength = 12;
    public const int MaxPassphraseLength = 1024;
    private const int MaxConcurrentVerifications = 2;
    private static readonly TimeSpan VerifySlotTimeout = TimeSpan.FromSeconds(10);
    private static readonly SemaphoreSlim VerifyGate = new(MaxConcurrentVerifications, MaxConcurrentVerifications);

    public static string Hash(string passphrase, int iterations = DefaultIterations)
    {
        if (string.IsNullOrEmpty(passphrase) || passphrase.Length < MinPassphraseLength)
        {
            throw new ArgumentException($"Passphrase must be at least {MinPassphraseLength} characters long.", nameof(passphrase));
        }

        if (passphrase.Length > MaxPassphraseLength)
        {
            throw new ArgumentException($"Passphrase must not exceed {MaxPassphraseLength} characters.", nameof(passphrase));
        }

        if (iterations is < MinIterations or > MaxIterations)
        {
            throw new ArgumentOutOfRangeException(
                nameof(iterations),
                $"Iterations must be between {MinIterations} and {MaxIterations}.");
        }

        var salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            var hash = Rfc2898DeriveBytes.Pbkdf2(
                passphraseBytes,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                HashSizeBytes);

            return string.Create(
                CultureInfo.InvariantCulture,
                $"{AlgorithmId}${iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passphraseBytes);
        }
    }

    public static bool Verify(string? passphrase, string? encodedHash)
    {
        if (string.IsNullOrEmpty(passphrase) || passphrase.Length > MaxPassphraseLength)
        {
            return false;
        }

        if (!TryParse(encodedHash, out var iterations, out var salt, out var expectedHash))
        {
            return false;
        }

        var passphraseBytes = Encoding.UTF8.GetBytes(passphrase);
        byte[]? actualHash = null;
        var slotAcquired = false;
        try
        {
            slotAcquired = VerifyGate.Wait(VerifySlotTimeout);
            if (!slotAcquired)
            {
                return false;
            }

            actualHash = Rfc2898DeriveBytes.Pbkdf2(
                passphraseBytes,
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                expectedHash.Length);

            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        finally
        {
            if (slotAcquired)
            {
                VerifyGate.Release();
            }

            if (actualHash is not null)
            {
                CryptographicOperations.ZeroMemory(actualHash);
            }

            CryptographicOperations.ZeroMemory(passphraseBytes);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
        }
    }

    public static bool IsValidHashFormat(string? encodedHash) =>
        TryParse(encodedHash, out _, out _, out _);

    private static bool TryParse(
        string? encodedHash,
        out int iterations,
        out byte[] salt,
        out byte[] expectedHash)
    {
        iterations = 0;
        salt = [];
        expectedHash = [];

        if (string.IsNullOrWhiteSpace(encodedHash))
        {
            return false;
        }

        var parts = encodedHash.Trim().Split('$');
        if (parts.Length != 4)
        {
            return false;
        }

        if (!string.Equals(parts[0], AlgorithmId, StringComparison.Ordinal))
        {
            return false;
        }

        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out iterations) ||
            iterations is < MinIterations or > MaxIterations)
        {
            return false;
        }

        if (!TryDecodeBase64(parts[2], out salt) || salt.Length < SaltSizeBytes)
        {
            salt = [];
            return false;
        }

        if (!TryDecodeBase64(parts[3], out expectedHash) || expectedHash.Length != HashSizeBytes)
        {
            CryptographicOperations.ZeroMemory(salt);
            salt = [];
            expectedHash = [];
            return false;
        }

        return true;
    }

    private static bool TryDecodeBase64(string value, out byte[] bytes)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            bytes = [];
            return false;
        }

        var buffer = new byte[(value.Length * 3 / 4) + 4];
        if (!Convert.TryFromBase64String(value, buffer, out var written))
        {
            bytes = [];
            return false;
        }

        bytes = buffer.AsSpan(0, written).ToArray();
        return true;
    }
}
