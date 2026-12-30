using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Muara.Core.Common;
using Muara.Core.Contracts;

namespace Muara.Core.Security;

public sealed class AesGcmSecretVault : ISecretVault
{
    private const int KeyLengthBytes = 32;
    private const int NonceLengthBytes = 12;
    private const int TagLengthBytes = 16;

    private readonly byte[] _masterKey;

    public static string BuildUpstreamSecretAad(string upstreamId) =>
        $"muara:upstream:{upstreamId}";

    public static string BuildUpstreamEnvSecretAad(string upstreamId) =>
        $"muara:upstream:{upstreamId}:env";

    public AesGcmSecretVault(IOptions<MuaraOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _masterKey = ResolveOrCreateMasterKey(options.Value);
    }

    public Result<EncryptedSecretEnvelope> Encrypt(string plaintext, string? associatedData = null)
    {
        if (plaintext is null)
        {
            return Result<EncryptedSecretEnvelope>.Failure(
                MuaraConstants.ErrorCodes.ValidationFailed,
                "Secret plaintext cannot be null.");
        }

        byte[]? plaintextBytes = null;
        try
        {
            plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
            var aadBytes = string.IsNullOrEmpty(associatedData) ? null : Encoding.UTF8.GetBytes(associatedData);
            var nonce = RandomNumberGenerator.GetBytes(NonceLengthBytes);
            var ciphertext = new byte[plaintextBytes.Length];
            var tag = new byte[TagLengthBytes];

            using var aes = new AesGcm(_masterKey, TagLengthBytes);
            aes.Encrypt(nonce, plaintextBytes, ciphertext, tag, aadBytes);

            return Result<EncryptedSecretEnvelope>.Success(new EncryptedSecretEnvelope(ciphertext, nonce, tag));
        }
        catch (CryptographicException)
        {
            return Result<EncryptedSecretEnvelope>.Failure(
                MuaraConstants.ErrorCodes.SecretVaultError,
                "Failed to encrypt upstream secret.");
        }
        finally
        {
            if (plaintextBytes is not null)
            {
                CryptographicOperations.ZeroMemory(plaintextBytes);
            }
        }
    }

    public Result<string> Decrypt(EncryptedSecretEnvelope envelope, string? associatedData = null)
    {
        ArgumentNullException.ThrowIfNull(envelope);

        if (envelope.Nonce.Length != NonceLengthBytes || envelope.Tag.Length != TagLengthBytes)
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.SecretVaultError,
                "Encrypted secret envelope has invalid nonce or authentication tag length.");
        }

        var plaintextBytes = new byte[envelope.Ciphertext.Length];
        try
        {
            var aadBytes = string.IsNullOrEmpty(associatedData) ? null : Encoding.UTF8.GetBytes(associatedData);
            using var aes = new AesGcm(_masterKey, TagLengthBytes);
            aes.Decrypt(envelope.Nonce, envelope.Ciphertext, envelope.Tag, plaintextBytes, aadBytes);
            return Result<string>.Success(Encoding.UTF8.GetString(plaintextBytes));
        }
        catch (CryptographicException)
        {
            return Result<string>.Failure(
                MuaraConstants.ErrorCodes.SecretVaultError,
                "Failed to decrypt upstream secret. The master key may have changed or ciphertext is corrupted.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    private static byte[] ResolveOrCreateMasterKey(MuaraOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.Security.MasterKey))
        {
            return DecodeMasterKey(options.Security.MasterKey.Trim());
        }

        var dataDir = MuaraOptions.ResolveDataDirectory(options.DataDirectory);
        Directory.CreateDirectory(dataDir);
        var keyPath = Path.Combine(dataDir, MuaraConstants.DefaultMasterKeyFileName);

        if (File.Exists(keyPath))
        {
            var stored = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
            return DecodeMasterKey(stored);
        }

        var generated = RandomNumberGenerator.GetBytes(KeyLengthBytes);
        var encoded = Convert.ToBase64String(generated);

        var tempPath = keyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            if (!OperatingSystem.IsWindows())
            {
                var streamOptions = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
                };
                using var fs = new FileStream(tempPath, streamOptions);
                using var writer = new StreamWriter(fs, utf8NoBom);
                writer.Write(encoded);
            }
            else
            {
                File.WriteAllText(tempPath, encoded, utf8NoBom);
            }

            File.Move(tempPath, keyPath, overwrite: false);
        }
        catch (IOException) when (File.Exists(keyPath))
        {
            // Another instance created master.key concurrently; load the canonical file.
            var existing = File.ReadAllText(keyPath, Encoding.UTF8).Trim();
            CryptographicOperations.ZeroMemory(generated);
            return DecodeMasterKey(existing);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }

        return generated;
    }

    private static byte[] DecodeMasterKey(string encodedKey)
    {
        try
        {
            var raw = Convert.FromBase64String(encodedKey);
            if (raw.Length == KeyLengthBytes)
            {
                return raw;
            }
        }
        catch (FormatException)
        {
            // Fall through to hex decoding.
        }

        if (encodedKey.Length == KeyLengthBytes * 2)
        {
            try
            {
                var rawHex = Convert.FromHexString(encodedKey);
                if (rawHex.Length == KeyLengthBytes)
                {
                    return rawHex;
                }
            }
            catch (FormatException)
            {
                // Fall through to fail-fast exception.
            }
        }

        throw new InvalidOperationException(
            "Master key must be a valid 32-byte Base64 string or 64-character hexadecimal string.");
    }
}
