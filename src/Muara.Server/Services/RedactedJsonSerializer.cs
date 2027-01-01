using System.Text;
using System.Text.Json;
using Muara.Core.Common;

namespace Muara.Server.Services;

internal static class RedactedJsonSerializer
{
    private const string RedactedValue = "[REDACTED]";
    private const int MaxPreviewScanBytes = 128 * 1024;
    private const int MaxDepth = 32;

    private static readonly HashSet<string> SensitivePropertyKeys = new(StringComparer.Ordinal)
    {
        "password",
        "passphrase",
        "passwd",
        "secret",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "apikey",
        "xapikey",
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "credential",
        "credentials",
        "privatekey",
        "clientsecret",
        "sessionid",
        "csrftoken",
        "csrfnonce",
        "bearertoken",
        "auth"
    };

    public static (string Json, bool Truncated) SerializeBounded(
        JsonElement schema,
        int maxBytes,
        IOutputRedactor redactor)
    {
        if (schema.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            return ("{}", false);
        }

        using var buffer = new BoundedUtf8Stream(maxBytes);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            WriteRedactedJsonElement(writer, schema, redactor, buffer, depth: 0);
            if (!buffer.Exceeded)
            {
                writer.Flush();
            }
        }

        return buffer.Exceeded
            ? ("{}", true)
            : (buffer.GetUtf8String(), false);
    }

    public static (string Json, int Bytes, bool Truncated) SerializeRedactedPreview(
        JsonElement element,
        int maxBytes,
        IOutputRedactor redactor)
    {
        if (element.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
        {
            return ("null", 0, false);
        }

        using var buffer = new CountingPreviewUtf8Stream(maxBytes, Math.Max(maxBytes, MaxPreviewScanBytes));
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = false }))
        {
            WritePreviewElement(writer, element, redactor, buffer, parentSensitive: false, depth: 0);
            writer.Flush();
        }

        var truncated = buffer.Truncated;
        var preview = buffer.GetPreviewString();
        var totalBytes = (int)Math.Min(int.MaxValue, buffer.TotalBytes);
        return (preview, totalBytes, truncated);
    }

    private static void WriteRedactedJsonElement(
        Utf8JsonWriter writer,
        JsonElement element,
        IOutputRedactor redactor,
        BoundedUtf8Stream stream,
        int depth)
    {
        if (depth > MaxDepth || stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
        {
            stream.MarkExceeded();
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject())
                {
                    if (stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
                    {
                        stream.MarkExceeded();
                        return;
                    }

                    writer.WritePropertyName(redactor.Redact(prop.Name));
                    WriteRedactedJsonElement(writer, prop.Value, redactor, stream, depth + 1);
                }

                if (!stream.Exceeded)
                {
                    writer.WriteEndObject();
                }
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    if (stream.Exceeded || writer.BytesCommitted + writer.BytesPending > stream.MaxBytes)
                    {
                        stream.MarkExceeded();
                        return;
                    }

                    WriteRedactedJsonElement(writer, item, redactor, stream, depth + 1);
                }

                if (!stream.Exceeded)
                {
                    writer.WriteEndArray();
                }
                break;

            case JsonValueKind.String:
                writer.WriteStringValue(redactor.Redact(element.GetString() ?? string.Empty));
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }

    private static void WritePreviewElement(
        Utf8JsonWriter writer,
        JsonElement element,
        IOutputRedactor redactor,
        CountingPreviewUtf8Stream stream,
        bool parentSensitive,
        int depth)
    {
        if (depth > MaxDepth || stream.ScanLimitReached)
        {
            stream.MarkTruncated();
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject())
                {
                    if (stream.ScanLimitReached)
                    {
                        stream.MarkTruncated();
                        return;
                    }

                    var isSensitiveKey = parentSensitive || IsSensitivePropertyKey(prop.Name);
                    writer.WritePropertyName(redactor.Redact(prop.Name));
                    WritePreviewElement(writer, prop.Value, redactor, stream, isSensitiveKey, depth + 1);
                }

                if (!stream.ScanLimitReached)
                {
                    writer.WriteEndObject();
                }
                break;

            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    if (stream.ScanLimitReached)
                    {
                        stream.MarkTruncated();
                        return;
                    }

                    WritePreviewElement(writer, item, redactor, stream, parentSensitive, depth + 1);
                }

                if (!stream.ScanLimitReached)
                {
                    writer.WriteEndArray();
                }
                break;

            case JsonValueKind.String:
                writer.WriteStringValue(parentSensitive
                    ? RedactedValue
                    : redactor.Redact(element.GetString() ?? string.Empty));
                break;

            case JsonValueKind.Number:
            case JsonValueKind.True:
            case JsonValueKind.False:
                if (parentSensitive)
                {
                    writer.WriteStringValue(RedactedValue);
                }
                else
                {
                    element.WriteTo(writer);
                }
                break;

            default:
                element.WriteTo(writer);
                break;
        }
    }

    private static bool IsSensitivePropertyKey(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        Span<char> normalized = stackalloc char[Math.Min(key.Length, 64)];
        var count = 0;
        foreach (var ch in key)
        {
            if (ch is '_' or '-' or ' ' or '.')
            {
                continue;
            }

            if (count >= normalized.Length)
            {
                return false;
            }

            normalized[count++] = char.ToLowerInvariant(ch);
        }

        if (count == 0)
        {
            return false;
        }

        return SensitivePropertyKeys.Contains(new string(normalized[..count]));
    }

    private static int TrimIncompleteUtf8Suffix(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return 0;
        }

        var index = bytes.Length - 1;
        var continuations = 0;
        while (index >= 0 && continuations < 3 && (bytes[index] & 0b1100_0000) == 0b1000_0000)
        {
            continuations++;
            index--;
        }

        if (index < 0)
        {
            return bytes.Length;
        }

        var lead = bytes[index];
        var expectedLength = lead switch
        {
            < 0b1000_0000 => 1,
            >= 0b1111_0000 => 4,
            >= 0b1110_0000 => 3,
            >= 0b1100_0000 => 2,
            _ => 1
        };

        var actualLength = bytes.Length - index;
        return actualLength < expectedLength ? index : bytes.Length;
    }

    private sealed class BoundedUtf8Stream(int maxBytes) : Stream
    {
        private readonly MemoryStream _buffer = new(Math.Min(maxBytes, 4096));

        public int MaxBytes => maxBytes;
        public bool Exceeded { get; private set; }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _buffer.Length;
        public override long Position
        {
            get => _buffer.Position;
            set => throw new NotSupportedException();
        }

        public void MarkExceeded()
        {
            if (!Exceeded)
            {
                Exceeded = true;
                _buffer.SetLength(0);
            }
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (Exceeded)
            {
                return;
            }

            if (_buffer.Length + buffer.Length > maxBytes)
            {
                MarkExceeded();
                return;
            }

            _buffer.Write(buffer);
        }

        public string GetUtf8String() => Encoding.UTF8.GetString(_buffer.GetBuffer(), 0, (int)_buffer.Length);

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _buffer.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    private sealed class CountingPreviewUtf8Stream(int maxPreviewBytes, int maxScanBytes) : Stream
    {
        private readonly MemoryStream _preview = new(Math.Min(maxPreviewBytes, 4096));

        public long TotalBytes { get; private set; }
        public bool Truncated { get; private set; }
        public bool ScanLimitReached => TotalBytes >= maxScanBytes;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => TotalBytes;
        public override long Position
        {
            get => TotalBytes;
            set => throw new NotSupportedException();
        }

        public void MarkTruncated() => Truncated = true;

        public override void Write(byte[] buffer, int offset, int count) =>
            Write(buffer.AsSpan(offset, count));

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            TotalBytes += buffer.Length;

            var remaining = maxPreviewBytes - (int)_preview.Length;
            if (remaining > 0)
            {
                var toCopy = Math.Min(remaining, buffer.Length);
                _preview.Write(buffer[..toCopy]);
                if (toCopy < buffer.Length)
                {
                    Truncated = true;
                }
            }
            else if (buffer.Length > 0)
            {
                Truncated = true;
            }
        }

        public string GetPreviewString()
        {
            var span = _preview.GetBuffer().AsSpan(0, (int)_preview.Length);
            if (Truncated)
            {
                span = span[..TrimIncompleteUtf8Suffix(span)];
            }

            return Encoding.UTF8.GetString(span);
        }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _preview.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
