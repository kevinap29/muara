using System.Text;
using Muara.Core.Common;

namespace Muara.Proxy;

public sealed class StdioStderrRingBuffer(
    IOutputRedactor redactor,
    int maxLines = MuaraConstants.MaxStdioStderrLines,
    int maxLineBytes = MuaraConstants.MaxStdioStderrLineBytes)
{
    private const int MaxPreRedactChars = 8192;

    private readonly object _gate = new();
    private readonly IOutputRedactor _redactor = redactor ?? throw new ArgumentNullException(nameof(redactor));
    private readonly int _maxLines = Math.Max(1, maxLines);
    private readonly int _maxLineBytes = Math.Max(16, maxLineBytes);
    private readonly string[] _buffer = new string[Math.Max(1, maxLines)];
    private int _start;
    private int _count;

    public void AddLine(string? line)
    {
        if (line is null)
        {
            return;
        }

        var sanitized = SanitizeLine(line);
        lock (_gate)
        {
            if (_count < _maxLines)
            {
                _buffer[(_start + _count) % _maxLines] = sanitized;
                _count++;
            }
            else
            {
                _buffer[_start] = sanitized;
                _start = (_start + 1) % _maxLines;
            }
        }
    }

    public IReadOnlyList<string> GetLines()
    {
        lock (_gate)
        {
            if (_count == 0)
            {
                return [];
            }

            var snapshot = new string[_count];
            for (var i = 0; i < _count; i++)
            {
                snapshot[i] = _buffer[(_start + i) % _maxLines];
            }

            return snapshot;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _start = 0;
            _count = 0;
            Array.Clear(_buffer);
        }
    }

    private string SanitizeLine(string rawLine)
    {
        var trimmed = rawLine.TrimEnd('\r', '\n');
        if (trimmed.Length == 0)
        {
            return string.Empty;
        }

        // Cap oversized input before regex scrubbing, then redact before truncating to avoid leaking partial tokens.
        var boundedForScrub = trimmed.Length > MaxPreRedactChars ? trimmed[..MaxPreRedactChars] : trimmed;
        var scrubbed = _redactor.Redact(boundedForScrub);
        return TruncateUtf8Safe(scrubbed, _maxLineBytes);
    }

    private static string TruncateUtf8Safe(string input, int maxBytes)
    {
        if (Encoding.UTF8.GetByteCount(input) <= maxBytes)
        {
            return input;
        }

        var bytes = Encoding.UTF8.GetBytes(input);
        var length = maxBytes;
        while (length > 0 && (bytes[length] & 0xC0) == 0x80)
        {
            length--;
        }

        return Encoding.UTF8.GetString(bytes, 0, length);
    }
}
