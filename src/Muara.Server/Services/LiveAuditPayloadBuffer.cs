using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using Muara.Core.Common;

namespace Muara.Server.Services;

public sealed record LiveAuditCaptureStatusDto(
    bool AllowedByConfig,
    bool Enabled,
    DateTimeOffset? ExpiresUtc,
    int BufferedCount,
    int MaxEntries,
    int MaxBytesPerField);

public sealed record LiveAuditPayloadDto(
    string RequestId,
    DateTimeOffset TimestampUtc,
    string? UpstreamSlug,
    string? TransportType,
    string ToolName,
    string Decision,
    string? ErrorCode,
    long DurationMs,
    string ArgsJson,
    int ArgsBytes,
    bool ArgsTruncated,
    string ResultJson,
    int ResultBytes,
    bool ResultTruncated);

/// <summary>
/// Opt-in, RAM-only bounded FIFO ring buffer for redacted tool call arguments and results.
/// Always starts <c>OFF</c> on boot, never persists to SQLite, and clears on TTL expiry or explicit wipe.
/// </summary>
public sealed class LiveAuditPayloadBuffer(
    IOptions<MuaraOptions> options,
    IOutputRedactor redactor,
    TimeProvider? timeProvider = null,
    ILogger<LiveAuditPayloadBuffer>? logger = null)
{
    public const int MaxEntries = 64;
    public const int MaxBytesPerField = 4096;
    public const int DefaultDurationMinutes = 15;
    public const int MaxDurationMinutes = 15;

    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private readonly Lock _gate = new();
    private readonly Queue<string> _order = new();
    private readonly Dictionary<string, LiveAuditPayloadDto> _entries = new(StringComparer.Ordinal);
    private bool _enabled;
    private bool _enabledFast;
    private DateTimeOffset? _expiresUtc;

    public bool AllowedByConfig => options.Value.Security.AllowLivePayloadCapture;

    public bool IsEnabled
    {
        get
        {
            if (!AllowedByConfig || !Volatile.Read(ref _enabledFast))
            {
                return false;
            }

            lock (_gate)
            {
                PruneIfExpiredLocked(_timeProvider.GetUtcNow());
                return _enabled;
            }
        }
    }

    public LiveAuditCaptureStatusDto GetStatus()
    {
        var allowed = AllowedByConfig;
        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            if (!allowed)
            {
                ResetAndClearLocked();
            }
            else
            {
                PruneIfExpiredLocked(now);
            }

            return new LiveAuditCaptureStatusDto(
                AllowedByConfig: allowed,
                Enabled: _enabled,
                ExpiresUtc: _expiresUtc,
                BufferedCount: _entries.Count,
                MaxEntries: MaxEntries,
                MaxBytesPerField: MaxBytesPerField);
        }
    }

    public bool TrySetCapture(bool enabled, int? durationMinutes, out LiveAuditCaptureStatusDto status)
    {
        if (!AllowedByConfig)
        {
            lock (_gate)
            {
                ResetAndClearLocked();
                status = new LiveAuditCaptureStatusDto(
                    AllowedByConfig: false,
                    Enabled: false,
                    ExpiresUtc: null,
                    BufferedCount: 0,
                    MaxEntries: MaxEntries,
                    MaxBytesPerField: MaxBytesPerField);
            }

            return false;
        }

        lock (_gate)
        {
            var now = _timeProvider.GetUtcNow();
            if (enabled)
            {
                var minutes = Math.Clamp(durationMinutes ?? DefaultDurationMinutes, 1, MaxDurationMinutes);
                _enabled = true;
                Volatile.Write(ref _enabledFast, true);
                _expiresUtc = now.AddMinutes(minutes);
            }
            else
            {
                PruneIfExpiredLocked(now);
                _enabled = false;
                Volatile.Write(ref _enabledFast, false);
                _expiresUtc = null;
            }

            status = new LiveAuditCaptureStatusDto(
                AllowedByConfig: true,
                Enabled: _enabled,
                ExpiresUtc: _expiresUtc,
                BufferedCount: _entries.Count,
                MaxEntries: MaxEntries,
                MaxBytesPerField: MaxBytesPerField);
            return true;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _entries.Clear();
            _order.Clear();
        }
    }

    public void Record(
        string requestId,
        DateTimeOffset timestampUtc,
        string? upstreamSlug,
        string? transportType,
        string toolName,
        string decision,
        string? errorCode,
        long durationMs,
        IReadOnlyDictionary<string, JsonElement>? arguments,
        CallToolResult result)
    {
        if (string.IsNullOrWhiteSpace(requestId) || !IsEnabled)
        {
            return;
        }

        var (argsJson, argsBytes, argsTruncated) = SerializeArguments(arguments);
        var (resultJson, resultBytes, resultTruncated) = SerializeResult(result);

        var entry = new LiveAuditPayloadDto(
            RequestId: requestId.Trim(),
            TimestampUtc: timestampUtc,
            UpstreamSlug: upstreamSlug,
            TransportType: transportType,
            ToolName: redactor.Redact(toolName),
            Decision: decision,
            ErrorCode: errorCode,
            DurationMs: Math.Max(0, durationMs),
            ArgsJson: argsJson,
            ArgsBytes: argsBytes,
            ArgsTruncated: argsTruncated,
            ResultJson: resultJson,
            ResultBytes: resultBytes,
            ResultTruncated: resultTruncated);

        lock (_gate)
        {
            if (!AllowedByConfig)
            {
                ResetAndClearLocked();
                return;
            }

            PruneIfExpiredLocked(_timeProvider.GetUtcNow());
            if (!_enabled)
            {
                return;
            }

            var isNewKey = !_entries.ContainsKey(entry.RequestId);
            _entries[entry.RequestId] = entry;
            if (isNewKey)
            {
                _order.Enqueue(entry.RequestId);
            }

            while (_entries.Count > MaxEntries && _order.Count > 0)
            {
                var oldestKey = _order.Dequeue();
                _entries.Remove(oldestKey);
            }
        }
    }

    public bool TryGet(string requestId, out LiveAuditPayloadDto? entry)
    {
        entry = null;
        if (string.IsNullOrWhiteSpace(requestId))
        {
            return false;
        }

        lock (_gate)
        {
            if (!AllowedByConfig)
            {
                ResetAndClearLocked();
                return false;
            }

            PruneIfExpiredLocked(_timeProvider.GetUtcNow());
            return _entries.TryGetValue(requestId.Trim(), out entry);
        }
    }

    private (string Json, int Bytes, bool Truncated) SerializeArguments(
        IReadOnlyDictionary<string, JsonElement>? arguments)
    {
        if (arguments is null)
        {
            return ("null", 0, false);
        }

        try
        {
            var element = JsonSerializer.SerializeToElement(arguments);
            return RedactedJsonSerializer.SerializeRedactedPreview(element, MaxBytesPerField, redactor);
        }
        catch (Exception ex)
        {
            logger?.LogDebug("Live audit argument serialization skipped ({ExceptionType}).", ex.GetType().Name);
            return ("{}", 0, false);
        }
    }

    private (string Json, int Bytes, bool Truncated) SerializeResult(CallToolResult result)
    {
        try
        {
            var element = JsonSerializer.SerializeToElement(result, McpJsonUtilities.DefaultOptions);
            return RedactedJsonSerializer.SerializeRedactedPreview(element, MaxBytesPerField, redactor);
        }
        catch (Exception ex)
        {
            logger?.LogDebug("Live audit result serialization skipped ({ExceptionType}).", ex.GetType().Name);
            return ("{}", 0, false);
        }
    }

    private void PruneIfExpiredLocked(DateTimeOffset now)
    {
        if (_expiresUtc is { } expires && now >= expires)
        {
            ResetAndClearLocked();
        }
    }

    private void ResetAndClearLocked()
    {
        _enabled = false;
        Volatile.Write(ref _enabledFast, false);
        _expiresUtc = null;
        _entries.Clear();
        _order.Clear();
    }
}
