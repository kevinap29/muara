using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
using var reader = new StreamReader(Console.OpenStandardInput(), utf8NoBom);
using var writer = new StreamWriter(Console.OpenStandardOutput(), utf8NoBom) { AutoFlush = true, NewLine = "\n" };
using var errWriter = new StreamWriter(Console.OpenStandardError(), utf8NoBom) { AutoFlush = true, NewLine = "\n" };

while (true)
{
    var line = await reader.ReadLineAsync().ConfigureAwait(false);
    if (line is null)
    {
        break;
    }

    if (string.IsNullOrWhiteSpace(line))
    {
        continue;
    }

    JsonNode? node;
    try
    {
        node = JsonNode.Parse(line);
    }
    catch (JsonException)
    {
        await WriteErrorAsync(writer, null, -32700, "Parse error").ConfigureAwait(false);
        continue;
    }

    if (node is not JsonObject req)
    {
        continue;
    }

    var hasId = req.TryGetPropertyValue("id", out var idNode);
    var method = req["method"]?.GetValue<string>();
    var paramsObj = req["params"] as JsonObject;

    if (!hasId || string.IsNullOrEmpty(method))
    {
        // Notifications (such as notifications/initialized) do not receive a response.
        continue;
    }

    switch (method)
    {
        case "initialize":
        {
            var requestedVersion = paramsObj?["protocolVersion"]?.GetValue<string>() ?? "2025-11-25";
            var result = new JsonObject
            {
                ["protocolVersion"] = requestedVersion,
                ["capabilities"] = new JsonObject
                {
                    ["tools"] = new JsonObject()
                },
                ["serverInfo"] = new JsonObject
                {
                    ["name"] = "fake-stdio",
                    ["version"] = "1.0.0"
                }
            };
            await WriteResultAsync(writer, idNode, result).ConfigureAwait(false);
            break;
        }
        case "ping":
            await WriteResultAsync(writer, idNode, new JsonObject()).ConfigureAwait(false);
            break;
        case "tools/list":
            await WriteResultAsync(writer, idNode, BuildToolsList()).ConfigureAwait(false);
            break;
        case "tools/call":
        {
            var toolName = paramsObj?["name"]?.GetValue<string>() ?? string.Empty;
            var argsObj = paramsObj?["arguments"] as JsonObject;
            var callResult = await HandleToolCallAsync(toolName, argsObj, errWriter).ConfigureAwait(false);
            await WriteResultAsync(writer, idNode, callResult).ConfigureAwait(false);
            break;
        }
        default:
            await WriteErrorAsync(writer, idNode, -32601, $"Method not found: {method}").ConfigureAwait(false);
            break;
    }
}

return 0;

static JsonObject BuildToolsList() => new()
{
    ["tools"] = new JsonArray
    {
        new JsonObject
        {
            ["name"] = "echo",
            ["title"] = "Echo",
            ["description"] = "Echoes the provided text.",
            ["inputSchema"] = JsonNode.Parse("""{"type":"object","properties":{"text":{"type":"string"}}}""")
        },
        new JsonObject
        {
            ["name"] = "env_dump",
            ["title"] = "Env Dump",
            ["description"] = "Returns values for the requested environment variable names.",
            ["inputSchema"] = JsonNode.Parse("""{"type":"object","properties":{"keys":{"type":"array","items":{"type":"string"}}}}""")
        },
        new JsonObject
        {
            ["name"] = "stderr_burst",
            ["title"] = "Stderr Burst",
            ["description"] = "Emits oversized redacted-token lines to stderr.",
            ["inputSchema"] = JsonNode.Parse("""{"type":"object","properties":{"lines":{"type":"integer"}}}""")
        },
        new JsonObject
        {
            ["name"] = "crash",
            ["title"] = "Crash",
            ["description"] = "Emits a stderr secret line and exits with non-zero code.",
            ["inputSchema"] = JsonNode.Parse("""{"type":"object","properties":{}}""")
        }
    }
};

static async Task<JsonObject> HandleToolCallAsync(string toolName, JsonObject? argsObj, StreamWriter errWriter)
{
    switch (toolName)
    {
        case "echo":
        {
            var text = argsObj?["text"]?.GetValue<string>() ?? string.Empty;
            var payload = new JsonObject { ["echoed"] = text };
            return BuildToolResult(payload, isError: false);
        }
        case "env_dump":
        {
            var values = new JsonObject();
            var present = new JsonObject();
            if (argsObj?["keys"] is JsonArray keysArray)
            {
                foreach (var item in keysArray)
                {
                    var key = item?.GetValue<string>();
                    if (string.IsNullOrEmpty(key))
                    {
                        continue;
                    }

                    var val = Environment.GetEnvironmentVariable(key);
                    values[key] = val is null ? null : JsonValue.Create(val);
                    present[key] = val is not null;
                }
            }

            var payload = new JsonObject
            {
                ["values"] = values,
                ["present"] = present
            };
            return BuildToolResult(payload, isError: false);
        }
        case "stderr_burst":
        {
            var count = argsObj?["lines"]?.GetValue<int>() ?? 120;
            if (count is < 1 or > 500)
            {
                count = 120;
            }

            var padding = new string('x', 360);
            for (var i = 1; i <= count; i++)
            {
                await errWriter.WriteLineAsync(
                    $"line={i:D3} Authorization: Bearer fake_leak_token_999 {"mur_live_" + "abcdef1234567890"} {padding}")
                    .ConfigureAwait(false);
            }

            await errWriter.FlushAsync().ConfigureAwait(false);
            return BuildToolResult(new JsonObject { ["emitted"] = count }, isError: false);
        }
        case "crash":
        {
            await errWriter.WriteLineAsync(
                "fatal crash Authorization: Bearer crash_secret_token " + "mur_live_" + "crash99999")
                .ConfigureAwait(false);
            await errWriter.FlushAsync().ConfigureAwait(false);
            Environment.Exit(42);
            return BuildToolResult(new JsonObject { ["crashed"] = true }, isError: true);
        }
        default:
            return BuildToolResult(new JsonObject { ["error"] = $"Unknown tool: {toolName}" }, isError: true);
    }
}

static JsonObject BuildToolResult(JsonObject structured, bool isError) => new()
{
    ["isError"] = isError,
    ["content"] = new JsonArray
    {
        new JsonObject
        {
            ["type"] = "text",
            ["text"] = structured.ToJsonString()
        }
    },
    ["structuredContent"] = structured
};

static async Task WriteResultAsync(StreamWriter writer, JsonNode? idNode, JsonNode result)
{
    var response = new JsonObject
    {
        ["jsonrpc"] = "2.0",
        ["id"] = idNode?.DeepClone(),
        ["result"] = result
    };
    await writer.WriteLineAsync(response.ToJsonString()).ConfigureAwait(false);
}

static async Task WriteErrorAsync(StreamWriter writer, JsonNode? idNode, int code, string message)
{
    var response = new JsonObject
    {
        ["jsonrpc"] = "2.0",
        ["id"] = idNode?.DeepClone(),
        ["error"] = new JsonObject
        {
            ["code"] = code,
            ["message"] = message
        }
    };
    await writer.WriteLineAsync(response.ToJsonString()).ConfigureAwait(false);
}
