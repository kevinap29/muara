export type ClientSnippetFormat = 'standard' | 'vscode';

export function buildEndpointUrl(
  publicBaseUrl: string | null | undefined,
  publicPort: number | null | undefined,
  endpointPath: string
): string {
  const cleanBase = publicBaseUrl?.trim().replace(/\/+$/, '');
  const base = cleanBase || `http://localhost:${publicPort && publicPort > 0 ? publicPort : 8200}`;
  const path = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
  return `${base}${path}`;
}

export function buildClientConfigSnippet(
  format: ClientSnippetFormat,
  serverName: string,
  serverUrl: string
): string {
  const safeName = serverName.trim() || 'muara';

  if (format === 'vscode') {
    return JSON.stringify(
      {
        servers: {
          [safeName]: {
            type: 'http',
            url: serverUrl,
            headers: {
              Authorization: 'Bearer <YOUR_PAT>'
            }
          }
        }
      },
      null,
      2
    );
  }

  return JSON.stringify(
    {
      mcpServers: {
        [safeName]: {
          type: 'streamable-http',
          url: serverUrl,
          headers: {
            Authorization: 'Bearer <YOUR_PAT>'
          }
        }
      }
    },
    null,
    2
  );
}
