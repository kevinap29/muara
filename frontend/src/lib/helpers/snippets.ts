export type ClientSnippetFormat = 'standard' | 'antigravity' | 'vscode' | 'stdio';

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
  serverUrl: string,
  profileSlug = 'default'
): string {
  const safeName = serverName.trim() || 'muara';

  if (format === 'stdio') {
    const cleanSlug = profileSlug.trim() || 'default';
    const args = cleanSlug === 'default' ? ['--stdio'] : ['--stdio', '--profile', cleanSlug];
    return JSON.stringify(
      {
        mcpServers: {
          [safeName]: {
            command: 'muara',
            args
          }
        }
      },
      null,
      2
    );
  }

  if (format === 'antigravity') {
    return JSON.stringify(
      {
        mcpServers: {
          [safeName]: {
            serverUrl: serverUrl,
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
