/**
 * Access-token lifetime override for the framework OAuth provider.
 *
 * mcp-server-framework 1.2.x hardcodes `expires_in: 3600` on local-login tokens and issues
 * no refresh token, so clients must sign in again every hour. This wraps the provider so the
 * advertised lifetime follows `MCP_AUTH_TOKEN_TTL`. Drop it once the framework exposes its
 * own token TTL / refresh tokens (1.3.0).
 *
 * @module auth/token-ttl
 */

interface TokenExchange {
  exchangeAuthorizationCode: (...args: never[]) => Promise<{ expires_in?: number | undefined }>;
}

/**
 * Return a copy of `provider` whose token responses advertise `ttlMs` as `expires_in`.
 *
 * @param provider - The provider from `createOAuthProvider`
 * @param ttlMs - Access-token lifetime in milliseconds
 */
export function withAccessTokenTtl<P extends TokenExchange>(provider: P, ttlMs: number): P {
  const exchange = provider.exchangeAuthorizationCode;
  const expiresIn = Math.floor(ttlMs / 1000);
  return {
    ...provider,
    exchangeAuthorizationCode: async (...args: Parameters<P["exchangeAuthorizationCode"]>) => ({
      ...(await exchange(...args)),
      expires_in: expiresIn,
    }),
  };
}
