import { test } from "node:test";
import assert from "node:assert/strict";
import { withAccessTokenTtl } from "./token-ttl.js";

// The framework (1.2.x) hardcodes `expires_in: 3600` on local-login tokens. Clients drop
// the token when `expires_in` elapses, so the advertised lifetime must follow the setting.

function fakeProvider() {
  return {
    marker: "kept",
    exchangeAuthorizationCode: async (_client: unknown, code: string) => ({
      access_token: `token-for-${code}`,
      token_type: "bearer",
      expires_in: 3600,
    }),
    verifyAccessToken: async (token: string) => ({ token }),
  };
}

test("withAccessTokenTtl advertises the configured lifetime in expires_in", async () => {
  const wrapped = withAccessTokenTtl(fakeProvider(), 24 * 60 * 60_000);
  const tokens = await wrapped.exchangeAuthorizationCode({}, "abc");
  assert.equal(tokens.expires_in, 86_400);
  assert.equal(tokens.access_token, "token-for-abc");
  assert.equal(tokens.token_type, "bearer");
});

test("withAccessTokenTtl leaves the rest of the provider untouched", async () => {
  const wrapped = withAccessTokenTtl(fakeProvider(), 60_000);
  assert.equal(wrapped.marker, "kept");
  assert.deepEqual(await wrapped.verifyAccessToken("t"), { token: "t" });
});
