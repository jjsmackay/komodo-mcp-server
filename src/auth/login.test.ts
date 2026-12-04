import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { komodoLoginPage } from "./login.js";

const localForm = { displayName: "Komodo", redirectUri: "https://client.example/cb", state: "s", codeChallenge: "c" };

describe("komodoLoginPage local form action", () => {
  it("posts to /authorize/local at the root", () => {
    const html = komodoLoginPage.renderSelectionPage("/authorize?client_id=x&state=s", [], localForm);
    assert.match(html, /<form method="POST" action="\/authorize\/local"/);
  });

  it("keeps an MCP_BASE_URL path prefix", () => {
    const html = komodoLoginPage.renderSelectionPage("/komodo/atlas/authorize?client_id=x", [], localForm);
    assert.match(html, /<form method="POST" action="\/komodo\/atlas\/authorize\/local"/);
  });
});
