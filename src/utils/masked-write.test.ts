import { test } from "node:test";
import assert from "node:assert/strict";
import { assertNoRedactionMarker, applyTextEdits } from "./masked-write.js";

const MASK = "**********";

// ============================================================================
// Write guard.
//
// Tool output masks secret-looking values — including `KEY=[[VARIABLE]]` lines in
// a stack's env. A client that writes back what it read would store the literal
// mask as the secret. Any write carrying the mask must be refused before it
// reaches Komodo.
// ============================================================================

test("assertNoRedactionMarker passes a clean payload", () => {
  assert.doesNotThrow(() =>
    assertNoRedactionMarker({ stack: "s", config: { environment: "A=1\nB=2", extra_args: ["--x"], auto_pull: false } }),
  );
});

test("assertNoRedactionMarker refuses a masked line inside an env block and names the field", () => {
  assert.throws(
    () => assertNoRedactionMarker({ config: { environment: `A=1\nTUNNEL_TOKEN=${MASK}\n` } }),
    /config\.environment/,
  );
});

test("assertNoRedactionMarker refuses a masked top-level value and a masked array element", () => {
  assert.throws(() => assertNoRedactionMarker({ value: MASK }), /value/);
  assert.throws(
    () => assertNoRedactionMarker({ config: { extra_args: ["ok", `--token=${MASK}`] } }),
    /config\.extra_args\.1/,
  );
});

test("assertNoRedactionMarker never echoes the offending value", () => {
  try {
    assertNoRedactionMarker({ config: { environment: `HOST=internal.example\nKEY=${MASK}` } });
    assert.fail("expected a throw");
  } catch (err) {
    assert.doesNotMatch((err as Error).message, /internal\.example/);
  }
});

// ============================================================================
// Server-side text edits.
//
// The way to change a text field that contains masked lines: the client names a
// replacement, the server applies it to the real stored text. The client never
// handles the lines it cannot see.
// ============================================================================

const STORED = "A=1\nTUNNEL_TOKEN=[[TUNNEL]]\nMCP_SESSION_TIMEOUT=0\n";

test("applyTextEdits replaces a unique match and leaves every other line untouched", () => {
  const out = applyTextEdits(
    STORED,
    [{ old_string: "MCP_SESSION_TIMEOUT=0", new_string: "MCP_SESSION_TIMEOUT=24h" }],
    "environment",
  );
  assert.equal(out, "A=1\nTUNNEL_TOKEN=[[TUNNEL]]\nMCP_SESSION_TIMEOUT=24h\n");
});

test("applyTextEdits applies edits in order", () => {
  const out = applyTextEdits(
    STORED,
    [
      { old_string: "A=1", new_string: "A=2" },
      { old_string: "A=2\n", new_string: "A=2\nB=3\n" },
    ],
    "environment",
  );
  assert.equal(out, "A=2\nB=3\nTUNNEL_TOKEN=[[TUNNEL]]\nMCP_SESSION_TIMEOUT=0\n");
});

test("applyTextEdits treats $ sequences in the replacement literally", () => {
  const out = applyTextEdits("X=1\n", [{ old_string: "X=1", new_string: "X=${VAR}$&$1" }], "environment");
  assert.equal(out, "X=${VAR}$&$1\n");
});

test("applyTextEdits refuses a missing match", () => {
  assert.throws(
    () => applyTextEdits(STORED, [{ old_string: "NOPE=1", new_string: "NOPE=2" }], "environment"),
    /not found/,
  );
});

test("applyTextEdits refuses an ambiguous match", () => {
  assert.throws(
    () => applyTextEdits("K=1\nK=1\n", [{ old_string: "K=1", new_string: "K=2" }], "environment"),
    /2 times/,
  );
});

test("applyTextEdits refuses an empty old_string and a no-op edit", () => {
  assert.throws(() => applyTextEdits(STORED, [{ old_string: "", new_string: "X" }], "environment"), /empty/);
  assert.throws(() => applyTextEdits(STORED, [{ old_string: "A=1", new_string: "A=1" }], "environment"), /identical/);
});

test("applyTextEdits errors never reveal stored content", () => {
  try {
    applyTextEdits("SECRET_THING=hunter2\n", [{ old_string: "NOPE", new_string: "X" }], "environment");
    assert.fail("expected a throw");
  } catch (err) {
    assert.doesNotMatch((err as Error).message, /hunter2/);
  }
});
