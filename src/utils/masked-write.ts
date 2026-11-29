/**
 * Safe writes for config that tool output has masked.
 *
 * Tool results are scrubbed on the way out, so secret-looking values — including
 * `KEY=[[VARIABLE]]` reference lines in a stack's env or compose file — reach the
 * client as the redaction marker. Whole-field writes would store that marker as the
 * secret. Two pieces keep writes safe:
 *
 * - {@link assertNoRedactionMarker} refuses any write payload that carries the marker.
 * - {@link applyTextEdits} applies client-named replacements to the real stored text
 *   server-side, so the client never has to resend lines it cannot read.
 *
 * @module utils/masked-write
 */
import { AppErrorFactory } from "../errors/index.js";
import { REDACTED } from "./redact.js";

/** A literal replacement applied to a stored text field. */
export interface TextEdit {
  /** Text to find. Must occur exactly once in the field at the time the edit is applied. */
  readonly old_string: string;
  /** Text to put in its place. */
  readonly new_string: string;
}

/** Dotted path of the first string containing the redaction marker, or `undefined`. */
function findRedactionMarker(value: unknown, path: string): string | undefined {
  if (typeof value === "string") return value.includes(REDACTED) ? path : undefined;
  if (Array.isArray(value)) {
    for (const [i, item] of value.entries()) {
      const hit = findRedactionMarker(item, path ? `${path}.${i}` : String(i));
      if (hit !== undefined) return hit;
    }
    return undefined;
  }
  if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      const hit = findRedactionMarker(item, path ? `${path}.${key}` : key);
      if (hit !== undefined) return hit;
    }
  }
  return undefined;
}

/**
 * Refuse a write whose payload contains the redaction marker.
 *
 * @param payload - The tool arguments about to be written to Komodo
 * @throws a validation error naming the offending field (never its content)
 */
export function assertNoRedactionMarker(payload: unknown): void {
  const path = findRedactionMarker(payload, "");
  if (path === undefined) return;
  throw AppErrorFactory.validation.custom(
    `Refusing to write: '${path}' contains the redaction marker (${REDACTED}). That is masked tool output, ` +
      "not the stored value, and writing it would replace a real secret or variable reference with asterisks. " +
      "Supply the real value, or change the stored text with `edits` (komodo_stack_apply) so masked lines are " +
      "never resent, or edit it in the Komodo UI.",
    path,
  );
}

/** Count non-overlapping occurrences of `needle` in `haystack`. */
function countOccurrences(haystack: string, needle: string): number {
  let count = 0;
  for (let at = haystack.indexOf(needle); at !== -1; at = haystack.indexOf(needle, at + needle.length)) count++;
  return count;
}

/**
 * Apply literal replacements, in order, to a stored text field.
 *
 * Each `old_string` must match exactly once in the text as it stands when that edit runs.
 * Errors report the edit index and match count only — never the stored text, which may
 * hold secrets the caller is not shown.
 *
 * @param stored - The real (unmasked) stored text
 * @param edits - Replacements to apply in order
 * @param field - Field name, for error messages
 * @returns The edited text
 */
export function applyTextEdits(stored: string, edits: readonly TextEdit[], field: string): string {
  let text = stored;
  for (const [i, edit] of edits.entries()) {
    const where = `edits.${field}.${i}`;
    if (edit.old_string === "") {
      throw AppErrorFactory.validation.custom(
        `${where}: old_string is empty; anchor the edit on existing text.`,
        where,
      );
    }
    if (edit.old_string === edit.new_string) {
      throw AppErrorFactory.validation.custom(`${where}: old_string and new_string are identical.`, where);
    }
    const matches = countOccurrences(text, edit.old_string);
    if (matches === 0) {
      throw AppErrorFactory.validation.custom(
        `${where}: old_string not found in the stored ${field}. Match is exact and case-sensitive; masked lines ` +
          "cannot be used as anchors.",
        where,
      );
    }
    if (matches > 1) {
      throw AppErrorFactory.validation.custom(
        `${where}: old_string occurs ${matches} times in the stored ${field}; include more surrounding text so it ` +
          "matches once.",
        where,
      );
    }
    const at = text.indexOf(edit.old_string);
    text = text.slice(0, at) + edit.new_string + text.slice(at + edit.old_string.length);
  }
  return text;
}
