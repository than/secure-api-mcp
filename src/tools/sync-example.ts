import { z } from "zod";
import { isAbsolute } from "node:path";
import { readFileSync, writeFileSync, existsSync, realpathSync, openSync, closeSync, renameSync, unlinkSync, constants } from "node:fs";
import { join } from "node:path";
import { validateProjectDir } from "../security/path-validator.js";
import { auditLog } from "../security/audit.js";
import { sanitize } from "../utils/sanitize.js";
import { VALUE_FRAGMENT_KEY } from "../utils/env-key.js";
import { isWithin } from "../utils/path.js";
import { O_NOFOLLOW, refuseSymlink } from "../security/nofollow.js";
import { scanForSecrets } from "../security/scanner.js";
import { parse } from "dotenv";

export const SyncExampleSchema = z.object({
  project_dir: z
    .string()
    .refine((p) => isAbsolute(p), "project_dir must be an absolute path")
    .describe("Absolute path to the project directory"),
});

// Sensitive tokens that, appearing as a whole underscore-delimited word
// ANYWHERE in the key, force redaction regardless of any "safe" prefix. This
// is the deny-first gate: it runs before the safe allowlists so a key like
// POOL_PASSWORD or MIN_API_KEY (safe first token, secret later token) can't
// slip its value through. The trailing boundary means an appended `S` does NOT
// match, so count-style keys like MAX_TOKENS / MAX_KEYS stay preserved — while
// words that are themselves inherently plural (SECRETS, CREDENTIALS) are listed
// explicitly.
const SECRET_KEY_TOKENS =
  /(?:^|_)(?:SECRET|SECRETS|TOKEN|KEY|PASSWORD|PASSWD|PWD|PASS|PIN|CODE|AUTH|CREDENTIAL|CREDENTIALS|PRIVATE|CERT|SIGNATURE|SIGNING|SALT|NONCE|SEED|APIKEY)(?:_|$)/i;

// Keys where numeric values are safe to preserve (non-sensitive config).
// PORT may appear as any whole token (DB_PORT, API_PORT_NUMBER); the rest must
// lead the key. Every alternative ends at a `_`/end boundary so e.g.
// PORTAL_ACCESS_TOKEN or SIZEABLE_TOKEN don't match on the PORT/SIZE prefix.
const SAFE_NUMERIC_KEYS =
  /(?:(?:^|_)PORT|^(?:TIMEOUT|RETRIES|MAX|MIN|SIZE|LIMIT|WORKERS|THREADS|POOL|BATCH|INTERVAL|DELAY|TTL|DURATION|CONCURRENCY|BACKOFF))(?:_|$)/i;

// Boolean flag keys whose true/false value is safe to preserve. Each token is
// boundary-anchored so USE doesn't match USER_IS_ADMIN, IS doesn't match
// ISLAND, etc.
const BOOL_FLAG_KEYS =
  /^(?:ENABLE|ENABLED|USE|IS|HAS|ALLOW|ALLOWED|DEBUG|VERBOSE|STRICT|FORCE|FORCED)(?:_|$)/i;

function smartPlaceholder(key: string, value: string): string {
  // Deny-first: any key that names a secret is never echoed, whatever its value.
  if (SECRET_KEY_TOKENS.test(key)) return "";
  // URLs keep URL shape
  if (/^https?:\/\//.test(value)) return "https://example.com";
  // Booleans — only for clearly non-sensitive flag keys
  if ((value === "true" || value === "false") && BOOL_FLAG_KEYS.test(key)) {
    return value;
  }
  // Pure numbers — only preserve for clearly non-sensitive keys
  if (/^\d+$/.test(value) && SAFE_NUMERIC_KEYS.test(key)) {
    return value;
  }
  // Empty
  if (value === "") return "";
  // Default — don't leak potentially sensitive values
  return "";
}

/**
 * dotenv's LINE regex, copied verbatim from dotenv's default parser. This is the
 * tokenizer of record: `parse()` is this pattern in a loop. Re-deriving where a
 * value starts and ends by hand kept diverging from it — on the `:` separator,
 * on a trailing `# comment`, on `JSON="{"a":1}"`, on a `\\` run before the
 * closing quote — and every divergence in the "closes early" direction wrote
 * key material into a file meant to be committed. Per CLAUDE.md: don't
 * hand-parse `.env`.
 */
const DOTENV_LINE =
  /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/gm;

/** Single-line `KEY=value`, for reading this tool's own output back. */
const SINGLE_ASSIGN = /^\s*(export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)/;

/** Commented-out assignment, e.g. `# OLD_API_KEY=sk_live_...`. */
const COMMENTED_ASSIGN = /^(\s*#+\s*)((?:export\s+)?[\w.-]+)(\s*=\s*|:\s+)(.*)$/;

/**
 * dotenv captures a value with its surrounding quotes and strips them later,
 * so every check here has to unquote first — otherwise `new URL()` throws on
 * the leading quote, `/^https?:/` misses, and a quoted credential URL walks
 * through all of it.
 */
function unquote(v: string): string {
  return v.replace(/^(['"`])([\s\S]*)\1$/, "$2");
}

/**
 * Looks like an opaque credential: long, alphanumeric-only, mixing letters and
 * digits — `8f3a9c2e1b7d40561122`. A stored placeholder of this shape is the
 * leaked value whether or not the live one has since rotated, so equality with
 * `.env` is not required to reject it. Punctuated config (`America/New_York`,
 * `https://app.example.com`, `--max-old-space-size=4096`) is excluded, so a
 * legitimately shared default still survives.
 */
const OPAQUE_TOKEN = /^(?=.*\d)(?=.*[a-zA-Z])[A-Za-z0-9]{20,}$/;

/** Screaming snake with at least one underscore — `DB_PASSWORD`, not `TODO`. */
const ENV_VAR_SHAPED = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;

interface Assignment {
  key: string;
  exportPrefix: string;
  value: string;
  /** Source line the assignment starts on. */
  startLine: number;
  /** Last source line its value occupies; equals startLine unless multi-line. */
  endLine: number;
}

/**
 * Every assignment dotenv finds, with the exact source lines its value spans.
 * Uses match indices so the span comes from the parser rather than from
 * re-reading the text.
 */
function scanAssignments(content: string): Assignment[] {
  // Matches are non-overlapping and left-to-right, so the newline count is
  // carried forward rather than rescanned from 0 for each span.
  let scanned = 0;
  let newlines = 0;
  const countNewlines = (upTo: number) => {
    for (; scanned < upTo; scanned++) if (content[scanned] === "\n") newlines++;
    return newlines;
  };

  const out: Assignment[] = [];
  const re = new RegExp(DOTENV_LINE.source, "dgm");
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex++;
      continue;
    }
    const indices = (m as RegExpExecArray & { indices: Array<[number, number] | undefined> })
      .indices;
    const keySpan = indices[1]!;
    const valueSpan = indices[2];
    out.push({
      key: m[1],
      exportPrefix: /^\s*(export\s+)/.exec(m[0])?.[1] ?? "",
      value: (m[2] ?? "").trim(),
      startLine: countNewlines(keySpan[0]),
      endLine: countNewlines(valueSpan ? valueSpan[1] : keySpan[1]),
    });
  }
  return out;
}

/**
 * True if a stored placeholder is a URL carrying credentials — either userinfo
 * (`postgres://user:pw@host`) or a credential-shaped query parameter
 * (`...?password=x`). The query case matters because SECRET_KEY_TOKENS is
 * deliberately incomplete: `DATABASE_URL` does not match it, so a value like
 * `postgres://host/db?password=x` clears both the key gate and the scanner.
 *
 * Deliberately NOT a byte-equality check against the live value: `.env` and
 * `.env.example` legitimately share non-secret defaults such as
 * `APP_ENV=production`, and blanking those is a regression the suite guards.
 */
function hasUrlCredentials(value: string): boolean {
  try {
    const u = new URL(value);
    if (u.username !== "" || u.password !== "") return true;
    for (const name of u.searchParams.keys()) {
      // SECRET_KEY_TOKENS matches underscore-delimited words, right for env
      // var names; query params use `-` and camelCase just as often.
      if (SECRET_KEY_TOKENS.test(name.replace(/-/g, "_"))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function parseExistingExample(
  path: string
): Map<string, { comment?: string; placeholder: string }> {
  const map = new Map<string, { comment?: string; placeholder: string }>();
  if (!existsSync(path)) return map;

  // Read with O_NOFOLLOW and refuse a symlink outright. A committed
  // `.env.example -> .env` would otherwise have its "placeholders" (the
  // victim's real values) read here and copied back into the file we write.
  // Containment is not enough: the in-project `-> .env` case stays inside the
  // project. No reuse is the safe degradation — placeholders regenerate.
  let fd: number;
  try {
    refuseSymlink(path);
    fd = openSync(path, constants.O_RDONLY | O_NOFOLLOW);
  } catch (e: unknown) {
    // ELOOP: a symlink, refused deliberately. Anything else (EACCES, a race
    // after existsSync) also means "no placeholders to reuse" — degrade to
    // regenerating them rather than throwing past the structured error
    // contract every other failure here honours. Logged either way: a
    // committed `.env.example -> .env` is one of the attacks this tool
    // defends against, and blocking it should leave a record.
    // Distinguish the refusal from benign open failures, or a committed
    // `.env.example -> .env` — one of the attacks this tool defends against —
    // is logged identically to an EACCES and gets lost in the noise.
    auditLog("sync_env_example", {
      status: (e as NodeJS.ErrnoException).code === "ELOOP" ? "blocked" : "error",
    });
    return map;
  }
  let content: string;
  try {
    content = readFileSync(fd, "utf-8");
  } catch {
    // open(2) on a directory succeeds with O_RDONLY, so EISDIR lands here
    // rather than above.
    return map;
  } finally {
    closeSync(fd);
  }
  const lines = content.split("\n");
  let pendingComment: string | undefined;

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("#")) {
      pendingComment = trimmed;
      continue;
    }
    // `.env.example` is this tool's own output — single-line `KEY=value`. Use
    // the same tokenizer anyway so `export FOO` keys on `FOO` at lookup.
    const assign = SINGLE_ASSIGN.exec(line);
    if (assign !== null) {
      const key = assign[2];
      const placeholder = line.slice(assign[0].length).trim();
      map.set(key, { comment: pendingComment, placeholder });
      pendingComment = undefined;
    } else {
      pendingComment = undefined;
    }
  }
  return map;
}

/**
 * Bidirectional backstop against the span scan and `parse()` disagreeing.
 * A lost key means the scan over-consumed; the dangerous direction is the
 * other one — if it closes a value earlier than `parse()` does, the
 * continuation lines fall outside `consumed`, reach the comment path, and
 * `sanitize` cannot catch a fragment of a value. `dotenv` is a caret range, so
 * LINE can retune under us with no signal here.
 *
 * Exported because it is unreachable by input today, by construction: the
 * regex is a verbatim copy. Untestable and untested are different things.
 */
export function detectSpanDisagreement(
  assignments: Assignment[],
  envValues: Record<string, string>,
  emitted: Set<string>
): string | null {
  // parse() retains only the last occurrence of a repeated key, so only the
  // last assignment for each key is comparable against it. Checking an earlier
  // one reports a disagreement that does not exist.
  const lastPerKey = new Map<string, Assignment>();
  for (const a of assignments) lastPerKey.set(a.key, a);

  for (const a of lastPerKey.values()) {
    const parsed = envValues[a.key];
    if (parsed === undefined) continue;
    // Compare the lines the span claims against the newlines the parsed value
    // actually has, discounting `\n` escapes that expand within one source
    // line. Testing only `endLine === startLine` would catch a value scanned
    // wholly as one line but miss a span closing *one* line early — and the
    // partial case leaks identically, since the uncovered continuation line
    // reaches the comment path where sanitize matches whole values, never a
    // fragment.
    const escaped = (a.value.match(/\\n/g) ?? []).length;
    const actual = (parsed.match(/\n/g) ?? []).length;
    if (a.endLine - a.startLine >= actual - escaped) continue;
    return (
      `Refusing to write .env.example: the value of ${a.key} spans lines per ` +
      `dotenv but was scanned as one line. The parser and the span scan ` +
      `disagree; .env was not transcribed.`
    );
  }

  const missing = Object.keys(envValues).filter((k) => !emitted.has(k));
  if (missing.length > 0) {
    return (
      `Refusing to write .env.example: ${missing.length} key(s) parsed from ` +
      `.env were not emitted (${missing.slice(0, 3).join(", ")}). A quote in ` +
      `.env is probably unterminated.`
    );
  }
  return null;
}

export async function syncExample(
  args: z.infer<typeof SyncExampleSchema>
): Promise<{ path: string; keys_synced: number } | { error: string }> {
  const pathCheck = validateProjectDir(args.project_dir);
  if (!pathCheck.valid) {
    auditLog("sync_env_example", { status: "blocked" });
    return { error: pathCheck.reason! };
  }

  const envPath = join(args.project_dir, ".env");
  const examplePath = join(args.project_dir, ".env.example");

  if (!existsSync(envPath)) {
    return { path: examplePath, keys_synced: 0 };
  }

  // Read .env with O_NOFOLLOW to close the TOCTOU window between a symlink check
  // and the read. If the open throws ELOOP, the file is a symlink — validate the
  // target stays within the project before re-opening normally.
  let envContent: string;
  let fd: number;
  try {
    refuseSymlink(envPath);
    fd = openSync(envPath, constants.O_RDONLY | O_NOFOLLOW);
  } catch (e: unknown) {
    const err = e as NodeJS.ErrnoException;
    if (err.code !== "ELOOP") {
      // existsSync is true for a directory and O_RDONLY|O_NOFOLLOW succeeds on
      // one, so EISDIR lands on the read below; EACCES lands here. Either way,
      // return the structured error the rest of this function honours instead
      // of rejecting the tool call with a raw message and an absolute path.
      auditLog("sync_env_example", { status: "error" });
      return { error: `Cannot read .env: ${err.code ?? "unknown error"}` };
    }
    // .env is a symlink — block if it resolves outside the project
    const realEnv = realpathSync(envPath);
    const realProject = realpathSync(args.project_dir);
    if (!isWithin(realProject, realEnv)) {
      auditLog("sync_env_example", { status: "blocked" });
      return { error: "Refusing to read .env: symlink points outside project directory" };
    }
    fd = openSync(realEnv, constants.O_RDONLY | O_NOFOLLOW);
  }
  try {
    envContent = readFileSync(fd, "utf-8");
  } catch (e: unknown) {
    auditLog("sync_env_example", { status: "error" });
    return {
      error: `Cannot read .env: ${(e as NodeJS.ErrnoException).code ?? "unknown error"}`,
    };
  } finally {
    closeSync(fd);
  }

  const existing = parseExistingExample(examplePath);

  // dotenv is the authority on what is a key and what is value content. Its
  // multi-line quoted values span lines that have no `KEY=` shape — including
  // lines starting with `#`, which are secret material rather than comments.
  // dotenv normalizes line endings before parsing. Match it, or a CR-only file
  // collapses every assignment onto line 0 in the span scan below.
  envContent = envContent.replace(/\r\n?/gm, "\n");
  const envValues = parse(envContent);
  const validKeys = new Set(Object.keys(envValues));
  const lines = envContent.split("\n");

  // Lines consumed by a value that began earlier: never emitted, never treated
  // as comments.
  const assignments = scanAssignments(envContent);
  const assignmentAt = new Map<number, Assignment>();
  const consumed = new Set<number>();
  for (const a of assignments) {
    assignmentAt.set(a.startLine, a);
    for (let i = a.startLine + 1; i <= a.endLine; i++) consumed.add(i);
  }

  /** The placeholder this tool will write for one assignment. */
  const placeholderFor = (assignment: Assignment): string => {
    const { key, value } = assignment;
    const bareValue = unquote(value);
    const existingEntry = existing.get(key);
    const storedPlaceholder = unquote(existingEntry?.placeholder ?? "");
    const generated = smartPlaceholder(key, bareValue);
    // Excluding this key's own value keeps the documented residual: a
    // legitimately shared default (APP_ENV=production beside
    // NODE_ENV=production) must not be blanked.
    const otherValues = Object.fromEntries(
      Object.entries(envValues).filter(([k, v]) => k !== key && v !== bareValue)
    );

    // Reuse a curated placeholder from an existing .env.example, but NEVER for
    // a key that names a secret. An earlier (buggy) run may have written the
    // real value into the example file, and a stored value for a sensitive key
    // is indistinguishable from a leaked one — so regenerate, routing it back
    // through the deny-first gate.
    const reusable =
      existingEntry !== undefined &&
      !SECRET_KEY_TOKENS.test(key) &&
      // Check the stored placeholder against *every other* live value, not just
      // this key's. A leaked secret sitting under the wrong key — a stored
      // `APP_NAME=<the live DB_PASSWORD>` — cleared every gate: the key regex
      // does not name it, no brand prefix, not a URL, not opaque, and it is
      // unequal to APP_NAME's own value. safeComment already applies exactly
      // this treatment for the same reason; the assignment path had the weaker
      // check. sanitize ends with scanForSecrets, so this subsumes it.
      sanitize(storedPlaceholder, otherValues) === storedPlaceholder &&
      !hasUrlCredentials(storedPlaceholder) &&
      // An opaque stored placeholder is a leaked value even after the live one
      // rotates, so this does not depend on equality.
      !OPAQUE_TOKEN.test(storedPlaceholder) &&
      // Byte-identical to the live value IS that value — regenerate whenever
      // this tool has a substitute of its own that differs, which catches
      // SLACK_WEBHOOK=https://hooks.slack.com/services/... while leaving a
      // curated APP_ENV=production and TZ=America/New_York intact.
      (storedPlaceholder !== bareValue ||
        generated === "" ||
        generated === bareValue);
    return reusable ? existingEntry!.placeholder : generated;
  };

  // Decide every placeholder before emitting anything, so the comment pass
  // below knows which values this file will carry verbatim.
  const placeholders = new Map<number, string>();
  const echoedKeys = new Set<string>();
  for (const a of assignments) {
    if (!validKeys.has(a.key)) continue;
    const placeholder = placeholderFor(a);
    placeholders.set(a.startLine, placeholder);
    // Compare against the value comments are actually scrubbed against, not
    // this occurrence's. parse() keeps only the last assignment for a repeated
    // key, so keying on `a.value` let an echoed `PORT=8080` suppress
    // redaction of a later `PORT=super_secret_value_here` — dropping the live
    // value from commentValues entirely.
    if (unquote(placeholder) === envValues[a.key]) echoedKeys.add(a.key);
  }

  // Redacting a value the file prints verbatim one line above would render
  // `NODE_ENV=production` followed by `# Use [REDACTED:NODE_ENV] credentials`.
  // Ordinary .env files are full of short common-word values, and comment
  // preservation is an advertised feature of a file humans read.
  const commentValues = Object.fromEntries(
    Object.entries(envValues).filter(([k]) => !echoedKeys.has(k))
  );

  /**
   * Redact a comment before preserving it. `sanitize` against the live values
   * catches a comment echoing a secret currently in `.env` — something
   * `scanForSecrets` structurally cannot do, since it only knows a handful of
   * well-known prefixes. A commented-out assignment is additionally routed
   * through `smartPlaceholder`, catching a parked credential by shape rather
   * than by brand.
   */
  const safeComment = (line: string): string => {
    const commented = COMMENTED_ASSIGN.exec(line);
    if (commented !== null) {
      const [, hash, rawKey, separator, rawValue] = commented;
      const key = rawKey.replace(/^export\s+/, "");
      // `# Note: rotate quarterly` and `# TODO: remove` parse as assignments
      // too, and blanking them destroys the documentation this tool advertises
      // preserving. Rewrite only when the key really looks like an env var, and
      // — for the `:` form, which prose uses constantly — only when the key is
      // one we actually know or one the deny-first gate names.
      const known = validKeys.has(key) || SECRET_KEY_TOKENS.test(key);
      if ((ENV_VAR_SHAPED.test(key) || known) && (separator.includes("=") || known)) {
        // Sanitize the whole line, not just the value: rawKey is emitted
        // verbatim, and a screaming-snake-shaped secret used as a commented
        // key would otherwise reach the committed file untouched.
        return sanitize(
          `${hash}${rawKey}${separator}${smartPlaceholder(key, rawValue.trim())}`,
          commentValues
        );
      }
    }
    // sanitize ends with scanForSecrets itself; calling it first would tag a
    // token inside a known value as [REDACTED:detected] instead of naming it.
    return sanitize(line, commentValues);
  };

  const outputLines: string[] = [];
  const emitted = new Set<string>();
  // Tracked separately from `emitted`: these are recorded so
  // detectSpanDisagreement does not read a deliberate drop as a lost key, but
  // they were not written, so they must not inflate keys_synced.
  const droppedFragments = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    if (consumed.has(i)) continue;

    const line = lines[i];
    const assignment = assignmentAt.get(i);

    if (assignment === undefined) {
      const trimmed = line.trim();
      // Preserve blank lines and comments; drop anything else rather than
      // echoing it.
      if (trimmed === "") outputLines.push(line);
      else if (trimmed.startsWith("#")) outputLines.push(safeComment(line));
      continue;
    }

    const { key, exportPrefix } = assignment;
    if (!validKeys.has(key)) continue;
    // An unquoted or unterminated multi-line value leaves dotenv scanning each
    // following line on its own, and a base64 line whose only non-word
    // character is its trailing `=` tokenizes as `KEY=`. That "key" is a
    // fragment of the value, and nothing downstream can catch it: the
    // assignment path does not sanitize, sanitize could not match a fragment
    // anyway, and scanForSecrets deliberately excludes generic base64. Same
    // reasoning safeComment already applies to commented keys.
    if (VALUE_FRAGMENT_KEY.test(key) && (placeholders.get(i) ?? "") === "") {
      droppedFragments.add(key);
      // Record it anyway, or detectSpanDisagreement reads a deliberately
      // dropped key as a lost one and refuses the whole write.
      emitted.add(key);
      continue;
    }

    // Preserve any custom comment from existing .env.example
    const existingEntry = existing.get(key);
    if (existingEntry?.comment && !outputLines.at(-1)?.trim().startsWith("#")) {
      // Redact this too: a `.env.example` from an earlier, leakier run can
      // already hold a parked credential, and it would otherwise be re-emitted
      // verbatim even while the value beside it is regenerated.
      outputLines.push(safeComment(existingEntry.comment));
    }

    // Scan the emitted line. safeComment already does this for commented
    // assignments, for exactly the same reason: the key is written verbatim,
    // and a line whose *key* is itself a token (a mis-paste, or a continuation
    // line of an unquoted multi-line value) would otherwise reach the
    // committed file untouched. Brand-prefix-only, so legitimate placeholders
    // like `https://example.com` are unaffected.
    outputLines.push(
      scanForSecrets(`${exportPrefix}${key}=${placeholders.get(i) ?? ""}`)
    );
    emitted.add(key);
  }

  const disagreement = detectSpanDisagreement(assignments, envValues, emitted);
  if (disagreement !== null) {
    auditLog("sync_env_example", { status: "blocked" });
    return { error: sanitize(disagreement, envValues) };
  }

  // The temp path is predictable, so a committed `.env.example.tmp` symlink
  // would be written *through* — truncating its target — before the rename
  // moved the link aside. O_EXCL|O_NOFOLLOW refuses any pre-existing entry,
  // symlink or not. A leftover .tmp from a crashed run is unlinked first;
  // unlink removes the link itself rather than following it, and the O_EXCL
  // create stays atomic against anything racing to recreate it.
  const tmpPath = join(args.project_dir, ".env.example.tmp");
  const tmpFlags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW;
  let tmpFd: number;
  try {
    tmpFd = openSync(tmpPath, tmpFlags);
  } catch (e: unknown) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") {
      auditLog("sync_env_example", { status: "error" });
      return { error: "Refusing to write .env.example: temp path is not writable" };
    }
    try {
      // unlink removes the entry itself rather than following it; the O_EXCL
      // create then stays atomic against anything racing to recreate it.
      unlinkSync(tmpPath);
      tmpFd = openSync(tmpPath, tmpFlags);
    } catch {
      // A directory at the path, or a re-plant between the two calls. Return
      // the structured error every other failure here returns.
      auditLog("sync_env_example", { status: "blocked" });
      return { error: "Refusing to write .env.example: temp path is not writable" };
    }
  }
  try {
    writeFileSync(tmpFd, outputLines.join("\n") + "\n");
  } catch {
    closeSync(tmpFd);
    unlinkSync(tmpPath);
    auditLog("sync_env_example", { status: "error" });
    return { error: "Refusing to write .env.example: temp file is not writable" };
  }
  closeSync(tmpFd);
  try {
    renameSync(tmpPath, examplePath);
  } catch {
    // A committed `.env.example/` directory needs no race: existsSync passes,
    // parseExistingExample degrades on EISDIR, and the rename then fails with
    // ENOTEMPTY. Unwrapped, that rejects the tool call with an absolute path
    // and leaves .env.example.tmp in the working tree.
    unlinkSync(tmpPath);
    auditLog("sync_env_example", { status: "error" });
    return {
      error: "Refusing to write .env.example: destination is not a regular file",
    };
  }
  const syncedCount = emitted.size - droppedFragments.size;
  auditLog("sync_env_example", { keysAccessedCount: syncedCount, status: "success" });
  return { path: examplePath, keys_synced: syncedCount };
}
