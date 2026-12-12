import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { docsPages } from "../scripts/lib/load.ts";
import { tableRows } from "../scripts/lib/md-table.ts";
import { REPO } from "../scripts/lib/paths.ts";

// The guide "Send mail from a deploy" (finding I2 of the review of ruling T11): each mail
// that core sends, each field of MailMessage, the error names, and the tested example.
// Each list comes from the code, so a new mail or a new field fails a row.

const PATH = "docs/guides/mail-transport.mdx";
const CORE = `${REPO}packages/core/src/`;

const page = () => {
  const p = docsPages().find((x) => x.path === PATH);
  if (p === undefined) throw new Error(`${PATH} is not a page`);
  return p.source;
};

/** Each .ts file of core src, as a path from src/. */
function coreFiles(dir = ""): string[] {
  return readdirSync(`${CORE}${dir}`, { withFileTypes: true }).flatMap((e) => {
    const path = `${dir}${e.name}`;
    if (e.isDirectory()) return coreFiles(`${path}/`);
    return e.name.endsWith(".ts") ? [path] : [];
  });
}

/** The fields of MailMessage, read from config.ts of core. */
function messageFields(): string[] {
  const text = readFileSync(`${CORE}config.ts`, "utf8");
  const body = /export interface MailMessage \{([^}]*)\}/.exec(text)?.[1] ?? "";
  return [...body.matchAll(/^\s*(\w+)\??:/gm)].map((m) => m[1] ?? "");
}

/** The kinds of AccountMailInput, read from account-mail.ts of core. */
function accountKinds(): string[] {
  const text = readFileSync(`${CORE}engine/account-mail.ts`, "utf8");
  const type = /export type AccountMailInput =([\s\S]*?);\n\n/.exec(text)?.[1] ?? "";
  return [...type.matchAll(/kind: "(\w+)"/g)].map((m) => m[1] ?? "");
}

describe("the mail transport guide", () => {
  it("names each field of MailMessage", () => {
    const fields = messageFields();
    expect(fields).toEqual(["to", "subject", "text", "html"]);
    const rows = tableRows(page(), "Field") ?? [];
    expect(rows.map((r) => (r[0] ?? "").replaceAll("`", ""))).toEqual(fields);
  });

  it("names each file of core that sends a mail, and no other", () => {
    const senders = coreFiles()
      .filter((f) => /\bmail\.send\(/.test(readFileSync(`${CORE}${f}`, "utf8")))
      .sort();
    expect(senders.length).toBeGreaterThan(5);
    const rows = tableRows(page(), "Mail") ?? [];
    const named = new Set(
      rows.flatMap((r) => [...(r[1] ?? "").matchAll(/`([^`]+\.ts)`/g)].map((m) => m[1])),
    );
    expect([...named].sort()).toEqual(senders);
  });

  it("names each kind of the account mails", () => {
    const kinds = accountKinds();
    expect(kinds).toContain("user_invite");
    const source = page();
    for (const kind of kinds) expect(source, kind).toContain(`\`${kind}\``);
  });

  it("names the error of the scaffold, of the example, and of the timeout", () => {
    const source = page();
    for (const name of ["NoMailTransportError", "MailProviderError", "TimeoutError"])
      expect(source).toContain(`\`${name}\``);
    expect(readFileSync(`${REPO}examples/node/src/app.ts`, "utf8")).toContain(
      'this.name = "NoMailTransportError";',
    );
    const sample = readFileSync(`${REPO}apps/site/samples/start/mail-provider.ts`, "utf8");
    expect(sample).toContain('this.name = "MailProviderError";');
    expect(sample).toContain("AbortSignal.timeout(SEND_TIMEOUT_MS)");
    expect(source).toContain("`AbortSignal.timeout`");
  });

  it("tells what core does on a throw, as the router does it", () => {
    const source = page();
    expect(source).toContain('`500` with the body `{"error":"internal"}`');
    expect(source).toContain("`error.internal`");
    expect(source).toContain("`notice.mail_failed`");
    const router = readFileSync(`${CORE}http/router.ts`, "utf8");
    expect(router).toContain('name: "error.internal"');
    expect(router).toContain('routerError("internal")');
    expect(readFileSync(`${CORE}engine/notices.ts`, "utf8")).toContain(
      'name: "notice.mail_failed"',
    );
  });

  it("shows the tested example by an include", () => {
    const source = page();
    expect(source).toMatch(/^import \w+ from "[./]+samples\/start\/mail-provider\.ts\?raw";$/m);
    expect(source).toMatch(/<Code code=\{\w+\} lang="ts" title="Example: [^"]+" \/>/);
  });
});
