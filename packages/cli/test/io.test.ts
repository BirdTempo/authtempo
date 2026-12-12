// The three Io members of plan 11c2 on the real io: the random source, the
// new private file, and the runtime. Also the private write of the import
// bundle and the report file. Each test runs in its own temporary folder.
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { nodeIo } from "../src/io.js";

const dir = mkdtempSync(join(tmpdir(), "authtempo-io-"));
afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("nodeIo (plan 11c2)", () => {
  const io = nodeIo();

  it("draws the asked count of random bytes, and two draws differ", () => {
    const a = io.randomBytes(32);
    const b = io.randomBytes(32);
    expect(a).toBeInstanceOf(Uint8Array);
    expect(a.length).toBe(32);
    expect(b.length).toBe(32);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(io.randomBytes(7).length).toBe(7);
  });

  it("writes a new private file with mode 0600, and refuses a path that exists and a link to a missing file", () => {
    const p = join(dir, "new.txt");
    io.writeNewPrivate(p, "first\n");
    expect(readFileSync(p, "utf8")).toBe("first\n");
    expect(statSync(p).mode & 0o777).toBe(0o600);
    // A path that exists keeps its text.
    expect(() => io.writeNewPrivate(p, "second\n")).toThrow();
    expect(readFileSync(p, "utf8")).toBe("first\n");
    // A link to a missing file makes no file at the link's target.
    const link = join(dir, "link");
    symlinkSync(join(dir, "missing"), link);
    expect(() => io.writeNewPrivate(link, "x")).toThrow();
    expect(existsSync(join(dir, "missing"))).toBe(false);
    // No folder is made on the way: a path under a missing folder throws.
    expect(() => io.writeNewPrivate(join(dir, "no-such", "file.txt"), "x")).toThrow();
    expect(existsSync(join(dir, "no-such"))).toBe(false);
  });

  it("writes a private file with mode 0600, also over a file with a wider mode", () => {
    // `authtempo import` writes the D1 bundle and the report file with this member.
    const p = join(dir, "bundle.json");
    writeFileSync(p, "old", { mode: 0o644 });
    io.writePrivate(p, "secret");
    expect(statSync(p).mode & 0o777).toBe(0o600);
    expect(readFileSync(p, "utf8")).toBe("secret");
    io.writePrivate(join(dir, "fresh.json"), "x");
    expect(statSync(join(dir, "fresh.json")).mode & 0o777).toBe(0o600);
  });

  it("puts an env file back as it was when the check after the rename throws (ruling T9)", async () => {
    const replace = io.replaceLocked;
    if (replace === undefined) throw new Error("nodeIo has replaceLocked");
    const fail = async () => {
      throw new Error("git sees a change");
    };
    // A file that existed: its old bytes come back.
    const p = join(dir, "old.env");
    writeFileSync(p, "AUTH_SECRET=\nA=1\n");
    await expect(
      replace(p, `${p}.tmp`, async () => "AUTH_SECRET=new\nA=1\n", fail),
    ).rejects.toThrow("git sees a change");
    expect(readFileSync(p, "utf8")).toBe("AUTH_SECRET=\nA=1\n");
    expect(existsSync(`${p}.tmp`)).toBe(false);
    // A new file: it goes.
    const q = join(dir, "new.env");
    await expect(replace(q, `${q}.tmp`, async () => "AUTH_SECRET=new\n", fail)).rejects.toThrow(
      "git sees a change",
    );
    expect(existsSync(q)).toBe(false);
    expect(existsSync(`${q}.tmp`)).toBe(false);
    // A check that passes keeps the new text, with mode 0600.
    await replace(
      q,
      `${q}.tmp`,
      async () => "AUTH_SECRET=new\n",
      async () => {},
    );
    expect(readFileSync(q, "utf8")).toBe("AUTH_SECRET=new\n");
    expect(statSync(q).mode & 0o777).toBe(0o600);
  });

  it("reports the runtime of the process", () => {
    expect(io.runtime).toEqual({
      node: process.version,
      platform: process.platform,
      arch: process.arch,
    });
  });
});
