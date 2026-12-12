import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { PUBLIC_REGISTRY } from "../src/lib/release-facts.ts";
import { groupVersion, releasedNames } from "../src/lib/released.ts";
import { reportLines, summaryLine } from "../src/lib/report.ts";
import {
  attestationsUrl,
  entry,
  FALLBACK_FILE,
  type FallbackEntry,
  INDEXED_FROM,
  PROVENANCE_PREDICATE,
  provenanceWorkflow,
  purlOf,
  type RegistryGet,
  readVerifyInput,
  tarballUrl,
  UNINDEXED_FILE,
  unindexedFaults,
  type VerifyInput,
  verifyPublished,
  versionUrl,
  WORKFLOW_PATH,
} from "../src/verify-published.ts";
import { copyFixture } from "./support/release-copy.ts";

const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const NAMES = ["@authtempo/cli", "@authtempo/core"];
/** The repository of release/repository.json. */
const REPOSITORY = "https://github.com/BirdTempo/authtempo";
/** The source facts of each run. */
const SOURCE = { repository: REPOSITORY, workflow: WORKFLOW_PATH };
const verify = (input: Omit<VerifyInput, "repository" | "workflow">) =>
  verifyPublished({ ...SOURCE, ...input });

/**
 * The attestations answer of a version, in the form of the registry (zod
 * 4.6.6 and @sveltejs/kit 3.0.1, read 2026-10-30 04:33 UTC): the publish
 * attestation of npm and the SLSA one, each with an in-toto statement as the
 * base64 payload of its DSSE envelope. Fields that the check does not read
 * are left out.
 */
const bundle = (
  name: string,
  version: string,
  workflow: Record<string, unknown> = {
    ref: `refs/tags/v${version}`,
    repository: REPOSITORY,
    path: WORKFLOW_PATH,
  },
) => {
  const envelope = (statement: unknown) => ({
    dsseEnvelope: {
      payloadType: "application/vnd.in-toto+json",
      payload: Buffer.from(JSON.stringify(statement)).toString("base64"),
    },
  });
  const subject = [{ name: purlOf(name, version), digest: { sha512: "0".repeat(128) } }];
  const publish = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1";
  return {
    attestations: [
      {
        predicateType: publish,
        bundle: envelope({ predicateType: publish, subject, predicate: { name, version } }),
      },
      {
        predicateType: PROVENANCE_PREDICATE,
        bundle: envelope({
          _type: "https://in-toto.io/Statement/v1",
          predicateType: PROVENANCE_PREDICATE,
          subject,
          predicate: { buildDefinition: { externalParameters: { workflow } } },
        }),
      },
    ],
  };
};

/**
 * The version document of a name with provenance, in the form of the
 * registry (zod 4.6.6, read 2026-10-30 03:13 UTC). Fields that the check
 * does not read are left out.
 */
const attested = (name: string, version: string) => ({
  name,
  version,
  dist: {
    attestations: {
      url: `https://registry.npmjs.org/-/npm/v1/attestations/${name.replace("/", "%2f")}@${version}`,
      provenance: { predicateType: PROVENANCE_PREDICATE },
    },
  },
});

/** The document of a name with no provenance: dist has no attestations (postgres 3.4.9). */
const bare = (name: string, version: string) => ({ name, version, dist: { fileCount: 3 } });

/** One answer of the fake registry: a JSON body, or the bytes of a tarball. */
type Answer = { status: number; body?: unknown; bytes?: Buffer };

/** A fake registry: each URL gets the answer of `answer`, and each call is recorded. */
function fake(answer: (url: string) => Answer | Error) {
  const urls: string[] = [];
  const get: RegistryGet = async (url, init) => {
    urls.push(url);
    // A tarball is bytes, and each other read is a JSON document.
    expect(init.headers).toEqual({
      accept: url.endsWith(".tgz") ? "application/octet-stream" : "application/json",
    });
    const a = answer(url);
    if (a instanceof Error) throw a;
    const bytes = a.bytes ?? Buffer.alloc(0);
    return {
      status: a.status,
      json: async () => a.body,
      arrayBuffer: async () =>
        bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
    };
  };
  return { urls, get };
}

/** The prefix of an attestations URL of the public registry. */
const ATTESTATIONS = `${PUBLIC_REGISTRY}-/npm/v1/attestations/`;

/** The name and version of a version, attestations, or tarball URL of the public registry, and its kind. */
const specOf = (url: string) => {
  if (url.startsWith(ATTESTATIONS)) {
    const spec = url.slice(ATTESTATIONS.length).replace("%2f", "/");
    const at = spec.lastIndexOf("@");
    return { kind: "attestations", name: spec.slice(0, at), version: spec.slice(at + 1) };
  }
  const tarball = /^(@[^/]+\/[^/]+)\/-\/[^/]+-(\d+\.\d+\.\d+)\.tgz$/.exec(
    url.slice(PUBLIC_REGISTRY.length),
  );
  if (tarball !== null)
    return { kind: "tarball", name: tarball[1] ?? "", version: tarball[2] ?? "" };
  const [scoped = "", version = ""] = url.slice(PUBLIC_REGISTRY.length).split("/");
  return { kind: "version", name: scoped.replace("%2f", "/"), version };
};

/** The text of an agent index with one page, in the form of the format of @authtempo/mcp. */
const INDEX = JSON.stringify({
  header: {
    format: 1,
    commit: "5a02a1e19d6f3b0c7e8a9b1c2d3e4f5a6b7c8d9e",
    builtFrom: "apps/site",
    pages: 1,
    sections: 0,
    versions: ["0.1"],
    terms: {},
    bindings: [],
  },
  pages: [
    {
      path: "/docs/",
      title: "Docs",
      description: "The docs.",
      type: "reference",
      group: "",
      sources: [],
      markdown: "# Docs",
      links: [],
    },
  ],
  sections: [],
});

/** The bytes of a gzip tarball with `files` under package/, made by the system tar. */
function tarball(files: Record<string, string>): Buffer {
  const dir = mkdtempSync(join(tmpdir(), "authtempo-verify-tarball-"));
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(join(dir, "package", path, ".."), { recursive: true });
      writeFileSync(join(dir, "package", path), text);
    }
    execFileSync("tar", ["-czf", join(dir, "t.tgz"), "-C", dir, "package"]);
    return readFileSync(join(dir, "t.tgz"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The packed files of an MCP server with its docs index and its skill pack. */
const MCP_FILES: Record<string, string> = {
  "package.json": JSON.stringify({ name: "@authtempo/mcp", version: "0.1.0" }),
  "dist/agent/index.json": INDEX,
  "dist/agent/skills.json": JSON.stringify([{ name: "check", markdown: "# Check" }]),
  "skills/check/SKILL.md": "# Check",
};
const MCP_TARBALL = tarball(MCP_FILES);
/** The integrity field of npm: sha512, base64. */
const integrityOf = (bytes: Buffer) =>
  `sha512-${createHash("sha512").update(bytes).digest("base64")}`;

/** The version document with the tarball fields of the registry (read 2026-12-12, @authtempo/mcp 0.9.0). */
const withTarball = (name: string, version: string, bytes: Buffer = MCP_TARBALL) => {
  const doc = attested(name, version);
  return {
    ...doc,
    dist: {
      ...doc.dist,
      tarball: tarballUrl(PUBLIC_REGISTRY, name, version),
      integrity: integrityOf(bytes),
    },
  };
};

/** A registry where each name is attested, and the MCP server has the tarball `bytes`. */
const allAttested = (bytes: Buffer = MCP_TARBALL) =>
  fake((url) => {
    const { kind, name, version } = specOf(url);
    if (kind === "tarball") return { status: 200, bytes };
    return {
      status: 200,
      body:
        kind === "attestations"
          ? bundle(name, version)
          : name === "@authtempo/mcp"
            ? withTarball(name, version, bytes)
            : attested(name, version),
    };
  });

/** One entry of the fallback file for `spec`, `<name>@<version>` (ruling 67 of plan 12j, Low 2). */
const FALLBACK = (spec: string): FallbackEntry => ({
  package: spec,
  date: "2026-11-02",
  reason: "npm offered no trusted publisher for a name with no version.",
});
const BOTH = [FALLBACK("@authtempo/cli@0.1.0"), FALLBACK("@authtempo/core@0.1.0")];
const REF = "refs/tags/v0.1.0";

describe("verify-published", () => {
  it("passes when each released name has a provenance attestation", async () => {
    const { urls, get } = allAttested();
    const r = await verify({ names: NAMES, version: "0.1.0", fallback: [], get });
    expect(r.failures).toEqual([]);
    expect(summaryLine(r)).toBe(
      "verify-published: PASS packages=2 attested=2 fallback=0 indexed=0 unindexed=0 failures=0",
    );
    expect(urls).toEqual([
      "https://registry.npmjs.org/@authtempo%2fcli/0.1.0",
      "https://registry.npmjs.org/-/npm/v1/attestations/@authtempo%2fcli@0.1.0",
      "https://registry.npmjs.org/@authtempo%2fcore/0.1.0",
      "https://registry.npmjs.org/-/npm/v1/attestations/@authtempo%2fcore@0.1.0",
    ]);
    expect(versionUrl(PUBLIC_REGISTRY, "zod", "4.6.6")).toBe(
      "https://registry.npmjs.org/zod/4.6.6",
    );
    // The forms of the registry, read 2026-10-30 04:33 UTC.
    expect(attestationsUrl(PUBLIC_REGISTRY, "@sveltejs/kit", "3.0.1")).toBe(
      "https://registry.npmjs.org/-/npm/v1/attestations/@sveltejs%2fkit@3.0.1",
    );
    expect(purlOf("@sveltejs/kit", "3.0.1")).toBe("pkg:npm/%40sveltejs/kit@3.0.1");
    expect(purlOf("zod", "4.6.6")).toBe("pkg:npm/zod@4.6.6");
  });

  it("holds each attestation to the repository, the workflow, and the package (ruling 52)", async () => {
    const run = async (body: (name: string, version: string) => unknown) => {
      const { get } = fake((url) => {
        const { kind, name, version } = specOf(url);
        return {
          status: 200,
          body: kind === "version" ? attested(name, version) : body(name, version),
        };
      });
      return (await verify({ names: ["@authtempo/core"], version: "0.1.0", fallback: [], get }))
        .failures;
    };
    const at = "@authtempo/core@0.1.0";
    // A type-only check passed each of these.
    expect(
      await run((n, v) =>
        bundle(n, v, {
          repository: "https://github.com/other/fork",
          path: WORKFLOW_PATH,
          ref: REF,
        }),
      ),
    ).toEqual([
      `${at}: the provenance names the repository https://github.com/other/fork, not ${REPOSITORY}`,
    ]);
    expect(
      await run((n, v) =>
        bundle(n, v, { repository: REPOSITORY, path: ".github/workflows/ci.yml", ref: REF }),
      ),
    ).toEqual([
      `${at}: the provenance names the workflow .github/workflows/ci.yml, not ${WORKFLOW_PATH}`,
    ]);
    // The release workflow runs on the push of the tag, so another ref fails (ruling 67 of plan 12j, Low 3).
    for (const ref of ["refs/heads/some-branch", "refs/tags/v9.9.9"])
      expect(
        await run((n, v) => bundle(n, v, { repository: REPOSITORY, path: WORKFLOW_PATH, ref })),
      ).toEqual([`${at}: the provenance names the ref ${ref}, not ${REF}`]);
    expect(
      await run((n, v) => bundle(n, v, { repository: REPOSITORY, path: WORKFLOW_PATH })),
    ).toEqual([`${at}: the statement names no workflow ref`]);
    expect(await run((_n, v) => bundle("@authtempo/client", v))).toEqual([
      `${at}: the statement names pkg:npm/%40authtempo/client@0.1.0, not pkg:npm/%40authtempo/core@0.1.0`,
    ]);
    expect(await run(() => ({ attestations: [] }))).toEqual([
      `${at}: the attestations answer holds 0 provenance attestations, not 1`,
    ]);
    expect(await run((n, v) => bundle(n, v, {}))).toEqual([
      `${at}: the statement names no workflow repository and path`,
    ]);
    expect(provenanceWorkflow(null, "x")).toBe("the attestations answer has no attestations list");
    expect(
      provenanceWorkflow(
        {
          attestations: [
            { predicateType: PROVENANCE_PREDICATE, bundle: { dsseEnvelope: { payload: "e30" } } },
          ],
        },
        "x",
      ),
    ).toBe("the statement has the predicate undefined");
  });

  it("reads the attestations only at the url of the registry, and fails no answer there", async () => {
    const moved = fake((url) => {
      const { kind, name, version } = specOf(url);
      if (kind !== "version") return { status: 200, body: bundle(name, version) };
      const doc = attested(name, version);
      doc.dist.attestations.url = "https://attestations.example/core";
      return { status: 200, body: doc };
    });
    expect(
      (await verify({ names: ["@authtempo/core"], version: "0.1.0", fallback: [], get: moved.get }))
        .failures,
    ).toEqual([
      "@authtempo/core@0.1.0: the attestations url is https://attestations.example/core, not https://registry.npmjs.org/-/npm/v1/attestations/@authtempo%2fcore@0.1.0",
    ]);
    expect(moved.urls).toHaveLength(1);
    const down = fake((url) => {
      const { kind, name, version } = specOf(url);
      if (kind === "version") return { status: 200, body: attested(name, version) };
      return name === "@authtempo/cli" ? { status: 500 } : new Error("socket hang up");
    });
    expect(
      (await verify({ names: NAMES, version: "0.1.0", fallback: [], get: down.get })).failures,
    ).toEqual([
      "@authtempo/cli@0.1.0: the registry answered status 500 for the attestations",
      "@authtempo/core@0.1.0: no answer from the registry for the attestations is not a pass: socket hang up",
    ]);
  });

  it("fails a name with no attestation, or with another predicate", async () => {
    const { get } = fake((url) => {
      const { name, version } = specOf(url);
      if (name === "@authtempo/cli") return { status: 200, body: bare(name, version) };
      const doc = attested(name, version);
      doc.dist.attestations.provenance.predicateType = "https://slsa.dev/provenance/v0.2";
      return { status: 200, body: doc };
    });
    const r = await verify({ names: NAMES, version: "0.1.0", fallback: [], get });
    expect(r.failures).toEqual([
      "@authtempo/cli@0.1.0: the registry holds no provenance attestation",
      "@authtempo/core@0.1.0: the provenance predicate is https://slsa.dev/provenance/v0.2, not https://slsa.dev/provenance/v1",
    ]);
    expect(summaryLine(r)).toBe(
      "verify-published: FAIL packages=2 attested=0 fallback=0 indexed=0 unindexed=0 failures=2",
    );
  });

  it("fails a missing version, a bad status, a document of another version, and no answer", async () => {
    const { get } = fake((url) => {
      const { name } = specOf(url);
      if (name === "@authtempo/a") return { status: 404, body: "Not Found" };
      if (name === "@authtempo/b") return { status: 503 };
      if (name === "@authtempo/c") return { status: 200, body: attested(name, "0.0.9") };
      return new Error("connect ECONNREFUSED");
    });
    const r = await verify({
      names: ["@authtempo/a", "@authtempo/b", "@authtempo/c", "@authtempo/d"],
      version: "0.1.0",
      fallback: [],
      get,
    });
    expect(r.failures).toEqual([
      "@authtempo/a@0.1.0: the registry has no such version",
      "@authtempo/b@0.1.0: the registry answered status 503",
      "@authtempo/c@0.1.0: the registry answered the document of @authtempo/c@0.0.9",
      "@authtempo/d@0.1.0: no answer from the registry is not a pass: connect ECONNREFUSED",
    ]);
  });

  it("fails a read that takes longer than the limit", async () => {
    const get: RegistryGet = (_url, init) =>
      new Promise((_resolve, reject) =>
        init.signal.addEventListener("abort", () => reject(new Error("aborted"))),
      );
    const r = await verify({
      names: ["@authtempo/core"],
      version: "0.1.0",
      fallback: [],
      get,
      timeoutMs: 20,
    });
    expect(r.failures).toEqual([
      "@authtempo/core@0.1.0: no answer from the registry is not a pass: no answer in 20 ms",
    ]);
  });

  it("passes a missing attestation only for a package version of the fallback file", async () => {
    const { get } = fake((url) => {
      const { name, version } = specOf(url);
      return { status: 200, body: bare(name, version) };
    });
    const listed = await verify({
      names: NAMES,
      version: "0.1.0",
      fallback: BOTH,
      get,
    });
    expect(summaryLine(listed)).toBe(
      "verify-published: PASS packages=2 attested=0 fallback=2 indexed=0 unindexed=0 failures=0",
    );
    expect(listed.notes).toEqual(
      NAMES.map(
        (n) =>
          `${FALLBACK_FILE} lists ${n}@0.1.0 (2026-11-02: npm offered no trusted publisher for a name with no version.), so a missing attestation of it passes`,
      ),
    );
    // One entry passes its own package only, never each package of its version (ruling 67 of plan 12j, Low 2).
    const one = await verify({
      names: NAMES,
      version: "0.1.0",
      fallback: [FALLBACK("@authtempo/core@0.1.0")],
      get,
    });
    expect(one.failures).toEqual([
      "@authtempo/cli@0.1.0: the registry holds no provenance attestation",
    ]);
    const other = await verify({
      names: NAMES,
      version: "0.2.0",
      fallback: BOTH,
      get,
    });
    expect(other.failures).toEqual([
      "@authtempo/cli@0.2.0: the registry holds no provenance attestation",
      "@authtempo/core@0.2.0: the registry holds no provenance attestation",
    ]);
    // Only no attestation at all is a fallback; another predicate fails at a listed version too (review N3).
    const v02 = fake((url) => {
      const { name, version } = specOf(url);
      const doc = attested(name, version);
      doc.dist.attestations.provenance.predicateType = "https://slsa.dev/provenance/v0.2";
      return { status: 200, body: doc };
    });
    expect(
      (
        await verify({
          names: ["@authtempo/core"],
          version: "0.1.0",
          fallback: BOTH,
          get: v02.get,
        })
      ).failures,
    ).toEqual([
      "@authtempo/core@0.1.0: the provenance predicate is https://slsa.dev/provenance/v0.2, not https://slsa.dev/provenance/v1",
    ]);
    // An attestation with no provenance predicate is no fallback either (ruling 61 of plan 12j, B).
    for (const attestations of [{ url: "u" }, { url: "u", provenance: {} }]) {
      const partial = fake((url) => {
        const { name, version } = specOf(url);
        return { status: 200, body: { name, version, dist: { attestations } } };
      });
      expect(
        (
          await verify({
            names: ["@authtempo/core"],
            version: "0.1.0",
            fallback: BOTH,
            get: partial.get,
          })
        ).failures,
      ).toEqual([
        "@authtempo/core@0.1.0: the registry holds an attestation with no provenance predicate",
      ]);
    }
  });

  it("fails a fallback entry with no real date, no reason, a bad version, or a version twice", async () => {
    const { urls, get } = allAttested();
    const r = await verify({
      names: NAMES,
      version: "0.1.0",
      fallback: [
        FALLBACK("@authtempo/core@0.1.0"),
        { ...FALLBACK("@authtempo/core@0.1.0"), date: "2026-02-30", reason: " " },
        FALLBACK("0.2.0"),
        FALLBACK("@authtempo/core@v0.2.0"),
      ],
      get,
    });
    expect(r.failures).toEqual([
      `${FALLBACK_FILE} entry 2: the package @authtempo/core@0.1.0 is listed twice`,
      `${FALLBACK_FILE} entry 2: the date 2026-02-30 is not a real YYYY-MM-DD`,
      `${FALLBACK_FILE} entry 2: it has no reason`,
      `${FALLBACK_FILE} entry 3: the package 0.2.0 is not <name>@<major>.<minor>.<patch>`,
      `${FALLBACK_FILE} entry 4: the package @authtempo/core@v0.2.0 is not <name>@<major>.<minor>.<patch>`,
    ]);
    // A bad file stops the run before any read.
    expect(urls).toEqual([]);
  });

  it("fails the version 0.0.0, a version of another form, and no name", async () => {
    const { urls, get } = allAttested();
    const zero = await verify({ names: NAMES, version: "0.0.0", fallback: [], get });
    expect(zero.failures).toEqual(["the group version is 0.0.0, so no release exists to verify"]);
    const pre = await verify({ names: NAMES, version: "0.1.0-next.1", fallback: [], get });
    expect(pre.failures).toEqual(["the version 0.1.0-next.1 is not <major>.<minor>.<patch>"]);
    expect(urls).toEqual([]);
    const none = await verify({ names: [], version: "0.1.0", fallback: [], get });
    expect(none.failures).toEqual(["read 0 packages"]);
  });

  // Task 8 of the agent docs plan: the published tarballs of 0.1.0 to 0.9.0
  // held no docs index, so the local MCP server from npm stopped at its start.
  it("reads the docs index in the published tarball of the MCP server", async () => {
    const MCP = ["@authtempo/mcp"];
    const at = "@authtempo/mcp@0.1.0";
    const good = allAttested();
    const r = await verify({ names: MCP, version: "0.1.0", fallback: [], get: good.get });
    expect(reportLines(r)).toEqual([
      "verify-published: PASS packages=1 attested=1 fallback=0 indexed=1 unindexed=0 failures=0",
    ]);
    // The form of the registry, read 2026-12-12: the version document of @authtempo/mcp 0.9.0.
    expect(tarballUrl(PUBLIC_REGISTRY, "@authtempo/mcp", "0.9.0")).toBe(
      "https://registry.npmjs.org/@authtempo/mcp/-/mcp-0.9.0.tgz",
    );
    expect(good.urls).toEqual([
      versionUrl(PUBLIC_REGISTRY, MCP[0] ?? "", "0.1.0"),
      tarballUrl(PUBLIC_REGISTRY, MCP[0] ?? "", "0.1.0"),
      attestationsUrl(PUBLIC_REGISTRY, MCP[0] ?? "", "0.1.0"),
    ]);

    // The tarball of 0.9.0: no dist/agent folder.
    const { "dist/agent/index.json": _i, "dist/agent/skills.json": _s, ...bare } = MCP_FILES;
    const missing = await verify({
      names: MCP,
      version: "0.1.0",
      fallback: [],
      get: allAttested(tarball(bare)).get,
    });
    expect(reportLines(missing)).toEqual([
      "verify-published: FAIL packages=1 attested=1 fallback=0 indexed=0 unindexed=0 failures=2",
      `  ${at}: the tarball lacks dist/agent/index.json, so the local MCP server from npm cannot start`,
      `  ${at}: the tarball lacks dist/agent/skills.json, the skill pack of the docs index`,
    ]);
    const empty = JSON.parse(INDEX) as { header: { pages: number }; pages: unknown[] };
    empty.header.pages = 0;
    empty.pages = [];
    const noPage = await verify({
      names: MCP,
      version: "0.1.0",
      fallback: [],
      get: allAttested(tarball({ ...MCP_FILES, "dist/agent/index.json": JSON.stringify(empty) }))
        .get,
    });
    expect(noPage.failures).toHaveLength(1);
    expect(noPage.failures[0]).toMatch(
      /^@authtempo\/mcp@0\.1\.0: dist\/agent\/index\.json: the agent index is not valid: pages: /,
    );

    // The bytes must be the ones that the document names, and come from the registry.
    const swapped = fake((url) => {
      const { kind, name, version } = specOf(url);
      if (kind === "tarball") return { status: 200, bytes: tarball(bare) };
      return {
        status: 200,
        body: kind === "version" ? withTarball(name, version) : bundle(name, version),
      };
    });
    expect(
      (await verify({ names: MCP, version: "0.1.0", fallback: [], get: swapped.get })).failures,
    ).toEqual([`${at}: the tarball bytes differ from the integrity of the version document`]);
    const moved = fake((url) => {
      const { kind, name, version } = specOf(url);
      if (kind !== "version") return { status: 200, body: bundle(name, version) };
      const doc = withTarball(name, version);
      doc.dist.tarball = "https://tarballs.example/mcp-0.1.0.tgz";
      return { status: 200, body: doc };
    });
    expect(
      (await verify({ names: MCP, version: "0.1.0", fallback: [], get: moved.get })).failures,
    ).toEqual([
      `${at}: the tarball url is https://tarballs.example/mcp-0.1.0.tgz, not https://registry.npmjs.org/@authtempo/mcp/-/mcp-0.1.0.tgz`,
    ]);
    expect(moved.urls).not.toContain("https://tarballs.example/mcp-0.1.0.tgz");
    const gone = fake((url) => {
      const { kind, name, version } = specOf(url);
      if (kind === "tarball") return { status: 404 };
      return {
        status: 200,
        body: kind === "version" ? withTarball(name, version) : bundle(name, version),
      };
    });
    expect(
      (await verify({ names: MCP, version: "0.1.0", fallback: [], get: gone.get })).failures,
    ).toEqual([`${at}: the registry answered status 404 for the tarball`]);
  });

  // Fix round 1 of task 8, I1: the published versions with no index are a
  // record of a known fault. A listed version passes with a note and a count.
  // An unlisted version keeps the rule, so a patch of an old line with no
  // index fails until it has its own row.
  it("passes a listed version with no index, with a note, and fails a wrong row", async () => {
    const MCP = ["@authtempo/mcp"];
    const { "dist/agent/index.json": _i, "dist/agent/skills.json": _s, ...bare } = MCP_FILES;
    const row = (spec: string): FallbackEntry => ({
      package: spec,
      date: "2026-12-11",
      reason: "Published before the release build ran the index task.",
    });
    const run = (unindexed: FallbackEntry[], bytes: Buffer, version = "0.1.0") =>
      verify({ names: MCP, version, fallback: [], unindexed, get: allAttested(bytes).get });

    const listed = await run([row("@authtempo/mcp@0.1.0")], tarball(bare));
    expect(reportLines(listed)).toEqual([
      "verify-published: PASS packages=1 attested=1 fallback=0 indexed=0 unindexed=1 failures=0",
      `  note: ${UNINDEXED_FILE} lists @authtempo/mcp@0.1.0 (2026-12-11: Published before the release build ran the index task.), so its missing docs index passes`,
    ]);
    // A row of another version passes nothing.
    const other = await run([row("@authtempo/mcp@0.0.9")], tarball(bare));
    expect(other.failures).toEqual([
      "@authtempo/mcp@0.1.0: the tarball lacks dist/agent/index.json, so the local MCP server from npm cannot start",
      "@authtempo/mcp@0.1.0: the tarball lacks dist/agent/skills.json, the skill pack of the docs index",
    ]);
    // A listed version whose tarball holds the index has a wrong row.
    const wrong = await run([row("@authtempo/mcp@0.1.0")], MCP_TARBALL);
    expect(wrong.failures).toEqual([
      `@authtempo/mcp@0.1.0: ${UNINDEXED_FILE} lists it, and its tarball holds the docs index; remove the row`,
    ]);
  });

  it("fails a row of the record at or above the first release with the index", () => {
    const row = (spec: string, date = "2026-12-11", reason = "No index.") => ({
      package: spec,
      date,
      reason,
    });
    // Ruling Q6 of the final review: 0.10.0 is the first release that holds
    // the index. A patch of an older line, such as 0.9.1 from release/0.9,
    // ports the fix or gets a row with its reason (runbook step 11).
    expect(INDEXED_FROM).toBe("0.10.0");
    expect(
      unindexedFaults([
        row("@authtempo/mcp@0.9.0"),
        row("@authtempo/mcp@0.8.4"),
        row("@authtempo/mcp@0.9.1"),
        row("@authtempo/mcp@0.9.12"),
      ]),
    ).toEqual([]);
    expect(
      unindexedFaults([
        row("@authtempo/mcp@0.10.0"),
        row("@authtempo/mcp@1.0.0"),
        row("@authtempo/core@0.9.0"),
        row("@authtempo/mcp@0.9.0", "2026-02-30", " "),
        row("@authtempo/mcp@0.9.0"),
      ]),
    ).toEqual([
      `${UNINDEXED_FILE} entry 1: the version 0.10.0 is at or above 0.10.0, the first release that holds the index`,
      `${UNINDEXED_FILE} entry 2: the version 1.0.0 is at or above 0.10.0, the first release that holds the index`,
      `${UNINDEXED_FILE} entry 3: the package @authtempo/core@0.9.0 is not @authtempo/mcp`,
      `${UNINDEXED_FILE} entry 4: the date 2026-02-30 is not a real YYYY-MM-DD`,
      `${UNINDEXED_FILE} entry 4: it has no reason`,
      `${UNINDEXED_FILE} entry 5: the package @authtempo/mcp@0.9.0 is listed twice`,
    ]);
  });

  it("holds the real record to the 15 versions of npm with no index (read 2026-12-12)", () => {
    const rows = JSON.parse(
      readFileSync(new URL(`../../../${UNINDEXED_FILE}`, import.meta.url), "utf8"),
    ) as FallbackEntry[];
    expect(unindexedFaults(rows)).toEqual([]);
    // `npm view @authtempo/mcp versions --json`, without 0.0.0-stage, which is no release.
    expect(rows.map((r) => r.package.slice("@authtempo/mcp@".length))).toEqual([
      "0.1.0",
      "0.1.1",
      "0.1.4",
      "0.2.0",
      "0.2.3",
      "0.3.0",
      "0.3.1",
      "0.4.0",
      "0.4.1",
      "0.4.2",
      "0.5.0",
      "0.6.0",
      "0.7.0",
      "0.8.0",
      "0.9.0",
    ]);
  });

  it("notes a registry other than the public one", async () => {
    const { get } = fake((url) => {
      const [scoped = "", version = ""] = url.slice("http://127.0.0.1:9/".length).split("/");
      return { status: 200, body: attested(scoped.replace("%2f", "/"), version) };
    });
    // The check notes the other registry; each document there names the url of the public one, so it fails too.
    const r = await verify({
      names: NAMES,
      version: "0.1.0",
      fallback: [],
      get,
      registry: "http://127.0.0.1:9/",
    });
    expect(r.notes).toEqual([
      `the registry is http://127.0.0.1:9/, not ${PUBLIC_REGISTRY}: this run did not read npm`,
    ]);
  });
});

describe("the entry of verify-published", () => {
  it("reads every released name from releasedNames, and the group version", () => {
    const input = readVerifyInput(ROOT, undefined);
    expect(input.names).toEqual(releasedNames(ROOT));
    // The source of each attestation: release/repository.json and the release workflow.
    const repository = JSON.parse(
      readFileSync(new URL("../../../release/repository.json", import.meta.url), "utf8"),
    ) as { url: string };
    expect(input.repository).toBe(repository.url);
    expect(input.workflow).toBe(".github/workflows/release.yml");
    expect(input.names).toHaveLength(27);
    // The group version of the tree, from the manifests (ruling 65 of plan 12j, C1).
    expect(input.version).toBe(groupVersion(ROOT));
    expect(input.fallback).toEqual(
      JSON.parse(readFileSync(new URL(`../../../${FALLBACK_FILE}`, import.meta.url), "utf8")),
    );
    expect(input.unindexed).toEqual(
      JSON.parse(readFileSync(new URL(`../../../${UNINDEXED_FILE}`, import.meta.url), "utf8")),
    );
    expect(readVerifyInput(ROOT, "0.1.0").version).toBe("0.1.0");
  });

  it("asks the registry for each released name at the given version", async () => {
    const { urls, get } = allAttested();
    // The fallback list is empty here on purpose. The live release/fallback-published.json changes with
    // each hand publish, and a listed name that is attested adds a note line. This test is about the
    // names and the urls, so it must not depend on the live file. The notes have their own tests.
    // The record of the versions with no index lists 0.1.0, so it is empty here for the same reason.
    const report = await verifyPublished({
      ...readVerifyInput(ROOT, "0.1.0"),
      fallback: [],
      unindexed: [],
      get,
    });
    expect(reportLines(report)).toEqual([
      "verify-published: PASS packages=27 attested=27 fallback=0 indexed=1 unindexed=0 failures=0",
    ]);
    expect(report.failures).toEqual([]);
    // The MCP server is the one released name whose tarball the check reads.
    expect(urls).toEqual(
      releasedNames(ROOT).flatMap((name) => [
        versionUrl(PUBLIC_REGISTRY, name, "0.1.0"),
        ...(name === "@authtempo/mcp" ? [tarballUrl(PUBLIC_REGISTRY, name, "0.1.0")] : []),
        attestationsUrl(PUBLIC_REGISTRY, name, "0.1.0"),
      ]),
    );
  });

  it("fails at the group version 0.0.0 of a tree with no release, with no read", async () => {
    // A fixture tree at 0.0.0, so the probe holds at each version of the tree (ruling 65 of plan 12j, C1).
    const dir = copyFixture((d) => {
      writeFileSync(join(d, FALLBACK_FILE), "[]\n");
      writeFileSync(join(d, UNINDEXED_FILE), "[]\n");
    });
    try {
      const { urls, get } = allAttested();
      const { lines, code } = await entry(dir, undefined, get);
      expect(lines).toEqual([
        "verify-published: FAIL packages=2 attested=0 fallback=0 indexed=0 unindexed=0 failures=1",
        "  the group version is 0.0.0, so no release exists to verify",
      ]);
      expect(code).toBe(1);
      expect(urls).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
