import type { MailMessage } from "@authtempo/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { providerMail } from "./mail-provider.ts";

// The example of the D1 tutorials (start/workers-d1.mdx, start/mcp-server.mdx): the send of a
// deploy, one POST to the HTTP API of a mail provider. No request leaves the test.

const message: MailMessage = {
  to: "you@example.com",
  subject: "Sign in",
  text: "Open this link to sign in.",
};

afterEach(() => vi.unstubAllGlobals());

describe("providerMail", () => {
  it("sends one POST with the key from the env and the three fields of the mail", async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 202 }));
    vi.stubGlobal("fetch", fetch);
    await providerMail("https://mail.example.test/send", "key-1").send(message);
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://mail.example.test/send");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer key-1");
    expect(JSON.parse(String(init.body))).toEqual(message);
  });

  it("throws MailProviderError on an answer that is not ok, so core logs the name", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(null, { status: 401 })),
    );
    const sent = providerMail("https://mail.example.test/send", "key-1").send(message);
    await expect(sent).rejects.toMatchObject({ name: "MailProviderError" });
    await expect(sent).rejects.toThrow("the mail provider answered 401");
  });
});
