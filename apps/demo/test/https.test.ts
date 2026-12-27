import { describe, expect, it } from "vitest";
import { DEMO_LIMITS } from "../src/facts.js";
import { call, fetchSelf, type Jar, nextIp, ORIGIN, SANDBOX_COOKIE } from "./helpers.js";

const HTTP = ORIGIN.replace("https://", "http://");

// A browser refuses a Secure cookie over http. On 2026-12-27 the live demo sent
// an http visit back to http, so the visit went in a loop and spent each
// sandbox of its address.
describe("a request over plain http", () => {
  it("goes to the same page over https and spends no sandbox", async () => {
    const ip = nextIp();
    for (let i = 0; i <= DEMO_LIMITS.sandboxesPerIp; i++) {
      const res = await fetchSelf(`${HTTP}/magic-link?from=${i}`, {
        headers: { "cf-connecting-ip": ip },
        redirect: "manual",
      });
      expect(res.status).toBe(308);
      expect(res.headers.get("location")).toBe(`${ORIGIN}/magic-link?from=${i}`);
      expect(res.headers.getSetCookie()).toEqual([]);
    }
    const jar: Jar = { cookies: new Map(), ip };
    expect((await call(jar, "GET", "/")).status).toBe(303);
    expect(jar.cookies.has(SANDBOX_COOKIE)).toBe(true);
  });

  it("stays on the demo host when the path starts with two slashes", async () => {
    const res = await fetchSelf(`${HTTP}//other.example/x`, {
      headers: { "cf-connecting-ip": nextIp() },
      redirect: "manual",
    });
    expect(res.status).toBe(308);
    expect(new URL(res.headers.get("location") ?? "").origin).toBe(ORIGIN);
  });
});
