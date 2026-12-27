import { ipKey } from "@authtempo/core";
import { DEMO_NETWORK_PREFIX } from "./facts.js";

/**
 * The values that the Worker derives from the secret DEMO_HASH_KEY.
 *
 * The first is the visitor key: a keyed hash of the IP. The demo stores this
 * key and no IP. The reason is point-in-time recovery: Cloudflare can restore
 * a deleted row of a Durable Object for 30 days (SQLite storage API page,
 * read 2026-10-20). The secret is a Worker secret, so no restored store holds
 * it. A person who has the secret and a restored store can still test an IP
 * against a key. So the texts call this a keyed hash and claim no more.
 *
 * The second is the network key: the same for the /48 of an IPv6 address.
 *
 * The third is the check part of a sandbox id. The Worker reads it before
 * any Durable Object call, so an invented cookie costs no such call.
 */

/** The shortest secret that the Worker accepts, in characters. A shorter one is a setup fault. */
const MIN_KEY_LENGTH = 32;
/** 8 random bytes in lower-case hex, then 8 bytes of the HMAC in lower-case hex. */
const ID_RE = /^[0-9a-f]{32}$/;

const encoder = new TextEncoder();
/** The imported key of the last secret, so one isolate imports it once. */
let imported: { secret: string; key: Promise<CryptoKey> } | null = null;

/** True when `secret` can sign. The Worker answers 503 without it, and stores nothing. */
export function isUsableKey(secret: unknown): secret is string {
  return typeof secret === "string" && secret.length >= MIN_KEY_LENGTH;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The first `size` bytes of HMAC-SHA256 in hex. `use` keeps the values of one secret apart. */
async function mac(
  secret: string,
  use: "ip" | "net" | "id",
  text: string,
  size: number,
): Promise<string> {
  if (imported === null || imported.secret !== secret) {
    const algorithm = { name: "HMAC", hash: "SHA-256" };
    const key = crypto.subtle.importKey("raw", encoder.encode(secret), algorithm, false, ["sign"]);
    imported = { secret, key };
  }
  const key = await imported.key;
  const full = await crypto.subtle.sign("HMAC", key, encoder.encode(`${use}:${text}`));
  return hex(new Uint8Array(full).subarray(0, size));
}

/**
 * The visitor key of `ip`: 16 bytes in hex. It hashes ipKey of core, so an
 * IPv6 address counts by its /64. One visitor holds a /64 or more, so a
 * rotated address gives the same key.
 */
export function visitorKey(secret: string, ip: string): Promise<string> {
  return mac(secret, "ip", ipKey(ip), 16);
}

/**
 * The key of the IPv6 /48 of `ip`: 16 bytes in hex, or null for an address
 * with no /64 in its ipKey (IPv4). One host can hold a /48 and take a new /64
 * for each visit, so the gate counts this key too.
 */
export async function networkKey(secret: string, ip: string): Promise<string | null> {
  const key = ipKey(ip);
  if (!key.endsWith("::/64")) return null;
  const net = key.split(":").slice(0, DEMO_NETWORK_PREFIX / 16);
  return mac(secret, "net", `${net.join(":")}::/${DEMO_NETWORK_PREFIX}`, 16);
}

/** A new sandbox id. Without the secret, a guess needs 128 bits. */
export async function newSandboxId(secret: string): Promise<string> {
  const random = hex(crypto.getRandomValues(new Uint8Array(8)));
  return random + (await mac(secret, "id", random, 8));
}

/** True when this Worker made `id`. The compare reads each character, so its time tells nothing. */
export async function isSandboxId(secret: string, id: string): Promise<boolean> {
  if (!ID_RE.test(id)) return false;
  const want = await mac(secret, "id", id.slice(0, 16), 8);
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ id.charCodeAt(16 + i);
  return diff === 0;
}
