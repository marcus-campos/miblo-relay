// The hybrid server identity (server/core/identity.ts): the ML-DSA-65 key is derived from
// SERVER_IDENTITY_KEY (no new secret), the same on every start, different per installation, and
// both keys sign the binding and every challenge.
import { describe, expect, it } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64url, base64urlDecode } from "../server/core/crypto";
import { identityDocument, keysBindingText, newIdentityKey, pqIdentityKey, signIdentity } from "../server/core/identity";

const ORIGIN = "https://relay.example.com";

describe("hybrid server identity", () => {
  it("derives a stable ML-DSA-65 key from the Ed25519 secret, one per installation", async () => {
    const a = await newIdentityKey();
    const b = await newIdentityKey();
    const ka = base64url(new Uint8Array((await pqIdentityKey(a)).publicKey));
    // A fresh derivation (no cache: a copy of the same secret string) gives the same key.
    const again = base64url(new Uint8Array((await pqIdentityKey(` ${a}`.trim())).publicKey));
    expect(again).toBe(ka);
    expect(base64url(new Uint8Array((await pqIdentityKey(b)).publicKey))).not.toBe(ka);
    expect(ka.length).toBe(2603);
  });

  it("binds both keys to the origin and signs challenges with both", async () => {
    const k = await newIdentityKey();
    const doc = await identityDocument(k, ORIGIN);
    expect(doc.keys[0]).toEqual({ alg: "Ed25519", key: doc.key });
    const key2 = base64urlDecode(doc.keys[1].key);
    const text = new TextEncoder().encode(keysBindingText(ORIGIN, doc.key, doc.keys[1].key));
    expect(ml_dsa65.verify(base64urlDecode(doc.binding.sig2), text, key2)).toBe(true);
    expect(ml_dsa65.verify(base64urlDecode(doc.binding.sig2), new TextEncoder().encode(keysBindingText("https://other.example", doc.key, doc.keys[1].key)), key2)).toBe(false);
    const { sig, sig2 } = await signIdentity(k, ORIGIN, "n".repeat(32));
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(ml_dsa65.verify(base64urlDecode(sig2), new TextEncoder().encode(`miblo-relay-identity-v1|${ORIGIN}|${"n".repeat(32)}`), key2)).toBe(true);
  });
});
