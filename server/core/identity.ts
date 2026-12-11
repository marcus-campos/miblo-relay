// The server's identity key (Ed25519), for trust on first use by the plugin.
//
// `miblo server set <url>` reads the key from GET /.well-known/miblo-relay.json, shows its
// fingerprint to the person and pins it; from then on the plugin asks the server to sign a fresh
// challenge (POST /api/server/identity) before it trusts the server with anything (account link,
// phone registry, relay). A server that cannot sign with the pinned key (a different install, a
// hijacked domain with a valid certificate) is refused until the person accepts the new key with
// the gadget code. The key never leaves the server; only its public half is published.
//
//   GET  /.well-known/miblo-relay.json -> {v: 1, kind: "miblo-relay", origin, key, fingerprint, version, protocol,
//        keys: [{alg: "Ed25519", key}, {alg: "ML-DSA-65", key}], binding: {sig, sig2}}
//   POST /api/server/identity {nonce} -> {sig, sig2}: Ed25519 (sig) and ML-DSA-65 (sig2), each over
//        "miblo-relay-identity-v1|<origin>|<nonce>"
//
// Hybrid (post-quantum) identity: next to the Ed25519 key the server has an ML-DSA-65 key (FIPS
// 204), derived from SERVER_IDENTITY_KEY itself (HKDF-SHA256, info "miblo-relay-identity-mldsa65-v1"):
// no new secret to deploy, and the same key on every start. `binding` ties the two keys to the
// origin: both keys sign "miblo-relay-keys-v1|<origin>|<Ed25519 key>|<ML-DSA-65 key>". A plugin that
// pinned only the Ed25519 key adds the ML-DSA-65 key once it sees a binding whose Ed25519 signature
// verifies under that pin; from then on it requires both signatures. Older plugins read `key` and
// `sig` as before and ignore the rest.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { base64url, base64urlDecode } from "./crypto";

export const IDENTITY_CONTEXT = "miblo-relay-identity-v1";
export const KEYS_CONTEXT = "miblo-relay-keys-v1";
export const PQ_SEED_INFO = "miblo-relay-identity-mldsa65-v1";
export const SERVER_VERSION = "1.0.0";
/** The phone relay protocol version this server speaks (docs/protocol.md). */
export const PROTOCOL_VERSION = 6;

type KeyPair = { privateKey: CryptoKey; publicRaw: Uint8Array<ArrayBuffer> };
const cache = new Map<string, Promise<KeyPair>>();
type PqPair = { secretKey: Uint8Array; publicKey: Uint8Array };
const pqCache = new Map<string, Promise<PqPair>>();

/** The ML-DSA-65 key pair derived from SERVER_IDENTITY_KEY (PKCS#8, base64url). */
export function pqIdentityKey(pkcs8: string): Promise<PqPair> {
  let p = pqCache.get(pkcs8);
  if (!p) {
    p = (async () => {
      const ikm = await crypto.subtle.importKey("raw", base64urlDecode(pkcs8), "HKDF", false, ["deriveBits"]);
      const seed = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(PQ_SEED_INFO) }, ikm, 256),
      );
      try {
        return ml_dsa65.keygen(seed);
      } finally {
        seed.fill(0);
      }
    })();
    pqCache.set(pkcs8, p);
  }
  return p;
}

/** The key pair from SERVER_IDENTITY_KEY (PKCS#8, base64url). */
export function identityKey(pkcs8: string): Promise<KeyPair> {
  let p = cache.get(pkcs8);
  if (!p) {
    p = (async () => {
      const privateKey = await crypto.subtle.importKey("pkcs8", base64urlDecode(pkcs8), { name: "Ed25519" }, true, ["sign"]);
      // The public key is the JWK's x (the raw 32 bytes).
      const jwk = (await crypto.subtle.exportKey("jwk", privateKey)) as JsonWebKey;
      return { privateKey, publicRaw: base64urlDecode(String(jwk.x)) };
    })();
    cache.set(pkcs8, p);
  }
  return p;
}

/** A new identity key (PKCS#8, base64url): what the setup scripts store as SERVER_IDENTITY_KEY. */
export async function newIdentityKey(): Promise<string> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  return base64url(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)));
}

/** The fingerprint people compare: SHA-256 of the raw public key, the first 20 bytes as 5 groups of 8 hex digits. */
export async function fingerprint(publicRaw: Uint8Array<ArrayBuffer>): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", publicRaw));
  const hex = [...d.subarray(0, 20)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return hex.match(/.{8}/g)!.join("-");
}

/** What both identity keys sign to bind themselves to each other and to the origin. */
export const keysBindingText = (origin: string, key: string, key2: string) => `${KEYS_CONTEXT}|${origin}|${key}|${key2}`;

async function signBoth(pkcs8: string, text: string): Promise<{ sig: string; sig2: string }> {
  const { privateKey } = await identityKey(pkcs8);
  const pq = await pqIdentityKey(pkcs8);
  const msg = new TextEncoder().encode(text);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, msg));
  return { sig: base64url(sig), sig2: base64url(ml_dsa65.sign(msg, pq.secretKey)) };
}

export async function identityDocument(pkcs8: string, origin: string) {
  const { publicRaw } = await identityKey(pkcs8);
  const key = base64url(publicRaw);
  const key2 = base64url(new Uint8Array((await pqIdentityKey(pkcs8)).publicKey));
  return {
    v: 1,
    kind: "miblo-relay",
    origin,
    key,
    fingerprint: await fingerprint(publicRaw),
    version: SERVER_VERSION,
    protocol: PROTOCOL_VERSION,
    keys: [
      { alg: "Ed25519", key },
      { alg: "ML-DSA-65", key: key2 },
    ],
    binding: await signBoth(pkcs8, keysBindingText(origin, key, key2)),
  };
}

/** The answer to an identity challenge: Ed25519 (`sig`, as before) and ML-DSA-65 (`sig2`) over the same text. */
export function signIdentity(pkcs8: string, origin: string, nonce: string): Promise<{ sig: string; sig2: string }> {
  return signBoth(pkcs8, `${IDENTITY_CONTEXT}|${origin}|${nonce}`);
}
