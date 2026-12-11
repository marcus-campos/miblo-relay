// Hybrid (classic + post-quantum) grants on the phone (the same code as miblo.ai: app/src/lib/relay-crypto.ts
// grant v7, app/src/components/phone/account-join.ts; docs/protocol.md "Post-quantum"). Shared vector:
// test/fixtures/plus-pq-vector.json (identical in miblo-platform and the plugin). The migration never
// stops anyone: old computers keep sending v6 and are taken as before, an identity made before gets
// its key on its next pass, and a computer whose post-quantum key changed is never a dead end.
import { describe, expect, it, vi } from "vitest";

const saved: { payload: { v?: number; room: string }; device: string }[] = [];
const idents: unknown[] = [];
// account-join.ts reaches the account through the site's helper; the tests pass their own.
vi.mock("@/components/community/security", () => ({ call: async () => ({ status: 500, data: {} }) }));
vi.mock("@/components/phone/store", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/components/phone/store")>()),
  listPairings: vi.fn(async () => saved.map((s) => ({ room: s.payload.room, acct: { uid: "u1", device: s.device } }))),
  savePairingFromGrant: vi.fn(async (payload: { room: string }, _me: unknown, device: string) => (saved.push({ payload, device }), true)),
  saveIdentity: vi.fn(async (id: unknown) => void idents.push(id)),
}));

import v from "./fixtures/plus-pq-vector.json";
import { fromB64url, kemKeys, kemMacText, kemPhoneId, openGrantV7, phoneMac, importMacKey, verifyGrantSig, verifyGrantSigV7, wrapKemSeed, type SignedGrant, type SignedGrantV7 } from "@/lib/relay-crypto";
import { grantVerdict, makeIdentity, publishKem, syncGrants, type GrantRow } from "@/components/phone/account-join";
import { withHeldKem, type AccountIdentity, type Pin } from "@/components/phone/store";
import { setAppLocked } from "@/components/phone/lock-state";

const G = v.grant as unknown as SignedGrantV7;
const dev = { id: "dev_1", name: "MacBook" };

async function phonePriv(): Promise<CryptoKey> {
  const raw = fromB64url(v.phone.pub);
  const b = (x: Uint8Array) => Buffer.from(x).toString("base64url");
  return crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", d: v.phone.ecdhPrivate, x: b(raw.slice(1, 33)), y: b(raw.slice(33)) }, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}
async function me(over: Partial<AccountIdentity> = {}): Promise<AccountIdentity> {
  return {
    uid: "u1", id: v.phone.id, name: "iPhone", priv: await phonePriv(), pub: v.phone.pub, credId: null, at: 1, registered: true, pins: [], rounds: [], pakes: [],
    kem: v.phone.kem, kemSeed: await wrapKemSeed(fromB64url(v.phone.kemSeed)), ...over,
  };
}
const pin = (over: Partial<Pin> = {}): Pin => ({ cpub: v.computer.cpub, device: dev.id, name: dev.name, at: 1, ...over });
const row = (g: object) => ({ ...g, device: dev, at: "" }) as unknown as GrantRow;

describe("hybrid grants: the shared vector", () => {
  it("id, ML-KEM key, opening and both signatures match the plugin's", async () => {
    expect(await kemPhoneId(v.phone.kem)).toBe(v.phone.id);
    expect(kemKeys(fromB64url(v.phone.kemSeed)).kem).toBe(v.phone.kem);
    const sk = kemKeys(fromB64url(v.phone.kemSeed)).secretKey;
    const p = await openGrantV7(await phonePriv(), sk, { id: v.phone.id, pub: v.phone.pub, kem: v.phone.kem }, G);
    expect(p).toMatchObject({ room: v.payload.room, readToken: v.payload.readToken, key: v.payload.key, macKey: v.payload.macKey, epoch: v.payload.epoch, conf: v.payload.conf });
    expect(await verifyGrantSigV7(v.phone.id, G)).toBe(true);
    expect(await verifyGrantSig(v.phone.id, G as unknown as SignedGrant)).toBe(false);
    for (const k of ["kct", "ct", "cpq", "sig2"] as const) expect(await verifyGrantSigV7(v.phone.id, { ...G, [k]: (G[k][5] === "A" ? "B" : "A") + G[k].slice(1) })).toBe(false);
    await expect(openGrantV7(await phonePriv(), sk, { id: v.ids.random, pub: v.phone.pub, kem: v.phone.kem }, G)).rejects.toThrow();
    expect(kemMacText(v.phone.id, v.phone.kem)).toBe(v.kemMac.text);
    expect(await phoneMac(await importMacKey(fromB64url(v.kemMac.macKey)), v.kemMac.text)).toBe(v.kemMac.mac);
  });
});

describe("hybrid grants: what the phone accepts", () => {
  it("a hybrid pin needs both keys; an old pin takes v7 grants with its P-256 key (pinned again only at the next code)", async () => {
    expect(await grantVerdict(v.phone.id, [pin({ cpq: v.computer.cpq })], [], row(G))).toBe("ok");
    expect(await grantVerdict(v.phone.id, [pin()], [], row(G))).toBe("ok");
    expect(await grantVerdict(v.phone.id, [pin({ cpq: "A".repeat(2603) })], [], row(G))).toBe("pq_changed");
    expect(await grantVerdict(v.phone.id, [], [], row(G))).toBe("bad");
    expect(await grantVerdict(v.phone.id, [pin()], [], row({ ...G, sig2: "A".repeat(4412) }))).toBe("bad");
  });

  it("new phone, new computer: a v7 grant becomes a pairing and the pin stops taking classic grants", async () => {
    saved.length = 0;
    const r = (await syncGrants(await me({ pins: [pin()] }), [row(G)]))!;
    expect(saved.map((s) => s.payload.room)).toEqual([v.payload.room]);
    expect(r.me.pins?.[0]).toMatchObject({ cpub: v.computer.cpub, v7: true });
    expect(r.me.pins?.[0].cpq).toBeUndefined();
    expect(r.pqChanged).toEqual([]);
  });

  it("a computer whose post-quantum key changed is not a dead end: taken with the P-256 pin, said, pinned again at the next code", async () => {
    saved.length = 0;
    const r = (await syncGrants(await me({ pins: [pin({ cpq: "A".repeat(2603), v7: true })] }), [row(G)]))!;
    expect(saved).toHaveLength(1);
    expect(r.pqChanged).toEqual(["MacBook"]);
    expect(r.me.pins?.[0].cpq).toBeUndefined();
  });

  it("new phone, old computer: its v6 grant is taken as before and the phone publishes its key with that computer's MAC key", async () => {
    // A v6 grant the old plugin would seal (signature checked elsewhere): a stand-in verdict.
    const post = vi.fn(async () => ({ status: 200, data: {} }));
    const id = await me();
    // Never while the app is locked (PIN).
    expect(await publishKem(id, "dev_1", v.kemMac.macKey, { csrf: "c", post: post as never, now: 10 })).toBe(id);
    expect(post).not.toHaveBeenCalled();
    setAppLocked(false);
    const out = await publishKem(id, "dev_1", v.kemMac.macKey, { csrf: "c", post: post as never, now: 10 });
    expect(post).toHaveBeenCalledWith(`/api/phones/${v.phone.id}/kem`, { device: "dev_1", kem: v.phone.kem, mac: v.kemMac.mac }, "c", "PUT");
    expect(out.kemSent).toEqual([{ device: "dev_1", at: 10 }]);
    // Not again within the hour.
    await publishKem(out, "dev_1", v.kemMac.macKey, { csrf: "c", post: post as never, now: 20 });
    expect(post).toHaveBeenCalledTimes(1);
    // An old server (404, no such route) is not asked on every pass either: once an hour at most.
    const old = vi.fn(async () => ({ status: 404, data: {} }));
    const tried = await publishKem(id, "dev_2", v.kemMac.macKey, { csrf: "c", post: old as never, now: 10 });
    await publishKem(tried, "dev_2", v.kemMac.macKey, { csrf: "c", post: old as never, now: 20 });
    expect(old).toHaveBeenCalledTimes(1);
    // A network failure is no answer: tried again on the next pass.
    const down = vi.fn(async () => ({ status: 0, data: {} }));
    expect(await publishKem(id, "dev_3", v.kemMac.macKey, { csrf: "c", post: down as never, now: 10 })).toBe(id);
  });

  it("new phone, server without hybrid support: a random id and no key at registration (the computers take it as an old phone)", async () => {
    const made = await makeIdentity("u1", "iPhone", false, [], { kem: false });
    expect(made.identity.kem).toBeUndefined();
    expect(made.identity.id).toMatch(/^[A-Za-z0-9_-]{22}$/);
    const pq = await makeIdentity("u1", "iPhone", false, [], { kem: true });
    expect(pq.identity.id).toBe(await kemPhoneId(pq.identity.kem!));
  });

  it("an identity made before hybrid grants gets its key on its next pass, and a stale copy never drops it", async () => {
    idents.length = 0;
    const old = await me({ kem: undefined, kemSeed: undefined });
    const r = (await syncGrants(old, []))!;
    expect(r.me.kem).toMatch(/^[A-Za-z0-9_-]{1579}$/);
    expect(idents).toHaveLength(1);
    expect(withHeldKem(old, r.me).kem).toBe(r.me.kem);
    expect(withHeldKem({ ...old, kem: "X" }, r.me).kem).toBe(r.me.kem);
  });
});
