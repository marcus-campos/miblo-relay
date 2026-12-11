-- Hybrid (classic + post-quantum) grants (docs/protocol.md "Post-quantum"). Additive only: old
-- computers and phones never read these columns. Same columns as miblo.ai's 0094_phone_pq.
-- account_phones.kem: the phone's ML-KEM-768 encapsulation key (1184 bytes, base64url). A phone
-- that made its identity with one has an id derived from it; one admitted before publishes it
-- later (PUT /api/phones/<id>/kem), with an HMAC under its MAC key per computer (kem_mac below).
-- Set once: never replaced.
ALTER TABLE account_phones ADD COLUMN kem TEXT;
-- phone_grants: v (6 or 7), and for v7 the ML-KEM ciphertext (kct), the computer's ML-DSA-65 public
-- key (cpq) and its signature (sig2). A v7 grant replaces the v6 row of the same computer and
-- phone (one row each), so the server keeps no classic-only copy once the phone is hybrid.
-- kem_mac: the phone's HMAC over its kem for that computer (only the computer can check it).
ALTER TABLE phone_grants ADD COLUMN v INTEGER;
ALTER TABLE phone_grants ADD COLUMN kct TEXT;
ALTER TABLE phone_grants ADD COLUMN cpq TEXT;
ALTER TABLE phone_grants ADD COLUMN sig2 TEXT;
ALTER TABLE phone_grants ADD COLUMN kem_mac TEXT;
