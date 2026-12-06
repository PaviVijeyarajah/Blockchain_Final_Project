# Professional Certificate Registry on a Blockchain

A blockchain that lets organisations issue professional certificates and lets anyone (an employer,
say) check whether a certificate is genuine, revoked or expired. Only the **SHA-256 hash** of each
certificate goes on the chain, never the personal details.

This is the implementation for the research proposal "verify professional certificates by storing a
hash of each certificate's name, number, recipient and expiry".

## How it works

```
 Issuer (client app)                       Node (blockchain)                    Employer (client app)
 ────────────────────                      ──────────────────                   ─────────────────────
 name, number, recipient, expiry
   └─ SHA-256 ─► cert_hash
   └─ RSA-sign(issuer key, hash, action) ─► check signature + accredited issuer
                                            check issue/revoke rules
                                            pending ─► mined into a block (proof of work)
                                                                                 re-enter the details
                                                                                   └─ SHA-256 ─► hash ─► lookup
                                                                                 VALID / EXPIRED / REVOKED / NOT FOUND
```

* **Hash:** `SHA-256` over name, number, recipient and expiry. Change any single character and the hash,
  and therefore the lookup, no longer matches. A certificate claimed by someone else fails because the
  recipient is part of the hash.
* **Digital signature:** `RSA-2048` with PKCS#1 v1.5 / SHA-256. A record is only accepted if it is signed by
  an accredited issuer's key. A signature for `issue` cannot be reused as `revoke`.
* **Blockchain:** blocks hold records, a nonce and the previous block's hash. Proof of work needs a block proof
  hash starting with `00` (`MINING_DIFFICULTY`).
* **Revocation:** an issuer can revoke only certificates it issued. A typo is fixed by revoking the wrong
  record and issuing the corrected one (the corrected details give a different hash).
* **Expiry:** checked by the client when verifying. A certificate that is genuine but past its expiry date
  shows as EXPIRED.

### Permissioned network

The research proposal argues for a permissioned chain run by certificate vendors, and the code follows it:

| Action | Who can do it |
|---|---|
| Add an `issue` / `revoke` record | Any accredited issuer, proved by an RSA signature |
| Register an accredited issuer on a node | The node operator, who holds the node's **admin key** |
| Mine a block, add a peer (`host:port`) | Anyone (mining only packages records that already passed the signature and issuer checks) |
| Read the chain, look up or verify a certificate | Anyone |

Every node validates independently: a record is checked when it arrives (signature, accredited issuer,
issue/revoke rules) and a whole chain is checked before it is adopted (genesis block, numbering, hash links,
proof of work, every signature, and a replay of all issue/revoke rules). A node adopts the longest valid chain
from a registered peer when `/nodes/resolve` is called (the **Refresh Blockchain** button in the node UI).

Nodes also keep each other up to date: a node that accepts a record pushes it to its peers (which validate it
again against *their* issuer list and pass it on; a peer that already has it refuses the duplicate, which stops the
gossip), and after mining a node asks its peers to run `/nodes/resolve`. Peering is one-way, so register each node
on the other.

**Issuer trust is local, as with Blockcerts.** Each node has its own list of accredited issuers and a peer can
never add to it. A chain containing a record from an issuer this node has not registered is rejected, so
register the same issuers on every node.

## Run it

Requires Python 3.9+.

```bash
pip install -r requirements.txt

# terminal 1: blockchain node (port 5001)
python blockchain/blockchain.py -p 5001 --admin-key MY_SECRET

# terminal 2: web client (port 8000)
python blockchain_client/blockchain_client.py -p 8000 --node http://127.0.0.1:5001
```

* Node UI: <http://127.0.0.1:5001> (pending records, chain, issuers, mine, validate) and `/configure` (peers)
* Client UI: <http://127.0.0.1:8000>

Without `--admin-key` the node uses the demo key `admin` and prints a warning.
The chain is held in memory, so restarting a node starts a new chain.

### Demo script

1. Client → **Issuer Wallet** → *Generate Wallet*; save both keys. Enter an issuer name and the node's admin key and
   click *Register Issuer*.
2. Client → **Issue / Revoke** → paste the keys, fill in the certificate, *Sign and Submit*.
3. Node UI → **Mine** (no key needed).
4. Client → **Verify Certificate** → enter the same details: VALID. Change one letter: NOT FOUND.
5. Issue / Revoke → action *Revoke* → submit → mine → Verify now shows REVOKED.
6. Node UI → **Validate Chain**. To see tamper detection, change a record in a running node's chain (see
   `tests/test_node.py`) and validate again.

### Two nodes

```bash
python blockchain/blockchain.py -p 5001 --admin-key demo
python blockchain/blockchain.py -p 5002 --admin-key demo
curl -X POST localhost:5001/nodes/register -d nodes=127.0.0.1:5002
curl -X POST localhost:5002/nodes/register -d nodes=127.0.0.1:5001
```

Register the issuer on **both** nodes (client → Issuer Wallet, point it at each node in turn, or `curl -X POST
localhost:500X/issuers/register -H "X-Admin-Key: demo" -d issuer_name=... -d issuer_public_key=...`).
Issue and mine on node 5001 only, then call `curl localhost:5002/nodes/resolve` (or press **Refresh Blockchain**
in node 5002's UI). Node 5002 validates the longer chain against its own issuer list and adopts it.
If it had not registered the issuer, it would reject the chain.

## Tests

```bash
python -m pytest tests -v
```

100 automated tests. See [TESTING.md](TESTING.md) for what is covered and the manual UI run.

## Project layout

```
blockchain/            node: blockchain.py, templates/ (node UI), static/
blockchain_client/     client: blockchain_client.py, templates/ (wallet, issue, verify, view), static/
tests/                 pytest suite (node, client, multi-node)
docs/screenshots/      screenshots from the test run
```

## Known limitations (demo scope)

* The client signs on the server side of a local web app, so the issuer's private key is typed into a form.
  A real deployment would sign in the issuer's own system or an HSM and never expose the key to a browser.
* One shared admin key per consortium is a simplification. A real network would use per-node identities.
* `/mine` and `/nodes/register` are open, so anyone who can reach a node could spam mining or point it at any
  `host:port` (it only accepts `host:port`, no URLs or paths). Nodes run on 127.0.0.1 for the demo.
* If two nodes mine at the same moment, the longer chain wins and the other's blocks are lost.
* Relaying and announcing are synchronous (5 s timeout per peer), and a node that was offline does not catch up on
  pending records. Nodes do not save the chain to disk: a restarted node starts empty and pulls the chain on resolve.
* Proof of work at difficulty 2 is only a lightweight tamper-evidence cost, not a defence against a determined
  attacker. A production permissioned chain would use a vote-based consensus (e.g. PBFT or Raft).
* Consensus replaces the whole chain, not individual blocks, and has no fork-choice beyond length.
* Personal data is never stored, but the hash of low-entropy details could be guessed. Including a unique
  certificate number in the hash makes this impractical. Check PIPEDA/GDPR obligations before real use.

