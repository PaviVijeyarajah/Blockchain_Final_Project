# Certificate Registry - Blockchain

A small semi-permissioned blockchain for professional certificates. Organisations issue and revoke certificates,
and anyone (such as an employer) can check whether one is valid. Only the 'SHA-256 hash' of each certificate
is stored on the chain.

It has two Flask apps:

* Node (`blockchain/`, port 5001): holds the chain, validates records, mines blocks, syncs with peer nodes.
* Client (`blockchain_client/`, port 8000): issuer wallet, issue/revoke form, verification, record viewer.

# How it works

1. The certificate's name, number, recipient and expiry date (`YYYY-MM-DD`) are hashed with SHA-256.
   Change one character and the hash no longer matches.
2. The issuer signs the hash and the action (`issue` or `revoke`) with an RSA-2048 key.
3. The node accepts the record only if the issuer is registered on that node and the signature is valid.
   Only the original issuer can revoke, and only after the certificate has been mined into a block.
4. Mine packages pending records into a block (proof of work: block hash starts with `00`).
5. Verification re-hashes the details and looks them up. The result is one of:
   `VALID`, `EXPIRED`, `REVOKED` (wins over expired), `PENDING` (not mined yet) or `NOT FOUND`.

Nodes check every record and every chain they receive. They push new records to their peers, ask peers to
sync after mining, and adopt the longest *valid* chain. Each node keeps its own issuer list, so register the
same issuers on every node.

# Run it

Requires Python 3.9+.

```bash
pip install -r requirements.txt

# terminal 1: node
python blockchain/blockchain.py -p 5001 --admin-key MY_SECRET

# terminal 2: client
python blockchain_client/blockchain_client.py -p 8000 --node http://127.0.0.1:5001
```

* Node UI: <http://127.0.0.1:5001> (pending records, chain, issuers, Mine, Validate Chain). Peers are added
  at `/configure`.
* Client UI: <http://127.0.0.1:8000>

The admin key comes from `--admin-key`, then the `BLOCKCHAIN_ADMIN_KEY` environment variable, then the demo
default `admin`.

# Demo

1. Client, Issuer Wallet: Generate Wallet and save both keys. Enter an issuer name and the node's admin
   key, then *Register Issuer*.
2. Issue / Revoke: paste the keys, fill in the certificate, 'Sign and Submit'.
3. Node UI: click 'Mine'.
4. Verify Certificate: enter the same details and you get VALID. Change one letter and you get NOT FOUND.
5. Revoke the certificate, mine again, and Verify shows REVOKED.

# Two nodes

```bash
python blockchain/blockchain.py -p 5001 --admin-key demo
python blockchain/blockchain.py -p 5002 --admin-key demo

# below is optional can peer via GUI as well
curl -X POST localhost:5001/nodes/register -d nodes=127.0.0.1:5002
curl -X POST localhost:5002/nodes/register -d nodes=127.0.0.1:5001
```

Register the issuer on both nodes (use the Issuer Wallet page with each node's URL). Issue and mine on 5001
and 5002 picks it up automatically. To sync by hand, call `localhost:5002/nodes/resolve` or press
'Refresh Blockchain' in its UI.

# Limitations (demo scope)

* The issuer's private key is typed into a web form. A real system would sign in the issuer's own system or an HSM.
* Plain HTTP, no client login, one shared admin key, nodes listen on `127.0.0.1` only.
* Nothing is saved to disk. A restarted node loses its chain, issuers and peers. Re-register issuers and
  peers, then resolve.
* Proof of work at difficulty 2 is only a light tamper-evidence cost. If two nodes mine at once, the longer
  chain wins and the other's blocks are lost.
* Hashes of low-entropy details could be guessed, so keep the unique certificate number in the hash. Check
  PIPEDA/GDPR before real use.